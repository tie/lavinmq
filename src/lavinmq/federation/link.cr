require "amqp-client"
require "../bool_channel"
require "../logger"
require "../sortable_json"
require "../persister"

module LavinMQ
  module Federation
    class Upstream
      abstract class Link
        include SortableJSON
        Log = LavinMQ::Log.for "federation.link"
        getter last_changed, error, state

        @last_changed : Int64?
        @state = State::Stopped
        @error : String?
        @scrubbed_uri : String
        @last_unacked : UInt64?
        @upstream_connection : ::AMQP::Client::Connection?
        @upstream_channel : ::AMQP::Client::Channel?
        @metadata : ::Log::Metadata
        @state_changed = Channel(State?).new
        @state_lock = Mutex.new
        @run_loop_done : Channel(Nil)?
        # Set by #stop. Unlike a state change, a fiber that starts waiting
        # after the stop sees it too.
        @stopping = BoolChannel.new(false)

        def initialize(@upstream : Upstream)
          @metadata = ::Log::Metadata.new(nil, {vhost: @upstream.vhost.name, upstream: @upstream.name})
          @log = Logger.new(Log, @metadata)
          uri = @upstream.uri
          ui = uri.userinfo
          @scrubbed_uri = ui.nil? ? uri.to_s : uri.to_s.sub("#{ui}@", "")
        end

        def details_tuple
          {
            upstream:       @upstream.name,
            vhost:          @upstream.vhost.name,
            timestamp:      @last_changed.try { |v| Time.unix_ms(v) },
            type:           self.is_a?(QueueLink) ? "queue" : "exchange",
            uri:            @scrubbed_uri,
            resource:       name,
            error:          @error,
            status:         @state.to_s.downcase,
            "consumer-tag": @upstream.consumer_tag,
          }
        end

        def search_match?(value : String) : Bool
          @upstream.name.includes? value
        end

        def search_match?(value : Regex) : Bool
          value === @upstream.name
        end

        def run
          @log.info { "Starting" }
          @run_loop_done = Channel(Nil).new
          spawn(run_loop, name: "Federation link #{@upstream.vhost.name}/#{name}")
          Fiber.yield
        end

        def wait_stopped : Nil
          @run_loop_done.try &.receive?
        end

        private def state(state)
          @log.debug { "state change from=#{@state} to=#{state}" }
          changed = @state_lock.synchronize do
            next false if @state == state
            next false if @state.terminated?
            next false if stop_link? && !stop_link?(state)
            @state = state
            true
          end
          return unless changed
          @last_changed = RoughTime.unix_ms
          loop { @state_changed.try_send?(state) || break }
        end

        # Graceful close of the link without removing any upstream resources.
        # Use on broker shutdown — the upstream queue/exchange must survive a
        # restart so buffered messages aren't lost.
        def stop
          state(State::Terminating)
          @stopping.set(true)
          @upstream_connection.try &.close
        end

        # Permanently remove the link, including any resources it created on
        # the upstream broker. Use when the federation, federated resource or
        # upstream itself is being deleted.
        def delete
          stop
        end

        private def run_loop
          loop do
            break if stop_link?
            state(State::Starting)
            start_link
            break if stop_link?
            state(State::Stopped)
            wait_before_reconnect
            break if stop_link?
            @log.info { "Federation try reconnect" }
          rescue ex
            break if stop_link?
            @log.info { "Federation link state=#{@state} error=#{ex.inspect}" }
            state(State::Stopped)
            @error = ex.message
            wait_before_reconnect
            break if stop_link?
            @log.info { "Federation try reconnect" }
          end
          @log.info { "Federation link stopped" }
        ensure
          state(State::Terminated)
          @state_changed.close
          @run_loop_done.try &.close
          @log.info { "Terminated" }
        end

        private def wait_before_reconnect
          loop do
            select
            when timeout @upstream.reconnect_delay
              @log.debug { "#wait_before_reconnect timeout after #{@upstream.reconnect_delay}" }
              break
            when event = @state_changed.receive?
              break if stop_link?(event)
              @log.debug do
                "#wait_before_reconnect @state_changed.received? triggerd " \
                "@state_changed.closed?=#{@state_changed.closed?}"
              end
            end
          end
        end

        private def stop_link?(state = @state)
          return false if state.nil?
          state.in?(State::Terminating, State::Terminated)
        end

        private def federate(msg, exchange, routing_key, *, immediate = false) : Bool
          @log.debug { "Federating routing_key=#{routing_key} exchange=#{exchange}" }
          downstream_msg = Message.new(
            RoughTime.unix_ms, exchange, routing_key, msg.properties,
            msg.body_io.bytesize.to_u64, msg.body_io,
          )
          downstream_msg.needs_sync = @upstream.ack_mode.on_confirm?
          @upstream.vhost.publish(downstream_msg, immediate).routed?
        end

        # Waits for Persister fsync + ISR replication before acking upstream
        # in AckMode::OnConfirm (fixes premature upstream acks on crash/failover).
        private class ConfirmWaiter
          include Persister::ConfirmTarget

          @confirmed = ::Channel(UInt64).new(1)
          @highest = Atomic(UInt64).new(0_u64)
          @seq = 0_u64

          def enqueue_confirm_ack(msgid : UInt64) : Nil
            loop do
              cur = @highest.get(:relaxed)
              break if msgid <= cur
              break if @highest.compare_and_set(cur, msgid)[1]
            end
            Persister::ConfirmTarget.offer(@confirmed, msgid)
          end

          def await(persister : Persister, stop_ch : BoolChannel? = nil) : Bool
            @seq &+= 1_u64
            target = @seq
            return false unless persister.enqueue_ack(self, target)
            while @highest.get(:acquire) < target
              if stop_ch
                select
                when id = @confirmed.receive?
                  return false unless id
                when stop_ch.when_true.receive?
                  return false
                end
              else
                id = @confirmed.receive?
                return false unless id
              end
            end
            true
          end

          def close : Nil
            @confirmed.close
          end
        end

        private def try_passive(client, ch = nil, &)
          ch ||= client.channel
          {ch, yield(ch, true)}
        rescue ::AMQP::Client::Channel::ClosedException
          ch = client.channel
          {ch, yield(ch, false)}
        end

        private def received_from_header(msg)
          headers = msg.properties.headers || AMQP::Table.new
          received_from = headers["x-received-from"]?.try(&.as?(Array(AMQP::Field)))
          received_from ||= Array(AMQP::Table).new
          {headers, received_from}
        end

        private def named_uri(uri)
          named_uri = uri.dup
          params = named_uri.query_params
          params["name"] ||= "Federation link: #{@upstream.name}/#{name}"
          named_uri.query = params.to_s
          named_uri
        end

        abstract def name : String
        private abstract def start_link

        private def setup_connection(&)
          return if @state.in?(State::Terminated, State::Terminating)
          @upstream_connection.try &.close
          upstream_uri = named_uri(@upstream.uri)
          params = upstream_uri.query_params
          params["product"] = "LavinMQ"
          params["product_version"] = LavinMQ::VERSION.to_s
          upstream_uri.query = params.to_s
          ::AMQP::Client.start(upstream_uri) do |upstream_connection|
            # The link may have been stopped while connecting, when there was
            # no connection for stop to close. Don't set it up then.
            next if stop_link?
            upstream_connection.on_close do
              next if stop_link?
              state(State::Stopped)
            end
            yield @upstream_connection = upstream_connection
          end
        end

        enum State
          Starting
          Running
          Stopped
          Terminating
          Terminated
          Error
        end
      end

      class QueueLink < Link
        EXCHANGE = ""
        getter federated_q

        # Set by #stop. Unlike a state change, a fiber that starts waiting
        # after the stop sees it too.
        @stopping : BoolChannel = BoolChannel.new(false)

        def initialize(@upstream : Upstream, @federated_q : AMQP::Queue, @upstream_q : String)
          super(@upstream)
          @metadata = @metadata.extend({link: @federated_q.name})
        end

        def name : String
          @federated_q.name
        end

        # Consumers with priority >= min_priority are eligible to trigger
        # upstream pulls. With max_hops = 1 this is >= 0 (local consumers only),
        # preventing bidirectional ping-pong with peer QueueLinks at -1. With
        # max_hops = N > 1, hop tiers step down -1, -2, ..., -(N-1) without
        # latching when local consumers leave.
        private def min_consumer_priority : Int32
          hops = Math.max(1_i64, @upstream.max_hops)
          -(Math.min(hops - 1_i64, Int32::MAX.to_i64)).to_i32
        end

        private def setup_queue(upstream_client)
          try_passive(upstream_client) do |ch, passive|
            ch.queue_declare(@upstream_q, passive: passive)
            ::AMQP::Client::Queue.new(ch, @upstream_q)
          end
        end

        private def upstream_is_stream? : Bool
          @federated_q.arguments["x-queue-type"]? == "stream"
        end

        private def federation_properties(msg : ::AMQP::Client::DeliverMessage, queue_name : String) : AMQP::Properties
          headers, received_from = received_from_header(msg)
          headers["x-original-exchange"] ||= msg.exchange
          headers["x-original-routing-key"] ||= msg.routing_key
          if cc = headers.delete("CC")
            headers["x-original-cc"] ||= cc
          end
          headers.delete("BCC")

          uri = @scrubbed_uri
          existing = received_from.find do |entry|
            tbl = entry.as?(AMQP::Table)
            tbl && tbl["uri"]? == uri && tbl["queue"]? == queue_name
          end
          if tbl = existing.try(&.as?(AMQP::Table))
            prev = tbl["visit-count"]?.try(&.as?(Int)) || 1_i64
            tbl["visit-count"] = prev.to_i64 + 1_i64
            tbl["redelivered"] = msg.redelivered
          else
            received_from << ::AMQP::Client::Arguments.new({
              "uri"         => uri,
              "queue"       => queue_name,
              "redelivered" => msg.redelivered,
              "visit-count" => 1_i64,
            })
          end
          headers["x-received-from"] = received_from
          props = msg.properties
          props.headers = headers
          props
        end

        private def settle_published(msg : ::AMQP::Client::DeliverMessage, no_ack : Bool, confirm_waiter : ConfirmWaiter) : Bool
          return true if no_ack
          if @upstream.ack_mode.on_confirm? && @federated_q.durable?
            return false unless confirm_waiter.await(@upstream.vhost.persister, @stopping)
          end
          msg.ack
          true
        end

        private def capacity_requires_cancel?(min_prio : Int32, upstream_prio : Int32, current_prefetch : UInt16) : Bool
          cap = @federated_q.consumer_capacity(min_prio, @upstream.prefetch)
          return true unless max_prio = cap.max_priority
          next_prio = max_prio >= 0 ? -1 : max_prio - 1
          next_prefetch = cap.available_prefetch || @upstream.prefetch
          next_prio != upstream_prio || next_prefetch != current_prefetch
        end

        private def await_cancel_upstream(upstream_channel : ::AMQP::Client::Channel,
                                          cancelling : Atomic(Bool),
                                          sub_done : ::Channel(Nil)) : Nil
          cancelling.set(true)
          until sub_done.closed?
            if upstream_channel.@consumers.has_key?(@upstream.consumer_tag)
              upstream_channel.basic_cancel(@upstream.consumer_tag, no_wait: false) rescue nil
              sub_done.receive?
              break
            end
            select
            when sub_done.receive?
              break
            when timeout(1.millisecond)
            end
          end
        end

        private def spawn_capacity_watcher(upstream_channel : ::AMQP::Client::Channel,
                                           min_prio : Int32,
                                           upstream_prio : Int32,
                                           current_prefetch : UInt16,
                                           capacity_changed : ::Channel(Nil),
                                           cancelling : Atomic(Bool),
                                           sub_done : ::Channel(Nil),
                                           watcher_done : ::Channel(Nil)) : Nil
          spawn(name: "Federation QueueLink watcher") do
            loop do
              select
              when sub_done.receive?
                break
              when @stopping.when_true.receive?
                should_cancel = true
              when @state_changed.receive?
                should_cancel = stop_link? || @state_changed.closed?
              when capacity_changed.receive?
                should_cancel = capacity_requires_cancel?(min_prio, upstream_prio, current_prefetch)
              end
              next unless should_cancel
              await_cancel_upstream(upstream_channel, cancelling, sub_done)
              break
            end
          ensure
            watcher_done.close
          end
        end

        private def local_capacity_exhausted?(min_prio : Int32) : Bool
          return false unless @federated_q.consumer_capacity(min_prio, @upstream.prefetch).max_priority.nil?
          Fiber.yield
          @federated_q.consumer_capacity(min_prio, @upstream.prefetch).max_priority.nil?
        end

        private def handle_upstream_delivery(msg : ::AMQP::Client::DeliverMessage,
                                             queue_name : String,
                                             no_ack : Bool,
                                             min_prio : Int32,
                                             cancelling : Atomic(Bool),
                                             confirm_waiter : ConfirmWaiter,
                                             cancel_upstream : Proc(Nil)) : Bool
          @last_changed = RoughTime.unix_ms
          if cancelling.get && !no_ack
            msg.reject(requeue: true)
            return false
          end
          if !no_ack && local_capacity_exhausted?(min_prio)
            cancel_upstream.call
            msg.reject(requeue: true)
            return false
          end

          props = federation_properties(msg, queue_name)
          was_empty = @federated_q.empty?
          downstream_msg = Message.new(
            RoughTime.unix_ms, EXCHANGE, @federated_q.name, props,
            msg.body_io.bytesize.to_u64, msg.body_io
          )
          downstream_msg.needs_sync = @upstream.ack_mode.on_confirm?
          case @federated_q.publish(downstream_msg)
          in .ok?
            Fiber.yield # let local consumer fiber take the message immediately
            cancel_upstream.call unless settle_published(msg, no_ack, confirm_waiter)
            false
          in .dropped?
            msg.ack unless no_ack
            false
          in .overflow?
            cancel_upstream.call
            msg.reject(requeue: true) unless no_ack
            was_empty && @federated_q.empty?
          in .closed?, .failed?
            cancel_upstream.call
            msg.reject(requeue: true) unless no_ack
            false
          end
        end

        private def consume_upstream_and_federate(upstream_channel : ::AMQP::Client::Channel,
                                                  queue : ::AMQP::Client::Queue,
                                                  no_ack : Bool,
                                                  min_prio : Int32,
                                                  upstream_prio : Int32,
                                                  current_prefetch : UInt16,
                                                  capacity_changed : ::Channel(Nil),
                                                  confirm_waiter : ConfirmWaiter) : Bool
          cancelling = Atomic(Bool).new(false)
          sub_done = ::Channel(Nil).new
          watcher_done = ::Channel(Nil).new
          refused_on_empty = false

          cancel_upstream = -> do
            unless cancelling.swap(true)
              upstream_channel.basic_cancel(@upstream.consumer_tag, no_wait: true) rescue nil
            end
          end

          spawn_capacity_watcher(
            upstream_channel, min_prio, upstream_prio, current_prefetch,
            capacity_changed, cancelling, sub_done, watcher_done
          )

          sub_args = upstream_is_stream? ? ::AMQP::Client::Arguments.new : ::AMQP::Client::Arguments.new({"x-priority" => upstream_prio})
          begin
            queue.subscribe(tag: @upstream.consumer_tag, no_ack: no_ack, block: true, args: sub_args) do |msg|
              if handle_upstream_delivery(msg, queue.name, no_ack, min_prio, cancelling, confirm_waiter, cancel_upstream)
                refused_on_empty = true
              end
            end
          ensure
            sub_done.close
            watcher_done.receive?
          end
          refused_on_empty
        end

        private def wait_for_capacity(capacity_changed : ::Channel(Nil), wait_on_empty : Bool) : Nil
          if wait_on_empty
            select
            when @federated_q.empty.when_true.receive?
            when capacity_changed.receive?
            when @stopping.when_true.receive?
            when @state_changed.receive?
            end
          else
            select
            when capacity_changed.receive?
            when @stopping.when_true.receive?
            when @state_changed.receive?
            end
          end
        end

        private def start_link
          min_prio = min_consumer_priority
          capacity_changed = @federated_q.register_capacity_listener
          begin
            setup_connection do |upstream_connection|
              run_queue_link(upstream_connection, min_prio, capacity_changed)
            end
          ensure
            @federated_q.unregister_capacity_listener(capacity_changed)
          end
        end

        private def link_should_stop?(upstream_connection : ::AMQP::Client::Connection) : Bool
          if @federated_q.closed?
            state(State::Terminating)
            return true
          end
          stop_link? || @stopping.value || @state_changed.closed? || upstream_connection.closed?
        end

        private def retryable_queue_not_found?(ex : ::AMQP::Client::Channel::ClosedException,
                                               upstream_connection : ::AMQP::Client::Connection) : Bool
          return false if upstream_connection.closed? || stop_link?
          ex.message.try(&.starts_with?("404 ")) || false
        end

        private def run_queue_link(upstream_connection : ::AMQP::Client::Connection,
                                   min_prio : Int32,
                                   capacity_changed : ::Channel(Nil)) : Nil
          upstream_channel, q = setup_queue(upstream_connection)
          @upstream_channel = upstream_channel
          no_ack = @upstream.ack_mode.no_ack?
          current_prefetch : UInt16? = nil
          confirm_waiter = ConfirmWaiter.new
          begin
            state(State::Running)
            return if stop_link?
            loop do
              return if link_should_stop?(upstream_connection)

              cap = @federated_q.consumer_capacity(min_prio, @upstream.prefetch)
              if max_prio = cap.max_priority
                prefetch = cap.available_prefetch || @upstream.prefetch
                if current_prefetch != prefetch
                  upstream_channel.prefetch(count: prefetch)
                  current_prefetch = prefetch
                end
                upstream_prio = max_prio >= 0 ? -1 : max_prio - 1
                begin
                  refused_on_empty = consume_upstream_and_federate(
                    upstream_channel, q, no_ack, min_prio, upstream_prio, prefetch, capacity_changed, confirm_waiter
                  )
                  wait_before_reconnect if refused_on_empty
                rescue ex : ::AMQP::Client::Channel::ClosedException
                  raise ex unless retryable_queue_not_found?(ex, upstream_connection)
                  upstream_channel, q = setup_queue(upstream_connection)
                  @upstream_channel = upstream_channel
                  current_prefetch = nil
                end
              else
                wait_for_capacity(capacity_changed, cap.has_eligible_consumer && !cap.queue_empty)
              end
            end
          ensure
            confirm_waiter.close
            @upstream_channel = nil
          end
        end
      end

      class ExchangeLink < Link
        @consumer_ex : ::AMQP::Client::Exchange?
        getter federated_ex, upstream_q

        def initialize(@upstream : Upstream, @federated_ex : AMQP::Exchange, @upstream_q : String,
                       @upstream_exchange : String)
          super(@upstream)
          @metadata = @metadata.extend({link: @federated_ex.name})
        end

        def name : String
          @federated_ex.name
        end

        private def should_forward?(headers)
          return true if headers.nil?
          x_received_from = headers["x-received-from"]?.try(&.as?(Array(AMQP::Field)))
          return true unless x_received_from
          x_received_from.size < @upstream.max_hops
        end

        # Called when a binding is added to the federated exchange.
        # no_wait: this runs in the frame-processing fiber, so waiting for the
        # upstream's bind-ok deadlocks two-way or ring federation. Errors
        # close the channel and the reconnect replays all bindings.
        def bound(b : AMQP::BindingDetails)
          return if @state.terminated? || @state.terminating?
          @log.debug { "bound routing_key=#{b.routing_key}" }
          updated, args = update_bound_from?(b.arguments)
          if updated
            with_consumer_ex do |ex|
              ex.bind(@upstream_exchange, b.routing_key, no_wait: true, args: args)
            end
          end
        rescue e
          @log.error { "Could not bind routing_key=#{b.routing_key} upstream error=#{e.inspect_with_backtrace}" }
        end

        # Called when a binding is removed from the federated exchange
        def unbound(b : AMQP::BindingDetails)
          return if @state.terminated? || @state.terminating?
          @log.debug { "unbound routing_key=#{b.routing_key}" }
          updated, args = update_bound_from?(b.arguments)
          if updated
            with_consumer_ex do |ex|
              # no_wait for the same reason as in #bound
              ex.unbind(@upstream_exchange, b.routing_key, no_wait: true, args: args)
            end
          end
        rescue e
          @log.error { "Could not unbind routing_key=#{b.routing_key} upstream error=#{e.inspect_with_backtrace}" }
        end

        # Without an upstream connection the binding is dropped; #setup
        # replays all bindings when the link (re)connects.
        private def with_consumer_ex(&)
          if ex = @consumer_ex
            yield ex
          else
            @log.debug { "No upstream connection for exchange event" }
          end
        end

        def delete
          stop
          cleanup
        end

        private def cleanup
          upstream_uri = @upstream.uri.dup
          params = upstream_uri.query_params
          params["name"] ||= "Federation link cleanup: #{@upstream.name}/#{name}"
          params["product"] = "LavinMQ"
          params["product_version"] = LavinMQ::VERSION.to_s
          upstream_uri.query = params.to_s
          ::AMQP::Client.start(upstream_uri) do |c|
            ch = c.channel
            ch.queue_delete(@upstream_q)
            ch.exchange_delete(@upstream_q)
          rescue ex : ::AMQP::Client::Error
            @log.warn { "Failed to clean up upstream resources: #{ex.message}" }
          end
        rescue e
          @log.warn(e) { "cleanup interrupted " }
        end

        private def setup(upstream_client)
          ch, _ = try_passive(upstream_client) do |uch, passive|
            uch.exchange(@upstream_exchange, type: @federated_ex.type,
              args: @federated_ex.arguments, passive: passive)
          end
          args2 = ::AMQP::Client::Arguments.new({
            "x-downstream-name"  => System.hostname,
            "x-internal-purpose" => "federation",
            "x-max-hops"         => @upstream.max_hops,
          })
          q_args = ::AMQP::Client::Arguments.new({"x-internal-purpose" => "federation"})
          if expires = @upstream.expires
            q_args["x-expires"] = expires
          end
          if msg_ttl = @upstream.msg_ttl
            q_args["x-message-ttl"] = msg_ttl
          end
          ch, _ = try_passive(upstream_client, ch) do |uch, passive|
            uch.queue(@upstream_q, args: q_args, passive: passive)
          end
          ch, consumer_ex = try_passive(upstream_client, ch) do |uch, passive|
            ex = uch.exchange(@upstream_q, type: "x-federation-upstream",
              args: args2, passive: passive)
            uch.queue_bind(@upstream_q, @upstream_q, routing_key: "")
            ex
          end
          # @consumer_ex must be set before the bindings snapshot below:
          # bind/unbind events are dropped while it's nil, and the snapshot
          # covers bindings made until then (exchanges store bindings before
          # calling #bound).
          @consumer_ex = consumer_ex
          @federated_ex.bindings_details.each do |binding|
            updated, args = update_bound_from?(binding.arguments)
            if updated
              consumer_ex.bind(@upstream_exchange, binding.routing_key, args: args)
            end
          end
          upstream_q = ch.queue(@upstream_q, args: q_args, passive: true)
          {ch, upstream_q}
        end

        private def start_link
          @upstream.vhost.upstreams.await_pending_deletes(@upstream.uri, @upstream_q)
          setup_connection do |upstream_connection|
            upstream_channel, upstream_q = setup(upstream_connection)
            upstream_channel.prefetch(count: @upstream.prefetch)
            no_ack = @upstream.ack_mode.no_ack?
            state(State::Running)
            return if stop_link?
            confirm_waiter = ConfirmWaiter.new
            begin
              upstream_q.subscribe(no_ack: no_ack, tag: @upstream.consumer_tag, block: true) do |msg|
                if should_forward?(msg.properties.headers)
                  federate_to_downstream_exchange(msg, confirm_waiter)
                else
                  @log.debug { "Skipping message, max hops reached" }
                  msg.ack unless no_ack
                end
              end
            ensure
              confirm_waiter.close
            end
          ensure
            @consumer_ex = nil
          end
        end

        private def federate_to_downstream_exchange(msg, confirm_waiter : ConfirmWaiter)
          @last_changed = RoughTime.unix_ms
          headers, received_from = received_from_header(msg)
          received_from << ::AMQP::Client::Arguments.new({
            "uri"         => @scrubbed_uri,
            "exchange"    => @upstream_exchange,
            "redelivered" => msg.redelivered,
          })
          headers["x-received-from"] = received_from
          msg.properties.headers = headers
          # Because we publish with immediate false we'll always get a succesful
          # return and never gets a reason to reject and requeue
          routed = federate(msg, @federated_ex.name, msg.routing_key, immediate: false)
          unless @upstream.ack_mode.no_ack?
            if routed && @upstream.ack_mode.on_confirm?
              return unless confirm_waiter.await(@upstream.vhost.persister, @stopping)
            end
            msg.ack
          end
        end

        # This methods returns a tuple where the first element is a boolean
        # indicating whether the arguments were updated, and the second
        # element is the updated arguments.
        # If the arguments were not updated, it means that max hops has been reached
        # and the binding should not be created.
        private def update_bound_from?(arguments : ::AMQP::Client::Arguments?)
          # Arguments may be a reference to the arguments in a binding, and we don't
          # want to be changed, therefore we clone it.
          arguments = arguments.try &.clone || ::AMQP::Client::Arguments.new
          bound_from = arguments["x-bound-from"]?.try(&.as?(Array(AMQP::Field)))
          bound_from ||= Array(AMQP::Field).new
          hops = get_binding_hops(bound_from)
          return {false, arguments} if hops == 0
          bound_from.unshift AMQP::Table.new({
            "vhost":    @upstream.vhost.name,
            "exchange": @federated_ex.name,
            "hops":     hops,
          })
          arguments["x-bound-from"] = bound_from
          {true, arguments}
        end

        # Calculate the number of hops for the binding. It will use the lowest value
        # from the previous hops in the binding or the max hops configured on the current
        # exchange.
        private def get_binding_hops(x_bound_from)
          if prev = x_bound_from.first?.try(&.as?(AMQP::Table))
            if hops = prev["hops"]?.try(&.as?(Int64))
              return {hops - 1, @upstream.max_hops}.min
            end
          end
          @upstream.max_hops
        end
      end
    end
  end
end

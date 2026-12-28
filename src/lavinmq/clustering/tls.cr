require "socket"
require "openssl"
require "../tls"
require "../proxy_protocol"
require "../../stdlib/socket_shutdown"
require "../../stdlib/io_buffered_discard"

module LavinMQ::Clustering
  # Wraps OpenSSL::Error as an IO::Error so every clustering I/O path handles
  # TLS failures uniformly without leaking uncaught OpenSSL exceptions.
  class TLSError < IO::Error
  end

  # Wraps a TCPSocket with an optional OpenSSL::SSL::Socket so clustering
  # transports and replication share one IO type for plaintext and TLS.
  class Socket < IO
    getter tcp : TCPSocket
    @ssl : OpenSSL::SSL::Socket?
    @io : IO

    def initialize(@tcp : TCPSocket, @ssl : OpenSSL::SSL::Socket? = nil)
      @io = @ssl || @tcp
    end

    def tls? : Bool
      !@ssl.nil?
    end

    def read(slice : Bytes)
      @io.read(slice)
    rescue ex : OpenSSL::Error
      raise TLSError.new(ex.message || "TLS read error", cause: ex)
    end

    def write(slice : Bytes) : Nil
      @io.write(slice)
    rescue ex : OpenSSL::Error
      raise TLSError.new(ex.message || "TLS write error", cause: ex)
    end

    def read_byte : UInt8?
      @io.read_byte
    rescue ex : OpenSSL::Error
      raise TLSError.new(ex.message || "TLS read error", cause: ex)
    end

    def write_byte(byte : UInt8) : Nil
      @io.write_byte(byte)
    rescue ex : OpenSSL::Error
      raise TLSError.new(ex.message || "TLS write error", cause: ex)
    end

    def peek : Bytes?
      @io.peek
    rescue ex : OpenSSL::Error
      raise TLSError.new(ex.message || "TLS peek error", cause: ex)
    end

    def flush : Nil
      @io.flush
    rescue ex : OpenSSL::Error
      raise TLSError.new(ex.message || "TLS flush error", cause: ex)
    end

    def close_read : Nil
      @tcp.close_read
    rescue IO::Error
    end

    def shutdown_read_write : Nil
      @tcp.shutdown_read_write
    end

    def discard_write_buffer : Nil
      @ssl.try &.discard_write_buffer
      @tcp.discard_write_buffer
    end

    def close : Nil
      @io.close
    rescue IO::Error | OpenSSL::Error
    ensure
      @tcp.close rescue nil
    end

    def closed? : Bool
      @io.closed?
    end

    def sync=(value : Bool)
      if ssl = @ssl
        ssl.sync = value
        @tcp.sync = true
      else
        @tcp.sync = value
      end
    end

    def sync? : Bool
      if ssl = @ssl
        ssl.sync?
      else
        @tcp.sync?
      end
    end

    def read_buffering=(value : Bool)
      if ssl = @ssl
        ssl.read_buffering = value
        @tcp.read_buffering = false
      else
        @tcp.read_buffering = value
      end
    end

    def read_buffering? : Bool
      if ssl = @ssl
        ssl.read_buffering?
      else
        @tcp.read_buffering?
      end
    end

    def read_timeout=(value : Time::Span?)
      @tcp.read_timeout = value
    end

    def read_timeout : Time::Span?
      @tcp.read_timeout
    end

    def write_timeout=(value : Time::Span?)
      @tcp.write_timeout = value
    end

    def write_timeout : Time::Span?
      @tcp.write_timeout
    end

    def tcp_nodelay=(value : Bool)
      @tcp.tcp_nodelay = value
    end

    def keepalive=(value : Bool)
      @tcp.keepalive = value
    end

    def tcp_keepalive_idle=(value : Int)
      @tcp.tcp_keepalive_idle = value
    end

    def tcp_keepalive_interval=(value : Int)
      @tcp.tcp_keepalive_interval = value
    end

    def tcp_keepalive_count=(value : Int)
      @tcp.tcp_keepalive_count = value
    end

    def remote_address : ::Socket::IPAddress
      @tcp.remote_address
    end

    def local_address : ::Socket::IPAddress
      @tcp.local_address
    end
  end

  module TLS
    Log = LavinMQ::Log.for "clustering.tls"

    # Immutable pair of server/client TLS contexts swapped atomically on SIGHUP.
    class State
      getter server : OpenSSL::SSL::Context::Server
      getter client : OpenSSL::SSL::Context::Client
      getter? verify_hostname : Bool

      def initialize(@server : OpenSSL::SSL::Context::Server,
                     @client : OpenSSL::SSL::Context::Client,
                     @verify_hostname : Bool)
      end
    end

    # Thread-safe holder shared across Raft::TCPTransport, EtcdRunner, and
    # Replication::Client so SIGHUP reloads atomically update all clustering
    # paths without mutating live OpenSSL contexts across OS threads.
    class Contexts
      @state : Atomic(State?)

      def initialize(state : State? = nil)
        @state = Atomic(State?).new(state)
      end

      def self.from_config(config : Config) : self
        new(config.clustering_tls? ? TLS.build_state(config) : nil)
      end

      def state : State?
        @state.get(:acquire)
      end

      def enabled? : Bool
        !state.nil?
      end

      def server : OpenSSL::SSL::Context::Server?
        state.try &.server
      end

      def client : OpenSSL::SSL::Context::Client?
        state.try &.client
      end

      def verify_hostname? : Bool
        state.try(&.verify_hostname?) || false
      end

      def reload(config : Config) : Nil
        current = state
        if config.clustering_tls? && current.nil?
          Log.warn { "Enabling clustering TLS requires a restart to take effect" }
          return
        end
        if !config.clustering_tls? && current
          Log.warn { "Disabling clustering TLS requires a restart to take effect" }
          return
        end
        return unless current
        new_state = TLS.build_state(config)
        @state.set(new_state, :release)
      end
    end

    def self.build_state(config : Config, configure_keylog : Bool = true) : State
      State.new(
        server: server_context(config, configure_keylog: configure_keylog),
        client: client_context(config),
        verify_hostname: config.clustering_tls_verify_hostname?
      )
    end

    def self.server_context(config : Config, configure_keylog : Bool = true) : OpenSSL::SSL::Context::Server
      ctx = OpenSSL::SSL::Context::Server.insecure
      apply_hardened_defaults(ctx)
      ctx.default_verify_param = "ssl_client"
      ctx.disable_session_resume_tickets
      LavinMQ::TLS.configure_common(ctx, config, configure_keylog: configure_keylog)
      cert = config.clustering_tls_cert_path
      key = config.clustering_tls_key_path
      ctx.certificate_chain = cert
      ctx.private_key = key
      LavinMQ::TLS.check_private_key!(ctx)
      if config.clustering_tls_verify_peer?
        ctx.verify_mode = OpenSSL::SSL::VerifyMode::PEER | OpenSSL::SSL::VerifyMode::FAIL_IF_NO_PEER_CERT
        load_ca_certificates(ctx, config)
      else
        ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      end
      ctx
    end

    def self.client_context(config : Config) : OpenSSL::SSL::Context::Client
      ctx = OpenSSL::SSL::Context::Client.insecure
      apply_hardened_defaults(ctx)
      ctx.default_verify_param = "ssl_server"
      LavinMQ::TLS.configure_common(ctx, config)
      cert = config.clustering_tls_cert_path
      key = config.clustering_tls_key_path
      unless cert.empty?
        ctx.certificate_chain = cert
        ctx.private_key = key
        LavinMQ::TLS.check_private_key!(ctx)
      end
      if config.clustering_tls_verify_peer?
        ctx.verify_mode = OpenSSL::SSL::VerifyMode::PEER
        load_ca_certificates(ctx, config)
      else
        ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      end
      ctx
    end

    def self.wrap_server(tcp : TCPSocket, context : OpenSSL::SSL::Context::Server?,
                         handshake_timeout : Time::Span = ProxyProtocol::HANDSHAKE_TIMEOUT) : Clustering::Socket
      return Clustering::Socket.new(tcp) unless context
      tcp.read_buffering = false
      tcp.sync = true
      tcp.read_timeout = handshake_timeout
      tcp.write_timeout = handshake_timeout
      ssl = begin
        OpenSSL::SSL::Socket::Server.new(tcp, context, sync_close: true)
      rescue ex : OpenSSL::Error
        tcp.close rescue nil
        raise TLSError.new(ex.message || "TLS server handshake failed", cause: ex)
      rescue ex
        tcp.close rescue nil
        raise ex
      end
      tcp.read_timeout = nil
      tcp.write_timeout = nil
      Clustering::Socket.new(tcp, ssl)
    end

    def self.wrap_client(tcp : TCPSocket, context : OpenSSL::SSL::Context::Client?,
                         hostname : String? = nil,
                         handshake_timeout : Time::Span = ProxyProtocol::HANDSHAKE_TIMEOUT) : Clustering::Socket
      return Clustering::Socket.new(tcp) unless context
      tcp.read_buffering = false
      tcp.sync = true
      tcp.read_timeout = handshake_timeout
      tcp.write_timeout = handshake_timeout
      ssl = begin
        OpenSSL::SSL::Socket::Client.new(tcp, context, sync_close: true, hostname: hostname)
      rescue ex : OpenSSL::Error
        tcp.close rescue nil
        raise TLSError.new(ex.message || "TLS client handshake failed", cause: ex)
      rescue ex
        tcp.close rescue nil
        raise ex
      end
      tcp.read_timeout = nil
      tcp.write_timeout = nil
      Clustering::Socket.new(tcp, ssl)
    end

    private def self.apply_hardened_defaults(ctx : OpenSSL::SSL::Context) : Nil
      ctx.add_options(OpenSSL::SSL::Options.flags(
        ALL,
        NO_TLS_V1,
        NO_TLS_V1_1,
        NO_SESSION_RESUMPTION_ON_RENEGOTIATION,
        NO_RENEGOTIATION,
      ))
      ctx.add_modes(OpenSSL::SSL::Modes.flags(AUTO_RETRY, RELEASE_BUFFERS))
    end

    # When a private CA file or directory is configured, load ONLY that CA so
    # OS/public root CAs are never trusted for cluster peer verification.
    private def self.load_ca_certificates(ctx : OpenSSL::SSL::Context, config : Config) : Nil
      ca_cert = config.clustering_tls_ca_cert
      if ca_cert.empty?
        ctx.set_default_verify_paths
      elsif File.directory?(ca_cert)
        ctx.ca_certificates_path = ca_cert
      else
        ctx.ca_certificates = ca_cert
      end
    end
  end
end

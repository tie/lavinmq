require "amqp-client"
require "openssl"
require "uri"

module LavinMQ
  # Caches OpenSSL::SSL::Context::Client instances per owner (e.g. a
  # Federation::Upstream or Shovel endpoint) so multiple outbound AMQPS
  # connections and reconnects share a single parsed CA store instead of
  # allocating a fresh SSL_CTX (~1.5 MiB C-heap) on every connect.
  class AMQPClientTLS
    private TLS_TO_PLAIN = {
      "amqps" => {"amqp", 5671},
      "wss"   => {"ws", 443},
      "https" => {"http", 443},
    }

    private record Key,
      verify_none : Bool,
      cacertfile : String?,
      certfile : String?,
      keyfile : String?

    @lock = Mutex.new
    @contexts = Hash(Key, OpenSSL::SSL::Context::Client).new

    def client(uri : URI) : ::AMQP::Client
      plain_scheme, default_port = TLS_TO_PLAIN[uri.scheme]? || return ::AMQP::Client.new(uri)

      params = uri.query_params
      verify_none = (params["verify"]? =~ /^none$/i) != nil
      cacertfile = params["cacertfile"]?
      certfile = params["certfile"]?
      keyfile = params["keyfile"]?

      plain_uri = uri.dup
      plain_uri.scheme = plain_scheme
      plain_uri.port ||= default_port
      params.delete_all("verify")
      params.delete_all("cacertfile")
      params.delete_all("certfile")
      params.delete_all("keyfile")
      plain_uri.query = params.empty? ? nil : params.to_s

      ctx = context_for(Key.new(verify_none, cacertfile, certfile, keyfile))
      ::AMQP::Client.new(plain_uri).tap do |c|
        c.tls = ctx
      end
    end

    def start(uri : URI, & : ::AMQP::Client::Connection -> _)
      conn = client(uri).connect
      yield conn
    ensure
      conn.try &.close
    end

    private def context_for(key : Key) : OpenSSL::SSL::Context::Client
      @lock.synchronize do
        @contexts[key] ||= build_context(key)
      end
    end

    private def build_context(key : Key) : OpenSSL::SSL::Context::Client
      ctx = new_base_context(key)
      if ca_path = key.cacertfile
        if File.directory?(ca_path)
          ctx.ca_certificates_path = ca_path
        else
          ctx.ca_certificates = ca_path
        end
      end
      key.certfile.try { |path| ctx.certificate_chain = path }
      key.keyfile.try { |path| ctx.private_key = path }
      ctx
    end

    private def new_base_context(key : Key) : OpenSSL::SSL::Context::Client
      return OpenSSL::SSL::Context::Client.new unless key.verify_none || key.cacertfile
      OpenSSL::SSL::Context::Client.insecure.tap do |c|
        c.add_options(OpenSSL::SSL::Options.flags(
          ALL,
          NO_TLS_V1,
          NO_TLS_V1_1,
          NO_SESSION_RESUMPTION_ON_RENEGOTIATION,
          NO_RENEGOTIATION,
        ))
        if key.verify_none
          c.verify_mode = OpenSSL::SSL::VerifyMode::NONE
        else
          c.verify_mode = OpenSSL::SSL::VerifyMode::PEER
          c.default_verify_param = "ssl_server"
        end
      end
    end
  end
end

require "openssl"
require "./logger"
require "../stdlib/openssl_keylog"

lib LibSSL
  fun ssl_ctx_check_private_key = SSL_CTX_check_private_key(ctx : SSLContext) : LibC::Int
end

module LavinMQ
  module TLS
    Log = LavinMQ::Log.for "tls"

    def self.configure_common(ctx : OpenSSL::SSL::Context, config : Config, configure_keylog : Bool = true) : Nil
      case config.tls_min_version
      when "1.0"
        ctx.remove_options(OpenSSL::SSL::Options::NO_TLS_V1_2 |
                           OpenSSL::SSL::Options::NO_TLS_V1_1 |
                           OpenSSL::SSL::Options::NO_TLS_V1)
      when "1.1"
        ctx.remove_options(OpenSSL::SSL::Options::NO_TLS_V1_2 | OpenSSL::SSL::Options::NO_TLS_V1_1)
        ctx.add_options(OpenSSL::SSL::Options::NO_TLS_V1)
      when "1.2", ""
        ctx.remove_options(OpenSSL::SSL::Options::NO_TLS_V1_2)
        ctx.add_options(OpenSSL::SSL::Options::NO_TLS_V1_1 | OpenSSL::SSL::Options::NO_TLS_V1)
      when "1.3"
        ctx.add_options(OpenSSL::SSL::Options::NO_TLS_V1_2 |
                        OpenSSL::SSL::Options::NO_TLS_V1_1 |
                        OpenSSL::SSL::Options::NO_TLS_V1)
      else
        Log.warn { "Unrecognized config value for tls_min_version: '#{config.tls_min_version}'" }
      end
      ctx.ciphers = config.tls_ciphers unless config.tls_ciphers.empty?
      ctx.cipher_suites = config.tls_ciphersuites unless config.tls_ciphersuites.empty?
      if ctx.is_a?(OpenSSL::SSL::Context::Server)
        if config.tls_prefer_server_ciphers?
          ctx.add_options(OpenSSL::SSL::Options::CIPHER_SERVER_PREFERENCE)
        else
          ctx.remove_options(OpenSSL::SSL::Options::CIPHER_SERVER_PREFERENCE)
        end
      end
      {% if OpenSSL::SSL::Options.has_constant?(:ENABLE_KTLS) %}
        if config.tls_ktls?
          ctx.add_options(OpenSSL::SSL::Options::ENABLE_KTLS)
        else
          ctx.remove_options(OpenSSL::SSL::Options::ENABLE_KTLS)
        end
      {% end %}
      reload_ssl_keylog(ctx, config) if configure_keylog && ctx.is_a?(OpenSSL::SSL::Context::Server)
    end

    def self.check_private_key!(ctx : OpenSSL::SSL::Context) : Nil
      ret = LibSSL.ssl_ctx_check_private_key(ctx)
      raise OpenSSL::Error.new("SSL_CTX_check_private_key") unless ret == 1
    end

    def self.reload_ssl_keylog(ctx : OpenSSL::SSL::Context::Server, config : Config) : Nil
      keylog_file = config.tls_keylog_file
      keylog_file = ENV.fetch("SSLKEYLOGFILE", "") if keylog_file.empty?
      if keylog_file.empty?
        ctx.keylog_file = nil
      else
        ctx.keylog_file = keylog_file
        Log.info { "SSL keylog enabled, writing to #{keylog_file}" }
      end
    end
  end
end

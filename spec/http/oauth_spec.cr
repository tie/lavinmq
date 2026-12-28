require "../spec_helper"
require "../../src/lavinmq/http/oauth2/pkce"
require "../../src/lavinmq/http/oauth2/token_exchange"
require "../../src/lavinmq/auth/jwt/jwks_fetcher"

# Test-only fetcher that lets specs pre-seed the OIDC config and public keys
# without going over the network.
class SeedableJWKSFetcher < LavinMQ::Auth::JWT::JWKSFetcher
  def initialize(oidc : LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration,
                 keys : Hash(String, String) = {} of String => String)
    super(URI.parse("http://seedable.invalid"), 1.hour)
    @oidc_config = oidc
    @public_keys.update(keys, 1.hour) unless keys.empty?
  end

  # Keep specs hermetic: an on-demand fetch must fail, not go over the network.
  def fetch_jwks : JWKSResult
    raise "no network in specs"
  end
end

class OnDemandOIDCFetcher < LavinMQ::Auth::JWT::JWKSFetcher
  def initialize(@discovered_oidc : LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration)
    super(URI.parse(@discovered_oidc.issuer), 1.hour)
  end

  def fetch_oidc_config : LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration
    @oidc_config = @discovered_oidc
  end
end

class FakeBaseUser < LavinMQ::Auth::BaseUser
  getter name : String
  getter tags : Array(LavinMQ::Tag)
  getter permissions : Hash(String, LavinMQ::Auth::BaseUser::Permissions) = Hash(String, LavinMQ::Auth::BaseUser::Permissions).new

  def initialize(@name : String, @tags : Array(LavinMQ::Tag) = [LavinMQ::Tag::Administrator])
  end
end

# OAuthAuthenticator subclass that returns a hard-coded user so specs can drive
# the /oauth/callback success path without real JWT signing.
class StubOAuthAuthenticator < LavinMQ::Auth::OAuthAuthenticator
  def initialize(@user : LavinMQ::Auth::BaseUser, fetcher : LavinMQ::Auth::JWT::JWKSFetcher)
    super(LavinMQ::Auth::JWT::TokenVerifier.new(test_oauth_provider, fetcher))
  end

  def authenticate(context : LavinMQ::Auth::Context) : LavinMQ::Auth::BaseUser?
    @user
  end
end

def test_oauth_provider : LavinMQ::OAuthProviderConfig
  LavinMQ::OAuthProviderConfig.new(URI.parse("https://idp.example.com"))
end

def build_oauth_chain(oidc : LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration,
                      keys = {} of String => String) : LavinMQ::Auth::Chain
  fetcher = SeedableJWKSFetcher.new(oidc, keys)
  verifier = LavinMQ::Auth::JWT::TokenVerifier.new(test_oauth_provider, fetcher)
  oauth_auth = LavinMQ::Auth::OAuthAuthenticator.new(verifier)
  LavinMQ::Auth::Chain.new([oauth_auth] of LavinMQ::Auth::Authenticator)
end

def build_stub_oauth_chain(user : LavinMQ::Auth::BaseUser,
                           oidc : LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration) : LavinMQ::Auth::Chain
  fetcher = SeedableJWKSFetcher.new(oidc)
  oauth_auth = StubOAuthAuthenticator.new(user, fetcher)
  LavinMQ::Auth::Chain.new([oauth_auth] of LavinMQ::Auth::Authenticator)
end

def default_oidc : LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration
  LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
    issuer: "https://idp.example.com",
    jwks_uri: "https://idp.example.com/jwks",
    token_endpoint: "https://idp.example.com/token")
end

def start_stub_idp(&block : ::HTTP::Server::Context ->) : {::HTTP::Server, Socket::IPAddress}
  server = ::HTTP::Server.new(&block)
  addr = server.bind_tcp("127.0.0.1", 0)
  spawn { server.listen }
  Fiber.yield
  {server, addr}
end

lib TestOAuthLibCrypto
  fun pem_read_bio_privkey = PEM_read_bio_PrivateKey(bio : LibCrypto::Bio*, x : LibCrypto::EVP_PKEY*, cb : Void*, u : Void*) : LibCrypto::EVP_PKEY
  fun pem_write_bio_pubkey = PEM_write_bio_PUBKEY(bio : LibCrypto::Bio*, pkey : LibCrypto::EVP_PKEY) : Int32
  fun evp_digestsign_init = EVP_DigestSignInit(ctx : LibCrypto::EVP_MD_CTX, pctx : LibCrypto::EVP_PKEY_CTX*, type : LibCrypto::EVP_MD, e : Void*, pkey : LibCrypto::EVP_PKEY) : Int32
  fun evp_digestsign = EVP_DigestSign(ctx : LibCrypto::EVP_MD_CTX, sigret : UInt8*, siglen : LibC::SizeT*, tbs : UInt8*, tbslen : LibC::SizeT) : Int32
end

def test_oauth_load_keypair : {LibCrypto::EVP_PKEY, String}
  pem = File.read("spec/resources/server_key.pem")
  bio = LibCrypto.BIO_new(LibCrypto.bio_s_mem)
  LibCrypto.bio_write(bio, pem.to_unsafe, pem.bytesize)
  pkey = TestOAuthLibCrypto.pem_read_bio_privkey(bio, nil, nil, nil)
  LibCrypto.BIO_free(bio)
  raise "failed to load test private key" if pkey.null?

  pub_bio = LibCrypto.BIO_new(LibCrypto.bio_s_mem)
  TestOAuthLibCrypto.pem_write_bio_pubkey(pub_bio, pkey)
  buf = Bytes.new(4096)
  len = LibCrypto.bio_read(pub_bio, buf.to_unsafe, buf.size)
  LibCrypto.BIO_free(pub_bio)
  {pkey, String.new(buf[0, len])}
end

def test_oauth_sign_rs256(pkey : LibCrypto::EVP_PKEY, payload, kid : String = "k1") : String
  header = Base64.urlsafe_encode(%({"alg":"RS256","typ":"JWT","kid":"#{kid}"}), padding: false)
  body = Base64.urlsafe_encode(payload.to_json, padding: false)
  signing_input = "#{header}.#{body}"

  md_ctx = LibCrypto.evp_md_ctx_new
  begin
    TestOAuthLibCrypto.evp_digestsign_init(md_ctx, nil, LibCrypto.evp_sha256, nil, pkey).should eq 1
    siglen = LibC::SizeT.new(0)
    TestOAuthLibCrypto.evp_digestsign(md_ctx, Pointer(UInt8).null, pointerof(siglen), signing_input.to_unsafe, signing_input.bytesize).should eq 1
    sig = Bytes.new(siglen.to_i)
    TestOAuthLibCrypto.evp_digestsign(md_ctx, sig.to_unsafe, pointerof(siglen), signing_input.to_unsafe, signing_input.bytesize).should eq 1
    "#{signing_input}.#{Base64.urlsafe_encode(sig[0, siglen.to_i], padding: false)}"
  ensure
    LibCrypto.evp_md_ctx_free(md_ctx)
  end
end

describe "OAuth2" do
  describe "OAuthController when management UI SSO is not configured" do
    it "GET /oauth/authorize returns 503" do
      with_http_server(authenticator: build_oauth_chain(default_oidc)) do |http, _|
        response = ::HTTP::Client.get(http.test_uri("/oauth/authorize"), headers: ::HTTP::Headers.new)
        response.status_code.should eq 503
        response.body.should contain("OAuth not configured")
      end
    end

    it "GET /oauth/callback redirects to login" do
      with_http_server(authenticator: build_oauth_chain(default_oidc)) do |http, _|
        response = ::HTTP::Client.get(http.test_uri("/oauth/callback"), headers: ::HTTP::Headers.new)
        response.status_code.should eq 302
        response.headers["Location"].should contain("OAuth%20not%20configured")
      end
    end
  end

  describe "OAuthController /oauth/callback error handling" do
    it "redirects to login when oauth_state cookie is missing" do
      with_http_server(authenticator: build_oauth_chain(default_oidc)) do |http, _|
        LavinMQ::Config.instance.oauth_client_id = "test-client"
        LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
        LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

        response = ::HTTP::Client.get(
          http.test_uri("/oauth/callback?state=abc123&code=authcode"),
          headers: ::HTTP::Headers.new
        )
        response.status_code.should eq 302
        response.headers["Location"].should contain("Missing%20OAuth%20state")
      end
    end

    it "redirects to login on state mismatch" do
      with_http_server(authenticator: build_oauth_chain(default_oidc)) do |http, _|
        LavinMQ::Config.instance.oauth_client_id = "test-client"
        LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
        LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

        headers = ::HTTP::Headers{
          "Cookie" => "oauth_state=correct_state:verifier123",
        }
        response = ::HTTP::Client.get(
          http.test_uri("/oauth/callback?state=wrong_state&code=authcode"),
          headers: headers
        )
        response.status_code.should eq 302
        response.headers["Location"].should contain("State%20mismatch")
      end
    end

    it "redirects to login when code query parameter is missing" do
      with_http_server(authenticator: build_oauth_chain(default_oidc)) do |http, _|
        LavinMQ::Config.instance.oauth_client_id = "test-client"
        LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
        LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

        headers = ::HTTP::Headers{
          "Cookie" => "oauth_state=mystate:verifier123",
        }
        response = ::HTTP::Client.get(
          http.test_uri("/oauth/callback?state=mystate"),
          headers: headers
        )
        response.status_code.should eq 302
        response.headers["Location"].should contain("Missing%20authorization%20code")
      end
    end
  end

  describe "OAuthController JWT cookie" do
    it "rejects an invalid JWT in the oauth_token cookie with 401" do
      with_http_server(authenticator: build_oauth_chain(default_oidc)) do |http, _|
        headers = ::HTTP::Headers{
          "Cookie" => "oauth_token=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.fakepayload.fakesignature",
        }
        response = ::HTTP::Client.get(http.test_uri("/api/whoami"), headers: headers)
        response.status_code.should eq 401
      end
    end

    it "clears a stale oauth_token cookie on rejection" do
      keys = {"k1" => "not-a-real-pem"}
      with_http_server(authenticator: build_oauth_chain(default_oidc, keys)) do |http, _|
        headers = ::HTTP::Headers{
          "Cookie" => "oauth_token=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.fakepayload.fakesignature",
        }
        response = ::HTTP::Client.get(http.test_uri("/api/whoami"), headers: headers)
        set_cookies = response.headers.get?("Set-Cookie") || [] of String
        cleared = set_cookies.any? { |c| c.starts_with?("oauth_token=;") && c.downcase.includes?("max-age=0") }
        cleared.should be_true
      end
    end

    it "keeps session cookies when JWKS keys could not be fetched" do
      with_http_server(authenticator: build_oauth_chain(default_oidc)) do |http, _|
        headers = ::HTTP::Headers{
          "Cookie" => "oauth_token=eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.fakepayload.fakesignature",
        }
        response = ::HTTP::Client.get(http.test_uri("/api/whoami"), headers: headers)
        response.status_code.should eq 401
        set_cookies = response.headers.get?("Set-Cookie") || [] of String
        set_cookies.any?(&.starts_with?("oauth_token=;")).should be_false
        set_cookies.any?(&.starts_with?("m=;")).should be_false
      end
    end

    it "still allows basic auth when OAuth is wired" do
      chain = build_oauth_chain(default_oidc)
      with_http_server(authenticator: chain) do |http, s|
        chain.backends << LavinMQ::Auth::LocalAuthenticator.new(s.users)
        response = http.get("/api/whoami")
        response.status_code.should eq 200
      end
    end
  end

  describe "OAuth sessions using the management API" do
    it "can create a vhost" do
      chain = build_stub_oauth_chain(FakeBaseUser.new("alice@example.com"), default_oidc)
      with_http_server(authenticator: chain) do |http, _|
        headers = ::HTTP::Headers{"Cookie" => "oauth_token=anytoken"}
        response = ::HTTP::Client.put(http.test_uri("/api/vhosts/oauth-vhost"), headers: headers)
        response.status_code.should eq 201
      end
    end
  end

  describe "TokenResponse expires_in parsing" do
    it "parses expires_in as a JSON number" do
      resp = LavinMQ::HTTP::OAuth2::TokenExchange::TokenResponse.from_json(%({"access_token":"x","expires_in":3600}))
      resp.expires_in.should eq 3600
    end

    it "parses expires_in as a JSON string (Azure/Entra)" do
      resp = LavinMQ::HTTP::OAuth2::TokenExchange::TokenResponse.from_json(%({"access_token":"x","expires_in":"3600"}))
      resp.expires_in.should eq 3600
    end

    it "returns nil for an unparseable expires_in string" do
      resp = LavinMQ::HTTP::OAuth2::TokenExchange::TokenResponse.from_json(%({"access_token":"x","expires_in":"garbage"}))
      resp.expires_in.should be_nil
    end

    it "returns nil when expires_in is absent" do
      resp = LavinMQ::HTTP::OAuth2::TokenExchange::TokenResponse.from_json(%({"access_token":"x"}))
      resp.expires_in.should be_nil
    end

    it "returns nil when expires_in is null" do
      resp = LavinMQ::HTTP::OAuth2::TokenExchange::TokenResponse.from_json(%({"access_token":"x","expires_in":null}))
      resp.expires_in.should be_nil
    end

    it "still parses fields following an unexpected expires_in type" do
      resp = LavinMQ::HTTP::OAuth2::TokenExchange::TokenResponse.from_json(%({"access_token":"x","expires_in":true,"id_token":"tok"}))
      resp.expires_in.should be_nil
      resp.id_token.should eq "tok"
    end
  end

  describe "PKCE" do
    it "generates a verifier of at least 43 characters" do
      verifier, _ = LavinMQ::HTTP::OAuth2::PKCE.generate
      verifier.size.should be >= 43
    end

    it "generates a correct challenge (SHA256 of verifier, base64url-encoded)" do
      verifier, challenge = LavinMQ::HTTP::OAuth2::PKCE.generate
      expected = Base64.urlsafe_encode(
        OpenSSL::Digest.new("SHA256").update(verifier).final,
        padding: false
      )
      challenge.should eq expected
    end

    it "produces different verifiers on each call" do
      verifier1, _ = LavinMQ::HTTP::OAuth2::PKCE.generate
      verifier2, _ = LavinMQ::HTTP::OAuth2::PKCE.generate
      verifier1.should_not eq verifier2
    end
  end

  describe "OAuthController after a config reload" do
    it "follows oauth being added to and removed from auth_backends" do
      with_http_server do |http, s|
        enabled = -> {
          response = ::HTTP::Client.get(http.test_uri("/oauth/enabled"), headers: ::HTTP::Headers.new)
          JSON.parse(response.body)["enabled"].as_bool
        }
        config = LavinMQ::Config.instance
        config.oauth_client_id = "test-client"
        config.oauth_issuer_url = URI.parse("http://127.0.0.1:1")
        config.oauth_mgmt_base_url = URI.parse("https://localhost:15672")
        enabled.call.should be_false

        config.auth_backends = ["local", "oauth"]
        s.authenticator.reload(config)
        enabled.call.should be_true

        config.auth_backends = ["local"]
        s.authenticator.reload(config)
        enabled.call.should be_false
        response = ::HTTP::Client.get(http.test_uri("/oauth/authorize"), headers: ::HTTP::Headers.new)
        response.status_code.should eq 503
      end
    end
  end

  describe "OAuthController /oauth/enabled" do
    it "returns enabled=false when OAuth is not configured" do
      with_http_server(authenticator: build_oauth_chain(default_oidc)) do |http, _|
        response = ::HTTP::Client.get(http.test_uri("/oauth/enabled"), headers: ::HTTP::Headers.new)
        response.status_code.should eq 200
        JSON.parse(response.body)["enabled"].as_bool.should be_false
      end
    end

    it "returns enabled=true when OAuth is configured" do
      with_http_server(authenticator: build_oauth_chain(default_oidc)) do |http, _|
        LavinMQ::Config.instance.oauth_client_id = "test-client"
        LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
        LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

        response = ::HTTP::Client.get(http.test_uri("/oauth/enabled"), headers: ::HTTP::Headers.new)
        response.status_code.should eq 200
        JSON.parse(response.body)["enabled"].as_bool.should be_true
      end
    end
  end

  # Note: aud-claim-mismatch rejection is unit-tested in spec/token_verifier_spec.cr
  # (describe "#validate_audience"). At the /oauth/callback integration level we
  # cover the same user-facing outcome (redirect to /login with an error) via
  # the "token validation failure" test below, since the authenticator returns
  # nil for any validation failure.
  describe "OAuthController /oauth/callback integration" do
    it "redirects to login when token exchange returns non-2xx" do
      idp_server, idp_addr = start_stub_idp do |ctx|
        ctx.response.status_code = 500
        ctx.response.print %({"error":"internal"})
      end
      begin
        LavinMQ::Config.instance.oauth_client_id = "test-client"
        LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
        LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

        oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
          issuer: "https://idp.example.com",
          jwks_uri: "http://#{idp_addr}/jwks",
          token_endpoint: "http://#{idp_addr}/token")
        chain = build_oauth_chain(oidc)

        with_http_server(authenticator: chain) do |http, _|
          headers = ::HTTP::Headers{
            "Cookie" => "oauth_state=st8:ver1fier",
          }
          response = ::HTTP::Client.get(
            http.test_uri("/oauth/callback?state=st8&code=authcode"),
            headers: headers)
          response.status_code.should eq 302
          response.headers["Location"].should start_with("../login?error=")
        end
      ensure
        idp_server.close
      end
    end

    it "redirects to login with error when token validation fails" do
      idp_server, idp_addr = start_stub_idp do |ctx|
        ctx.response.content_type = "application/json"
        ctx.response.print %({"access_token":"not-a-valid-jwt","expires_in":3600})
      end
      begin
        LavinMQ::Config.instance.oauth_client_id = "test-client"
        LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
        LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

        oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
          issuer: "https://idp.example.com",
          jwks_uri: "http://#{idp_addr}/jwks",
          token_endpoint: "http://#{idp_addr}/token")
        chain = build_oauth_chain(oidc)

        with_http_server(authenticator: chain) do |http, _|
          headers = ::HTTP::Headers{
            "Cookie" => "oauth_state=st8:ver1fier",
          }
          response = ::HTTP::Client.get(
            http.test_uri("/oauth/callback?state=st8&code=authcode"),
            headers: headers)
          response.status_code.should eq 302
          response.headers["Location"].should contain("Token%20validation%20failed")
        end
      ensure
        idp_server.close
      end
    end
  end

  describe "OAuthController /oauth/callback success cookies" do
    it "sets oauth_token (HttpOnly, SameSite=Lax) and m identity cookie with Secure" do
      idp_server, idp_addr = start_stub_idp do |ctx|
        ctx.response.content_type = "application/json"
        ctx.response.print %({"access_token":"dummy","expires_in":3600})
      end
      begin
        LavinMQ::Config.instance.oauth_client_id = "test-client"
        LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
        LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

        oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
          issuer: "https://idp.example.com",
          jwks_uri: "http://#{idp_addr}/jwks",
          token_endpoint: "http://#{idp_addr}/token")
        chain = build_stub_oauth_chain(FakeBaseUser.new("alice@example.com"), oidc)

        with_http_server(authenticator: chain) do |http, _|
          headers = ::HTTP::Headers{
            "Cookie" => "oauth_state=st8:ver1fier",
          }
          response = ::HTTP::Client.get(
            http.test_uri("/oauth/callback?state=st8&code=authcode"),
            headers: headers)
          response.status_code.should eq 302
          response.headers["Location"].should eq("..")

          set_cookies = response.headers.get?("Set-Cookie") || [] of String
          token_cookie = set_cookies.find { |c| c.starts_with?("oauth_token=") && !c.starts_with?("oauth_token=;") }.should_not be_nil
          identity_cookie = set_cookies.find(&.starts_with?("m=|oauth:")).should_not be_nil

          token_lower = token_cookie.downcase
          token_lower.should contain("secure")
          token_lower.should contain("httponly")
          token_lower.should contain("samesite=lax")

          identity_lower = identity_cookie.downcase
          identity_lower.should contain("secure")
          identity_lower.should contain("samesite=lax")
          identity_lower.should_not contain("httponly")
          identity_cookie.should contain("YWxpY2VAZXhhbXBsZS5jb206")
        end
      ensure
        idp_server.close
      end
    end

    # Microsoft Entra ID / Azure AD return expires_in as a JSON string ("3600")
    # rather than a number. Login must still succeed and set cookies.
    it "succeeds when the IdP returns expires_in as a JSON string" do
      idp_server, idp_addr = start_stub_idp do |ctx|
        ctx.response.content_type = "application/json"
        ctx.response.print %({"access_token":"dummy","expires_in":"3600"})
      end
      begin
        LavinMQ::Config.instance.oauth_client_id = "test-client"
        LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
        LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

        oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
          issuer: "https://idp.example.com",
          jwks_uri: "http://#{idp_addr}/jwks",
          token_endpoint: "http://#{idp_addr}/token")
        chain = build_stub_oauth_chain(FakeBaseUser.new("alice@example.com"), oidc)

        with_http_server(authenticator: chain) do |http, _|
          headers = ::HTTP::Headers{
            "Cookie" => "oauth_state=st8:ver1fier",
          }
          response = ::HTTP::Client.get(
            http.test_uri("/oauth/callback?state=st8&code=authcode"),
            headers: headers)
          response.status_code.should eq 302
          response.headers["Location"].should eq("..")

          set_cookies = response.headers.get?("Set-Cookie") || [] of String
          token_cookie = set_cookies.find { |c| c.starts_with?("oauth_token=") && !c.starts_with?("oauth_token=;") }
          token_cookie.should_not be_nil
        end
      ensure
        idp_server.close
      end
    end

    it "scopes cookies to the path of oauth_mgmt_base_url" do
      idp_server, idp_addr = start_stub_idp do |ctx|
        ctx.response.content_type = "application/json"
        ctx.response.print %({"access_token":"dummy","expires_in":3600})
      end
      begin
        LavinMQ::Config.instance.oauth_client_id = "test-client"
        LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
        LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672/lavinmq")

        oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
          issuer: "https://idp.example.com",
          jwks_uri: "http://#{idp_addr}/jwks",
          token_endpoint: "http://#{idp_addr}/token")
        chain = build_stub_oauth_chain(FakeBaseUser.new("alice@example.com"), oidc)

        with_http_server(authenticator: chain) do |http, _|
          headers = ::HTTP::Headers{
            "Cookie" => "oauth_state=st8:ver1fier",
          }
          response = ::HTTP::Client.get(
            http.test_uri("/oauth/callback?state=st8&code=authcode"),
            headers: headers)

          set_cookies = response.headers.get?("Set-Cookie") || [] of String
          token_cookie = set_cookies.find { |c| c.starts_with?("oauth_token=") && !c.starts_with?("oauth_token=;") }.should_not be_nil
          identity_cookie = set_cookies.find(&.starts_with?("m=|oauth:")).should_not be_nil

          token_cookie.should contain("path=/lavinmq")
          identity_cookie.should contain("path=/lavinmq")
        end
      ensure
        idp_server.close
      end
    end
  end

  describe "OAuthController /oauth/authorize cookie flags" do
    it "fetches OIDC discovery on demand when the background refresh has not populated it yet" do
      LavinMQ::Config.instance.oauth_client_id = "test-client"
      LavinMQ::Config.instance.oauth_issuer_url = URI.parse("http://seedable.invalid")
      LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

      oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
        issuer: "http://seedable.invalid",
        jwks_uri: "https://idp.example.com/jwks",
        authorization_endpoint: "https://idp.example.com/authorize",
        token_endpoint: "https://idp.example.com/token")
      fetcher = OnDemandOIDCFetcher.new(oidc)
      verifier = LavinMQ::Auth::JWT::TokenVerifier.new(test_oauth_provider, fetcher)
      chain = LavinMQ::Auth::Chain.new([LavinMQ::Auth::OAuthAuthenticator.new(verifier)] of LavinMQ::Auth::Authenticator)

      with_http_server(authenticator: chain) do |http, _|
        response = ::HTTP::Client.get(http.test_uri("/oauth/authorize"), headers: ::HTTP::Headers.new)
        response.status_code.should eq 200
        JSON.parse(response.body)["authorize_url"].as_s.should start_with("https://idp.example.com/authorize?")
      end
    end

    it "sets oauth_state with Secure, HttpOnly, SameSite=Lax" do
      LavinMQ::Config.instance.oauth_client_id = "test-client"
      LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
      LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

      oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
        issuer: "https://idp.example.com",
        jwks_uri: "https://idp.example.com/jwks",
        authorization_endpoint: "https://idp.example.com/authorize",
        token_endpoint: "https://idp.example.com/token")
      chain = build_oauth_chain(oidc)

      with_http_server(authenticator: chain) do |http, _|
        response = ::HTTP::Client.get(http.test_uri("/oauth/authorize"), headers: ::HTTP::Headers.new)
        response.status_code.should eq 200
        set_cookies = response.headers.get?("Set-Cookie") || [] of String
        state_cookie = set_cookies.find(&.starts_with?("oauth_state=")).should_not be_nil
        state_cookie.downcase.should contain("secure")
        state_cookie.downcase.should contain("httponly")
        state_cookie.downcase.should contain("samesite=lax")
        # Path must be "/" so the state cookie is sent back on the callback even
        # when the UI is mounted under a reverse-proxy base path (a stripping
        # proxy means the server can't know the prefix; "/oauth" would not match
        # the public /<prefix>/oauth/callback path).
        state_cookie.downcase.should contain("path=/")
        state_cookie.downcase.should_not contain("path=/oauth")
      end
    end

    it "requests the default \"openid profile\" scope when oauth_mgmt_scopes is not configured" do
      LavinMQ::Config.instance.oauth_client_id = "test-client"
      LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
      LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

      oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
        issuer: "https://idp.example.com",
        jwks_uri: "https://idp.example.com/jwks",
        authorization_endpoint: "https://idp.example.com/authorize",
        token_endpoint: "https://idp.example.com/token")
      chain = build_oauth_chain(oidc)

      with_http_server(authenticator: chain) do |http, _|
        response = ::HTTP::Client.get(http.test_uri("/oauth/authorize"), headers: ::HTTP::Headers.new)
        response.status_code.should eq 200
        authorize_url = JSON.parse(response.body)["authorize_url"].as_s
        URI.parse(authorize_url).query_params["scope"].should eq "openid profile"
      end
    end

    it "requests the configured scope when oauth_mgmt_scopes is set" do
      LavinMQ::Config.instance.oauth_client_id = "test-client"
      LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
      LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")
      LavinMQ::Config.instance.oauth_mgmt_scopes = "openid email"

      oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
        issuer: "https://idp.example.com",
        jwks_uri: "https://idp.example.com/jwks",
        authorization_endpoint: "https://idp.example.com/authorize",
        token_endpoint: "https://idp.example.com/token")
      chain = build_oauth_chain(oidc)

      with_http_server(authenticator: chain) do |http, _|
        response = ::HTTP::Client.get(http.test_uri("/oauth/authorize"), headers: ::HTTP::Headers.new)
        response.status_code.should eq 200
        authorize_url = JSON.parse(response.body)["authorize_url"].as_s
        URI.parse(authorize_url).query_params["scope"].should eq "openid email"
      end
    ensure
      LavinMQ::Config.instance.oauth_mgmt_scopes = "openid profile"
    end

    it "includes the audience parameter when oauth_audience is configured" do
      LavinMQ::Config.instance.oauth_client_id = "test-client"
      LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
      LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")
      LavinMQ::Config.instance.oauth_audience = "lavinmq-api"

      oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
        issuer: "https://idp.example.com",
        jwks_uri: "https://idp.example.com/jwks",
        authorization_endpoint: "https://idp.example.com/authorize",
        token_endpoint: "https://idp.example.com/token")
      chain = build_oauth_chain(oidc)

      with_http_server(authenticator: chain) do |http, _|
        response = ::HTTP::Client.get(http.test_uri("/oauth/authorize"), headers: ::HTTP::Headers.new)
        response.status_code.should eq 200
        authorize_url = JSON.parse(response.body)["authorize_url"].as_s
        URI.parse(authorize_url).query_params["audience"].should eq "lavinmq-api"
      end
    ensure
      LavinMQ::Config.instance.oauth_audience = nil
    end

    it "omits the audience parameter when oauth_audience is not configured" do
      LavinMQ::Config.instance.oauth_client_id = "test-client"
      LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
      LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")
      LavinMQ::Config.instance.oauth_audience = nil

      oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
        issuer: "https://idp.example.com",
        jwks_uri: "https://idp.example.com/jwks",
        authorization_endpoint: "https://idp.example.com/authorize",
        token_endpoint: "https://idp.example.com/token")
      chain = build_oauth_chain(oidc)

      with_http_server(authenticator: chain) do |http, _|
        response = ::HTTP::Client.get(http.test_uri("/oauth/authorize"), headers: ::HTTP::Headers.new)
        response.status_code.should eq 200
        authorize_url = JSON.parse(response.body)["authorize_url"].as_s
        URI.parse(authorize_url).query_params.has_key?("audience").should be_false
      end
    end

    it "omits Secure when the management UI is served over http://localhost" do
      LavinMQ::Config.instance.oauth_client_id = "test-client"
      LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
      LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("http://localhost:15672")

      oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
        issuer: "https://idp.example.com",
        jwks_uri: "https://idp.example.com/jwks",
        authorization_endpoint: "https://idp.example.com/authorize",
        token_endpoint: "https://idp.example.com/token")
      chain = build_oauth_chain(oidc)

      with_http_server(authenticator: chain) do |http, _|
        response = ::HTTP::Client.get(http.test_uri("/oauth/authorize"), headers: ::HTTP::Headers.new)
        set_cookies = response.headers.get?("Set-Cookie") || [] of String
        state_cookie = set_cookies.find(&.starts_with?("oauth_state=")).should_not be_nil
        state_cookie.downcase.should_not contain("secure")
      end
    end
  end

  describe "OAuthController /oauth/logout" do
    it "clears the oauth cookies and redirects to login" do
      with_http_server(authenticator: build_oauth_chain(default_oidc)) do |http, _|
        response = ::HTTP::Client.get(http.test_uri("/oauth/logout"), headers: ::HTTP::Headers.new)
        response.status_code.should eq 302
        response.headers["Location"].should eq("../login")

        set_cookies = response.headers.get?("Set-Cookie") || [] of String
        token_cleared = set_cookies.any? { |c| c.starts_with?("oauth_token=;") && c.downcase.includes?("max-age=0") }
        identity_cleared = set_cookies.any? { |c| c.starts_with?("m=;") && c.downcase.includes?("max-age=0") }
        token_cleared.should be_true
        identity_cleared.should be_true
      end
    end
  end

  describe "OAuthController OIDC id_token fallback" do
    it "falls back to id_token when access_token is opaque, validates aud against client_id, and authenticates /api/whoami" do
      pkey, pub_pem = test_oauth_load_keypair
      exp = (Time.utc + 10.minutes).to_unix
      id_token = test_oauth_sign_rs256(pkey, {
        "iss"   => "https://idp.example.com",
        "sub"   => "oidc-user",
        "aud"   => "test-client",
        "nonce" => "n-123",
        "exp"   => exp,
        "scope" => "tag:administrator",
      })

      idp_server, idp_addr = start_stub_idp do |ctx|
        ctx.response.content_type = "application/json"
        ctx.response.print({access_token: "opaque-token", id_token: id_token, expires_in: 3600}.to_json)
      end
      begin
        LavinMQ::Config.instance.oauth_client_id = "test-client"
        LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
        LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")
        LavinMQ::Config.instance.oauth_audience = "lavinmq-api" # distinct from client_id!

        provider = LavinMQ::OAuthProviderConfig.new(
          URI.parse("https://idp.example.com"),
          audience: "lavinmq-api",
          verify_aud: true
        )
        oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
          issuer: "https://idp.example.com",
          jwks_uri: "http://#{idp_addr}/jwks",
          token_endpoint: "http://#{idp_addr}/token")
        fetcher = SeedableJWKSFetcher.new(oidc, {"k1" => pub_pem})
        verifier = LavinMQ::Auth::JWT::TokenVerifier.new(provider, fetcher)
        chain = LavinMQ::Auth::Chain.new([LavinMQ::Auth::OAuthAuthenticator.new(verifier)] of LavinMQ::Auth::Authenticator)

        with_http_server(authenticator: chain) do |http, _|
          headers = ::HTTP::Headers{"Cookie" => "oauth_state=st1:ver1:n-123"}
          resp = ::HTTP::Client.get(http.test_uri("/oauth/callback?state=st1&code=code1"), headers: headers)
          resp.status_code.should eq 302
          resp.headers["Location"].should eq ".."

          cookies = resp.headers.get?("Set-Cookie") || [] of String
          tok_cookie = cookies.find(&.starts_with?("oauth_token=#{id_token};")).should_not be_nil
          tok_cookie.downcase.should match(/max-age=(59\d|600)/)

          # Subsequent API request authenticates with the id_token cookie even when oauth_audience != client_id
          api_resp = ::HTTP::Client.get(http.test_uri("/api/whoami"),
            headers: ::HTTP::Headers{"Cookie" => "oauth_token=#{id_token}"})
          api_resp.status_code.should eq 200
          JSON.parse(api_resp.body)["name"].as_s.should eq "oidc-user"
        end
      ensure
        LavinMQ::Config.instance.oauth_audience = nil
        idp_server.close
        LibCrypto.evp_pkey_free(pkey)
      end
    end

    it "falls back to id_token when JWT access_token has no management tags, and prefers access_token when it has tags" do
      pkey, pub_pem = test_oauth_load_keypair
      exp = (Time.utc + 10.minutes).to_unix
      tagless_access = test_oauth_sign_rs256(pkey, {
        "iss" => "https://idp.example.com",
        "sub" => "access-user",
        "aud" => "lavinmq",
        "exp" => exp,
      })
      tagged_access = test_oauth_sign_rs256(pkey, {
        "iss"   => "https://idp.example.com",
        "sub"   => "access-admin",
        "aud"   => "lavinmq",
        "exp"   => exp,
        "scope" => "tag:administrator",
      })
      id_token = test_oauth_sign_rs256(pkey, {
        "iss"   => "https://idp.example.com",
        "sub"   => "id-admin",
        "aud"   => ["test-client", "extra-aud"],
        "azp"   => "test-client",
        "nonce" => "n-multi",
        "exp"   => exp,
        "scope" => "tag:administrator",
      })

      mode = "tagless"
      idp_server, idp_addr = start_stub_idp do |ctx|
        ctx.response.content_type = "application/json"
        at = mode == "tagless" ? tagless_access : tagged_access
        ctx.response.print({access_token: at, id_token: id_token, expires_in: 600}.to_json)
      end
      begin
        LavinMQ::Config.instance.oauth_client_id = "test-client"
        LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
        LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

        provider = LavinMQ::OAuthProviderConfig.new(
          URI.parse("https://idp.example.com"),
          audience: "lavinmq",
          verify_aud: true
        )
        oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
          issuer: "https://idp.example.com",
          jwks_uri: "http://#{idp_addr}/jwks",
          token_endpoint: "http://#{idp_addr}/token")
        fetcher = SeedableJWKSFetcher.new(oidc, {"k1" => pub_pem})
        verifier = LavinMQ::Auth::JWT::TokenVerifier.new(provider, fetcher)
        chain = LavinMQ::Auth::Chain.new([LavinMQ::Auth::OAuthAuthenticator.new(verifier)] of LavinMQ::Auth::Authenticator)

        with_http_server(authenticator: chain) do |http, _|
          # Tagless access_token -> falls back to multi-aud id_token with matching azp
          resp = ::HTTP::Client.get(http.test_uri("/oauth/callback?state=s1&code=c1"),
            headers: ::HTTP::Headers{"Cookie" => "oauth_state=s1:v1:n-multi"})
          resp.status_code.should eq 302
          resp.headers["Location"].should eq ".."
          cookies = resp.headers.get?("Set-Cookie") || [] of String
          cookies.any?(&.starts_with?("oauth_token=#{id_token};")).should be_true

          # Tagged access_token -> uses access_token directly
          mode = "tagged"
          resp2 = ::HTTP::Client.get(http.test_uri("/oauth/callback?state=s2&code=c2"),
            headers: ::HTTP::Headers{"Cookie" => "oauth_state=s2:v2:n-multi"})
          resp2.status_code.should eq 302
          resp2.headers["Location"].should eq ".."
          cookies2 = resp2.headers.get?("Set-Cookie") || [] of String
          cookies2.any?(&.starts_with?("oauth_token=#{tagged_access};")).should be_true
        end
      ensure
        idp_server.close
        LibCrypto.evp_pkey_free(pkey)
      end
    end

    it "rejects id_token with nonce mismatch, missing azp on multi-aud, or empty id_token" do
      pkey, pub_pem = test_oauth_load_keypair
      exp = (Time.utc + 10.minutes).to_unix
      bad_nonce_token = test_oauth_sign_rs256(pkey, {
        "iss"   => "https://idp.example.com",
        "sub"   => "oidc-user",
        "aud"   => "test-client",
        "nonce" => "wrong-nonce",
        "exp"   => exp,
        "scope" => "tag:administrator",
      })
      missing_azp_token = test_oauth_sign_rs256(pkey, {
        "iss"   => "https://idp.example.com",
        "sub"   => "oidc-user",
        "aud"   => ["test-client", "other-client"],
        "nonce" => "expected-nonce",
        "exp"   => exp,
        "scope" => "tag:administrator",
      })

      returned_id_token = bad_nonce_token
      idp_server, idp_addr = start_stub_idp do |ctx|
        ctx.response.content_type = "application/json"
        ctx.response.print({access_token: "opaque", id_token: returned_id_token, expires_in: 600}.to_json)
      end
      begin
        LavinMQ::Config.instance.oauth_client_id = "test-client"
        LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
        LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

        oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
          issuer: "https://idp.example.com",
          jwks_uri: "http://#{idp_addr}/jwks",
          token_endpoint: "http://#{idp_addr}/token")
        chain = build_oauth_chain(oidc, {"k1" => pub_pem})

        with_http_server(authenticator: chain) do |http, _|
          headers = ::HTTP::Headers{"Cookie" => "oauth_state=st1:ver1:expected-nonce"}

          # Nonce mismatch rejected
          r1 = ::HTTP::Client.get(http.test_uri("/oauth/callback?state=st1&code=c1"), headers: headers)
          r1.status_code.should eq 302
          r1.headers["Location"].should contain("Token%20validation%20failed")

          # Missing azp with multi-aud rejected
          returned_id_token = missing_azp_token
          r2 = ::HTTP::Client.get(http.test_uri("/oauth/callback?state=st1&code=c2"), headers: headers)
          r2.status_code.should eq 302
          r2.headers["Location"].should contain("Token%20validation%20failed")

          # Empty id_token rejected
          returned_id_token = ""
          r3 = ::HTTP::Client.get(http.test_uri("/oauth/callback?state=st1&code=c3"), headers: headers)
          r3.status_code.should eq 302
          r3.headers["Location"].should contain("Token%20validation%20failed")
        end
      ensure
        idp_server.close
        LibCrypto.evp_pkey_free(pkey)
      end
    end

    it "clamps short positive id_token lifetime to at least Max-Age=1 instead of deleting the cookie" do
      RoughTime.paused do |t|
        pkey, pub_pem = test_oauth_load_keypair
        exp = RoughTime.utc.to_unix + 2
        t.travel((Time.unix(exp) - RoughTime.utc) - 500.milliseconds)
        short_id_token = test_oauth_sign_rs256(pkey, {
          "iss"   => "https://idp.example.com",
          "sub"   => "short-user",
          "aud"   => "test-client",
          "nonce" => "n-short",
          "exp"   => exp,
          "scope" => "tag:administrator",
        })
        idp_server, idp_addr = start_stub_idp do |ctx|
          ctx.response.content_type = "application/json"
          ctx.response.print({access_token: "opaque", id_token: short_id_token, expires_in: 3600}.to_json)
        end
        begin
          LavinMQ::Config.instance.oauth_client_id = "test-client"
          LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
          LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

          oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
            issuer: "https://idp.example.com",
            jwks_uri: "http://#{idp_addr}/jwks",
            token_endpoint: "http://#{idp_addr}/token")
          chain = build_oauth_chain(oidc, {"k1" => pub_pem})

          with_http_server(authenticator: chain) do |http, _|
            resp = ::HTTP::Client.get(http.test_uri("/oauth/callback?state=s1&code=c1"),
              headers: ::HTTP::Headers{"Cookie" => "oauth_state=s1:v1:n-short"})
            resp.status_code.should eq 302
            resp.headers["Location"].should eq ".."
            cookies = resp.headers.get?("Set-Cookie") || [] of String
            tok_cookie = cookies.find { |c| c.starts_with?("oauth_token=#{short_id_token};") }.should_not be_nil
            tok_cookie.downcase.should_not contain("max-age=0")
            tok_cookie.downcase.should contain("max-age=1")
          end
        ensure
          idp_server.close
          LibCrypto.evp_pkey_free(pkey)
        end
      end
    end

    it "rejects id_token fallback when oauth_state cookie omits nonce (2-part cookie)" do
      pkey, pub_pem = test_oauth_load_keypair
      id_token = test_oauth_sign_rs256(pkey, {
        "iss"   => "https://idp.example.com",
        "sub"   => "alice",
        "aud"   => "test-client",
        "nonce" => "any-nonce",
        "exp"   => (Time.utc + 10.minutes).to_unix,
        "scope" => "tag:administrator",
      })
      idp_server, idp_addr = start_stub_idp do |ctx|
        ctx.response.content_type = "application/json"
        ctx.response.print({access_token: "opaque", id_token: id_token, expires_in: 3600}.to_json)
      end
      begin
        LavinMQ::Config.instance.oauth_client_id = "test-client"
        LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
        LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

        provider = LavinMQ::OAuthProviderConfig.new(URI.parse("https://idp.example.com"), audience: "lavinmq", verify_aud: true)
        oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
          issuer: "https://idp.example.com",
          jwks_uri: "http://#{idp_addr}/jwks",
          token_endpoint: "http://#{idp_addr}/token")
        fetcher = SeedableJWKSFetcher.new(oidc, {"k1" => pub_pem})
        verifier = LavinMQ::Auth::JWT::TokenVerifier.new(provider, fetcher)
        chain = LavinMQ::Auth::Chain.new([LavinMQ::Auth::OAuthAuthenticator.new(verifier)] of LavinMQ::Auth::Authenticator)

        with_http_server(authenticator: chain) do |http, _|
          resp = ::HTTP::Client.get(http.test_uri("/oauth/callback?state=s1&code=c1"),
            headers: ::HTTP::Headers{"Cookie" => "oauth_state=s1:v1"})
          resp.status_code.should eq 302
          resp.headers["Location"].should contain("error=Token")
        end
      ensure
        idp_server.close
        LibCrypto.evp_pkey_free(pkey)
      end
    end

    it "rejects single-audience id_token whose azp does not match client_id" do
      pkey, pub_pem = test_oauth_load_keypair
      id_token = test_oauth_sign_rs256(pkey, {
        "iss"   => "https://idp.example.com",
        "sub"   => "alice",
        "aud"   => "test-client",
        "azp"   => "other-client",
        "nonce" => "n-azp",
        "exp"   => (Time.utc + 10.minutes).to_unix,
        "scope" => "tag:administrator",
      })
      idp_server, idp_addr = start_stub_idp do |ctx|
        ctx.response.content_type = "application/json"
        ctx.response.print({access_token: "opaque", id_token: id_token, expires_in: 3600}.to_json)
      end
      begin
        LavinMQ::Config.instance.oauth_client_id = "test-client"
        LavinMQ::Config.instance.oauth_issuer_url = URI.parse("https://idp.example.com")
        LavinMQ::Config.instance.oauth_mgmt_base_url = URI.parse("https://localhost:15672")

        provider = LavinMQ::OAuthProviderConfig.new(URI.parse("https://idp.example.com"), audience: "lavinmq", verify_aud: true)
        oidc = LavinMQ::Auth::JWT::JWKSFetcher::OIDCConfiguration.new(
          issuer: "https://idp.example.com",
          jwks_uri: "http://#{idp_addr}/jwks",
          token_endpoint: "http://#{idp_addr}/token")
        fetcher = SeedableJWKSFetcher.new(oidc, {"k1" => pub_pem})
        verifier = LavinMQ::Auth::JWT::TokenVerifier.new(provider, fetcher)
        chain = LavinMQ::Auth::Chain.new([LavinMQ::Auth::OAuthAuthenticator.new(verifier)] of LavinMQ::Auth::Authenticator)

        with_http_server(authenticator: chain) do |http, _|
          resp = ::HTTP::Client.get(http.test_uri("/oauth/callback?state=s1&code=c1"),
            headers: ::HTTP::Headers{"Cookie" => "oauth_state=s1:v1:n-azp"})
          resp.status_code.should eq 302
          resp.headers["Location"].should contain("error=Token")
        end
      ensure
        idp_server.close
        LibCrypto.evp_pkey_free(pkey)
      end
    end
  end
end

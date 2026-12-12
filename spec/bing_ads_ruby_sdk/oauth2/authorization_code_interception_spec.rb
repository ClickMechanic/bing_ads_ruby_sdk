# frozen_string_literal: true

require "base64"
require "fileutils"
require "json"
require "net/http"
require "openssl"
require "rake"
require "securerandom"
require "stringio"
require "uri"

# Stand-in for the Microsoft identity platform token endpoint used by the
# native-client redirect this library hard-codes.
#
# Rules implemented here are the ones that decide this attack:
# - Public native clients redeem an authorization code with client id,
#   code, and redirect URI. A client secret is not required and is not
#   proof of possession (Microsoft identity platform v2 auth code flow;
#   Microsoft Advertising "Get access and refresh tokens").
# - code_verifier is required only when the authorization request sent a
#   code_challenge (same docs). Verification is RFC 7636 section 4.6:
#   S256 is BASE64URL-ENCODE(SHA256(ASCII(code_verifier))) without
#   padding; plain is string equality. An omitted method means plain.
#   A mismatch is invalid_grant and does not issue tokens.
# - A refresh token is issued when the authorization request included
#   offline_access (Microsoft identity platform successful token response).
# - The default response_mode for response_type=code, with no id_token,
#   puts the code in the query string (Microsoft identity platform hybrid
#   flow section: default is query for an authorization code alone).
module AuthorizationCodeInterceptionHarness
  module LiveTokenEndpoint
    def connect
      if AuthorizationCodeInterceptionHarness.token_endpoint?(self)
        raise "refusing a live connection to the configured token endpoint"
      end
      super
    end

    def start
      unless AuthorizationCodeInterceptionHarness.token_endpoint?(self)
        return super
      end

      raise IOError, "HTTP session already opened" if started?
      @started = true
      return self unless block_given?

      begin
        yield self
      ensure
        @started = false
      end
    end

    def request(req, body = nil, &block)
      unless AuthorizationCodeInterceptionHarness.token_request?(self, req)
        return super
      end

      form = body || req.body
      status, payload = AuthorizationCodeInterceptionHarness.server.redeem(form)
      response_class = (status == 200) ? Net::HTTPOK : Net::HTTPBadRequest
      reason = (status == 200) ? "OK" : "Bad Request"
      response = response_class.new("1.1", status.to_s, reason)
      response["content-type"] = "application/json"
      response.body = JSON.generate(payload)
      response.instance_variable_set(:@read, true)
      yield response if block
      response
    end
  end

  class << self
    attr_accessor :server

    def token_uri
      URI(BingAdsRubySdk::OAuth2::AuthorizationHandler::TOKEN_URI)
    end

    def token_endpoint?(http)
      http.address.to_s.casecmp?(token_uri.host) && http.port == token_uri.port
    end

    def token_request?(http, req)
      token_endpoint?(http) && req.path.to_s.split("?").first == token_uri.path
    end
  end

  class AuthorizationServer
    def initialize
      @grants = {}
    end

    def consent_redirect(authorize_url)
      params = query_pairs(authorize_url)
      code = SecureRandom.hex(16)
      @grants[code] = {
        client_id: params["client_id"],
        redirect_uri: params["redirect_uri"],
        scope: params["scope"].to_s,
        code_challenge: params["code_challenge"],
        code_challenge_method: params["code_challenge_method"]
      }
      "#{BingAdsRubySdk::OAuth2::AuthorizationHandler::REDIRECT_URI}?#{URI.encode_www_form(code: code)}"
    end

    # What an observer can do with the two URLs that pass through the browser.
    # The verifier is recoverable only when the authorize URL itself carries
    # it, which is the plain challenge method. S256 does not put it there.
    def redeem_observed(authorize_url, redirect_url)
      authorize = query_pairs(authorize_url)
      redirect = query_pairs(redirect_url)
      form = {
        "client_id" => authorize["client_id"],
        "code" => redirect["code"],
        "redirect_uri" => authorize["redirect_uri"],
        "grant_type" => "authorization_code"
      }
      form["scope"] = authorize["scope"] if authorize["scope"]
      method = authorize["code_challenge_method"]
      if authorize["code_challenge"] && method != "S256"
        form["code_verifier"] = authorize["code_challenge"]
      end
      post_form(form)
    end

    def redeem(form_body)
      params = URI.decode_www_form(form_body.to_s).to_h
      grant = @grants[params["code"]]
      unless grant &&
          params["grant_type"] == "authorization_code" &&
          params["client_id"] == grant[:client_id] &&
          same_redirect?(params["redirect_uri"], grant[:redirect_uri]) &&
          proof_satisfies?(params["code_verifier"], grant)
        return [400, {"error" => "invalid_grant"}]
      end

      @grants.delete(params["code"])
      body = {
        "access_token" => "issued-access-token-#{SecureRandom.hex(8)}",
        "token_type" => "Bearer",
        "expires_in" => 3600,
        "scope" => grant[:scope]
      }
      if grant[:scope].split.include?("offline_access")
        body["refresh_token"] = "issued-refresh-token-#{SecureRandom.hex(8)}"
      end
      [200, body]
    end

    private

    def proof_satisfies?(verifier, grant)
      challenge = grant[:code_challenge]
      return true if challenge.nil? || challenge.empty?

      return false if verifier.nil? || verifier.empty?

      method = grant[:code_challenge_method]
      method = "plain" if method.nil? || method.empty?
      case method
      when "S256"
        digest = OpenSSL::Digest::SHA256.digest(verifier)
        Base64.urlsafe_encode64(digest, padding: false) == challenge
      when "plain"
        verifier == challenge
      else
        false
      end
    end

    def same_redirect?(actual, expected)
      return false if actual.nil? || expected.nil?

      left = URI.parse(actual.to_s)
      right = URI.parse(expected.to_s)
      left.scheme == right.scheme &&
        left.host&.casecmp(right.host.to_s)&.zero? &&
        left.path == right.path &&
        left.port == right.port
    end

    def post_form(form)
      uri = AuthorizationCodeInterceptionHarness.token_uri
      response = Net::HTTP.post(uri, URI.encode_www_form(form))
      JSON.parse(response.body)
    end

    def query_pairs(url)
      URI.decode_www_form(URI(url).query.to_s).to_h
    end
  end
end

Net::HTTP.prepend(AuthorizationCodeInterceptionHarness::LiveTokenEndpoint)

RSpec.describe "advertising authorization code grant" do
  before do
    AuthorizationCodeInterceptionHarness.server = AuthorizationCodeInterceptionHarness::AuthorizationServer.new
  end

  let(:server) { AuthorizationCodeInterceptionHarness.server }

  def with_token_store
    filename = "oauth-pkce-spec-#{SecureRandom.hex(4)}.json"
    store = BingAdsRubySdk::OAuth2::FsStore.new(filename)
    yield store, filename
  ensure
    FileUtils.rm_f(filename) if filename
    FileUtils.rm_f("./#{filename}") if filename
  end

  def handler_for(store, client_secret: nil)
    BingAdsRubySdk::OAuth2::AuthorizationHandler.new(
      developer_token: "developer-token-placeholder",
      client_id: "client-id-placeholder",
      client_secret: client_secret,
      store: store
    )
  end

  def expect_observer_gets_nothing(tokens)
    expect(tokens["refresh_token"]).to be_nil
    expect(tokens["access_token"]).to be_nil
  end

  def expect_operator_stored_offline_token(store)
    saved = store.read
    expect(saved).to be_a(Hash)
    expect(saved["refresh_token"]).to be_a(String)
    expect(saved["refresh_token"]).not_to be_empty
    expect(saved["access_token"]).to be_a(String)
    expect(saved["access_token"]).not_to be_empty
  end

  def complete_handler_sign_in(client_secret: nil)
    operator_error = nil
    observed = nil
    with_token_store do |store, _filename|
      handler = handler_for(store, client_secret: client_secret)
      authorize_url = handler.code_url
      redirect_url = server.consent_redirect(authorize_url)
      observed = server.redeem_observed(authorize_url, redirect_url)
      begin
        handler.fetch_from_url(redirect_url)
      rescue Signet::AuthorizationError => e
        operator_error = e
      end
      expect_observer_gets_nothing(observed)
      expect(operator_error).to be_nil
      expect_operator_stored_offline_token(store)
    end
  end

  describe "AuthorizationHandler" do
    it "keeps a refresh token from an observer of the sign-in and redirect URLs" do
      complete_handler_sign_in(client_secret: nil)
    end

    it "keeps that token from the observer when a client secret is also configured" do
      complete_handler_sign_in(client_secret: "client-secret-placeholder")
    end
  end

  describe "bing_token:get" do
    before(:all) do
      load File.expand_path("../../../lib/bing_ads_ruby_sdk/tasks/bing_ads_ruby_sdk.rake", __dir__)
    end

    def run_rake_sign_in(client_secret:)
      previous_secret = ENV["BING_CLIENT_SECRET"]
      previous_stdout = $stdout
      previous_stdin = $stdin
      ENV.delete("BING_CLIENT_SECRET")
      operator_error = nil
      observed = nil
      with_token_store do |store, filename|
        output = StringIO.new
        $stdout = output
        prompt = Object.new
        prompt.define_singleton_method(:gets) do
          authorize_url = output.string[/https:\/\/\S+/]
          redirect_url = AuthorizationCodeInterceptionHarness.server.consent_redirect(authorize_url)
          observed = AuthorizationCodeInterceptionHarness.server.redeem_observed(authorize_url, redirect_url)
          "#{redirect_url}\n"
        end
        $stdin = prompt
        task = Rake::Task["bing_token:get"]
        task.reenable
        args = [filename, "developer-token-placeholder", "client-id-placeholder"]
        args << client_secret unless client_secret.nil?
        begin
          task.invoke(*args)
        rescue Signet::AuthorizationError => e
          operator_error = e
        end
        expect_observer_gets_nothing(observed)
        expect(operator_error).to be_nil
        expect_operator_stored_offline_token(store)
      end
    ensure
      $stdout = previous_stdout
      $stdin = previous_stdin
      if previous_secret
        ENV["BING_CLIENT_SECRET"] = previous_secret
      else
        ENV.delete("BING_CLIENT_SECRET")
      end
    end

    it "keeps a refresh token from an observer during the documented token setup" do
      run_rake_sign_in(client_secret: nil)
    end

    it "keeps that token from the observer when the rake task is given a client secret" do
      run_rake_sign_in(client_secret: "client-secret-placeholder")
    end
  end
end

require "digest"
require "securerandom"
require "uri"
require "signet/oauth_2/client"
require "bing_ads_ruby_sdk/oauth2/fs_store"

module BingAdsRubySdk
  module OAuth2
    # Adds some useful methods to Signet::OAuth2::Client
    class AuthorizationHandler
      SCOPE = "https://ads.microsoft.com/msads.manage"
      AUTHORIZE_URI = "https://login.microsoftonline.com/common/oauth2/v2.0/authorize"
      TOKEN_URI = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
      REDIRECT_URI = "https://login.microsoftonline.com/common/oauth2/nativeclient"

      # @param developer_token
      # @param client_id
      # @param store [Store]
      def initialize(developer_token:, client_id:, store:, client_secret: nil)
        @client = Signet::OAuth2::Client.new(
          client_params(developer_token, client_id, client_secret)
        )
        @store = store
      end

      # The url carries a PKCE (S256) challenge for a verifier kept on this
      # handler, so the code it yields can only be redeemed by this handler.
      # @return [String] unless client.client_id url is nil interpolated url.
      # @return [nil] if client.client_id is nil.
      def code_url
        return nil if client.client_id.nil?
        query = URI.encode_www_form(
          client_id: client.client_id,
          scope: "offline_access #{SCOPE}",
          response_type: "code",
          redirect_uri: REDIRECT_URI,
          code_challenge: code_challenge,
          code_challenge_method: "S256"
        )
        "#{AUTHORIZE_URI}?#{query}"
      end

      # Once you have completed the oauth process in your browser using the code_url
      # copy the url your browser has been redirected to and use it as argument here
      def fetch_from_url(url)
        codes = extract_codes(url)

        return false if codes.none?
        fetch_from_code(codes.last)
      end

      # Get or fetch an access token.
      # @return [String] The access token.
      def fetch_or_refresh
        refresh_from_store
        fetch_and_write if client.expired?
        client.access_token
      end

      private

      attr_reader :client, :store

      # Refresh existing authorization token
      # @return [Signet::OAuth2::Client] if everything went well.
      # raises error if the token can't be read from the store.
      def refresh_from_store
        ext_token = store.read
        raise "Cannot refresh token : Unable to read store data" if !ext_token&.is_a?(Hash) || ext_token.empty?
        client.update_token!(ext_token)
      end

      # Request the Api to exchange the code for the access token.
      # Save the access token through the store.
      # @param [String] code authorization code from bing's ads.
      # @return [#store.write] store's write output.
      def fetch_from_code(code)
        raise "Cannot fetch token : call code_url on this handler before redeeming a code" unless @code_verifier
        client.code = code
        fetch_and_write(additional_parameters: {code_verifier: @code_verifier})
      end

      def fetch_and_write(options = {})
        client.fetch_access_token!(options.merge(scope: SCOPE))
        store.write(token_data)
      end

      def code_verifier
        @code_verifier ||= SecureRandom.urlsafe_base64(64)
      end

      def code_challenge
        [Digest::SHA256.digest(code_verifier)].pack("m0").tr("+/", "-_").delete("=")
      end

      def extract_codes(url)
        url = URI.parse(url)
        query_params = URI.decode_www_form(url.query)
        query_params.find { |arg| arg.first.casecmp("CODE").zero? }
      end

      def client_params(developer_token, client_id, client_secret)
        {
          authorization_uri: AUTHORIZE_URI,
          token_credential_uri: TOKEN_URI,
          redirect_uri: REDIRECT_URI,
          developer_token: developer_token,
          client_id: client_id
        }.tap do |hash|
          hash[:client_secret] = client_secret if client_secret
        end
      end

      def token_data
        {
          access_token: client.access_token,
          refresh_token: client.refresh_token,
          issued_at: client.issued_at,
          expires_in: client.expires_in
        }
      end
    end
  end
end

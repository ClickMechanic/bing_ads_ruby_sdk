# frozen_string_literal: true

require "fiber"

module BingAdsRubySdk
  # Contains the SOAP Request header informations
  class Header
    NO_CUSTOMER = {}.freeze

    # @param developer_token
    # @param client_id
    # @param store instance of a store
    def initialize(developer_token:, client_id:, store:, client_secret: nil)
      @developer_token = developer_token
      @client_id = client_id
      @client_secret = client_secret
      @oauth_store = store
      # The selected customer is kept per fiber (and so per thread) so callers
      # sharing one client can never send requests for each other's account.
      @customers = {}.compare_by_identity
      @customers_lock = Mutex.new
    end

    # @return [Hash] Authorization and identification data that will be added to the SOAP header
    def content
      selected = customer
      {
        "AuthenticationToken" => auth_handler.fetch_or_refresh,
        "DeveloperToken" => developer_token,
        "CustomerId" => selected[:customer_id],
        "CustomerAccountId" => selected[:account_id]
      }.tap do |hash|
        hash["ClientSecret"] = client_secret if client_secret
      end
    end

    # Selects the customer and account for requests made from the calling fiber/thread.
    def set_customer(account_id:, customer_id:)
      selected = {account_id: account_id, customer_id: customer_id}.freeze
      @customers_lock.synchronize do
        @customers.delete_if { |owner, _| !owner.alive? }
        @customers[Fiber.current] = selected
      end
      self
    end

    private

    attr_reader :oauth_store, :developer_token, :client_id, :client_secret

    def customer
      @customers_lock.synchronize { @customers.fetch(Fiber.current, NO_CUSTOMER) }
    end

    def auth_handler
      @auth_handler ||= ::BingAdsRubySdk::OAuth2::AuthorizationHandler.new(
        developer_token: developer_token,
        client_id: client_id,
        store: oauth_store,
        client_secret: client_secret
      )
    end
  end
end

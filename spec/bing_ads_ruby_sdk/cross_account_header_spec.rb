# frozen_string_literal: true

# Each Microsoft Advertising call must be sent for the customer and account the
# caller selected, even when another caller selects a different account on the
# same shared client before that request's XML is finished.
class CrossAccountTokenStore
  def initialize
    @record = {
      "access_token" => "placeholder-access-token",
      "refresh_token" => "placeholder-refresh-token",
      "issued_at" => Time.now.to_i,
      "expires_in" => 3600
    }
    @account_still_mutable = Queue.new
  end

  def read
    if Thread.current[:pause_before_account_is_copied]
      @account_still_mutable << true
      sleep 0.5
    end
    @record
  end

  def write(data)
    @record = data
    self
  end

  def wait_until_account_can_still_change
    @account_still_mutable.pop
  end
end

EMPTY_SOAP_RESPONSE = <<~XML
  <?xml version="1.0"?>
  <soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
    <soap:Body><Response/></soap:Body>
  </soap:Envelope>
XML

RSpec.describe "shared advertising client account selection" do
  let(:selected_accounts) do
    {
      first: {customer_id: 111_001, account_id: 222_001},
      second: {customer_id: 333_002, account_id: 444_002}
    }
  end

  let(:oauth_store) { CrossAccountTokenStore.new }
  let(:api) do
    BingAdsRubySdk::Api.new(
      developer_token: "placeholder-developer-token",
      client_id: "placeholder-client-id",
      oauth_store: oauth_store
    )
  end

  let(:captured_requests) { {} }
  let(:capture_lock) { Mutex.new }

  before do
    allow(BingAdsRubySdk::HttpClient).to receive(:post) do |request|
      capture_lock.synchronize do
        captured_requests[Thread.current] = request.content
      end
      EMPTY_SOAP_RESPONSE
    end
  end

  # One operation per service. Every other operation on these services goes
  # through the same SoapClient#call and shared header.
  {
    campaign_management: [:get_campaigns_by_account_id, :account_id],
    customer_management: [:get_account, :account_id],
    customer_billing: [:get_account_monthly_spend, nil],
    reporting: [:poll_generate_report, nil],
    bulk: [:get_bulk_upload_url, nil],
    ad_insight: [:get_bid_opportunities, nil]
  }.each do |service_name, (operation_name, account_argument)|
    describe "#{service_name}.#{operation_name}" do
      before { warm_service(service_name, operation_name, account_argument) }

      it "sends the customer that caller selected when another caller selects a different account first" do
        requests = race_before_the_request_is_built(service_name, operation_name, account_argument)

        expect_each_request_to_carry_the_selected_account(requests)
      end

      it "sends the customer that caller selected when another caller changes the account while the request is built" do
        requests = race_while_the_request_is_built(service_name, operation_name, account_argument)

        expect_each_request_to_carry_the_selected_account(requests)
      end
    end
  end

  def warm_service(service_name, operation_name, account_argument)
    api.set_customer(**selected_accounts[:first])
    invoke(service_name, operation_name, account_argument, selected_accounts[:first][:account_id])
  end

  def race_before_the_request_is_built(service_name, operation_name, account_argument)
    first_selected = Queue.new
    second_selected = Queue.new

    first = Thread.new do
      api.set_customer(**selected_accounts[:first])
      first_selected << true
      wait_for(second_selected)
      invoke(service_name, operation_name, account_argument, selected_accounts[:first][:account_id])
    end

    second = Thread.new do
      first_selected.pop
      api.set_customer(**selected_accounts[:second])
      second_selected << true
      invoke(service_name, operation_name, account_argument, selected_accounts[:second][:account_id])
    end

    finish(first, second)

    {first: captured_requests[first], second: captured_requests[second]}
  end

  def race_while_the_request_is_built(service_name, operation_name, account_argument)
    second_waiting = Queue.new

    first = Thread.new do
      api.set_customer(**selected_accounts[:first])
      second_waiting.pop
      Thread.current[:pause_before_account_is_copied] = true
      invoke(service_name, operation_name, account_argument, selected_accounts[:first][:account_id])
    end

    second = Thread.new do
      second_waiting << true
      oauth_store.wait_until_account_can_still_change
      api.set_customer(**selected_accounts[:second])
      invoke(service_name, operation_name, account_argument, selected_accounts[:second][:account_id])
    end

    finish(first, second)

    {first: captured_requests[first], second: captured_requests[second]}
  end

  def wait_for(queue)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 1
    until queue.size.positive? || Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      Thread.pass
    end
  end

  def finish(*threads)
    threads.each do |thread|
      next if thread.join(5)

      threads.each(&:kill)
      raise "account selection race timed out"
    end
    threads.each(&:value)
  end

  def invoke(service_name, operation_name, account_argument, account_id)
    message = {}
    message[account_argument] = account_id if account_argument
    api.public_send(service_name).call(operation_name, message)
  end

  def expect_each_request_to_carry_the_selected_account(requests)
    selected_accounts.each do |caller_name, selected|
      header = account_on_request(requests.fetch(caller_name))
      expect(header).to eq(
        customer_id: selected[:customer_id].to_s,
        account_id: selected[:account_id].to_s
      ), "the #{caller_name} call was sent for #{header.inspect}, not the account that caller selected"
    end
  end

  def account_on_request(xml)
    document = Nokogiri::XML(xml)
    header = document.at_xpath("/*[local-name()='Envelope']/*[local-name()='Header']")
    {
      customer_id: header&.at_xpath("*[local-name()='CustomerId']")&.text,
      account_id: header&.at_xpath("*[local-name()='CustomerAccountId']")&.text
    }
  end
end

require "./spec_helper"
require "../src/lavinmq/amqp_client_tls"

describe LavinMQ::AMQPClientTLS do
  it "leaves tls nil for plaintext amqp URIs" do
    cache = LavinMQ::AMQPClientTLS.new
    client = cache.client(URI.parse("amqp://[::1]/test?heartbeat=30"))
    client.tls.should be_nil
    client.port.should eq 5672
    client.vhost.should eq "test"
  end

  it "reuses the same OpenSSL client context across amqps URIs with identical TLS params" do
    cache = LavinMQ::AMQPClientTLS.new
    c1 = cache.client(URI.parse("amqps://node1.example/vhost?name=link-1&heartbeat=60"))
    c2 = cache.client(URI.parse("amqps://node2.example:5673/other?name=link-2&product=LavinMQ"))

    c1.port.should eq 5671
    c2.port.should eq 5673
    tls1 = c1.tls.should_not be_nil
    tls2 = c2.tls.should_not be_nil
    tls1.same?(tls2).should be_true
    tls1.verify_mode.should eq OpenSSL::SSL::VerifyMode::PEER
  end

  it "separates contexts when verify mode differs" do
    cache = LavinMQ::AMQPClientTLS.new
    peer_ctx = cache.client(URI.parse("amqps://node1.example/")).tls.should_not be_nil
    none_ctx = cache.client(URI.parse("amqps://node1.example/?verify=none")).tls.should_not be_nil

    peer_ctx.same?(none_ctx).should be_false
    peer_ctx.verify_mode.should eq OpenSSL::SSL::VerifyMode::PEER
    none_ctx.verify_mode.should eq OpenSSL::SSL::VerifyMode::NONE
  end

  it "preserves AMQP::Client validation for unrecognised query parameters" do
    cache = LavinMQ::AMQPClientTLS.new
    expect_raises(ArgumentError, /Unrecognised parameter/) do
      cache.client(URI.parse("amqps://node1.example/?bogus_param=1"))
    end
  end

  it "gives duplicated Federation::Upstream instances their own TLS cache" do
    with_amqp_server do |s|
      vhost = s.vhosts["/"]
      base = LavinMQ::Federation::Upstream.new(vhost, "base", "amqps://node1.example/")
      copy = base.dup
      base.client_tls.same?(copy.client_tls).should be_false
    end
  end
end

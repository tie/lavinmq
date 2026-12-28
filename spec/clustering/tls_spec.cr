require "../spec_helper"
require "../support/null_coordinator"
require "../../src/lavinmq/clustering/tls"
require "../../src/lavinmq/clustering/raft/transport"
require "../../src/lavinmq/clustering/replication/follower"
require "../../src/lavinmq/clustering/replication/client"
require "../../src/lavinmq/clustering/replication/server"

private def clustering_tls_config(cert : String, key : String, ca : String,
                                  verify_peer : Bool = true,
                                  verify_hostname : Bool = false) : LavinMQ::Config
  config = LavinMQ::Config.new
  config.clustering = true
  config.clustering_tls = true
  config.clustering_tls_cert = cert
  config.clustering_tls_key = key
  config.clustering_tls_ca_cert = ca
  config.clustering_tls_verify_peer = verify_peer
  config.clustering_tls_verify_hostname = verify_hostname
  config
end

describe LavinMQ::Clustering::TLS do
  it "validates clustering TLS config fail-fast on missing cert or key mismatch and allows reloading cert paths" do
    # Missing cert
    File.tempfile("lavinmq-ctls") do |f|
      f.print <<-INI
        [clustering]
        enabled = true
        backend = etcd
        tls = true
        INI
      f.flush
      expect_raises(LavinMQ::Config::Error, /without tls_cert/) do
        LavinMQ::Config.new.parse(["-c", f.path])
      end
    end

    # Nonexistent cert
    File.tempfile("lavinmq-ctls") do |f|
      f.print <<-INI
        [clustering]
        enabled = true
        backend = etcd
        tls = true
        tls_cert = spec/resources/no_such_cert.pem
        tls_key = spec/resources/server_key.pem
        tls_ca_cert = spec/resources/ca_certificate.pem
        INI
      f.flush
      expect_raises(LavinMQ::Config::Error, /Invalid clustering TLS settings/) do
        LavinMQ::Config.new.parse(["-c", f.path])
      end
    end

    # Mismatched cert and key (caught by SSL_CTX_check_private_key)
    File.tempfile("lavinmq-ctls") do |f|
      f.print <<-INI
        [clustering]
        enabled = true
        backend = etcd
        tls = true
        tls_cert = spec/resources/server_certificate.pem
        tls_key = spec/resources/client_key.pem
        tls_ca_cert = spec/resources/ca_certificate.pem
        INI
      f.flush
      expect_raises(LavinMQ::Config::Error, /Invalid clustering TLS settings/) do
        LavinMQ::Config.new.parse(["-c", f.path])
      end
    end

    # Reloadable clustering cert/key/ca/verify options update on Config#reload
    File.tempfile("lavinmq-ctls") do |f|
      f.print <<-INI
        [clustering]
        enabled = true
        backend = etcd
        tls = true
        tls_cert = spec/resources/foobar_localhost_certificate.pem
        tls_key = spec/resources/foobar_localhost_key.pem
        tls_ca_cert = spec/resources/foobar_localhost_certificate.pem
        tls_verify_hostname = true
        INI
      f.flush
      cfg = LavinMQ::Config.new
      cfg.parse(["-c", f.path])
      cfg.clustering_tls_cert.should eq "spec/resources/foobar_localhost_certificate.pem"
      cfg.clustering_tls_verify_hostname?.should be_true

      File.write(f.path, <<-INI)
        [clustering]
        enabled = true
        backend = etcd
        tls = true
        tls_cert = spec/resources/wildcard_example_certificate.pem
        tls_key = spec/resources/wildcard_example_key.pem
        tls_ca_cert = spec/resources/wildcard_example_certificate.pem
        tls_verify_hostname = false
        INI
      cfg.reload
      cfg.clustering_tls_cert.should eq "spec/resources/wildcard_example_certificate.pem"
      cfg.clustering_tls_ca_cert.should eq "spec/resources/wildcard_example_certificate.pem"
      cfg.clustering_tls_verify_hostname?.should be_false
    end
  end

  it "authenticates Raft TCPTransport peers over mTLS with hostname verification" do
    server_cfg = clustering_tls_config(
      "spec/resources/server_certificate.pem",
      "spec/resources/server_key.pem",
      "spec/resources/ca_certificate.pem",
      verify_peer: true, verify_hostname: true
    )
    client_cfg = clustering_tls_config(
      "spec/resources/client_certificate.pem",
      "spec/resources/client_key.pem",
      "spec/resources/ca_certificate.pem",
      verify_peer: true, verify_hostname: true
    )

    server_contexts = LavinMQ::Clustering::TLS::Contexts.from_config(server_cfg)
    client_contexts = LavinMQ::Clustering::TLS::Contexts.from_config(client_cfg)

    tcp_server = TCPServer.new("::", 0)
    port = tcp_server.local_address.port
    peer_transport = LavinMQ::Clustering::Raft::TCPTransport.new(
      "secret", 1, "localhost:#{port}", ->(_e : LavinMQ::Clustering::Raft::TransportEvent) { },
      tls_contexts: server_contexts
    )
    spawn peer_transport.listen(tcp_server)

    client_transport = LavinMQ::Clustering::Raft::TCPTransport.new(
      "secret", 2, "localhost:1", ->(_e : LavinMQ::Clustering::Raft::TransportEvent) { },
      tls_contexts: client_contexts
    )

    # Matching SAN ("localhost") succeeds
    client_transport.probe("localhost:#{port}").should eq 1
    # Mismatched SAN ("::1" not in cert SANs) fails with verify_hostname = true
    client_transport.probe("[::1]:#{port}").should be_nil

    # With verify_hostname = false, connecting by IPv6 literal succeeds against the same private CA
    client_cfg_no_hn = clustering_tls_config(
      "spec/resources/client_certificate.pem",
      "spec/resources/client_key.pem",
      "spec/resources/ca_certificate.pem",
      verify_peer: true, verify_hostname: false
    )
    no_hn_transport = LavinMQ::Clustering::Raft::TCPTransport.new(
      "secret", 3, "[::1]:1", ->(_e : LavinMQ::Clustering::Raft::TransportEvent) { },
      tls_contexts: LavinMQ::Clustering::TLS::Contexts.from_config(client_cfg_no_hn)
    )
    no_hn_transport.probe("[::1]:#{port}").should eq 1
  ensure
    no_hn_transport.try &.close
    client_transport.try &.close
    peer_transport.try &.close
    tcp_server.try &.close
  end

  it "isolates private CA and rejects peers signed by untrusted CAs" do
    server_cfg = clustering_tls_config(
      "spec/resources/foobar_localhost_certificate.pem",
      "spec/resources/foobar_localhost_key.pem",
      "spec/resources/foobar_localhost_certificate.pem",
      verify_peer: true, verify_hostname: false
    )
    rogue_cfg = clustering_tls_config(
      "spec/resources/wildcard_example_certificate.pem",
      "spec/resources/wildcard_example_key.pem",
      "spec/resources/foobar_localhost_certificate.pem",
      verify_peer: true, verify_hostname: false
    )

    tcp_server = TCPServer.new("::1", 0)
    port = tcp_server.local_address.port
    peer_transport = LavinMQ::Clustering::Raft::TCPTransport.new(
      "secret", 1, "[::1]:#{port}", ->(_e : LavinMQ::Clustering::Raft::TransportEvent) { },
      tls_contexts: LavinMQ::Clustering::TLS::Contexts.from_config(server_cfg)
    )
    spawn peer_transport.listen(tcp_server)

    rogue_transport = LavinMQ::Clustering::Raft::TCPTransport.new(
      "secret", 2, "[::1]:1", ->(_e : LavinMQ::Clustering::Raft::TransportEvent) { },
      tls_contexts: LavinMQ::Clustering::TLS::Contexts.from_config(rogue_cfg)
    )
    # Server must reject client cert from a different CA
    rogue_transport.probe("[::1]:#{port}").should be_nil

    # Trusted client succeeds
    good_transport = LavinMQ::Clustering::Raft::TCPTransport.new(
      "secret", 3, "[::1]:1", ->(_e : LavinMQ::Clustering::Raft::TransportEvent) { },
      tls_contexts: LavinMQ::Clustering::TLS::Contexts.from_config(server_cfg)
    )
    good_transport.probe("[::1]:#{port}").should eq 1
  ensure
    good_transport.try &.close
    rogue_transport.try &.close
    peer_transport.try &.close
    tcp_server.try &.close
  end

  it "atomically rotates CA and certs on reload, evicting old CA and rolling back on error" do
    ca1_cfg = clustering_tls_config(
      "spec/resources/foobar_localhost_certificate.pem",
      "spec/resources/foobar_localhost_key.pem",
      "spec/resources/foobar_localhost_certificate.pem",
      verify_peer: true, verify_hostname: false
    )
    ca2_cfg = clustering_tls_config(
      "spec/resources/wildcard_example_certificate.pem",
      "spec/resources/wildcard_example_key.pem",
      "spec/resources/wildcard_example_certificate.pem",
      verify_peer: true, verify_hostname: false
    )

    server_contexts = LavinMQ::Clustering::TLS::Contexts.from_config(ca1_cfg)
    tcp_server = TCPServer.new("::1", 0)
    port = tcp_server.local_address.port
    peer_transport = LavinMQ::Clustering::Raft::TCPTransport.new(
      "secret", 1, "[::1]:#{port}", ->(_e : LavinMQ::Clustering::Raft::TransportEvent) { },
      tls_contexts: server_contexts
    )
    spawn peer_transport.listen(tcp_server)

    ca1_client = LavinMQ::Clustering::Raft::TCPTransport.new(
      "secret", 2, "[::1]:1", ->(_e : LavinMQ::Clustering::Raft::TransportEvent) { },
      tls_contexts: LavinMQ::Clustering::TLS::Contexts.from_config(ca1_cfg)
    )
    ca2_client = LavinMQ::Clustering::Raft::TCPTransport.new(
      "secret", 3, "[::1]:1", ->(_e : LavinMQ::Clustering::Raft::TransportEvent) { },
      tls_contexts: LavinMQ::Clustering::TLS::Contexts.from_config(ca2_cfg)
    )

    # Before reload: CA1 accepted, CA2 rejected
    ca1_client.probe("[::1]:#{port}").should eq 1
    ca2_client.probe("[::1]:#{port}").should be_nil

    # Failed reload (mismatched key) preserves CA1 cleanly
    bad_cfg = clustering_tls_config(
      "spec/resources/wildcard_example_certificate.pem",
      "spec/resources/foobar_localhost_key.pem",
      "spec/resources/wildcard_example_certificate.pem",
      verify_peer: true, verify_hostname: false
    )
    expect_raises(OpenSSL::Error) { server_contexts.reload(bad_cfg) }
    ca1_client.probe("[::1]:#{port}").should eq 1

    # Valid reload to CA2: CA2 accepted and old CA1 is evicted (not appended)
    server_contexts.reload(ca2_cfg)
    ca2_client.probe("[::1]:#{port}").should eq 1
    ca1_client.probe("[::1]:#{port}").should be_nil
  ensure
    ca1_client.try &.close
    ca2_client.try &.close
    peer_transport.try &.close
    tcp_server.try &.close
  end

  it "drops a stalled TLS Replication::Follower cleanly on ack_timeout without SSL_read timeout unwinding" do
    tls_cfg = clustering_tls_config(
      "spec/resources/foobar_localhost_certificate.pem",
      "spec/resources/foobar_localhost_key.pem",
      "spec/resources/foobar_localhost_certificate.pem",
      verify_peer: true, verify_hostname: false
    )
    contexts = LavinMQ::Clustering::TLS::Contexts.from_config(tls_cfg)

    with_datadir do |data_dir|
      server = TCPServer.new("::1", 0)
      port = server.local_address.port
      server_sock_ch = Channel(LavinMQ::Clustering::Socket).new(1)
      spawn do
        tcp = server.accept
        server_sock_ch.send LavinMQ::Clustering::TLS.wrap_server(tcp, contexts.server)
      end

      client_tcp = TCPSocket.new("::1", port)
      client_sock = LavinMQ::Clustering::TLS.wrap_client(client_tcp, contexts.client)
      server_sock = server_sock_ch.receive

      # Drain client reads so server writes succeed, but never send acks
      spawn do
        buf = Bytes.new(4096)
        loop { break if client_sock.read(buf).zero? }
      rescue IO::Error
      end

      config = LavinMQ::Config.new
      config.data_dir = data_dir
      coord = NullCoordinator.new
      replicator = LavinMQ::Clustering::Replication::Server.new(config, coord, 1)
      follower = LavinMQ::Clustering::Replication::Follower.new(server_sock, data_dir, replicator)
      follower.append("#{data_dir}/test", "hello tls".to_slice)

      spawn { follower.ack_loop(80.milliseconds, fallback_flush_interval: 30.milliseconds) }
      confirmed = Channel(Bool).new(1)
      spawn { confirmed.send follower.wait_for_confirm }

      select
      when ok = confirmed.receive
        ok.should be_false
      when timeout(2.seconds)
        fail "TLS follower did not time out on missing ack"
      end
      wait_for { follower.dead? }
      follower.close
      replicator.close
      client_sock.close
      server.close
    end
  end

  it "replicates end-to-end over mTLS and updates Replication::Client on Contexts#reload" do
    ca1_cfg = clustering_tls_config(
      "spec/resources/foobar_localhost_certificate.pem",
      "spec/resources/foobar_localhost_key.pem",
      "spec/resources/foobar_localhost_certificate.pem",
      verify_peer: true, verify_hostname: false
    )
    ca2_cfg = clustering_tls_config(
      "spec/resources/wildcard_example_certificate.pem",
      "spec/resources/wildcard_example_key.pem",
      "spec/resources/wildcard_example_certificate.pem",
      verify_peer: true, verify_hostname: false
    )

    server_contexts = LavinMQ::Clustering::TLS::Contexts.from_config(ca1_cfg)
    client_contexts = LavinMQ::Clustering::TLS::Contexts.from_config(ca1_cfg)

    with_datadir do |leader_dir|
      with_datadir do |follower_dir|
        leader_cfg = LavinMQ::Config.new
        leader_cfg.data_dir = leader_dir
        follower_cfg = LavinMQ::Config.new
        follower_cfg.data_dir = follower_dir

        coord = NullCoordinator.new
        replicator = LavinMQ::Clustering::Replication::Server.new(leader_cfg, coord, 1)

        tcp_server = TCPServer.new("::1", 0)
        port = tcp_server.local_address.port
        spawn do
          while tcp = tcp_server.accept?
            spawn do
              wrapped = LavinMQ::Clustering::TLS.wrap_server(tcp, server_contexts.server)
              replicator.accept(wrapped)
            rescue IO::Error | OpenSSL::Error
              tcp.close rescue nil
            end
          end
        end

        client = LavinMQ::Clustering::Replication::Client.new(follower_cfg, 2, replicator.password, tls_contexts: client_contexts)
        spawn client.follow("::1", port)

        wait_for { replicator.followers.any? { |f| f.id == 2 && f.state.synced? } }

        # Rotate both server and client contexts to CA2 and drop the existing follower so it reconnects with CA2
        server_contexts.reload(ca2_cfg)
        client_contexts.reload(ca2_cfg)
        replicator.drop_follower(2)

        wait_for { replicator.followers.any? { |f| f.id == 2 && f.state.synced? } }

        client.close
        tcp_server.close
        replicator.close
      end
    end
  end

  it "does not open keylog files during startup validation and closes tcp on handshake timeout" do
    with_datadir do |dir|
      keylog = File.join(dir, "keylog.log")
      cfg = clustering_tls_config("spec/resources/server_certificate.pem", "spec/resources/server_key.pem",
        "spec/resources/ca_certificate.pem")
      cfg.tls_keylog_file = keylog
      cfg.parse(Array(String).new)
      File.exists?(keylog).should be_false

      # Handshake timeout on silent peer must close the underlying TCP socket (no FD leak)
      silent_server = TCPServer.new("::1", 0)
      accepted = Channel(TCPSocket).new(1)
      spawn { accepted.send(silent_server.accept) rescue nil }
      begin
        state = LavinMQ::Clustering::TLS.build_state(cfg, configure_keylog: false)
        tcp = TCPSocket.new("::1", silent_server.local_address.port)
        expect_raises(IO::TimeoutError) do
          LavinMQ::Clustering::TLS.wrap_client(tcp, state.client, hostname: nil, handshake_timeout: 50.milliseconds)
        end
        tcp.closed?.should be_true
      ensure
        accepted.try_receive?.try &.close rescue nil
        silent_server.close rescue nil
      end
    end
  end
end

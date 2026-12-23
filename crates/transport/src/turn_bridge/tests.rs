use super::*;
use tokio::net::TcpListener;

fn stun(body_len: u16) -> Vec<u8> {
    // Binding request header + body; the cookie and id are not checked.
    let mut v = vec![0x00, 0x01];
    v.extend_from_slice(&body_len.to_be_bytes());
    v.extend_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
    v.extend_from_slice(&[7; 12]);
    v.extend(std::iter::repeat_n(0xAB, usize::from(body_len)));
    v
}

fn channel_data(payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0x40, 0x01];
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

#[test]
fn turn_urls() {
    let p = |u: &str| parse_turn_url(u).map(|t| (t.transport, t.host, t.port));
    use RelayTransport::*;
    assert_eq!(
        p("turn:turn.example.com:3478?transport=udp"),
        Some((Udp, "turn.example.com".into(), 3478))
    );
    assert_eq!(
        p("turn:turn.example.com"),
        Some((Udp, "turn.example.com".into(), 3478))
    );
    assert_eq!(
        p("turn:Turn.Example.com:3478?transport=TCP"),
        Some((Tcp, "turn.example.com".into(), 3478))
    );
    assert_eq!(
        p("turns:turn.example.com:443?transport=tcp"),
        Some((Tls, "turn.example.com".into(), 443))
    );
    assert_eq!(
        p("turns:turn.example.com"),
        Some((Tls, "turn.example.com".into(), 5349))
    );
    assert_eq!(
        p("turn:[2001:db8::1]:3478?transport=tcp"),
        Some((Tcp, "2001:db8::1".into(), 3478))
    );
    assert_eq!(
        p("turn:203.0.113.5:80?transport=tcp"),
        Some((Tcp, "203.0.113.5".into(), 80))
    );
    // Passed through unchanged.
    for other in [
        "stun:stun.example.com:3478",
        "turns:turn.example.com:443?transport=udp",
        "turn:turn.example.com:3478?transport=sctp",
        "turn:turn.example.com:3478?foo=bar",
        "turn::3478",
        "turn:bad host:3478",
        "turn:turn.example.com:0",
        "turn:turn.example.com:99999",
        "turn:[::1",
        "http://example.com",
        "",
    ] {
        assert_eq!(p(other), None, "{other}");
    }
}

#[test]
fn datagrams_onto_the_stream() {
    let s = stun(8);
    assert_eq!(outgoing_frame(&s), Some(s.clone()));
    // STUN: length must match and be a multiple of 4.
    assert_eq!(outgoing_frame(&s[..s.len() - 1]), None);
    let mut odd = stun(8);
    odd[3] = 6;
    assert_eq!(outgoing_frame(&odd), None);
    // ChannelData: padded to 4 on the stream, padding optional on UDP.
    let c = channel_data(&[1, 2, 3, 4, 5]);
    assert_eq!(
        outgoing_frame(&c),
        Some(vec![0x40, 0x01, 0, 5, 1, 2, 3, 4, 5, 0, 0, 0])
    );
    let mut already = c.clone();
    already.extend_from_slice(&[0, 0, 0]);
    assert_eq!(outgoing_frame(&already).map(|f| f.len()), Some(12));
    let mut too_long = already.clone();
    too_long.push(0);
    assert_eq!(outgoing_frame(&too_long), None);
    assert_eq!(outgoing_frame(&c[..6]), None);
    // Neither kind (RTP, DTLS, garbage) or too short.
    assert_eq!(outgoing_frame(&[0x80, 0x60, 0, 0, 1, 2]), None);
    assert_eq!(outgoing_frame(&[0x16, 0xFE]), None);
    assert_eq!(outgoing_frame(&[]), None);
}

#[test]
fn messages_off_the_stream() {
    let s = stun(4);
    let c = channel_data(&[9, 9, 9]);
    let mut wire = BytesMut::new();
    wire.extend_from_slice(&s);
    wire.extend_from_slice(&outgoing_frame(&c).unwrap());
    wire.extend_from_slice(&s);
    // Byte by byte: nothing until each message is complete.
    let mut buf = BytesMut::new();
    let mut got = Vec::new();
    for b in wire.iter() {
        buf.extend_from_slice(&[*b]);
        while let Some(f) = next_frame(&mut buf).unwrap() {
            got.push(f);
        }
    }
    assert_eq!(got, vec![s.clone(), c.clone(), s.clone()]);
    assert!(buf.is_empty());
    // All at once.
    let mut all = wire.clone();
    assert_eq!(next_frame(&mut all).unwrap(), Some(s.clone()));
    assert_eq!(next_frame(&mut all).unwrap(), Some(c));
    assert_eq!(next_frame(&mut all).unwrap(), Some(s));
    assert_eq!(next_frame(&mut all).unwrap(), None);
    // Not STUN or ChannelData, or a STUN length that is not a multiple of 4.
    assert_eq!(
        next_frame(&mut BytesMut::from(&[0x80u8, 0, 0, 0][..])),
        Err(BadFrame)
    );
    assert_eq!(
        next_frame(&mut BytesMut::from(&[0u8, 1, 0, 5][..])),
        Err(BadFrame)
    );
}

fn tcp_dial(port: u16) -> Dial {
    Dial {
        host: "127.0.0.1".into(),
        port,
        tls: None,
        reconnect_interval: Duration::ZERO,
        sender_idle: SENDER_IDLE,
        allow_loopback: true,
    }
}

async fn recv(sock: &UdpSocket) -> Vec<u8> {
    let mut buf = vec![0u8; 2048];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), sock.recv_from(&mut buf))
        .await
        .expect("datagram in time")
        .unwrap();
    buf.truncate(n);
    buf
}

async fn read_exact<S: AsyncRead + Unpin>(s: &mut S, n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut v))
        .await
        .expect("bytes in time")
        .unwrap();
    v
}

#[tokio::test]
async fn relays_both_ways_over_tcp() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge = TurnBridge::start(tcp_dial(server.local_addr().unwrap().port()))
        .await
        .unwrap();
    assert!(bridge.url().starts_with("turn:127.0.0.1:"));
    let lib = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let request = stun(8);
    lib.send_to(&request, bridge.local).await.unwrap();
    let (mut conn, _) = server.accept().await.unwrap();
    assert_eq!(read_exact(&mut conn, request.len()).await, request);

    // ChannelData from the library arrives padded.
    lib.send_to(&channel_data(&[1, 2, 3, 4, 5]), bridge.local)
        .await
        .unwrap();
    assert_eq!(
        read_exact(&mut conn, 12).await,
        vec![0x40, 0x01, 0, 5, 1, 2, 3, 4, 5, 0, 0, 0]
    );

    // Back: one datagram per message, padding removed, even when the
    // server's writes split or join messages.
    let reply = stun(4);
    let data = channel_data(&[7, 7, 7]);
    let mut wire = reply.clone();
    wire.extend_from_slice(&outgoing_frame(&data).unwrap());
    conn.write_all(&wire[..5]).await.unwrap();
    conn.flush().await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    conn.write_all(&wire[5..]).await.unwrap();
    assert_eq!(recv(&lib).await, reply);
    assert_eq!(recv(&lib).await, data);
}

#[tokio::test]
async fn each_local_sender_has_its_own_connection() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge = TurnBridge::start(tcp_dial(server.local_addr().unwrap().port()))
        .await
        .unwrap();
    let lib = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let first = stun(0);
    lib.send_to(&first, bridge.local).await.unwrap();
    let (mut a, _) = server.accept().await.unwrap();
    assert_eq!(read_exact(&mut a, first.len()).await, first);
    // A second sender never reaches the first one's connection (and so
    // its allocation), nor hears its replies.
    let theirs = stun(4);
    other.send_to(&theirs, bridge.local).await.unwrap();
    let (mut b, _) = tokio::time::timeout(Duration::from_secs(5), server.accept())
        .await
        .expect("its own connection")
        .unwrap();
    assert_eq!(read_exact(&mut b, theirs.len()).await, theirs);
    // Malformed datagrams get nowhere.
    lib.send_to(&[0x80, 0, 0, 0], bridge.local).await.unwrap();
    let next = stun(8);
    lib.send_to(&next, bridge.local).await.unwrap();
    assert_eq!(read_exact(&mut a, next.len()).await, next);
    let reply = stun(12);
    a.write_all(&reply).await.unwrap();
    assert_eq!(recv(&lib).await, reply);
    let mut buf = [0u8; 64];
    let stray = tokio::time::timeout(Duration::from_millis(200), other.recv_from(&mut buf)).await;
    assert!(stray.is_err(), "the other sender hears nothing");
}

#[tokio::test]
async fn senders_beyond_the_limit_are_ignored() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge = TurnBridge::start(tcp_dial(server.local_addr().unwrap().port()))
        .await
        .unwrap();
    let mut socks = Vec::new();
    for _ in 0..MAX_SENDERS {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(&stun(0), bridge.local).await.unwrap();
        let _ = tokio::time::timeout(Duration::from_secs(5), server.accept())
            .await
            .expect("a connection per sender")
            .unwrap();
        socks.push(s);
    }
    let late = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    late.send_to(&stun(0), bridge.local).await.unwrap();
    let again = tokio::time::timeout(Duration::from_millis(500), server.accept()).await;
    assert!(again.is_err(), "no connection for a fifth sender");
}

/// A sender that fell silent makes room; one in use never does.
#[tokio::test]
async fn a_new_sender_replaces_one_that_fell_silent() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut dial = tcp_dial(server.local_addr().unwrap().port());
    dial.sender_idle = Duration::from_millis(600);
    let bridge = TurnBridge::start(dial).await.unwrap();
    let mut open = Vec::new();
    for _ in 0..MAX_SENDERS {
        let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        s.send_to(&stun(0), bridge.local).await.unwrap();
        let (mut conn, _) = server.accept().await.unwrap();
        read_exact(&mut conn, STUN_HEADER).await;
        open.push((s, conn));
    }
    // All but the first stay in use.
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        for (s, conn) in &mut open[1..] {
            s.send_to(&stun(0), bridge.local).await.unwrap();
            read_exact(conn, STUN_HEADER).await;
        }
    }
    let late = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    late.send_to(&stun(0), bridge.local).await.unwrap();
    let (mut conn, _) = tokio::time::timeout(Duration::from_secs(5), server.accept())
        .await
        .expect("the new sender's connection")
        .unwrap();
    read_exact(&mut conn, STUN_HEADER).await;
    // The silent one's connection is closed, the others still work.
    let mut b = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), open[0].1.read(&mut b))
        .await
        .expect("closed in time")
        .unwrap_or(0);
    assert_eq!(n, 0);
    for (s, conn) in &mut open[1..] {
        s.send_to(&stun(0), bridge.local).await.unwrap();
        read_exact(conn, STUN_HEADER).await;
    }
    // Everyone is in use now: no room for another.
    let sixth = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sixth.send_to(&stun(0), bridge.local).await.unwrap();
    let again = tokio::time::timeout(Duration::from_millis(200), server.accept()).await;
    assert!(again.is_err(), "no connection while all are in use");
}

#[test]
fn a_bridge_opens_few_connections_a_minute() {
    let t0 = Instant::now();
    let mut g = DialGate::default();
    for i in 0..MAX_DIALS {
        assert!(g.allow(t0 + Duration::from_secs(i as u64)), "{i}");
    }
    assert!(!g.allow(t0 + Duration::from_secs(59)));
    // The first one ages out.
    assert!(g.allow(t0 + DIAL_WINDOW));
    assert!(!g.allow(t0 + DIAL_WINDOW));
}

#[test]
fn relay_addresses_the_signaling_server_may_not_name() {
    let ok = |s: &str| dialable(s.parse().unwrap(), false);
    for bad in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "::",
        "169.254.169.254",
        "fe80::1",
        "224.0.0.1",
        "ff02::1",
        "255.255.255.255",
    ] {
        assert!(!ok(bad), "{bad}");
    }
    for good in ["203.0.113.5", "192.168.1.10", "2001:db8::1", "100.64.0.1"] {
        assert!(ok(good), "{good}");
    }
    assert!(dialable("127.0.0.1".parse().unwrap(), true));
    assert!(!dialable("169.254.1.1".parse().unwrap(), true));
}

#[tokio::test]
async fn a_server_on_this_computer_is_refused() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut dial = tcp_dial(server.local_addr().unwrap().port());
    dial.allow_loopback = false;
    let bridge = TurnBridge::start(dial).await.unwrap();
    let lib = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    lib.send_to(&stun(0), bridge.local).await.unwrap();
    let got = tokio::time::timeout(Duration::from_millis(500), server.accept()).await;
    assert!(got.is_err(), "never dialed");
}

#[tokio::test]
async fn a_closed_connection_is_opened_again_by_the_next_datagram() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge = TurnBridge::start(tcp_dial(server.local_addr().unwrap().port()))
        .await
        .unwrap();
    let lib = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let m = stun(0);
    lib.send_to(&m, bridge.local).await.unwrap();
    let (mut conn, _) = server.accept().await.unwrap();
    assert_eq!(read_exact(&mut conn, m.len()).await, m);
    drop(conn);
    // The bridge notices the end on its next read.
    tokio::time::sleep(Duration::from_millis(100)).await;
    lib.send_to(&m, bridge.local).await.unwrap();
    let (mut conn, _) = tokio::time::timeout(Duration::from_secs(5), server.accept())
        .await
        .expect("a new connection")
        .unwrap();
    assert_eq!(read_exact(&mut conn, m.len()).await, m);
}

#[tokio::test]
async fn reconnects_are_limited() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut dial = tcp_dial(server.local_addr().unwrap().port());
    dial.reconnect_interval = Duration::from_secs(3600);
    let bridge = TurnBridge::start(dial).await.unwrap();
    let lib = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    lib.send_to(&stun(0), bridge.local).await.unwrap();
    let (conn, _) = server.accept().await.unwrap();
    drop(conn);
    tokio::time::sleep(Duration::from_millis(100)).await;
    for _ in 0..3 {
        lib.send_to(&stun(0), bridge.local).await.unwrap();
    }
    let again = tokio::time::timeout(Duration::from_millis(500), server.accept()).await;
    assert!(again.is_err(), "no new connection within the interval");
}

#[tokio::test]
async fn dropping_the_bridge_closes_its_connection() {
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge = TurnBridge::start(tcp_dial(server.local_addr().unwrap().port()))
        .await
        .unwrap();
    let lib = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    lib.send_to(&stun(0), bridge.local).await.unwrap();
    let (mut conn, _) = server.accept().await.unwrap();
    let _ = read_exact(&mut conn, STUN_HEADER).await;
    drop(bridge);
    let mut b = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), conn.read(&mut b))
        .await
        .expect("closed in time")
        .unwrap_or(0);
    assert_eq!(n, 0);
}

struct TestCa {
    client: Arc<rustls::ClientConfig>,
    acceptor: tokio_rustls::TlsAcceptor,
}

/// A server certificate for `turn.test`, and a client that trusts only it.
fn test_ca() -> TestCa {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cert = rcgen::generate_simple_self_signed(vec!["turn.test".into()]).unwrap();
    let der = cert.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![der], key)
        .unwrap();
    TestCa {
        client: Arc::new(client),
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(server)),
    }
}

/// A TLS bridge to 127.0.0.1, which is also the name it checks.
async fn tls_bridge(port: u16, client: Arc<rustls::ClientConfig>) -> TurnBridge {
    TurnBridge::start(Dial {
        host: "127.0.0.1".into(),
        port,
        tls: Some(client),
        reconnect_interval: Duration::ZERO,
        sender_idle: SENDER_IDLE,
        allow_loopback: true,
    })
    .await
    .unwrap()
}

#[tokio::test]
async fn tls_with_a_certificate_that_does_not_match_is_refused() {
    // The certificate is for `turn.test`; the bridge connects to
    // 127.0.0.1, so the name check fails: no data reaches the server.
    let ca = test_ca();
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge = tls_bridge(server.local_addr().unwrap().port(), ca.client).await;
    let lib = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    lib.send_to(&stun(0), bridge.local).await.unwrap();
    let (tcp, _) = server.accept().await.unwrap();
    let accepted = tokio::time::timeout(Duration::from_secs(5), ca.acceptor.accept(tcp)).await;
    // The client aborts the handshake once it sees the certificate.
    if let Ok(Ok(mut tls)) = accepted {
        let mut b = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut b))
            .await
            .map(|r| r.unwrap_or(0))
            .unwrap_or(0);
        assert_eq!(n, 0, "no TURN data over an unverified connection");
    }
}

#[tokio::test]
async fn tls_with_a_trusted_certificate_relays() {
    // A certificate for the address itself, so the name check passes.
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let der = cert.cert.der().clone();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let client = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![der], key)
            .unwrap(),
    ));
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bridge = tls_bridge(server.local_addr().unwrap().port(), client).await;
    let lib = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let request = stun(8);
    lib.send_to(&request, bridge.local).await.unwrap();
    let (tcp, _) = server.accept().await.unwrap();
    let mut tls = acceptor.accept(tcp).await.unwrap();
    assert_eq!(read_exact(&mut tls, request.len()).await, request);
    let reply = channel_data(&[5, 6]);
    tls.write_all(&outgoing_frame(&reply).unwrap())
        .await
        .unwrap();
    tls.flush().await.unwrap();
    assert_eq!(recv(&lib).await, reply);
}

#[test]
fn the_platform_tls_settings_load() {
    assert!(platform_tls().is_some());
}

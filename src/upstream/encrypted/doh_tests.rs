//! Exercise the TLS/QUIC clients and the ordinary proxy cache on loopback.
use super::tests::{test_tls_configs, test_tls_configs_strict};
use crate::config::{IpStack, Proto, Upstream};
use crate::upstream::{Backend, Manager};
use bytes::{Buf, Bytes};
use http::{Request, Response};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::{JoinHandle, JoinSet};

const PATH: &str = "/dns-query?profile=test";
const PADDING: u16 = 48_000;

fn query(tag: u8) -> Vec<u8> {
    let mut q = crate::probe::QUERY.to_vec();
    q[1] = tag;
    q[13] = tag; // First octet of the first label identifies the test case.
    q
}

fn reply_dns(mut dns: Vec<u8>, require_zero_id: bool) -> (u8, u32, Vec<u8>) {
    let tag = dns[13];
    if require_zero_id {
        assert_eq!(&dns[..2], &[0, 0]);
    }
    assert_eq!(&dns[2..], &query(tag)[2..]);
    let age = match tag {
        b'0' => 0,
        b'1' | b'4' | b'6' | b'7' => 250,
        b'2' => 600,
        b'3' => 900,
        b'a'..=b'p' => u32::from(tag - b'a') * 31,
        _ => 0,
    };
    dns[2] = 0x81;
    dns[3] = 0x80;
    if tag == b'4' {
        // NXDOMAIN with SOA TTL 900, MINIMUM 600. Only the TTL may change.
        dns[3] |= 3;
        dns[9] = 1;
        dns.extend_from_slice(&[
            0xc0, 12, 0, 6, 0, 1, 0, 0, 3, 132, 0, 24, 0xc0, 12, 0xc0, 12,
        ]);
        dns.extend_from_slice(&[0; 16]);
        dns.extend_from_slice(&600u32.to_be_bytes());
    } else {
        dns[7] = 1;
        dns.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 2, 88, 0, 4, 192, 0, 2, 42]);
    }
    if matches!(tag, b'6' | b'7') {
        dns[11] = 1;
        dns.extend_from_slice(&[0, 0, 41, 16, 0, 0, 0, 128, 0]);
        dns.extend_from_slice(&(PADDING + 4).to_be_bytes());
        dns.extend_from_slice(&12u16.to_be_bytes());
        dns.extend_from_slice(&PADDING.to_be_bytes());
        dns.resize(dns.len() + usize::from(PADDING), 0);
    }
    (tag, age, dns)
}

fn reply(req: Request<()>, dns: Vec<u8>, port: u16) -> (Response<()>, Bytes) {
    assert_eq!(req.method(), "POST");
    assert_eq!(req.uri().path_and_query().unwrap().as_str(), PATH);
    assert_eq!(req.uri().port_u16(), Some(port));
    assert_eq!(req.uri().host(), Some("resolver.test"));
    assert_eq!(req.headers()["accept"], "application/dns-message");
    assert_eq!(req.headers()["content-type"], "application/dns-message");
    if dns[13] == b'5' {
        return (
            Response::builder().status(503).body(()).unwrap(),
            Bytes::from_static(b"unavailable"),
        );
    }
    if dns[13] == b'8' {
        return (
            Response::builder()
                .status(401)
                .header("x-debug-secret", "secret-header-token")
                .body(())
                .unwrap(),
            Bytes::from_static(b"resolver rejected /private-id?token=secret"),
        );
    }
    let (_, age, dns) = reply_dns(dns, true);
    let head = Response::builder()
        .header("content-type", "application/dns-message")
        .header("content-length", dns.len())
        .header("age", age.to_string())
        .body(())
        .unwrap();
    (head, dns.into())
}

fn quic_server_endpoint(socket: UdpSocket, server: Arc<rustls::ServerConfig>) -> quinn::Endpoint {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server).unwrap();
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket.into_std().unwrap(),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap()
}

// Each server accepts exactly one connection. A redial cannot satisfy the test.
async fn loopback(proto: Proto, hits: Arc<AtomicUsize>) -> (Manager, JoinHandle<()>) {
    let alpn: Option<&[u8]> = match proto {
        Proto::Doh => Some(b"h2"),
        Proto::Doh3 => Some(b"h3"),
        Proto::Doq => Some(b"doq"),
        Proto::Dot => None,
        Proto::Legacy => unreachable!(),
    };
    let (client, server) = test_tls_configs(alpn);
    let (addr, task) = match proto {
        Proto::Doh => {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let _ = socket.set_nodelay(true);
                let stream = tokio_rustls::TlsAcceptor::from(server)
                    .accept(socket)
                    .await
                    .unwrap();
                let mut conn = h2::server::handshake(stream).await.unwrap();
                let mut pending = None;
                while let Some(req) = conn.accept().await {
                    let (req, mut send) = req.unwrap();
                    let mut data = Vec::new();
                    let (parts, mut body) = req.into_parts();
                    while let Some(chunk) = body.data().await {
                        data.extend_from_slice(&chunk.unwrap());
                    }
                    let (head, mut body) = reply(Request::from_parts(parts, ()), data, addr.port());
                    hits.fetch_add(1, Ordering::Relaxed);
                    let mut stream = send.send_response(head, false).unwrap();
                    if body.len() > 32_000 {
                        // Send both prefixes before either tail. Neither response fits
                        // in the original 65,535-byte connection window now.
                        stream.send_data(body.split_to(32_000), false).unwrap();
                        let Some((mut first, tail)) = pending.take() else {
                            pending = Some((stream, body));
                            continue;
                        };
                        first.send_data(tail, true).unwrap();
                    }
                    stream.send_data(body, true).unwrap();
                }
            });
            (addr, task)
        }
        Proto::Doh3 => {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            let endpoint = quic_server_endpoint(socket, server);
            let task = tokio::spawn(async move {
                let connecting = endpoint.accept().await.unwrap();
                let quic = connecting.await.unwrap();
                let mut conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
                    h3::server::Connection::new(h3_quinn::Connection::new(quic))
                        .await
                        .unwrap();
                while let Ok(Some(resolver)) = conn.accept().await {
                    let (req, mut stream) = resolver.resolve_request().await.unwrap();
                    let mut data = Vec::new();
                    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                        data.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                    }
                    let (head, body) = reply(req, data, addr.port());
                    hits.fetch_add(1, Ordering::Relaxed);
                    stream.send_response(head).await.unwrap();
                    stream.send_data(body).await.unwrap();
                    stream.finish().await.unwrap();
                }
            });
            (addr, task)
        }
        Proto::Dot => {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                let _ = socket.set_nodelay(true);
                let mut stream = tokio_rustls::TlsAcceptor::from(server)
                    .accept(socket)
                    .await
                    .unwrap();
                while let Ok(size) = stream.read_u16().await {
                    let mut data = vec![0u8; usize::from(size)];
                    stream.read_exact(&mut data).await.unwrap();
                    let (_, _, dns) = reply_dns(data, false);
                    hits.fetch_add(1, Ordering::Relaxed);
                    stream.write_u16(dns.len() as u16).await.unwrap();
                    stream.write_all(&dns).await.unwrap();
                    stream.flush().await.unwrap();
                }
            });
            (addr, task)
        }
        Proto::Doq => {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            let endpoint = quic_server_endpoint(socket, server);
            let task = tokio::spawn(async move {
                let connecting = endpoint.accept().await.unwrap();
                let quic = connecting.await.unwrap();
                while let Ok((mut send, mut recv)) = quic.accept_bi().await {
                    let hits = hits.clone();
                    tokio::spawn(async move {
                        let mut len_buf = [0u8; 2];
                        recv.read_exact(&mut len_buf).await.unwrap();
                        let mut data = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
                        recv.read_exact(&mut data).await.unwrap();
                        let (_, _, dns) = reply_dns(data, true);
                        hits.fetch_add(1, Ordering::Relaxed);
                        let mut framed = Vec::with_capacity(2 + dns.len());
                        framed.extend_from_slice(&(dns.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&dns);
                        send.write_all(&framed).await.unwrap();
                        send.finish().unwrap();
                    });
                }
            });
            (addr, task)
        }
        Proto::Legacy => unreachable!(),
    };
    let up = Upstream {
        name: "age".into(),
        proto,
        host: "resolver.test".into(),
        port: addr.port(),
        path: PATH.into(),
        bootstrap_ip: Some(addr.ip()),
        timeout_ms: 3000,
        ip_stack: IpStack::V4,
    };
    let mut manager = Manager::new(vec![up], &[], vec![]).unwrap();
    let Backend::Encrypted(channel) = &mut Arc::get_mut(&mut manager.entries[0]).unwrap().backend
    else {
        unreachable!()
    };
    channel.tls = client;
    (manager, task)
}

#[tokio::test]
async fn h2_interleaved_replies_larger_than_the_connection_window_make_progress() {
    let hits = Arc::new(AtomicUsize::new(0));
    let (manager, task) = loopback(Proto::Doh, hits.clone()).await;
    let (a, b) = (query(b'6'), query(b'7'));
    let (first, second) = tokio::join!(manager.forward(&a, true), manager.forward(&b, true));
    for (q, answer) in [(a, first), (b, second)] {
        let answer = answer.expect("interleaved response should not time out");
        assert_eq!(answer[..2], q[..2]);
        assert_eq!(ttl(&answer), 350);
        let opt = q.len() + 16;
        assert_eq!(&answer[opt + 5..opt + 9], &0x8000u32.to_be_bytes());
        assert_eq!(answer.len(), opt + 15 + usize::from(PADDING));
    }
    assert!(manager.forward(&query(b'0'), true).await.is_some());
    assert_eq!(hits.load(Ordering::Relaxed), 3);
    task.abort();
}

fn ttl(answer: &[u8]) -> u32 {
    let offset = crate::probe::QUERY.len() + 6;
    u32::from_be_bytes(answer[offset..offset + 4].try_into().unwrap())
}

#[tokio::test]
async fn http_age_limits_first_reply_and_cache_hits() {
    for proto in [Proto::Doh, Proto::Doh3] {
        let hits = Arc::new(AtomicUsize::new(0));
        let (manager, task) = loopback(proto, hits.clone()).await;
        for (tag, age, expected) in [
            (b'0', 0, 600),
            (b'1', 250, 350),
            (b'2', 600, 0),
            (b'3', 900, 0),
            (b'4', 250, 350),
        ] {
            let replies = crate::proxy::resolve_twice(&manager, &query(tag)).await;
            let ttls = replies.map(|answer| {
                let (rcode, tail) = if tag == b'4' {
                    (3, 600u32.to_be_bytes())
                } else {
                    (0, [192, 0, 2, 42])
                };
                assert_eq!(answer[3] & 15, rcode, "{proto:?} age={age}");
                assert!(answer.ends_with(&tail));
                ttl(&answer)
            });
            let n = hits.swap(0, Ordering::Relaxed);
            println!(
                "{proto:?} tag={} Age={age} replies={ttls:?} upstream={n}",
                char::from(tag)
            );
            assert_eq!(ttls, [expected, expected]);
            assert_eq!(n, if expected == 0 { 2 } else { 1 });
        }
        task.abort();
    }
}

#[tokio::test]
async fn concurrent_doh_replies_keep_their_own_age_after_an_http_error() {
    for proto in [Proto::Doh, Proto::Doh3] {
        let hits = Arc::new(AtomicUsize::new(0));
        let (manager, task) = loopback(proto, hits.clone()).await;
        let manager = Arc::new(manager);
        assert!(manager.forward(&query(b'5'), false).await.is_none());
        assert!(
            manager.entries[0]
                .last_failure
                .lock()
                .unwrap()
                .contains("503")
        );
        let mut queries = JoinSet::new();
        for tag in b'a'..=b'p' {
            let manager = manager.clone();
            queries.spawn(async move {
                let q = query(tag);
                let answer = manager.forward(&q, false).await.unwrap();
                assert_eq!(answer[..2], q[..2]);
                assert_eq!(answer[12..q.len()], q[12..]);
                assert_eq!(ttl(&answer), 600 - u32::from(tag - b'a') * 31);
            });
        }
        while let Some(result) = queries.join_next().await {
            result.unwrap();
        }
        assert_eq!(hits.load(Ordering::Relaxed), 17);
        task.abort();
    }
}

#[tokio::test]
async fn doq_and_dot_loopback_multiplex_small_and_large_answers() {
    for proto in [Proto::Dot, Proto::Doq] {
        let hits = Arc::new(AtomicUsize::new(0));
        let (manager, task) = loopback(proto, hits.clone()).await;
        let manager = Arc::new(manager);
        let mut queries = JoinSet::new();
        for tag in *b"0167" {
            let manager = manager.clone();
            queries.spawn(async move {
                let q = query(tag);
                let answer = manager.forward(&q, true).await.unwrap();
                assert_eq!(answer[..2], q[..2]);
                assert_eq!(answer[12..q.len()], q[12..]);
                assert_eq!(ttl(&answer), 600);
                if matches!(tag, b'6' | b'7') {
                    assert_eq!(answer.len(), q.len() + 16 + 15 + usize::from(PADDING));
                }
            });
        }
        while let Some(result) = queries.join_next().await {
            result.unwrap();
        }
        assert_eq!(hits.load(Ordering::Relaxed), 4);
        task.abort();
    }
}

#[tokio::test]
async fn http_status_is_reported_without_echoing_a_private_response_body() {
    for proto in [Proto::Doh, Proto::Doh3] {
        let hits = Arc::new(AtomicUsize::new(0));
        let (manager, task) = loopback(proto, hits.clone()).await;
        assert!(manager.forward(&query(b'8'), false).await.is_none());
        let summary = manager.failure_summary();
        assert!(summary.contains("HTTP 401"), "{proto:?}: {summary}");
        assert!(
            !summary.contains("private-id")
                && !summary.contains("secret")
                && !summary.contains("secret-header-token"),
            "{proto:?} leaked response details: {summary}"
        );
        // Per-request HTTP status error must keep the single loopback connection reusable.
        assert!(manager.forward(&query(b'0'), false).await.is_some());
        assert_eq!(hits.load(Ordering::Relaxed), 2);
        task.abort();
    }
}

#[tokio::test]
async fn tls_hostname_mismatch_does_not_leak_certificate_name_in_failure_summary() {
    for proto in [Proto::Doh, Proto::Doh3, Proto::Dot, Proto::Doq] {
        let alpn: Option<&[u8]> = match proto {
            Proto::Doh => Some(b"h2"),
            Proto::Doh3 => Some(b"h3"),
            Proto::Doq => Some(b"doq"),
            Proto::Dot => None,
            Proto::Legacy => unreachable!(),
        };
        let (client, server) = test_tls_configs_strict(alpn);
        let (addr, task) = match proto {
            Proto::Doh | Proto::Dot => {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let task = tokio::spawn(async move {
                    if let Ok((socket, _)) = listener.accept().await {
                        let _ = tokio_rustls::TlsAcceptor::from(server).accept(socket).await;
                    }
                });
                (addr, task)
            }
            Proto::Doh3 | Proto::Doq => {
                let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let addr = socket.local_addr().unwrap();
                let endpoint = quic_server_endpoint(socket, server);
                let task = tokio::spawn(async move {
                    if let Some(connecting) = endpoint.accept().await {
                        let _ = connecting.await;
                    }
                    drop(endpoint);
                });
                (addr, task)
            }
            Proto::Legacy => unreachable!(),
        };
        // Server certificate is valid for `resolver.test`; dialing `wrong-host.test`
        // forces a real rustls NotValidForNameContext error carrying `resolver.test`.
        let up = Upstream {
            name: "mismatch".into(),
            proto,
            host: "wrong-host.test".into(),
            port: addr.port(),
            path: PATH.into(),
            bootstrap_ip: Some(addr.ip()),
            timeout_ms: 3000,
            ip_stack: IpStack::V4,
        };
        let mut manager = Manager::new(vec![up], &[], vec![]).unwrap();
        let Backend::Encrypted(channel) =
            &mut Arc::get_mut(&mut manager.entries[0]).unwrap().backend
        else {
            unreachable!()
        };
        channel.tls = client;
        assert!(manager.forward(&query(b'0'), false).await.is_none());
        let summary = manager.failure_summary();
        assert!(
            summary.contains("certificate rejected"),
            "{proto:?} expected 'certificate rejected', got: {summary}"
        );
        assert!(
            !summary.contains("resolver.test"),
            "{proto:?} leaked peer certificate name: {summary}"
        );
        task.abort();
    }
}

#[tokio::test]
async fn h3_per_request_stream_reset_preserves_connection() {
    let (client, server) = test_tls_configs(Some(b"h3"));
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let endpoint = quic_server_endpoint(socket, server);
    let hits = Arc::new(AtomicUsize::new(0));
    let server_hits = hits.clone();
    // Accept only one QUIC connection so a torn-down connection cannot succeed on retry.
    let task = tokio::spawn(async move {
        let connecting = endpoint.accept().await.unwrap();
        let quic = connecting.await.unwrap();
        let mut conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
            h3::server::Connection::new(h3_quinn::Connection::new(quic))
                .await
                .unwrap();
        while let Ok(Some(resolver)) = conn.accept().await {
            let (req, mut stream) = resolver.resolve_request().await.unwrap();
            let mut data = Vec::new();
            while let Some(mut chunk) = stream.recv_data().await.unwrap() {
                data.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            if data[13] == b'9' {
                stream.stop_stream(h3::error::Code::H3_REQUEST_REJECTED);
                continue;
            }
            let (head, body) = reply(req, data, addr.port());
            server_hits.fetch_add(1, Ordering::Relaxed);
            stream.send_response(head).await.unwrap();
            stream.send_data(body).await.unwrap();
            stream.finish().await.unwrap();
        }
        drop(endpoint);
    });
    let up = Upstream {
        name: "h3-reset".into(),
        proto: Proto::Doh3,
        host: "resolver.test".into(),
        port: addr.port(),
        path: PATH.into(),
        bootstrap_ip: Some(addr.ip()),
        timeout_ms: 3000,
        ip_stack: IpStack::V4,
    };
    let mut manager = Manager::new(vec![up], &[], vec![]).unwrap();
    let Backend::Encrypted(channel) = &mut Arc::get_mut(&mut manager.entries[0]).unwrap().backend
    else {
        unreachable!()
    };
    channel.tls = client;

    assert!(manager.forward(&query(b'9'), false).await.is_none());
    let summary = manager.failure_summary();
    assert!(summary.contains("HTTP/3 stream"), "{summary}");
    let answer = manager
        .forward(&query(b'0'), false)
        .await
        .expect("subsequent request must reuse the live H3 connection");
    assert_eq!(ttl(&answer), 600);
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    task.abort();
}

pub(super) async fn check_doq_short_response_stop() {
    let (client, server) = test_tls_configs(Some(b"doq"));
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let endpoint = quic_server_endpoint(socket, server);
    let hits = Arc::new(AtomicUsize::new(0));
    let server_hits = hits.clone();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let stop_tx = Arc::new(std::sync::Mutex::new(Some(stop_tx)));
    // Accept only one QUIC connection so a torn-down connection cannot succeed on retry.
    let task = tokio::spawn(async move {
        let connecting = endpoint.accept().await.unwrap();
        let quic = connecting.await.unwrap();
        while let Ok((mut send, mut recv)) = quic.accept_bi().await {
            let server_hits = server_hits.clone();
            let stop_tx = stop_tx.clone();
            tokio::spawn(async move {
                let mut len_buf = [0u8; 2];
                recv.read_exact(&mut len_buf).await.unwrap();
                let mut data = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
                recv.read_exact(&mut data).await.unwrap();
                if data[13] == b'9' {
                    // Send an invalid 4-byte length prefix without finishing so recv.stop()
                    // delivers STOP_SENDING(DOQ_PROTOCOL_ERROR) back to the server.
                    send.write_all(&4u16.to_be_bytes()).await.unwrap();
                    let code = send.stopped().await.ok().flatten();
                    if let Some(tx) = stop_tx.lock().unwrap().take() {
                        let _ = tx.send(code);
                    }
                    return;
                }
                let (_, _, dns) = reply_dns(data, true);
                server_hits.fetch_add(1, Ordering::Relaxed);
                let mut framed = Vec::with_capacity(2 + dns.len());
                framed.extend_from_slice(&(dns.len() as u16).to_be_bytes());
                framed.extend_from_slice(&dns);
                send.write_all(&framed).await.unwrap();
                send.finish().unwrap();
            });
        }
        drop(endpoint);
    });
    let up = Upstream {
        name: "doq-short".into(),
        proto: Proto::Doq,
        host: "resolver.test".into(),
        port: addr.port(),
        path: PATH.into(),
        bootstrap_ip: Some(addr.ip()),
        timeout_ms: 3000,
        ip_stack: IpStack::V4,
    };
    let mut manager = Manager::new(vec![up], &[], vec![]).unwrap();
    let Backend::Encrypted(channel) = &mut Arc::get_mut(&mut manager.entries[0]).unwrap().backend
    else {
        unreachable!()
    };
    channel.tls = client;

    assert!(manager.forward(&query(b'9'), false).await.is_none());
    let summary = manager.failure_summary();
    assert!(
        summary.contains("DoQ response shorter than header"),
        "{summary}"
    );
    let stopped_code = tokio::time::timeout(std::time::Duration::from_secs(2), stop_rx)
        .await
        .expect("server did not observe STOP_SENDING in time")
        .expect("server task dropped STOP_SENDING channel");
    assert_eq!(
        stopped_code,
        Some(quinn::VarInt::from_u32(0x2)),
        "expected STOP_SENDING(DOQ_PROTOCOL_ERROR = 0x2)"
    );
    let answer = manager
        .forward(&query(b'0'), false)
        .await
        .expect("subsequent request must reuse the live DoQ connection");
    assert_eq!(ttl(&answer), 600);
    assert_eq!(hits.load(Ordering::Relaxed), 1);
    task.abort();
}

#[tokio::test]
#[ignore = "manual warm HTTP/2, HTTP/3, DoT and DoQ encrypted round-trip benchmark"]
async fn benchmark_doh_loopback() {
    use std::time::Instant;

    for proto in [Proto::Doh, Proto::Doh3, Proto::Dot, Proto::Doq] {
        let hits = Arc::new(AtomicUsize::new(0));
        let (manager, task) = loopback(proto, hits.clone()).await;
        for (tags, pairs) in [(*b"01", 512), (*b"67", 64)] {
            let [a, b] = tags.map(query);
            let mut times = [0.; 7];
            let mut size = 0;
            for time in &mut times {
                let start = Instant::now();
                for _ in 0..pairs {
                    let (x, y) = tokio::join!(manager.forward(&a, true), manager.forward(&b, true));
                    let (x, y) = (x.unwrap(), y.unwrap());
                    assert_eq!(x[..2], a[..2]);
                    assert_eq!(y[..2], b[..2]);
                    let expected_first = if matches!(proto, Proto::Doh | Proto::Doh3) {
                        if tags[0] == b'0' { 600 } else { 350 }
                    } else {
                        600
                    };
                    let expected_second = if matches!(proto, Proto::Doh | Proto::Doh3) {
                        350
                    } else {
                        600
                    };
                    assert_eq!(ttl(&x), expected_first);
                    assert_eq!(ttl(&y), expected_second);
                    assert_eq!(x.len(), y.len());
                    size = x.len();
                }
                *time = start.elapsed().as_secs_f64() * 1e6 / (2 * pairs) as f64;
            }
            assert_eq!(hits.swap(0, Ordering::Relaxed), 14 * pairs);
            times.sort_by(f64::total_cmp);
            println!(
                "{proto:?} loopback bytes={size} us/query median={:.2} samples={times:.2?}",
                times[3]
            );
        }
        task.abort();
        let _ = task.await;
    }
}

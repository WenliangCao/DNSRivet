//! Exercise the TLS/QUIC clients and the ordinary proxy cache on loopback.
use super::tests::test_tls_configs;
use crate::config::{IpStack, Proto, Upstream};
use crate::upstream::{Backend, Manager};
use bytes::{Buf, Bytes};
use hickory_net::h3::h3_server::H3Server;
use http::{Request, Response};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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

fn reply(req: Request<()>, mut dns: Vec<u8>, port: u16) -> (Response<()>, Bytes) {
    assert_eq!(req.method(), "POST");
    assert_eq!(req.uri().path_and_query().unwrap().as_str(), PATH);
    assert_eq!(req.uri().port_u16(), Some(port));
    assert_eq!(req.uri().host(), Some("resolver.test"));
    assert_eq!(req.headers()["accept"], "application/dns-message");
    assert_eq!(req.headers()["content-type"], "application/dns-message");
    let tag = dns[13];
    assert_eq!(&dns[..2], &[0, 0]);
    assert_eq!(&dns[2..], &query(tag)[2..]);
    let age = match tag {
        b'0' => 0,
        b'1' | b'4' | b'6' | b'7' => 250,
        b'2' => 600,
        b'3' => 900,
        b'5' => {
            return (
                Response::builder().status(503).body(()).unwrap(),
                Bytes::from_static(b"unavailable"),
            );
        }
        b'a'..=b'p' => u32::from(tag - b'a') * 31,
        _ => unreachable!(),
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
    let head = Response::builder()
        .header("content-type", "application/dns-message")
        .header("content-length", dns.len())
        .header("age", age.to_string())
        .body(())
        .unwrap();
    (head, dns.into())
}

// Each server accepts exactly one connection. A redial cannot satisfy the test.
async fn loopback(proto: Proto, hits: Arc<AtomicUsize>) -> (Manager, JoinHandle<()>) {
    let alpn: &[u8] = if proto == Proto::Doh { b"h2" } else { b"h3" };
    let (client, server) = test_tls_configs(Some(alpn));
    let (addr, task) = if proto == Proto::Doh {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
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
    } else {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let mut h3 = H3Server::with_socket_and_tls_config(socket, server).unwrap();
        let task = tokio::spawn(async move {
            let (mut conn, _) = h3.accept().await.unwrap().unwrap();
            while let Some(req) = conn.accept().await {
                let (req, mut stream) = req.unwrap();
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
#[ignore = "manual warm HTTP/2 and HTTP/3 encrypted round-trip benchmark"]
async fn benchmark_doh_loopback() {
    use std::time::Instant;

    for proto in [Proto::Doh, Proto::Doh3] {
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
                    assert_eq!(ttl(&x), if tags[0] == b'0' { 600 } else { 350 });
                    assert_eq!(ttl(&y), 350);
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

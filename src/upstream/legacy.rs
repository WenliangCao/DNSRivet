//! Plain DNS over UDP/TCP port 53 (`legacy` upstream type).
//!
//! UDP first; TCP only to chase a TC-truncated response, and only for TCP
//! clients (UDP clients get the TC bit passed through and retry themselves).

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use socket2::SockRef;
use std::cell::RefCell;
use std::io::{ErrorKind, IoSlice};
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, Interest};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};

const MAX_UDP_RESPONSE: usize = 4096;

/// Thread-local CSPRNG byte buffer refilled from `SystemRandom` every 2,048 IDs.
/// AWS-LC generates the bytes from an OS seed. Each is consumed at most once.
struct IdPool {
    bytes: [u8; 4096],
    pos: usize,
}

impl IdPool {
    const fn new() -> Self {
        Self {
            bytes: [0; 4096],
            pos: 4096,
        }
    }

    fn next_id(&mut self) -> Result<[u8; 2], &'static str> {
        if self.pos + 2 > self.bytes.len() {
            SystemRandom::new()
                .fill(&mut self.bytes)
                .map_err(|_| "DNS ID randomization failed")?;
            self.pos = 0;
        }
        let id = [self.bytes[self.pos], self.bytes[self.pos + 1]];
        self.pos += 2;
        Ok(id)
    }
}

thread_local! {
    static ID_POOL: RefCell<IdPool> = const { RefCell::new(IdPool::new()) };
    static RECV_BUF: RefCell<[u8; MAX_UDP_RESPONSE + 1]> =
        const { RefCell::new([0u8; MAX_UDP_RESPONSE + 1]) };
}

pub async fn query(addr: SocketAddr, query: &[u8], tcp_retry: bool) -> Result<Vec<u8>, String> {
    let response = query_udp(addr, query).await?;
    if is_truncated(&response) && tcp_retry {
        return Box::pin(query_tcp(addr, query)).await;
    }
    Ok(response)
}

pub(super) async fn query_with_deadline(
    addr: SocketAddr,
    query: &[u8],
    tcp_retry: bool,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, String> {
    let response = exchange_udp(addr, query, true, None, deadline).await?;
    if is_truncated(&response) && tcp_retry {
        return Box::pin(query_tcp_deadline(addr, query, deadline)).await;
    }
    Ok(response)
}

async fn query_tcp_deadline(
    addr: SocketAddr,
    query: &[u8],
    deadline: Option<Instant>,
) -> Result<Vec<u8>, String> {
    match deadline {
        Some(at) => tokio::time::timeout_at(at.into(), query_tcp(addr, query))
            .await
            .unwrap_or_else(|_| Err("timeout".into())),
        None => query_tcp(addr, query).await,
    }
}

/// Keep both UDP and any truncated-answer TCP retry on the selected link.
/// A missing interface is an error. Never retry on the default route.
pub async fn query_scoped(
    addr: SocketAddr,
    query: &[u8],
    tcp_retry: bool,
    interface: NonZeroU32,
) -> Result<Vec<u8>, String> {
    let response = exchange_udp(addr, query, true, Some(interface), None).await?;
    if is_truncated(&response) && tcp_retry {
        return Box::pin(query_scoped_tcp(addr, query, interface)).await;
    }
    Ok(response)
}

async fn query_scoped_tcp(
    addr: SocketAddr,
    query: &[u8],
    interface: NonZeroU32,
) -> Result<Vec<u8>, String> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .map_err(|e| e.to_string())?;
    bind_interface(&socket, addr, interface)?;
    let stream = socket.connect(addr).await.map_err(|e| e.to_string())?;
    exchange_tcp(stream, query).await
}

fn bind_interface(
    socket: &impl AsFd,
    addr: SocketAddr,
    interface: NonZeroU32,
) -> Result<(), String> {
    let socket = SockRef::from(socket);
    if addr.is_ipv4() {
        socket.bind_device_by_index_v4(Some(interface))
    } else {
        socket.bind_device_by_index_v6(Some(interface))
    }
    .map_err(|err| format!("bind DNS to interface {interface}: {err}"))
}

/// Whether a response has the TC bit set (RFC 1035 §4.1.1).
pub fn is_truncated(response: &[u8]) -> bool {
    response.len() >= 12 && response[2] & 0x02 != 0
}

fn random_id(query: &[u8]) -> Result<[u8; 2], String> {
    if query.len() < 12 {
        return Err("query shorter than DNS header".into());
    }
    ID_POOL.with(|pool| pool.borrow_mut().next_id().map_err(String::from))
}

pub async fn query_udp(addr: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    query_udp_with_retry(addr, query, true).await
}

// Bootstrap already switches to TCP after one second. Return the exchange
// directly to avoid retaining another set of arguments while suspended.
pub(super) fn query_udp_with_retry(
    addr: SocketAddr,
    query: &[u8],
    retry_udp: bool,
) -> impl Future<Output = Result<Vec<u8>, String>> {
    exchange_udp(addr, query, retry_udp, None, None)
}

// Connecting an unbound UDP socket selects a new ephemeral port and
// filters replies by peer. Never share the socket across transactions.
fn connected_udp(addr: SocketAddr, interface: Option<NonZeroU32>) -> std::io::Result<UdpSocket> {
    let socket = super::udp_socket(addr)?;
    socket.set_nonblocking(true)?;
    if let Some(index) = interface {
        bind_interface(&socket, addr, index).map_err(std::io::Error::other)?;
    }
    socket.connect(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

fn try_recv_matching(
    sock: &UdpSocket,
    id: [u8; 2],
    query: &[u8],
) -> Result<Option<Vec<u8>>, String> {
    RECV_BUF.with(|cell| {
        let mut buf = cell.borrow_mut();
        let n = match sock.try_recv(&mut buf[..]) {
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        // Accept only a datagram matching our ID and our question (RFC 5452);
        // keep waiting on anything else so the genuine reply can still arrive.
        if n >= 12 && buf[..2] == id && crate::wire::validate_response(query, &buf[..n]).is_ok() {
            let mut buf = buf[..n].to_vec();
            if n > MAX_UDP_RESPONSE {
                crate::wire::truncate_to(&mut buf, MAX_UDP_RESPONSE, query);
                // Keep the post-mutation response guarantee at this boundary.
                crate::wire::validate_response(query, &buf)
                    .map_err(|err| format!("truncated udp response rejected: {err}"))?;
            }
            buf[..2].copy_from_slice(&query[..2]);
            return Ok(Some(buf));
        }
        Ok(None)
    })
}

async fn exchange_udp(
    addr: SocketAddr,
    query: &[u8],
    retry_udp: bool,
    interface: Option<NonZeroU32>,
    deadline: Option<Instant>,
) -> Result<Vec<u8>, String> {
    let sock = connected_udp(addr, interface).map_err(|e| e.to_string())?;
    let id = random_id(query)?;
    // A single datagram, with the same transaction ID and payload on retry.
    // Keep just the two ID bytes while waiting for a reply.
    let send =
        || SockRef::from(&sock).send_vectored(&[IoSlice::new(&id), IoSlice::new(&query[2..])]);
    if let Err(err) = send() {
        if err.kind() != ErrorKind::WouldBlock {
            return Err(err.to_string());
        }
        sock.async_io(Interest::WRITABLE, send)
            .await
            .map_err(|e| e.to_string())?;
    }
    let retry_at = retry_udp.then(|| Instant::now() + Duration::from_secs(1));
    let mut resent = !retry_udp;
    let first_wakeup = match (retry_at, deadline) {
        (Some(r), Some(d)) => Some(r.min(d)),
        (Some(r), None) => Some(r),
        (None, Some(d)) => Some(d),
        (None, None) => None,
    };
    let mut has_timer = first_wakeup.is_some();
    let timer = tokio::time::sleep_until(first_wakeup.unwrap_or_else(Instant::now).into());
    tokio::pin!(timer);
    loop {
        tokio::select! {
            biased;
            ready = sock.readable() => ready.map_err(|e| e.to_string())?,
            () = &mut timer, if has_timer => {
                if deadline.is_some_and(|at| Instant::now() >= at) {
                    return Err("timeout".into());
                }
                if !resent {
                    if let Err(err) = send() {
                        if err.kind() != ErrorKind::WouldBlock {
                            return Err(err.to_string());
                        }
                        sock.async_io(Interest::WRITABLE, send).await.map_err(|e| e.to_string())?;
                    }
                    resent = true;
                    if let Some(at) = deadline {
                        timer.as_mut().reset(at.into());
                    } else {
                        has_timer = false;
                    }
                    continue;
                }
                has_timer = false;
                continue;
            }
        };
        if let Some(reply) = try_recv_matching(&sock, id, query)? {
            return Ok(reply);
        }
    }
}

pub async fn query_tcp(addr: SocketAddr, query: &[u8]) -> Result<Vec<u8>, String> {
    let stream = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    exchange_tcp(stream, query).await
}

async fn exchange_tcp(mut stream: TcpStream, query: &[u8]) -> Result<Vec<u8>, String> {
    let len = u16::try_from(query.len()).map_err(|_| "query too large".to_string())?;
    let mut framed = Vec::with_capacity(2 + query.len());
    framed.extend_from_slice(&len.to_be_bytes());
    framed.extend_from_slice(&random_id(query)?);
    framed.extend_from_slice(&query[2..]);
    stream.write_all(&framed).await.map_err(|e| e.to_string())?;

    let size = stream.read_u16().await.map_err(|e| e.to_string())?;
    let mut response = vec![0u8; usize::from(size)];
    stream
        .read_exact(&mut response)
        .await
        .map_err(|e| e.to_string())?;
    // TCP has no stray-datagram problem, but the ID must still round-trip
    // and, as over UDP, the response must answer our question (RFC 5452).
    if response.len() < 12 || response[..2] != framed[2..4] {
        return Err("tcp response ID mismatch".into());
    }
    crate::wire::validate_response(query, &response)
        .map_err(|e| format!("tcp response rejected: {e}"))?;
    response[..2].copy_from_slice(&query[..2]);
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn query_bytes(id: u16) -> Vec<u8> {
        let mut message = Vec::from(id.to_be_bytes());
        message.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        message.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1]);
        message
    }

    fn query_with_edns() -> Vec<u8> {
        let mut message = query_bytes(0x1234);
        message[11] = 1;
        message.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 6, 0, 12, 0, 2, 0, 0]);
        message
    }

    #[tokio::test]
    async fn verify_udp_transactions() {
        // Hold both replies back until both requests are on the wire. Every
        // combination must keep two live ports and restore the correct ID.
        let mut runs = 0;
        for local in ["127.0.0.1:0", "[::1]:0"] {
            let server = UdpSocket::bind(local).await.unwrap();
            let addr = server.local_addr().unwrap();
            let lo = NonZeroU32::new(nix::net::if_::if_nametoindex("lo0").unwrap()).unwrap();
            for scope in [None, Some(lo)] {
                for reverse in [false, true] {
                    let a = query_bytes(17);
                    let mut b = query_bytes(18);
                    b[13] = b'b';
                    let reply = async {
                        let mut packets = Vec::new();
                        for _ in 0..2 {
                            let mut buf = [0; 64];
                            let (n, source) = server.recv_from(&mut buf).await.unwrap();
                            buf[2] |= 0x80;
                            packets.push((buf[..n].to_vec(), source));
                        }
                        assert_ne!(packets[0].1.port(), packets[1].1.port());
                        packets.sort_by_key(|(packet, _)| packet[13]);
                        if reverse {
                            packets.reverse();
                        }
                        for (bytes, peer) in packets {
                            server.send_to(&bytes, peer).await.unwrap();
                        }
                    };
                    let (x, y, ()) = tokio::time::timeout(Duration::from_secs(2), async {
                        tokio::join!(
                            exchange_udp(addr, &a, false, scope, None),
                            exchange_udp(addr, &b, false, scope, None),
                            reply
                        )
                    })
                    .await
                    .unwrap();
                    for (mut expected, actual) in [(a, x), (b, y)] {
                        expected[2] |= 0x80;
                        assert_eq!(actual.unwrap(), expected);
                    }
                    runs += 1;
                }
            }
        }
        assert_eq!(runs, 8);
    }

    #[tokio::test]
    async fn scoped_queries_bind_udp_and_tcp_and_reject_a_missing_link() {
        let index = NonZeroU32::new(nix::net::if_::if_nametoindex("lo0").unwrap()).unwrap();
        for local in ["127.0.0.1:0", "[::1]:0"] {
            let (addr, udp, tcp) = crate::test_dns::bind_tokio(local);
            let query = query_bytes(17);
            assert!(
                tokio::time::timeout(
                    Duration::from_secs(1),
                    query_scoped(addr, &query, true, NonZeroU32::MAX)
                )
                .await
                .unwrap()
                .is_err()
            );
            assert!(udp.try_recv_from(&mut [0; 512]).is_err());
            let task = tokio::spawn(async move {
                let mut buf = [0; 512];
                let (n, peer) = udp.recv_from(&mut buf).await.unwrap();
                buf[2] |= 0x82;
                udp.send_to(&buf[..n], peer).await.unwrap();
                let (mut stream, _) = tcp.accept().await.unwrap();
                let n = stream.read_u16().await.unwrap();
                stream.read_exact(&mut buf[..usize::from(n)]).await.unwrap();
                buf[2] |= 0x80;
                stream.write_u16(n).await.unwrap();
                stream.write_all(&buf[..usize::from(n)]).await.unwrap();
            });
            let reply = tokio::time::timeout(
                Duration::from_secs(2),
                query_scoped(addr, &query, true, index),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(reply[..2], query[..2]);
            assert!(!is_truncated(&reply));
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn verify_udp_payload() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let mut buf = [0; 4097];
        for len in 0..12 {
            assert!(random_id(&buf[..len]).is_err());
        }
        // Every EDNS padding length up to the listener limit. Keep the TC
        // bit set so a UDP client must receive the exact upstream bytes.
        let mut request = query_with_edns();
        request.truncate(request.len() - 2);
        let header = request.len();
        for len in header..=4096 {
            let padding = (len - header) as u16;
            request[header - 6..header - 4].copy_from_slice(&(4 + padding).to_be_bytes());
            request[header - 2..header].copy_from_slice(&padding.to_be_bytes());
            request.resize(len, 0);
            let respond = async {
                let (n, peer) = socket.recv_from(&mut buf).await.unwrap();
                assert_eq!(n, len);
                assert_eq!(&buf[2..n], &request[2..]);
                buf[2] |= 0x82;
                buf[3] |= 0x80;
                socket.send_to(&buf[..n], peer).await.unwrap();
            };
            let (received, ()) = tokio::time::timeout(Duration::from_secs(2), async {
                tokio::join!(query(addr, &request, false), respond)
            })
            .await
            .unwrap();
            buf[..2].copy_from_slice(&request[..2]);
            assert_eq!(received.unwrap(), &buf[..len]);
        }
    }

    #[tokio::test]
    async fn tcp_retry_preserves_query_and_response_bytes() {
        let (addr, socket, listener) = crate::test_dns::bind_tokio("127.0.0.1:0");
        let request = query_with_edns();
        let mut response = request.clone();
        response[2] |= 0x80;
        response[3] |= 0x80;
        let expected_request = request.clone();
        let sent_response = response.clone();
        let responder = tokio::spawn(async move {
            let mut received = [0u8; 512];
            let (n, peer) = socket.recv_from(&mut received).await.unwrap();
            assert_eq!(&received[2..n], &expected_request[2..]);
            let mut truncated = sent_response.clone();
            truncated[2] |= 0x02;
            truncated[..2].copy_from_slice(&received[..2]);
            socket.send_to(&truncated, peer).await.unwrap();

            let (mut stream, _) = listener.accept().await.unwrap();
            let mut len = [0; 2];
            stream.read_exact(&mut len).await.unwrap();
            assert_eq!(u16::from_be_bytes(len) as usize, expected_request.len());
            stream.read_exact(&mut received[..n]).await.unwrap();
            assert_eq!(&received[2..n], &expected_request[2..]);
            let mut sent_response = sent_response;
            sent_response[..2].copy_from_slice(&received[..2]);
            stream
                .write_all(&(sent_response.len() as u16).to_be_bytes())
                .await
                .unwrap();
            stream.write_all(&sent_response).await.unwrap();
        });

        let received = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            query(addr, &request, true),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(received, response);
        responder.await.unwrap();
    }

    fn response_of_size(request: &[u8], size: usize) -> Vec<u8> {
        let mut response = request.to_vec();
        response[2] |= 0x80;
        response[6..8].copy_from_slice(&1u16.to_be_bytes());
        // A NULL RR can carry arbitrary octets, including an exact 4096-byte packet.
        response.extend_from_slice(&[0xc0, 0x0c, 0, 10, 0, 1, 0, 0, 0, 60]);
        let data_len = u16::try_from(size - response.len() - 2).unwrap();
        response.extend_from_slice(&data_len.to_be_bytes());
        response.resize(size, 0);
        response
    }

    #[tokio::test]
    async fn oversized_udp_responses_are_marked_truncated_and_tcp_gets_the_full_answer() {
        for size in [4096, 4097, 6344] {
            for tcp_retry in [false, true] {
                let (addr, socket, listener) = crate::test_dns::bind_tokio("127.0.0.1:0");
                let request = query_bytes(0x1234);
                let full = response_of_size(&request, size);
                let sent = full.clone();
                let responder = tokio::spawn(async move {
                    let mut received = [0; 512];
                    let (_, peer) = socket.recv_from(&mut received).await.unwrap();
                    let mut sent = sent;
                    sent[..2].copy_from_slice(&received[..2]);
                    socket.send_to(&sent, peer).await.unwrap();
                    if size > 4096 && tcp_retry {
                        let (mut stream, _) = listener.accept().await.unwrap();
                        let len = stream.read_u16().await.unwrap();
                        stream
                            .read_exact(&mut received[..usize::from(len)])
                            .await
                            .unwrap();
                        sent[..2].copy_from_slice(&received[..2]);
                        stream.write_u16(sent.len() as u16).await.unwrap();
                        stream.write_all(&sent).await.unwrap();
                    }
                });
                let response = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    query(addr, &request, tcp_retry),
                )
                .await
                .unwrap()
                .unwrap();
                if size <= 4096 || tcp_retry {
                    assert_eq!(response, full);
                } else {
                    assert!(is_truncated(&response));
                    assert_eq!(response.len(), request.len());
                    assert_eq!(&response[6..12], &[0; 6]);
                    crate::wire::validate_response(&request, &response).unwrap();
                }
                responder.await.unwrap();
            }
        }
    }

    #[tokio::test]
    async fn forward_question_pointer_is_ignored_before_accepting_a_valid_reply() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let request = query_bytes(0x1234);
        let sent = request.clone();
        let responder = tokio::spawn(async move {
            let mut received = [0; 512];
            let (_, peer) = socket.recv_from(&mut received).await.unwrap();
            let mut invalid = sent[..12].to_vec();
            invalid[2] |= 0x80;
            invalid[..2].copy_from_slice(&received[..2]);
            invalid[7] = 1;
            invalid.extend_from_slice(&[0xc0, 18, 0, 1, 0, 1]);
            invalid.extend_from_slice(&[1, b'a', 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
            socket.send_to(&invalid, peer).await.unwrap();

            let mut valid = sent[..12].to_vec();
            valid[2] |= 0x80;
            valid[..2].copy_from_slice(&received[..2]);
            valid[7] = 1;
            valid.extend_from_slice(&sent[12..]);
            valid.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
            socket.send_to(&valid, peer).await.unwrap();
        });
        let result =
            tokio::time::timeout(std::time::Duration::from_secs(1), query_udp(addr, &request))
                .await
                .unwrap();
        assert!(result.unwrap().len() > request.len());
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn failed_tcp_retry_is_an_upstream_failure_not_a_truncated_tcp_answer() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let responder = tokio::spawn(async move {
            let mut received = [0; 512];
            let (n, peer) = socket.recv_from(&mut received).await.unwrap();
            received[2] |= 0x82;
            socket.send_to(&received[..n], peer).await.unwrap();
        });
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            query(addr, &query_bytes(1), true),
        )
        .await
        .unwrap();
        assert!(result.is_err());
        responder.await.unwrap();
    }

    async fn tcp_responder(wrong_id: bool, wrong_question: bool) -> std::net::SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut lenbuf = [0u8; 2];
            stream.read_exact(&mut lenbuf).await.unwrap();
            let mut received = vec![0u8; u16::from_be_bytes(lenbuf) as usize];
            stream.read_exact(&mut received).await.unwrap();
            if wrong_id {
                received[0] ^= 1;
            }
            received[2] |= 0x80;
            if wrong_question {
                received[13] = b'z';
            }
            let len = u16::try_from(received.len()).unwrap();
            stream.write_all(&len.to_be_bytes()).await.unwrap();
            stream.write_all(&received).await.unwrap();
        });
        addr
    }

    #[tokio::test]
    async fn tcp_accepts_matching_id() {
        let addr = tcp_responder(false, false).await;
        let response = query_tcp(addr, &query_bytes(0x1234)).await.unwrap();
        assert_eq!(&response[..2], &0x1234u16.to_be_bytes());
    }

    #[tokio::test]
    async fn tcp_rejects_id_mismatch() {
        let addr = tcp_responder(true, false).await;
        let err = query_tcp(addr, &query_bytes(0x1234)).await.unwrap_err();
        assert!(err.contains("ID mismatch"));
    }

    #[tokio::test]
    async fn tcp_rejects_answer_to_a_different_question() {
        let addr = tcp_responder(false, true).await;
        let err = query_tcp(addr, &query_bytes(0x1234)).await.unwrap_err();
        assert!(err.contains("rejected"), "{err}");
    }
    #[test]
    fn id_pool_refills_across_buffer_boundaries_without_reusing_bytes() {
        let mut pool = IdPool::new();
        let mut counts = [0u32; 256];
        for _ in 0..4_500 {
            let [a, b] = pool.next_id().unwrap();
            counts[usize::from(a)] += 1;
            counts[usize::from(b)] += 1;
        }
        // Every byte value should appear across 9,000 CSPRNG bytes.
        assert!(counts.iter().all(|&c| c > 0));
    }

    #[tokio::test]
    async fn udp_retries_a_lost_packet_and_restores_the_client_id() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let request = query_bytes(0x1234);
        let responder = tokio::spawn(async move {
            let mut first = [0; 512];
            let (n, peer) = socket.recv_from(&mut first).await.unwrap();
            let mut second = [0; 512];
            let (m, again) = socket.recv_from(&mut second).await.unwrap();
            assert_eq!(peer, again);
            assert_eq!(&first[..n], &second[..m]);
            second[2] |= 0x80;
            socket.send_to(&second[..m], peer).await.unwrap();
        });
        let answer = tokio::time::timeout(Duration::from_secs(2), query_udp(addr, &request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&answer[..2], &request[..2]);
        responder.await.unwrap();
    }
}

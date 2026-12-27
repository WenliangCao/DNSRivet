//! Direct DNS-over-HTTPS (HTTP/2 and HTTP/3, RFC 8484) without full DNS message
//! tree parsing or re-encoding. Retains HTTP response headers for RFC 8484 §5.1 aging.

use super::{
    AliveGuard, RequestError, SendFailure, classify_quic_error, classify_tcp_connect_error,
    classify_tls_io_error,
};
use crate::config::{Proto, Upstream};
use crate::wire;
use bytes::{Buf, Bytes};
use http::header::HeaderValue;
use http::{HeaderMap, Request, StatusCode, Uri, Version, header, response::Parts};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

const DNS: &str = "application/dns-message";
const DNS_HEADER: HeaderValue = HeaderValue::from_static(DNS);
const MAX_DNS_MESSAGE: usize = u16::MAX as usize;

#[derive(Clone)]
pub(super) struct H2Client {
    inner: Arc<H2Inner>,
}

struct H2Inner {
    uri: Uri,
    sender: h2::client::SendRequest<Bytes>,
}

#[derive(Clone)]
pub(super) struct H3Client {
    inner: Arc<H3Inner>,
}

struct H3Inner {
    uri: Uri,
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    conn: quinn::Connection,
}

impl Drop for H3Inner {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
    }
}

fn build_uri(up: &Upstream) -> Result<Uri, &'static str> {
    let authority = if up.port == 443 {
        up.host.clone()
    } else {
        format!("{}:{}", up.host, up.port)
    };
    Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(up.path.as_str())
        .build()
        .map_err(|_| "invalid DoH URL")
}

pub(super) async fn connect_h2(
    up: &Upstream,
    tls: &rustls::ClientConfig,
    addr: SocketAddr,
) -> Result<(H2Client, Arc<AtomicBool>), &'static str> {
    let uri = build_uri(up)?;
    let mut tls = tls.clone();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let name =
        rustls::pki_types::ServerName::try_from(up.host.clone()).map_err(|_| "invalid DoH host")?;
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|err| classify_tcp_connect_error(&err))?;
    let _ = tcp.set_nodelay(true);
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(name, tcp)
        .await
        .map_err(|err| classify_tls_io_error(&err))?;
    let (sender, driver) = h2::client::Builder::new()
        .enable_push(false)
        .handshake(tls)
        .await
        .map_err(|_| "HTTP/2 handshake failed")?;
    let alive = Arc::new(AtomicBool::new(true));
    let guard = AliveGuard(alive.clone());
    tokio::spawn(async move {
        let _guard = guard;
        let _ = driver.await;
    });
    Ok((
        H2Client {
            inner: Arc::new(H2Inner { uri, sender }),
        },
        alive,
    ))
}

pub(super) async fn connect_h3(
    up: &Upstream,
    tls: &rustls::ClientConfig,
    addr: SocketAddr,
) -> Result<(H3Client, Arc<AtomicBool>), &'static str> {
    debug_assert_eq!(up.proto, Proto::Doh3);
    let uri = build_uri(up)?;
    let mut tls = tls.clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|_| "quic tls config failed")?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0)
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(4u32.into());
    config.transport_config(Arc::new(transport));
    let local: SocketAddr = if addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let endpoint = quinn::Endpoint::client(local).map_err(|_| "quic bind failed")?;
    let quic = endpoint
        .connect_with(config, addr, &up.host)
        .map_err(|_| "quic connect failed")?
        .await
        .map_err(|err| classify_quic_error(&err))?;
    let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(quic.clone()))
        .await
        .map_err(|_| "HTTP/3 connection failed")?;
    let alive = Arc::new(AtomicBool::new(true));
    let guard = AliveGuard(alive.clone());
    tokio::spawn(async move {
        let _guard = guard;
        let _endpoint = endpoint;
        driver.wait_idle().await;
    });
    Ok((
        H3Client {
            inner: Arc::new(H3Inner {
                uri,
                sender,
                conn: quic,
            }),
        },
        alive,
    ))
}

/// Zero the 2-byte DNS message ID per RFC 8484 §4.1 without parsing.
fn zero_id_body(query: &Bytes) -> Bytes {
    if query.len() >= 2 && query[0] == 0 && query[1] == 0 {
        return query.clone();
    }
    let mut buf = Vec::with_capacity(query.len());
    buf.extend_from_slice(&[0, 0]);
    if query.len() > 2 {
        buf.extend_from_slice(&query[2..]);
    }
    Bytes::from(buf)
}

fn post_request(uri: &Uri, version: Version, body_len: usize) -> Result<Request<()>, SendFailure> {
    let mut req = Request::post(uri.clone())
        .version(version)
        .body(())
        .map_err(|_| SendFailure::Request(RequestError::Static("invalid DoH request")))?;
    let headers = req.headers_mut();
    headers.reserve(3);
    headers.insert(header::CONTENT_TYPE, DNS_HEADER);
    headers.insert(header::ACCEPT, DNS_HEADER);
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(body_len));
    Ok(req)
}

impl H2Client {
    pub(super) async fn send(&self, query: &Bytes) -> Result<Vec<u8>, SendFailure> {
        let mut sender = self
            .inner
            .sender
            .clone()
            .ready()
            .await
            .map_err(classify_h2_error)?;
        let body = zero_id_body(query);
        let request = post_request(&self.inner.uri, Version::HTTP_2, body.len())?;
        let (reply, mut stream) = sender
            .send_request(request, false)
            .map_err(classify_h2_error)?;
        drop(sender);
        stream.send_data(body, true).map_err(classify_h2_error)?;
        drop(stream);
        let (parts, mut recv) = reply.await.map_err(classify_h2_error)?.into_parts();
        let (expected_len, age) = check_response_headers(&parts)?;
        drop(parts);
        let mut bytes = Vec::with_capacity(expected_len.unwrap_or(0).min(4096));
        while let Some(chunk) = recv.data().await {
            let frame = chunk.map_err(classify_h2_error)?;
            // Return HTTP/2 connection flow-control credit as frames arrive so
            // interleaved replies cannot deadlock the shared connection window.
            recv.flow_control()
                .release_capacity(frame.len())
                .map_err(classify_h2_error)?;
            append_bounded(&mut bytes, &frame)?;
        }
        finalize_body(age, bytes, expected_len)
    }
}

impl H3Client {
    pub(super) async fn send(&self, query: &Bytes) -> Result<Vec<u8>, SendFailure> {
        let body = zero_id_body(query);
        let request = post_request(&self.inner.uri, Version::HTTP_3, body.len())?;
        let mut sender = self.inner.sender.clone();
        let mut stream = sender
            .send_request(request)
            .await
            .map_err(|err| self.classify_h3_error(err))?;
        stream
            .send_data(body)
            .await
            .map_err(|err| self.classify_h3_error(err))?;
        stream
            .finish()
            .await
            .map_err(|err| self.classify_h3_error(err))?;
        let (parts, ()) = stream
            .recv_response()
            .await
            .map_err(|err| self.classify_h3_error(err))?
            .into_parts();
        let (expected_len, age) = check_response_headers(&parts)?;
        drop(parts);
        let mut bytes = Vec::with_capacity(expected_len.unwrap_or(0).min(4096));
        while let Some(mut chunk) = stream
            .recv_data()
            .await
            .map_err(|err| self.classify_h3_error(err))?
        {
            while chunk.has_remaining() {
                let slice = chunk.chunk();
                append_bounded(&mut bytes, slice)?;
                let n = slice.len();
                chunk.advance(n);
            }
        }
        finalize_body(age, bytes, expected_len)
    }

    fn classify_h3_error(&self, err: h3::error::StreamError) -> SendFailure {
        if self.inner.conn.close_reason().is_some() {
            return SendFailure::Transport("connection closed");
        }
        match err {
            h3::error::StreamError::StreamError { .. } => {
                SendFailure::Request(RequestError::Static("HTTP/3 stream error"))
            }
            h3::error::StreamError::RemoteTerminate { .. } => {
                SendFailure::Request(RequestError::Static("HTTP/3 stream reset"))
            }
            h3::error::StreamError::HeaderTooBig { .. } => {
                SendFailure::Request(RequestError::Static("HTTP/3 header too large"))
            }
            // ConnectionError, RemoteClosing, Undefined, and any future variants
            // tear down and redial the HTTP/3 connection.
            _ => SendFailure::Transport("connection closed"),
        }
    }
}

fn classify_h2_error(err: h2::Error) -> SendFailure {
    if err.is_go_away() || err.is_io() {
        return SendFailure::Transport("connection closed");
    }
    if err.is_reset() {
        return SendFailure::Request(RequestError::Static("HTTP/2 stream reset"));
    }
    SendFailure::Transport("connection closed")
}

fn check_response_headers(parts: &Parts) -> Result<(Option<usize>, u64), SendFailure> {
    // The POST asks for no range, so a 206 body is incomplete (RFC 9110 §15.3.7).
    if !parts.status.is_success() || parts.status == StatusCode::PARTIAL_CONTENT {
        return Err(SendFailure::Request(RequestError::HttpStatus(
            parts.status.as_u16(),
        )));
    }
    let headers = &parts.headers;
    // Every field counts: a second, different type contradicts the first.
    if headers
        .get_all(header::CONTENT_TYPE)
        .iter()
        .any(|value| !value.as_bytes().eq_ignore_ascii_case(DNS.as_bytes()))
    {
        return Err(SendFailure::Request(RequestError::Static(
            "invalid content-type",
        )));
    }
    let length = headers
        .get(header::CONTENT_LENGTH)
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
                .ok_or(SendFailure::Request(RequestError::Static(
                    "invalid content-length",
                )))
        })
        .transpose()?;
    if length.is_some_and(|n| n > MAX_DNS_MESSAGE) {
        return Err(SendFailure::Request(RequestError::Static(
            "response too large",
        )));
    }
    Ok((length, age_seconds(headers)))
}

fn append_bounded(bytes: &mut Vec<u8>, chunk: &[u8]) -> Result<(), SendFailure> {
    if bytes.len() + chunk.len() > MAX_DNS_MESSAGE {
        return Err(SendFailure::Request(RequestError::Static(
            "response too large",
        )));
    }
    bytes.extend_from_slice(chunk);
    Ok(())
}

fn finalize_body(
    age: u64,
    mut bytes: Vec<u8>,
    expected_len: Option<usize>,
) -> Result<Vec<u8>, SendFailure> {
    if let Some(expected) = expected_len
        && bytes.len() != expected
    {
        return Err(SendFailure::Request(RequestError::Static(
            "body size does not match expected content-length",
        )));
    }
    if bytes.len() < 12 {
        return Err(SendFailure::Request(RequestError::Static(
            "DNS response shorter than header",
        )));
    }
    if age != 0 {
        // Normalize negative SOA TTLs against MINIMUM before subtracting Age.
        wire::cap_negative_ttl(&mut bytes, u32::MAX);
        if !wire::adjust_ttls(&mut bytes, age) {
            return Err(SendFailure::Request(RequestError::Static(
                "invalid aged DNS response",
            )));
        }
    }
    Ok(bytes)
}

/// RFC 9111 §§1.2.2, 5.1. Use the first value, ignore invalid syntax and
/// saturate a decimal overflow to a value larger than every DNS TTL.
fn age_seconds(headers: &HeaderMap) -> u64 {
    let Some(value) = headers.get(header::AGE).and_then(|v| v.to_str().ok()) else {
        return 0;
    };
    let first = value.split(',').next().unwrap_or_default().trim();
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    first.parse().unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doh_query_with_empty_path_keeps_the_query_in_the_post_target() {
        for (port, path) in [(443, "/?profile=work"), (444, "/?profile=work")] {
            let upstream = Upstream {
                name: "resolver".into(),
                proto: Proto::Doh,
                host: "resolver.test".into(),
                port,
                path: path.into(),
                bootstrap_ip: None,
                timeout_ms: 5000,
                ip_stack: crate::config::IpStack::Both,
            };
            let uri = build_uri(&upstream).unwrap();
            let request = post_request(&uri, Version::HTTP_2, 13).unwrap();
            assert_eq!(request.uri().path_and_query().unwrap().as_str(), path);
            assert_eq!(
                request.uri().authority().unwrap().port_u16(),
                (port != 443).then_some(port)
            );
        }
    }

    fn collect_response(parts: &Parts, chunks: &[&[u8]]) -> Result<Vec<u8>, SendFailure> {
        let (expected_len, age) = check_response_headers(parts)?;
        let mut bytes = Vec::with_capacity(expected_len.unwrap_or(0).min(4096));
        for chunk in chunks {
            append_bounded(&mut bytes, chunk)?;
        }
        finalize_body(age, bytes, expected_len)
    }

    #[test]
    #[ignore = "manual local DoH body and DNS decoding benchmark"]
    fn benchmark_doh_body() {
        use std::hint::black_box;
        use std::time::Instant;

        for size in [0u16, 4096, 48000] {
            let mut dns = crate::probe::QUERY.to_vec();
            dns[2] |= 0x80;
            if size > 0 {
                dns[11] = 1;
                dns.extend_from_slice(&wire::minimal_opt(0)[..9]);
                dns.extend_from_slice(&(size + 4).to_be_bytes());
                dns.extend_from_slice(&12u16.to_be_bytes());
                dns.extend_from_slice(&size.to_be_bytes());
                dns.resize(dns.len() + usize::from(size), 0);
            }
            let frame = Bytes::from(dns);
            let iterations = if size > 4096 { 4000 } else { 100_000 };
            let mut times = [0.; 7];
            for time in &mut times {
                let start = Instant::now();
                for _ in 0..iterations {
                    let (parts, _) = http::Response::new(()).into_parts();
                    let answer = collect_response(&parts, &[black_box(&frame)]).unwrap();
                    black_box(answer);
                }
                *time = start.elapsed().as_nanos() as f64 / f64::from(iterations);
            }
            times.sort_by(f64::total_cmp);
            println!(
                "DoH body bytes={} median={:.1} ns min={:.1} max={:.1}",
                frame.len(),
                times[3],
                times[0],
                times[6]
            );
        }
    }

    #[test]
    fn verify_http_age() {
        // Independent wire oracle. Every packet ends with an additional A
        // and an OPT whose flag word looks like a nonzero TTL.
        const VALUES: [u32; 8] = [0, 1, 599, 600, 601, 900, 0x7fff_ffff, 0x8000_0001];
        let mut checked = 0;
        for kind in [0, 1, 3] {
            // A, NODATA, NXDOMAIN with a CNAME
            for ttl in VALUES {
                let minima: &[u32] = if kind == 0 { &[0] } else { &[0, 1, 600, 900] };
                for &minimum in minima {
                    let mut dns = crate::probe::QUERY.to_vec();
                    dns[2] |= 0x80;
                    dns[3] = if kind == 3 { 0x83 } else { 0x80 };
                    dns[7] = u8::from(kind != 1);
                    dns[9] = u8::from(kind != 0);
                    dns[11] = 2;
                    let alias = dns.len() + 6;
                    if kind == 3 {
                        dns.extend_from_slice(&[
                            0xc0, 12, 0, 5, 0, 1, 0, 0, 2, 189, 0, 4, 1, b'x', 0xc0, 12,
                        ]);
                    }
                    let primary = dns.len() + 6;
                    dns.extend_from_slice(&[0xc0, 12, 0, if kind == 0 { 1 } else { 6 }, 0, 1]);
                    dns.extend_from_slice(&ttl.to_be_bytes());
                    if kind == 0 {
                        dns.extend_from_slice(&[0, 4, 192, 0, 2, 1]);
                    } else {
                        dns.extend_from_slice(&[0, 24, 0xc0, 12, 0xc0, 12]);
                        dns.extend_from_slice(&[0; 16]);
                        dns.extend_from_slice(&minimum.to_be_bytes());
                    }
                    let extra = dns.len() + 6;
                    dns.extend_from_slice(&[
                        0xc0, 12, 0, 1, 0, 1, 0, 0, 4, 176, 0, 4, 192, 0, 2, 2,
                    ]);
                    dns.extend_from_slice(&wire::minimal_opt(0x8000));
                    for age in [
                        0u64,
                        1,
                        599,
                        600,
                        601,
                        701,
                        900,
                        0x7fff_ffff,
                        1 << 32,
                        u64::MAX,
                    ] {
                        let (parts, _) = http::Response::builder()
                            .header(header::AGE, format!("{age}, 123"))
                            .header(header::AGE, "888")
                            .header(header::CONTENT_LENGTH, dns.len())
                            .body(())
                            .unwrap()
                            .into_parts();
                        let actual = collect_response(&parts, &[&dns]).unwrap();
                        let mut expected = dns.clone();
                        let normal = if ttl < 1 << 31 { ttl } else { 0 };
                        let lifetime = if kind == 0 {
                            normal
                        } else {
                            normal.min(minimum)
                        };
                        let left = |v: u32| u64::from(v).saturating_sub(age) as u32;
                        if age > 0 {
                            let mut set = |at, v| {
                                expected[at..at + 4].copy_from_slice(&left(v).to_be_bytes())
                            };
                            if kind == 3 {
                                set(alias, 701);
                            }
                            set(primary, lifetime);
                            set(extra, 1200);
                        }
                        assert_eq!(actual, expected, "{kind} ttl={ttl} min={minimum} age={age}");
                        let limit = if kind == 0 { 86400 } else { 600 };
                        let other = if kind == 3 { 701 } else { 1200 };
                        let packet = left(lifetime.min(other)).min(limit);
                        assert_eq!(wire::cache_ttl(&actual, 1), (packet > 0).then_some(packet));
                        checked += 1;
                    }
                }
            }
        }
        assert_eq!(checked, 720);
    }

    #[test]
    fn age_uses_the_first_value_and_never_wraps() {
        let mut headers = HeaderMap::new();
        assert_eq!(age_seconds(&headers), 0);
        for (value, expected) in [
            ("", 0),
            ("-1", 0),
            ("+2", 0),
            ("1.5", 0),
            ("bad, 20", 0),
            ("0042, 99", 42),
            ("18446744073709551616", u64::MAX),
        ] {
            headers.insert(header::AGE, value.parse().unwrap());
            headers.append(header::AGE, "7".parse().unwrap());
            assert_eq!(age_seconds(&headers), expected, "Age {value:?}");
        }
    }

    #[test]
    fn response_status_and_content_types_must_describe_a_complete_dns_message() {
        for (status, content_types, accepted) in [
            (200, &[DNS][..], true),
            (203, &[DNS], true),
            (206, &[DNS], false),
            (404, &[DNS], false),
            (200, &["Application/DNS-Message"], true),
            (200, &["text/plain"], false),
            (200, &[DNS, "text/plain"], false),
            (200, &["text/plain", DNS], false),
            // RFC 9110 §8.3 lets the recipient decide when the field is absent.
            (200, &[], true),
        ] {
            let mut response = http::Response::builder().status(status);
            for value in content_types {
                response = response.header(header::CONTENT_TYPE, *value);
            }
            let (parts, _) = response.body(()).unwrap().into_parts();
            assert_eq!(
                check_response_headers(&parts).is_ok(),
                accepted,
                "{status} {content_types:?}"
            );
        }
    }

    #[test]
    fn body_collection_enforces_size_and_content_length_bounds() {
        let (parts, _) = http::Response::builder()
            .header(header::CONTENT_LENGTH, MAX_DNS_MESSAGE + 1)
            .body(())
            .unwrap()
            .into_parts();
        assert!(collect_response(&parts, &[]).is_err());

        let (parts, _) = http::Response::new(()).into_parts();
        let exact = vec![0u8; MAX_DNS_MESSAGE];
        assert_eq!(
            collect_response(&parts, &[&exact]).unwrap().len(),
            MAX_DNS_MESSAGE
        );
        assert!(collect_response(&parts, &[&exact, &[0]]).is_err());
        assert!(collect_response(&parts, &[&[0; 11]]).is_err());

        let (parts, _) = http::Response::builder()
            .header(header::CONTENT_LENGTH, 13)
            .body(())
            .unwrap()
            .into_parts();
        assert!(collect_response(&parts, &[&[0; 12]]).is_err());
    }

    #[test]
    fn accepts_dns_message_content_type_case_insensitively() {
        let (parts, _) = http::Response::builder()
            .header(header::CONTENT_TYPE, "Application/Dns-Message")
            .body(())
            .unwrap()
            .into_parts();
        assert!(check_response_headers(&parts).is_ok());

        let (parts, _) = http::Response::builder()
            .header(header::CONTENT_TYPE, "application/json")
            .body(())
            .unwrap()
            .into_parts();
        assert!(check_response_headers(&parts).is_err());
    }
}

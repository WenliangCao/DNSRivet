//! Hickory 0.26's HTTP clients discard response headers. Keep them until
//! RFC 8484 §5.1 aging, then hand the adjusted DNS wire image to DnsExchange.

use crate::config::{Proto, Upstream};
use crate::wire;
use bytes::Bytes;
use futures_core::Stream;
use hickory_net::NetError;
use hickory_net::h3::BodyStream;
use hickory_net::http::fetch_body;
use hickory_net::proto::op::{DnsRequest, DnsResponse};
use hickory_net::xfer::{DnsRequestSender, DnsResponseStream};
use http::{HeaderMap, Request, Uri, Version, header, response::Parts};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

const DNS: &str = "application/dns-message";

#[derive(Clone)]
enum Sender {
    H2(h2::client::SendRequest<Bytes>),
    H3(h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>),
}

pub(super) struct Connection {
    uri: Uri,
    sender: Sender,
    // DnsExchange polls the driver alongside its outbound request queue.
    // Closing the exchange drops the driver, including during cancellation.
    driver: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
}

pub(super) async fn connect(
    up: &Upstream,
    tls: &rustls::ClientConfig,
    addr: SocketAddr,
) -> Result<Connection, NetError> {
    let authority = if up.port == 443 {
        up.host.clone()
    } else {
        format!("{}:{}", up.host, up.port)
    };
    let uri = Uri::builder()
        .scheme("https")
        .authority(authority)
        .path_and_query(up.path.as_str())
        .build()
        .map_err(|_| NetError::Message("invalid DoH URL"))?;
    let mut tls = tls.clone();
    if up.proto == Proto::Doh {
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let name = rustls::pki_types::ServerName::try_from(up.host.clone())
            .map_err(|_| NetError::Message("invalid DoH host"))?;
        let tcp = tokio::net::TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        let tls = tokio_rustls::TlsConnector::from(Arc::new(tls))
            .connect(name, tcp)
            .await?;
        let (sender, driver) = h2::client::Builder::new()
            .enable_push(false)
            .handshake(tls)
            .await?;
        return Ok(Connection {
            uri,
            sender: Sender::H2(sender),
            driver: Some(Box::pin(async move {
                let _ = driver.await;
            })),
        });
    }

    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0)
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(4u32.into());
    config.transport_config(Arc::new(transport));
    let local = if addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let endpoint = quinn::Endpoint::client(local)?;
    let quic = endpoint.connect_with(config, addr, &up.host)?.await?;
    let (mut driver, sender) = h3::client::new(h3_quinn::Connection::new(quic))
        .await
        .map_err(|_| NetError::Message("HTTP/3 connection failed"))?;
    Ok(Connection {
        uri,
        sender: Sender::H3(sender),
        driver: Some(Box::pin(async move {
            driver.wait_idle().await;
        })),
    })
}

impl Stream for Connection {
    type Item = Result<(), NetError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match &mut self.driver {
            Some(driver) => driver.as_mut().poll(cx).map(|()| None),
            None => Poll::Ready(None),
        }
    }
}

impl DnsRequestSender for Connection {
    fn send_message(&mut self, mut query: DnsRequest) -> DnsResponseStream {
        query.metadata.id = 0;
        let body = match query.to_vec() {
            Ok(body) => Bytes::from(body),
            Err(err) => return NetError::from(err).into(),
        };
        Box::pin(self.sender.clone().post(self.uri.clone(), body)).into()
    }

    fn shutdown(&mut self) {
        self.driver = None;
    }

    fn is_shutdown(&self) -> bool {
        self.driver.is_none()
    }
}

impl Sender {
    async fn post(self, uri: Uri, body: Bytes) -> Result<DnsResponse, NetError> {
        let version = match self {
            Self::H2(_) => Version::HTTP_2,
            Self::H3(_) => Version::HTTP_3,
        };
        let request = Request::post(uri)
            .version(version)
            .header(header::CONTENT_TYPE, DNS)
            .header(header::ACCEPT, DNS)
            .header(header::CONTENT_LENGTH, body.len())
            .body(())
            .map_err(|_| NetError::Message("invalid DoH request"))?;
        match self {
            Self::H2(sender) => {
                let (reply, mut stream) = sender.ready().await?.send_request(request, false)?;
                stream.send_data(body, true)?;
                let (parts, body) = reply.await?.into_parts();
                response(parts, H2Body(body)).await
            }
            Self::H3(mut sender) => {
                let mut stream = sender.send_request(request).await?;
                stream.send_data(body).await?;
                stream.finish().await?;
                let (parts, ()) = stream.recv_response().await?.into_parts();
                let body = BodyStream::from(|cx: &mut Context<'_>| stream.poll_recv_data(cx));
                response(parts, body).await
            }
        }
    }
}

/// `fetch_body` copies each frame into a bounded DNS buffer. Return its
/// HTTP/2 credit as we go, or interleaved replies can exhaust the shared
/// connection window before any one of them reaches END_STREAM.
struct H2Body(h2::RecvStream);

impl Stream for H2Body {
    type Item = Result<Bytes, h2::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.0.poll_data(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                self.0.flow_control().release_capacity(frame.len())?;
                Poll::Ready(Some(Ok(frame)))
            }
            other => other,
        }
    }
}

async fn response<E: Into<NetError>>(
    parts: Parts,
    body: impl Stream<Item = Result<impl bytes::Buf, E>> + Unpin,
) -> Result<DnsResponse, NetError> {
    if !parts.status.is_success() {
        return Err(NetError::Http {
            status: parts.status,
            body: String::new(),
        });
    }
    let headers = &parts.headers;
    if headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value != DNS)
    {
        return Err(NetError::InvalidContentType(String::new()));
    }
    let length = headers
        .get(header::CONTENT_LENGTH)
        .map(|value| value.to_str()?.parse::<usize>().map_err(NetError::from))
        .transpose()?;
    let mut bytes = fetch_body(body, length).await?;
    let age = age_seconds(headers);
    if age != 0 {
        // Normalize negative SOA TTLs against MINIMUM before subtracting Age.
        wire::cap_negative_ttl(&mut bytes, u32::MAX);
        if !wire::adjust_ttls(&mut bytes, age) {
            return Err(NetError::Message("invalid aged DNS response"));
        }
    }
    Ok(DnsResponse::from_buffer(bytes.into())?)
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

    struct OneFrame(Option<Bytes>);

    impl Stream for OneFrame {
        type Item = Result<Bytes, NetError>;

        fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            Poll::Ready(self.0.take().map(Ok))
        }
    }

    #[tokio::test]
    #[ignore = "manual local DoH body and DNS decoding benchmark"]
    async fn benchmark_doh_body() {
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
            let iterations = if size > 4096 { 400 } else { 10000 };
            let mut times = [0.; 7];
            for time in &mut times {
                let start = Instant::now();
                for _ in 0..iterations {
                    let (parts, _) = http::Response::new(()).into_parts();
                    let stream = OneFrame(Some(black_box(frame.clone())));
                    let answer = response(parts, stream).await.unwrap();
                    black_box(answer.into_buffer());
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

    #[tokio::test]
    async fn verify_http_age() {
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
                        let stream = OneFrame(Some(Bytes::copy_from_slice(&dns)));
                        let actual = response(parts, stream).await.unwrap().into_buffer();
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
}

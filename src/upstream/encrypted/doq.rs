//! Direct DNS-over-QUIC (RFC 9250) client without DNS message parsing.

use super::{AliveGuard, RequestError, SendFailure, classify_quic_error};
use crate::config::Upstream;
use bytes::Bytes;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

const DOQ_NO_ERROR: u32 = 0x0;
const DOQ_PROTOCOL_ERROR: u32 = 0x2;

#[derive(Clone)]
pub(super) struct DoqClient {
    inner: Arc<DoqInner>,
}

struct DoqInner {
    conn: quinn::Connection,
}

impl Drop for DoqInner {
    fn drop(&mut self) {
        self.conn.close(DOQ_NO_ERROR.into(), b"");
    }
}

pub(super) async fn connect(
    up: &Upstream,
    tls: &rustls::ClientConfig,
    addr: SocketAddr,
) -> Result<(DoqClient, Arc<AtomicBool>), &'static str> {
    let mut tls = tls.clone();
    tls.alpn_protocols = vec![b"doq".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|_| "quic tls config failed")?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport
        .datagram_receive_buffer_size(None)
        .datagram_send_buffer_size(0)
        .max_concurrent_bidi_streams(0u32.into())
        .max_concurrent_uni_streams(0u32.into());
    config.transport_config(Arc::new(transport));
    let local: SocketAddr = if addr.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    };
    let endpoint = quinn::Endpoint::client(local).map_err(|_| "quic bind failed")?;
    let connecting = endpoint
        .connect_with(config, addr, &up.host)
        .map_err(|_| "quic connect failed")?;
    let conn = connecting.await.map_err(|err| classify_quic_error(&err))?;
    Ok(wrap_connection(endpoint, conn))
}

fn wrap_connection(
    endpoint: quinn::Endpoint,
    conn: quinn::Connection,
) -> (DoqClient, Arc<AtomicBool>) {
    let alive = Arc::new(AtomicBool::new(true));
    let guard = AliveGuard(alive.clone());
    let watch = conn.clone();
    tokio::spawn(async move {
        let _guard = guard;
        let _endpoint = endpoint;
        let _ = watch.closed().await;
    });
    (
        DoqClient {
            inner: Arc::new(DoqInner { conn }),
        },
        alive,
    )
}

impl DoqClient {
    pub(super) async fn send(&self, query: &Bytes) -> Result<Vec<u8>, SendFailure> {
        let len = u16::try_from(query.len())
            .map_err(|_| SendFailure::Request(RequestError::Static("request too large")))?;
        if query.len() < 12 {
            return Err(SendFailure::Request(RequestError::Static(
                "query shorter than DNS header",
            )));
        }
        let (mut send, mut recv) = self
            .inner
            .conn
            .open_bi()
            .await
            .map_err(|err| SendFailure::Transport(classify_quic_error(&err)))?;
        // RFC 9250 §§4.2, 4.2.1: 2-byte length prefix and DNS Message ID = 0.
        {
            let [l0, l1] = len.to_be_bytes();
            let prefix = Bytes::copy_from_slice(&[l0, l1, 0, 0]);
            let mut chunks = [prefix, query.slice(2..)];
            send.write_all_chunks(&mut chunks)
                .await
                .map_err(|err| self.classify_write(err))?;
            send.finish()
                .map_err(|_| SendFailure::Transport("connection closed"))?;
        }
        drop(send);

        let mut len_buf = [0u8; 2];
        recv.read_exact(&mut len_buf)
            .await
            .map_err(|err| self.classify_read(err))?;
        let resp_len = usize::from(u16::from_be_bytes(len_buf));
        if resp_len < 12 {
            let _ = recv.stop(DOQ_PROTOCOL_ERROR.into());
            return Err(SendFailure::Request(RequestError::Static(
                "DoQ response shorter than header",
            )));
        }
        let mut response = vec![0u8; resp_len];
        recv.read_exact(&mut response)
            .await
            .map_err(|err| self.classify_read(err))?;
        if response[..2] != [0, 0] {
            let _ = recv.stop(DOQ_PROTOCOL_ERROR.into());
            return Err(SendFailure::Request(RequestError::Static(
                "DoQ response ID not 0",
            )));
        }
        Ok(response)
    }

    fn classify_write(&self, err: quinn::WriteError) -> SendFailure {
        match err {
            quinn::WriteError::Stopped(_) if self.inner.conn.close_reason().is_none() => {
                SendFailure::Request(RequestError::Static("DoQ stream stopped"))
            }
            _ => SendFailure::Transport("connection closed"),
        }
    }

    fn classify_read(&self, err: quinn::ReadExactError) -> SendFailure {
        match err {
            quinn::ReadExactError::ReadError(quinn::ReadError::Reset(_))
                if self.inner.conn.close_reason().is_none() =>
            {
                SendFailure::Request(RequestError::Static("DoQ stream reset"))
            }
            quinn::ReadExactError::FinishedEarly(_) if self.inner.conn.close_reason().is_none() => {
                SendFailure::Request(RequestError::Static("truncated DoQ response"))
            }
            _ => SendFailure::Transport("connection closed"),
        }
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn verify_doq_short_response_stop() {
        super::super::doh_tests::check_doq_short_response_stop().await;
    }
}

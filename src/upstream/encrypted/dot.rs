//! Direct DNS-over-TLS (RFC 7858) multiplexed connection without message parsing.

use super::{
    AliveGuard, RequestError, SendFailure, classify_tcp_connect_error, classify_tls_io_error,
};
use crate::config::Upstream;
use crate::upstream::MAX_ATTEMPTS;
use bytes::Bytes;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

const MAX_WRITE_BATCH: usize = 16 * 1024;

#[derive(Clone)]
pub(super) struct DotClient {
    tx: mpsc::Sender<(u16, Bytes)>,
    mux: Arc<Mutex<Mux>>,
}

/// Generation-scoped transaction ID multiplexer for a single DoT stream.
pub(super) struct Mux {
    pending: HashMap<u16, oneshot::Sender<Result<Vec<u8>, SendFailure>>>,
    next_id: u16,
    max_active: usize,
    closed: bool,
}

impl Mux {
    pub(super) fn new(max_active: usize) -> Self {
        Self {
            pending: HashMap::new(),
            next_id: 0,
            max_active,
            closed: false,
        }
    }

    pub(super) fn allocate(
        &mut self,
        tx: oneshot::Sender<Result<Vec<u8>, SendFailure>>,
    ) -> Result<u16, SendFailure> {
        if self.closed {
            return Err(SendFailure::Transport("connection closed"));
        }
        if self.pending.len() >= self.max_active {
            return Err(SendFailure::Request(RequestError::Static("busy")));
        }
        let mut id = self.next_id;
        for _ in 0..=u16::MAX {
            if let std::collections::hash_map::Entry::Vacant(slot) = self.pending.entry(id) {
                slot.insert(tx);
                self.next_id = id.wrapping_add(1);
                return Ok(id);
            }
            id = id.wrapping_add(1);
        }
        Err(SendFailure::Request(RequestError::Static("busy")))
    }

    pub(super) fn complete(&mut self, id: u16, response: Vec<u8>) -> bool {
        if let Some(tx) = self.pending.remove(&id) {
            let _ = tx.send(Ok(response));
            true
        } else {
            false
        }
    }

    pub(super) fn cancel(&mut self, id: u16) -> bool {
        self.pending.remove(&id).is_some()
    }

    pub(super) fn close(&mut self, reason: &'static str) {
        if self.closed {
            return;
        }
        self.closed = true;
        for (_, tx) in self.pending.drain() {
            let _ = tx.send(Err(SendFailure::Transport(reason)));
        }
    }
}

struct PendingGuard<'a> {
    mux: &'a Mutex<Mux>,
    id: u16,
    armed: bool,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.mux.lock().unwrap().cancel(self.id);
        }
    }
}

pub(super) async fn connect(
    up: &Upstream,
    tls: &Arc<rustls::ClientConfig>,
    addr: SocketAddr,
) -> Result<(DotClient, Arc<AtomicBool>), &'static str> {
    let server_name =
        rustls::pki_types::ServerName::try_from(up.host.clone()).map_err(|_| "invalid DoT host")?;
    let tcp = TcpStream::connect(addr)
        .await
        .map_err(|err| classify_tcp_connect_error(&err))?;
    let _ = tcp.set_nodelay(true);
    let tls_stream = tokio_rustls::TlsConnector::from(tls.clone())
        .connect(server_name, tcp)
        .await
        .map_err(|err| classify_tls_io_error(&err))?;
    Ok(spawn_stream(tls_stream))
}

pub(super) fn spawn_stream<S>(stream: S) -> (DotClient, Arc<AtomicBool>)
where
    S: AsyncRead + AsyncWrite + Send + 'static,
{
    let mux = Arc::new(Mutex::new(Mux::new(MAX_ATTEMPTS)));
    let (tx, rx) = mpsc::channel::<(u16, Bytes)>(MAX_ATTEMPTS);
    let alive = Arc::new(AtomicBool::new(true));
    let guard = AliveGuard(alive.clone());
    let mux_bg = mux.clone();
    tokio::spawn(async move {
        let _guard = guard;
        let (mut reader, mut writer) = tokio::io::split(stream);
        let reason = tokio::select! {
            reason = read_loop(&mut reader, &mux_bg) => reason,
            reason = write_loop(&mut writer, rx) => reason,
        };
        mux_bg.lock().unwrap().close(reason);
    });
    (DotClient { tx, mux }, alive)
}

async fn read_loop<R: AsyncRead + Unpin>(reader: &mut R, mux: &Mutex<Mux>) -> &'static str {
    let mut reader = tokio::io::BufReader::with_capacity(4096, reader);
    loop {
        let Ok(size) = reader.read_u16().await else {
            return "connection closed";
        };
        let len = usize::from(size);
        if len < 12 {
            return "invalid DoT frame length";
        }
        let mut response = vec![0u8; len];
        if reader.read_exact(&mut response).await.is_err() {
            return "connection closed";
        }
        let id = u16::from_be_bytes([response[0], response[1]]);
        mux.lock().unwrap().complete(id, response);
    }
}

async fn write_loop<W: AsyncWrite + Unpin>(
    writer: &mut W,
    mut rx: mpsc::Receiver<(u16, Bytes)>,
) -> &'static str {
    let mut batch = Vec::with_capacity(1024);
    while let Some((id, query)) = rx.recv().await {
        batch.clear();
        append_dot_frame(&mut batch, id, &query);
        while batch.len() < MAX_WRITE_BATCH
            && let Ok((next_id, next_query)) = rx.try_recv()
        {
            append_dot_frame(&mut batch, next_id, &next_query);
        }
        if writer.write_all(&batch).await.is_err() || writer.flush().await.is_err() {
            return "connection closed";
        }
    }
    "connection closed"
}

fn append_dot_frame(dst: &mut Vec<u8>, id: u16, query: &[u8]) {
    let len = u16::try_from(query.len()).expect("validated DoT query length");
    dst.extend_from_slice(&len.to_be_bytes());
    dst.extend_from_slice(&id.to_be_bytes());
    dst.extend_from_slice(&query[2..]);
}

impl DotClient {
    pub(super) async fn send(&self, query: &Bytes) -> Result<Vec<u8>, SendFailure> {
        if query.len() < 12 || u16::try_from(query.len()).is_err() {
            return Err(SendFailure::Request(RequestError::Static(
                "request too large",
            )));
        }
        let (reply_tx, reply_rx) = oneshot::channel();
        let id = self.mux.lock().unwrap().allocate(reply_tx)?;
        let mut guard = PendingGuard {
            mux: &self.mux,
            id,
            armed: true,
        };
        if self.tx.send((id, query.clone())).await.is_err() {
            return Err(SendFailure::Transport("connection closed"));
        }
        match reply_rx.await {
            Ok(result) => {
                guard.armed = false;
                result
            }
            Err(_) => Err(SendFailure::Transport("connection closed")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_dot_mux() {
        // Exhaustive model check of Mux over capacity=2 and 6-step traces of
        // allocate, complete(id0/id1), cancel(id0/id1), and close.
        // Verifies unique ID assignment, exact delivery, cancellation cleanup,
        // capacity enforcement, and close waking every waiter.
        type ReplyRx = oneshot::Receiver<Result<Vec<u8>, SendFailure>>;
        let mut traces = 0usize;
        for trace in 0..6u32.pow(6) {
            let mut mux = Mux::new(2);
            let mut active: [Option<(u16, ReplyRx)>; 2] = [None, None];
            let mut closed = false;
            let mut actions = trace;
            for _ in 0..6 {
                let op = actions % 6;
                actions /= 6;
                match op {
                    0 => {
                        let (tx, rx) = oneshot::channel();
                        let res = mux.allocate(tx);
                        let live_count = active.iter().flatten().count();
                        if closed {
                            assert!(matches!(res, Err(SendFailure::Transport(_))));
                        } else if live_count == 2 {
                            assert!(matches!(res, Err(SendFailure::Request(_))));
                        } else {
                            let id = res.expect("must allocate when below capacity");
                            for (other_id, _) in active.iter().flatten() {
                                assert_ne!(*other_id, id, "duplicate active DoT ID");
                            }
                            let slot = active.iter_mut().find(|s| s.is_none()).unwrap();
                            *slot = Some((id, rx));
                        }
                    }
                    1 | 2 => {
                        let slot_idx = (op - 1) as usize;
                        if let Some((id, mut rx)) = active[slot_idx].take() {
                            let payload = vec![(id >> 8) as u8, id as u8, 0x80, 0];
                            assert!(mux.complete(id, payload.clone()));
                            assert!(!mux.complete(id, payload.clone()));
                            assert_eq!(rx.try_recv().unwrap().unwrap(), payload);
                        } else {
                            // Completing an unknown ID must be a no-op.
                            assert!(!mux.complete(0xbeef, vec![0; 12]));
                        }
                    }
                    3 | 4 => {
                        let slot_idx = (op - 3) as usize;
                        if let Some((id, _rx)) = active[slot_idx].take() {
                            assert!(mux.cancel(id));
                            assert!(!mux.cancel(id));
                        }
                    }
                    _ => {
                        mux.close("eof");
                        closed = true;
                        for slot in &mut active {
                            if let Some((_, mut rx)) = slot.take() {
                                assert!(matches!(
                                    rx.try_recv().unwrap(),
                                    Err(SendFailure::Transport(_))
                                ));
                            }
                        }
                    }
                }
                assert_eq!(mux.pending.len(), active.iter().flatten().count());
            }
            traces += 1;
        }
        assert_eq!(traces, 46_656);

        // Wrap-around collision check: an occupied ID must be skipped.
        let mut mux = Mux::new(2);
        let (tx1, _rx1) = oneshot::channel();
        let (tx2, _rx2) = oneshot::channel();
        let first = mux.allocate(tx1).unwrap();
        mux.next_id = first;
        let second = mux.allocate(tx2).unwrap();
        assert_ne!(first, second);
        assert_eq!(mux.pending.len(), 2);
    }
}

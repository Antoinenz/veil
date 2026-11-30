//! Stream multiplexer carried inside the encrypted session.
//!
//! Instead of tunnelling raw IP packets (TCP-over-TCP over a WebSocket melts
//! down under loss), each proxied connection is its own stream with credit-based
//! flow control. The mux only deals in opaque frames: [`Link`](crate::link)
//! moves them over the Noise session, so the same mux will run over other
//! carriers later.
//!
//! Frame (plaintext, inside one Noise message): `kind u8 | stream u32 BE | payload`.

use crate::BoxError;
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream},
    sync::{mpsc, oneshot, Semaphore},
};

/// Per-stream receive window (bytes the peer may send before we credit it back).
pub const WINDOW: usize = 256 * 1024;
/// Largest DATA payload.
pub const CHUNK: usize = 16 * 1024;
/// Most concurrent streams one session may hold.
pub const MAX_STREAMS: usize = 1024;
const KEEPALIVE: Duration = Duration::from_secs(20);
/// Close the session if nothing at all arrives for this long.
const IDLE_TIMEOUT: Duration = Duration::from_secs(75);
const OPEN_TIMEOUT: Duration = Duration::from_secs(20);

const OPEN: u8 = 1;
const OPENED: u8 = 2;
const DATA: u8 = 3;
const WINDOW_UPDATE: u8 = 4;
const FIN: u8 = 5;
const RST: u8 = 6;
const PING: u8 = 7;
const PONG: u8 = 8;
/// Server to client, stream 0: the exits this client may use (default first).
const EXITS: u8 = 9;
/// Server to client, stream 0: JSON [`ServerInfo`] (exit descriptions, other
/// ways to reach the server). Older clients ignore it.
const INFO: u8 = 10;

/// What a server tells a client about itself after the handshake.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ServerInfo {
    #[serde(default)]
    pub name: String,
    /// The exits this client may use, default first.
    #[serde(default)]
    pub exits: Vec<ExitInfo>,
    /// Every way the server can be reached (WebSocket URL, raw TCP address...).
    #[serde(default)]
    pub endpoints: Vec<crate::config::Endpoint>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ExitInfo {
    pub name: String,
    /// One line for people: "home internet", "rossi.nz web host"...
    #[serde(default)]
    pub about: String,
    /// The exit reaches private LAN addresses (so LAN traffic should use it).
    #[serde(default)]
    pub lan: bool,
}

/// Why an `OPEN` failed (carried in the `OPENED` reply).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenError {
    General = 1,
    Refused = 2,
    Unreachable = 3,
    Timeout = 4,
    Unsupported = 5,
    /// No live session to the server.
    Disconnected = 6,
    /// The exit is not offered to this client, or the destination is not allowed.
    Forbidden = 7,
}

impl OpenError {
    fn from_code(c: u8) -> Self {
        match c {
            2 => Self::Refused,
            3 => Self::Unreachable,
            4 => Self::Timeout,
            5 => Self::Unsupported,
            6 => Self::Disconnected,
            7 => Self::Forbidden,
            _ => Self::General,
        }
    }
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::General => "general failure",
            Self::Refused => "connection refused",
            Self::Unreachable => "host unreachable",
            Self::Timeout => "timed out",
            Self::Unsupported => "unsupported",
            Self::Disconnected => "not connected to the veil server",
            Self::Forbidden => "not allowed",
        })
    }
}
impl std::error::Error for OpenError {}

/// A failed `open`: the reason code plus, from newer peers, what actually went
/// wrong at the exit ("could not resolve akl-104", "proxy said: general failure").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenFail {
    pub kind: OpenError,
    pub detail: Option<String>,
}

impl From<OpenError> for OpenFail {
    fn from(kind: OpenError) -> Self {
        Self { kind, detail: None }
    }
}

impl std::fmt::Display for OpenFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.detail {
            Some(d) if !d.is_empty() => f.write_str(d),
            _ => self.kind.fmt(f),
        }
    }
}
impl std::error::Error for OpenFail {}

/// Where a stream should be connected to, as the client asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Domain(String, u16),
    Ip(std::net::IpAddr, u16),
}

impl Target {
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        match self {
            Target::Ip(std::net::IpAddr::V4(a), p) => {
                v.push(1);
                v.extend_from_slice(&a.octets());
                v.extend_from_slice(&p.to_be_bytes());
            }
            Target::Ip(std::net::IpAddr::V6(a), p) => {
                v.push(4);
                v.extend_from_slice(&a.octets());
                v.extend_from_slice(&p.to_be_bytes());
            }
            Target::Domain(d, p) => {
                let d = d.as_bytes();
                v.push(3);
                v.push(d.len().min(255) as u8);
                v.extend_from_slice(&d[..d.len().min(255)]);
                v.extend_from_slice(&p.to_be_bytes());
            }
        }
        v
    }

    /// Decode a target; returns it with the number of bytes it occupied.
    fn decode(b: &[u8]) -> Option<(Self, usize)> {
        let (&atyp, rest) = b.split_first()?;
        let port = |r: &[u8]| Some(u16::from_be_bytes(r.get(..2)?.try_into().ok()?));
        match atyp {
            1 => {
                let ip: [u8; 4] = rest.get(..4)?.try_into().ok()?;
                Some((Target::Ip(ip.into(), port(&rest[4..])?), 1 + 4 + 2))
            }
            4 => {
                let ip: [u8; 16] = rest.get(..16)?.try_into().ok()?;
                Some((Target::Ip(ip.into(), port(&rest[16..])?), 1 + 16 + 2))
            }
            3 => {
                let len = *rest.first()? as usize;
                let name = std::str::from_utf8(rest.get(1..1 + len)?).ok()?;
                Some((
                    Target::Domain(name.to_owned(), port(&rest[1 + len..])?),
                    1 + 1 + len + 2,
                ))
            }
            _ => None,
        }
    }
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Target::Domain(d, p) => write!(f, "{d}:{p}"),
            Target::Ip(std::net::IpAddr::V6(a), p) => write!(f, "[{a}]:{p}"),
            Target::Ip(a, p) => write!(f, "{a}:{p}"),
        }
    }
}

/// Live counters, shared with whatever shows them (the TUI).
#[derive(Default)]
pub struct Stats {
    /// Payload bytes sent to / received from the peer.
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub streams: AtomicUsize,
    /// Last measured round trip, microseconds (0 = none yet).
    pub rtt_us: AtomicU64,
    /// Total streams ever opened.
    pub total_streams: AtomicU64,
    /// Exits the server offers this client, default first (set by the server's announcement).
    pub exits: Mutex<Vec<String>>,
    /// The server's self-description (set by its `INFO` announcement; newer servers only).
    pub info: Mutex<Option<ServerInfo>>,
}

struct StreamState {
    /// Frames from the peer, to be written to the local end.
    data_tx: mpsc::UnboundedSender<Vec<u8>>,
    /// Send credit: bytes we may still send before the peer's window is full.
    credit: Arc<Semaphore>,
    /// Bytes received but not yet written to the local end (window enforcement).
    inflight: Arc<AtomicUsize>,
    /// Pending `open()`, resolved by `OPENED`.
    opened: Mutex<Option<oneshot::Sender<Result<(), OpenFail>>>>,
    /// Pump tasks still running (reader + writer); the last one unregisters.
    pumps: AtomicU32,
}

struct Inner {
    out: mpsc::Sender<Vec<u8>>,
    streams: Mutex<HashMap<u32, Arc<StreamState>>>,
    next_id: AtomicU32,
    incoming: mpsc::UnboundedSender<Incoming>,
    stats: Arc<Stats>,
    started: Instant,
}

/// Handle used to open streams (client) and send frames. Cheap to clone.
#[derive(Clone)]
pub struct Mux {
    inner: Arc<Inner>,
}

/// A stream the peer asked for. Dial the target, then `accept` or `reject`.
pub struct Incoming {
    pub target: Target,
    /// The exit the client asked for (the server's default for it if `None`).
    pub exit: Option<String>,
    id: u32,
    mux: Mux,
    data_rx: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl Incoming {
    /// Tell the peer the connection is up and get the local end to pump into.
    pub async fn accept(self) -> DuplexStream {
        let st = self.mux.state(self.id);
        self.mux.send_frame(OPENED, self.id, &[0]).await;
        match st {
            Some(st) => self.mux.attach(self.id, st, self.data_rx),
            None => duplex(1).0, // peer already reset: hand back a dead end
        }
    }

    /// Refuse the stream. `detail` (a short human reason) travels with the code.
    pub async fn reject(self, why: OpenError, detail: &str) {
        self.mux.remove(self.id);
        let mut p = vec![why as u8];
        let d = detail.as_bytes();
        let mut n = d.len().min(300);
        while !detail.is_char_boundary(n) {
            n -= 1;
        }
        p.extend_from_slice(&d[..n]);
        self.mux.send_frame(OPENED, self.id, &p).await;
    }
}

impl Mux {
    /// Create a mux. `out` receives encoded frames for the link to send;
    /// feed frames from the link to the returned `run` future via `inbound`.
    pub fn new(
        out: mpsc::Sender<Vec<u8>>,
        stats: Arc<Stats>,
    ) -> (Self, mpsc::UnboundedReceiver<Incoming>) {
        let (incoming, incoming_rx) = mpsc::unbounded_channel();
        let inner = Arc::new(Inner {
            out,
            streams: Mutex::new(HashMap::new()),
            next_id: AtomicU32::new(1),
            incoming,
            stats,
            started: Instant::now(),
        });
        (Mux { inner }, incoming_rx)
    }

    fn state(&self, id: u32) -> Option<Arc<StreamState>> {
        self.inner.streams.lock().unwrap().get(&id).cloned()
    }

    fn remove(&self, id: u32) {
        if let Some(st) = self.inner.streams.lock().unwrap().remove(&id) {
            st.credit.close();
            // Empty chunk = end of stream: lets the writer finish and shut the local end.
            let _ = st.data_tx.send(Vec::new());
            self.inner.stats.streams.fetch_sub(1, Ordering::Relaxed);
        }
    }

    async fn send_frame(&self, kind: u8, id: u32, payload: &[u8]) {
        let mut f = Vec::with_capacity(5 + payload.len());
        f.push(kind);
        f.extend_from_slice(&id.to_be_bytes());
        f.extend_from_slice(payload);
        let _ = self.inner.out.send(f).await;
    }

    /// Tell the peer which exits it may use (server side), default first.
    pub async fn announce_exits(&self, names: &[String]) {
        let mut payload = vec![names.len().min(255) as u8];
        for n in names.iter().take(255) {
            payload.push(n.len().min(255) as u8);
            payload.extend_from_slice(&n.as_bytes()[..n.len().min(255)]);
        }
        self.send_frame(EXITS, 0, &payload).await;
    }

    pub async fn announce_info(&self, info: &ServerInfo) {
        if let Ok(json) = serde_json::to_vec(info) {
            if json.len() <= CHUNK {
                self.send_frame(INFO, 0, &json).await;
            }
        }
    }

    fn new_state(
        &self,
        id: u32,
    ) -> Result<(Arc<StreamState>, mpsc::UnboundedReceiver<Vec<u8>>), OpenError> {
        let (data_tx, data_rx) = mpsc::unbounded_channel();
        let st = Arc::new(StreamState {
            data_tx,
            credit: Arc::new(Semaphore::new(WINDOW)),
            inflight: Arc::new(AtomicUsize::new(0)),
            opened: Mutex::new(None),
            pumps: AtomicU32::new(2),
        });
        let mut map = self.inner.streams.lock().unwrap();
        if map.len() >= MAX_STREAMS {
            return Err(OpenError::General);
        }
        map.insert(id, st.clone());
        self.inner.stats.streams.fetch_add(1, Ordering::Relaxed);
        self.inner
            .stats
            .total_streams
            .fetch_add(1, Ordering::Relaxed);
        Ok((st, data_rx))
    }

    /// Ask the peer to connect to `target`. Resolves once it has (or hasn't).
    pub async fn open(
        &self,
        target: &Target,
        exit: Option<&str>,
    ) -> Result<DuplexStream, OpenFail> {
        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed);
        let (st, data_rx) = self.new_state(id)?;
        let (tx, rx) = oneshot::channel();
        *st.opened.lock().unwrap() = Some(tx);
        let mut payload = target.encode();
        if let Some(e) = exit {
            payload.push(e.len().min(255) as u8);
            payload.extend_from_slice(&e.as_bytes()[..e.len().min(255)]);
        }
        self.send_frame(OPEN, id, &payload).await;
        match tokio::time::timeout(OPEN_TIMEOUT, rx).await {
            Ok(Ok(Ok(()))) => Ok(self.attach(id, st, data_rx)),
            Ok(Ok(Err(e))) => {
                self.remove(id);
                Err(e)
            }
            Ok(Err(_)) => {
                self.remove(id);
                Err(OpenError::Disconnected.into())
            }
            Err(_) => {
                self.remove(id);
                self.send_frame(RST, id, &[]).await;
                Err(OpenFail {
                    kind: OpenError::Timeout,
                    detail: Some("the exit did not answer within 20 s".into()),
                })
            }
        }
    }

    /// Wire a stream to a fresh in-memory pipe and return the application end.
    fn attach(
        &self,
        id: u32,
        st: Arc<StreamState>,
        mut data_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    ) -> DuplexStream {
        let (app, mux_end) = duplex(2 * CHUNK);
        let (mut rd, mut wr) = tokio::io::split(mux_end);

        // peer -> local: write received data, then return the credit.
        let m = self.clone();
        let stw = st.clone();
        tokio::spawn(async move {
            while let Some(chunk) = data_rx.recv().await {
                let n = chunk.len();
                if n == 0 {
                    break; // FIN or reset
                }
                if wr.write_all(&chunk).await.is_err() {
                    m.send_frame(RST, id, &[]).await;
                    m.remove(id);
                    break;
                }
                stw.inflight.fetch_sub(n, Ordering::Relaxed);
                m.send_frame(WINDOW_UPDATE, id, &(n as u32).to_be_bytes())
                    .await;
            }
            let _ = wr.shutdown().await;
            m.pump_done(id, &stw);
        });

        // local -> peer: read, wait for credit, send.
        let m = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; CHUNK];
            loop {
                let n = match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                match st.credit.acquire_many(n as u32).await {
                    Ok(p) => p.forget(),
                    Err(_) => break, // stream reset
                }
                m.inner
                    .stats
                    .tx_bytes
                    .fetch_add(n as u64, Ordering::Relaxed);
                m.send_frame(DATA, id, &buf[..n]).await;
            }
            if !st.credit.is_closed() {
                m.send_frame(FIN, id, &[]).await;
            }
            m.pump_done(id, &st);
        });
        app
    }

    fn pump_done(&self, id: u32, st: &StreamState) {
        if st.pumps.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.remove(id);
        }
    }

    /// Process frames from the link until it closes, the peer goes silent, or
    /// a protocol error. Also sends keepalives. Resets every stream on exit.
    pub async fn run(&self, mut inbound: mpsc::Receiver<Vec<u8>>) -> Result<(), BoxError> {
        let mut tick = tokio::time::interval(KEEPALIVE);
        let mut last_rx = Instant::now();
        let res = loop {
            tokio::select! {
                frame = inbound.recv() => match frame {
                    None => break Ok(()),
                    Some(f) => {
                        last_rx = Instant::now();
                        self.on_frame(&f).await;
                    }
                },
                _ = tick.tick() => {
                    if last_rx.elapsed() > IDLE_TIMEOUT {
                        break Err("peer timed out".into());
                    }
                    let now = self.inner.started.elapsed().as_micros() as u64;
                    self.send_frame(PING, 0, &now.to_be_bytes()).await;
                }
            }
        };
        self.reset_all();
        res
    }

    fn reset_all(&self) {
        let mut map = self.inner.streams.lock().unwrap();
        for (_, st) in map.drain() {
            st.credit.close();
            if let Some(tx) = st.opened.lock().unwrap().take() {
                let _ = tx.send(Err(OpenError::Disconnected.into()));
            }
        }
        self.inner.stats.streams.store(0, Ordering::Relaxed);
    }

    async fn on_frame(&self, f: &[u8]) {
        if f.len() < 5 {
            return;
        }
        let kind = f[0];
        let id = u32::from_be_bytes(f[1..5].try_into().unwrap());
        let payload = &f[5..];
        match kind {
            OPEN => {
                let Some((target, used)) = Target::decode(payload) else {
                    self.send_frame(OPENED, id, &[OpenError::Unsupported as u8])
                        .await;
                    return;
                };
                // Optional trailing exit name: `len u8 | name`.
                let exit = payload.get(used).and_then(|&n| {
                    let name = payload.get(used + 1..used + 1 + n as usize)?;
                    std::str::from_utf8(name).ok().map(String::from)
                });
                if self.state(id).is_some() {
                    return; // duplicate id: ignore
                }
                match self.new_state(id) {
                    Ok((_, data_rx)) => {
                        let _ = self.inner.incoming.send(Incoming {
                            target,
                            exit,
                            id,
                            mux: self.clone(),
                            data_rx,
                        });
                    }
                    Err(e) => self.send_frame(OPENED, id, &[e as u8]).await,
                }
            }
            OPENED => {
                if let Some(st) = self.state(id) {
                    let res = match payload.split_first() {
                        Some((0, _)) => Ok(()),
                        Some((&c, detail)) => Err(OpenFail {
                            kind: OpenError::from_code(c),
                            detail: (!detail.is_empty())
                                .then(|| String::from_utf8_lossy(detail).into_owned()),
                        }),
                        None => Err(OpenError::General.into()),
                    };
                    if let Some(tx) = st.opened.lock().unwrap().take() {
                        let _ = tx.send(res);
                    }
                }
            }
            DATA => {
                let Some(st) = self.state(id) else { return };
                let n = st.inflight.fetch_add(payload.len(), Ordering::Relaxed) + payload.len();
                if n > WINDOW {
                    // Peer ignored our window: reset it rather than buffer without bound.
                    self.remove(id);
                    self.send_frame(RST, id, &[]).await;
                    return;
                }
                self.inner
                    .stats
                    .rx_bytes
                    .fetch_add(payload.len() as u64, Ordering::Relaxed);
                let _ = st.data_tx.send(payload.to_vec());
            }
            WINDOW_UPDATE => {
                if let (Some(st), Ok(b)) = (self.state(id), <[u8; 4]>::try_from(payload)) {
                    st.credit.add_permits(u32::from_be_bytes(b) as usize);
                }
            }
            FIN => {
                // The writer drains what is queued, sees the empty chunk, then shuts
                // down the local end. The stream stays registered for the other direction.
                if let Some(st) = self.state(id) {
                    let _ = st.data_tx.send(Vec::new());
                }
            }
            RST => self.remove(id),
            EXITS => {
                // count u8, then `len u8 | name` each
                let mut names = Vec::new();
                let mut rest = payload.get(1..).unwrap_or(&[]);
                while let Some((&n, tail)) = rest.split_first() {
                    let Some(name) = tail.get(..n as usize) else {
                        break;
                    };
                    names.push(String::from_utf8_lossy(name).into_owned());
                    rest = &tail[n as usize..];
                }
                *self.inner.stats.exits.lock().unwrap() = names;
            }
            INFO => {
                if let Ok(info) = serde_json::from_slice::<ServerInfo>(payload) {
                    *self.inner.stats.info.lock().unwrap() = Some(info);
                }
            }
            PING => self.send_frame(PONG, 0, payload).await,
            PONG => {
                if let Ok(b) = <[u8; 8]>::try_from(payload) {
                    let sent = u64::from_be_bytes(b);
                    let now = self.inner.started.elapsed().as_micros() as u64;
                    self.inner
                        .stats
                        .rtt_us
                        .store(now.saturating_sub(sent), Ordering::Relaxed);
                }
            }
            _ => {}
        }
    }
}

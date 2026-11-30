//! Server: accepts connections on one or more transports, authenticates, runs
//! the Noise handshake, then dials out for each stream the client opens through
//! the exit chosen for that client. Unauthenticated requests get a decoy.
//!
//! The server only makes outbound connections for clients, so it works behind
//! CGNAT when fronted by Cloudflare Tunnel (which dials out to Cloudflare).

use crate::{
    admin,
    exit::{Exit, ExitConfig, Exits},
    link,
    mux::{Incoming, OpenError, Stats},
    transport::{tcp, ws, Carrier},
    BoxError, AUTH_HEADER, ENROLL_HEADER,
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use std::{
    pin::Pin,
    task::{Context as TaskContext, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        http::{self, StatusCode},
    },
};
use veil_proto::{key_from_hex, Handshake, Key, Keypair};

/// Enrolled clients: public key -> the exits that device may use, first = its
/// default (`None`: all of the server's exits, the server's default first).
pub type Authorized = HashMap<Key, Option<Vec<String>>>;

#[derive(Clone)]
pub struct Config {
    pub keypair: Keypair,
    /// Required `x-veil-auth` value on WebSocket upgrades; empty disables the check.
    pub token: String,
    pub authorized: Authorized,
    /// File of enrolled clients, re-read on every connection so enrolling a
    /// device needs no restart. Format: see [`parse_authorized`].
    pub authorized_file: Option<PathBuf>,
    /// One-time invite codes (`veil server invite`); needs `authorized_file`.
    pub invites_file: Option<PathBuf>,
    pub exits: Exits,
    /// How often live sessions are re-checked against the authorized file, so a
    /// revoked device is cut off without waiting for it to reconnect.
    pub revoke_check: Duration,
    /// Serialises edits to the authorized and invites files.
    pub(crate) edit_lock: Arc<tokio::sync::Mutex<()>>,
    /// Shown to clients.
    pub name: String,
    /// The public ways to reach this server, told to clients so they can switch
    /// protocol (from `public_url` and `public_tcp`).
    pub endpoints: Vec<crate::config::Endpoint>,
}

impl Config {
    pub fn new(keypair: Keypair) -> Self {
        Self {
            keypair,
            token: String::new(),
            authorized: HashMap::new(),
            authorized_file: None,
            invites_file: None,
            exits: Exits::direct(),
            revoke_check: Duration::from_secs(15),
            edit_lock: Arc::new(tokio::sync::Mutex::new(())),
            name: String::new(),
            endpoints: Vec::new(),
        }
    }
}

/// Parse an authorized-clients file. One client per line:
/// `<public-key-hex> [exits=a,b,c]  # name`. The listed exits are the only ones the
/// device may use, the first being its default; without `exits=` it may use all.
/// (`exit=a` is accepted as a one-exit list.)
pub fn parse_authorized(text: &str) -> Result<Authorized, BoxError> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let key = key_from_hex(parts.next().unwrap())?;
        let mut exits = None;
        for p in parts {
            match p.strip_prefix("exits=").or_else(|| p.strip_prefix("exit=")) {
                Some(n) => {
                    exits = Some(
                        n.split(',')
                            .filter(|x| !x.is_empty())
                            .map(String::from)
                            .collect(),
                    )
                }
                None => return Err(format!("unknown option {p:?} in authorized file").into()),
            }
        }
        out.insert(key, exits);
    }
    Ok(out)
}

/// Is `key` still enrolled? A file that cannot be read right now counts as yes: a
/// glitch must not disconnect everyone.
async fn still_authorized(cfg: &Config, key: &Key) -> bool {
    if cfg.authorized.contains_key(key) {
        return true;
    }
    let Some(path) = cfg.authorized_file.as_ref() else {
        return false;
    };
    match tokio::fs::read_to_string(path)
        .await
        .map(|t| parse_authorized(&t))
    {
        Ok(Ok(m)) => m.contains_key(key),
        _ => true,
    }
}

/// A client's entry, if enrolled (`Some(allowed exits)`).
async fn authorize(cfg: &Config, key: &Key) -> Option<Option<Vec<String>>> {
    if let Some(e) = cfg.authorized.get(key) {
        return Some(e.clone());
    }
    let text = tokio::fs::read_to_string(cfg.authorized_file.as_ref()?)
        .await
        .ok()?;
    parse_authorized(&text).ok()?.get(key).cloned()
}

// ---- server config file ----------------------------------------------------

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ListenKind {
    /// Plain WebSocket; put TLS in front (Cloudflare Tunnel, a reverse proxy).
    Ws,
    /// WebSocket over TLS, terminated here with your own certificate.
    Wss,
    Tcp,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Listen {
    pub transport: ListenKind,
    pub addr: String,
    /// PEM certificate chain (transport `wss`).
    #[serde(default)]
    pub cert: Option<String>,
    /// PEM private key (transport `wss`).
    #[serde(default)]
    pub key: Option<String>,
}

/// `server.toml`. See `docs/guide/server.md`. Relative paths are relative to the
/// directory holding this file, so the whole directory can be moved or copied.
#[derive(Debug, Deserialize)]
pub struct ServerFile {
    /// A name for this server, shown in invites.
    #[serde(default)]
    pub name: String,
    /// What invites tell new devices to connect to, e.g. `wss://vpn.example.com/`.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Optional public `host:port` of a `tcp` listener. Clients learn it and can
    /// switch to raw TCP (faster, but it does not look like web traffic).
    #[serde(default)]
    pub public_tcp: Option<String>,
    #[serde(default = "default_key_file")]
    pub key_file: String,
    #[serde(default)]
    pub token: String,
    pub authorized_file: Option<String>,
    pub invites_file: Option<String>,
    /// The exit used by devices that do not ask for one.
    pub default_exit: Option<String>,
    #[serde(default)]
    pub listen: Vec<Listen>,
    #[serde(default)]
    pub exit: BTreeMap<String, ExitConfig>,
    #[serde(skip)]
    pub base_dir: PathBuf,
}

fn default_key_file() -> String {
    "server.key".into()
}

impl ServerFile {
    pub fn parse(text: &str) -> Result<Self, BoxError> {
        Ok(toml::from_str(text)?)
    }

    pub fn load(path: &Path) -> Result<Self, BoxError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        let mut f = Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        f.base_dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
        Ok(f)
    }

    /// `public_url` and `public_tcp` as client endpoints.
    pub fn public_endpoints(&self) -> Vec<crate::config::Endpoint> {
        let mut v = Vec::new();
        if let Some(u) = self.public_url.as_deref().filter(|u| !u.is_empty()) {
            v.push(crate::config::Endpoint::ws(u));
        }
        if let Some(a) = self.public_tcp.as_deref().filter(|a| !a.is_empty()) {
            v.push(crate::config::Endpoint::tcp(a));
        }
        v
    }

    pub fn resolve(&self, p: &str) -> PathBuf {
        let p = Path::new(p);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.base_dir.join(p)
        }
    }

    /// Build the runtime config. Must run inside the tokio runtime (ssh and veil exits spawn tasks).
    pub async fn into_config(self) -> Result<(Config, Vec<Listen>), BoxError> {
        let key_path = self.resolve(&self.key_file);
        let keypair = crate::keys::load_or_create(&key_path.to_string_lossy()).await?;
        let exits = Exits::build(&self.exit, self.default_exit.as_deref(), &keypair)?;
        let mut cfg = Config::new(keypair);
        cfg.token = self.token.clone();
        cfg.exits = exits.clone();
        cfg.name = self.name.clone();
        cfg.endpoints = self.public_endpoints();
        if let Some(f) = &self.authorized_file {
            let path = self.resolve(f);
            // A missing file is fine: nobody is enrolled yet.
            if let Ok(text) = std::fs::read_to_string(&path) {
                cfg.authorized =
                    parse_authorized(&text).map_err(|e| format!("{}: {e}", path.display()))?;
            }
            for (k, e) in &cfg.authorized {
                if let Some(name) = e.iter().flatten().find(|n| !exits.has(n)) {
                    return Err(format!(
                        "device {} is limited to exit {name:?}, which is not defined in server.toml",
                        veil_proto::to_hex(k)
                    )
                    .into());
                }
            }
            cfg.authorized_file = Some(path);
        }
        cfg.invites_file = self.invites_file.as_deref().map(|f| self.resolve(f));
        let listen = if self.listen.is_empty() {
            vec![Listen {
                transport: ListenKind::Ws,
                addr: "127.0.0.1:8080".into(),
                cert: None,
                key: None,
            }]
        } else {
            self.listen
                .iter()
                .map(|l| Listen {
                    transport: l.transport,
                    addr: l.addr.clone(),
                    cert: l
                        .cert
                        .as_deref()
                        .map(|c| self.resolve(c).to_string_lossy().into_owned()),
                    key: l
                        .key
                        .as_deref()
                        .map(|c| self.resolve(c).to_string_lossy().into_owned()),
                })
                .collect()
        };
        Ok((cfg, listen))
    }
}

// ---- listeners -------------------------------------------------------------

pub async fn bind(addr: &str) -> std::io::Result<TcpListener> {
    TcpListener::bind(addr).await
}

/// Serve the WebSocket transport.
pub async fn serve(listener: TcpListener, cfg: Config) -> Result<(), BoxError> {
    let cfg = Arc::new(cfg);
    loop {
        let (stream, _) = listener.accept().await?;
        let cfg = cfg.clone();
        tokio::spawn(async move {
            let _ = handle_ws(stream, cfg).await;
        });
    }
}

/// Serve the raw TCP transport.
pub async fn serve_tcp(listener: TcpListener, cfg: Config) -> Result<(), BoxError> {
    let cfg = Arc::new(cfg);
    loop {
        let (stream, _) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let cfg = cfg.clone();
        tokio::spawn(async move {
            let _ = session(tcp::carrier(stream), cfg, None).await;
        });
    }
}

/// TLS acceptor for `wss` listeners.
#[cfg(feature = "tls")]
pub type Acceptor = tokio_rustls::TlsAcceptor;
#[cfg(not(feature = "tls"))]
pub type Acceptor = std::convert::Infallible;

/// Build a TLS acceptor from PEM files. ALPN is `http/1.1` only: this port speaks
/// WebSocket, and Chrome uses HTTP/1.1 for WebSocket connections.
#[cfg(feature = "tls")]
pub fn load_tls(cert: Option<&str>, key: Option<&str>) -> Result<Acceptor, BoxError> {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let cert = cert.ok_or("wss listener needs `cert`")?;
    let key = key.ok_or("wss listener needs `key`")?;
    let chain: Vec<CertificateDer> =
        CertificateDer::pem_file_iter(cert)?.collect::<Result<_, _>>()?;
    let key = PrivateKeyDer::from_pem_file(key)?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}

#[cfg(not(feature = "tls"))]
pub fn load_tls(_cert: Option<&str>, _key: Option<&str>) -> Result<Acceptor, BoxError> {
    Err("this build has no TLS support (feature `tls`)".into())
}

/// Serve WebSocket over TLS.
#[cfg(feature = "tls")]
pub async fn serve_wss(
    listener: TcpListener,
    cfg: Config,
    acceptor: Acceptor,
) -> Result<(), BoxError> {
    let cfg = Arc::new(cfg);
    loop {
        let (stream, _) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let (cfg, acceptor) = (cfg.clone(), acceptor.clone());
        tokio::spawn(async move {
            if let Ok(tls) = acceptor.accept(stream).await {
                let _ = front_door(tls, cfg).await;
            }
        });
    }
}

/// Serve every listener until one fails. `wss` listeners need an acceptor.
pub async fn serve_all(
    listeners: Vec<(ListenKind, TcpListener, Option<Acceptor>)>,
    cfg: Config,
) -> Result<(), BoxError> {
    let mut set = tokio::task::JoinSet::new();
    for (kind, l, acceptor) in listeners {
        let cfg = cfg.clone();
        match kind {
            ListenKind::Ws => set.spawn(serve(l, cfg)),
            ListenKind::Tcp => set.spawn(serve_tcp(l, cfg)),
            ListenKind::Wss => {
                #[cfg(feature = "tls")]
                {
                    let acceptor = acceptor.ok_or("wss listener without TLS config")?;
                    set.spawn(serve_wss(l, cfg, acceptor))
                }
                #[cfg(not(feature = "tls"))]
                {
                    let _ = (acceptor, l, cfg);
                    return Err("this build has no TLS support (feature `tls`)".into());
                }
            }
        };
    }
    match set.join_next().await {
        Some(r) => r?,
        None => Ok(()),
    }
}

// ---- WebSocket front door --------------------------------------------------

fn decoy() -> ErrorResponse {
    http::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/html; charset=utf-8")
        .body(Some(
            "<!doctype html><title>Welcome</title><h1>It works.</h1>".to_string(),
        ))
        .unwrap()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Read the request head (up to the blank line). Anything that is not a
/// WebSocket upgrade (a browser, a scanner, a health check) gets the decoy page
/// rather than a dropped connection, which would be a tell.
async fn read_head<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Vec<u8>> {
    let read = async {
        let mut head = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            head.extend_from_slice(&chunk[..n]);
            if head.windows(4).any(|w| w == b"\r\n\r\n") || head.len() >= 8192 {
                return Some(head);
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .ok()
        .flatten()
}

fn is_upgrade(head: &[u8]) -> bool {
    let head = String::from_utf8_lossy(head).to_ascii_lowercase();
    head.starts_with("get ") && head.contains("\nupgrade: websocket")
}

async fn send_decoy<S: AsyncWrite + Unpin>(mut stream: S) {
    let body = "<!doctype html><title>Welcome</title><h1>It works.</h1>";
    let resp = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

/// A stream that first replays bytes already read from it.
struct Replay<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Replay<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Replay<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn handle_ws(stream: TcpStream, cfg: Arc<Config>) -> Result<(), BoxError> {
    stream.set_nodelay(true)?;
    front_door(stream, cfg).await
}

/// HTTP front door shared by `ws` and `wss`: decoy for anything but a valid upgrade.
async fn front_door<S>(mut stream: S, cfg: Arc<Config>) -> Result<(), BoxError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(head) = read_head(&mut stream).await else {
        return Ok(());
    };
    if !is_upgrade(&head) {
        send_decoy(stream).await;
        return Ok(());
    }
    let stream = Replay {
        prefix: head,
        pos: 0,
        inner: stream,
    };
    let token = cfg.token.clone();
    let enroll: Arc<Mutex<Option<String>>> = Arc::default();
    let enroll_slot = enroll.clone();
    #[allow(clippy::result_large_err)] // signature fixed by tungstenite
    let gate = move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        *enroll_slot.lock().unwrap() = req
            .headers()
            .get(ENROLL_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(String::from);
        let ok = token.is_empty()
            || req
                .headers()
                .get(AUTH_HEADER)
                .is_some_and(|v| ct_eq(v.as_bytes(), token.as_bytes()));
        if ok {
            Ok(resp)
        } else {
            Err(decoy())
        }
    };
    let ws = accept_hdr_async(stream, gate).await?;
    let enroll = enroll.lock().unwrap().take();
    session(ws::carrier(ws), cfg, enroll).await
}

// ---- one client session ----------------------------------------------------

async fn session(
    mut carrier: Carrier,
    cfg: Arc<Config>,
    enroll: Option<String>,
) -> Result<(), BoxError> {
    let msg1 = match tokio::time::timeout(Duration::from_secs(10), carrier.rx.next()).await {
        Ok(Some(Ok(m))) => m,
        _ => return Ok(()),
    };
    let (session, msg2, client_key) = Handshake::respond(&cfg.keypair, &msg1)?;
    let allowed = match authorize(&cfg, &client_key).await {
        Some(a) => a,
        // Not enrolled: a valid one-time invite code enrols it now.
        None => match enroll {
            Some(code) => match admin::consume_invite(&cfg, &code, &client_key).await {
                Some(a) => a,
                None => return Ok(()),
            },
            None => return Ok(()), // unknown device: drop silently
        },
    };
    carrier.tx.send(msg2).await?;
    // The exits this device may use, its default first.
    let names = cfg.exits.names_for(allowed.as_deref());

    let mut link = link::start(carrier, session, Arc::new(Stats::default()));
    link.mux.announce_exits(&names).await;
    link.mux
        .announce_info(&crate::mux::ServerInfo {
            name: cfg.name.clone(),
            exits: cfg.exits.info_for(&names),
            endpoints: cfg.endpoints.clone(),
        })
        .await;
    // End the session soon after the device is revoked.
    let revoked = {
        let (cfg, key) = (cfg.clone(), client_key);
        async move {
            loop {
                tokio::time::sleep(cfg.revoke_check).await;
                if !still_authorized(&cfg, &key).await {
                    return;
                }
            }
        }
    };
    let accept = async {
        while let Some(req) = link.incoming.recv().await {
            let name = req.exit.clone().or_else(|| names.first().cloned());
            match name
                .filter(|n| names.contains(n))
                .and_then(|n| cfg.exits.get(&n))
            {
                Some(exit) => {
                    tokio::spawn(relay(req, exit));
                }
                None => {
                    let why = match &req.exit {
                        Some(n) if cfg.exits.has(n) => format!("this device may not use exit {n}"),
                        Some(n) => format!("the server has no exit named {n}"),
                        None => "no exit available".into(),
                    };
                    tokio::spawn(async move { req.reject(OpenError::Forbidden, &why).await });
                }
            }
        }
    };
    tokio::select! {
        _ = accept => {}
        _ = revoked => {
            eprintln!("device {} was revoked: closing its session", &veil_proto::to_hex(&client_key)[..12]);
            link.done.abort();
        }
    }
    Ok(())
}

fn classify(e: &std::io::Error) -> OpenError {
    use std::io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused => OpenError::Refused,
        PermissionDenied => OpenError::Forbidden,
        TimedOut => OpenError::Timeout,
        HostUnreachable | NetworkUnreachable | NotFound => OpenError::Unreachable,
        _ => OpenError::General,
    }
}

async fn relay(req: Incoming, exit: Arc<Exit>) {
    match exit.dial(&req.target).await {
        Ok(mut upstream) => {
            let mut local = req.accept().await;
            let _ = tokio::io::copy_bidirectional(&mut local, &mut upstream).await;
        }
        Err(e) => {
            let why = explain(&e, &req.target);
            req.reject(classify(&e), &why).await
        }
    }
}

/// A sentence for the client's log saying what went wrong at the exit.
fn explain(e: &std::io::Error, target: &crate::mux::Target) -> String {
    use std::io::ErrorKind::*;
    let text = e.to_string();
    if text.contains("lookup") || text.contains("resolve") || text.contains("nodename") {
        return format!("{target} does not resolve from the exit (no such name there)");
    }
    if e.get_ref().is_some() {
        return text; // already a full sentence (proxy and policy errors)
    }
    match e.kind() {
        ConnectionRefused => format!("{target} refused the connection"),
        TimedOut => format!("{target} did not answer (timed out)"),
        HostUnreachable | NetworkUnreachable => format!("{target} is unreachable from the exit"),
        _ => format!("{target}: {text}"),
    }
}

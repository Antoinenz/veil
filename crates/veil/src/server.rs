//! Server: accepts connections on one or more transports, authenticates, runs
//! the Noise handshake, then dials out for each stream the client opens through
//! the exit chosen for that client. Unauthenticated requests get a decoy.
//!
//! The server only makes outbound connections for clients, so it works behind
//! CGNAT when fronted by Cloudflare Tunnel (which dials out to Cloudflare).

use crate::{
    exit::{Exit, ExitSpec, Exits},
    link,
    mux::{Incoming, OpenError, Stats},
    transport::{tcp, ws, Carrier},
    BoxError, AUTH_HEADER,
};
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use std::{collections::HashMap, path::PathBuf, sync::Arc, time::Duration};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        http::{self, StatusCode},
    },
};
use veil_proto::{key_from_hex, Handshake, Key, Keypair};

/// Enrolled clients: public key -> the exit it should use (None = default).
pub type Authorized = HashMap<Key, Option<String>>;

#[derive(Clone)]
pub struct Config {
    pub keypair: Keypair,
    /// Required `x-veil-auth` value on WebSocket upgrades; empty disables the check.
    pub token: String,
    pub authorized: Authorized,
    /// File of enrolled clients, re-read on every connection so enrolling a
    /// device needs no restart. Format: see [`parse_authorized`].
    pub authorized_file: Option<PathBuf>,
    pub exits: Exits,
}

impl Config {
    pub fn new(keypair: Keypair) -> Self {
        Self {
            keypair,
            token: String::new(),
            authorized: HashMap::new(),
            authorized_file: None,
            exits: Exits::direct(),
        }
    }
}

/// Parse an authorized-clients file. One client per line:
/// `<public-key-hex> [exit=<name>]  # comment`.
pub fn parse_authorized(text: &str) -> Result<Authorized, BoxError> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let key = key_from_hex(parts.next().unwrap())?;
        let mut exit = None;
        for p in parts {
            match p.strip_prefix("exit=") {
                Some(n) => exit = Some(n.to_owned()),
                None => return Err(format!("unknown option {p:?} in authorized file").into()),
            }
        }
        out.insert(key, exit);
    }
    Ok(out)
}

/// A client's entry, if enrolled (`Some(exit preference)`).
async fn authorize(cfg: &Config, key: &Key) -> Option<Option<String>> {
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
    Ws,
    Tcp,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Listen {
    pub transport: ListenKind,
    pub addr: String,
}

/// `server.toml`. See `docs/guide/server.md`.
#[derive(Debug, Deserialize)]
pub struct ServerFile {
    #[serde(default = "default_key_file")]
    pub key_file: String,
    #[serde(default)]
    pub token: String,
    pub authorized_file: Option<String>,
    pub default_exit: Option<String>,
    #[serde(default)]
    pub listen: Vec<Listen>,
    #[serde(default)]
    pub exit: HashMap<String, ExitSpec>,
}

fn default_key_file() -> String {
    "veil.key".into()
}

impl ServerFile {
    pub fn parse(text: &str) -> Result<Self, BoxError> {
        Ok(toml::from_str(text)?)
    }

    /// Build the runtime config. Must run inside the tokio runtime (ssh exits spawn tasks).
    pub async fn into_config(self) -> Result<(Config, Vec<Listen>), BoxError> {
        let keypair = crate::keys::load_or_create(&self.key_file).await?;
        let exits = Exits::build(&self.exit, self.default_exit.as_deref())?;
        let mut cfg = Config::new(keypair);
        cfg.token = self.token;
        cfg.exits = exits.clone();
        if let Some(f) = self.authorized_file {
            cfg.authorized = parse_authorized(&std::fs::read_to_string(&f)?)?;
            for (k, e) in &cfg.authorized {
                if let Some(e) = e.as_deref().filter(|e| !exits.has(e)) {
                    return Err(format!(
                        "client {} uses undefined exit {e:?}",
                        veil_proto::to_hex(k)
                    )
                    .into());
                }
            }
            cfg.authorized_file = Some(PathBuf::from(f));
        }
        let listen = if self.listen.is_empty() {
            vec![Listen {
                transport: ListenKind::Ws,
                addr: "127.0.0.1:8080".into(),
            }]
        } else {
            self.listen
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
            let _ = session(tcp::carrier(stream), cfg).await;
        });
    }
}

/// Serve every listener until one fails.
pub async fn serve_all(
    listeners: Vec<(ListenKind, TcpListener)>,
    cfg: Config,
) -> Result<(), BoxError> {
    let mut set = tokio::task::JoinSet::new();
    for (kind, l) in listeners {
        let cfg = cfg.clone();
        match kind {
            ListenKind::Ws => set.spawn(serve(l, cfg)),
            ListenKind::Tcp => set.spawn(serve_tcp(l, cfg)),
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

/// Peek at the request head without consuming it. Anything that is not a
/// WebSocket upgrade (a browser, a scanner, a health check) gets the decoy page
/// rather than a dropped connection, which would be a tell.
async fn is_upgrade(stream: &TcpStream) -> bool {
    let mut buf = [0u8; 8192];
    let peek = async {
        loop {
            let n = stream.peek(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") || n == buf.len() {
                return Some(n);
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let Ok(Some(n)) = tokio::time::timeout(Duration::from_secs(10), peek).await else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
    head.starts_with("get ") && head.contains("\nupgrade: websocket")
}

async fn send_decoy(mut stream: TcpStream) {
    use tokio::io::AsyncWriteExt;
    let body = "<!doctype html><title>Welcome</title><h1>It works.</h1>";
    let resp = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/html; charset=utf-8\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.shutdown().await;
}

async fn handle_ws(stream: TcpStream, cfg: Arc<Config>) -> Result<(), BoxError> {
    stream.set_nodelay(true)?;
    if !is_upgrade(&stream).await {
        send_decoy(stream).await;
        return Ok(());
    }
    let token = cfg.token.clone();
    #[allow(clippy::result_large_err)] // signature fixed by tungstenite
    let gate = move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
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
    session(ws::carrier(ws), cfg).await
}

// ---- one client session ----------------------------------------------------

async fn session(mut carrier: Carrier, cfg: Arc<Config>) -> Result<(), BoxError> {
    let msg1 = match tokio::time::timeout(Duration::from_secs(10), carrier.rx.next()).await {
        Ok(Some(Ok(m))) => m,
        _ => return Ok(()),
    };
    let (session, msg2, client_key) = Handshake::respond(&cfg.keypair, &msg1)?;
    let Some(exit_pref) = authorize(&cfg, &client_key).await else {
        return Ok(()); // unknown device: drop silently
    };
    carrier.tx.send(msg2).await?;
    let exit = cfg.exits.pick(exit_pref.as_deref());

    let mut link = link::start(carrier, session, Arc::new(Stats::default()));
    while let Some(req) = link.incoming.recv().await {
        tokio::spawn(relay(req, exit.clone()));
    }
    Ok(())
}

fn classify(e: &std::io::Error) -> OpenError {
    use std::io::ErrorKind::*;
    match e.kind() {
        ConnectionRefused => OpenError::Refused,
        TimedOut => OpenError::Timeout,
        HostUnreachable | NetworkUnreachable | NotFound => OpenError::Unreachable,
        _ => OpenError::General,
    }
}

async fn relay(req: Incoming, exit: Arc<Exit>) {
    match exit.dial(&req.target).await {
        Ok(mut tcp) => {
            let _ = tcp.set_nodelay(true);
            let mut local = req.accept().await;
            let _ = tokio::io::copy_bidirectional(&mut local, &mut tcp).await;
        }
        Err(e) => req.reject(classify(&e)).await,
    }
}

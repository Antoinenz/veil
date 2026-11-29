//! Server: accepts WebSocket upgrades, authenticates, runs the Noise handshake,
//! then dials out for each stream the client opens (directly, or through an
//! upstream SOCKS5 proxy). Unauthenticated requests get a decoy response.
//!
//! The server only makes outbound connections for clients, so it works behind
//! CGNAT when fronted by Cloudflare Tunnel (which dials out to Cloudflare).

use crate::{
    link,
    mux::{Incoming, OpenError, Stats, Target},
    socks, BoxError, AUTH_HEADER,
};
use futures_util::{SinkExt, StreamExt};
use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::{
    accept_hdr_async,
    tungstenite::{
        handshake::server::{ErrorResponse, Request, Response},
        http::{self, StatusCode},
        Message,
    },
};
use veil_proto::{Handshake, Key, Keypair};

const DIAL_TIMEOUT: Duration = Duration::from_secs(15);

pub struct Config {
    pub keypair: Keypair,
    /// Required `x-veil-auth` value; empty disables the check.
    pub token: String,
    /// Enrolled client public keys.
    pub authorized: HashSet<Key>,
    /// File of enrolled client public keys (hex, one per line, `#` comments),
    /// re-read on every connection so enrolling a device needs no restart.
    pub authorized_file: Option<std::path::PathBuf>,
    /// Chain outbound connections through this SOCKS5 proxy (`host:port`).
    pub upstream_socks: Option<String>,
}

pub async fn bind(addr: &str) -> std::io::Result<TcpListener> {
    TcpListener::bind(addr).await
}

pub async fn serve(listener: TcpListener, cfg: Config) -> Result<(), BoxError> {
    let cfg = Arc::new(cfg);
    loop {
        let (stream, _) = listener.accept().await?;
        let cfg = cfg.clone();
        tokio::spawn(async move {
            let _ = handle(stream, cfg).await;
        });
    }
}

/// Parse an authorized-keys file: one hex key per line, `#` starts a comment.
pub fn parse_authorized(text: &str) -> Result<HashSet<Key>, BoxError> {
    let mut keys = HashSet::new();
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if !line.is_empty() {
            keys.insert(veil_proto::key_from_hex(line)?);
        }
    }
    Ok(keys)
}

async fn is_authorized(cfg: &Config, key: &Key) -> bool {
    if cfg.authorized.contains(key) {
        return true;
    }
    match &cfg.authorized_file {
        Some(f) => tokio::fs::read_to_string(f)
            .await
            .ok()
            .and_then(|t| parse_authorized(&t).ok())
            .is_some_and(|k| k.contains(key)),
        None => false,
    }
}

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

async fn handle(stream: TcpStream, cfg: Arc<Config>) -> Result<(), BoxError> {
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
    let mut ws = accept_hdr_async(stream, gate).await?;

    let msg1 = match ws.next().await {
        Some(Ok(Message::Binary(b))) => b,
        _ => return Ok(()),
    };
    let (session, msg2, client_key) = Handshake::respond(&cfg.keypair, &msg1)?;
    if !is_authorized(&cfg, &client_key).await {
        return Ok(()); // unknown device: drop silently
    }
    ws.send(Message::Binary(msg2.into())).await?;

    let mut link = link::start(ws, session, Arc::new(Stats::default()));
    while let Some(req) = link.incoming.recv().await {
        let upstream = cfg.upstream_socks.clone();
        tokio::spawn(relay(req, upstream));
    }
    Ok(())
}

async fn dial(target: &Target, upstream: Option<&str>) -> std::io::Result<TcpStream> {
    let fut = async {
        match upstream {
            Some(proxy) => socks::connect_via(proxy, target).await,
            None => match target {
                Target::Domain(d, p) => TcpStream::connect((d.as_str(), *p)).await,
                Target::Ip(ip, p) => TcpStream::connect((*ip, *p)).await,
            },
        }
    };
    tokio::time::timeout(DIAL_TIMEOUT, fut)
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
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

async fn relay(req: Incoming, upstream: Option<String>) {
    match dial(&req.target, upstream.as_deref()).await {
        Ok(mut tcp) => {
            let _ = tcp.set_nodelay(true);
            let mut local = req.accept().await;
            let _ = tokio::io::copy_bidirectional(&mut local, &mut tcp).await;
        }
        Err(e) => req.reject(classify(&e)).await,
    }
}

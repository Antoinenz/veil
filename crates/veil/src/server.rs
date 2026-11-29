//! Server: accepts WebSocket upgrades, authenticates, runs the Noise handshake,
//! then (spike) echoes packets. Unauthenticated requests get a decoy response.

use crate::{BoxError, AUTH_HEADER};
use futures_util::{SinkExt, StreamExt};
use std::{collections::HashSet, sync::Arc};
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

pub struct Config {
    pub keypair: Keypair,
    /// Required `x-veil-auth` value; empty disables the check.
    pub token: String,
    /// Enrolled client public keys.
    pub authorized: HashSet<Key>,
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

fn decoy() -> ErrorResponse {
    http::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "text/html; charset=utf-8")
        .body(Some("<!doctype html><title>Welcome</title><h1>It works.</h1>".to_string()))
        .unwrap()
}

async fn handle(stream: TcpStream, cfg: Arc<Config>) -> Result<(), BoxError> {
    stream.set_nodelay(true)?;
    let token = cfg.token.clone();
    let gate = move |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        let ok = token.is_empty()
            || req.headers().get(AUTH_HEADER).and_then(|v| v.to_str().ok()) == Some(token.as_str());
        if ok { Ok(resp) } else { Err(decoy()) }
    };
    let ws = accept_hdr_async(stream, gate).await?;
    let (mut tx, mut rx) = ws.split();

    let msg1 = match rx.next().await {
        Some(Ok(Message::Binary(b))) => b,
        _ => return Ok(()),
    };
    let (mut session, msg2, client_key) = Handshake::respond(&cfg.keypair, &msg1)?;
    if !cfg.authorized.contains(&client_key) {
        return Ok(()); // unknown device: drop silently
    }
    tx.send(Message::Binary(msg2.into())).await?;

    while let Some(msg) = rx.next().await {
        match msg? {
            Message::Binary(ct) => {
                let pkt = session.decrypt(&ct)?;
                // Spike: echo. Next step: write `pkt` to the TUN device, and
                // send packets read from TUN back through `session.encrypt`.
                tx.send(Message::Binary(session.encrypt(&pkt)?.into())).await?;
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    Ok(())
}

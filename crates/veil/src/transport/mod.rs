//! Transports: how bytes get from the client to a veil server.
//!
//! A [`Carrier`] is a message-oriented, ordered pipe: one Noise message per
//! message. Everything above it (handshake, session, mux) is carrier-agnostic.
//! Each transport knows how to build a carrier over any byte stream, so the same
//! code runs directly over TCP or *through another veil server* (multi-hop).
//!
//! | transport | carrier | notes |
//! |---|---|---|
//! | `ws`  | WebSocket (`ws://` / `wss://`) | the stealth transport; hides in web traffic |
//! | `tcp` | 2-byte length-prefixed frames | fastest on open networks; looks like nothing |
//!
//! Planned: `quic` (HTTP/3 datagrams), `udp`. See `docs/development/roadmap.md`.

#[cfg(feature = "chrome")]
pub mod chrome;
pub mod select;
pub mod tcp;
pub mod ws;

use crate::{
    mux::{Mux, Target},
    BoxError,
};
use futures_util::{Sink, SinkExt, Stream, StreamExt};
use std::pin::Pin;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use veil_proto::{Handshake, Key, Keypair, Session};

pub type MsgSink = Pin<Box<dyn Sink<Vec<u8>, Error = BoxError> + Send>>;
pub type MsgStream = Pin<Box<dyn Stream<Item = Result<Vec<u8>, BoxError>> + Send>>;

/// An ordered, message-oriented connection.
pub struct Carrier {
    pub tx: MsgSink,
    pub rx: MsgStream,
}

pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
pub type BoxedStream = Box<dyn Duplex>;

/// Where a connection starts from: this machine, or through an already
/// established veil session (the previous hop).
#[derive(Clone)]
pub enum Underlay {
    Direct,
    /// Through an established session, leaving its server by the named exit (its default if `None`).
    Via(Mux, Option<String>),
}

impl Underlay {
    pub async fn connect(&self, host: &str, port: u16) -> std::io::Result<BoxedStream> {
        match self {
            Underlay::Direct => {
                let s = TcpStream::connect((host, port)).await?;
                s.set_nodelay(true)?;
                Ok(Box::new(s))
            }
            Underlay::Via(mux, exit) => {
                let target = match host.parse::<std::net::IpAddr>() {
                    Ok(ip) => Target::Ip(ip, port),
                    Err(_) => Target::Domain(host.to_owned(), port),
                };
                let s = mux
                    .open(&target, exit.as_deref())
                    .await
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                Ok(Box::new(s))
            }
        }
    }
}

/// Run the client half of the Noise handshake over a carrier.
pub async fn client_handshake(
    c: &mut Carrier,
    me: &Keypair,
    server_key: &Key,
) -> Result<Session, BoxError> {
    let (hs, msg1) = Handshake::initiator(me, server_key)?;
    c.tx.send(msg1).await?;
    let msg2 = match c.rx.next().await {
        Some(Ok(m)) => m,
        Some(Err(e)) => return Err(e),
        None => return Err(
            "server closed during handshake (wrong token, key not enrolled, or not a veil server)"
                .into(),
        ),
    };
    Ok(hs.finish(&msg2)?)
}

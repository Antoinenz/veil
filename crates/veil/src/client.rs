//! Client: connect, handshake, and exchange packets.

use crate::{BoxError, AUTH_HEADER};
use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};
use veil_proto::{Handshake, Key, Keypair, Session};

pub struct Connection {
    ws: WebSocketStream<MaybeTlsStream<tokio::net::TcpStream>>,
    session: Session,
}

pub async fn connect(url: &str, token: &str, me: &Keypair, server_key: &Key) -> Result<Connection, BoxError> {
    let mut req = url.into_client_request()?;
    if !token.is_empty() {
        req.headers_mut().insert(AUTH_HEADER, token.parse()?);
    }
    let (mut ws, _) = connect_async(req).await?;
    let (hs, msg1) = Handshake::initiator(me, server_key)?;
    ws.send(Message::Binary(msg1.into())).await?;
    let msg2 = match ws.next().await {
        Some(Ok(Message::Binary(b))) => b,
        _ => return Err("server closed during handshake".into()),
    };
    Ok(Connection { ws, session: hs.finish(&msg2)? })
}

impl Connection {
    pub async fn send(&mut self, pkt: &[u8]) -> Result<(), BoxError> {
        let ct = self.session.encrypt(pkt)?;
        self.ws.send(Message::Binary(ct.into())).await?;
        Ok(())
    }

    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>, BoxError> {
        loop {
            match self.ws.next().await {
                Some(Ok(Message::Binary(ct))) => return Ok(Some(self.session.decrypt(&ct)?)),
                Some(Ok(Message::Close(_))) | None => return Ok(None),
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(e.into()),
            }
        }
    }
}

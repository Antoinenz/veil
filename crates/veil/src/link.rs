//! Moves mux frames over a WebSocket, one Noise message per frame.
//!
//! Reading and writing run as separate futures so a full send buffer on one
//! side can never stop us draining the other (two peers blocked sending to each
//! other would deadlock otherwise).

use crate::mux::{Incoming, Mux, Stats};
use crate::BoxError;
use futures_util::{SinkExt, StreamExt};
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    sync::mpsc,
    task::JoinHandle,
};
use tokio_tungstenite::{tungstenite::Message, WebSocketStream};
use veil_proto::Session;

/// A running session: open streams on `mux`, accept the peer's from `incoming`.
pub struct Link {
    pub mux: Mux,
    pub incoming: mpsc::UnboundedReceiver<Incoming>,
    /// Finishes when the session ends, with the reason if it was an error.
    pub done: JoinHandle<Result<(), BoxError>>,
}

pub fn start<S>(ws: WebSocketStream<S>, session: Session, stats: Arc<Stats>) -> Link
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (mux, incoming) = Mux::new(out_tx, stats);
    let session = Arc::new(Mutex::new(session));
    let (mut sink, mut stream) = ws.split();

    let sess = session.clone();
    let writer = async move {
        while let Some(frame) = out_rx.recv().await {
            let ct = sess.lock().unwrap().encrypt(&frame)?;
            sink.send(Message::Binary(ct.into())).await?;
        }
        let _ = sink.close().await;
        Ok::<(), BoxError>(())
    };
    let reader = async move {
        while let Some(msg) = stream.next().await {
            match msg? {
                Message::Binary(ct) => {
                    let pt = session.lock().unwrap().decrypt(&ct)?;
                    if in_tx.send(pt).await.is_err() {
                        break;
                    }
                }
                Message::Close(_) => break,
                _ => {} // tungstenite answers pings itself
            }
        }
        Ok::<(), BoxError>(())
    };

    let m = mux.clone();
    let done = tokio::spawn(async move {
        tokio::select! {
            r = writer => r,
            r = reader => r,
            r = m.run(in_rx) => r,
        }
    });
    Link {
        mux,
        incoming,
        done,
    }
}

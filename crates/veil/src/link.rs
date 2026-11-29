//! Runs a Noise session over a carrier and puts a mux on top of it.
//!
//! Reading and writing run as separate futures so a full send buffer on one
//! side can never stop us draining the other (two peers blocked sending to each
//! other would deadlock otherwise).

use crate::{
    mux::{Incoming, Mux, Stats},
    transport::Carrier,
    BoxError,
};
use futures_util::{SinkExt, StreamExt};
use std::sync::{Arc, Mutex};
use tokio::{sync::mpsc, task::JoinHandle};
use veil_proto::Session;

/// A running session: open streams on `mux`, accept the peer's from `incoming`.
pub struct Link {
    pub mux: Mux,
    pub incoming: mpsc::UnboundedReceiver<Incoming>,
    /// Finishes when the session ends, with the reason if it was an error.
    pub done: JoinHandle<Result<(), BoxError>>,
}

pub fn start(carrier: Carrier, session: Session, stats: Arc<Stats>) -> Link {
    let (out_tx, mut out_rx) = mpsc::channel::<Vec<u8>>(256);
    let (in_tx, in_rx) = mpsc::channel::<Vec<u8>>(256);
    let (mux, incoming) = Mux::new(out_tx, stats);
    let session = Arc::new(Mutex::new(session));
    let Carrier { mut tx, mut rx } = carrier;

    let sess = session.clone();
    let writer = async move {
        while let Some(frame) = out_rx.recv().await {
            let ct = sess.lock().unwrap().encrypt(&frame)?;
            tx.send(ct).await?;
        }
        let _ = tx.close().await;
        Ok::<(), BoxError>(())
    };
    let reader = async move {
        while let Some(msg) = rx.next().await {
            let pt = session.lock().unwrap().decrypt(&msg?)?;
            if in_tx.send(pt).await.is_err() {
                break;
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

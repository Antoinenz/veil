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

/// Padding: every frame is wrapped as `len u16 | frame | zeros` and rounded up to a
/// size bucket before encryption, so the many tiny control frames (window updates,
/// pings, stream opens) do not appear on the wire as distinctive 25 to 60 byte
/// messages. Frames up to 1 KiB go to fixed buckets; larger ones to a multiple of 64.
/// The padding is inside the encrypted session, so it costs bandwidth only.
const BUCKETS: [usize; 7] = [128, 192, 256, 384, 512, 768, 1024];

fn padded_len(n: usize) -> usize {
    match BUCKETS.iter().find(|b| **b >= n) {
        Some(b) => *b,
        None => n.div_ceil(64) * 64,
    }
}

pub(crate) fn pad(frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(padded_len(frame.len() + 2));
    out.extend_from_slice(&(frame.len() as u16).to_be_bytes());
    out.extend_from_slice(frame);
    out.resize(padded_len(frame.len() + 2), 0);
    out
}

pub(crate) fn unpad(buf: &[u8]) -> Option<&[u8]> {
    let len = u16::from_be_bytes(buf.get(..2)?.try_into().ok()?) as usize;
    buf.get(2..2 + len)
}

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
            let ct = sess.lock().unwrap().encrypt(&pad(&frame))?;
            tx.send(ct).await?;
        }
        let _ = tx.close().await;
        Ok::<(), BoxError>(())
    };
    let reader = async move {
        while let Some(msg) = rx.next().await {
            let padded = session.lock().unwrap().decrypt(&msg?)?;
            let frame = unpad(&padded).ok_or("malformed frame")?.to_vec();
            if in_tx.send(frame).await.is_err() {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pads_small_frames_to_buckets_and_round_trips() {
        for n in [0, 5, 9, 30, 126, 127, 200, 1000, 1022, 1023, 5000, 16389] {
            let frame = vec![7u8; n];
            let p = pad(&frame);
            assert!(p.len() >= n + 2);
            assert_eq!(unpad(&p), Some(&frame[..]));
            if n + 2 <= 1024 {
                assert!(BUCKETS.contains(&p.len()), "{n} -> {}", p.len());
                assert!(p.len() >= 128);
            } else {
                assert_eq!(p.len() % 64, 0);
            }
        }
    }

    #[test]
    fn rejects_truncated() {
        assert_eq!(unpad(&[]), None);
        assert_eq!(unpad(&[0, 9, 1, 2]), None);
    }
}

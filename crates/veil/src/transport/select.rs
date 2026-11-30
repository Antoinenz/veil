//! Endpoint selection: race the ways of reaching a server and keep the first
//! that completes a veil handshake ("Happy Eyeballs"). The winner is remembered
//! and tried first next time, so reconnects are instant and a blocked transport
//! quietly stops being preferred.

use super::{client_handshake, tcp, ws, Carrier, Underlay};
use crate::{
    config::{Endpoint, Hop, TransportKind},
    BoxError,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::task::JoinSet;
use veil_proto::{key_from_hex, Keypair, Session};

/// Delay between starting successive candidates.
const STAGGER: Duration = Duration::from_millis(250);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(15);

/// Which endpoint last worked for each hop (by index).
#[derive(Clone, Default)]
pub struct Memory(Arc<Mutex<HashMap<usize, usize>>>);

impl Memory {
    fn preferred(&self, hop: usize) -> Option<usize> {
        self.0.lock().unwrap().get(&hop).copied()
    }
    fn remember(&self, hop: usize, endpoint: usize) {
        self.0.lock().unwrap().insert(hop, endpoint);
    }
}

pub struct Connected {
    pub carrier: Carrier,
    pub session: Session,
    /// Index of the endpoint that won.
    pub endpoint: usize,
}

async fn attempt(
    ep: Endpoint,
    token: String,
    enroll: Option<String>,
    ca_file: Option<String>,
    underlay: Underlay,
    me: Keypair,
    server_key: [u8; 32],
) -> Result<(Carrier, Session), BoxError> {
    let work = async {
        let mut carrier = match ep.transport {
            TransportKind::Ws => {
                let url = ep.url.as_deref().ok_or("ws endpoint needs a url")?;
                let direct = matches!(underlay, Underlay::Direct);
                ws::dial(
                    url,
                    &ws::DialOpts {
                        token: &token,
                        enroll: enroll.as_deref(),
                        ca_file: ca_file.as_deref(),
                    },
                    direct,
                    |h, p| async move { underlay.connect(&h, p).await },
                )
                .await?
            }
            TransportKind::Tcp => {
                let addr = ep.addr.as_deref().ok_or("tcp endpoint needs an addr")?;
                let (host, port) = addr.rsplit_once(':').ok_or("tcp addr must be host:port")?;
                let stream = underlay
                    .connect(host.trim_matches(['[', ']']), port.parse()?)
                    .await?;
                tcp::carrier(stream)
            }
        };
        let session = client_handshake(&mut carrier, &me, &server_key).await?;
        Ok::<_, BoxError>((carrier, session))
    };
    tokio::time::timeout(ATTEMPT_TIMEOUT, work)
        .await
        .map_err(|_| "timed out")?
}

/// Reach `hop` (the `hop_idx`-th in the route) from `underlay`.
pub async fn connect_hop(
    hop: &Hop,
    hop_idx: usize,
    underlay: &Underlay,
    me: &Keypair,
    memory: &Memory,
    ca_file: Option<&str>,
) -> Result<Connected, BoxError> {
    connect_hop_with(hop, hop_idx, underlay, me, memory, ca_file, None).await
}

/// [`connect_hop`], optionally limited to one protocol.
pub async fn connect_hop_with(
    hop: &Hop,
    hop_idx: usize,
    underlay: &Underlay,
    me: &Keypair,
    memory: &Memory,
    ca_file: Option<&str>,
    only: Option<TransportKind>,
) -> Result<Connected, BoxError> {
    let server_key = key_from_hex(&hop.key)?;
    // Enrolling sends the invite code in the WebSocket upgrade, so until the device
    // is enrolled a protocol choice cannot shut WebSocket out.
    let only = only.filter(|_| hop.enroll.is_none());
    let mut order: Vec<usize> = (0..hop.endpoint.len())
        .filter(|i| only.is_none_or(|k| hop.endpoint[*i].transport == k))
        .collect();
    if order.is_empty() {
        let k = only.map_or("any", TransportKind::name);
        return Err(format!(
            "hop {} has no {k} address; switch protocol back to Auto",
            hop_idx + 1
        )
        .into());
    }
    if let Some(p) = memory.preferred(hop_idx).filter(|p| order.contains(p)) {
        order.retain(|i| *i != p);
        order.insert(0, p);
    }
    let mut set = JoinSet::new();
    for (rank, idx) in order.into_iter().enumerate() {
        let (ep, token, enroll, ca, underlay, me) = (
            hop.endpoint[idx].clone(),
            hop.token.clone(),
            hop.enroll.clone(),
            ca_file.map(String::from),
            underlay.clone(),
            me.clone(),
        );
        set.spawn(async move {
            tokio::time::sleep(STAGGER * rank as u32).await;
            (
                idx,
                attempt(ep, token, enroll, ca, underlay, me, server_key).await,
            )
        });
    }
    let mut errors = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok((idx, Ok((carrier, session)))) => {
                memory.remember(hop_idx, idx);
                set.abort_all();
                return Ok(Connected {
                    carrier,
                    session,
                    endpoint: idx,
                });
            }
            Ok((idx, Err(e))) => errors.push(format!("{}: {e}", hop.endpoint[idx].label())),
            Err(_) => {}
        }
    }
    Err(format!("could not reach hop {}: {}", hop_idx + 1, errors.join("; ")).into())
}

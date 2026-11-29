//! Client: connects to the server, keeps the session alive (reconnecting with
//! backoff) and exposes a local SOCKS5 proxy whose connections are carried
//! over it. [`start`] returns a [`Handle`] that a UI can watch and control.

use crate::{
    config::ClientConfig,
    link,
    mux::{Mux, OpenError, Stats},
    socks, BoxError, AUTH_HEADER,
};
use futures_util::{SinkExt, StreamExt};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tokio_tungstenite::{
    connect_async,
    tungstenite::{client::IntoClientRequest, Message},
    MaybeTlsStream, WebSocketStream,
};
use veil_proto::{key_from_hex, Handshake, Key, Keypair, Session};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// Open the WebSocket and complete the Noise handshake.
pub async fn dial(
    url: &str,
    token: &str,
    me: &Keypair,
    server_key: &Key,
) -> Result<(WebSocketStream<MaybeTlsStream<TcpStream>>, Session), BoxError> {
    let mut req = url.into_client_request()?;
    if !token.is_empty() {
        req.headers_mut().insert(AUTH_HEADER, token.parse()?);
    }
    let (mut ws, _) = connect_async(req).await?;
    let (hs, msg1) = Handshake::initiator(me, server_key)?;
    ws.send(Message::Binary(msg1.into())).await?;
    let msg2 = match ws.next().await {
        Some(Ok(Message::Binary(b))) => b,
        _ => return Err(
            "server closed during handshake (wrong token, key not enrolled, or not a veil server)"
                .into(),
        ),
    };
    Ok((ws, hs.finish(&msg2)?))
}

#[derive(Clone, Debug, PartialEq)]
pub enum State {
    Off,
    Connecting,
    Connected,
    /// Waiting to retry after a failure.
    Backoff {
        retry_in: Duration,
    },
}

#[derive(Clone, Debug)]
pub struct Status {
    pub state: State,
    pub since: Instant,
    pub last_error: Option<String>,
}

/// Bounded in-memory log shown by the UI (and echoed to stderr when headless).
pub struct Log {
    lines: Mutex<VecDeque<String>>,
    echo: bool,
}

impl Log {
    pub fn new(echo: bool) -> Arc<Self> {
        Arc::new(Self {
            lines: Mutex::new(VecDeque::new()),
            echo,
        })
    }
    pub fn push(&self, msg: impl Into<String>) {
        let msg = msg.into();
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let line = format!(
            "{:02}:{:02}:{:02} {msg}",
            (secs / 3600) % 24,
            (secs / 60) % 60,
            secs % 60
        );
        if self.echo {
            eprintln!("{line}");
        }
        let mut l = self.lines.lock().unwrap();
        if l.len() >= 200 {
            l.pop_front();
        }
        l.push_back(line);
    }
    pub fn snapshot(&self) -> Vec<String> {
        self.lines.lock().unwrap().iter().cloned().collect()
    }
}

/// What a UI holds: live status, counters, log, and the on/off switch.
pub struct Handle {
    pub status: watch::Receiver<Status>,
    pub stats: Arc<Stats>,
    pub log: Arc<Log>,
    enabled: watch::Sender<bool>,
    /// Address the SOCKS5 proxy actually bound to.
    pub socks_addr: std::net::SocketAddr,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Handle {
    pub fn set_enabled(&self, on: bool) {
        let _ = self.enabled.send(on);
    }
    pub fn enabled(&self) -> bool {
        *self.enabled.borrow()
    }
    pub fn stop(&self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Bind the local SOCKS5 listener and start the connection supervisor.
/// `enabled` sets whether it should connect straight away.
pub async fn start(
    cfg: ClientConfig,
    keypair: Keypair,
    log: Arc<Log>,
    enabled: bool,
) -> Result<Handle, BoxError> {
    cfg.validate()?;
    let server_key = key_from_hex(&cfg.server_key)?;
    let listener = TcpListener::bind(&cfg.listen).await?;
    let socks_addr = listener.local_addr()?;
    let stats = Arc::new(Stats::default());
    let (status_tx, status_rx) = watch::channel(Status {
        state: State::Off,
        since: Instant::now(),
        last_error: None,
    });
    let (enabled_tx, enabled_rx) = watch::channel(enabled);
    let (mux_tx, mux_rx) = watch::channel::<Option<Mux>>(None);

    let sup = tokio::spawn(supervise(
        cfg,
        keypair,
        server_key,
        stats.clone(),
        log.clone(),
        status_tx,
        enabled_rx,
        mux_tx,
    ));
    let lis = tokio::spawn(listen(listener, mux_rx, log.clone()));
    log.push(format!("SOCKS5 proxy listening on {socks_addr}"));
    Ok(Handle {
        status: status_rx,
        stats,
        log,
        enabled: enabled_tx,
        socks_addr,
        tasks: vec![sup, lis],
    })
}

#[allow(clippy::too_many_arguments)]
async fn supervise(
    cfg: ClientConfig,
    keypair: Keypair,
    server_key: Key,
    stats: Arc<Stats>,
    log: Arc<Log>,
    status: watch::Sender<Status>,
    mut enabled: watch::Receiver<bool>,
    mux_out: watch::Sender<Option<Mux>>,
) {
    let set = |state: State, err: Option<String>| {
        let _ = status.send(Status {
            state,
            since: Instant::now(),
            last_error: err,
        });
    };
    let mut delay = Duration::from_secs(1);
    loop {
        while !*enabled.borrow() {
            set(State::Off, None);
            if enabled.changed().await.is_err() {
                return;
            }
        }
        set(State::Connecting, None);
        log.push(format!("connecting to {}", cfg.url));
        let attempt = tokio::time::timeout(
            CONNECT_TIMEOUT,
            dial(&cfg.url, &cfg.token, &keypair, &server_key),
        )
        .await;
        let err = match attempt {
            Ok(Ok((ws, session))) => {
                let l = link::start(ws, session, stats.clone());
                let _ = mux_out.send(Some(l.mux.clone()));
                set(State::Connected, None);
                log.push("connected");
                let connected_at = Instant::now();
                let mut done = l.done;
                let res = tokio::select! {
                    r = &mut done => r.unwrap_or_else(|e| Err(e.to_string().into())),
                    _ = enabled.wait_for(|on| !*on) => { done.abort(); Ok(()) }
                };
                let _ = mux_out.send(None);
                if connected_at.elapsed() > Duration::from_secs(30) {
                    delay = Duration::from_secs(1);
                }
                match res {
                    Ok(()) if !*enabled.borrow() => {
                        log.push("disconnected");
                        continue;
                    }
                    Ok(()) => "server closed the connection".to_string(),
                    Err(e) => e.to_string(),
                }
            }
            Ok(Err(e)) => e.to_string(),
            Err(_) => "timed out connecting".to_string(),
        };
        log.push(format!(
            "connection lost: {err}; retrying in {}s",
            delay.as_secs()
        ));
        set(State::Backoff { retry_in: delay }, Some(err));
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = enabled.wait_for(|on| !*on) => {}
        }
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}

async fn listen(listener: TcpListener, mux: watch::Receiver<Option<Mux>>, log: Arc<Log>) {
    loop {
        let Ok((sock, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let current = mux.borrow().clone();
        let log = log.clone();
        tokio::spawn(async move {
            let _ = proxy_conn(sock, current, &log).await;
        });
    }
}

async fn proxy_conn(mut sock: TcpStream, mux: Option<Mux>, log: &Log) -> std::io::Result<()> {
    sock.set_nodelay(true)?;
    let target = socks::accept(&mut sock).await?;
    let Some(mux) = mux else {
        socks::reply(&mut sock, socks::REP_GENERAL).await?;
        return Ok(());
    };
    match mux.open(&target).await {
        Ok(mut stream) => {
            socks::reply(&mut sock, socks::REP_OK).await?;
            let _ = tokio::io::copy_bidirectional(&mut sock, &mut stream).await;
        }
        Err(e) => {
            log.push(format!("{target}: {e}"));
            let code = match e {
                OpenError::Refused => socks::REP_REFUSED,
                OpenError::Unreachable => socks::REP_HOST_UNREACHABLE,
                OpenError::Timeout => socks::REP_TTL_EXPIRED,
                OpenError::Unsupported => socks::REP_CMD_UNSUPPORTED,
                OpenError::General | OpenError::Disconnected => socks::REP_GENERAL,
            };
            socks::reply(&mut sock, code).await?;
        }
    }
    Ok(())
}

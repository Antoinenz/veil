//! Client: connects to the server, keeps the session alive (reconnecting with
//! backoff) and exposes a local SOCKS5 proxy whose connections are carried
//! over it. [`start`] returns a [`Handle`] that a UI can watch and control.

use crate::{
    config::ClientConfig,
    link::{self, Link},
    mux::{Mux, OpenError, Stats},
    socks,
    transport::{
        select::{connect_hop, Memory},
        Underlay,
    },
    BoxError,
};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
};
use veil_proto::Keypair;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// An established route: one link per hop, each nested inside the previous one.
struct Route {
    /// Mux of the last hop (the exit): streams opened here leave from the exit.
    mux: Mux,
    done: JoinSet<Result<(), BoxError>>,
    path: String,
}

/// Connect hop by hop. Hop 1 is dialled directly; every later hop is reached
/// *through* the previous one and has its own end-to-end session, so a middle
/// hop sees only ciphertext.
async fn connect_route(
    cfg: &ClientConfig,
    keypair: &Keypair,
    stats: &Arc<Stats>,
    memory: &Memory,
) -> Result<Route, BoxError> {
    let mut underlay = Underlay::Direct;
    let mut done = JoinSet::new();
    let mut path = Vec::new();
    let last = cfg.hops.len() - 1;
    let mut mux = None;
    for (i, hop) in cfg.hops.iter().enumerate() {
        let c = connect_hop(hop, i, &underlay, keypair, memory, cfg.ca_file.as_deref()).await?;
        path.push(hop.endpoint[c.endpoint].label());
        let hop_stats = if i == last {
            stats.clone()
        } else {
            Arc::new(Stats::default())
        };
        let Link {
            mux: m,
            incoming: _,
            done: d,
        } = link::start(c.carrier, c.session, hop_stats);
        done.spawn(async move { d.await.unwrap_or_else(|e| Err(e.to_string().into())) });
        underlay = Underlay::Via(m.clone(), hop.exit.clone());
        mux = Some(m);
    }
    Ok(Route {
        mux: mux.expect("validated: at least one hop"),
        done,
        path: path.join(" -> "),
    })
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
    /// The exit new connections use unless the SOCKS username names another.
    exit: Arc<Mutex<Option<String>>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Handle {
    pub fn set_enabled(&self, on: bool) {
        let _ = self.enabled.send(on);
    }
    pub fn enabled(&self) -> bool {
        *self.enabled.borrow()
    }

    /// Exits the server offers this device, default first (empty until connected).
    pub fn exits(&self) -> Vec<String> {
        self.stats.exits.lock().unwrap().clone()
    }

    /// The exit in use: the one chosen, else the server's default.
    pub fn exit(&self) -> Option<String> {
        self.exit
            .lock()
            .unwrap()
            .clone()
            .or_else(|| self.exits().into_iter().next())
    }

    /// Choose the exit for new connections. Takes effect immediately, no reconnect.
    pub fn set_exit(&self, name: Option<String>) {
        *self.exit.lock().unwrap() = name;
    }

    /// Switch to the next exit the server offers; returns its name.
    pub fn next_exit(&self) -> Option<String> {
        let list = self.exits();
        if list.is_empty() {
            return None;
        }
        let cur = self.exit();
        let i = cur
            .as_ref()
            .and_then(|c| list.iter().position(|n| n == c))
            .map_or(0, |i| (i + 1) % list.len());
        self.set_exit(Some(list[i].clone()));
        Some(list[i].clone())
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
    let listener = TcpListener::bind(&cfg.listen).await?;
    let socks_addr = listener.local_addr()?;
    let cfg_exit = cfg.exit.clone();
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
        stats.clone(),
        log.clone(),
        status_tx,
        enabled_rx,
        mux_tx,
    ));
    let exit = Arc::new(Mutex::new(cfg_exit));
    let lis = tokio::spawn(listen(listener, mux_rx, log.clone(), exit.clone()));
    log.push(format!("SOCKS5 proxy listening on {socks_addr}"));
    Ok(Handle {
        status: status_rx,
        stats,
        log,
        enabled: enabled_tx,
        socks_addr,
        exit,
        tasks: vec![sup, lis],
    })
}

#[allow(clippy::too_many_arguments)]
async fn supervise(
    cfg: ClientConfig,
    keypair: Keypair,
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
    let memory = Memory::default();
    loop {
        while !*enabled.borrow() {
            set(State::Off, None);
            if enabled.changed().await.is_err() {
                return;
            }
        }
        set(State::Connecting, None);
        let hops = cfg.hops.len();
        log.push(if hops == 1 {
            "connecting".to_string()
        } else {
            format!("connecting through {hops} hops")
        });
        let attempt = tokio::time::timeout(
            CONNECT_TIMEOUT,
            connect_route(&cfg, &keypair, &stats, &memory),
        )
        .await;
        let err = match attempt {
            Ok(Ok(mut route)) => {
                let _ = mux_out.send(Some(route.mux.clone()));
                set(State::Connected, None);
                log.push(format!("connected via {}", route.path));
                let connected_at = Instant::now();
                let res = tokio::select! {
                    r = route.done.join_next() => match r {
                        Some(Ok(r)) => r,
                        Some(Err(e)) => Err(e.to_string().into()),
                        None => Ok(()),
                    },
                    _ = enabled.wait_for(|on| !*on) => Ok(()),
                };
                route.done.abort_all();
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

async fn listen(
    listener: TcpListener,
    mux: watch::Receiver<Option<Mux>>,
    log: Arc<Log>,
    exit: Arc<Mutex<Option<String>>>,
) {
    loop {
        let Ok((sock, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let current = mux.borrow().clone();
        let default_exit = exit.lock().unwrap().clone();
        let log = log.clone();
        tokio::spawn(async move {
            let _ = proxy_conn(sock, current, default_exit, &log).await;
        });
    }
}

async fn proxy_conn(
    mut sock: TcpStream,
    mux: Option<Mux>,
    default_exit: Option<String>,
    log: &Log,
) -> std::io::Result<()> {
    sock.set_nodelay(true)?;
    let (target, user) = socks::accept(&mut sock).await?;
    let Some(mux) = mux else {
        socks::reply(&mut sock, socks::REP_GENERAL).await?;
        return Ok(());
    };
    // A SOCKS username names the exit for this one connection (socks5://home@127.0.0.1:1080).
    let exit = user.or(default_exit);
    match mux.open(&target, exit.as_deref()).await {
        Ok(mut stream) => {
            socks::reply(&mut sock, socks::REP_OK).await?;
            let _ = tokio::io::copy_bidirectional(&mut sock, &mut stream).await;
        }
        Err(e) => {
            log.push(format!(
                "{target}: {e}{}",
                exit.map(|x| format!(" (exit {x})")).unwrap_or_default()
            ));
            let code = match e {
                OpenError::Refused => socks::REP_REFUSED,
                OpenError::Unreachable => socks::REP_HOST_UNREACHABLE,
                OpenError::Timeout => socks::REP_TTL_EXPIRED,
                OpenError::Unsupported => socks::REP_CMD_UNSUPPORTED,
                OpenError::Forbidden => socks::REP_NOT_ALLOWED,
                OpenError::General | OpenError::Disconnected => socks::REP_GENERAL,
            };
            socks::reply(&mut sock, code).await?;
        }
    }
    Ok(())
}

/// Keep a session to another server alive (used by `veil` exits). Returns the
/// current mux, `None` while reconnecting, and the task to abort to stop it.
pub fn keep_route(
    cfg: ClientConfig,
    keypair: Keypair,
) -> (watch::Receiver<Option<Mux>>, tokio::task::JoinHandle<()>) {
    let (mux_tx, mux_rx) = watch::channel::<Option<Mux>>(None);
    let task = tokio::spawn(async move {
        let (_enabled_tx, enabled_rx) = watch::channel(true); // kept alive by this scope
        let (status_tx, _status_rx) = watch::channel(Status {
            state: State::Off,
            since: Instant::now(),
            last_error: None,
        });
        supervise(
            cfg,
            keypair,
            Arc::new(Stats::default()),
            Log::new(true),
            status_tx,
            enabled_rx,
            mux_tx,
        )
        .await;
    });
    (mux_rx, task)
}

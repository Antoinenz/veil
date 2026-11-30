//! Client: connects to the server, keeps the session alive (reconnecting with
//! backoff) and exposes a local SOCKS5 proxy whose connections are carried
//! over it. [`start`] returns a [`Handle`] that a UI can watch and control.

use crate::{
    config::{ClientConfig, LocalMode, TransportKind},
    link::{self, Link},
    mux::{Mux, OpenError, ServerInfo, Stats, Target},
    socks,
    transport::{
        select::{connect_hop_with, Memory},
        Underlay,
    },
    BoxError,
};
use std::{
    collections::VecDeque,
    io::Write,
    net::IpAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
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
    info: RouteInfo,
}

/// How the live session is carried, for display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteInfo {
    /// Protocol of the first hop (what this device's network sees).
    pub transport: TransportKind,
    /// "WebSocket over TLS, looks like Chrome", "raw TCP"...
    pub describe: String,
    /// The first hop's endpoint, e.g. `wss://vpn.example.com/`.
    pub endpoint: String,
    /// Every hop's endpoint, `a -> b`.
    pub path: String,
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
    let mut first = None;
    for (i, hop) in cfg.hops.iter().enumerate() {
        let c = connect_hop_with(
            hop,
            i,
            &underlay,
            keypair,
            memory,
            cfg.ca_file.as_deref(),
            cfg.transport,
        )
        .await?;
        if first.is_none() {
            first = Some(hop.endpoint[c.endpoint].clone());
        }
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
    let first = first.expect("validated: at least one hop");
    let mut describe = first.describe();
    if cfg!(feature = "chrome") && describe == "WebSocket over TLS" {
        describe.push_str(", looks like Chrome");
    }
    let path = path.join(" -> ");
    Ok(Route {
        mux: mux.expect("validated: at least one hop"),
        done,
        path: path.clone(),
        info: RouteInfo {
            transport: first.transport,
            describe,
            endpoint: first.label(),
            path,
        },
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

/// Local wall-clock time: (year, month, day, hour, minute, second).
fn local_time() -> (i64, u32, u32, u32, u32, u32) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    #[cfg(unix)]
    {
        // SAFETY: localtime_r writes only into the struct we pass.
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        let t: libc::time_t = secs as libc::time_t;
        if !unsafe { libc::localtime_r(&t, &mut tm) }.is_null() {
            return (
                tm.tm_year as i64 + 1900,
                tm.tm_mon as u32 + 1,
                tm.tm_mday as u32,
                tm.tm_hour as u32,
                tm.tm_min as u32,
                tm.tm_sec as u32,
            );
        }
    }
    // UTC fallback (civil-from-days, Howard Hinnant).
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (
        y,
        m,
        d,
        (rem / 3600) as u32,
        ((rem / 60) % 60) as u32,
        (rem % 60) as u32,
    )
}

/// Largest log file before it is rotated to `veil.log.1`.
const LOG_MAX: u64 = 2 * 1024 * 1024;

struct LogFile {
    path: PathBuf,
    file: std::fs::File,
    writes: u32,
}

impl LogFile {
    fn open(path: PathBuf) -> std::io::Result<Self> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > LOG_MAX) {
            let _ = std::fs::rename(&path, path.with_extension("log.1"));
        }
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        Ok(Self {
            path,
            file,
            writes: 0,
        })
    }

    fn write(&mut self, line: &str) {
        let _ = writeln!(self.file, "{line}");
        self.writes += 1;
        if self.writes.is_multiple_of(500) && self.file.metadata().is_ok_and(|m| m.len() > LOG_MAX)
        {
            if let Ok(f) = Self::open(self.path.clone()) {
                *self = f;
            }
        }
    }
}

/// Log shown by the UI (the last 500 lines), echoed to stderr when headless, and
/// appended to a file when one is given. A message repeated back to back is shown
/// once with a count.
pub struct Log {
    lines: Mutex<VecDeque<String>>,
    echo: bool,
    file: Mutex<Option<LogFile>>,
    /// The last message and how many times in a row it came.
    last: Mutex<(String, u32)>,
}

impl Log {
    pub fn new(echo: bool) -> Arc<Self> {
        Arc::new(Self {
            lines: Mutex::new(VecDeque::new()),
            echo,
            file: Mutex::new(None),
            last: Mutex::new((String::new(), 0)),
        })
    }

    /// Also append everything to `path` (created if needed). Errors are reported in the log.
    pub fn with_file(echo: bool, path: PathBuf) -> Arc<Self> {
        let log = Self::new(echo);
        match LogFile::open(path.clone()) {
            Ok(f) => {
                *log.file.lock().unwrap() = Some(f);
                log.write_file(&format!(
                    "---- veil {} started ----",
                    env!("CARGO_PKG_VERSION")
                ));
            }
            Err(e) => log.push(format!("cannot write the log file {}: {e}", path.display())),
        }
        log
    }

    /// Where the log file is, if there is one.
    pub fn path(&self) -> Option<PathBuf> {
        self.file.lock().unwrap().as_ref().map(|f| f.path.clone())
    }

    fn write_file(&self, msg: &str) {
        if let Some(f) = self.file.lock().unwrap().as_mut() {
            let (y, mo, d, h, mi, s) = local_time();
            f.write(&format!("{y}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02} {msg}"));
        }
    }

    pub fn push(&self, msg: impl Into<String>) {
        let msg = msg.into();
        let (_, _, _, h, mi, s) = local_time();
        let stamp = format!("{h:02}:{mi:02}:{s:02}");
        let mut last = self.last.lock().unwrap();
        let mut lines = self.lines.lock().unwrap();
        if last.0 == msg {
            last.1 += 1;
            if let Some(l) = lines.back_mut() {
                *l = format!("{stamp} {msg}  (×{})", last.1);
            }
            return;
        }
        if last.1 > 1 {
            self.write_file(&format!("(the line above repeated {} times)", last.1));
        }
        *last = (msg.clone(), 1);
        let line = format!("{stamp} {msg}");
        if self.echo {
            eprintln!("{line}");
        }
        self.write_file(&msg);
        if lines.len() >= 500 {
            lines.pop_front();
        }
        lines.push_back(line);
    }

    pub fn snapshot(&self) -> Vec<String> {
        self.lines.lock().unwrap().iter().cloned().collect()
    }
}

// ---- connections -----------------------------------------------------------

/// One proxied connection, for the UI's connection list.
#[derive(Clone, Debug)]
pub struct Conn {
    pub id: u64,
    pub target: String,
    /// The exit it went through (`None`: the server's default).
    pub exit: Option<String>,
    /// It went straight from this device (a local destination), not through veil.
    pub local: bool,
    pub started: Instant,
    pub ended: Option<Instant>,
    pub sent: u64,
    pub received: u64,
    pub error: Option<String>,
}

/// Open connections plus the most recent closed ones.
#[derive(Default)]
pub struct Conns {
    list: Mutex<VecDeque<Conn>>,
    next: AtomicU64,
}

const KEEP_CLOSED: usize = 200;

impl Conns {
    fn begin(&self, target: String, exit: Option<String>, local: bool) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut l = self.list.lock().unwrap();
        l.push_back(Conn {
            id,
            target,
            exit,
            local,
            started: Instant::now(),
            ended: None,
            sent: 0,
            received: 0,
            error: None,
        });
        // Forget the oldest closed ones.
        let closed = l.iter().filter(|c| c.ended.is_some()).count();
        if closed > KEEP_CLOSED {
            if let Some(i) = l.iter().position(|c| c.ended.is_some()) {
                l.remove(i);
            }
        }
        id
    }

    fn end(&self, id: u64, sent: u64, received: u64, error: Option<String>) {
        if let Some(c) = self.list.lock().unwrap().iter_mut().find(|c| c.id == id) {
            c.ended = Some(Instant::now());
            c.sent = sent;
            c.received = received;
            c.error = error;
        }
    }

    /// Newest first.
    pub fn snapshot(&self) -> Vec<Conn> {
        self.list.lock().unwrap().iter().rev().cloned().collect()
    }
}

// ---- local destinations ----------------------------------------------------

fn local_ip(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT, Tailscale
        }
        IpAddr::V6(v6) => {
            let s0 = v6.segments()[0];
            v6.is_loopback() || (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80
        }
    }
}

/// Is this a destination on the local network rather than the internet: a
/// private or Tailscale address, a single-label name (`nas`, `akl-104`), or a
/// `.local` / `.lan` / `.home.arpa` / `.internal` / `.ts.net` name?
pub fn is_local(t: &Target) -> bool {
    match t {
        Target::Ip(ip, _) => local_ip(*ip),
        Target::Domain(d, _) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            if let Ok(ip) = d.trim_matches(['[', ']']).parse::<IpAddr>() {
                return local_ip(ip);
            }
            !d.contains('.')
                || [
                    ".local",
                    ".lan",
                    ".home.arpa",
                    ".internal",
                    ".localhost",
                    ".ts.net",
                ]
                .iter()
                .any(|s| d.ends_with(s))
        }
    }
}

async fn dial_local(t: &Target) -> std::io::Result<TcpStream> {
    let fut = async {
        match t {
            Target::Ip(ip, p) => TcpStream::connect((*ip, *p)).await,
            Target::Domain(d, p) => TcpStream::connect((d.as_str(), *p)).await,
        }
    };
    tokio::time::timeout(Duration::from_secs(10), fut)
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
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
    /// How the live session is carried (`None` while not connected).
    route: Arc<Mutex<Option<RouteInfo>>>,
    pub conns: Arc<Conns>,
    mux: watch::Receiver<Option<Mux>>,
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

    /// The live session's protocol and endpoint.
    pub fn route(&self) -> Option<RouteInfo> {
        self.route.lock().unwrap().clone()
    }

    /// What the server said about itself (exit descriptions, other endpoints).
    pub fn info(&self) -> Option<ServerInfo> {
        self.stats.info.lock().unwrap().clone()
    }

    /// One line describing `exit`, if the server sent one.
    pub fn exit_about(&self, exit: &str) -> Option<String> {
        self.info()?
            .exits
            .into_iter()
            .find(|e| e.name == exit)
            .map(|e| e.about)
            .filter(|a| !a.is_empty())
    }

    /// The public address sites see for connections through the exit in use
    /// (asks a "what is my IP" service through the tunnel).
    pub fn public_ip(
        &self,
    ) -> impl std::future::Future<Output = Result<String, String>> + Send + 'static {
        let mux = self.mux.borrow().clone();
        let exit = self.exit();
        async move {
            let mux = mux.ok_or("not connected to the veil server")?;
            let stream = mux
                .open(&Target::Domain(IP_HOST.into(), 80), exit.as_deref())
                .await
                .map_err(|e| e.to_string())?;
            ask_ip(stream).await
        }
    }

    /// The public address of this device without veil.
    pub async fn direct_ip() -> Result<String, String> {
        let s = TcpStream::connect((IP_HOST, 80))
            .await
            .map_err(|e| e.to_string())?;
        ask_ip(s).await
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

/// A plain-HTTP "what is my address" service (IPv6 when the exit has it).
const IP_HOST: &str = "api64.ipify.org";

async fn ask_ip<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
) -> Result<String, String> {
    let work = async {
        s.write_all(
            format!("GET / HTTP/1.1\r\nHost: {IP_HOST}\r\nUser-Agent: veil\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await?;
        let mut buf = Vec::new();
        let _ = (&mut s).take(4096).read_to_end(&mut buf).await;
        Ok::<_, std::io::Error>(String::from_utf8_lossy(&buf).into_owned())
    };
    let text = tokio::time::timeout(Duration::from_secs(10), work)
        .await
        .map_err(|_| "timed out".to_string())?
        .map_err(|e| e.to_string())?;
    let body = text.rsplit("\r\n\r\n").next().unwrap_or("").trim();
    match body.parse::<IpAddr>() {
        Ok(ip) => Ok(ip.to_string()),
        Err(_) => Err("unexpected answer from the address service".into()),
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
    let route = Arc::new(Mutex::new(None));
    let local = cfg.local;

    let sup = tokio::spawn(supervise(
        cfg,
        keypair,
        stats.clone(),
        log.clone(),
        status_tx,
        enabled_rx,
        mux_tx,
        route.clone(),
    ));
    let exit = Arc::new(Mutex::new(cfg_exit));
    let conns = Arc::new(Conns::default());
    let ctx = Arc::new(ProxyCtx {
        log: log.clone(),
        exit: exit.clone(),
        stats: stats.clone(),
        conns: conns.clone(),
        local,
    });
    let lis = tokio::spawn(listen(listener, mux_rx.clone(), ctx));
    log.push(format!("SOCKS5 proxy listening on {socks_addr}"));
    Ok(Handle {
        status: status_rx,
        stats,
        log,
        enabled: enabled_tx,
        socks_addr,
        exit,
        route,
        conns,
        mux: mux_rx,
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
    route_out: Arc<Mutex<Option<RouteInfo>>>,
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
        let how = cfg
            .transport
            .map_or(String::new(), |t| format!(" (only {})", t.name()));
        log.push(if hops == 1 {
            format!("connecting{how}")
        } else {
            format!("connecting through {hops} hops{how}")
        });
        let attempt = tokio::time::timeout(
            CONNECT_TIMEOUT,
            connect_route(&cfg, &keypair, &stats, &memory),
        )
        .await;
        let err = match attempt {
            Ok(Ok(mut route)) => {
                let _ = mux_out.send(Some(route.mux.clone()));
                *route_out.lock().unwrap() = Some(route.info.clone());
                set(State::Connected, None);
                log.push(format!(
                    "connected to {} using {}",
                    route.path, route.info.describe
                ));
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
                *route_out.lock().unwrap() = None;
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

/// What every proxied connection needs.
struct ProxyCtx {
    log: Arc<Log>,
    exit: Arc<Mutex<Option<String>>>,
    stats: Arc<Stats>,
    conns: Arc<Conns>,
    local: LocalMode,
}

impl ProxyCtx {
    /// Does `exit` reach a LAN itself (so local destinations belong in the tunnel)?
    fn exit_has_lan(&self, exit: Option<&str>) -> bool {
        let info = self.stats.info.lock().unwrap();
        let Some(info) = info.as_ref() else {
            return false;
        };
        match exit {
            Some(n) => info.exits.iter().any(|e| e.name == n && e.lan),
            None => info.exits.first().is_some_and(|e| e.lan),
        }
    }
}

async fn listen(listener: TcpListener, mux: watch::Receiver<Option<Mux>>, ctx: Arc<ProxyCtx>) {
    loop {
        let Ok((sock, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let current = mux.borrow().clone();
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _ = proxy_conn(sock, current, &ctx).await;
        });
    }
}

/// Drop a leading "host:port " from an exit's explanation (the log line names it already).
fn strip_target<'a>(detail: &'a str, target: &str) -> &'a str {
    detail
        .strip_prefix(target)
        .map(str::trim_start)
        .filter(|d| !d.is_empty())
        .unwrap_or(detail)
}

async fn proxy_conn(mut sock: TcpStream, mux: Option<Mux>, ctx: &ProxyCtx) -> std::io::Result<()> {
    sock.set_nodelay(true)?;
    let (target, user) = socks::accept(&mut sock).await?;
    // A SOCKS username names the exit for this one connection (socks5://home@127.0.0.1:1080).
    let exit = user.or_else(|| ctx.exit.lock().unwrap().clone());
    let name = target.to_string();
    // For the log and the connection list: the server's default when none was chosen.
    let shown = exit
        .clone()
        .or_else(|| ctx.stats.exits.lock().unwrap().first().cloned());

    // Local destinations (the Proxmox UI, a NAS, `.local` names) go straight from
    // this device, unless the exit in use is the one that reaches a LAN.
    if ctx.local == LocalMode::Direct && is_local(&target) && !ctx.exit_has_lan(exit.as_deref()) {
        let id = ctx.conns.begin(name.clone(), None, true);
        return match dial_local(&target).await {
            Ok(mut out) => {
                let _ = out.set_nodelay(true);
                socks::reply(&mut sock, socks::REP_OK).await?;
                let (up, down) = tokio::io::copy_bidirectional(&mut sock, &mut out)
                    .await
                    .unwrap_or((0, 0));
                ctx.conns.end(id, up, down, None);
                Ok(())
            }
            Err(e) => {
                let text = e.to_string();
                let why = if text.contains("lookup") || text.contains("nodename") {
                    "no such name on this network".to_string()
                } else {
                    text
                };
                ctx.log
                    .push(format!("can't reach {name} (local, not tunnelled): {why}"));
                ctx.conns.end(id, 0, 0, Some(why));
                let code = match e.kind() {
                    std::io::ErrorKind::ConnectionRefused => socks::REP_REFUSED,
                    std::io::ErrorKind::TimedOut => socks::REP_TTL_EXPIRED,
                    _ => socks::REP_HOST_UNREACHABLE,
                };
                socks::reply(&mut sock, code).await
            }
        };
    }

    let id = ctx.conns.begin(name.clone(), shown.clone(), false);
    let Some(mux) = mux else {
        ctx.conns
            .end(id, 0, 0, Some("not connected to the veil server".into()));
        socks::reply(&mut sock, socks::REP_GENERAL).await?;
        return Ok(());
    };
    match mux.open(&target, exit.as_deref()).await {
        Ok(mut stream) => {
            socks::reply(&mut sock, socks::REP_OK).await?;
            let (up, down) = tokio::io::copy_bidirectional(&mut sock, &mut stream)
                .await
                .unwrap_or((0, 0));
            ctx.conns.end(id, up, down, None);
        }
        Err(e) => {
            let reason = e.to_string();
            let reason = strip_target(&reason, &name).to_owned();
            ctx.log.push(format!(
                "can't reach {name}{}: {reason}",
                shown
                    .as_deref()
                    .map(|x| format!(" via exit {x}"))
                    .unwrap_or_default()
            ));
            ctx.conns.end(id, 0, 0, Some(reason));
            let code = match e.kind {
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
            Arc::new(Mutex::new(None)),
        )
        .await;
    });
    (mux_rx, task)
}

//! Terminal UI for the client. Four tabs (Overview, Exits, Activity, Settings),
//! a live throughput chart, the route drawn end to end with its protocol, the
//! address sites see, a live connection list, and a settings form that takes a
//! pasted invite. Runs the client engine in-process.

use crate::{
    client::{self, Handle, Log, State},
    config::{self, ClientConfig, LocalMode, TransportKind},
    keys, BoxError,
};
use ratatui::{
    crossterm::{
        event::{
            self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEventKind,
            KeyModifiers,
        },
        execute,
    },
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    symbols::Marker,
    text::{Line, Span},
    widgets::{
        Axis, Block, BorderType, Chart, Clear, Dataset, GraphType, Padding, Paragraph, Row, Table,
        Wrap,
    },
    DefaultTerminal, Frame,
};
use std::{
    collections::VecDeque,
    sync::{atomic::Ordering, Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use veil_proto::{to_hex, Keypair};

/// Seconds of throughput history in the chart.
const HISTORY: usize = 90;

// 256-colour palette: renders the same in Terminal.app, iTerm, Windows Terminal.
const ACCENT: Color = Color::Indexed(141);
const GOOD: Color = Color::Indexed(78);
const WARN: Color = Color::Indexed(221);
const BAD: Color = Color::Indexed(203);
const DIM: Color = Color::Indexed(244);
const FAINT: Color = Color::Indexed(239);
const EDGE: Color = Color::Indexed(238);
const FIELD: Color = Color::Indexed(236);
const DOWN: Color = Color::Indexed(81);
const UP: Color = Color::Indexed(213);
const INK: Color = Color::Indexed(16);

const TABS: [&str; 4] = ["Overview", "Exits", "Activity", "Settings"];
const FIELDS: [&str; 5] = [
    "Invite link",
    "Server URL",
    "Server key",
    "Token",
    "Local proxy",
];
/// Focus index of the "Save & connect" button on the settings tab.
const SAVE: usize = FIELDS.len();
/// Focus indexes of the preference rows under it.
const PROTO: usize = SAVE + 1;
const LOCAL: usize = SAVE + 2;
const LAST: usize = LOCAL;
const SPINNER: [&str; 8] = ["⣾", "⣽", "⣻", "⢿", "⡿", "⣟", "⣯", "⣷"];

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Overview,
    Exits,
    Activity,
    Settings,
}

impl Tab {
    fn index(self) -> usize {
        self as usize
    }
    fn from_index(i: usize) -> Self {
        [Tab::Overview, Tab::Exits, Tab::Activity, Tab::Settings][i % TABS.len()]
    }
}

struct Form {
    focus: usize,
    editing: bool,
    vals: [String; 5],
    note: Option<(String, Color)>,
}

struct App {
    cfg: ClientConfig,
    keypair: Keypair,
    handle: Option<Handle>,
    tab: Tab,
    form: Form,
    help: bool,
    exit_sel: usize,
    /// Lines scrolled up from the bottom of the activity log (0 follows it).
    log_scroll: usize,
    rx_hist: VecDeque<u64>,
    tx_hist: VecDeque<u64>,
    rx_rate: u64,
    tx_rate: u64,
    last_bytes: (u64, u64, Instant),
    frame: usize,
    toast: Option<(String, Color, Instant)>,
    quit: bool,
    /// We pointed the system SOCKS proxy at veil (so we put it back on quit).
    sys_proxy: bool,
    /// The system proxy as macOS reports it, refreshed in the background:
    /// `Ok(Some(addr))` on, `Ok(None)` off, `Err` where it cannot be read.
    sys_status: Arc<Mutex<Result<Option<String>, String>>>,
    /// One log for the whole run (kept across reconnects, also in veil.log).
    log: Arc<Log>,
    ip: Arc<Mutex<IpCheck>>,
    was_connected: bool,
    /// Activity tab: show only failed connections.
    only_failed: bool,
}

/// The public address sites see through the exit in use.
#[derive(Default)]
struct IpCheck {
    exit: Option<String>,
    running: bool,
    result: Option<Result<String, String>>,
}

fn proto_name(t: Option<TransportKind>) -> &'static str {
    match t {
        None => "Auto",
        Some(TransportKind::Ws) => "WebSocket",
        Some(TransportKind::Tcp) => "raw TCP",
    }
}

fn fmt_bytes(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    match i {
        0 => format!("{n} B"),
        _ if v >= 100.0 => format!("{v:.0} {}", U[i]),
        _ => format!("{v:.1} {}", U[i]),
    }
}

fn fmt_dur(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 3600 {
        format!("{}h {:02}m", s / 3600, (s / 60) % 60)
    } else {
        format!("{:02}:{:02}", s / 60, s % 60)
    }
}

/// `wss://vpn.rossi.nz/path` → `vpn.rossi.nz`.
fn host_of(label: &str) -> String {
    let s = label.split("://").nth(1).unwrap_or(label);
    s.split('/').next().unwrap_or(s).to_owned()
}

fn key_cap(k: &str) -> Span<'static> {
    Span::styled(
        format!(" {k} "),
        Style::new().fg(Color::White).bg(EDGE).bold(),
    )
}

fn hints(pairs: &[(&str, &str)]) -> Line<'static> {
    let mut spans = vec![Span::raw(" ")];
    for (k, what) in pairs {
        spans.push(key_cap(k));
        spans.push(Span::styled(format!(" {what}  "), Style::new().fg(DIM)));
    }
    Line::from(spans)
}

fn panel(title: &str) -> Block<'static> {
    Block::bordered()
        .border_type(BorderType::Rounded)
        .border_style(Style::new().fg(EDGE))
        .title(Span::styled(
            format!(" {title} "),
            Style::new().fg(Color::White).bold(),
        ))
}

fn centered(area: Rect, w: u16, h: u16) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    Rect::new(
        area.x + (area.width - w) / 2,
        area.y + (area.height - h) / 2,
        w,
        h,
    )
}

/// Colour a log line: time dimmed, problems red, good news green.
fn log_line(l: &str) -> Line<'static> {
    let (time, msg) = l.split_at(l.find(' ').unwrap_or(0));
    let lower = msg.to_lowercase();
    let color = if [
        "error", "fail", "cannot", "refused", "denied", "lost", "closed",
    ]
    .iter()
    .any(|w| lower.contains(w))
    {
        BAD
    } else if lower.contains("connected") || lower.contains(" on ") || lower.ends_with(" on") {
        GOOD
    } else if lower.contains("exit") {
        ACCENT
    } else {
        Color::Reset
    };
    Line::from(vec![
        Span::styled(time.to_owned(), Style::new().fg(FAINT)),
        Span::styled(msg.to_owned(), Style::new().fg(color)),
    ])
}

/// Shorten long addresses (IPv6) for narrow panels.
fn short(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_owned()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
    }
}

impl App {
    fn new(cfg: ClientConfig, keypair: Keypair) -> Self {
        let mut app = App {
            cfg,
            keypair,
            handle: None,
            tab: Tab::Overview,
            form: Form {
                focus: 0,
                editing: false,
                vals: Default::default(),
                note: None,
            },
            help: false,
            exit_sel: 0,
            log_scroll: 0,
            rx_hist: VecDeque::new(),
            tx_hist: VecDeque::new(),
            rx_rate: 0,
            tx_rate: 0,
            last_bytes: (0, 0, Instant::now()),
            frame: 0,
            toast: None,
            quit: false,
            sys_proxy: false,
            sys_status: Arc::new(Mutex::new(Err("checking".into()))),
            log: Log::with_file(false, config::log_path()),
            ip: Arc::default(),
            was_connected: false,
            only_failed: false,
        };
        app.reset_form();
        // Watch the real system proxy setting: other tools (or a crash) can change it.
        let status = app.sys_status.clone();
        std::thread::spawn(move || loop {
            let s = crate::sysproxy::status();
            let unsupported = s.is_err();
            *status.lock().unwrap() = s;
            if unsupported {
                break;
            }
            std::thread::sleep(Duration::from_secs(2));
        });
        app
    }

    /// Is the system proxy pointed at this veil right now?
    fn sys_on(&self) -> bool {
        let Some(h) = &self.handle else { return false };
        matches!(&*self.sys_status.lock().unwrap(), Ok(Some(a)) if *a == h.socks_addr.to_string())
    }

    /// Look up the address sites see through the exit in use.
    fn check_ip(&mut self) {
        let Some(h) = &self.handle else { return };
        if !self.connected() {
            return;
        }
        let exit = h.exit();
        {
            let mut ip = self.ip.lock().unwrap();
            ip.exit = exit.clone();
            ip.running = true;
            ip.result = None;
        }
        let fut = h.public_ip();
        let (slot, log) = (self.ip.clone(), self.log.clone());
        tokio::spawn(async move {
            let res = fut.await;
            match &res {
                Ok(a) => log.push(format!(
                    "sites see this device as {a}{}",
                    exit.as_deref()
                        .map(|x| format!(" (exit {x})"))
                        .unwrap_or_default()
                )),
                Err(e) => log.push(format!("address check failed: {e}")),
            }
            let mut ip = slot.lock().unwrap();
            if ip.exit == exit {
                ip.running = false;
                ip.result = Some(res);
            }
        });
    }

    /// Switch protocol: Auto, then each one the server offers.
    async fn cycle_protocol(&mut self) {
        let avail = self.cfg.transports();
        if self.cfg.hops.is_empty() {
            self.toast("set up a server first", WARN);
            return;
        }
        if avail.len() < 2 && self.cfg.transport.is_none() {
            self.toast(
                format!(
                    "this server only offers {} (its server.toml can add a tcp listener)",
                    avail.first().map_or("one protocol", |t| t.name())
                ),
                WARN,
            );
            return;
        }
        let mut options = vec![None];
        options.extend(avail.into_iter().map(Some));
        let i = options
            .iter()
            .position(|o| *o == self.cfg.transport)
            .map_or(0, |i| (i + 1) % options.len());
        self.set_protocol(options[i]).await;
    }

    async fn set_protocol(&mut self, t: Option<TransportKind>) {
        self.cfg.transport = t;
        if let Err(e) = self.cfg.save(&config::config_path()) {
            self.log(format!("cannot save the protocol choice: {e}"));
        }
        self.log(format!("protocol: {}", proto_name(t)));
        let on = self.handle.as_ref().is_none_or(|h| h.enabled());
        self.restart(on).await;
        self.toast(
            format!("protocol: {}, reconnecting…", proto_name(t)),
            ACCENT,
        );
    }

    async fn toggle_local(&mut self) {
        self.cfg.local = match self.cfg.local {
            LocalMode::Direct => LocalMode::Tunnel,
            LocalMode::Tunnel => LocalMode::Direct,
        };
        if let Err(e) = self.cfg.save(&config::config_path()) {
            self.log(format!("cannot save: {e}"));
        }
        let on = self.handle.as_ref().is_none_or(|h| h.enabled());
        self.restart(on).await;
        self.toast(
            match self.cfg.local {
                LocalMode::Direct => "local addresses now go direct",
                LocalMode::Tunnel => "local addresses now go through the tunnel",
            },
            ACCENT,
        );
    }

    fn reset_form(&mut self) {
        let (url, key, token) = self.cfg.primary();
        let listen = if self.cfg.listen.is_empty() {
            "127.0.0.1:1080".to_owned()
        } else {
            self.cfg.listen.clone()
        };
        self.form.vals = [String::new(), url, key, token, listen];
        self.form.note = None;
    }

    fn toast(&mut self, msg: impl Into<String>, color: Color) {
        self.toast = Some((msg.into(), color, Instant::now()));
    }

    fn log(&self, msg: impl Into<String>) {
        self.log.push(msg);
    }

    async fn restart(&mut self, enabled: bool) {
        self.handle = None; // aborts the old tasks, freeing the listen port
        self.rx_hist.clear();
        self.tx_hist.clear();
        (self.rx_rate, self.tx_rate) = (0, 0);
        self.was_connected = false;
        *self.ip.lock().unwrap() = IpCheck::default();
        let log = self.log.clone();
        if self.cfg.validate().is_err() {
            return;
        }
        // The aborted listener may take a moment to release the port.
        for attempt in 0..10 {
            match client::start(self.cfg.clone(), self.keypair.clone(), log.clone(), enabled).await
            {
                Ok(h) => {
                    self.last_bytes = (0, 0, Instant::now());
                    self.handle = Some(h);
                    return;
                }
                Err(e) if attempt == 9 => {
                    log.push(format!("cannot start: {e}"));
                    self.toast(format!("cannot start: {e}"), BAD);
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }

    fn tick(&mut self) {
        self.frame = self.frame.wrapping_add(1);
        if self
            .toast
            .as_ref()
            .is_some_and(|t| t.2.elapsed() > Duration::from_secs(4))
        {
            self.toast = None;
        }
        let connected = self.connected();
        if connected && !self.was_connected {
            self.check_ip();
            // The invite code is spent once connected: drop it, so a protocol
            // choice (raw TCP cannot carry the code) applies from now on.
            if self.cfg.hops.iter().any(|h| h.enroll.is_some()) {
                for h in &mut self.cfg.hops {
                    h.enroll = None;
                }
                if let Err(e) = self.cfg.save(&config::config_path()) {
                    self.log(format!("cannot save: {e}"));
                }
            }
        }
        self.was_connected = connected;
        // Learn the server's other protocols (newer servers announce them).
        if let Some(info) = self.handle.as_ref().and_then(|h| h.info()) {
            if self.cfg.learn_endpoints(&info.endpoints) {
                let names: Vec<&str> = self.cfg.transports().iter().map(|t| t.name()).collect();
                self.log(format!(
                    "the server offers {}: press t to switch protocol",
                    names.join(" and ")
                ));
                if let Err(e) = self.cfg.save(&config::config_path()) {
                    self.log(format!("cannot save: {e}"));
                }
            }
        }
        let Some(h) = &self.handle else { return };
        let (rx, tx) = (
            h.stats.rx_bytes.load(Ordering::Relaxed),
            h.stats.tx_bytes.load(Ordering::Relaxed),
        );
        let dt = self.last_bytes.2.elapsed().as_secs_f64();
        if dt >= 1.0 {
            self.rx_rate = (rx.saturating_sub(self.last_bytes.0) as f64 / dt) as u64;
            self.tx_rate = (tx.saturating_sub(self.last_bytes.1) as f64 / dt) as u64;
            self.last_bytes = (rx, tx, Instant::now());
            for (hist, v) in [
                (&mut self.rx_hist, self.rx_rate),
                (&mut self.tx_hist, self.tx_rate),
            ] {
                if hist.len() >= HISTORY {
                    hist.pop_front();
                }
                hist.push_back(v);
            }
        }
    }

    fn state(&self) -> Option<client::Status> {
        self.handle.as_ref().map(|h| h.status.borrow().clone())
    }

    fn connected(&self) -> bool {
        self.state().is_some_and(|s| s.state == State::Connected)
    }

    fn toggle_connection(&mut self) {
        match &self.handle {
            Some(h) => {
                let on = !h.enabled();
                h.set_enabled(on);
                self.toast(
                    if on { "connecting…" } else { "disconnected" },
                    if on { WARN } else { DIM },
                );
            }
            None => self.goto_settings(),
        }
    }

    fn set_tab(&mut self, tab: Tab) {
        if tab == Tab::Exits {
            if let Some(h) = &self.handle {
                let cur = h.exit();
                self.exit_sel = h
                    .exits()
                    .iter()
                    .position(|n| Some(n) == cur.as_ref())
                    .unwrap_or(0);
            }
        }
        self.tab = tab;
    }

    fn goto_settings(&mut self) {
        self.tab = Tab::Settings;
        self.form.focus = 0;
        // First run: start typing (or pasting) straight into the invite field.
        self.form.editing = self.cfg.hops.is_empty();
    }

    /// Use `name` for new connections and remember it for next time.
    fn use_exit(&mut self, name: String) {
        let Some(h) = &self.handle else { return };
        h.set_exit(Some(name.clone()));
        h.log.push(format!("exit: {name}"));
        self.check_ip();
        self.cfg.exit = Some(name.clone());
        if let Err(e) = self.cfg.save(&config::config_path()) {
            self.log(format!("cannot save the exit choice: {e}"));
        }
        self.toast(format!("now leaving through {name}"), ACCENT);
    }

    fn next_exit(&mut self) {
        let Some(h) = &self.handle else { return };
        let list = h.exits();
        if list.is_empty() {
            self.toast("no exits yet: connect first", WARN);
            return;
        }
        let i = h
            .exit()
            .and_then(|c| list.iter().position(|n| *n == c))
            .map_or(0, |i| (i + 1) % list.len());
        self.exit_sel = i;
        self.use_exit(list[i].clone());
    }

    /// Point the system SOCKS proxy at us, or put it back.
    async fn toggle_sys_proxy(&mut self) {
        let Some(h) = &self.handle else {
            self.toast("set up a server first", WARN);
            return;
        };
        let (host, port) = (h.socks_addr.ip().to_string(), h.socks_addr.port());
        let want = !self.sys_on();
        let h2 = host.clone();
        let res = tokio::task::spawn_blocking(move || crate::sysproxy::set(want, &h2, port))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r);
        match res {
            Ok(services) => {
                self.sys_proxy = want;
                *self.sys_status.lock().unwrap() = Ok(want.then(|| format!("{host}:{port}")));
                self.log(format!(
                    "system SOCKS proxy {} for {}. Browsers keep connections they already have: reload open tabs (or restart the browser) to switch them",
                    if want { "on" } else { "off" },
                    services.join(", ")
                ));
                self.toast(
                    if want {
                        "system proxy on: reload open pages so they switch to veil"
                    } else {
                        "system proxy off: reload open pages so they leave veil"
                    },
                    if want { GOOD } else { DIM },
                );
            }
            Err(e) => {
                self.log(format!("system proxy: {e}"));
                self.toast(format!("system proxy: {e}"), BAD);
            }
        }
    }

    async fn save_settings(&mut self) {
        let f = &mut self.form;
        if !self.cfg.hops.is_empty() && !self.cfg.is_simple() && f.vals[0].trim().is_empty() {
            f.note = Some((
                "this config has several hops or endpoints: edit client.toml to change them".into(),
                WARN,
            ));
            return;
        }
        // An invite link sets everything up; otherwise use the typed fields.
        let new = if f.vals[0].trim().is_empty() {
            let mut c = ClientConfig::simple(
                f.vals[1].trim(),
                f.vals[2].trim(),
                f.vals[3].trim(),
                f.vals[4].trim(),
            );
            c.exit = self.cfg.exit.clone();
            c.ca_file = self.cfg.ca_file.clone();
            c.transport = self.cfg.transport;
            c.local = self.cfg.local;
            if let Some(old) = self.cfg.hops.first() {
                c.hops[0].enroll = old.enroll.clone();
                if old.key == c.hops[0].key {
                    // Same server: keep the other protocols it offers.
                    c.learn_endpoints(&old.endpoint);
                }
            }
            c
        } else {
            match config::Invite::parse(&f.vals[0]) {
                Ok(inv) => {
                    let mut c = inv.into_config();
                    c.local = self.cfg.local;
                    if !f.vals[4].trim().is_empty() {
                        c.listen = f.vals[4].trim().to_owned();
                    }
                    c
                }
                Err(e) => {
                    f.note = Some((format!("invite: {e}"), BAD));
                    return;
                }
            }
        };
        match new
            .validate()
            .and_then(|_| new.save(&config::config_path()).map_err(|e| e.to_string()))
        {
            Ok(()) => {
                self.cfg = new;
                self.reset_form();
                self.form.editing = false;
                self.tab = Tab::Overview;
                self.restart(true).await;
                self.toast("saved, connecting…", GOOD);
            }
            Err(e) => f.note = Some((e, BAD)),
        }
    }

    fn paste(&mut self, text: &str) {
        if self.tab != Tab::Settings || self.form.focus >= SAVE {
            return;
        }
        self.form.editing = true;
        let clean: String = text.chars().filter(|c| !c.is_control()).collect();
        self.form.vals[self.form.focus].push_str(clean.trim());
    }

    async fn on_key(&mut self, code: KeyCode, mods: KeyModifiers) {
        let ctrl = mods.contains(KeyModifiers::CONTROL);
        if ctrl && code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        if ctrl && code == KeyCode::Char('s') && self.tab == Tab::Settings {
            self.save_settings().await;
            return;
        }
        if self.help {
            self.help = false;
            return;
        }
        // Typing into a settings field takes every other key.
        if self.tab == Tab::Settings && self.form.editing {
            let f = &mut self.form;
            match code {
                KeyCode::Enter if f.focus == 0 && !f.vals[0].trim().is_empty() => {
                    // Pasting an invite and pressing Enter is the whole first-run setup.
                    self.save_settings().await;
                }
                KeyCode::Enter | KeyCode::Tab | KeyCode::Down => {
                    f.editing = false;
                    f.focus = (f.focus + 1).min(SAVE);
                }
                KeyCode::Up | KeyCode::BackTab => {
                    f.editing = false;
                    f.focus = f.focus.saturating_sub(1);
                }
                KeyCode::Esc => f.editing = false,
                KeyCode::Backspace => {
                    f.vals[f.focus].pop();
                }
                KeyCode::Char('u') if ctrl => f.vals[f.focus].clear(),
                KeyCode::Char(c) if !ctrl => f.vals[f.focus].push(c),
                _ => {}
            }
            return;
        }
        match code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char(c @ '1'..='4') => {
                self.set_tab(Tab::from_index(c as usize - '1' as usize))
            }
            KeyCode::Right | KeyCode::Char('l') => {
                self.set_tab(Tab::from_index(self.tab.index() + 1))
            }
            KeyCode::Left | KeyCode::Char('h') => {
                self.set_tab(Tab::from_index(self.tab.index() + TABS.len() - 1))
            }
            KeyCode::Tab if self.tab != Tab::Settings => {
                self.set_tab(Tab::from_index(self.tab.index() + 1))
            }
            KeyCode::Char('c') | KeyCode::Char(' ') if self.tab != Tab::Settings => {
                self.toggle_connection()
            }
            KeyCode::Char('e') if self.tab != Tab::Settings => self.next_exit(),
            KeyCode::Char('p') if self.tab != Tab::Settings => self.toggle_sys_proxy().await,
            KeyCode::Char('t') if self.tab != Tab::Settings => self.cycle_protocol().await,
            KeyCode::Char('i') if self.tab != Tab::Settings => {
                if self.connected() {
                    self.check_ip();
                    self.toast("checking your public address…", DIM);
                } else {
                    self.toast("connect first", WARN);
                }
            }
            KeyCode::Char('s') if self.tab != Tab::Settings => self.goto_settings(),
            _ => match self.tab {
                Tab::Overview => {
                    if code == KeyCode::Enter {
                        self.toggle_connection()
                    }
                }
                Tab::Exits => self.on_exits_key(code),
                Tab::Activity => match code {
                    KeyCode::Up | KeyCode::Char('k') => self.log_scroll += 1,
                    KeyCode::Down | KeyCode::Char('j') => {
                        self.log_scroll = self.log_scroll.saturating_sub(1)
                    }
                    KeyCode::PageUp => self.log_scroll += 10,
                    KeyCode::PageDown => self.log_scroll = self.log_scroll.saturating_sub(10),
                    KeyCode::End | KeyCode::Char('G') => self.log_scroll = 0,
                    KeyCode::Char('f') => self.only_failed = !self.only_failed,
                    _ => {}
                },
                Tab::Settings => {
                    let f = &mut self.form;
                    match code {
                        KeyCode::Up | KeyCode::BackTab | KeyCode::Char('k') => {
                            f.focus = (f.focus + LAST) % (LAST + 1)
                        }
                        KeyCode::Down | KeyCode::Tab | KeyCode::Char('j') => {
                            f.focus = (f.focus + 1) % (LAST + 1)
                        }
                        KeyCode::Enter if f.focus == SAVE => self.save_settings().await,
                        KeyCode::Enter | KeyCode::Char(' ') if f.focus == PROTO => {
                            self.cycle_protocol().await
                        }
                        KeyCode::Enter | KeyCode::Char(' ') if f.focus == LOCAL => {
                            self.toggle_local().await
                        }
                        KeyCode::Enter | KeyCode::Char('i') if f.focus < SAVE => f.editing = true,
                        KeyCode::Char('x') | KeyCode::Delete if f.focus < SAVE => {
                            f.vals[f.focus].clear()
                        }
                        KeyCode::Esc => {
                            self.reset_form();
                            self.tab = Tab::Overview;
                        }
                        _ => {}
                    }
                }
            },
        }
    }

    fn on_exits_key(&mut self, code: KeyCode) {
        let Some(h) = &self.handle else { return };
        let list = h.exits();
        if list.is_empty() {
            return;
        }
        match code {
            KeyCode::Up | KeyCode::Char('k') => {
                self.exit_sel = (self.exit_sel + list.len() - 1) % list.len()
            }
            KeyCode::Down | KeyCode::Char('j') => self.exit_sel = (self.exit_sel + 1) % list.len(),
            KeyCode::Enter => {
                let name = list[self.exit_sel.min(list.len() - 1)].clone();
                self.use_exit(name);
            }
            _ => {}
        }
    }

    // ---------------------------------------------------------------- drawing

    fn draw(&self, f: &mut Frame) {
        let area = f.area();
        let [head, body, foot] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
        ])
        .areas(area);
        self.draw_header(f, head);
        match self.tab {
            Tab::Overview => self.draw_overview(f, body),
            Tab::Exits => self.draw_exits(f, body),
            Tab::Activity => self.draw_activity(f, body),
            Tab::Settings => self.draw_settings(f, body),
        }
        self.draw_footer(f, foot);
        if let Some((msg, color, _)) = &self.toast {
            let w = (msg.chars().count() as u16 + 4).min(area.width);
            let r = Rect::new(
                area.right().saturating_sub(w + 1),
                area.bottom().saturating_sub(3),
                w,
                1,
            );
            f.render_widget(Clear, r);
            f.render_widget(
                Paragraph::new(format!(" {msg} ")).style(Style::new().fg(INK).bg(*color).bold()),
                r,
            );
        }
        if self.help {
            self.draw_help(f, area);
        }
    }

    /// Status pill text and colour.
    fn status_pill(&self) -> (String, Color) {
        match self.state() {
            None => ("○ NOT SET UP".into(), DIM),
            Some(s) => match s.state {
                State::Off => ("○ OFF".into(), DIM),
                State::Connecting => (
                    format!("{} CONNECTING", SPINNER[self.frame % SPINNER.len()]),
                    WARN,
                ),
                State::Connected => ("● CONNECTED".into(), GOOD),
                State::Backoff { retry_in } => {
                    (format!("↻ RETRY IN {}s", retry_in.as_secs().max(1)), BAD)
                }
            },
        }
    }

    fn draw_header(&self, f: &mut Frame, area: Rect) {
        let mut spans = vec![
            Span::styled(" ◆ veil ", Style::new().fg(INK).bg(ACCENT).bold()),
            Span::raw("  "),
        ];
        for (i, name) in TABS.iter().enumerate() {
            let style = if i == self.tab.index() {
                Style::new().fg(Color::White).bg(EDGE).bold()
            } else {
                Style::new().fg(DIM)
            };
            spans.push(Span::styled(format!(" {} {name} ", i + 1), style));
            spans.push(Span::raw(" "));
        }
        f.render_widget(Paragraph::new(Line::from(spans)), area);
        let (pill, color) = self.status_pill();
        let mut right = vec![Span::styled(
            format!(" {pill} "),
            Style::new().fg(INK).bg(color).bold(),
        )];
        if let Some(s) = self.state().filter(|s| s.state == State::Connected) {
            right.insert(
                0,
                Span::styled(
                    format!("{}  ", fmt_dur(s.since.elapsed())),
                    Style::new().fg(DIM),
                ),
            );
        }
        f.render_widget(
            Paragraph::new(Line::from(right)).alignment(Alignment::Right),
            area,
        );
    }

    fn draw_footer(&self, f: &mut Frame, area: Rect) {
        let line = if self.tab == Tab::Settings && self.form.editing {
            hints(&[
                ("Enter", "next"),
                ("Esc", "done"),
                ("^U", "clear"),
                ("^S", "save"),
            ])
        } else {
            let connect = if self.handle.as_ref().is_some_and(|h| h.enabled()) {
                "disconnect"
            } else {
                "connect"
            };
            match self.tab {
                Tab::Overview => hints(&[
                    ("c", connect),
                    ("e", "exit"),
                    ("t", "protocol"),
                    ("p", "system proxy"),
                    ("i", "check IP"),
                    ("?", "help"),
                    ("q", "quit"),
                ]),
                Tab::Exits => hints(&[
                    ("↑↓", "choose"),
                    ("Enter", "use exit"),
                    ("i", "check IP"),
                    ("?", "help"),
                    ("q", "quit"),
                ]),
                Tab::Activity => hints(&[
                    (
                        "f",
                        if self.only_failed {
                            "show all"
                        } else {
                            "failures only"
                        },
                    ),
                    ("↑↓", "scroll log"),
                    ("End", "latest"),
                    ("?", "help"),
                    ("q", "quit"),
                ]),
                Tab::Settings => hints(&[
                    ("↑↓", "move"),
                    ("Enter", "edit / change"),
                    ("^S", "save & connect"),
                    ("Esc", "cancel"),
                    ("←→", "tabs"),
                ]),
            }
        };
        f.render_widget(Paragraph::new(line), area);
    }

    fn draw_overview(&self, f: &mut Frame, area: Rect) {
        let [hero, mid, recent] = Layout::vertical([
            Constraint::Length(7),
            Constraint::Min(8),
            Constraint::Length(if area.height >= 28 { 8 } else { 5 }),
        ])
        .areas(area);
        self.draw_hero(f, hero);
        if mid.width >= 84 {
            let [chart, stats] =
                Layout::horizontal([Constraint::Min(40), Constraint::Length(42)]).areas(mid);
            self.draw_chart(f, chart);
            self.draw_stats(f, stats);
        } else {
            self.draw_chart(f, mid);
        }
        let lines = self.log.snapshot();
        let n = recent.height.saturating_sub(2) as usize;
        let shown: Vec<Line> = lines[lines.len().saturating_sub(n)..]
            .iter()
            .map(|l| log_line(l))
            .collect();
        f.render_widget(
            Paragraph::new(shown).block(
                panel("Recent activity")
                    .padding(Padding::horizontal(1))
                    .title_bottom(
                        Line::styled(" 3 for every connection ", Style::new().fg(FAINT))
                            .right_aligned(),
                    ),
            ),
            recent,
        );
    }

    /// The first server as reached right now (its first endpoint when offline).
    fn entry_host(&self) -> Option<String> {
        if let Some(r) = self.handle.as_ref().and_then(|h| h.route()) {
            return Some(host_of(&r.endpoint));
        }
        self.cfg
            .hops
            .first()
            .and_then(|h| h.endpoint.first())
            .map(|e| host_of(&e.label()))
    }

    /// The protocol in use (or chosen) as a coloured badge.
    fn proto_badge(&self) -> Option<Span<'static>> {
        let route = self.handle.as_ref().and_then(|h| h.route());
        let (text, bg) = match (&route, self.cfg.transport) {
            (Some(r), _) => (r.describe.clone(), DOWN),
            (None, Some(t)) => (format!("{} only", t.name()), EDGE),
            (None, None) if !self.cfg.hops.is_empty() => ("protocol: Auto".into(), EDGE),
            _ => return None,
        };
        let auto = if route.is_some() && self.cfg.transport.is_none() {
            " · auto"
        } else {
            ""
        };
        Some(Span::styled(
            format!(" ⇄ {text}{auto} "),
            Style::new()
                .fg(if bg == DOWN { INK } else { Color::White })
                .bg(bg)
                .bold(),
        ))
    }

    fn draw_hero(&self, f: &mut Frame, area: Rect) {
        let (pill, color) = self.status_pill();
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(color))
            .padding(Padding::horizontal(1));
        let server = self.entry_host().unwrap_or_else(|| "no server yet".into());
        let mut head = vec![
            Span::styled(format!(" {pill} "), Style::new().fg(INK).bg(color).bold()),
            Span::raw("  "),
            Span::styled(server, Style::new().fg(Color::White).bold()),
            Span::raw("  "),
        ];
        head.extend(self.proto_badge());
        let mut lines = vec![Line::from(head)];
        let status = self.state();
        let sys_on = self.sys_on();
        let dim = Style::new().fg(DIM);
        match (&self.handle, &status) {
            (None, _) => {
                lines.push(Line::styled(
                    "Press s, paste the invite from `veil server invite`, then Enter.",
                    dim,
                ));
            }
            (Some(_), Some(s)) if s.state != State::Connected => {
                lines.push(match (&s.state, &s.last_error) {
                    (State::Off, _) => Line::styled("Not connected. Press c to connect.", dim),
                    (_, Some(e)) => Line::styled(format!("Last error: {e}"), Style::new().fg(BAD)),
                    _ => Line::styled("Connecting…", dim),
                });
                if sys_on {
                    lines.push(Line::styled(
                        "The system proxy points at veil, so apps cannot reach the internet until it connects. Press p to turn it off.",
                        Style::new().fg(WARN),
                    ));
                }
            }
            (Some(h), _) => {
                let ip = self.ip.lock().unwrap();
                let exit = h.exit();
                let mut l = vec![Span::styled("Sites see you as ", dim)];
                match (&ip.result, ip.running) {
                    (Some(Ok(a)), _) if ip.exit == exit => {
                        l.push(Span::styled(a.clone(), Style::new().fg(GOOD).bold()))
                    }
                    (Some(Err(e)), _) if ip.exit == exit => l.push(Span::styled(
                        format!("? (check failed: {})", short(e, 60)),
                        Style::new().fg(WARN),
                    )),
                    (_, true) => l.push(Span::styled(
                        format!("{} checking…", SPINNER[self.frame % SPINNER.len()]),
                        dim,
                    )),
                    _ => l.push(Span::styled("? (press i to check)", dim)),
                }
                if let Some(x) = &exit {
                    l.push(Span::styled(format!("  through exit {x}"), dim));
                }
                lines.push(Line::from(l));
                lines.push(if sys_on {
                    Line::from(vec![
                        Span::styled("System proxy on: ", Style::new().fg(GOOD).bold()),
                        Span::styled("every app that follows it goes through veil", dim),
                    ])
                } else {
                    Line::from(vec![
                        Span::styled("Apps set to ", dim),
                        Span::styled(format!("socks5://{}", h.socks_addr), Style::new().fg(DOWN)),
                        Span::styled(" go through veil", dim),
                        Span::styled("  (p: all apps)", Style::new().fg(FAINT)),
                    ])
                });
            }
        }
        while lines.len() < 4 {
            lines.push(Line::raw(""));
        }
        lines.truncate(4);
        lines.push(self.route_line(color));
        f.render_widget(Paragraph::new(lines).block(block), area);
    }

    /// `this device ━ WebSocket ━▶ vpn.rossi.nz ━━▶ exit rossi ━━▶ internet`,
    /// animated while connecting.
    fn route_line(&self, color: Color) -> Line<'static> {
        let node = |s: String, bg: Color, fg: Color| {
            Span::styled(format!(" {s} "), Style::new().fg(fg).bg(bg).bold())
        };
        let connected = self.connected();
        let connecting = matches!(self.state(), Some(s) if s.state == State::Connecting);
        let style = Style::new().fg(if connected || connecting {
            color
        } else {
            FAINT
        });
        let link = |i: usize, label: Option<String>| {
            if connecting {
                // A dot travelling along the link.
                let pos = (self.frame + i * 2) % 6;
                let s: String = (0..6).map(|j| if j == pos { '•' } else { '─' }).collect();
                return vec![Span::styled(format!("{s}▶"), style)];
            }
            match label {
                Some(l) => vec![
                    Span::styled("━ ", style),
                    Span::styled(l, style.add_modifier(Modifier::ITALIC)),
                    Span::styled(" ━▶", style),
                ],
                None => vec![Span::styled("━━━━━━▶", style)],
            }
        };
        let proto = self
            .handle
            .as_ref()
            .and_then(|h| h.route())
            .map(|r| r.transport.name().to_string());
        let mut spans = vec![node("this device".into(), FIELD, Color::White)];
        for (i, hop) in self.cfg.hops.iter().enumerate() {
            spans.extend(link(i, if i == 0 { proto.clone() } else { None }));
            let host = match i {
                0 => self.entry_host().unwrap_or_default(),
                _ => hop
                    .endpoint
                    .first()
                    .map(|e| host_of(&e.label()))
                    .unwrap_or_default(),
            };
            spans.push(node(host, FIELD, Color::White));
        }
        if let Some(exit) = self.handle.as_ref().and_then(|h| h.exit()) {
            spans.extend(link(self.cfg.hops.len(), None));
            spans.push(node(format!("exit {exit}"), ACCENT, INK));
        }
        spans.extend(link(self.cfg.hops.len() + 1, None));
        spans.push(Span::styled(" internet", Style::new().fg(DIM)));
        Line::from(spans)
    }

    fn draw_chart(&self, f: &mut Frame, area: Rect) {
        let pts = |h: &VecDeque<u64>| -> Vec<(f64, f64)> {
            let off = HISTORY - h.len();
            h.iter()
                .enumerate()
                .map(|(i, v)| ((off + i) as f64, *v as f64))
                .collect()
        };
        let (down, up) = (pts(&self.rx_hist), pts(&self.tx_hist));
        let max = self
            .rx_hist
            .iter()
            .chain(&self.tx_hist)
            .copied()
            .max()
            .unwrap_or(0)
            .max(16 * 1024) as f64
            * 1.15;
        let title = Line::from(vec![
            Span::styled(" Throughput ", Style::new().fg(Color::White).bold()),
            Span::styled(
                format!("↓ {}/s ", fmt_bytes(self.rx_rate)),
                Style::new().fg(DOWN),
            ),
            Span::styled(
                format!("↑ {}/s ", fmt_bytes(self.tx_rate)),
                Style::new().fg(UP),
            ),
        ]);
        let chart = Chart::new(vec![
            Dataset::default()
                .name("down")
                .marker(Marker::Braille)
                .graph_type(GraphType::Line)
                .style(Style::new().fg(DOWN))
                .data(&down),
            Dataset::default()
                .name("up")
                .marker(Marker::Braille)
                .graph_type(GraphType::Line)
                .style(Style::new().fg(UP))
                .data(&up),
        ])
        .block(
            Block::bordered()
                .border_type(BorderType::Rounded)
                .border_style(Style::new().fg(EDGE))
                .title(title),
        )
        .x_axis(
            Axis::default()
                .bounds([0.0, (HISTORY - 1) as f64])
                .style(Style::new().fg(FAINT))
                .labels([
                    Span::styled(format!("-{HISTORY}s"), Style::new().fg(FAINT)),
                    Span::styled("now", Style::new().fg(FAINT)),
                ]),
        )
        .y_axis(
            Axis::default()
                .bounds([0.0, max])
                .style(Style::new().fg(FAINT))
                .labels([
                    Span::styled("0", Style::new().fg(FAINT)),
                    Span::styled(fmt_bytes((max / 2.0) as u64), Style::new().fg(FAINT)),
                    Span::styled(fmt_bytes(max as u64), Style::new().fg(FAINT)),
                ]),
        )
        .legend_position(None);
        f.render_widget(chart, area);
    }

    fn draw_stats(&self, f: &mut Frame, area: Rect) {
        let row = |k: &str, v: Span<'static>| {
            Line::from(vec![
                Span::styled(format!("{k:<14}"), Style::new().fg(DIM)),
                v,
            ])
        };
        let plain = |s: String| Span::styled(s, Style::new().fg(Color::White));
        let dim = |s: &str| Span::styled(s.to_owned(), Style::new().fg(DIM));
        let width = area.width.saturating_sub(4 + 14) as usize;
        let mut lines = vec![];
        match &self.handle {
            None => lines.push(Line::styled("not set up yet", Style::new().fg(DIM))),
            Some(h) => {
                let st = &h.stats;
                let rtt = st.rtt_us.load(Ordering::Relaxed);
                let latency = if rtt == 0 || !self.connected() {
                    dim("-")
                } else {
                    let ms = rtt as f64 / 1000.0;
                    let (bars, c) = match ms {
                        m if m < 60.0 => (4, GOOD),
                        m if m < 150.0 => (3, GOOD),
                        m if m < 300.0 => (2, WARN),
                        _ => (1, BAD),
                    };
                    let meter: String = (0..4).map(|i| if i < bars { '▮' } else { '▯' }).collect();
                    Span::styled(
                        format!("{:.0} ms  {meter}", ms.max(1.0)),
                        Style::new().fg(c),
                    )
                };
                let exit = h.exit();
                lines.push(row(
                    "exit",
                    Span::styled(
                        exit.clone().unwrap_or_else(|| "-".into()),
                        Style::new().fg(ACCENT).bold(),
                    ),
                ));
                if let Some(about) = exit.as_deref().and_then(|x| h.exit_about(x)) {
                    lines.push(row("", dim(&short(&about, width))));
                }
                lines.push(row(
                    "protocol",
                    match h.route() {
                        Some(r) => Span::styled(
                            short(
                                &format!(
                                    "{}{}",
                                    r.transport.name(),
                                    if self.cfg.transport.is_none() {
                                        " (auto)"
                                    } else {
                                        ""
                                    }
                                ),
                                width,
                            ),
                            Style::new().fg(DOWN),
                        ),
                        None => dim(proto_name(self.cfg.transport)),
                    },
                ));
                lines.push(row("latency", latency));
                let ip = self.ip.lock().unwrap();
                lines.push(row(
                    "public IP",
                    match &ip.result {
                        Some(Ok(a)) if ip.exit == exit => {
                            Span::styled(short(a, width), Style::new().fg(GOOD))
                        }
                        Some(Err(_)) if ip.exit == exit => {
                            Span::styled("check failed (i)", Style::new().fg(WARN))
                        }
                        _ if ip.running => dim("checking…"),
                        _ => dim("- (i)"),
                    },
                ));
                drop(ip);
                lines.push(row(
                    "received",
                    plain(fmt_bytes(st.rx_bytes.load(Ordering::Relaxed))),
                ));
                lines.push(row(
                    "sent",
                    plain(fmt_bytes(st.tx_bytes.load(Ordering::Relaxed))),
                ));
                lines.push(row(
                    "connections",
                    plain(format!(
                        "{} open · {} total",
                        st.streams.load(Ordering::Relaxed),
                        st.total_streams.load(Ordering::Relaxed)
                    )),
                ));
                lines.push(row("local proxy", plain(h.socks_addr.to_string())));
                let sys = self.sys_status.lock().unwrap().clone();
                lines.push(row(
                    "system proxy",
                    match sys {
                        Err(_) if !cfg!(target_os = "macos") => dim("macOS only"),
                        Err(_) => dim("…"),
                        Ok(Some(a)) if a == h.socks_addr.to_string() => {
                            Span::styled("on · all apps", Style::new().fg(GOOD).bold())
                        }
                        Ok(Some(a)) => Span::styled(
                            short(&format!("points at {a}"), width),
                            Style::new().fg(WARN),
                        ),
                        Ok(None) => dim("off  (p)"),
                    },
                ));
                lines.push(row(
                    "local network",
                    dim(match self.cfg.local {
                        LocalMode::Direct => "direct, not tunnelled",
                        LocalMode::Tunnel => "through the tunnel",
                    }),
                ));
            }
        }
        f.render_widget(
            Paragraph::new(lines).block(panel("Session").padding(Padding::horizontal(1))),
            area,
        );
    }

    fn draw_exits(&self, f: &mut Frame, area: Rect) {
        let [list, info] =
            Layout::vertical([Constraint::Min(5), Constraint::Length(8)]).areas(area);
        let exits = self.handle.as_ref().map(|h| h.exits()).unwrap_or_default();
        let current = self.handle.as_ref().and_then(|h| h.exit());
        let addr = self
            .handle
            .as_ref()
            .map_or("127.0.0.1:1080".into(), |h| h.socks_addr.to_string());
        let info_list = self
            .handle
            .as_ref()
            .and_then(|h| h.info())
            .map(|i| i.exits)
            .unwrap_or_default();
        if exits.is_empty() {
            let msg = if self.handle.is_none() {
                "Set up a server first (press s)."
            } else {
                "The server lists its exits once connected."
            };
            f.render_widget(
                Paragraph::new(Line::styled(msg, Style::new().fg(DIM)))
                    .block(panel("Exits").padding(Padding::uniform(1))),
                list,
            );
        } else {
            let sel = self.exit_sel.min(exits.len() - 1);
            let ip = self.ip.lock().unwrap();
            let rows: Vec<Row> = exits
                .iter()
                .enumerate()
                .map(|(i, name)| {
                    let active = current.as_deref() == Some(name.as_str());
                    let meta = info_list.iter().find(|e| &e.name == name);
                    let mut about = meta.map(|e| e.about.clone()).unwrap_or_default();
                    if meta.is_some_and(|e| e.lan) && !about.contains("LAN") {
                        about.push_str(" · reaches its LAN");
                    }
                    let mut tags = vec![];
                    if i == 0 {
                        tags.push("default".to_string());
                    }
                    if active {
                        match &ip.result {
                            Some(Ok(a)) if ip.exit == current => tags.push(format!("seen as {a}")),
                            _ => tags.push("in use".into()),
                        }
                    }
                    let mut r = Row::new(vec![
                        Line::from(if i == sel { " ▸" } else { "  " }),
                        Line::from(if active {
                            Span::styled("●", Style::new().fg(GOOD))
                        } else {
                            Span::styled("○", Style::new().fg(FAINT))
                        }),
                        Line::styled(
                            name.clone(),
                            if active {
                                Style::new().fg(Color::White).bold()
                            } else {
                                Style::new().fg(Color::White)
                            },
                        ),
                        Line::styled(about, Style::new().fg(DIM)),
                        Line::styled(
                            tags.join(" · "),
                            Style::new().fg(if active { GOOD } else { FAINT }),
                        ),
                    ]);
                    if i == sel {
                        r = r.style(Style::new().bg(FIELD));
                    }
                    r
                })
                .collect();
            let table = Table::new(
                rows,
                [
                    Constraint::Length(2),
                    Constraint::Length(1),
                    Constraint::Length(
                        exits.iter().map(|n| n.len()).max().unwrap_or(4).max(4) as u16
                    ),
                    Constraint::Fill(1),
                    Constraint::Length(36),
                ],
            )
            .header(
                Row::new(vec!["", "", "exit", "where traffic leaves from", ""])
                    .style(Style::new().fg(DIM).add_modifier(Modifier::UNDERLINED)),
            )
            .column_spacing(2)
            .block(panel("Exits").padding(Padding::vertical(1)));
            f.render_widget(table, list);
        }
        let text = vec![
            Line::from(vec![
                Span::styled("●", Style::new().fg(GOOD)),
                Span::raw(" is where your traffic leaves the tunnel. Pick another with "),
                key_cap("Enter"),
                Span::raw(": new connections use it straight away, no reconnect."),
            ]),
            Line::from(vec![
                Span::raw("One app can use a different exit: set its proxy to "),
                Span::styled(format!("socks5h://NAME@{addr}"), Style::new().fg(DOWN)),
                Span::raw("."),
            ]),
            Line::styled(
                match self.cfg.local {
                    LocalMode::Direct => "Local addresses (LAN, nas, *.local, Tailscale) go straight from this device, unless the exit reaches a LAN itself. Change in Settings.",
                    LocalMode::Tunnel => "Local addresses go through the tunnel too (Settings: local network).",
                },
                Style::new().fg(DIM),
            ),
        ];
        f.render_widget(
            Paragraph::new(text)
                .wrap(Wrap { trim: true })
                .block(panel("How exits work").padding(Padding::horizontal(1))),
            info,
        );
    }

    fn draw_activity(&self, f: &mut Frame, area: Rect) {
        let [conns_area, log_area] =
            Layout::vertical([Constraint::Percentage(55), Constraint::Min(6)]).areas(area);
        self.draw_conns(f, conns_area);
        let lines = self.log.snapshot();
        let n = log_area.height.saturating_sub(2) as usize;
        let scroll = self.log_scroll.min(lines.len().saturating_sub(n));
        let end = lines.len() - scroll;
        let shown: Vec<Line> = lines[end.saturating_sub(n)..end]
            .iter()
            .map(|l| log_line(l))
            .collect();
        let path = self
            .log
            .path()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "not written to a file".into());
        let mut block = panel("Log").padding(Padding::horizontal(1));
        block = if scroll > 0 {
            block.title_bottom(
                Line::styled(
                    format!(" ↑ {scroll} newer below · End to follow "),
                    Style::new().fg(WARN),
                )
                .right_aligned(),
            )
        } else {
            block.title_bottom(
                Line::styled(
                    format!(" full log: {path} · `veil logs` "),
                    Style::new().fg(FAINT),
                )
                .right_aligned(),
            )
        };
        f.render_widget(Paragraph::new(shown).block(block), log_area);
    }

    /// Every connection apps made through veil, newest first.
    fn draw_conns(&self, f: &mut Frame, area: Rect) {
        let all = self
            .handle
            .as_ref()
            .map(|h| h.conns.snapshot())
            .unwrap_or_default();
        let open = all.iter().filter(|c| c.ended.is_none()).count();
        let failed = all.iter().filter(|c| c.error.is_some()).count();
        let list: Vec<&client::Conn> = all
            .iter()
            .filter(|c| !self.only_failed || c.error.is_some())
            .collect();
        let title = Line::from(vec![
            Span::styled(" Connections ", Style::new().fg(Color::White).bold()),
            Span::styled(format!("{open} open "), Style::new().fg(GOOD)),
            Span::styled(
                format!("· {failed} failed "),
                Style::new().fg(if failed > 0 { BAD } else { DIM }),
            ),
            Span::styled(
                if self.only_failed {
                    "· showing failures only "
                } else {
                    ""
                },
                Style::new().fg(WARN),
            ),
        ]);
        let block = Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(EDGE))
            .title(title)
            .padding(Padding::horizontal(1));
        if list.is_empty() {
            f.render_widget(
                Paragraph::new(Line::styled(
                    if self.only_failed {
                        "No failed connections."
                    } else {
                        "Nothing yet. Point an app at the local proxy, or press p on Overview."
                    },
                    Style::new().fg(DIM),
                ))
                .block(block),
                area,
            );
            return;
        }
        let rows: Vec<Row> = list
            .iter()
            .take(area.height as usize)
            .map(|c| {
                let (icon, color) = match (&c.error, c.ended) {
                    (Some(_), _) => ("✗", BAD),
                    (None, None) => ("●", GOOD),
                    (None, Some(_)) => ("✓", FAINT),
                };
                let age = c.ended.unwrap_or_else(Instant::now) - c.started;
                let via = match (&c.exit, c.local) {
                    (_, true) => Span::styled("local", Style::new().fg(DOWN)),
                    (Some(x), _) => Span::styled(x.clone(), Style::new().fg(ACCENT)),
                    (None, _) => Span::styled("default", Style::new().fg(ACCENT)),
                };
                let detail = match &c.error {
                    Some(e) => Span::styled(e.clone(), Style::new().fg(BAD)),
                    None if c.ended.is_some() => Span::styled(
                        format!("↓ {}  ↑ {}", fmt_bytes(c.received), fmt_bytes(c.sent)),
                        Style::new().fg(DIM),
                    ),
                    None => Span::styled("open", Style::new().fg(GOOD)),
                };
                Row::new(vec![
                    Line::from(Span::styled(icon, Style::new().fg(color))),
                    Line::styled(
                        c.target.clone(),
                        Style::new().fg(if c.ended.is_none() { Color::White } else { DIM }),
                    ),
                    Line::from(via),
                    Line::styled(fmt_dur(age), Style::new().fg(FAINT)),
                    Line::from(detail),
                ])
            })
            .collect();
        let target_w = list
            .iter()
            .map(|c| c.target.chars().count())
            .max()
            .unwrap_or(10)
            .clamp(10, 42) as u16;
        let table = Table::new(
            rows,
            [
                Constraint::Length(1),
                Constraint::Length(target_w),
                Constraint::Length(10),
                Constraint::Length(6),
                Constraint::Fill(1),
            ],
        )
        .header(
            Row::new(vec!["", "destination", "via", "time", ""])
                .style(Style::new().fg(DIM).add_modifier(Modifier::UNDERLINED)),
        )
        .column_spacing(2)
        .block(block);
        f.render_widget(table, area);
    }

    fn draw_settings(&self, f: &mut Frame, area: Rect) {
        let rect = Rect::new(
            area.x + area.width.saturating_sub(86) / 2,
            area.y,
            area.width.min(86),
            area.height,
        );
        let block = panel("Connect this device").padding(Padding::new(2, 2, 1, 0));
        let inner = block.inner(rect);
        let form = &self.form;
        let label_w = 17usize;
        let input_w = (inner.width as usize).saturating_sub(label_w + 2).max(8);
        let field = |i: usize| -> Line<'static> {
            let focused = form.focus == i;
            let editing = focused && form.editing;
            let mut v = form.vals[i].clone();
            if i == 3 && !editing && !v.is_empty() {
                let n = v.chars().count();
                v = v
                    .chars()
                    .take(2)
                    .chain("•".repeat(n.saturating_sub(2).min(16)).chars())
                    .collect();
            }
            let placeholder = v.is_empty() && !editing;
            if placeholder {
                v = match i {
                    0 => "veil1:…  (paste here)",
                    1 => "wss://vpn.example.com/",
                    2 => "64 hex characters",
                    3 => "optional",
                    _ => "127.0.0.1:1080",
                }
                .into();
            }
            // Keep the end (where the cursor is) visible.
            let room = input_w.saturating_sub(2);
            let chars: Vec<char> = v.chars().collect();
            let mut shown: String = if chars.len() > room {
                std::iter::once('…')
                    .chain(chars[chars.len() - room + 1..].iter().copied())
                    .collect()
            } else {
                v
            };
            if editing {
                shown.push('▏');
            }
            let pad = input_w.saturating_sub(shown.chars().count() + 1);
            let label_style = if focused {
                Style::new().fg(ACCENT).bold()
            } else {
                Style::new().fg(DIM)
            };
            let input_style = Style::new()
                .bg(if editing { EDGE } else { FIELD })
                .fg(if placeholder { FAINT } else { Color::White });
            Line::from(vec![
                Span::styled(if focused { "▸ " } else { "  " }, label_style),
                Span::styled(format!("{:<w$}", FIELDS[i], w = label_w - 2), label_style),
                Span::styled(format!(" {shown}{}", " ".repeat(pad)), input_style),
            ])
        };
        let mut lines = vec![
            Line::styled(
                "Paste the invite from `veil server invite` and press Enter. That's all.",
                Style::new().fg(DIM),
            ),
            Line::raw(""),
            field(0),
            Line::raw(""),
            Line::styled(
                format!(
                    "{:─^w$}",
                    " or enter the details yourself ",
                    w = inner.width as usize
                ),
                Style::new().fg(FAINT),
            ),
            Line::raw(""),
            field(1),
            field(2),
            field(3),
            field(4),
            Line::raw(""),
        ];
        let save_style = if form.focus == SAVE {
            Style::new().fg(INK).bg(ACCENT).bold()
        } else {
            Style::new().fg(Color::White).bg(EDGE)
        };
        lines.push(Line::from(vec![
            Span::raw(" ".repeat(label_w)),
            Span::styled("  Save & connect  ", save_style),
            Span::styled("   or Ctrl+S", Style::new().fg(FAINT)),
        ]));
        lines.push(Line::raw(""));
        if let Some((n, c)) = &form.note {
            lines.push(Line::styled(n.clone(), Style::new().fg(*c).bold()));
            lines.push(Line::raw(""));
        }
        lines.push(Line::styled(
            format!(
                "{:─^w$}",
                " preferences (saved as soon as you change them) ",
                w = inner.width as usize
            ),
            Style::new().fg(FAINT),
        ));
        lines.push(Line::raw(""));
        let choice = |i: usize, label: &str, options: Vec<(String, bool)>, note: &str| {
            let focused = form.focus == i;
            let label_style = if focused {
                Style::new().fg(ACCENT).bold()
            } else {
                Style::new().fg(DIM)
            };
            let mut spans = vec![
                Span::styled(if focused { "▸ " } else { "  " }, label_style),
                Span::styled(format!("{:<w$}", label, w = label_w - 2), label_style),
            ];
            for (name, on) in options {
                spans.push(Span::styled(
                    format!(" {name} "),
                    if on {
                        Style::new()
                            .fg(INK)
                            .bg(if focused { ACCENT } else { DOWN })
                            .bold()
                    } else {
                        Style::new().fg(DIM).bg(FIELD)
                    },
                ));
                spans.push(Span::raw(" "));
            }
            spans.push(Span::styled(format!(" {note}"), Style::new().fg(FAINT)));
            Line::from(spans)
        };
        let mut protos = vec![("Auto".to_string(), self.cfg.transport.is_none())];
        for t in self.cfg.transports() {
            protos.push((t.name().to_string(), self.cfg.transport == Some(t)));
        }
        lines.push(choice(
            PROTO,
            "Protocol",
            protos,
            if self.cfg.transports().len() > 1 {
                "Auto keeps the fastest that works"
            } else {
                "the server offers one protocol"
            },
        ));
        lines.push(choice(
            LOCAL,
            "Local network",
            vec![
                ("direct".into(), self.cfg.local == LocalMode::Direct),
                ("through tunnel".into(), self.cfg.local == LocalMode::Tunnel),
            ],
            "for LAN, *.local, Tailscale",
        ));
        lines.push(Line::raw(""));
        lines.push(Line::styled(
            "This device's key (an invite registers it; or add it to the server's `authorized`):",
            Style::new().fg(DIM),
        ));
        lines.push(Line::styled(
            to_hex(&self.keypair.public),
            Style::new().fg(DOWN),
        ));
        lines.push(Line::styled(
            format!("Config: {}", config::config_path().display()),
            Style::new().fg(FAINT),
        ));
        lines.push(Line::styled(
            format!("Log:    {}", config::log_path().display()),
            Style::new().fg(FAINT),
        ));
        // Fit the panel to its contents (one spare row in case a line wraps).
        let rect = Rect {
            height: (lines.len() as u16 + 4).min(area.height),
            ..rect
        };
        let inner = block.inner(rect);
        f.render_widget(block, rect);
        f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
    }

    fn draw_help(&self, f: &mut Frame, area: Rect) {
        let k = |key: &str, what: &str| {
            Line::from(vec![
                Span::raw("  "),
                key_cap(key),
                Span::raw(" ".repeat(9usize.saturating_sub(key.chars().count() + 2))),
                Span::raw(what.to_owned()),
            ])
        };
        let lines = vec![
            Line::raw(""),
            k("c", "connect / disconnect"),
            k("e", "switch to the next exit"),
            k("t", "switch protocol: Auto, WebSocket, raw TCP"),
            k("p", "point the system proxy at veil (macOS)"),
            k("i", "check the address sites see you as"),
            k("f", "Activity: show only failed connections"),
            k("s", "settings: paste an invite or edit the server"),
            k("1-4", "Overview · Exits · Activity · Settings"),
            k("← →", "previous / next tab"),
            k("↑ ↓", "move in a list or form"),
            k("Enter", "choose, edit a field, or save"),
            k("q", "quit (the system proxy is switched back off)"),
            Line::raw(""),
            Line::styled(
                "  Apps reach the tunnel through the local SOCKS5 proxy.",
                Style::new().fg(DIM),
            ),
            Line::styled(
                "  The exit can be picked per app: socks5h://EXIT@host:port",
                Style::new().fg(DIM),
            ),
            Line::styled(
                "  Everything is logged to the file shown on Settings (`veil logs`).",
                Style::new().fg(DIM),
            ),
            Line::raw(""),
            Line::styled("  any key to close", Style::new().fg(FAINT)),
        ];
        let r = centered(area, 70, lines.len() as u16 + 2);
        f.render_widget(Clear, r);
        f.render_widget(
            Paragraph::new(lines).block(
                Block::bordered()
                    .border_type(BorderType::Rounded)
                    .border_style(Style::new().fg(ACCENT))
                    .title(Span::styled(" Keys ", Style::new().fg(ACCENT).bold())),
            ),
            r,
        );
    }
}

/// Run the TUI until the user quits.
pub async fn run() -> Result<(), BoxError> {
    let keypair = keys::load_or_create(&config::key_path().to_string_lossy()).await?;
    let cfg = ClientConfig::load(&config::config_path())?;
    let have_cfg = cfg.as_ref().is_some_and(|c| c.validate().is_ok());
    let mut app = App::new(cfg.unwrap_or_default(), keypair);
    if have_cfg {
        app.restart(true).await;
    } else {
        app.goto_settings();
    }

    let mut terminal = ratatui::init();
    let _ = execute!(std::io::stdout(), EnableBracketedPaste);
    let res = event_loop(&mut terminal, &mut app).await;
    let _ = execute!(std::io::stdout(), DisableBracketedPaste);
    ratatui::restore();
    if app.sys_proxy || app.sys_on() {
        // Never leave the system pointing at a proxy that is about to disappear.
        if let Some(h) = &app.handle {
            let _ =
                crate::sysproxy::set(false, &h.socks_addr.ip().to_string(), h.socks_addr.port());
        }
    }
    res
}

async fn event_loop(terminal: &mut DefaultTerminal, app: &mut App) -> Result<(), BoxError> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop2 = stop.clone();
    let reader = std::thread::spawn(move || {
        while !stop2.load(Ordering::Relaxed) {
            if event::poll(Duration::from_millis(100)).unwrap_or(false) {
                if let Ok(ev) = event::read() {
                    if tx.send(ev).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut tick = tokio::time::interval(Duration::from_millis(120));
    let res = async {
        while !app.quit {
            terminal.draw(|f| app.draw(f))?;
            tokio::select! {
                ev = rx.recv() => match ev {
                    Some(Event::Key(k)) if k.kind == KeyEventKind::Press => app.on_key(k.code, k.modifiers).await,
                    Some(Event::Paste(text)) => app.paste(&text),
                    Some(_) => {}
                    None => break,
                },
                _ = tick.tick() => app.tick(),
            }
        }
        Ok::<(), BoxError>(())
    }
    .await;
    stop.store(true, Ordering::Relaxed);
    let _ = reader.join();
    res
}

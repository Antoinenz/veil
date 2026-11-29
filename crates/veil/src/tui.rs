//! Terminal UI for the client: connection status, live throughput, a log, and
//! a settings screen. Runs the client engine in-process.

use crate::{
    client::{self, Handle, Log, State},
    config::{self, ClientConfig},
    keys, BoxError,
};
use ratatui::{
    crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Sparkline},
    DefaultTerminal, Frame,
};
use std::{
    collections::VecDeque,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use veil_proto::{to_hex, Keypair};

const HISTORY: usize = 120;
const FIELDS: [&str; 5] = [
    "Invite link",
    "Server URL",
    "Server key",
    "Token",
    "Local SOCKS5",
];

enum Screen {
    Main,
    Settings {
        sel: usize,
        editing: bool,
        vals: [String; 5],
        note: Option<String>,
    },
}

struct App {
    cfg: ClientConfig,
    keypair: Keypair,
    handle: Option<Handle>,
    screen: Screen,
    rx_hist: VecDeque<u64>,
    tx_hist: VecDeque<u64>,
    rx_rate: u64,
    tx_rate: u64,
    last_bytes: (u64, u64, Instant),
    quit: bool,
    /// The system SOCKS proxy is pointed at us (macOS).
    sys_proxy: bool,
}

fn fmt_bytes(n: u64) -> String {
    const U: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < 3 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

fn fmt_dur(d: Duration) -> String {
    let s = d.as_secs();
    format!("{:02}:{:02}:{:02}", s / 3600, (s / 60) % 60, s % 60)
}

impl App {
    async fn restart(&mut self, enabled: bool) {
        self.handle = None; // aborts the old tasks, freeing the listen port
        self.rx_hist.clear();
        self.tx_hist.clear();
        let log = Log::new(false);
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
                Err(e) if attempt == 9 => log.push(format!("cannot start: {e}")),
                Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }

    fn tick(&mut self) {
        let Some(h) = &self.handle else { return };
        let (rx, tx) = (
            h.stats.rx_bytes.load(Ordering::Relaxed),
            h.stats.tx_bytes.load(Ordering::Relaxed),
        );
        let dt = self.last_bytes.2.elapsed().as_secs_f64();
        if dt >= 0.9 {
            self.rx_rate = ((rx.saturating_sub(self.last_bytes.0)) as f64 / dt) as u64;
            self.tx_rate = ((tx.saturating_sub(self.last_bytes.1)) as f64 / dt) as u64;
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

    fn open_settings(&mut self) {
        let (url, key, token) = self.cfg.primary();
        let vals = [String::new(), url, key, token, self.cfg.listen.clone()];
        self.screen = Screen::Settings {
            sel: 0,
            // First run: start typing straight into the invite field.
            editing: self.cfg.hops.is_empty(),
            vals,
            note: None,
        };
    }

    /// Point the system SOCKS proxy at us, or put it back.
    async fn toggle_sys_proxy(&mut self) {
        let Some(h) = &self.handle else { return };
        let (host, port, log) = (
            h.socks_addr.ip().to_string(),
            h.socks_addr.port(),
            h.log.clone(),
        );
        let want = !self.sys_proxy;
        match tokio::task::spawn_blocking(move || crate::sysproxy::set(want, &host, port)).await {
            Ok(Ok(services)) => {
                self.sys_proxy = want;
                log.push(format!(
                    "system SOCKS proxy {} ({})",
                    if want { "on" } else { "off" },
                    services.join(", ")
                ));
            }
            Ok(Err(e)) => log.push(format!("system proxy: {e}")),
            Err(e) => log.push(format!("system proxy: {e}")),
        }
    }

    async fn on_key(&mut self, code: KeyCode, mods: KeyModifiers) {
        if mods.contains(KeyModifiers::CONTROL) && code == KeyCode::Char('c') {
            self.quit = true;
            return;
        }
        match &mut self.screen {
            Screen::Main => match code {
                KeyCode::Char('q') => self.quit = true,
                KeyCode::Char('s') => self.open_settings(),
                KeyCode::Char('p') => self.toggle_sys_proxy().await,
                KeyCode::Char('e') => {
                    if let Some(h) = &self.handle {
                        match h.next_exit() {
                            Some(name) => h.log.push(format!("exit: {name}")),
                            None => h.log.push("no exits known yet (connect first)"),
                        }
                    }
                }
                KeyCode::Char('c') | KeyCode::Enter => match &self.handle {
                    Some(h) => h.set_enabled(!h.enabled()),
                    None => self.open_settings(),
                },
                _ => {}
            },
            Screen::Settings {
                sel,
                editing,
                vals,
                note,
            } => {
                if *editing {
                    let mut save_now = false;
                    match code {
                        // Pasting an invite and pressing Enter is the whole first-run setup.
                        KeyCode::Enter if *sel == 0 && !vals[0].trim().is_empty() => {
                            *editing = false;
                            save_now = true;
                        }
                        KeyCode::Enter | KeyCode::Esc => *editing = false,
                        KeyCode::Backspace => {
                            vals[*sel].pop();
                        }
                        KeyCode::Char(c) => vals[*sel].push(c),
                        _ => {}
                    }
                    if save_now {
                        Box::pin(self.on_key(KeyCode::Char('w'), mods)).await;
                    }
                    return;
                }
                match code {
                    KeyCode::Up | KeyCode::BackTab => {
                        *sel = (*sel + FIELDS.len() - 1) % FIELDS.len()
                    }
                    KeyCode::Down | KeyCode::Tab => *sel = (*sel + 1) % FIELDS.len(),
                    KeyCode::Enter | KeyCode::Char('e') => *editing = true,
                    KeyCode::Esc | KeyCode::Char('q') => self.screen = Screen::Main,
                    KeyCode::Char('w') | KeyCode::Char('s') => {
                        if !self.cfg.hops.is_empty() && !self.cfg.is_simple() {
                            *note = Some(
                                "several hops/endpoints: edit client.toml to change them".into(),
                            );
                            return;
                        }
                        // An invite link sets everything up; otherwise use the typed fields.
                        let new = if vals[0].trim().is_empty() {
                            let mut c = ClientConfig::simple(
                                vals[1].trim(),
                                vals[2].trim(),
                                vals[3].trim(),
                                vals[4].trim(),
                            );
                            c.exit = self.cfg.exit.clone();
                            c.ca_file = self.cfg.ca_file.clone();
                            c.hops[0].enroll = self.cfg.hops.first().and_then(|h| h.enroll.clone());
                            c
                        } else {
                            match config::Invite::parse(&vals[0]) {
                                Ok(inv) => {
                                    let mut c = inv.into_config();
                                    c.listen = vals[4].trim().to_owned();
                                    c
                                }
                                Err(e) => {
                                    *note = Some(e);
                                    return;
                                }
                            }
                        };
                        match new.validate().and_then(|_| {
                            new.save(&config::config_path()).map_err(|e| e.to_string())
                        }) {
                            Ok(()) => {
                                self.cfg = new;
                                self.screen = Screen::Main;
                                self.restart(true).await;
                            }
                            Err(e) => *note = Some(e),
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    fn draw(&self, f: &mut Frame) {
        let area = f.area();
        let [top, mid, log, foot] = Layout::vertical([
            Constraint::Length(9),
            Constraint::Length(6),
            Constraint::Min(4),
            Constraint::Length(1),
        ])
        .areas(area);
        self.draw_status(f, top);
        self.draw_graphs(f, mid);
        self.draw_log(f, log);
        let help = match &self.screen {
            Screen::Main => {
                " c connect/disconnect · e switch exit · p system proxy · s settings · q quit"
            }
            Screen::Settings { editing: true, .. } => " typing · Enter/Esc done",
            Screen::Settings { .. } => " ↑↓ select · Enter edit · w save & reconnect · Esc back",
        };
        f.render_widget(Paragraph::new(help).dark_gray(), foot);
        if let Screen::Settings {
            sel,
            editing,
            vals,
            note,
        } = &self.screen
        {
            self.draw_settings(f, area, *sel, *editing, vals, note.as_deref());
        }
    }

    fn draw_status(&self, f: &mut Frame, area: Rect) {
        let (dot, label, color, since) = match &self.handle {
            None => ("○", "not configured".to_string(), Color::DarkGray, None),
            Some(h) => {
                let s = h.status.borrow().clone();
                match s.state {
                    State::Off => ("○", "off".into(), Color::DarkGray, Some(s.since)),
                    State::Connecting => ("◐", "connecting".into(), Color::Yellow, Some(s.since)),
                    State::Connected => ("●", "connected".into(), Color::Green, Some(s.since)),
                    State::Backoff { retry_in } => (
                        "●",
                        format!("retrying (in {}s)", retry_in.as_secs()),
                        Color::Red,
                        Some(s.since),
                    ),
                }
            }
        };
        let mut title = vec![
            Span::raw(" veil "),
            Span::styled(format!("{dot} {label}"), Style::new().fg(color).bold()),
        ];
        if let Some(s) = since.filter(
            |_| matches!(&self.handle, Some(h) if h.status.borrow().state == State::Connected),
        ) {
            title.push(Span::raw(format!(" {} ", fmt_dur(s.elapsed()))));
        }
        let block = Block::default()
            .borders(Borders::ALL)
            .title(Line::from(title));
        let mut lines = vec![];
        let kv = |k: &str, v: String| {
            Line::from(vec![
                Span::styled(format!("{k:<9}"), Style::new().dark_gray()),
                Span::raw(v),
            ])
        };
        let route: Vec<String> = self
            .cfg
            .hops
            .iter()
            .map(|h| match h.endpoint.as_slice() {
                [e] => e.label(),
                [e, rest @ ..] => format!("{} (+{} alt)", e.label(), rest.len()),
                [] => "-".into(),
            })
            .collect();
        lines.push(kv(
            if route.len() > 1 { "route" } else { "server" },
            if route.is_empty() {
                "-".into()
            } else {
                route.join(" -> ")
            },
        ));
        match &self.handle {
            Some(h) => {
                let st = &h.stats;
                let rtt = st.rtt_us.load(Ordering::Relaxed);
                lines.push(kv(
                    "proxy",
                    format!(
                        "socks5://{}  (set your apps or the system to use it)",
                        h.socks_addr
                    ),
                ));
                let exits = h.exits();
                lines.push(kv(
                    "exit",
                    match (h.exit(), exits.len()) {
                        (Some(cur), n) if n > 1 => format!(
                            "{cur}   (e: switch; also {})",
                            exits
                                .iter()
                                .filter(|x| **x != cur)
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                        (Some(cur), _) => cur,
                        (None, _) => "-".into(),
                    },
                ));
                lines.push(kv(
                    "system",
                    if self.sys_proxy {
                        "SOCKS proxy ON: apps that follow the system proxy use the tunnel".into()
                    } else {
                        "off (press p to route the whole system's proxy-aware apps through veil)"
                            .into()
                    },
                ));
                lines.push(kv(
                    "latency",
                    if rtt == 0 {
                        "-".into()
                    } else {
                        format!("{:.0} ms", rtt as f64 / 1000.0)
                    },
                ));
                lines.push(kv(
                    "streams",
                    format!(
                        "{} open, {} total",
                        st.streams.load(Ordering::Relaxed),
                        st.total_streams.load(Ordering::Relaxed)
                    ),
                ));
                if let Some(e) = h.status.borrow().last_error.clone() {
                    lines.push(Line::styled(
                        format!("error    {e}"),
                        Style::new().fg(Color::Red),
                    ));
                }
            }
            None => lines.push(Line::raw("Press s to enter the server details.")),
        }
        f.render_widget(Paragraph::new(lines).block(block), area);
    }

    fn draw_graphs(&self, f: &mut Frame, area: Rect) {
        let [l, r] = Layout::horizontal([Constraint::Percentage(50), Constraint::Percentage(50)])
            .areas(area);
        let (rx_total, tx_total) = self.handle.as_ref().map_or((0, 0), |h| {
            (
                h.stats.rx_bytes.load(Ordering::Relaxed),
                h.stats.tx_bytes.load(Ordering::Relaxed),
            )
        });
        for (rect, name, hist, rate, total, color) in [
            (
                l,
                "↓ down",
                &self.rx_hist,
                self.rx_rate,
                rx_total,
                Color::Cyan,
            ),
            (
                r,
                "↑ up",
                &self.tx_hist,
                self.tx_rate,
                tx_total,
                Color::Magenta,
            ),
        ] {
            let data: Vec<u64> = hist.iter().copied().collect();
            let block = Block::default().borders(Borders::ALL).title(format!(
                " {name} {}/s · {} total ",
                fmt_bytes(rate),
                fmt_bytes(total)
            ));
            f.render_widget(
                Sparkline::default()
                    .block(block)
                    .data(&data)
                    .style(Style::new().fg(color)),
                rect,
            );
        }
    }

    fn draw_log(&self, f: &mut Frame, area: Rect) {
        let lines = self
            .handle
            .as_ref()
            .map(|h| h.log.snapshot())
            .unwrap_or_default();
        let height = area.height.saturating_sub(2) as usize;
        let items: Vec<ListItem> = lines[lines.len().saturating_sub(height)..]
            .iter()
            .map(|l| ListItem::new(l.as_str()))
            .collect();
        f.render_widget(
            List::new(items).block(Block::default().borders(Borders::ALL).title(" log ")),
            area,
        );
    }

    fn draw_settings(
        &self,
        f: &mut Frame,
        area: Rect,
        sel: usize,
        editing: bool,
        vals: &[String; 5],
        note: Option<&str>,
    ) {
        let w = area.width.min(90);
        let h = 16.min(area.height);
        let rect = Rect::new(
            area.x + (area.width - w) / 2,
            area.y + (area.height - h) / 2,
            w,
            h,
        );
        f.render_widget(Clear, rect);
        let mut lines = vec![Line::raw("")];
        for (i, label) in FIELDS.iter().enumerate() {
            let mut v = vals[i].clone();
            if i == 3 && !editing && !v.is_empty() {
                v = format!(
                    "{}{}",
                    &v[..v.len().min(2)],
                    "•".repeat(v.len().saturating_sub(2).min(12))
                );
            }
            if editing && i == sel {
                v.push('▏');
            }
            let marker = if i == sel { "▶ " } else { "  " };
            let style = if i == sel {
                Style::new().add_modifier(Modifier::BOLD).fg(Color::Yellow)
            } else {
                Style::new()
            };
            lines.push(Line::from(vec![
                Span::styled(format!("{marker}{label:<14}"), style),
                Span::raw(v),
            ]));
        }
        lines.push(Line::raw(""));
        lines.push(Line::from(vec![Span::styled(
            "  This device's key (an invite enrols it automatically; or add it to the server's `authorized`):",
            Style::new().dark_gray(),
        )]));
        lines.push(Line::styled(
            format!("  {}", to_hex(&self.keypair.public)),
            Style::new().fg(Color::Cyan),
        ));
        if let Some(n) = note {
            lines.push(Line::styled(format!("  {n}"), Style::new().fg(Color::Red)));
        }
        let block = Block::default().borders(Borders::ALL).title(" settings ");
        f.render_widget(Paragraph::new(lines).block(block), rect);
    }
}

/// Run the TUI until the user quits.
pub async fn run() -> Result<(), BoxError> {
    let keypair = keys::load_or_create(&config::key_path().to_string_lossy()).await?;
    let cfg = ClientConfig::load(&config::config_path())?;
    let have_cfg = cfg.as_ref().is_some_and(|c| c.validate().is_ok());
    let mut app = App {
        cfg: cfg.unwrap_or_default(),
        keypair,
        handle: None,
        screen: Screen::Main,
        rx_hist: VecDeque::new(),
        tx_hist: VecDeque::new(),
        rx_rate: 0,
        tx_rate: 0,
        last_bytes: (0, 0, Instant::now()),
        quit: false,
        sys_proxy: false,
    };
    if have_cfg {
        app.restart(true).await;
    } else {
        app.open_settings();
    }

    let mut terminal = ratatui::init();
    let res = event_loop(&mut terminal, &mut app).await;
    ratatui::restore();
    if app.sys_proxy {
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
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    let res = async {
        while !app.quit {
            terminal.draw(|f| app.draw(f))?;
            tokio::select! {
                ev = rx.recv() => match ev {
                    Some(Event::Key(k)) if k.kind == KeyEventKind::Press => app.on_key(k.code, k.modifiers).await,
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

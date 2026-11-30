//! Server administration: first-time setup, invites, enrolled devices, health
//! checks. These are the files and commands behind `veil server init|invite|clients|revoke|check`.
//!
//! All state is plain text in the server directory:
//!
//! - `server.toml`: listeners and exits
//! - `server.key`: the server's identity
//! - `authorized`: one enrolled device per line (`<key> [exits=a,b] # name`)
//! - `invites`: pending one-time invites (`<code> expires=<unix> name=<n> [exits=a,b]`)

use crate::{
    config::Invite,
    mux::Target,
    server::{parse_authorized, Config, ServerFile},
    BoxError,
};
use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use veil_proto::{to_hex, Key, Keypair};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `YYYY-MM-DD` for a unix time (UTC).
pub fn date(unix: u64) -> String {
    let z = (unix / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Random hex from the key generator's entropy (no extra dependency).
fn random_hex(bytes: usize) -> Result<String, BoxError> {
    Ok(to_hex(&Keypair::generate()?.private[..bytes.min(32)]))
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A server name usable in a file line: no whitespace, `#` or `=`.
fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_whitespace() || c == '#' || c == '=' {
                '-'
            } else {
                c
            }
        })
        .collect()
}

// ---- invites ---------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteRec {
    pub code: String,
    pub expires: u64,
    pub name: String,
    pub exits: Option<Vec<String>>,
}

impl InviteRec {
    fn line(&self) -> String {
        let mut l = format!(
            "{} expires={} name={}",
            self.code,
            self.expires,
            clean(&self.name)
        );
        if let Some(e) = &self.exits {
            l.push_str(&format!(" exits={}", e.join(",")));
        }
        l
    }

    fn parse(line: &str) -> Option<Self> {
        let line = line.split('#').next()?.trim();
        let mut parts = line.split_whitespace();
        let code = parts.next()?.to_owned();
        let (mut expires, mut name, mut exits) = (0, String::new(), None);
        for p in parts {
            if let Some(v) = p.strip_prefix("expires=") {
                expires = v.parse().ok()?;
            } else if let Some(v) = p.strip_prefix("name=") {
                name = v.to_owned();
            } else if let Some(v) = p.strip_prefix("exits=") {
                exits = Some(
                    v.split(',')
                        .filter(|x| !x.is_empty())
                        .map(String::from)
                        .collect(),
                );
            }
        }
        Some(Self {
            code,
            expires,
            name,
            exits,
        })
    }
}

pub fn create_invite(
    path: &Path,
    name: &str,
    exits: Option<Vec<String>>,
    hours: u64,
) -> Result<InviteRec, BoxError> {
    let rec = InviteRec {
        code: random_hex(16)?,
        expires: now() + hours * 3600,
        name: name.to_owned(),
        exits,
    };
    let mut text = std::fs::read_to_string(path).unwrap_or_default();
    // Drop expired ones while we are here.
    text = text
        .lines()
        .filter(|l| InviteRec::parse(l).is_none_or(|r| r.expires > now()))
        .map(|l| format!("{l}\n"))
        .collect();
    text.push_str(&rec.line());
    text.push('\n');
    write_private(path, &text)?;
    Ok(rec)
}

pub fn pending_invites(path: &Path) -> Vec<InviteRec> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .filter_map(InviteRec::parse)
        .filter(|r| r.expires > now())
        .collect()
}

/// Spend a one-time invite: remove it and enrol `key`. Returns the exits the new
/// device may use (`Some(None)` = all), or `None` if the code is unknown or expired.
pub async fn consume_invite(cfg: &Config, code: &str, key: &Key) -> Option<Option<Vec<String>>> {
    let invites = cfg.invites_file.as_ref()?;
    let authorized = cfg.authorized_file.as_ref()?;
    let _guard = cfg.edit_lock.lock().await;
    let text = std::fs::read_to_string(invites).ok()?;
    let mut kept = String::new();
    let mut found = None;
    for line in text.lines() {
        match InviteRec::parse(line) {
            Some(r) if r.expires <= now() => {} // expired: drop
            Some(r) if found.is_none() && ct_eq(r.code.as_bytes(), code.as_bytes()) => {
                found = Some(r)
            }
            _ => {
                kept.push_str(line);
                kept.push('\n');
            }
        }
    }
    let rec = found?;
    let mut entry = to_hex(key);
    if let Some(e) = &rec.exits {
        entry.push_str(&format!(" exits={}", e.join(",")));
    }
    let name = if rec.name.is_empty() {
        "device".to_owned()
    } else {
        rec.name.clone()
    };
    let mut auth = std::fs::read_to_string(authorized).unwrap_or_default();
    if !auth.is_empty() && !auth.ends_with('\n') {
        auth.push('\n');
    }
    auth.push_str(&format!("{entry}  # {name} (enrolled {})\n", date(now())));
    write_private(authorized, &auth).ok()?;
    write_private(invites, &kept).ok()?;
    eprintln!("enrolled new device {} ({name})", &to_hex(key)[..12]);
    Some(rec.exits)
}

// ---- enrolled devices ------------------------------------------------------

#[derive(Debug, Clone)]
pub struct ClientRec {
    pub key: String,
    pub exits: Option<Vec<String>>,
    pub name: String,
}

pub fn list_clients(path: &Path) -> Vec<ClientRec> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut out = Vec::new();
    for line in text.lines() {
        let (body, name) = line
            .split_once('#')
            .map_or((line, ""), |(b, n)| (b, n.trim()));
        let mut parts = body.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let exits = parts
            .find_map(|p| p.strip_prefix("exits=").or_else(|| p.strip_prefix("exit=")))
            .map(|v| {
                v.split(',')
                    .filter(|x| !x.is_empty())
                    .map(String::from)
                    .collect()
            });
        out.push(ClientRec {
            key: key.to_owned(),
            exits,
            name: name.to_owned(),
        });
    }
    out
}

/// Remove devices whose key starts with `selector` (at least 6 characters) or whose
/// name (the comment) contains it. Returns the removed devices.
pub fn revoke(path: &Path, selector: &str) -> Result<Vec<ClientRec>, BoxError> {
    if selector.len() < 3 {
        return Err("give at least 3 characters of the key or the device's name".into());
    }
    let sel = selector.to_ascii_lowercase();
    let text = std::fs::read_to_string(path)?;
    let mut kept = String::new();
    let mut removed = Vec::new();
    for line in text.lines() {
        let (body, name) = line
            .split_once('#')
            .map_or((line, ""), |(b, n)| (b, n.trim()));
        let key = body.split_whitespace().next().unwrap_or("");
        let hit = !key.is_empty()
            && ((sel.len() >= 6 && key.to_ascii_lowercase().starts_with(&sel))
                || name.to_ascii_lowercase().contains(&sel));
        if hit {
            removed.push(ClientRec {
                key: key.to_owned(),
                exits: None,
                name: name.to_owned(),
            });
        } else {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    if removed.len() > 1 {
        return Err(format!(
            "{selector:?} matches {} devices; be more specific",
            removed.len()
        )
        .into());
    }
    if !removed.is_empty() {
        write_private(path, &kept)?;
    }
    Ok(removed)
}

/// Write via a temporary file so a crash cannot leave a half-written list, with owner-only permissions.
fn write_private(path: &Path, contents: &str) -> Result<(), BoxError> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(tmp, path)?;
    Ok(())
}

// ---- first-time setup ------------------------------------------------------

/// Where `veil server` keeps its files by default: `$VEIL_SERVER_DIR`, `/etc/veil`
/// when it exists or can be created, else `~/.config/veil-server`.
pub fn default_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("VEIL_SERVER_DIR") {
        return d.into();
    }
    let etc = PathBuf::from("/etc/veil");
    if etc.join("server.toml").exists() {
        return etc;
    }
    let home =
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("veil-server"));
    if let Some(h) = &home {
        if h.join("server.toml").exists() {
            return h.clone();
        }
    }
    if std::fs::create_dir_all(&etc).is_ok()
        && std::fs::metadata(&etc).is_ok_and(|m| !m.permissions().readonly())
    {
        return etc;
    }
    home.unwrap_or(PathBuf::from("."))
}

pub struct InitOutcome {
    pub config: PathBuf,
    pub public_key: String,
    pub public_url: String,
}

/// Create a ready-to-run server directory.
pub async fn init(
    dir: &Path,
    domain: &str,
    listen: &str,
    force: bool,
) -> Result<InitOutcome, BoxError> {
    let config = dir.join("server.toml");
    if config.exists() && !force {
        return Err(format!(
            "{} already exists (use --force to overwrite it; the key and device list are kept)",
            config.display()
        )
        .into());
    }
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o750));
    }
    let key = crate::keys::load_or_create(&dir.join("server.key").to_string_lossy()).await?;
    for f in ["authorized", "invites"] {
        let p = dir.join(f);
        if !p.exists() {
            write_private(&p, "")?;
        }
    }
    let public_url = format!("wss://{domain}/");
    let toml = format!(
        r#"# veil server. Guide: docs/guide/server.md
name = "{domain}"
public_url = "{public_url}"      # what invites tell new devices to connect to
token = "{token}"
default_exit = "internet"
# Relative paths are relative to this file's directory.
key_file = "server.key"
authorized_file = "authorized"   # enrolled devices; `veil server clients`
invites_file = "invites"         # pending one-time invites; `veil server invite`

# How clients reach this server. Put TLS in front: with Cloudflare Tunnel, point the
# hostname {domain} at http://{listen}
[[listen]]
transport = "ws"
addr = "{listen}"

# Optional second protocol: raw TCP is faster on open networks but does not look like
# web traffic. Needs its own open port (not through Cloudflare Tunnel). Devices learn
# about it and can switch with `t` in the UI.
# [[listen]]
# transport = "tcp"
# addr = "0.0.0.0:8443"
# public_tcp = "{domain}:8443"    # put this line at the top, next to public_url

# ---- Exits: where traffic leaves from. One server, one domain, many exits; ----
# ---- devices switch between them instantly (press `e` in the UI).           ----

[exit.internet]
kind = "direct"               # this machine's own internet connection

# A "home LAN" exit: the same machine, but allowed to reach private addresses
# (printers, NAS, other servers on the LAN). Off by default for safety.
# [exit.home-lan]
# kind = "direct"
# allow_lan = true

# A web host that cannot run veil: traffic leaves from its address, over SSH.
# [exit.webhost]
# kind = "ssh"
# destination = "user@webhost.example"
# identity = "webhost_key"      # a key that may only forward ports

# Another server running veil (a VPS, a friend's box). This server's own key is its
# identity there: `veil server invite` on the VPS, then paste the code as `enroll`.
# [exit.vps]
# kind = "veil"
# url = "wss://vps.example.com/"
# key = "<the VPS server's public key>"
# enroll = "<one-time code>"
# exit = "internet"             # which of the VPS's exits to use
"#,
        token = random_hex(16)?,
    );
    write_private(&config, &toml)?;
    Ok(InitOutcome {
        config,
        public_key: to_hex(&key.public),
        public_url,
    })
}

/// A systemd unit for this server.
pub fn service_unit(exe: &Path, config: &Path) -> String {
    let dir = config.parent().unwrap_or(Path::new("/etc/veil"));
    format!(
        "# Create the user once:  sudo useradd --system --home-dir {dir} --shell /usr/sbin/nologin veil\n\
         #                        sudo chown -R veil: {dir}\n\
         [Unit]\n\
         Description=veil server\n\
         After=network-online.target\n\
         Wants=network-online.target\n\n\
         [Service]\n\
         User=veil\n\
         ExecStart={exe} server run --config {config}\n\
         Restart=on-failure\n\
         RestartSec=3\n\
         NoNewPrivileges=yes\n\
         ProtectSystem=full\n\
         PrivateTmp=yes\n\n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        exe = exe.display(),
        config = config.display(),
        dir = dir.display(),
    )
}

// ---- invites for people ----------------------------------------------------

/// Build the invite string for a new device.
pub async fn make_invite(
    file: &ServerFile,
    name: &str,
    exits: Option<Vec<String>>,
    hours: u64,
) -> Result<(Invite, InviteRec), BoxError> {
    let url = file.public_url.clone().ok_or(
        "set `public_url = \"wss://your.domain/\"` in server.toml so invites know where to connect",
    )?;
    let invites = file.resolve(
        file.invites_file
            .as_deref()
            .ok_or("set `invites_file` in server.toml")?,
    );
    file.authorized_file
        .as_deref()
        .ok_or("set `authorized_file` in server.toml")?;
    if let Some(list) = &exits {
        for n in list {
            if !file.exit.contains_key(n) && n != "direct" {
                return Err(format!(
                    "no exit named {n:?} in server.toml (defined: {})",
                    file.exit.keys().cloned().collect::<Vec<_>>().join(", ")
                )
                .into());
            }
        }
    }
    let key = crate::keys::load_or_create(&file.resolve(&file.key_file).to_string_lossy()).await?;
    let rec = create_invite(&invites, name, exits.clone(), hours)?;
    let inv = Invite {
        name: if file.name.is_empty() {
            url.clone()
        } else {
            file.name.clone()
        },
        url,
        key: to_hex(&key.public),
        token: file.token.clone(),
        enroll: rec.code.clone(),
        exit: exits.and_then(|e| e.into_iter().next()),
        tcp: file.public_tcp.clone().filter(|t| !t.is_empty()),
    };
    Ok((inv, rec))
}

// ---- health check ----------------------------------------------------------

/// Try every exit: connect through it to a "what is my address" service and report
/// where traffic really leaves from.
pub async fn check(config: &Path) -> Result<bool, BoxError> {
    let file = ServerFile::load(config)?;
    let public = file.public_url.clone();
    let (cfg, listen) = file.into_config().await?;
    println!("config      {}", config.display());
    println!("public key  {}", to_hex(&cfg.keypair.public));
    println!(
        "public url  {}",
        public
            .as_deref()
            .unwrap_or("(not set: invites will not work, set public_url)")
    );
    for l in &listen {
        println!("listens     {} ({:?})", l.addr, l.transport);
    }
    for e in &cfg.endpoints {
        println!("advertised  {}", e.label());
    }
    let devices = cfg
        .authorized_file
        .as_deref()
        .map(|p| list_clients(p).len())
        .unwrap_or(0);
    let pending = cfg
        .invites_file
        .as_deref()
        .map(|p| pending_invites(p).len())
        .unwrap_or(0);
    println!("devices     {devices} enrolled, {pending} invite(s) pending\n");

    let mut all_ok = true;
    println!("exits (a new connection through each, to see where traffic leaves from):");
    for name in cfg.exits.names() {
        let exit = cfg.exits.get(&name).expect("listed");
        // The ssh and veil exits need a moment to bring their tunnels up.
        let res = tokio::time::timeout(std::time::Duration::from_secs(25), async {
            let mut s = exit.dial(&Target::Domain("ifconfig.me".into(), 80)).await?;
            s.write_all(b"GET /ip HTTP/1.1\r\nHost: ifconfig.me\r\nUser-Agent: curl/8\r\nAccept: */*\r\nConnection: close\r\n\r\n").await?;
            let mut buf = Vec::new();
            let _ = s.read_to_end(&mut buf).await;
            let text = String::from_utf8_lossy(&buf).into_owned();
            Ok::<_, std::io::Error>(text.rsplit("\r\n\r\n").next().unwrap_or("").trim().to_owned())
        })
        .await;
        match res {
            Ok(Ok(ip)) if !ip.is_empty() && ip.len() < 64 => {
                println!("  ok    {name:<14} leaves from {ip}")
            }
            Ok(Ok(other)) => {
                all_ok = false;
                println!(
                    "  ??    {name:<14} unexpected answer: {}",
                    other.chars().take(60).collect::<String>()
                );
            }
            Ok(Err(e)) => {
                all_ok = false;
                println!("  FAIL  {name:<14} {e}");
            }
            Err(_) => {
                all_ok = false;
                println!("  FAIL  {name:<14} timed out");
            }
        }
    }
    // Typos in per-device exit lists are caught at startup, but say so here too.
    if let Some(p) = cfg.authorized_file.as_deref() {
        if let Ok(text) = std::fs::read_to_string(p) {
            if let Ok(m) = parse_authorized(&text) {
                for (k, e) in m {
                    for n in e.iter().flatten().filter(|n| !cfg.exits.has(n)) {
                        all_ok = false;
                        println!(
                            "  FAIL  device {} uses unknown exit {n:?}",
                            &to_hex(&k)[..12]
                        );
                    }
                }
            }
        }
    }
    Ok(all_ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_right() {
        assert_eq!(date(0), "1970-01-01");
        assert_eq!(date(1_796_000_000), "2026-11-30");
        assert_eq!(date(951_782_400), "2000-02-29");
    }

    #[test]
    fn invite_lines_round_trip() {
        let r = InviteRec {
            code: "abc123".into(),
            expires: 99,
            name: "my mac #1".into(),
            exits: Some(vec!["a".into(), "b".into()]),
        };
        let back = InviteRec::parse(&r.line()).unwrap();
        assert_eq!(back.code, "abc123");
        assert_eq!(back.expires, 99);
        assert_eq!(back.name, "my-mac--1");
        assert_eq!(back.exits, Some(vec!["a".to_string(), "b".to_string()]));
    }
}

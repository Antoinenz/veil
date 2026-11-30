//! Client configuration (`client.toml`) and default paths.
//!
//! A route is one or more *hops*. The client connects to the first hop, then
//! reaches each next hop *through* the previous one, running a separate
//! end-to-end session with it, so a middle hop only ever relays ciphertext. The
//! last hop is the exit. Each hop lists one or more *endpoints* (ways to reach
//! it); the fastest that works wins.
//!
//! Simple form (one server, one WebSocket endpoint):
//! ```toml
//! url = "wss://veil.example.com/"
//! server_key = "<hex>"
//! token = "..."
//! ```
//! Full form:
//! ```toml
//! listen = "127.0.0.1:1080"
//! [[hop]]
//! key = "<hex>"
//! token = "..."
//!   [[hop.endpoint]]
//!   transport = "ws"
//!   url = "wss://veil.example.com/"
//!   [[hop.endpoint]]
//!   transport = "tcp"
//!   addr = "203.0.113.5:8443"
//! ```

use crate::BoxError;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    Ws,
    Tcp,
}

impl TransportKind {
    /// Name for people.
    pub fn name(self) -> &'static str {
        match self {
            TransportKind::Ws => "WebSocket",
            TransportKind::Tcp => "raw TCP",
        }
    }
}

/// What happens to connections for local destinations (LAN addresses, `.local`
/// names, single-label names like `nas`, Tailscale addresses).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LocalMode {
    /// Connect from this device, unless the exit in use reaches a LAN itself
    /// (a "home LAN" exit), in which case they go through the tunnel.
    #[default]
    Direct,
    /// Always through the tunnel.
    Tunnel,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Endpoint {
    pub transport: TransportKind,
    /// `ws://` or `wss://` URL (transport `ws`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// `host:port` (transport `tcp`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub addr: Option<String>,
}

impl Endpoint {
    pub fn ws(url: &str) -> Self {
        Self {
            transport: TransportKind::Ws,
            url: Some(url.into()),
            addr: None,
        }
    }
    pub fn tcp(addr: &str) -> Self {
        Self {
            transport: TransportKind::Tcp,
            url: None,
            addr: Some(addr.into()),
        }
    }
    pub fn label(&self) -> String {
        match self.transport {
            TransportKind::Ws => self.url.clone().unwrap_or_default(),
            TransportKind::Tcp => format!("tcp://{}", self.addr.clone().unwrap_or_default()),
        }
    }

    /// How it looks on the wire, for people: "WebSocket over TLS", "raw TCP".
    pub fn describe(&self) -> String {
        match self.transport {
            TransportKind::Ws if self.url.as_deref().is_some_and(|u| u.starts_with("wss://")) => {
                "WebSocket over TLS".into()
            }
            TransportKind::Ws => "WebSocket (plain HTTP)".into(),
            TransportKind::Tcp => "raw TCP".into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Hop {
    /// The hop's public key, hex (pinned).
    pub key: String,
    /// Value for the `x-veil-auth` header on `ws` endpoints; empty for none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub token: String,
    /// One-time invite code: sent on the first connection so the server enrols this
    /// device's key. Harmless afterwards (the server ignores a spent code).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enroll: Option<String>,
    /// For a hop that is not the last: the exit this hop uses to reach the next hop
    /// (use one that connects directly). The last hop's exit is the top-level `exit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<String>,
    pub endpoint: Vec<Endpoint>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientConfig {
    /// Local SOCKS5 listen address.
    pub listen: String,
    /// Entry first, exit last.
    pub hops: Vec<Hop>,
    /// Extra trusted CA certificates (PEM) for `wss://` endpoints with a private CA.
    pub ca_file: Option<String>,
    /// Which of the server's exits to use by default (its own default if `None`).
    /// Can be changed at any time without reconnecting.
    pub exit: Option<String>,
    /// Only use this protocol to reach the servers (`None`: try every endpoint
    /// and keep the fastest that works).
    pub transport: Option<TransportKind>,
    pub local: LocalMode,
}

#[derive(Serialize, Deserialize, Default)]
struct Raw {
    #[serde(default)]
    url: String,
    #[serde(default)]
    server_key: String,
    #[serde(default)]
    token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enroll: Option<String>,
    #[serde(default = "default_listen")]
    listen: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ca_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exit: Option<String>,
    /// Second endpoint of the simple form: the server's raw TCP `host:port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tcp: Option<String>,
    /// `auto` (default), `ws` or `tcp`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transport: Option<String>,
    #[serde(default, skip_serializing_if = "is_default")]
    local: LocalMode,
    #[serde(default, rename = "hop", skip_serializing_if = "Vec::is_empty")]
    hops: Vec<Hop>,
}

fn is_default<T: Default + PartialEq>(v: &T) -> bool {
    *v == T::default()
}

fn default_listen() -> String {
    "127.0.0.1:1080".into()
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            hops: vec![],
            ca_file: None,
            exit: None,
            transport: None,
            local: LocalMode::Direct,
        }
    }
}

/// `~/.config/veil` (or `%APPDATA%\veil`).
pub fn dir() -> PathBuf {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("APPDATA").map(PathBuf::from))
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("veil")
}

pub fn config_path() -> PathBuf {
    dir().join("client.toml")
}

/// The client's log file (what the UI's Activity tab shows, kept across runs).
pub fn log_path() -> PathBuf {
    dir().join("veil.log")
}

pub fn key_path() -> PathBuf {
    dir().join("client.key")
}

impl ClientConfig {
    /// A single-server config with one WebSocket endpoint.
    pub fn simple(url: &str, key: &str, token: &str, listen: &str) -> Self {
        Self {
            listen: listen.into(),
            hops: vec![Hop {
                key: key.into(),
                token: token.into(),
                enroll: None,
                exit: None,
                endpoint: vec![Endpoint::ws(url)],
            }],
            ca_file: None,
            exit: None,
            transport: None,
            local: LocalMode::Direct,
        }
    }

    /// True if this is expressible in the simple flat form (what the TUI edits):
    /// one server, a WebSocket URL and optionally a raw TCP address.
    pub fn is_simple(&self) -> bool {
        matches!(self.hops.as_slice(), [h] if match h.endpoint.as_slice() {
            [e] => e.transport == TransportKind::Ws,
            [e, t] => e.transport == TransportKind::Ws && t.transport == TransportKind::Tcp,
            _ => false,
        })
    }

    /// Protocols the first server can be reached with, in config order.
    pub fn transports(&self) -> Vec<TransportKind> {
        let mut v = Vec::new();
        for e in self
            .hops
            .first()
            .map(|h| h.endpoint.as_slice())
            .unwrap_or(&[])
        {
            if !v.contains(&e.transport) {
                v.push(e.transport);
            }
        }
        v
    }

    /// Add endpoints the server says it has that this config does not know yet
    /// (single-server configs only). Returns true if anything was added.
    pub fn learn_endpoints(&mut self, offered: &[Endpoint]) -> bool {
        let [hop] = self.hops.as_mut_slice() else {
            return false;
        };
        let mut added = false;
        for e in offered {
            let known = hop.endpoint.iter().any(|k| k.transport == e.transport);
            let valid = match e.transport {
                TransportKind::Ws => false, // the URL in use is the one that works
                TransportKind::Tcp => e.addr.as_deref().is_some_and(|a| a.contains(':')),
            };
            if !known && valid {
                hop.endpoint.push(e.clone());
                added = true;
            }
        }
        added
    }

    /// The first hop's first WebSocket URL, key and token (for display/editing).
    pub fn primary(&self) -> (String, String, String) {
        match self.hops.first() {
            Some(h) => (
                h.endpoint.first().map(Endpoint::label).unwrap_or_default(),
                h.key.clone(),
                h.token.clone(),
            ),
            None => Default::default(),
        }
    }

    pub fn from_toml(s: &str) -> Result<Self, BoxError> {
        let raw: Raw = toml::from_str(s)?;
        let hops = if !raw.hops.is_empty() {
            raw.hops
        } else if !raw.url.is_empty() || !raw.server_key.is_empty() {
            let mut endpoint = vec![Endpoint::ws(&raw.url)];
            if let Some(t) = raw.tcp.as_deref().filter(|t| !t.is_empty()) {
                endpoint.push(Endpoint::tcp(t));
            }
            vec![Hop {
                key: raw.server_key,
                token: raw.token,
                enroll: raw.enroll,
                exit: None,
                endpoint,
            }]
        } else {
            vec![]
        };
        let transport = match raw.transport.as_deref().unwrap_or("auto") {
            "auto" | "" => None,
            "ws" | "websocket" => Some(TransportKind::Ws),
            "tcp" => Some(TransportKind::Tcp),
            other => {
                return Err(format!("transport must be auto, ws or tcp (not {other:?})").into())
            }
        };
        Ok(Self {
            listen: raw.listen,
            hops,
            ca_file: raw.ca_file,
            exit: raw.exit,
            transport,
            local: raw.local,
        })
    }

    pub fn to_toml(&self) -> Result<String, BoxError> {
        let transport = self.transport.map(|t| match t {
            TransportKind::Ws => "ws".to_string(),
            TransportKind::Tcp => "tcp".to_string(),
        });
        let raw = if self.is_simple() {
            let h = &self.hops[0];
            Raw {
                url: h.endpoint[0].url.clone().unwrap_or_default(),
                tcp: h.endpoint.get(1).and_then(|e| e.addr.clone()),
                server_key: h.key.clone(),
                token: h.token.clone(),
                enroll: h.enroll.clone(),
                listen: self.listen.clone(),
                ca_file: self.ca_file.clone(),
                exit: self.exit.clone(),
                transport,
                local: self.local,
                hops: vec![],
            }
        } else {
            Raw {
                listen: self.listen.clone(),
                ca_file: self.ca_file.clone(),
                exit: self.exit.clone(),
                transport,
                local: self.local,
                hops: self.hops.clone(),
                ..Default::default()
            }
        };
        Ok(toml::to_string_pretty(&raw)?)
    }

    pub fn load(path: &std::path::Path) -> Result<Option<Self>, BoxError> {
        match std::fs::read_to_string(path) {
            Ok(s) => Ok(Some(Self::from_toml(&s)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, path: &std::path::Path) -> Result<(), BoxError> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(path, self.to_toml()?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            // holds the token
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.hops.is_empty() {
            return Err("no server configured".into());
        }
        for (i, h) in self.hops.iter().enumerate() {
            let n = i + 1;
            veil_proto::key_from_hex(&h.key)
                .map_err(|_| format!("hop {n}: key must be 64 hex characters"))?;
            if h.endpoint.is_empty() {
                return Err(format!("hop {n}: no endpoint"));
            }
            for e in &h.endpoint {
                match e.transport {
                    TransportKind::Ws => {
                        let u = e.url.as_deref().unwrap_or("");
                        if !(u.starts_with("ws://") || u.starts_with("wss://")) {
                            return Err(format!("hop {n}: url must start with ws:// or wss://"));
                        }
                    }
                    TransportKind::Tcp => {
                        let ok = e
                            .addr
                            .as_deref()
                            .and_then(|a| a.rsplit_once(':'))
                            .is_some_and(|(_, p)| p.parse::<u16>().is_ok());
                        if !ok {
                            return Err(format!("hop {n}: tcp addr must look like host:port"));
                        }
                    }
                }
            }
        }
        self.listen
            .parse::<std::net::SocketAddr>()
            .map_err(|_| "listen must look like 127.0.0.1:1080".to_string())?;
        Ok(())
    }
}

// ---- invite links ----------------------------------------------------------

/// What `veil server invite` prints and `veil add` / the UI accept: everything a new
/// device needs to connect and enrol itself, as one copy-pasteable string.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Invite {
    /// Human name of the server (shown, not used for connecting).
    #[serde(default)]
    pub name: String,
    pub url: String,
    pub key: String,
    #[serde(default)]
    pub token: String,
    /// One-time enrolment code.
    pub enroll: String,
    /// Exit to start with (the server's default if absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<String>,
    /// The server's raw TCP `host:port`, if it offers one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp: Option<String>,
}

const INVITE_PREFIX: &str = "veil1:";

impl Invite {
    pub fn encode(&self) -> String {
        use base64::Engine;
        let json = serde_json::to_vec(self).expect("invite serialises");
        format!(
            "{INVITE_PREFIX}{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(json)
        )
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        use base64::Engine;
        let s: String = s.split_whitespace().collect(); // tolerate wrapped/pasted-with-spaces links
        let body = s
            .strip_prefix(INVITE_PREFIX)
            .ok_or("not a veil invite (should start with veil1:)")?;
        let json = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| "the invite is damaged (bad encoding); copy the whole line")?;
        let inv: Invite =
            serde_json::from_slice(&json).map_err(|_| "the invite is damaged (bad contents)")?;
        veil_proto::key_from_hex(&inv.key).map_err(|_| "the invite has an invalid server key")?;
        if !(inv.url.starts_with("ws://") || inv.url.starts_with("wss://")) {
            return Err("the invite has an invalid url".into());
        }
        Ok(inv)
    }

    /// The client configuration this invite sets up.
    pub fn into_config(self) -> ClientConfig {
        let mut endpoint = vec![Endpoint::ws(&self.url)];
        if let Some(t) = self.tcp.as_deref().filter(|t| t.contains(':')) {
            endpoint.push(Endpoint::tcp(t));
        }
        ClientConfig {
            listen: default_listen(),
            hops: vec![Hop {
                key: self.key,
                token: self.token,
                enroll: Some(self.enroll),
                exit: None,
                endpoint,
            }],
            ca_file: None,
            exit: self.exit,
            transport: None,
            local: LocalMode::Direct,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn simple_form_round_trips() {
        let c = ClientConfig::simple(
            "wss://x.example/",
            &"ab".repeat(32),
            "tok",
            "127.0.0.1:1080",
        );
        let back = ClientConfig::from_toml(&c.to_toml().unwrap()).unwrap();
        assert_eq!(c, back);
        assert!(back.is_simple());
        assert!(back.validate().is_ok());
    }

    #[test]
    fn multi_hop_form_parses() {
        let k = "cd".repeat(32);
        let t = format!(
            "listen = \"127.0.0.1:1081\"\n[[hop]]\nkey = \"{k}\"\n[[hop.endpoint]]\ntransport = \"ws\"\nurl = \"wss://a.example/\"\n[[hop.endpoint]]\ntransport = \"tcp\"\naddr = \"1.2.3.4:8443\"\n[[hop]]\nkey = \"{k}\"\n[[hop.endpoint]]\ntransport = \"tcp\"\naddr = \"10.0.0.2:8443\"\n"
        );
        let c = ClientConfig::from_toml(&t).unwrap();
        assert_eq!(c.hops.len(), 2);
        assert_eq!(c.hops[0].endpoint.len(), 2);
        assert!(!c.is_simple());
        assert!(c.validate().is_ok());
        assert_eq!(ClientConfig::from_toml(&c.to_toml().unwrap()).unwrap(), c);
    }

    #[test]
    fn invites_round_trip_and_reject_damage() {
        let inv = Invite {
            name: "vpn.rossi.nz".into(),
            url: "wss://vpn.rossi.nz/".into(),
            key: "ab".repeat(32),
            token: "tok".into(),
            enroll: "deadbeef".into(),
            exit: Some("rossi".into()),
            tcp: None,
        };
        let s = inv.encode();
        assert!(s.starts_with("veil1:") && !s.contains(' '));
        assert_eq!(Invite::parse(&s).unwrap(), inv);
        // pasted across lines with stray whitespace
        let wrapped = format!("  {}\n{}  ", &s[..20], &s[20..]);
        assert_eq!(Invite::parse(&wrapped).unwrap(), inv);
        assert!(Invite::parse("hello").is_err());
        assert!(Invite::parse("veil1:!!!").is_err());
        assert!(Invite::parse(&s[..s.len() - 6]).is_err());
        let cfg = inv.into_config();
        assert!(cfg.validate().is_ok() && cfg.exit.as_deref() == Some("rossi"));
        assert_eq!(cfg.hops[0].enroll.as_deref(), Some("deadbeef"));
        // and survives the flat toml form
        assert_eq!(
            ClientConfig::from_toml(&cfg.to_toml().unwrap()).unwrap(),
            cfg
        );
    }

    #[test]
    fn simple_form_keeps_tcp_and_preferences() {
        let mut c =
            ClientConfig::simple("wss://x.example/", &"ab".repeat(32), "", "127.0.0.1:1080");
        assert!(c.learn_endpoints(&[
            Endpoint::ws("wss://other/"),
            Endpoint::tcp("x.example:8443")
        ]));
        assert!(!c.learn_endpoints(&[Endpoint::tcp("x.example:8443")]));
        assert_eq!(c.transports(), vec![TransportKind::Ws, TransportKind::Tcp]);
        c.transport = Some(TransportKind::Tcp);
        c.local = LocalMode::Tunnel;
        assert!(c.is_simple());
        let text = c.to_toml().unwrap();
        assert!(text.contains("tcp = \"x.example:8443\"") && text.contains("transport = \"tcp\""));
        assert_eq!(ClientConfig::from_toml(&text).unwrap(), c);
        assert!(ClientConfig::from_toml("transport = \"quic\"").is_err());
    }

    #[test]
    fn rejects_bad_input() {
        assert!(ClientConfig::default().validate().is_err());
        let mut c = ClientConfig::simple("http://x/", &"ab".repeat(32), "", "127.0.0.1:1080");
        assert!(c.validate().is_err());
        c.hops[0].endpoint = vec![Endpoint::tcp("nohost")];
        assert!(c.validate().is_err());
    }
}

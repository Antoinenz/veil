//! Exits: where a server's outbound connections actually leave from.
//!
//! One server (one domain) can offer several exits, and each connection a client
//! opens says which one it wants, so switching exit is instant and needs no new
//! connection:
//!
//! - `direct`: this machine connects to the destination itself. Name it for what
//!   it is: on a home server it is the home internet connection, and with
//!   `allow_lan = true` it also reaches the home LAN.
//! - `socks`: through an existing SOCKS5 proxy.
//! - `ssh`: through a **web host that cannot run veil** (`ssh -D`); sites see the
//!   web host's address.
//! - `veil`: through **another veil server** (a VPS, a friend's box). This server
//!   becomes a client of that one and keeps the session up.
//!
//! Every exit has a [`Policy`] that stops clients using it to reach the exit
//! machine's own services: loopback and link-local addresses (cloud metadata) are
//! always refused, and private LAN ranges are refused unless `allow_lan` is set.

use crate::{
    client,
    config::{ClientConfig, Endpoint, Hop},
    mux::{Mux, OpenError, Target},
    socks,
    transport::BoxedStream,
};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{net::TcpStream, process::Command, sync::watch, task::JoinHandle};
use veil_proto::Keypair;

const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const READY_WAIT: Duration = Duration::from_secs(10);

// ---- policy ----------------------------------------------------------------

/// What an exit may be used to reach.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// Allow private LAN addresses (10/8, 172.16/12, 192.168/16, CGNAT, IPv6 ULA).
    pub allow_lan: bool,
    /// Allow loopback (the exit machine's own services). Dangerous; off by default.
    pub allow_loopback: bool,
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

impl Policy {
    pub fn permissive() -> Self {
        Self {
            allow_lan: true,
            allow_loopback: true,
        }
    }

    pub fn allows_ip(&self, ip: IpAddr) -> bool {
        let ip = unmap(ip);
        if ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        if ip.is_loopback() {
            return self.allow_loopback;
        }
        let (link_local, private) = match ip {
            IpAddr::V4(v4) => {
                let o = v4.octets();
                (
                    v4.is_link_local() || v4.is_broadcast(),
                    v4.is_private() || (o[0] == 100 && (o[1] & 0xc0) == 64), // 100.64/10
                )
            }
            IpAddr::V6(v6) => {
                let s = v6.segments();
                ((s[0] & 0xffc0) == 0xfe80, (s[0] & 0xfe00) == 0xfc00)
            }
        };
        if link_local {
            return false; // includes the cloud metadata address 169.254.169.254
        }
        !private || self.allow_lan
    }

    /// Checks what can be checked before dialling: literal IPs and `localhost`.
    pub fn allows_target(&self, t: &Target) -> bool {
        match t {
            Target::Ip(ip, _) => self.allows_ip(*ip),
            Target::Domain(d, _) => {
                let d = d.trim_end_matches('.').to_ascii_lowercase();
                self.allow_loopback || !(d == "localhost" || d.ends_with(".localhost"))
            }
        }
    }
}

// ---- configuration ---------------------------------------------------------

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum ExitSpec {
    Direct,
    Socks {
        /// `host:port` of the SOCKS5 proxy.
        addr: String,
    },
    Ssh {
        /// `user@host`.
        destination: String,
        #[serde(default)]
        port: Option<u16>,
        /// Private key file; the ssh agent / default keys are used if absent.
        #[serde(default)]
        identity: Option<String>,
        /// The ssh program (default `ssh`).
        #[serde(default)]
        command: Option<String>,
    },
    /// Another veil server. This server's own key is used as the client identity,
    /// so add its public key to the other server's authorized list (or use `enroll`).
    Veil {
        url: String,
        /// The other server's public key (hex).
        key: String,
        #[serde(default)]
        token: String,
        /// One-time invite code from `veil server invite` on the other server.
        #[serde(default)]
        enroll: Option<String>,
        /// Which of *its* exits to use (its default if absent).
        #[serde(default)]
        exit: Option<String>,
        #[serde(default)]
        ca_file: Option<String>,
    },
}

/// One `[exit.NAME]` table.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct ExitConfig {
    #[serde(flatten)]
    pub spec: ExitSpec,
    /// Let clients reach private LAN addresses through this exit (a "home LAN" exit).
    #[serde(default)]
    pub allow_lan: bool,
    /// Let clients reach the exit machine's own loopback services. Dangerous.
    #[serde(default)]
    pub allow_loopback: bool,
    /// One line shown to people choosing an exit ("rossi.nz web host"). A
    /// description is made up from the kind if absent.
    #[serde(default)]
    pub about: Option<String>,
}

// ---- exits -----------------------------------------------------------------

enum Kind {
    Direct,
    Socks(String),
    Ssh(SshExit),
    Veil(VeilExit),
}

pub struct Exit {
    kind: Kind,
    pub policy: Policy,
    /// Shown to clients (see [`ExitConfig::about`]).
    pub about: String,
}

/// A short description of an exit for people, from its kind.
fn describe(spec: &ExitSpec, allow_lan: bool) -> String {
    let host = |s: &str| {
        let s = s.rsplit('@').next().unwrap_or(s);
        let s = s.split("://").last().unwrap_or(s);
        s.split(['/', ':']).next().unwrap_or(s).to_owned()
    };
    match spec {
        ExitSpec::Direct if allow_lan => "the server's own connection, LAN reachable".into(),
        ExitSpec::Direct => "the server's own internet connection".into(),
        ExitSpec::Socks { .. } => "through a SOCKS proxy".into(),
        ExitSpec::Ssh { destination, .. } => format!("through SSH to {}", host(destination)),
        ExitSpec::Veil { url, .. } => format!("through another veil server, {}", host(url)),
    }
}

fn denied() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "destination not allowed by this exit",
    )
}

impl Exit {
    /// Connect from this machine, with no restrictions (tests and trusted setups).
    pub fn direct_permissive() -> Self {
        Self {
            kind: Kind::Direct,
            policy: Policy::permissive(),
            about: "direct".into(),
        }
    }

    /// Through a SOCKS5 proxy, with no restrictions.
    pub fn socks(addr: impl Into<String>) -> Self {
        Self {
            kind: Kind::Socks(addr.into()),
            policy: Policy::permissive(),
            about: "through a SOCKS proxy".into(),
        }
    }

    /// Needs the tokio runtime (ssh and veil exits spawn supervisors).
    pub fn from_config(cfg: &ExitConfig, keypair: &Keypair) -> Result<Self, String> {
        let policy = Policy {
            allow_lan: cfg.allow_lan,
            allow_loopback: cfg.allow_loopback,
        };
        let kind = match &cfg.spec {
            ExitSpec::Direct => Kind::Direct,
            ExitSpec::Socks { addr } => Kind::Socks(addr.clone()),
            ExitSpec::Ssh {
                destination,
                port,
                identity,
                command,
            } => Kind::Ssh(SshExit::spawn(
                destination.clone(),
                *port,
                identity.clone(),
                command.clone(),
            )),
            ExitSpec::Veil {
                url,
                key,
                token,
                enroll,
                exit,
                ca_file,
            } => {
                let route = ClientConfig {
                    listen: "127.0.0.1:0".into(),
                    hops: vec![Hop {
                        key: key.clone(),
                        token: token.clone(),
                        enroll: enroll.clone(),
                        exit: None,
                        endpoint: vec![Endpoint::ws(url)],
                    }],
                    ca_file: ca_file.clone(),
                    exit: None,
                    transport: None,
                    local: Default::default(),
                };
                route.validate()?;
                Kind::Veil(VeilExit::spawn(route, keypair.clone(), exit.clone()))
            }
        };
        let about = cfg
            .about
            .clone()
            .unwrap_or_else(|| describe(&cfg.spec, cfg.allow_lan));
        Ok(Self {
            kind,
            policy,
            about,
        })
    }

    pub async fn dial(&self, target: &Target) -> std::io::Result<BoxedStream> {
        if !self.policy.allows_target(target) {
            return Err(denied());
        }
        let fut = async {
            match &self.kind {
                Kind::Direct => self.dial_direct(target).await,
                Kind::Socks(addr) => boxed(socks::connect_via(addr, target).await?),
                Kind::Ssh(ssh) => {
                    let addr = ssh.wait_ready().await?;
                    boxed(socks::connect_via(&addr, target).await?)
                }
                Kind::Veil(v) => v.dial(target).await,
            }
        };
        tokio::time::timeout(DIAL_TIMEOUT, fut)
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
    }

    /// Resolve here and connect to the first allowed address, so a name that
    /// points at a LAN or loopback address cannot get around the policy.
    async fn dial_direct(&self, target: &Target) -> std::io::Result<BoxedStream> {
        let addrs: Vec<SocketAddr> = match target {
            Target::Ip(ip, p) => vec![SocketAddr::new(*ip, *p)],
            Target::Domain(d, p) => tokio::net::lookup_host((d.as_str(), *p)).await?.collect(),
        };
        let allowed: Vec<SocketAddr> = addrs
            .into_iter()
            .filter(|a| self.policy.allows_ip(a.ip()))
            .collect();
        if allowed.is_empty() {
            return Err(denied());
        }
        let mut last = None;
        for a in allowed {
            match TcpStream::connect(a).await {
                Ok(s) => return boxed(s),
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound)))
    }
}

fn boxed(s: TcpStream) -> std::io::Result<BoxedStream> {
    s.set_nodelay(true)?;
    Ok(Box::new(s))
}

/// The set of exits a server offers, in a stable order (the default first).
#[derive(Clone)]
pub struct Exits {
    list: Vec<(String, Arc<Exit>)>,
}

impl Exits {
    /// One unrestricted direct exit named `direct` (tests, trusted setups).
    pub fn direct() -> Self {
        Self::only(Exit::direct_permissive())
    }

    /// A single exit, named `default`, for everyone.
    pub fn only(exit: Exit) -> Self {
        Self {
            list: vec![("default".into(), Arc::new(exit))],
        }
    }

    /// Build from `[exit.*]` tables. With none configured there is one safe
    /// direct exit named `direct`. `default` names the exit clients get when they
    /// do not ask for one.
    pub fn build(
        specs: &BTreeMap<String, ExitConfig>,
        default: Option<&str>,
        keypair: &Keypair,
    ) -> Result<Self, String> {
        let mut list: Vec<(String, Arc<Exit>)> = Vec::new();
        if specs.is_empty() {
            list.push((
                "direct".into(),
                Arc::new(Exit {
                    kind: Kind::Direct,
                    policy: Policy::default(),
                    about: "the server's own internet connection".into(),
                }),
            ));
        }
        for (name, cfg) in specs {
            if name.is_empty()
                || name.len() > 64
                || name.contains(|c: char| c.is_whitespace() || c == ',' || c == '=')
            {
                return Err(format!(
                    "exit name {name:?} must be 1 to 64 characters without spaces, commas or '='"
                ));
            }
            list.push((
                name.clone(),
                Arc::new(Exit::from_config(cfg, keypair).map_err(|e| format!("exit {name}: {e}"))?),
            ));
        }
        if let Some(d) = default {
            let i = list
                .iter()
                .position(|(n, _)| n == d)
                .ok_or_else(|| format!("default_exit {d:?} is not defined"))?;
            let item = list.remove(i);
            list.insert(0, item);
        }
        Ok(Self { list })
    }

    pub fn names(&self) -> Vec<String> {
        self.list.iter().map(|(n, _)| n.clone()).collect()
    }

    pub fn has(&self, name: &str) -> bool {
        self.list.iter().any(|(n, _)| n == name)
    }

    /// The exits a client may use, default first: all of them, or only those in `allowed`
    /// (in the order listed). Unknown names in `allowed` are dropped.
    pub fn names_for(&self, allowed: Option<&[String]>) -> Vec<String> {
        match allowed {
            None => self.names(),
            Some(list) => list.iter().filter(|n| self.has(n)).cloned().collect(),
        }
    }

    /// Descriptions of the named exits, in order, for the client's exit picker.
    pub fn info_for(&self, names: &[String]) -> Vec<crate::mux::ExitInfo> {
        names
            .iter()
            .filter_map(|n| {
                let e = self.get(n)?;
                Some(crate::mux::ExitInfo {
                    name: n.clone(),
                    about: e.about.clone(),
                    lan: e.policy.allow_lan,
                })
            })
            .collect()
    }

    pub fn get(&self, name: &str) -> Option<Arc<Exit>> {
        self.list
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, e)| e.clone())
    }
}

// ---- veil exit -------------------------------------------------------------

/// A supervised session to another veil server.
pub struct VeilExit {
    mux: watch::Receiver<Option<Mux>>,
    remote_exit: Option<String>,
    task: JoinHandle<()>,
}

impl Drop for VeilExit {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl VeilExit {
    fn spawn(route: ClientConfig, keypair: Keypair, remote_exit: Option<String>) -> Self {
        let (mux, task) = client::keep_route(route, keypair);
        Self {
            mux,
            remote_exit,
            task,
        }
    }

    async fn dial(&self, target: &Target) -> std::io::Result<BoxedStream> {
        let mut rx = self.mux.clone();
        let mux = tokio::time::timeout(READY_WAIT, rx.wait_for(|m| m.is_some()))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::NetworkUnreachable, "veil exit is down")
            })?
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?
            .clone()
            .expect("checked by wait_for");
        let stream = mux
            .open(target, self.remote_exit.as_deref())
            .await
            .map_err(|e| {
                use std::io::ErrorKind::*;
                let kind = match e.kind {
                    OpenError::Refused => ConnectionRefused,
                    OpenError::Timeout => TimedOut,
                    OpenError::Unreachable => HostUnreachable,
                    OpenError::Forbidden => PermissionDenied,
                    _ => Other,
                };
                std::io::Error::new(kind, e.to_string())
            })?;
        Ok(Box::new(stream))
    }
}

// ---- ssh exit --------------------------------------------------------------

/// A supervised `ssh -D` tunnel.
pub struct SshExit {
    ready: watch::Receiver<Option<String>>,
    task: JoinHandle<()>,
}

impl Drop for SshExit {
    fn drop(&mut self) {
        self.task.abort(); // the child is kill_on_drop
    }
}

/// The ssh arguments for a dynamic-forward tunnel on `local_port`.
pub fn ssh_args(
    destination: &str,
    port: Option<u16>,
    identity: Option<&str>,
    local_port: u16,
) -> Vec<String> {
    let mut a: Vec<String> = [
        "-N",
        "-T",
        "-o",
        "BatchMode=yes",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=3",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "StrictHostKeyChecking=accept-new",
    ]
    .map(String::from)
    .to_vec();
    if let Some(p) = port {
        a.extend(["-p".into(), p.to_string()]);
    }
    if let Some(i) = identity {
        a.extend([
            "-i".into(),
            i.into(),
            "-o".into(),
            "IdentitiesOnly=yes".into(),
        ]);
    }
    a.extend([
        "-D".into(),
        format!("127.0.0.1:{local_port}"),
        destination.into(),
    ]);
    a
}

impl SshExit {
    pub fn spawn(
        destination: String,
        port: Option<u16>,
        identity: Option<String>,
        command: Option<String>,
    ) -> Self {
        let (tx, rx) = watch::channel(None);
        let task = tokio::spawn(async move {
            let program = command.unwrap_or_else(|| "ssh".into());
            let mut delay = Duration::from_secs(1);
            loop {
                // Pick a free loopback port for ssh to listen on.
                let Ok(l) = std::net::TcpListener::bind("127.0.0.1:0") else {
                    tokio::time::sleep(delay).await;
                    continue;
                };
                let local = l.local_addr().map(|a| a.port()).unwrap_or(0);
                drop(l);
                let args = ssh_args(&destination, port, identity.as_deref(), local);
                eprintln!("exit {destination}: starting ssh tunnel on 127.0.0.1:{local}");
                let child = Command::new(&program)
                    .args(&args)
                    .stdin(std::process::Stdio::null())
                    .kill_on_drop(true)
                    .spawn();
                let mut child = match child {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("exit {destination}: cannot run {program}: {e}");
                        tokio::time::sleep(delay).await;
                        delay = (delay * 2).min(Duration::from_secs(30));
                        continue;
                    }
                };
                let started = std::time::Instant::now();
                // Ready once ssh is accepting on the forwarded port.
                let addr = format!("127.0.0.1:{local}");
                let wait = async {
                    loop {
                        if TcpStream::connect(&addr).await.is_ok() {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                };
                tokio::select! {
                    _ = wait => {
                        let _ = tx.send(Some(addr));
                        eprintln!("exit {destination}: tunnel up");
                        let _ = child.wait().await;
                    }
                    _ = child.wait() => {}
                }
                let _ = tx.send(None);
                if started.elapsed() > Duration::from_secs(60) {
                    delay = Duration::from_secs(1);
                }
                eprintln!(
                    "exit {destination}: ssh tunnel down; restarting in {}s",
                    delay.as_secs()
                );
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(30));
            }
        });
        Self { ready: rx, task }
    }

    async fn wait_ready(&self) -> std::io::Result<String> {
        let mut rx = self.ready.clone();
        let v = tokio::time::timeout(READY_WAIT, rx.wait_for(|v| v.is_some()))
            .await
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::NetworkUnreachable, "ssh exit is down")
            })?
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::BrokenPipe))?;
        Ok(v.clone().unwrap())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_args_forward_dynamically() {
        let a = ssh_args("me@host", Some(2222), Some("/k"), 5555);
        let s = a.join(" ");
        assert!(s.contains("-D 127.0.0.1:5555 me@host"));
        assert!(s.contains("-p 2222"));
        assert!(s.contains("-i /k"));
        assert!(s.contains("ExitOnForwardFailure=yes"));
        assert!(a.iter().any(|x| x == "-N"));
    }

    #[test]
    fn exit_tables_parse_with_policy_flags() {
        let specs: BTreeMap<String, ExitConfig> = toml::from_str(
            "[home]\nkind = \"direct\"\nallow_lan = true\n[web]\nkind = \"ssh\"\ndestination = \"u@h\"\n[a]\nkind = \"socks\"\naddr = \"1.2.3.4:1080\"\n[vps]\nkind = \"veil\"\nurl = \"wss://v.example/\"\nkey = \"ab\"\nexit = \"internet\"\n",
        )
        .unwrap();
        assert_eq!(specs["home"].spec, ExitSpec::Direct);
        assert!(specs["home"].allow_lan && !specs["home"].allow_loopback);
        assert!(matches!(specs["web"].spec, ExitSpec::Ssh { .. }));
        assert!(!specs["web"].allow_lan);
        assert_eq!(
            specs["a"].spec,
            ExitSpec::Socks {
                addr: "1.2.3.4:1080".into()
            }
        );
        assert!(
            matches!(&specs["vps"].spec, ExitSpec::Veil { exit: Some(e), .. } if e == "internet")
        );
    }

    #[test]
    fn policy_blocks_the_exit_machines_own_network_by_default() {
        let p = Policy::default();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for blocked in [
            "127.0.0.1",
            "::1",
            "0.0.0.0",
            "10.1.2.3",
            "172.16.0.9",
            "192.168.1.114",
            "100.64.1.1",
            "169.254.169.254",
            "fe80::1",
            "fd00::5",
            "224.0.0.1",
            "::ffff:192.168.1.1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!p.allows_ip(ip(blocked)), "{blocked} should be blocked");
        }
        for ok in [
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700::1111",
            "172.32.0.1",
            "100.128.0.1",
        ] {
            assert!(p.allows_ip(ip(ok)), "{ok} should be allowed");
        }
        let lan = Policy {
            allow_lan: true,
            allow_loopback: false,
        };
        assert!(lan.allows_ip(ip("192.168.1.50")) && lan.allows_ip(ip("fd00::5")));
        assert!(!lan.allows_ip(ip("127.0.0.1")) && !lan.allows_ip(ip("169.254.169.254")));
        assert!(!p.allows_target(&Target::Domain("localhost".into(), 80)));
        assert!(!p.allows_target(&Target::Domain("x.localhost.".into(), 80)));
        assert!(p.allows_target(&Target::Domain("example.com".into(), 80)));
        assert!(Policy::permissive().allows_ip(ip("127.0.0.1")));
    }
}

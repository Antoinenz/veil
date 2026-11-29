//! Exits: where a server's outbound connections actually leave from.
//!
//! - `direct`: this machine connects to the destination itself.
//! - `socks`: through an existing SOCKS5 proxy.
//! - `ssh`: through a **web host that cannot run veil**. veil keeps one SSH
//!   connection (`ssh -D`) to it alive and sends traffic out through it, so
//!   sites see the web host's address. The key only needs port-forwarding rights.
//!
//! A server can define several named exits and pick one per enrolled client, so
//! a machine that can run veil can still do its own thing (direct exit for some
//! devices, the web host for others).

use crate::{mux::Target, socks};
use serde::Deserialize;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{net::TcpStream, process::Command, sync::watch, task::JoinHandle};

const DIAL_TIMEOUT: Duration = Duration::from_secs(15);
const SSH_READY_WAIT: Duration = Duration::from_secs(10);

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
}

pub enum Exit {
    Direct,
    Socks(String),
    Ssh(SshExit),
}

impl Exit {
    pub fn from_spec(spec: &ExitSpec) -> std::io::Result<Self> {
        Ok(match spec {
            ExitSpec::Direct => Exit::Direct,
            ExitSpec::Socks { addr } => Exit::Socks(addr.clone()),
            ExitSpec::Ssh {
                destination,
                port,
                identity,
                command,
            } => Exit::Ssh(SshExit::spawn(
                destination.clone(),
                *port,
                identity.clone(),
                command.clone(),
            )?),
        })
    }

    pub async fn dial(&self, target: &Target) -> std::io::Result<TcpStream> {
        let fut = async {
            match self {
                Exit::Direct => match target {
                    Target::Domain(d, p) => TcpStream::connect((d.as_str(), *p)).await,
                    Target::Ip(ip, p) => TcpStream::connect((*ip, *p)).await,
                },
                Exit::Socks(addr) => socks::connect_via(addr, target).await,
                Exit::Ssh(ssh) => {
                    let addr = ssh.wait_ready().await?;
                    socks::connect_via(&addr, target).await
                }
            }
        };
        tokio::time::timeout(DIAL_TIMEOUT, fut)
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?
    }
}

/// The set of exits a server offers.
#[derive(Clone)]
pub struct Exits {
    default: Arc<Exit>,
    named: HashMap<String, Arc<Exit>>,
}

impl Exits {
    pub fn direct() -> Self {
        Self {
            default: Arc::new(Exit::Direct),
            named: HashMap::new(),
        }
    }

    /// A single exit used for everyone.
    pub fn only(exit: Exit) -> Self {
        Self {
            default: Arc::new(exit),
            named: HashMap::new(),
        }
    }

    pub fn build(specs: &HashMap<String, ExitSpec>, default: Option<&str>) -> Result<Self, String> {
        let mut named = HashMap::new();
        for (name, spec) in specs {
            named.insert(
                name.clone(),
                Arc::new(Exit::from_spec(spec).map_err(|e| format!("exit {name}: {e}"))?),
            );
        }
        let default = match default {
            None | Some("direct") => Arc::new(Exit::Direct),
            Some(n) => named
                .get(n)
                .cloned()
                .ok_or_else(|| format!("default_exit {n:?} is not defined"))?,
        };
        Ok(Self { default, named })
    }

    /// The exit for a client that asked for `name` (or the default).
    pub fn pick(&self, name: Option<&str>) -> Arc<Exit> {
        match name {
            None => self.default.clone(),
            Some("direct") => Arc::new(Exit::Direct),
            Some(n) => self
                .named
                .get(n)
                .cloned()
                .unwrap_or_else(|| self.default.clone()),
        }
    }

    pub fn has(&self, name: &str) -> bool {
        name == "direct" || self.named.contains_key(name)
    }
}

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
    ) -> std::io::Result<Self> {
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
        Ok(Self { ready: rx, task })
    }

    async fn wait_ready(&self) -> std::io::Result<String> {
        let mut rx = self.ready.clone();
        let v = tokio::time::timeout(SSH_READY_WAIT, rx.wait_for(|v| v.is_some()))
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
    fn specs_parse_from_toml() {
        let specs: HashMap<String, ExitSpec> = toml::from_str(
            "[a]\nkind = \"socks\"\naddr = \"1.2.3.4:1080\"\n[b]\nkind = \"ssh\"\ndestination = \"u@h\"\n[c]\nkind = \"direct\"\n",
        )
        .unwrap();
        assert_eq!(
            specs["a"],
            ExitSpec::Socks {
                addr: "1.2.3.4:1080".into()
            }
        );
        assert!(matches!(specs["b"], ExitSpec::Ssh { .. }));
        assert_eq!(specs["c"], ExitSpec::Direct);
    }
}

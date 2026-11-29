//! Point the operating system's SOCKS proxy setting at veil's local proxy, so
//! every app that honours the system proxy uses the tunnel. macOS only for now.
//!
//! Only the services veil changed are touched, and `off` only switches the SOCKS
//! proxy state off (it does not restore a previous SOCKS host).

#[cfg(target_os = "macos")]
mod imp {
    use std::process::Command;

    fn networksetup(args: &[&str]) -> Result<String, String> {
        let out = Command::new("networksetup")
            .args(args)
            .output()
            .map_err(|e| format!("networksetup: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(format!(
                "networksetup {}: {}",
                args.join(" "),
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    }

    /// Network services that are enabled (those without a leading `*`).
    fn services() -> Result<Vec<String>, String> {
        let out = networksetup(&["-listallnetworkservices"])?;
        Ok(out
            .lines()
            .skip(1) // the "An asterisk (*) denotes..." header
            .filter(|l| !l.is_empty() && !l.starts_with('*'))
            .map(String::from)
            .collect())
    }

    pub fn set(on: bool, host: &str, port: u16) -> Result<Vec<String>, String> {
        let mut done = Vec::new();
        let mut errors = Vec::new();
        for svc in services()? {
            let res = if on {
                networksetup(&["-setsocksfirewallproxy", &svc, host, &port.to_string()])
                    .and_then(|_| networksetup(&["-setsocksfirewallproxystate", &svc, "on"]))
            } else {
                networksetup(&["-setsocksfirewallproxystate", &svc, "off"])
            };
            match res {
                Ok(_) => done.push(svc),
                Err(e) => errors.push(e),
            }
        }
        if done.is_empty() && !errors.is_empty() {
            return Err(errors.join("; "));
        }
        Ok(done)
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    pub fn set(_on: bool, _host: &str, _port: u16) -> Result<Vec<String>, String> {
        Err("the system proxy switch only works on macOS so far; point your apps at the SOCKS5 address instead".into())
    }
}

/// Turn the system SOCKS proxy on (pointing at `host:port`) or off. Returns the
/// network services that were changed.
pub fn set(on: bool, host: &str, port: u16) -> Result<Vec<String>, String> {
    imp::set(on, host, port)
}

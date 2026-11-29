//! Client configuration file (`client.toml`) and default paths.

use crate::BoxError;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientConfig {
    /// `ws://` or `wss://` URL of the veil server (or its Cloudflare hostname).
    pub url: String,
    /// Server public key, hex (pinned; get it from `veil server`'s startup line).
    pub server_key: String,
    /// Value for the `x-veil-auth` header; empty for none.
    #[serde(default)]
    pub token: String,
    /// Local SOCKS5 listen address.
    #[serde(default = "default_listen")]
    pub listen: String,
}

fn default_listen() -> String {
    "127.0.0.1:1080".into()
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            url: String::new(),
            server_key: String::new(),
            token: String::new(),
            listen: default_listen(),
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

pub fn key_path() -> PathBuf {
    dir().join("client.key")
}

impl ClientConfig {
    pub fn load(path: &std::path::Path) -> Result<Option<Self>, BoxError> {
        match std::fs::read_to_string(path) {
            Ok(s) => Ok(Some(toml::from_str(&s)?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save(&self, path: &std::path::Path) -> Result<(), BoxError> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(path, toml::to_string_pretty(self)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            // holds the token
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), String> {
        if !(self.url.starts_with("ws://") || self.url.starts_with("wss://")) {
            return Err("url must start with ws:// or wss://".into());
        }
        veil_proto::key_from_hex(&self.server_key)
            .map_err(|_| "server key must be 64 hex characters".to_string())?;
        self.listen
            .parse::<std::net::SocketAddr>()
            .map_err(|_| "listen must look like 127.0.0.1:1080".to_string())?;
        Ok(())
    }
}

//! veil: a lightweight, self-hostable VPN that hides in a WebSocket.
//!
//! The client runs a local SOCKS5 proxy; each connection becomes a stream in a
//! multiplexed, Noise-encrypted session carried over a WebSocket. The server
//! listens on plain HTTP/WS (loopback), because TLS is terminated upstream by
//! Cloudflare Tunnel (or a relay), and dials out for each stream.

pub mod client;
pub mod config;
pub mod keys;
pub mod link;
pub mod mux;
pub mod server;
pub mod socks;
#[cfg(feature = "tui")]
pub mod tui;

/// Header carrying the tunnel token on the upgrade request.
pub const AUTH_HEADER: &str = "x-veil-auth";

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

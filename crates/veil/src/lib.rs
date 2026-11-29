//! veil: a self-hostable VPN client and protocol that carries traffic over
//! whichever transport is fastest or available, one of which (WebSocket) is
//! built to look like ordinary web traffic.
//!
//! The client runs a local SOCKS5 proxy; each connection becomes a stream in a
//! multiplexed, Noise-encrypted session carried over a transport. Routes can
//! pass through several servers, and a server's exit can be a web host reached
//! over SSH. See `docs/development/architecture.md`.

pub mod admin;
pub mod client;
pub mod config;
pub mod exit;
pub mod keys;
pub mod link;
pub mod mux;
pub mod server;
pub mod socks;
pub mod sysproxy;
pub mod transport;
#[cfg(feature = "tui")]
pub mod tui;

/// Header carrying the tunnel token on the upgrade request.
pub const AUTH_HEADER: &str = "x-veil-auth";
/// Header carrying a one-time invite code on the first connection of a new device.
pub const ENROLL_HEADER: &str = "x-veil-enroll";

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

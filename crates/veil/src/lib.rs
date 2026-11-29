//! veil: a lightweight, self-hostable VPN that hides in a WebSocket.
//!
//! Spike stage: Noise-over-WebSocket with a token gate. The server listens on
//! plain HTTP/WS (loopback), because TLS is terminated upstream by Cloudflare
//! Tunnel (or a relay). A TUN device replaces the echo loop in the next step.

pub mod client;
pub mod keys;
pub mod server;

/// Header carrying the tunnel token on the upgrade request.
pub const AUTH_HEADER: &str = "x-veil-auth";

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

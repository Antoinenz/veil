# veil roadmap (Rust rewrite)

Decisions made so far, and what comes next. The Go implementation (`cmd/`, `internal/`)
stays in the tree as a reference until the Rust version surpasses it, then it is deleted.

## Goals

1. **Hard to block.** Not "impossible", but costly to block and easy to rotate. Carrier is
   WebSocket over TLS, indistinguishable from web traffic *including* TLS fingerprint and
   traffic shape.
2. **Trivial to host behind CGNAT.** The server is outbound-only. No port forwarding.
3. **Lightweight.** Small static binary, a few MB of RAM, runs on a Pi or a $1 VPS.
4. **Secure.** Vetted crypto only (Noise via `snow`), small auditable surface.

Out of scope for now: invite/sharing UX, mobile apps, GUI, the public paid network.

## Decisions

| Topic | Decision | Why |
|---|---|---|
| Language | **Rust** | Footprint (no runtime/GC), future mobile (iOS extension memory caps), author fluency. |
| Crypto | Noise `IK` via `snow` (X25519, ChaChaPoly, BLAKE2s) | Same foundation as WireGuard; nothing hand-rolled. Kept behind a small API so it is swappable. |
| Carrier | WebSocket first; QUIC/HTTP3 datagrams later | WS passes everywhere; QUIC avoids TCP-over-TCP meltdown. |
| Ingress | Pluggable: **Cloudflare Tunnel** (default), **relay**, direct, later hole-punching | CGNAT. Server listens on plain loopback WS; TLS is terminated upstream. |
| Client TLS | BoringSSL (`boring`/`wreq`) with a Chrome profile | rustls cannot mimic a browser ClientHello. Verified by a JA4 harness, not assumed. |

## Ingress modes

- **Cloudflare Tunnel** — `cloudflared` sidecar dials out; client connects to
  `wss://your.domain`. Real Cloudflare cert and IPs. TCP/WS only; needs a domain; needs
  WS keepalives (idle timeout ~100s); Cloudflare's terms are a gray area for VPN traffic.
- **Relay** — `veil-server` dials out to a tiny `veil-relay` on any cheap VPS; the relay
  splices ciphertext and cannot read it (end-to-end Noise). Supports any carrier.
- **Direct** — public IP or forwarded port.
- **Later** — NAT hole punching with relay fallback; native IPv6.

## Phases

0. **Spike (done)** — Noise IK over WebSocket, token gate + decoy, loopback ingress,
   tests, size/RSS measurements. See results below.
1. **Data path** — **SOCKS5 stream mux first (done)**: local SOCKS5 proxy, one stream per
   connection over the Noise session with credit-based flow control, keepalive, reconnect
   with backoff, optional upstream SOCKS5 on the server, ratatui client. Chosen over a TUN
   because it needs no root, avoids TCP-over-TCP, and matches the existing
   Tailscale + SOCKS setup it replaces. **TUN mode (whole-device VPN)** comes later:
   packet pump, MTU/MSS clamping, server NAT.
2. **Detectability harness** — pcap veil vs. real Chrome, compare JA4 / nDPI / Zeek,
   scripted active probes. This defines "stealth" as a measured number.
3. **Client TLS** — BoringSSL Chrome profile, SNI/ECH handling, real-domain requirement.
4. **Ingress** — Cloudflare Tunnel docs + compose file, then `veil-relay`.
5. **Shaping** — padding, connection rotation, multiple endpoints.
6. **QUIC/H3 carrier** where the network allows it.
7. **Hardening** — fuzzing, rekeying, replay window for datagram carriers, optional
   PQ hybrid, signed/reproducible releases, external review.
8. **Windows client** (Wintun), then optional mobile.

## Data path results (Linux x86_64, loopback, release build)

| | |
|---|---|
| Client + TUI binary | 2.3 MB (`--no-default-features` server build: 1.4 MB) |
| Idle RSS | server 5.4 MB, client 5.7 MB |
| Download through SOCKS5 + tunnel, 1 stream (`curl`) | ~250 MB/s (~2 Gbit/s), loopback and no TLS |

Loopback numbers: real links are bound by the network and Cloudflare, not by veil's CPU
cost. Not yet measured on a Pi, over `wss`, or through Cloudflare Tunnel.

## Spike results (this repo, Linux x86_64, loopback, no TLS/TUN yet)

| | Go (existing) | Rust spike |
|---|---|---|
| Release binary, stripped | 8.0 MB (full server) | 1.0 MB (`opt-level=3`), 0.87 MB (`opt-level=s`) |
| Idle RSS | not measured | 3.1 MB |
| RSS after 30k round trips | not measured | 3.7 MB |
| Sequential 1400 B ping-pong | not measured | ~340 Mbit/s (latency-bound, **not** a throughput benchmark) |

Caveats: the Rust spike has no TLS client, TUN or NAT yet, so it will grow; the Go figure
is the complete server. Treat the comparison as indicative, and re-measure on a Pi once
the data path exists.

# Roadmap

Rust only. The earlier Go implementation (M0 to M7: UDP/TCP/TLS/WSS transports, TUN full tunnel, invite enrolment, Windows Wintun, Fyne GUI) is archived at the git tag `go-archive` and is being reimplemented here.

## Done

- Noise IK session (`veil-proto`)
- Multiplexed streams with flow control, keepalive, reconnect
- Transports: WebSocket, raw TCP; endpoint racing with memory
- Multi-hop routes with per-hop end-to-end sessions
- Exits: direct, SOCKS5, SSH (`ssh -D`); per-client exits
- Server config file, multiple listeners, decoy page, token gate, hot-reloaded enrolment
- Terminal UI client
- CI builds for macOS, Linux (static), Windows

## Next, in order

1. **Detectability harness** (pcap of Chrome vs veil, JA3/JA4, nDPI/Zeek, active probes). See [stealth](stealth.md).
2. **Chrome TLS and HTTP profile** for the entry hop (BoringSSL).
3. **Cloudflare Tunnel** end to end: docs, compose file, measurements.
4. **Whole-device mode (TUN)**: Linux first, then macOS and Windows (Wintun); a user-space TCP/IP stack turns packets into streams; DNS handling; kill switch; split tunnelling.
5. **UDP**: datagram frames; SOCKS5 UDP ASSOCIATE; then a QUIC/HTTP3 carrier (Chrome QUIC fingerprint) and a UDP carrier, with the replay window they need.
6. **Traffic shaping**: padding, jitter, connection rotation, several parallel connections.
7. **Enrolment UX**: invite codes (the Go version had them), signed endpoint lists so clients learn new domains without manual edits.
8. **Native SSH exit** (pure Rust) so it works without an `ssh` binary; veil-to-veil exit chaining on the server side.
9. **Hardening**: fuzzing, rekeying, optional post-quantum hybrid, external review, signed reproducible releases.
10. **More UI**: GUI app, mobile. The terminal UI is the first UI.

## Measured so far (Linux x86_64, loopback, release build, no TLS)

| | |
|---|---|
| Client with UI | 2.3 MB; server-only build 1.4 MB |
| Idle RSS | server 5.4 MB, client 5.7 MB |
| One stream through the tunnel (`curl`) | about 250 MB/s |

Not measured: Raspberry Pi, `wss`, through Cloudflare Tunnel, multi-hop overhead.

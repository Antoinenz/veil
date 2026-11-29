# veil

**A VPN client and protocol that uses whichever transport is fastest or available, and can make its traffic look like ordinary Chrome web browsing.**

<!-- screenshot placeholder: terminal UI (docs/screenshots/tui.png), to be added -->

veil is built for networks that try to stop VPNs. Its most important transport is a **WebSocket over TLS** that is meant to be indistinguishable from a browser talking to a normal website, so there is nothing distinctive to block except your domain name, and domains are easy to change. On open networks it can pick a faster transport instead.

## What makes it different

- **Transport-agnostic.** One encrypted session protocol (Noise) carried over any transport: WebSocket today, raw TCP today, QUIC and UDP planned. The client races the options and keeps the fastest that works.
- **Looks like Chrome.** The WebSocket transport sends the same TLS ClientHello (JA4 identical) and WebSocket headers as Chrome 149, measured against a real Chrome with a test harness in this repo. Traffic shape is not hidden yet, and the claim is only as good as the measurement: see [stealth](docs/development/stealth.md) for exactly what is done and what is not.
- **Multi-hop.** Route through several servers before the exit. Each hop has its own end-to-end session, so a middle server only relays ciphertext and sees neither who you are talking to nor your traffic.
- **One domain, many exits.** A single server offers several ways out and you pick one per connection from the client: the server's own internet connection, its home LAN, a **web host that can't run veil** (just SSH, `ssh -D`), or **another veil server** (a VPS). Sites see the exit's address; the domain you connect to never changes. Devices can be limited to some exits.
- **Works behind CGNAT.** The server only makes outbound connections for you, so it can sit behind Cloudflare Tunnel with no port forwarding.
- **Small.** One static Rust binary (client with terminal UI about 2 MB, server-only about 1.4 MB), a few MB of RAM.

## Install

Download from the latest [CI run](https://github.com/Antoinenz/veil/actions/workflows/rust.yml) artifacts: the client with the terminal UI and the Chrome fingerprint (macOS Apple silicon, Linux x86_64 and arm64, Windows) and static server binaries (Linux). Or build it:

```sh
cargo build --release                                   # client with terminal UI (rustls: not browser-like)
cargo build --release --features chrome                 # + Chrome fingerprint (needs cmake and libclang)
cargo build --release --no-default-features --features tls   # server only
```

## Quick start

```sh
# on the server (once)
veil server init --domain vpn.example.com
veil server run
veil server invite --name my-laptop        # prints a one-line invite

# on a device
veil add 'veil1:...'
veil                                       # connect; `e` switches exit, `p` sets the system proxy (macOS)
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me
```

Full walkthroughs: [quick start](docs/guide/quickstart.md), [server](docs/guide/server.md), [client](docs/guide/client.md).

## Status

Early. Working: encrypted multiplexed tunnel, WebSocket (plain or TLS) and TCP transports with fallback, multi-hop routes, exits (direct, home LAN, SOCKS, SSH web host, another veil server) chosen per connection, one-line invites, live revocation, terminal UI, decoy page, Chrome 149 TLS and header fingerprint. Not yet: traffic shaping, QUIC/UDP, whole-device (TUN) mode, mobile. The protocol is unaudited. See the [roadmap](docs/development/roadmap.md).

## Docs

[docs/](docs/README.md): user guides and developer documentation.

## License

MIT, see [LICENSE](LICENSE).

# Quick start (Rust rewrite)

veil gives you a local **SOCKS5 proxy** whose connections travel over one encrypted
WebSocket to your server, which dials out on your behalf. Point a browser, `curl` or the
system proxy at it. No root, no TUN device, no Tailscale.

```
app ──SOCKS5──► veil client ══ Noise over WebSocket (wss) ══► veil server ──► internet
                                                                   └─(optional)─► upstream SOCKS5
```

## 1. Server

```sh
veil keygen --key-file /etc/veil/server.key        # prints the server public key
veil server --key-file /etc/veil/server.key \
            --listen 127.0.0.1:8080 \
            --token "$(openssl rand -hex 16)" \
            --authorized-file /etc/veil/authorized   # one client public key per line
```

- The server speaks plain WebSocket on loopback; put TLS in front (Cloudflare Tunnel, below).
- `--upstream-socks host:port` sends every connection through another SOCKS5 proxy instead
  of dialling directly. That is how the old "Mac → Tailscale → LXC → SSH → rossi.nz" chain
  maps onto veil: run the server next to the existing SSH-tunnel SOCKS port and point
  `--upstream-socks` at it.
- Clients that are not enrolled, or that send the wrong token, get an ordinary-looking web
  page (HTTP 200), not an error.

### Behind CGNAT: Cloudflare Tunnel

Add a public hostname in your `cloudflared` config pointing at `http://127.0.0.1:8080`
(or the LXC address). Clients then use `wss://veil.your-domain.example/`. WebSockets work
through the tunnel; veil sends a keepalive every 20 s, inside Cloudflare's idle limit.

## 2. Client (terminal UI)

```sh
veil          # same as `veil tui`
```

First run opens **Settings**: enter the server URL, the server's public key and the token,
press `w`. The screen also shows *your* public key: add it to the server's authorized file.
Then it connects and shows status, latency, live down/up graphs and a log.

| Key | Action |
|---|---|
| `c` / Enter | connect / disconnect |
| `s` | settings |
| `q`, Ctrl-C | quit |

Use it: `curl --socks5-hostname 127.0.0.1:1080 https://example.com`, or on macOS
*System Settings → Network → Details → Proxies → SOCKS proxy* `127.0.0.1:1080`.
Use `--socks5-hostname` (or "remote DNS") so names are resolved on the server side.

Config lives in `~/.config/veil/client.toml` (`%APPDATA%\veil` on Windows) next to
`client.key`; both are created with owner-only permissions. A headless client for services
is `veil client [--config F]`.

## Build

```sh
cargo build --release              # client with TUI
cargo build --release --no-default-features   # server only, smaller
```

Every push builds macOS (Apple silicon), Linux (x86_64, arm64) and Windows binaries as CI
artifacts. On the Pi, build on the Lenovo instead (see the repo owner's notes).

## Known limits

- `wss://` uses an ordinary rustls ClientHello, which is **not** browser-like yet.
  Stealth work is on the roadmap; do not rely on it for hostile networks.
- TCP only (SOCKS5 CONNECT). No UDP, and no whole-device VPN yet (planned TUN mode).
- The protocol is unaudited.

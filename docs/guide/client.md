# Client

## Terminal UI

`veil` (or `veil tui`) opens the interface. It has four tabs:

- **Overview**: the connection state, the route drawn end to end (this device → server(s) → exit → internet), a live down/up chart, session numbers (exit, latency, data, connections, proxy address) and recent activity.
- **Exits**: every exit the server offers this device. `●` marks the one in use; pick another with Enter. Each row shows the per-app proxy address for that exit.
- **Activity**: the full log, scrollable.
- **Settings**: paste an invite (or type the server details) and save. Pasting works directly in most terminals.

| Key | Action |
|---|---|
| `1`-`4`, `←` `→` | switch tab |
| `c` / Space | connect / disconnect |
| `e` | switch to the next exit (instant; the choice is remembered) |
| `p` | point the system SOCKS proxy at veil (macOS) and back |
| `s` | settings |
| `↑` `↓`, Enter | move and choose in lists and the settings form |
| Ctrl-S | save the settings and connect |
| `?` | all keys |
| `q`, Ctrl-C | quit |

Settings edits a single server (one WebSocket endpoint). Anything more elaborate (several endpoints, several hops) is configured in `client.toml`; the UI shows it and runs it.

`veil client [--config F]` runs the same engine without the UI, for services.

## Setting up: `veil add`

`veil add 'veil1:...'` (or paste the link into the first screen of the UI and press Enter) configures this device from a server's invite and enrols it on the first connect.

### System proxy (macOS)

`p` switches the SOCKS proxy of every enabled network service to veil's local address, so apps that follow the system proxy (Safari, Chrome, most others) use the tunnel with no per-app setup. Press `p` again, or quit, to switch it off. If veil is killed while it is on, run `veil sysproxy off`. macOS may ask for your password the first time. It only switches the SOCKS proxy on and off; it does not remember a SOCKS proxy you had configured before. Windows and Linux: point apps at the SOCKS5 address instead.

## Choosing the exit

A server can offer several exits (home internet, home LAN, a web host, another server). The UI shows the one in use; `e` switches to the next, or pick one on the Exits tab. It applies to new connections at once, with no reconnect, and is saved to `client.toml` (`exit = "webhost"`) for next time.

Any app can also choose per connection through the SOCKS username: `socks5h://webhost@127.0.0.1:1080`. The password is ignored. An exit the server does not offer this device is refused, never replaced by another.

## `client.toml`

Located at `~/.config/veil/client.toml` (`%APPDATA%\veil` on Windows), next to `client.key` (your private key). Both are created owner-only.

Simple form, one server:

```toml
url = "wss://veil.example.com/"
server_key = "<server public key, hex>"
token = "<shared token>"
exit = "internet"                # optional: starting exit
listen = "127.0.0.1:1080"        # optional
```

## Looking like Chrome

Builds with the `chrome` feature (all release artifacts) send a Chrome 149 ClientHello and WebSocket headers on the first hop's `wss://` connection (see [stealth](../development/stealth.md) for what is measured). Plain `cargo build` uses rustls and does not. `cargo build --release --features chrome` needs `cmake` and libclang (and `nasm` on Windows).

For a private CA, set `ca_file = "/path/ca.pem"` at the top of `client.toml`.

## Endpoints and transports

A server can be reached several ways. List them all; the client **races** them (a short stagger between starts), keeps the first that completes a veil handshake, and tries that one first next time. A blocked or slow transport quietly stops being preferred.

```toml
listen = "127.0.0.1:1080"

[[hop]]
key = "<server public key, hex>"
token = "<shared token>"

  [[hop.endpoint]]
  transport = "ws"                       # WebSocket; the stealth transport
  url = "wss://veil.example.com/"

  [[hop.endpoint]]
  transport = "ws"                       # a spare domain for when the first is blocked
  url = "wss://veil2.example.org/"

  [[hop.endpoint]]
  transport = "tcp"                      # raw TCP: fastest, but looks like nothing in particular
  addr = "203.0.113.5:8443"
```

| transport | use it when |
|---|---|
| `ws` | the network inspects traffic or you are behind a proxy; this is the one built to look like Chrome |
| `tcp` | the network does not interfere; lowest overhead |

Domain blocked? Add another endpoint with a different domain. Nothing else changes.

## Multi-hop routes

Several `[[hop]]` tables make a route: the first is the entry, the last is the exit. The client connects to hop 1, then reaches hop 2 *through* hop 1, and so on, with a separate end-to-end encrypted session for each hop.

```toml
[[hop]]                                   # entry
key = "<A public key>"
  [[hop.endpoint]]
  transport = "ws"
  url = "wss://a.example.com/"

[[hop]]                                   # exit
key = "<B public key>"
  [[hop.endpoint]]
  transport = "tcp"
  addr = "198.51.100.7:8443"              # as reachable FROM hop A
```

What each server learns: the entry sees your address and that you are talking to B, nothing about your traffic. The exit sees your traffic's destinations, not your address. Endpoints of hop 2 and later are dialled by the previous server, so they are addresses reachable *from there* (private addresses work). The previous server dials them through one of its exits: name it with `exit = "internet"` on the hop (an exit that connects directly), otherwise the server's default is used.

## Using the proxy

SOCKS5 at `127.0.0.1:1080`, TCP only. Use remote DNS (`--socks5-hostname`, "proxy DNS" in browsers).

# Architecture

## Goal

A VPN client and protocol that carries traffic over **whichever transport is fastest or available**, with a WebSocket transport that is as hard as possible to tell from Chrome browsing the web, routes through several servers, and an exit that can be a web host that cannot run veil.

## Layers

```
 application (browser, curl)          SOCKS5, one connection = one stream
 -----------------------------------------------------------------------
 mux            streams, credit-based flow control, keepalive     mux.rs
 session        Noise IK, ChaCha20-Poly1305, one message per frame veil-proto
 carrier        ordered, message-oriented pipe                    transport/
 transport      ws (WebSocket)   tcp (length-prefixed)   [quic, udp planned]
 -----------------------------------------------------------------------
 network        TLS (wss) / TCP / UDP
```

Everything above the carrier is transport-agnostic. A new transport only has to produce a `Carrier` (a `Sink` and a `Stream` of byte messages).

## Crates

| crate | contents |
|---|---|
| `veil-proto` | Noise handshake and session (`snow`); nothing else, so it stays small and reviewable |
| `veil` | everything else: transports, mux, server, client engine, exits, config, terminal UI (feature `tui`), the `veil` binary |

Modules in `veil`: `transport/` (carriers: WebSocket via tungstenite/rustls, TCP, and the Chrome-profile WebSocket via BoringSSL behind the `chrome` feature; endpoint racing), `mux`, `link` (session over a carrier plus a mux), `client` (supervisor, local SOCKS5, route building), `server` (listeners, decoy, per-client exits), `exit` (direct, SOCKS, ssh), `socks`, `config`, `keys`, `tui`.

## Why streams, not packets

The first design tunnelled IP packets. Proxying connections instead has real advantages for this project: no root or TUN device, no TCP-over-TCP meltdown when the carrier is a TCP-based WebSocket, per-connection flow control, and DNS resolved on the exit side. Whole-device (TUN) mode will be added on top of the same session using a user-space TCP/IP stack that turns captured packets back into streams; UDP will use datagram frames on carriers that support them. See the roadmap.

## Multi-hop

A route is a list of hops. The client connects to hop 1 and gets a session and a mux. To reach hop 2 it **opens a stream through hop 1's mux** to hop 2's endpoint, runs the carrier (WebSocket, TLS, TCP framing) over that stream and does a fresh Noise handshake with hop 2 inside it. Repeat for each hop. Consequences:

- Each hop is an independent end-to-end session. Hop 1 relays ciphertext it cannot read.
- Hop 1 sees the client's address and that a stream to hop 2 was opened. Hop 2 sees hop 1's address and the destinations. Only the last hop sees destinations in the clear, and it never sees the client's address.
- Only the outermost connection is visible on the network, so only it needs the Chrome-grade fingerprint (see [stealth](stealth.md)).
- Endpoints of later hops are dialled by the previous server's exit, so a relay server should use a `direct` exit.

The test `three_hops_each_see_only_the_next` asserts this: spy proxies on hops A and B record every target; A is only ever asked for B, and B only for C.

## Endpoint selection

Each hop has one or more endpoints (transport + address). `connect_hop` starts them staggered by 250 ms (the remembered winner first) and keeps the first that completes the Noise handshake, so a decoy site or a middlebox that accepts the connection but is not a veil server loses the race. The winner is remembered per hop.

## Exits

Streams are dialled by the server through an **exit**. A server (one domain) offers any number of named exits:

- `direct`: connect from the server (its own internet connection; with `allow_lan`, also its LAN).
- `socks`: via an existing SOCKS5 proxy.
- `ssh`: a supervised `ssh -D` to a host that cannot run veil. It picks a free loopback port, waits until it accepts connections, restarts with backoff when ssh exits, and relies on `ServerAliveInterval` for half-dead links.
- `veil`: another veil server. The server runs a client session to it (`client::keep_route`, the same supervisor the UI uses) and opens streams on that session's mux, so an exit can be a VPS, and exits can chain.

**The client chooses, per stream.** The OPEN frame carries an optional exit name. The server announces, right after the handshake, the exits this device may use (frame `EXITS`, default first), so the UI can list and switch them instantly. A device asking for an exit it may not use gets `Forbidden`; there is no fallback to the default. The local SOCKS proxy takes the exit from the SOCKS username when present, else from the current selection.

**Policy.** Every exit has a `Policy`: loopback, link-local (cloud metadata) and multicast are always refused, private LAN ranges unless `allow_lan`. For `direct` exits the name is resolved on the server and each address checked before connecting, so a hostname cannot point past the policy. For exits where the far side resolves names, only literal addresses and `localhost` can be checked.

**Authorization.** `authorized` lists, per device, the exits it may use (default: all). Sessions are re-checked against the file every 15 s, so revocation cuts a live session.

**Enrolment.** `veil server invite` writes a one-time code to `invites`. A device presents it in the `x-veil-enroll` header of its first WebSocket upgrade; after the Noise handshake the server consumes the code and appends the device's key to `authorized`. An unknown key without a valid code is dropped silently, as before. The invite string (`veil1:` + base64url JSON: url, server key, token, code) is what the client imports.

## Flow control and keepalive

Each stream has a 256 KiB receive window. The receiver returns credit as it writes to the local socket, so a slow reader stalls only its own stream, and a sender that ignores the window is reset. Both sides send a ping every 20 s and close the session after 75 s of silence, inside Cloudflare's roughly 100 s idle limit. Reads and writes of a session run as separate futures so two peers blocked sending to each other cannot deadlock.

## Server front door

On the `ws` and `wss` listeners (the latter terminates TLS with your own certificate), a request that is not a WebSocket upgrade, or has the wrong token, gets an ordinary 200 page. After the Noise handshake, a key that is not enrolled is dropped silently. The authorized file is re-read per connection.

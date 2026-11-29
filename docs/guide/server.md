# Server

`veil server --config server.toml` (or the flags form, see `veil --help`).

```toml
key_file = "/etc/veil/server.key"          # created on first start
token = "<shared secret>"                   # required on WebSocket upgrades (header x-veil-auth)
authorized_file = "/etc/veil/authorized"    # enrolled clients, re-read on every connection
default_exit = "direct"                     # which exit clients use unless told otherwise

[[listen]]
transport = "ws"                            # plain WebSocket; put TLS in front of it
addr = "127.0.0.1:8080"

[[listen]]
transport = "wss"                           # WebSocket over TLS with your own certificate
addr = "0.0.0.0:443"
cert = "/etc/veil/fullchain.pem"
key = "/etc/veil/privkey.pem"

[[listen]]
transport = "tcp"                           # raw TCP, optional
addr = "0.0.0.0:8443"

[exit.rossi]                                # a web host that cannot run veil
kind = "ssh"
destination = "user@webhost.example"
identity = "/etc/veil/webhost_key"

[exit.proxy]
kind = "socks"
addr = "127.0.0.1:1080"
```

## Enrolling clients

`authorized_file` holds one client per line: the client's public key (shown in the client UI), an optional exit, an optional comment.

```
3441ca9c...a110                 # laptop, default exit
91be07d4...55f0 exit=rossi      # phone, always leaves through the web host
```

The file is re-read on every connection, so adding a line enrols a device immediately. Unknown keys are dropped silently, and a wrong or missing token gets an ordinary web page, not an error.

## Exits

An exit is where a server's outbound connections leave from.

| kind | what it does |
|---|---|
| `direct` | this machine connects to the destination itself (the default) |
| `socks` | through an existing SOCKS5 proxy (`addr`) |
| `ssh` | through a **web host that cannot run veil** |

### The SSH exit

Many shared web hosts allow SSH but will never run a VPN client. veil keeps one `ssh -D` connection to the host alive (restarting it with backoff if it drops, and detecting half-dead links with keepalives) and sends traffic out through it, so sites see the web host's address. The host needs nothing installed. The SSH key only needs permission to forward ports, not to run commands: restrict it on the host with `restrict,port-forwarding` in `authorized_keys`.

```toml
[exit.webhost]
kind = "ssh"
destination = "user@webhost.example"
identity = "/etc/veil/webhost_key"   # optional; the agent/default keys are used otherwise
port = 22                            # optional
```

Requires an `ssh` client on the server machine. The first connection trusts the host key (`accept-new`), later changes are refused.

### Different exits for different devices

Because a veil server runs on a machine you control, it can still do its own thing: leave directly for some devices and through the web host for others (`exit=` in the authorized file, `default_exit` for everyone else). A server in the middle of a multi-hop route should use `direct`, because the next hop is dialled through the exit.

## Listeners

| transport | use |
|---|---|
| `ws` | plain WebSocket on loopback or a private network, with TLS added by something in front (Cloudflare Tunnel, nginx, Caddy) |
| `wss` | the server terminates TLS itself with the `cert` and `key` you give it (PEM). Use a real certificate for a real domain, e.g. from Let's Encrypt; automatic renewal is not built in yet |
| `tcp` | raw TCP: fastest, no camouflage |

On `ws` and `wss`, anything that is not a valid WebSocket upgrade gets an ordinary web page.

## Behind CGNAT: Cloudflare Tunnel

The server only makes outbound connections, and `cloudflared` dials out to Cloudflare, so no port forwarding is needed. Add a public hostname in the tunnel config pointing at `http://127.0.0.1:8080`, and give clients `wss://veil.your-domain.example/`. Cloudflare's WebSocket support carries it. veil sends a keepalive every 20 seconds, well inside Cloudflare's idle timeout. Only the `ws` transport can go through the tunnel.

Cloudflare's terms for proxying VPN traffic are a gray area; read them before relying on it.

## Running as a service

`deploy/veil-server.service` is a hardened systemd unit; `deploy/server.example.toml` is a starting config.

```sh
sudo install -m 755 veil /usr/local/bin/veil
sudo install -d /etc/veil && sudo cp deploy/server.example.toml /etc/veil/server.toml
sudo cp deploy/veil-server.service /etc/systemd/system/ && sudo systemctl enable --now veil-server
```

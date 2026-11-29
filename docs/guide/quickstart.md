# Quick start

veil gives you a local **SOCKS5 proxy**. Whatever connects to it travels over one encrypted session to your server, which connects out on your behalf. No root, no TUN device.

```
app --SOCKS5--> veil client ==== encrypted session over a transport ====> veil server --> internet
```

## 1. Server

```sh
veil keygen --key-file /etc/veil/server.key       # prints the server's public key
touch /etc/veil/authorized                        # enrolled clients go here, one per line
veil server --key-file /etc/veil/server.key \
            --listen 127.0.0.1:8080 \
            --token "$(openssl rand -hex 16)" \
            --authorized-file /etc/veil/authorized
```

The server prints its public key; the client pins it. For real use put it behind TLS (Cloudflare Tunnel, see the [server guide](server.md)) and use a config file instead of flags.

## 2. Client

```sh
veil
```

First run opens **Settings**: enter the server URL (`ws://host:8080/` or `wss://your.domain/`), the server's public key and the token, press `w`. The screen also shows *your* public key. Add it to the server's `authorized` file (no restart needed):

```sh
echo "<your public key>  # laptop" >> /etc/veil/authorized
```

Press `c` to connect. You should see **connected**, a latency figure and the live graphs.

## 3. Use it

```sh
curl --socks5-hostname 127.0.0.1:1080 https://example.com
```

Use `--socks5-hostname` (remote DNS) so names are resolved by the server, not locally. On macOS: System Settings, Network, Details, Proxies, SOCKS proxy `127.0.0.1:1080`.

## Next
- Hide in web traffic and survive CGNAT: [Cloudflare Tunnel](server.md#behind-cgnat-cloudflare-tunnel).
- Exit through a web host that can't run veil: [SSH exit](server.md#exits).
- Several servers in a row: [multi-hop](client.md#multi-hop-routes).

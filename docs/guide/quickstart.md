# Quick start

veil gives each device a local **SOCKS5 proxy**. Whatever uses it travels over one encrypted session to your server, which connects out through the **exit** you choose: your home connection, your home LAN, a web host, another server. All through one domain.

```
app --SOCKS5--> veil (your device) ==== encrypted, looks like Chrome ====> vpn.example.com ──┬─ exit "internet"  (this server's own connection)
                                                                                              ├─ exit "home-lan"  (same, allowed to reach the LAN)
                                                                                              ├─ exit "webhost"   (a web host, over SSH)
                                                                                              └─ exit "vps"       (another veil server)
```

## 1. Set up the server (once)

On the machine that will run it (a home server, a VPS):

```sh
veil server init --domain vpn.example.com
veil server run
```

`init` makes the keys, a config with a random token, and the empty device list, in `/etc/veil` (or `~/.config/veil-server`), and prints what to do next. Then make the domain reach the server. With **Cloudflare Tunnel** (no open ports needed, works behind CGNAT): add a public hostname `vpn.example.com` pointing at `http://127.0.0.1:8080`. See [Server](server.md) for running it as a service, your own TLS certificate, and adding exits.

## 2. Add a device

On the server:

```sh
veil server invite --name my-laptop
```

It prints one line starting `veil1:`. On the device (install `veil` first, see the [README](../../README.md)):

```sh
veil add 'veil1:...'     # or run `veil` and paste it into the first screen
veil
```

The invite is one use and expires in 24 hours. The device enrols itself on first connect; nothing to copy between machines, no keys to paste.

## 3. Use it

The UI shows **connected**, the **exit** in use, latency and live graphs.

| Key | |
|---|---|
| `e` | switch exit (instant, no reconnect) |
| `p` | point the whole system's proxy at veil (macOS) |
| `c` | connect / disconnect |

```sh
curl --socks5-hostname 127.0.0.1:1080 https://ifconfig.me                  # through your current exit
curl --proxy socks5h://webhost@127.0.0.1:1080 https://ifconfig.me          # this one connection through exit "webhost"
```

Use `socks5h` / `--socks5-hostname` (remote DNS) so names are resolved by the exit, not locally. A SOCKS username names the exit for that connection, so different apps can use different exits at once.

## Check it

```sh
veil server check       # connects through every exit and shows where traffic leaves from
veil server clients     # enrolled devices
veil server revoke my-laptop
```

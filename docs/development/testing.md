# Testing

Rust builds and tests run on `antoine-lenovo-server` (not the Pi) or in CI.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

`crates/veil/tests/e2e.rs` starts real servers, clients and SOCKS5 traffic on loopback:

| test | proves |
|---|---|
| `proxies_tcp_through_tunnel`, `raw_tcp_transport_works` | data flows over each transport |
| `bulk_transfer_and_concurrent_streams` | 4 streams x 3 MB, past the 256 KiB window: flow control, ordering, no stall |
| `falls_back_to_a_working_endpoint` | a dead endpoint loses the race to a working one |
| `three_hops_each_see_only_the_next` | multi-hop: A is only asked for B, B only for C |
| `each_client_can_have_its_own_exit` | per-client exits |
| `refused_target_reports_error` | SOCKS error codes are honest |
| `wrong_token_gets_decoy_and_never_connects`, `plain_http_gets_decoy_page` | decoy and token gate |
| `unenrolled_device_is_dropped`, `wrong_pinned_server_key_fails` | authentication |
| `authorized_file_is_reread_per_connection`, `authorized_file_syntax_and_exits` | enrolment without restart |
| `disabled_client_closes_connection_and_reconnects` | engine on/off |

| `wss_with_a_private_ca` | TLS termination in the server, `ca_file`, decoy on the same port; runs the Chrome-profile client when built with `--features chrome` |

`cargo test -p veil --features chrome --test e2e` exercises the BoringSSL path (needs cmake and libclang).

## Stealth harness

`scripts/stealth-compare.sh` fingerprints real Chrome and veil against `veil-harness` and prints a score; see [stealth](stealth.md). It needs Node with `playwright-core` and a Chromium it can launch. It is not part of `cargo test`.

## Manual checks

- **SSH exit** (needs sshd): run a server with `[exit.x] kind = "ssh"` pointing at another machine, then request an address that exists only on that machine (for example `127.0.0.1:PORT` of a service bound to loopback there) through the client's SOCKS port.
- **Throughput**: `curl --socks5-hostname 127.0.0.1:1080 -o /dev/null http://HOST/bigfile`. Loopback reference: about 250 MB/s.
- **TUI**: run `veil` in a terminal; `tmux capture-pane -p` captures the screen for review.

## Not yet tested

Fuzzing of frame and handshake parsing, stealth (the harness is the first roadmap item), Windows runtime behaviour, Raspberry Pi performance, Cloudflare Tunnel end to end.

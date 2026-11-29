# Stealth: looking like Chrome

## Goal

On the WebSocket transport, an observer (ISP, firewall, DPI box) and an active prober should not be able to tell veil from Chrome loading a normal website. "Impossible to block" is not achievable; the target is **nothing distinctive to block except the domain name**, and domains are cheap to rotate (clients list several endpoints). Stealth is **measured, not assumed**: every item below has a test or a "not yet" next to it.

## What an observer can see

| Layer | What leaks | Approach | Status |
|---|---|---|---|
| TCP/IP | ports, timing, addresses | port 443; Cloudflare Tunnel puts us behind Cloudflare's addresses | works via the tunnel (untested end to end) |
| TLS ClientHello | cipher suites, extensions, order, GREASE, ALPN, groups, signature algorithms: the JA3/JA4 fingerprint | BoringSSL (Chrome's TLS library) with a Chrome profile, WebSocket-specific (ALPN `http/1.1`, no ALPS) | **matches Chrome 149** (JA4 identical) with the `chrome` feature; plain builds use rustls and do not |
| TLS server side | certificate, SNI | a real certificate for a real domain (Cloudflare provides it, or `wss` listener with your own) | works |
| HTTP upgrade | header set and order, `User-Agent`, `Origin` | the header set and order Chrome sends for a WebSocket upgrade | matches, except two labelled gaps below |
| Traffic shape | packet sizes and timing, a long-lived connection, nested TLS handshake patterns | size buckets (done), jitter and burst shaping, connection rotation (not done) | **partly**: frames are padded into size buckets, so tiny control frames no longer stand out; timing is untouched |
| Active probing | what the server answers to a plain request | the decoy page for anything that is not a valid upgrade, on `ws` and `wss`; proxy to a real site instead of a static page | decoy done; real-site proxy not done |

Only the **outermost** connection is visible. In a multi-hop route the inner hops run inside the first hop's encrypted session and need no browser fingerprint, so only the first hop uses the Chrome profile.

## Measuring it: the harness

`veil-harness` (crate `crates/veil-harness`) is a probe server that records, for each connection, the raw TLS ClientHello (JA3, JA4 and every field behind them) and the HTTP request with header order. `scripts/stealth-compare.sh` runs real Chrome (through Playwright) and the veil client against it and prints a pass/fail diff:

```sh
cargo build --release -p veil-harness -p veil --features veil/chrome
PLAYWRIGHT_CORE=/path/to/playwright-core BIN_DIR=target/release scripts/stealth-compare.sh
```

Results, Linux x86_64, loopback, Chrome for Testing 149.0.7827.55 (headless):

| client | score | notes |
|---|---|---|
| veil, rustls (default build) | 4/20 | JA4 `t13i100900_61a7ad8aa9b6_3fcd1a44f3e3`: 10 ciphers, 9 extensions, no ALPN, no GREASE, no ECH, different signature algorithms; 5 plain headers |
| veil, `chrome` feature | 20/20 (2 known gaps) | JA4 `t13i1514h1_8daaf6152771_0a20fe35d3a5`, identical to Chrome's; 11 of 11 TLS checks and the header order match |

The two known gaps, passed to the diff with `--allow`:

- `Sec-WebSocket-Extensions: permessage-deflate`: Chrome sends it, veil does not. A proxy that accepted it would send compressed frames that the client would have to decode, and the payload is ciphertext that does not compress. Only a TLS terminator (Cloudflare, our server) can see this header, not a network observer.
- `Origin`: the harness page lives on a different origin than the probe's TLS port, so Chrome's value differs; veil sends the origin of the site it connects to, which is what a page on that site would send.

Caveats, so the number is not over-read:

- One Chrome version (149), one OS, headless Chrome. The `User-Agent` platform string follows the OS veil runs on.
- A **snapshot**: Chrome's ClientHello changes with releases (extensions, key shares, GREASE behaviour). The profile comes from `wreq-util` and must be re-measured and updated as Chrome moves; the harness is how.
- This measures the first packet exchange, not behaviour over time. nDPI, Zeek and Suricata have not been run, and traffic shape is untouched.
- Cloudflare's own bot detection judges non-Chrome clients too, which is another reason for the Chrome profile; this has not been tested against Cloudflare.

## Plan

1. ~~Detectability harness~~ (done, above); extend with nDPI/Zeek/Suricata, scripted active probes, a second Chrome version and real-network captures.
2. ~~Chrome TLS profile for the entry hop~~ (done, `chrome` feature); keep it current.
3. **Traffic shaping**: padding, jitter, rotation, matching a browsing-session shape.
4. **Real decoy**: the server reverse-proxies non-upgrade requests to a real website, so a prober gets real content.
5. **QUIC / HTTP3** carrier with a Chrome QUIC fingerprint, where the network allows UDP.
6. HTTP/2 WebSocket (RFC 8441) when the CDN offers it, matching Chrome's choice.

## Known tells today

- Plain builds (no `chrome` feature) use rustls: a non-Chrome ClientHello. **Use the release artifacts, which are built with `chrome`, for anything that needs stealth.**
- The `tcp` transport has no camouflage at all.
- The decoy page is a fixed string.
- Timing: nothing shapes when frames are sent, and a long-lived connection of binary frames is not what page browsing looks like.
- Nested TLS handshake patterns inside the tunnel are detectable by research classifiers (Xue et al., USENIX Security 2024); padding and shaping are the mitigation and are not done.

Do not rely on veil for stealth on a hostile network until traffic shaping exists and the harness has been run against more Chrome versions and real networks.

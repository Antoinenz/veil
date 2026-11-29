# Stealth: looking like Chrome

## Goal

On the WebSocket transport, an observer (ISP, firewall, DPI box) and an active prober should not be able to tell veil from Chrome loading a normal website. "Impossible to block" is not achievable; the target is **nothing distinctive to block except the domain name**, and domains are cheap to rotate (clients list several endpoints). Stealth is **measured, not assumed**: every item below has a test or a "not yet" next to it.

## What an observer can see

| Layer | What leaks | Plan | Status |
|---|---|---|---|
| TCP/IP | ports, timing, addresses | port 443; Cloudflare Tunnel puts us behind Cloudflare's addresses | works via the tunnel |
| TLS ClientHello | cipher suites, extensions, order, GREASE, ALPN, supported groups: the JA3/JA4 fingerprint | use BoringSSL (Chrome's TLS library) with a Chrome profile, kept current; no custom ALPN | **not done**: today's `wss://` uses rustls, which is not browser-like |
| TLS server side | certificate, SNI | a real certificate for a real domain (Cloudflare provides it) | works via the tunnel |
| HTTP upgrade | header set and order, `User-Agent`, `Origin`, `Sec-WebSocket-Extensions` | match what Chrome sends for a WebSocket on that site | not done |
| Traffic shape | packet sizes and timing, long-lived connection, nested TLS handshake patterns | padding, jitter, message size classes, optional connection rotation | not done |
| Active probing | what the server answers to a plain request | decoy page for anything that is not a valid upgrade (done); proxy to a real site instead of a static page (not done) | partly done |

Only the **outermost** connection is visible. In a multi-hop route the inner hops run inside the first hop's encrypted session and need no browser fingerprint.

## Plan

1. **Detectability harness.** Capture the same page load in real Chrome and the veil client against the same kind of endpoint; compute JA3/JA4 for both; run nDPI, Zeek and Suricata over the captures; script active probes (no token, wrong path, malformed upgrade, HTTP/2). Define a pass/fail score. This comes first so every later change is measured.
2. **Chrome TLS profile** for the entry hop (`wreq` or `boring` with an emulation profile), verified against real Chrome by the harness, with an owner for keeping it current as Chrome changes.
3. **HTTP-level match** of the upgrade request.
4. **Traffic shaping**: padding, jitter, rotation.
5. **Real decoy**: the server reverse-proxies non-upgrade requests to a real website, so a prober gets real content.
6. **QUIC / HTTP3** carrier with a Chrome QUIC fingerprint, where the network allows UDP.

## Known tells today

- `wss://` through rustls has a non-Chrome ClientHello.
- The upgrade request has tungstenite's default headers.
- The decoy page is a fixed string.
- A long-lived connection of MTU-sized binary frames with no padding.
- Nested TLS handshake patterns inside the tunnel are detectable by research classifiers (Xue et al., USENIX Security 2024); padding and shaping are the mitigation.

None of these are claimed fixed. Until the harness exists, do not rely on veil for stealth on a hostile network.

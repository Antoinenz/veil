# Threat model (draft)

## Goals

1. **Confidentiality and integrity** of tunnelled traffic against someone who can watch and modify the network between client and server.
2. **Mutual authentication**: the client reaches its server (pinned key), the server admits only enrolled devices.
3. **Availability on hostile networks**: connect where VPNs are blocked, by using a transport the network allows and by being hard to fingerprint.
4. **Unlinkability**: in WebSocket mode, traffic and server behaviour resemble a normal website (see [stealth](stealth.md)).
5. **Hop privacy**: in a multi-hop route, no single server except the exit sees destinations, and the exit does not see the client's address.

## Adversaries in scope

| Adversary | Mitigation |
|---|---|
| Passive observer (ISP, public Wi-Fi) | Noise IK AEAD; no plaintext beyond what the transport exposes |
| Active on-path attacker | pinned server key, mutual authentication, Noise replay protection |
| Censor with DPI and active probing | transport choice and fallback, Chrome-like WebSocket (in progress), decoy page, token gate, silent drop of unknown keys |
| A single malicious relay hop | per-hop end-to-end sessions: it relays ciphertext only |
| Blocking by domain | several endpoints per hop, cheap to add |

## Out of scope

- A global passive adversary correlating traffic across the whole internet (a few hops are not Tor).
- Compromise of the client or server machine.
- Anonymity from the exit operator: the exit sees destinations by design. Run your own.
- The SSH web host: it sees the traffic that exits through it, like any exit.

## Known limitations

- The protocol is unaudited and not fuzzed.
- No rekeying yet, and no post-quantum protection.
- Padding and shaping are not implemented, so traffic-analysis resistance is weak today.
- The TLS fingerprint of `wss://` is not browser-like yet.
- The shared token on WebSocket upgrades is a gate, not authentication; authentication is the Noise handshake.

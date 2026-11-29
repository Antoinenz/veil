# Protocol (draft)

> The protocol is built on Noise and unaudited. Do not rely on it for security-critical use yet.

## Session: Noise `IK`

`Noise_IK_25519_ChaChaPoly_BLAKE2s` via the `snow` crate. The client knows the server's static public key in advance (pinned in its config), which gives mutual authentication, forward secrecy and hides the client's identity from observers. The server learns the client's static key from the handshake and checks it against the enrolled set.

```
client                               server
  msg1 (e, es, s, ss)  ---------->
                       <----------   msg2 (e, ee, se)
  transport messages   <========>    transport messages
```

Each transport message is one Noise message (at most 65535 bytes including the 16-byte tag), numbered by the implicit Noise nonce. A carrier must be ordered and reliable. A datagram carrier will need explicit nonces and a replay window (`StatelessTransportState`).

## Carrier framing

| transport | framing |
|---|---|
| `ws` | one Noise message per binary WebSocket message; optional `x-veil-auth` (shared token) and `x-veil-enroll` (one-time invite code) headers on the upgrade |
| `tcp` | 2-byte big-endian length, then the Noise message |

## Padding (inside the Noise plaintext)

Each mux frame is wrapped before encryption as `len u16 BE | frame | zero padding` and rounded up to a bucket: 128, 192, 256, 384, 512, 768 or 1024 bytes for anything that fits, otherwise the next multiple of 64. The receiver reads `len` and ignores the rest. Without this, window updates, pings and stream opens appear on the wire as distinctive 25 to 60 byte messages. The padding is encrypted, so it hides sizes at the cost of bandwidth (about 1% on bulk transfers). It is a fixed policy for now; timing and burst shaping are not done.

## Mux frames (inside the Noise plaintext)

`kind u8 | stream id u32 BE | payload`

| kind | name | payload |
|---|---|---|
| 1 | OPEN | target: `atyp` (1 IPv4, 3 domain, 4 IPv6) + address + port (SOCKS5 encoding), then optionally `len u8 | exit name` |
| 2 | OPENED | status byte: 0 ok, 1 general, 2 refused, 3 unreachable, 4 timeout, 5 unsupported, 6 disconnected, 7 forbidden (exit or destination not allowed) |
| 3 | DATA | up to 16 KiB of stream bytes |
| 4 | WINDOW | u32: bytes of receive credit returned |
| 5 | FIN | none: sender finished (half-close) |
| 6 | RST | none: abort the stream |
| 7 | PING | u64 timestamp (microseconds) |
| 8 | PONG | echoes the PING payload |
| 9 | EXITS | server to client, stream 0: `count u8`, then `len u8 | name` each; the exits this device may use, default first |

Stream ids are chosen by the client. At most 1024 streams per session. Initial window 256 KiB per direction; a DATA frame that exceeds the window resets the stream.

## Planned

Timing jitter and burst shaping, datagram frames for UDP, rekeying, an optional post-quantum hybrid. See [roadmap](roadmap.md).

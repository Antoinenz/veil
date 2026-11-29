//! veil wire protocol: a Noise `IK` handshake and transport session.
//!
//! The server's static public key is known to the client in advance (pinned at
//! enrollment), which gives mutual authentication, forward secrecy and
//! initiator identity hiding. Everything here is carrier-agnostic: it only
//! produces and consumes opaque byte messages, so it runs unchanged over
//! WebSocket, a relay, or (later) QUIC datagrams.
//!
//! Crypto is `snow` (a maintained Noise implementation); nothing is hand-rolled.

use snow::{Builder, HandshakeState, TransportState};

/// Noise pattern and primitives: X25519, ChaCha20-Poly1305, BLAKE2s.
pub const PARAMS: &str = "Noise_IK_25519_ChaChaPoly_BLAKE2s";
/// Largest Noise message (spec limit); also the largest tunnel packet + tag.
pub const MAX_MSG: usize = 65535;
/// AEAD tag length.
pub const TAG_LEN: usize = 16;

/// A 32-byte X25519 key.
pub type Key = [u8; 32];

#[derive(Debug)]
pub enum Error {
    Noise(snow::Error),
    BadKeyLength,
    BadHex,
    TooLarge,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Noise(e) => write!(f, "noise: {e}"),
            Error::BadKeyLength => write!(f, "key must be 32 bytes"),
            Error::BadHex => write!(f, "invalid hex"),
            Error::TooLarge => write!(f, "message exceeds Noise maximum"),
        }
    }
}

impl std::error::Error for Error {}

impl From<snow::Error> for Error {
    fn from(e: snow::Error) -> Self {
        Error::Noise(e)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// A static keypair.
#[derive(Clone)]
pub struct Keypair {
    pub private: Key,
    pub public: Key,
}

impl Keypair {
    pub fn generate() -> Result<Self> {
        let kp = Builder::new(PARAMS.parse()?).generate_keypair()?;
        Ok(Self {
            private: kp.private.try_into().map_err(|_| Error::BadKeyLength)?,
            public: kp.public.try_into().map_err(|_| Error::BadKeyLength)?,
        })
    }
}

pub fn to_hex(k: &[u8]) -> String {
    k.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn key_from_hex(s: &str) -> Result<Key> {
    let s = s.trim();
    if s.len() != 64 || !s.is_ascii() {
        return Err(Error::BadHex);
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| Error::BadHex)?;
    }
    Ok(out)
}

/// An in-progress handshake.
pub struct Handshake {
    hs: HandshakeState,
}

impl Handshake {
    /// Client side. Returns the handshake plus message 1 to send.
    pub fn initiator(local: &Keypair, server_public: &Key) -> Result<(Self, Vec<u8>)> {
        let mut hs = Builder::new(PARAMS.parse()?)
            .local_private_key(&local.private)
            .remote_public_key(server_public)
            .build_initiator()?;
        let mut buf = vec![0u8; MAX_MSG];
        let n = hs.write_message(&[], &mut buf)?;
        buf.truncate(n);
        Ok((Self { hs }, buf))
    }

    /// Client side: consume message 2 and enter transport mode.
    pub fn finish(mut self, msg2: &[u8]) -> Result<Session> {
        let mut buf = vec![0u8; MAX_MSG];
        self.hs.read_message(msg2, &mut buf)?;
        Ok(Session {
            ts: self.hs.into_transport_mode()?,
        })
    }

    /// Server side: consume message 1. Returns the session, message 2 to send,
    /// and the client's authenticated static public key (check it against the
    /// enrolled set before trusting the session).
    pub fn respond(local: &Keypair, msg1: &[u8]) -> Result<(Session, Vec<u8>, Key)> {
        let mut hs = Builder::new(PARAMS.parse()?)
            .local_private_key(&local.private)
            .build_responder()?;
        let mut buf = vec![0u8; MAX_MSG];
        hs.read_message(msg1, &mut buf)?;
        let mut out = vec![0u8; MAX_MSG];
        let n = hs.write_message(&[], &mut out)?;
        out.truncate(n);
        let client: Key = hs
            .get_remote_static()
            .ok_or(Error::BadKeyLength)?
            .try_into()
            .map_err(|_| Error::BadKeyLength)?;
        Ok((
            Session {
                ts: hs.into_transport_mode()?,
            },
            out,
            client,
        ))
    }
}

/// An established, ordered, encrypted session (one per carrier connection).
pub struct Session {
    ts: TransportState,
}

impl Session {
    pub fn encrypt(&mut self, plain: &[u8]) -> Result<Vec<u8>> {
        if plain.len() + TAG_LEN > MAX_MSG {
            return Err(Error::TooLarge);
        }
        let mut out = vec![0u8; plain.len() + TAG_LEN];
        let n = self.ts.write_message(plain, &mut out)?;
        out.truncate(n);
        Ok(out)
    }

    pub fn decrypt(&mut self, ct: &[u8]) -> Result<Vec<u8>> {
        let mut out = vec![0u8; ct.len()];
        let n = self.ts.read_message(ct, &mut out)?;
        out.truncate(n);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let server = Keypair::generate().unwrap();
        let client = Keypair::generate().unwrap();
        let (hs, m1) = Handshake::initiator(&client, &server.public).unwrap();
        let (mut s_sess, m2, who) = Handshake::respond(&server, &m1).unwrap();
        assert_eq!(who, client.public);
        let mut c_sess = hs.finish(&m2).unwrap();
        let ct = c_sess.encrypt(b"hello").unwrap();
        assert_ne!(&ct[..5], b"hello");
        assert_eq!(s_sess.decrypt(&ct).unwrap(), b"hello");
        let ct = s_sess.encrypt(b"world").unwrap();
        assert_eq!(c_sess.decrypt(&ct).unwrap(), b"world");
    }

    #[test]
    fn wrong_server_key_fails() {
        let server = Keypair::generate().unwrap();
        let imposter = Keypair::generate().unwrap();
        let client = Keypair::generate().unwrap();
        let (_hs, m1) = Handshake::initiator(&client, &server.public).unwrap();
        assert!(Handshake::respond(&imposter, &m1).is_err());
    }

    #[test]
    fn tamper_and_replay_rejected() {
        let server = Keypair::generate().unwrap();
        let client = Keypair::generate().unwrap();
        let (hs, m1) = Handshake::initiator(&client, &server.public).unwrap();
        let (mut s, m2, _) = Handshake::respond(&server, &m1).unwrap();
        let mut c = hs.finish(&m2).unwrap();
        let ct = c.encrypt(b"pkt").unwrap();
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(s.decrypt(&bad).is_err());
        // The failed decrypt must not have advanced state; the genuine one works once.
        assert_eq!(s.decrypt(&ct).unwrap(), b"pkt");
        assert!(s.decrypt(&ct).is_err(), "replay must fail");
    }

    #[test]
    fn hex_roundtrip() {
        let k = Keypair::generate().unwrap();
        assert_eq!(key_from_hex(&to_hex(&k.public)).unwrap(), k.public);
        assert!(key_from_hex("zz").is_err());
    }
}

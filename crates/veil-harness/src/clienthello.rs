//! Parse a raw TLS ClientHello and compute its JA3 and JA4 fingerprints.
//!
//! JA3: MD5 of `version,ciphers,extensions,groups,point formats` (GREASE removed).
//! JA4: `t13d1516h2_<ciphers hash>_<extensions+sigalgs hash>`; extensions are sorted,
//! so it is stable across Chrome's per-connection extension shuffling.
//! Spec: https://github.com/FoxIO-LLC/ja4

use md5::{Digest as _, Md5};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Hello {
    pub legacy_version: u16,
    pub ciphers: Vec<u16>,
    /// Extension ids in the order sent (GREASE kept, shown as 0x0a0a-style values).
    pub extensions: Vec<u16>,
    pub groups: Vec<u16>,
    pub point_formats: Vec<u8>,
    pub sig_algs: Vec<u16>,
    pub alpn: Vec<String>,
    pub versions: Vec<u16>,
    pub key_share_groups: Vec<u16>,
    pub cert_compression: Vec<u16>,
    pub psk_modes: Vec<u8>,
    pub sni: Option<String>,
    pub session_id_len: usize,
    pub ja3: String,
    pub ja3_hash: String,
    pub ja4: String,
    pub ja4_raw: String,
}

pub fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0xff)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u24(&mut self) -> Option<usize> {
        self.take(3)
            .map(|b| ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | b[2] as usize)
    }
}

#[allow(clippy::chunks_exact_to_as_chunks)]
fn u16s(b: &[u8]) -> Vec<u16> {
    b.chunks_exact(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect()
}

/// Total bytes of the first TLS record (header included) if `buf` has its header.
pub fn record_len(buf: &[u8]) -> Option<usize> {
    if buf.len() < 5 || buf[0] != 0x16 {
        return None;
    }
    Some(5 + u16::from_be_bytes([buf[3], buf[4]]) as usize)
}

pub fn parse(record: &[u8]) -> Option<Hello> {
    let mut r = Reader(record);
    if r.u8()? != 0x16 {
        return None;
    }
    r.take(2)?; // record version
    let rec_len = r.u16()? as usize;
    let mut r = Reader(r.take(rec_len.min(r.0.len()))?);
    if r.u8()? != 1 {
        return None; // not a ClientHello
    }
    let hs_len = r.u24()?;
    let mut r = Reader(r.take(hs_len.min(r.0.len()))?);
    let legacy_version = r.u16()?;
    r.take(32)?;
    let sid = r.u8()? as usize;
    r.take(sid)?;
    let cl = r.u16()? as usize;
    let ciphers = u16s(r.take(cl)?);
    let comp = r.u8()? as usize;
    r.take(comp)?;
    let ext_total = r.u16()? as usize;
    let mut e = Reader(r.take(ext_total.min(r.0.len()))?);

    let mut h = Hello {
        legacy_version,
        ciphers,
        extensions: vec![],
        groups: vec![],
        point_formats: vec![],
        sig_algs: vec![],
        alpn: vec![],
        versions: vec![],
        key_share_groups: vec![],
        cert_compression: vec![],
        psk_modes: vec![],
        sni: None,
        session_id_len: sid,
        ja3: String::new(),
        ja3_hash: String::new(),
        ja4: String::new(),
        ja4_raw: String::new(),
    };
    while !e.0.is_empty() {
        let ty = e.u16()?;
        let len = e.u16()? as usize;
        let data = e.take(len)?;
        h.extensions.push(ty);
        let mut d = Reader(data);
        match ty {
            0 => {
                d.u16()?;
                if d.u8()? == 0 {
                    let n = d.u16()? as usize;
                    h.sni = Some(String::from_utf8_lossy(d.take(n)?).into_owned());
                }
            }
            10 => {
                let n = d.u16()? as usize;
                h.groups = u16s(d.take(n)?);
            }
            11 => {
                let n = d.u8()? as usize;
                h.point_formats = d.take(n)?.to_vec();
            }
            13 => {
                let n = d.u16()? as usize;
                h.sig_algs = u16s(d.take(n)?);
            }
            16 => {
                let n = d.u16()? as usize;
                let mut a = Reader(d.take(n)?);
                while let Some(l) = a.u8() {
                    h.alpn
                        .push(String::from_utf8_lossy(a.take(l as usize)?).into_owned());
                }
            }
            43 => {
                let n = d.u8()? as usize;
                h.versions = u16s(d.take(n)?);
            }
            45 => {
                let n = d.u8()? as usize;
                h.psk_modes = d.take(n)?.to_vec();
            }
            27 => {
                let n = d.u8()? as usize;
                h.cert_compression = u16s(d.take(n)?);
            }
            51 => {
                let n = d.u16()? as usize;
                let mut k = Reader(d.take(n)?);
                while let Some(g) = k.u16() {
                    let kl = k.u16()? as usize;
                    k.take(kl)?;
                    h.key_share_groups.push(g);
                }
            }
            _ => {}
        }
    }
    h.compute();
    Some(h)
}

fn join(v: impl Iterator<Item = String>, sep: &str) -> String {
    v.collect::<Vec<_>>().join(sep)
}

fn hex12(s: &str) -> String {
    let d = Sha256::digest(s.as_bytes());
    d.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

impl Hello {
    fn compute(&mut self) {
        let ng = |v: &&u16| !is_grease(**v);
        // JA3
        let dec = |v: &[u16]| join(v.iter().filter(ng).map(|x| x.to_string()), "-");
        self.ja3 = format!(
            "{},{},{},{},{}",
            self.legacy_version,
            dec(&self.ciphers),
            dec(&self.extensions),
            dec(&self.groups),
            join(self.point_formats.iter().map(|x| x.to_string()), "-")
        );
        self.ja3_hash = Md5::digest(self.ja3.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        // JA4
        let version = self
            .versions
            .iter()
            .filter(ng)
            .max()
            .copied()
            .unwrap_or(self.legacy_version);
        let ver = match version {
            0x0304 => "13",
            0x0303 => "12",
            0x0302 => "11",
            0x0301 => "10",
            _ => "00",
        };
        let sni = if self
            .sni
            .as_deref()
            .is_some_and(|s| !s.is_empty() && s.parse::<std::net::IpAddr>().is_err())
        {
            "d"
        } else {
            "i"
        };
        let ciphers: Vec<u16> = self
            .ciphers
            .iter()
            .copied()
            .filter(|c| !is_grease(*c))
            .collect();
        let exts: Vec<u16> = self
            .extensions
            .iter()
            .copied()
            .filter(|c| !is_grease(*c))
            .collect();
        let alpn = match self.alpn.first() {
            Some(a) if !a.is_empty() => {
                let b = a.as_bytes();
                format!("{}{}", b[0] as char, b[b.len() - 1] as char)
            }
            _ => "00".to_string(),
        };
        let a = format!(
            "t{ver}{sni}{:02}{:02}{alpn}",
            ciphers.len().min(99),
            exts.len().min(99)
        );
        let mut sc = ciphers.clone();
        sc.sort_unstable();
        let cs = join(sc.iter().map(|c| format!("{c:04x}")), ",");
        let mut se: Vec<u16> = exts
            .iter()
            .copied()
            .filter(|e| *e != 0 && *e != 16)
            .collect();
        se.sort_unstable();
        let mut es = join(se.iter().map(|e| format!("{e:04x}")), ",");
        let sa = join(
            self.sig_algs.iter().filter(ng).map(|s| format!("{s:04x}")),
            ",",
        );
        if !sa.is_empty() {
            es = format!("{es}_{sa}");
        }
        self.ja4 = format!("{a}_{}_{}", hex12(&cs), hex12(&es));
        self.ja4_raw = format!("{a}_{cs}_{es}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grease_detection() {
        assert!(is_grease(0x0a0a) && is_grease(0xfafa) && is_grease(0x7a7a));
        assert!(!is_grease(0x1301) && !is_grease(0x0a1a));
    }

    /// A minimal hand-built hello: TLS1.3, one cipher, SNI, ALPN h2, one group.
    fn tiny() -> Vec<u8> {
        let mut ext = Vec::new();
        let mut push = |ty: u16, body: &[u8]| {
            ext.extend_from_slice(&ty.to_be_bytes());
            ext.extend_from_slice(&(body.len() as u16).to_be_bytes());
            ext.extend_from_slice(body);
        };
        push(
            0,
            &[
                0, 14, 0, 0, 11, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o', b'm',
            ],
        );
        push(10, &[0, 2, 0, 29]);
        push(13, &[0, 2, 4, 3]);
        push(16, &[0, 3, 2, b'h', b'2']);
        push(43, &[2, 3, 4]);
        let mut hs = vec![3, 3];
        hs.extend_from_slice(&[0u8; 32]);
        hs.push(0);
        hs.extend_from_slice(&[0, 2, 0x13, 0x01, 1, 0]);
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ext);
        let mut rec = vec![1, 0, (hs.len() >> 8) as u8, hs.len() as u8];
        rec.extend_from_slice(&hs);
        let mut out = vec![0x16, 3, 1, (rec.len() >> 8) as u8, rec.len() as u8];
        out.extend_from_slice(&rec);
        out
    }

    #[test]
    fn parses_and_fingerprints() {
        let h = parse(&tiny()).unwrap();
        assert_eq!(h.sni.as_deref(), Some("example.com"));
        assert_eq!(h.alpn, vec!["h2"]);
        assert_eq!(h.ciphers, vec![0x1301]);
        assert_eq!(h.ja3, "771,4865,0-10-13-16-43,29,");
        assert!(h.ja4.starts_with("t13d0105h2_"), "{}", h.ja4);
        assert_eq!(h.ja4.len(), "t13d0105h2".len() + 2 + 24);
        assert_eq!(record_len(&tiny()), Some(tiny().len()));
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse(b"GET / HTTP/1.1\r\n\r\n").is_none());
        assert!(parse(&[0x16, 3, 1, 0, 2, 1]).is_none());
    }
}

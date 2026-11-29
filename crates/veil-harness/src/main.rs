//! veil-harness: measure how detectable a client is.
//!
//! `serve` runs a TLS server on loopback that records, for every connection, the
//! raw TLS ClientHello (JA3/JA4 and every field behind them) and the HTTP request
//! (header names, order, values; WebSocket upgrades included). Point real Chrome
//! and the veil client at it, then `diff` the two captures.
//!
//! See docs/development/stealth.md and scripts/stealth-compare.sh.

mod clienthello;

use clienthello::Hello;
use serde::{Deserialize, Serialize};
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Mutex,
    time::timeout,
};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Serialize, Deserialize, Clone)]
struct Http {
    method: String,
    path: String,
    /// Header names and values in the order received, case preserved.
    headers: Vec<(String, String)>,
}

#[derive(Serialize, Deserialize, Clone)]
struct Capture {
    /// `ws`: a WebSocket upgrade; `http`: another request; `hello`: a ClientHello only
    /// (unused for now).
    kind: String,
    /// Absent for plain-HTTP connections.
    tls: Option<Hello>,
    http: Http,
}

const PAGE: &str = "<!doctype html><title>probe</title><script>\
var q=new URLSearchParams(location.search);\
function go(u){var s=new WebSocket(u);s.onopen=function(){s.send('hello')};}\
go('ws://'+location.hostname+':'+q.get('plain')+'/ws');\
go('wss://'+location.hostname+':'+q.get('tls')+'/ws');\
</script><h1>probe</h1>";

fn usage() -> ! {
    eprintln!(
        "usage:
  veil-harness serve [--listen 127.0.0.1:8443] [--plain-listen 127.0.0.1:8080] [--out captures.jsonl] [--ca ca.pem]
        TLS on --listen, plain HTTP on --plain-listen; open http://<plain>/?plain=<port>&tls=<port> in a browser
  veil-harness show FILE
  veil-harness diff REFERENCE.jsonl CANDIDATE.jsonl [--allow check,check]\n        compare the WebSocket connection of each; --allow names checks (lowercase) that are known, intentional gaps"
    );
    std::process::exit(2)
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |n: &str| {
        args.iter()
            .position(|a| a == n)
            .and_then(|i| args.get(i + 1).cloned())
    };
    match args.first().map(String::as_str) {
        Some("serve") => {
            serve(
                arg("--listen").unwrap_or_else(|| "127.0.0.1:8443".into()),
                arg("--plain-listen"),
                PathBuf::from(arg("--out").unwrap_or_else(|| "captures.jsonl".into())),
                PathBuf::from(arg("--ca").unwrap_or_else(|| "ca.pem".into())),
            )
            .await
        }
        Some("show") => show(args.get(1).unwrap_or_else(|| usage())),
        Some("diff") => {
            let allow: Vec<String> = arg("--allow")
                .map(|a| {
                    a.split(',')
                        .map(|s| s.trim().to_ascii_lowercase())
                        .collect()
                })
                .unwrap_or_default();
            let ok = diff(
                args.get(1).unwrap_or_else(|| usage()),
                args.get(2).unwrap_or_else(|| usage()),
                &allow,
            )?;
            std::process::exit(if ok { 0 } else { 1 })
        }
        _ => usage(),
    }
}

// ---- serve -----------------------------------------------------------------

fn make_tls(ca_out: &PathBuf) -> Result<tokio_rustls::TlsAcceptor, BoxError> {
    use rcgen::{CertificateParams, KeyPair, SanType};
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![
        SanType::DnsName("localhost".try_into()?),
        SanType::IpAddress("127.0.0.1".parse()?),
    ];
    // Chrome is picky: a sane validity window and serverAuth usage.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    params.not_before = rcgen::date_time_ymd(1970, 1, 1)
        + std::time::Duration::from_secs((now - 86_400).max(0) as u64);
    params.not_after = rcgen::date_time_ymd(1970, 1, 1)
        + std::time::Duration::from_secs((now + 90 * 86_400) as u64);
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key)?;
    std::fs::write(ca_out, cert.pem())?; // clients trust exactly this certificate
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der())?,
        )?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}

async fn serve(
    listen: String,
    plain: Option<String>,
    out: PathBuf,
    ca: PathBuf,
) -> Result<(), BoxError> {
    let acceptor = make_tls(&ca)?;
    let listener = TcpListener::bind(&listen).await?;
    let out = Arc::new(Mutex::new(
        tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&out)
            .await?,
    ));
    eprintln!(
        "probe listening on https://{listen}/  (trust {} or ignore cert errors)",
        ca.display()
    );
    if let Some(plain) = plain {
        let l = TcpListener::bind(&plain).await?;
        eprintln!("probe listening on http://{plain}/");
        let out = out.clone();
        tokio::spawn(async move {
            while let Ok((stream, peer)) = l.accept().await {
                let out = out.clone();
                tokio::spawn(async move {
                    if let Err(e) = http_session(stream, None, out).await {
                        eprintln!("{peer}: {e}");
                    }
                });
            }
        });
    }
    loop {
        let (stream, peer) = listener.accept().await?;
        let (acceptor, out) = (acceptor.clone(), out.clone());
        tokio::spawn(async move {
            if let Err(e) = connection(stream, acceptor, out).await {
                eprintln!("{peer}: {e}");
            }
        });
    }
}

async fn peek_hello(stream: &TcpStream) -> Option<Hello> {
    let mut buf = vec![0u8; 20_000];
    for _ in 0..500 {
        let n = stream.peek(&mut buf).await.ok()?;
        if n == 0 {
            return None;
        }
        if let Some(len) = clienthello::record_len(&buf[..n]) {
            if n >= len {
                let h = clienthello::parse(&buf[..len]);
                if h.is_none() {
                    let hex: String = buf[..len.min(64)]
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect();
                    eprintln!("could not parse ClientHello ({len} bytes): {hex}...");
                }
                return h;
            }
        } else if n >= 5 {
            return None; // not TLS
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    None
}

async fn read_head<S: AsyncReadExt + Unpin>(s: &mut S, carry: &mut Vec<u8>) -> Option<Http> {
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(i) = carry.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if carry.len() > 32_768 {
            return None;
        }
        let n = timeout(Duration::from_secs(5), s.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        carry.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&carry[..end]).into_owned();
    carry.drain(..end);
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let (method, path) = (first.next()?.to_owned(), first.next()?.to_owned());
    let headers = lines
        .filter(|l| !l.is_empty())
        .filter_map(|l| {
            l.split_once(':')
                .map(|(k, v)| (k.to_owned(), v.trim().to_owned()))
        })
        .collect();
    Some(Http {
        method,
        path,
        headers,
    })
}

async fn connection(
    stream: TcpStream,
    acceptor: tokio_rustls::TlsAcceptor,
    out: Arc<Mutex<tokio::fs::File>>,
) -> Result<(), BoxError> {
    let Some(tls) = peek_hello(&stream).await else {
        return Ok(());
    };
    let s = acceptor.accept(stream).await?;
    http_session(s, Some(tls), out).await
}

async fn http_session<S>(
    mut s: S,
    tls: Option<Hello>,
    out: Arc<Mutex<tokio::fs::File>>,
) -> Result<(), BoxError>
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let mut carry = Vec::new();
    for _ in 0..20 {
        let Some(http) = read_head(&mut s, &mut carry).await else {
            if std::env::var_os("HARNESS_DEBUG").is_some() {
                eprintln!(
                    "no request head (carry {} bytes: {:?})",
                    carry.len(),
                    String::from_utf8_lossy(&carry[..carry.len().min(80)])
                );
            }
            break;
        };
        let upgrade = http
            .headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket"));
        let cap = Capture {
            kind: if upgrade { "ws" } else { "http" }.into(),
            tls: tls.clone(),
            http: http.clone(),
        };
        {
            let mut f = out.lock().await;
            f.write_all(format!("{}\n", serde_json::to_string(&cap)?).as_bytes())
                .await?;
        }
        if upgrade {
            use base64::Engine;
            use sha1::{Digest, Sha1};
            let key = http
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key"))
                .map(|(_, v)| v.clone())
                .unwrap_or_default();
            let accept = base64::engine::general_purpose::STANDARD.encode(Sha1::digest(
                format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
            ));
            s.write_all(format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").as_bytes()).await?;
            let mut sink = [0u8; 4096];
            let _ = timeout(Duration::from_secs(2), s.read(&mut sink)).await;
            break;
        }
        let (status, body) = if http.path.starts_with("/?") || http.path == "/" {
            ("200 OK", PAGE)
        } else {
            ("404 Not Found", "not found")
        };
        s.write_all(
            format!(
                "HTTP/1.1 {status}\r\ncontent-type: text/html\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await?;
    }
    let _ = s.shutdown().await;
    Ok(())
}

// ---- show / diff -----------------------------------------------------------

fn load(path: &str) -> Result<Vec<Capture>, BoxError> {
    std::fs::read_to_string(path)?
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| Ok(serde_json::from_str(l)?))
        .collect()
}

fn hex16(v: &[u16]) -> String {
    v.iter()
        .map(|x| {
            if clienthello::is_grease(*x) {
                "GREASE".into()
            } else {
                format!("{x:04x}")
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn show(path: &str) -> Result<(), BoxError> {
    for c in load(path)? {
        match &c.tls {
            Some(t) => {
                println!(
                    "{:<5} {:<14} {}  ja3={}",
                    c.kind, c.http.path, t.ja4, t.ja3_hash
                );
                println!(
                    "      alpn={:?} versions={} groups={} sigalgs={}",
                    t.alpn,
                    hex16(&t.versions),
                    hex16(&t.groups),
                    t.sig_algs.len()
                );
            }
            None => println!("{:<5} {:<14} (plain http)", c.kind, c.http.path),
        }
        if !c.http.headers.is_empty() {
            println!(
                "      headers: {}",
                c.http
                    .headers
                    .iter()
                    .map(|(k, _)| k.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    Ok(())
}

/// Headless Chrome says `HeadlessChrome/149.0.7827.55`; release Chrome freezes the
/// minor version to `Chrome/149.0.0.0`. Compare them as equal.
fn norm_ua(v: &str) -> String {
    let v = v.replace("HeadlessChrome/", "Chrome/");
    match v.find("Chrome/") {
        Some(i) => {
            let rest = &v[i + 7..];
            let major: String = rest.chars().take_while(char::is_ascii_digit).collect();
            let after = rest.find(' ').map_or("", |j| &rest[j..]);
            format!("{}Chrome/{major}.0.0.0{after}", &v[..i])
        }
        None => v,
    }
}

fn nogrease(v: &[u16]) -> Vec<u16> {
    v.iter()
        .copied()
        .filter(|x| !clienthello::is_grease(*x))
        .collect()
}

fn sorted(mut v: Vec<u16>) -> Vec<u16> {
    v.sort_unstable();
    v
}

/// Compare a veil capture with a Chrome capture. Returns true if every check passes.
fn diff(reference: &str, candidate: &str, allow: &[String]) -> Result<bool, BoxError> {
    let (r, c) = (load(reference)?, load(candidate)?);
    // Reference: Chrome's TLS WebSocket upgrade (falls back to any WebSocket upgrade).
    // Candidate: veil's TLS WebSocket upgrade.
    let ref_ws = r
        .iter()
        .find(|x| x.kind == "ws" && x.tls.is_some())
        .or_else(|| r.iter().find(|x| x.kind == "ws"));
    let cand = c.iter().find(|x| x.kind == "ws" && x.tls.is_some());
    let (Some(r_http), Some(cand)) = (ref_ws, cand) else {
        return Err("both files need a WebSocket upgrade captured over TLS".into());
    };
    let Some(a) = r_http.tls.as_ref() else {
        return Err("the reference WebSocket upgrade has no TLS ClientHello".into());
    };
    let (r, c) = (r_http, cand);
    let b = c.tls.as_ref().unwrap();
    let names = |h: &Http| {
        h.headers
            .iter()
            .map(|(k, _)| k.to_ascii_lowercase())
            .filter(|k| !allow.iter().any(|a| a == k))
            .collect::<Vec<_>>()
    };
    let header = |h: &Http, n: &str| {
        h.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.clone())
    };

    let mut pass = 0;
    let mut total = 0;
    let mut check = |name: &str, same: bool, ref_v: String, cand_v: String| {
        total += 1;
        if !same && allow.iter().any(|a| name.eq_ignore_ascii_case(a)) {
            pass += 1;
            println!("  known {name} (intentional gap)\n          chrome: {ref_v}\n          veil:   {cand_v}");
        } else if same {
            pass += 1;
            println!("  ok    {name}");
        } else {
            println!("  DIFF  {name}\n          chrome: {ref_v}\n          veil:   {cand_v}");
        }
    };

    println!("TLS ClientHello (reference = Chrome, candidate = veil)");
    check("JA4", a.ja4 == b.ja4, a.ja4.clone(), b.ja4.clone());
    check(
        "cipher suites (order)",
        nogrease(&a.ciphers) == nogrease(&b.ciphers),
        hex16(&nogrease(&a.ciphers)),
        hex16(&nogrease(&b.ciphers)),
    );
    check(
        "extension set",
        sorted(nogrease(&a.extensions)) == sorted(nogrease(&b.extensions)),
        hex16(&sorted(nogrease(&a.extensions))),
        hex16(&sorted(nogrease(&b.extensions))),
    );
    check(
        "supported groups",
        nogrease(&a.groups) == nogrease(&b.groups),
        hex16(&a.groups),
        hex16(&b.groups),
    );
    check(
        "key share groups",
        nogrease(&a.key_share_groups) == nogrease(&b.key_share_groups),
        hex16(&a.key_share_groups),
        hex16(&b.key_share_groups),
    );
    check(
        "signature algorithms",
        a.sig_algs == b.sig_algs,
        hex16(&a.sig_algs),
        hex16(&b.sig_algs),
    );
    check(
        "supported versions",
        nogrease(&a.versions) == nogrease(&b.versions),
        hex16(&a.versions),
        hex16(&b.versions),
    );
    check(
        "ALPN",
        a.alpn == b.alpn,
        format!("{:?}", a.alpn),
        format!("{:?}", b.alpn),
    );
    check(
        "cert compression",
        a.cert_compression == b.cert_compression,
        hex16(&a.cert_compression),
        hex16(&b.cert_compression),
    );
    check(
        "GREASE present",
        a.ciphers.iter().any(|x| clienthello::is_grease(*x))
            == b.ciphers.iter().any(|x| clienthello::is_grease(*x)),
        "-".into(),
        "-".into(),
    );
    check(
        "session id (compat mode)",
        (a.session_id_len == 0) == (b.session_id_len == 0),
        a.session_id_len.to_string(),
        b.session_id_len.to_string(),
    );
    println!("HTTP upgrade request");
    check(
        "header names, in order",
        names(&r.http) == names(&c.http),
        names(&r.http).join(","),
        names(&c.http).join(","),
    );
    for h in [
        "user-agent",
        "origin",
        "sec-websocket-extensions",
        "sec-websocket-version",
        "accept-language",
        "accept-encoding",
        "cache-control",
        "pragma",
    ] {
        let norm = |v: Option<String>| {
            if h == "user-agent" {
                v.map(|v| norm_ua(&v))
            } else {
                v
            }
        };
        let (x, y) = (norm(header(&r.http, h)), norm(header(&c.http, h)));
        check(h, x == y, format!("{x:?}"), format!("{y:?}"));
    }
    println!("\nscore: {pass}/{total}");
    Ok(pass == total)
}

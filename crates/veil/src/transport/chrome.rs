//! Chrome-profile WebSocket: BoringSSL (Chrome's own TLS library) configured to
//! send the same ClientHello, HTTP headers and header order as a current Chrome.
//!
//! Only the first hop uses this. Later hops run inside the first hop's encrypted
//! session, so their TLS is never visible to the network.
//!
//! The profile is a snapshot of one Chrome release and must be updated as Chrome
//! changes; `scripts/stealth-compare.sh` measures how close it is.

use super::{ws::DialOpts, Carrier};
use crate::{BoxError, AUTH_HEADER, ENROLL_HEADER};
use futures_util::{future::ready, SinkExt, StreamExt};
use wreq::ws::message::Message;
use wreq::{
    header::{HeaderMap, HeaderName, HeaderValue, OrigHeaderMap},
    Emulation, IntoEmulation,
};
use wreq_util::Profile;

/// The Chrome release being imitated.
const PROFILE: Profile = Profile::Chrome149;

/// Chrome's User-Agent is frozen apart from the platform and major version.
fn user_agent() -> &'static str {
    if cfg!(target_os = "macos") {
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"
    } else if cfg!(target_os = "windows") {
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"
    } else {
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"
    }
}

/// Chrome's TLS and HTTP/1.1 behaviour for a **WebSocket** (not a page load):
/// the profile's TLS settings minus ALPS (Chrome only sends it for h2), and the
/// header set and order Chrome uses for an upgrade request, as captured by
/// `scripts/stealth-compare.sh`.
///
/// Not sent, on purpose: `Sec-WebSocket-Extensions: permessage-deflate`. We would
/// have to decode compressed frames if a proxy accepted it, and the payload is
/// ciphertext that does not compress. Only a TLS terminator can see this header.
fn emulation() -> Emulation {
    let mut emu = PROFILE.into_emulation();
    if let Some(tls) = emu.tls_options.as_mut() {
        tls.alps_protocols = None;
    }
    let mut headers = HeaderMap::new();
    for (k, v) in [
        ("pragma", "no-cache"),
        ("cache-control", "no-cache"),
        ("user-agent", user_agent()),
        ("accept-encoding", "gzip, deflate, br, zstd"),
    ] {
        headers.insert(HeaderName::from_static(k), HeaderValue::from_static(v));
    }
    emu.headers = headers;
    let mut order = OrigHeaderMap::new();
    for name in [
        "Host",
        "Connection",
        "Pragma",
        "Cache-Control",
        "User-Agent",
        "Upgrade",
        "Origin",
        "Sec-WebSocket-Version",
        "Accept-Encoding",
        "Sec-WebSocket-Key",
    ] {
        order.insert(name);
    }
    emu.orig_headers = order;
    emu
}

pub async fn dial(url: &str, opts: &DialOpts<'_>) -> Result<Carrier, BoxError> {
    let mut builder = wreq::Client::builder();
    if let Some(f) = opts.ca_file {
        // System roots plus the extra CA, as for the rustls path.
        let store = wreq::tls::trust::CertStore::builder()
            .set_default_paths()
            .add_stack_pem_certs(std::fs::read(f)?)
            .build()?;
        builder = builder.tls_cert_store(store);
    }
    let client = builder.build()?;

    // A browser opening a WebSocket sends the Origin of the page that opened it:
    // the site's own origin.
    let origin = {
        let rest = url.trim_start_matches("wss://");
        format!("https://{}", rest.split('/').next().unwrap_or(rest))
    };
    let mut req = client
        .websocket(url)
        .emulation(emulation())
        .header("Origin", origin);
    if !opts.token.is_empty() {
        req = req.header(AUTH_HEADER, opts.token);
    }
    if let Some(code) = opts.enroll {
        req = req.header(ENROLL_HEADER, code);
    }
    let ws = req.send().await?.into_websocket().await?;

    let (sink, stream) = ws.split();
    let tx = sink
        .with(|v: Vec<u8>| ready(Ok::<_, wreq::Error>(Message::binary(v))))
        .sink_map_err(BoxError::from);
    let rx = stream
        .take_while(|m| ready(!matches!(m, Ok(Message::Close(_)))))
        .filter_map(|m| {
            ready(match m {
                Ok(Message::Binary(b)) => Some(Ok(b.to_vec())),
                Ok(_) => None,
                Err(e) => Some(Err(BoxError::from(e))),
            })
        });
    Ok(Carrier {
        tx: Box::pin(tx),
        rx: Box::pin(rx),
    })
}

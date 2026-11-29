//! WebSocket carrier.

use super::{BoxedStream, Carrier};
use crate::{BoxError, AUTH_HEADER};
use futures_util::{future::ready, SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::{
    client_async_tls_with_config,
    tungstenite::{client::IntoClientRequest, Message},
    Connector, WebSocketStream,
};

/// Wrap an established WebSocket as a carrier (client or server side).
pub fn carrier<S>(ws: WebSocketStream<S>) -> Carrier
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (sink, stream) = ws.split();
    let tx = sink
        .with(|v: Vec<u8>| ready(Ok::<_, BoxError>(Message::Binary(v.into()))))
        .sink_map_err(|e| e);
    let rx = stream
        .take_while(|m| ready(!matches!(m, Ok(Message::Close(_)))))
        .filter_map(|m| {
            ready(match m {
                Ok(Message::Binary(b)) => Some(Ok(b.to_vec())),
                Ok(_) => None, // ping/pong/text: tungstenite answers pings itself
                Err(e) => Some(Err(BoxError::from(e))),
            })
        });
    Carrier {
        tx: Box::pin(tx),
        rx: Box::pin(rx),
    }
}

/// rustls client config: the web roots plus, optionally, an extra CA bundle (PEM)
/// for private or self-signed deployments.
#[cfg(feature = "tls")]
fn connector(ca_file: Option<&str>) -> Result<Option<Connector>, BoxError> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let mut roots =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(f) = ca_file {
        for cert in CertificateDer::pem_file_iter(f)? {
            roots.add(cert?)?;
        }
    }
    let cfg = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Some(Connector::Rustls(std::sync::Arc::new(cfg))))
}

#[cfg(not(feature = "tls"))]
fn connector(_ca_file: Option<&str>) -> Result<Option<Connector>, BoxError> {
    Ok(None)
}

/// Open a WebSocket to `url` (TLS is added for `wss://`). `connect` is called
/// with `(host, port)` to obtain the underlying stream, so the caller decides
/// whether it is a direct socket or another hop.
pub async fn dial<F, Fut>(
    url: &str,
    token: &str,
    ca_file: Option<&str>,
    direct: bool,
    connect: F,
) -> Result<Carrier, BoxError>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<BoxedStream>>,
{
    // Direct wss:// is the one connection a network can see: make it look like Chrome.
    #[cfg(feature = "chrome")]
    if direct && url.starts_with("wss://") {
        return super::chrome::dial(url, token, ca_file).await;
    }
    let _ = direct;
    let mut req = url.into_client_request()?;
    if !token.is_empty() {
        req.headers_mut().insert(AUTH_HEADER, token.parse()?);
    }
    let uri = req.uri().clone();
    let tls = uri.scheme_str() == Some("wss");
    let host = uri.host().ok_or("url has no host")?.to_owned();
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
    let stream = connect(host, port).await?;
    let (ws, _) = client_async_tls_with_config(req, stream, None, connector(ca_file)?).await?;
    Ok(carrier(ws))
}

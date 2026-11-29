//! WebSocket carrier.

use super::{BoxedStream, Carrier};
use crate::{BoxError, AUTH_HEADER};
use futures_util::{future::ready, SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_tungstenite::{
    client_async_tls,
    tungstenite::{client::IntoClientRequest, Message},
    WebSocketStream,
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

/// Open a WebSocket to `url` over `stream` (TLS is added for `wss://`).
/// `connect` is called with `(host, port)` to obtain the underlying stream, so
/// the caller decides whether it is a direct socket or another hop.
pub async fn dial<F, Fut>(url: &str, token: &str, connect: F) -> Result<Carrier, BoxError>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<BoxedStream>>,
{
    let mut req = url.into_client_request()?;
    if !token.is_empty() {
        req.headers_mut().insert(AUTH_HEADER, token.parse()?);
    }
    let uri = req.uri().clone();
    let tls = uri.scheme_str() == Some("wss");
    let host = uri.host().ok_or("url has no host")?.to_owned();
    let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
    let stream = connect(host, port).await?;
    let (ws, _) = client_async_tls(req, stream).await?;
    Ok(carrier(ws))
}

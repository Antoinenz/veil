//! Raw TCP carrier: Noise messages with a 2-byte length prefix. Fast and simple,
//! but it looks like nothing in particular: use it on networks that do not
//! inspect traffic, and `ws` where they do.

use super::Carrier;
use crate::BoxError;
use bytes::Bytes;
use futures_util::{future::ready, SinkExt, StreamExt};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::codec::{Framed, LengthDelimitedCodec};

pub fn carrier<S>(stream: S) -> Carrier
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let codec = LengthDelimitedCodec::builder()
        .length_field_length(2)
        .max_frame_length(65535)
        .new_codec();
    let (sink, stream) = Framed::new(stream, codec).split();
    let tx = sink
        .with(|v: Vec<u8>| ready(Ok::<_, BoxError>(Bytes::from(v))))
        .sink_map_err(|e| e);
    let rx = stream.map(|m| m.map(|b| b.to_vec()).map_err(BoxError::from));
    Carrier {
        tx: Box::pin(tx),
        rx: Box::pin(rx),
    }
}

//! Bounded, length-prefixed JSON messages between the Devkit CLI and its daemon.
//! One Unix stream represents one foreground command, including pending startup.
use super::config::ServiceConfig;
use futures_util::StreamExt;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{io, path::PathBuf};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_util::codec::{FramedRead, LengthDelimitedCodec};

const MAX_MESSAGE: usize = 64 * 1024;
pub(super) const VERSION: u32 = 1;

#[derive(Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Command {
    Start {
        version: u32,
        state: PathBuf,
        services: Vec<ServiceConfig>,
    },
    Stop,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Response {
    Attached,
    Ready,
    Stopped,
    Error { message: String },
}

pub(super) fn reader<R: AsyncRead>(read: R) -> FramedRead<R, LengthDelimitedCodec> {
    LengthDelimitedCodec::builder()
        .max_frame_length(MAX_MESSAGE)
        .new_read(read)
}
pub(super) async fn read<T: DeserializeOwned>(
    reader: &mut FramedRead<impl AsyncRead + Unpin, LengthDelimitedCodec>,
) -> io::Result<Option<T>> {
    // FramedRead retains partial frames when select! cancels a pending read.
    match reader.next().await {
        Some(bytes) => serde_json::from_slice(&bytes?)
            .map(Some)
            .map_err(io::Error::other),
        None => Ok(None),
    }
}
pub(super) async fn write(
    writer: &mut (impl AsyncWrite + Unpin),
    value: &impl Serialize,
) -> io::Result<()> {
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    if bytes.len() > MAX_MESSAGE {
        return Err(io::Error::other("IPC message too large"));
    }
    writer
        .write_all(&(bytes.len() as u32).to_be_bytes())
        .await?;
    writer.write_all(&bytes).await?;
    writer.flush().await
}

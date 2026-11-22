use std::{
    future::Future,
    io,
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};

use futures_util::future::BoxFuture;
use hyper_util::{
    client::legacy::connect::{Connected, Connection},
    rt::TokioIo,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpStream, UnixStream},
};

/// Combines connection bounds so a backend can return one readable and writable trait object.
pub trait BackendIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> BackendIo for T {}

/// Open one local application connection. Backend addresses never enter Interconnect messages.
pub trait BackendConnector: Send + Sync {
    fn open(&self) -> BoxFuture<'_, io::Result<Box<dyn BackendIo>>>;
}

/// Shared connection factory for one local backend.
/// Clones share the factory and its ID; connections open only when the connector is called.
#[derive(Clone)]
pub struct BackendRef {
    id: u64,
    connector: Arc<dyn BackendConnector>,
}

impl BackendRef {
    pub fn new(connector: impl BackendConnector + 'static) -> Self {
        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        Self {
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
            connector: Arc::new(connector),
        }
    }
    pub fn tcp(address: SocketAddr) -> Self {
        Self::new(Tcp(address))
    }
    pub fn unix(path: impl Into<PathBuf>) -> Self {
        Self::new(Unix(path.into()))
    }

    /// Whether both are clones of one [`BackendRef::new`] result.
    pub(crate) fn same_connector(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

/// Opens a new TCP connection to the stored backend address for each call.
struct Tcp(SocketAddr);
/// Opens a new Unix domain socket connection to the stored backend path for each call.
struct Unix(PathBuf);

impl BackendConnector for Tcp {
    fn open(&self) -> BoxFuture<'_, io::Result<Box<dyn BackendIo>>> {
        Box::pin(
            async move { Ok(Box::new(TcpStream::connect(self.0).await?) as Box<dyn BackendIo>) },
        )
    }
}

impl BackendConnector for Unix {
    fn open(&self) -> BoxFuture<'_, io::Result<Box<dyn BackendIo>>> {
        Box::pin(
            async move { Ok(Box::new(UnixStream::connect(&self.0).await?) as Box<dyn BackendIo>) },
        )
    }
}

/// Adapts a local backend byte stream to Hyper's connection interface.
pub(crate) struct Socket(Box<dyn BackendIo>);
impl Connection for Socket {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_read(cx, buffer)
    }
}
impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().0).poll_write(cx, buffer)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().0).poll_shutdown(cx)
    }
}

/// Tower connection adapter for a backend already selected by application routing.
/// The request URI does not select the destination; the retained backend connector does.
#[derive(Clone)]
pub(crate) struct HttpConnector(pub BackendRef);

impl tower::Service<http::Uri> for HttpConnector {
    type Response = TokioIo<Socket>;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Self::Response>> + Send>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, _: http::Uri) -> Self::Future {
        let backend = self.0.clone();
        Box::pin(async move {
            backend
                .connector
                .open()
                .await
                .map(|io| TokioIo::new(Socket(io)))
        })
    }
}

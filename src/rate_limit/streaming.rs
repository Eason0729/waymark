use crate::rate_limit::{
    RequestPermit,
    scheduling::{QUANTUM, Stream},
};
use bytes::{Buf, Bytes};
use hyper::body::{Body, Frame, SizeHint};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Instant,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Per-body streaming timing counters collected when `debug` logging is active.
#[derive(Default)]
pub struct BodyTiming {
    pub bytes: AtomicU64,
    pub frames: AtomicU64,
    pub inner_waits: AtomicU64,
    pub inner_wait_us: AtomicU64,
    pub sched_waits: AtomicU64,
    pub sched_wait_us: AtomicU64,
}

impl BodyTiming {
    fn record_inner_wait(&self, since: &mut Option<Instant>) {
        if let Some(started) = since.take() {
            self.inner_wait_us
                .fetch_add(started.elapsed().as_micros() as u64, Ordering::Relaxed);
        }
    }
    fn record_sched_wait(&self, since: &mut Option<Instant>) {
        if let Some(started) = since.take() {
            self.sched_wait_us
                .fetch_add(started.elapsed().as_micros() as u64, Ordering::Relaxed);
        }
    }
}

/// Schedules bounded data chunks without polling ahead of the consumer.
/// At most one upstream frame is retained; trailers bypass byte scheduling.
pub struct ScheduledBody<B: Body> {
    inner: Pin<Box<B>>,
    schedule: Stream,
    data: Option<B::Data>,
    ended: bool,
    timing: Option<Arc<BodyTiming>>,
    inner_waiting: Option<Instant>,
    sched_waiting: Option<Instant>,
}
// The upstream body is boxed; buffered data is not structurally pinned.
impl<B: Body> Unpin for ScheduledBody<B> {}
type BodyFrame<B> = Option<Result<Frame<<B as Body>::Data>, <B as Body>::Error>>;

impl<B: Body> ScheduledBody<B> {
    fn new(inner: B, schedule: Stream) -> Self {
        Self {
            inner: Box::pin(inner),
            schedule,
            data: None,
            ended: false,
            timing: None,
            inner_waiting: None,
            sched_waiting: None,
        }
    }
    pub fn ingress(inner: B, permit: RequestPermit) -> Self {
        Self::new(inner, permit.ingress())
    }
    pub fn egress(inner: B, permit: RequestPermit) -> Self {
        Self::new(inner, permit.egress())
    }
    pub fn with_timing(mut self, timing: Option<Arc<BodyTiming>>) -> Self {
        self.timing = timing;
        self
    }
    fn poll_inner(&mut self, cx: &mut Context<'_>) -> Poll<BodyFrame<B>> {
        match self.inner.as_mut().poll_frame(cx) {
            Poll::Ready(ready) => {
                if let Some(timing) = &self.timing {
                    timing.record_inner_wait(&mut self.inner_waiting);
                }
                Poll::Ready(ready)
            }
            Poll::Pending => {
                if let Some(timing) = &self.timing
                    && self.inner_waiting.is_none()
                {
                    self.inner_waiting = Some(Instant::now());
                    timing.inner_waits.fetch_add(1, Ordering::Relaxed);
                }
                Poll::Pending
            }
        }
    }
    fn poll_budget(&mut self, cx: &mut Context<'_>, remaining: usize) -> Poll<usize> {
        match self.schedule.poll_allowance(cx, remaining) {
            Poll::Ready(amount) => {
                if let Some(timing) = &self.timing {
                    timing.record_sched_wait(&mut self.sched_waiting);
                }
                Poll::Ready(amount)
            }
            Poll::Pending => {
                if let Some(timing) = &self.timing
                    && self.sched_waiting.is_none()
                {
                    self.sched_waiting = Some(Instant::now());
                    timing.sched_waits.fetch_add(1, Ordering::Relaxed);
                }
                tracing::trace!(buffered = remaining, "ScheduledBody waiting for allowance");
                Poll::Pending
            }
        }
    }
}
impl<B: Body> Body for ScheduledBody<B>
where
    B::Error: Into<axum::BoxError>,
{
    type Data = Bytes;
    type Error = axum::BoxError;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = self.get_mut();
        if this.ended {
            return Poll::Ready(None);
        }
        if this.data.is_none() {
            match std::task::ready!(this.poll_inner(cx)) {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) if data.has_remaining() => this.data = Some(data),
                    Ok(_) => return Poll::Ready(Some(Ok(Frame::data(Bytes::new())))),
                    Err(frame) => return Poll::Ready(Some(Ok(frame.map_data(|_| Bytes::new())))),
                },
                Some(Err(error)) => {
                    this.ended = true;
                    return Poll::Ready(Some(Err(error.into())));
                }
                None => {
                    this.ended = true;
                    return Poll::Ready(None);
                }
            }
        }
        let remaining = this.data.as_ref().expect("buffered frame").remaining();
        let amount = std::task::ready!(this.poll_budget(cx, remaining));
        let data = this.data.as_mut().expect("buffered frame");
        let chunk = data.copy_to_bytes(amount);
        if !data.has_remaining() {
            this.data = None;
        }
        if let Some(timing) = &this.timing {
            timing
                .bytes
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            timing.frames.fetch_add(1, Ordering::Relaxed);
        }
        tracing::trace!(bytes = chunk.len(), "ScheduledBody yielded chunk");
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }
    fn is_end_stream(&self) -> bool {
        self.ended || (self.data.is_none() && self.inner.is_end_stream())
    }
    fn size_hint(&self) -> SizeHint {
        let buffered = self.data.as_ref().map_or(0, |data| data.remaining() as u64);
        let inner = self.inner.size_hint();
        let mut hint = SizeHint::new();
        hint.set_lower(inner.lower().saturating_add(buffered));
        if let Some(upper) = inner.upper().and_then(|n| n.checked_add(buffered)) {
            hint.set_upper(upper);
        }
        hint
    }
}

/// Schedules both directions of an upgraded stream, retaining one bounded read chunk.
/// A blocked write keeps its remaining allowance without occupying the scheduler queue.
pub struct ScheduledIo<S> {
    inner: S,
    ingress: Stream,
    egress: Stream,
    read_buffer: Box<[u8; QUANTUM]>,
    read_at: usize,
    read_len: usize,
    read_allowance: usize,
    write_allowance: usize,
}
impl<S> ScheduledIo<S> {
    pub fn new(inner: S, permit: RequestPermit) -> Self {
        Self {
            inner,
            ingress: permit.ingress(),
            egress: permit.egress(),
            read_buffer: Box::new([0; QUANTUM]),
            read_at: 0,
            read_len: 0,
            read_allowance: 0,
            write_allowance: 0,
        }
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for ScheduledIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.read_at == this.read_len {
            let mut read = ReadBuf::new(&mut this.read_buffer[..]);
            std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
            this.read_at = 0;
            this.read_len = read.filled().len();
            if this.read_len == 0 {
                return Poll::Ready(Ok(()));
            }
        }
        if this.read_allowance == 0 {
            this.read_allowance = std::task::ready!(
                this.ingress
                    .poll_allowance(cx, this.read_len - this.read_at)
            );
        }
        let amount = this.read_allowance.min(buf.remaining());
        buf.put_slice(&this.read_buffer[this.read_at..this.read_at + amount]);
        this.read_at += amount;
        this.read_allowance -= amount;
        Poll::Ready(Ok(()))
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for ScheduledIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.write_allowance == 0 {
            this.write_allowance = std::task::ready!(this.egress.poll_allowance(cx, buf.len()));
        }
        let amount = this.write_allowance.min(buf.len());
        let written = std::task::ready!(Pin::new(&mut this.inner).poll_write(cx, &buf[..amount]))?;
        this.write_allowance -= written;
        Poll::Ready(Ok(written))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl RequestPermit {
    pub fn request_body(&self, body: axum::body::Body) -> axum::body::Body {
        axum::body::Body::new(ScheduledBody::ingress(body, self.clone()))
    }
    pub fn response_body(&self, body: axum::body::Body) -> axum::body::Body {
        axum::body::Body::new(ScheduledBody::egress(body, self.clone()))
    }
}

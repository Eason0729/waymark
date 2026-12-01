use axum::body::{Body, Bytes};
use futures_util::{StreamExt, stream};
use http_body_util::BodyExt;
use hyper::body::Body as HttpBody;
use std::{
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt};
use waymark::rate_limit::{RateLimiter, ScheduledIo, Traffic};

const CHUNK: usize = 16 * 1024;
fn ip(n: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, n])
}

#[tokio::test(start_paused = true)]
async fn both_directions_split_large_frames_and_preserve_size_hints() {
    let limiter = RateLimiter::default();
    let permit = limiter
        .request(ip(1))
        .unwrap()
        .classify(Traffic::Authenticated)
        .unwrap();
    for mut body in [
        permit.request_body(Body::from(vec![7; 2 * CHUNK + 9])),
        permit.response_body(Body::from(vec![7; 2 * CHUNK + 9])),
    ] {
        let start = tokio::time::Instant::now();
        let mut remaining = 2 * CHUNK + 9;
        while let Some(frame) = body.frame().await {
            let data = frame.unwrap().into_data().unwrap();
            assert!(!data.is_empty() && data.len() <= CHUNK);
            assert!(data.iter().all(|byte| *byte == 7));
            remaining -= data.len();
            assert_eq!(body.size_hint().exact(), Some(remaining as u64));
        }
        assert_eq!(remaining, 0);
        assert!(body.is_end_stream());
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}

#[tokio::test(start_paused = true)]
async fn anonymous_transfers_have_no_fixed_byte_rate_ceiling() {
    let limiter = RateLimiter::default();
    let permit = limiter
        .request(ip(1))
        .unwrap()
        .classify(Traffic::Unauthenticated)
        .unwrap();
    for response in [false, true] {
        let source = Body::from_stream(stream::iter(
            (0..512).map(|_| Ok::<_, std::io::Error>(Bytes::from_static(&[0; CHUNK]))),
        ));
        let mut body = if response {
            permit.response_body(source)
        } else {
            permit.request_body(source)
        };
        let start = tokio::time::Instant::now();
        let mut received = 0;
        while let Some(frame) = body.frame().await {
            received += frame.unwrap().into_data().unwrap().len();
        }
        assert_eq!(received, 8 * 1024 * 1024);
        assert_eq!(start.elapsed(), Duration::ZERO);
    }
}

#[tokio::test]
async fn scheduling_does_not_prefetch_the_next_upstream_frame() {
    let limiter = RateLimiter::default();
    let permit = limiter
        .request(ip(1))
        .unwrap()
        .classify(Traffic::Authenticated)
        .unwrap();
    let polled = Arc::new(AtomicUsize::new(0));
    let frames =
        stream::iter([Bytes::from(vec![1; 2 * CHUNK]), Bytes::from_static(b"tail")]).map({
            let polled = polled.clone();
            move |data| {
                polled.fetch_add(1, Ordering::Relaxed);
                Ok::<_, std::io::Error>(data)
            }
        });
    let mut body = permit.response_body(Body::from_stream(frames));
    for _ in 0..2 {
        assert_eq!(
            body.frame()
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap()
                .len(),
            CHUNK
        );
        assert_eq!(polled.load(Ordering::Relaxed), 1);
    }
    assert_eq!(
        body.frame().await.unwrap().unwrap().into_data().unwrap(),
        "tail"
    );
    assert_eq!(polled.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn trailers_and_body_errors_are_preserved() {
    let limiter = RateLimiter::default();
    let permit = limiter
        .request(ip(1))
        .unwrap()
        .classify(Traffic::Authenticated)
        .unwrap();
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-checksum", "checksum".parse().unwrap());
    let source = http_body_util::StreamBody::new(stream::iter([
        Ok::<_, std::io::Error>(hyper::body::Frame::data(Bytes::from_static(b"data"))),
        Ok(hyper::body::Frame::trailers(trailers.clone())),
        Err(std::io::Error::other("source failed")),
    ]));
    let mut body = permit.response_body(Body::new(source));
    assert_eq!(
        body.frame().await.unwrap().unwrap().into_data().unwrap(),
        "data"
    );
    assert_eq!(
        body.frame()
            .await
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap(),
        trailers
    );
    assert!(
        body.frame()
            .await
            .unwrap()
            .unwrap_err()
            .to_string()
            .contains("source failed")
    );
    assert!(body.frame().await.is_none());
}

#[tokio::test]
async fn idle_and_cancelled_streams_do_not_block_ready_streams_in_either_direction() {
    let limiter = RateLimiter::default();
    let permit = limiter
        .request(ip(1))
        .unwrap()
        .classify(Traffic::Authenticated)
        .unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let mut cancelled = permit.request_body(Body::from(vec![0; CHUNK * 2]));
    assert!(Pin::new(&mut cancelled).poll_frame(&mut cx).is_pending());
    let mut idle = permit.request_body(Body::from_stream(stream::pending::<
        Result<Bytes, std::io::Error>,
    >()));
    assert!(Pin::new(&mut idle).poll_frame(&mut cx).is_pending());
    drop(cancelled);
    let mut paused = permit.request_body(Body::from("paused"));
    assert!(Pin::new(&mut paused).poll_frame(&mut cx).is_pending());
    for body in [
        permit.request_body(Body::from("ready")),
        permit.response_body(Body::from("ready")),
    ] {
        let data = tokio::time::timeout(Duration::from_secs(1), body.collect())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(data.to_bytes(), "ready");
    }
}

#[tokio::test]
async fn upgraded_streams_preserve_both_directions_under_partial_io() {
    let limiter = RateLimiter::default();
    let permit = limiter
        .request(ip(1))
        .unwrap()
        .classify(Traffic::Authenticated)
        .unwrap();
    // Small buffers force partial writes and repeated downstream backpressure.
    let (transport, peer) = tokio::io::duplex(23);
    let (mut reader, mut writer) = tokio::io::split(ScheduledIo::new(transport, permit));
    let (mut peer_reader, mut peer_writer) = tokio::io::split(peer);
    let upload = vec![1; CHUNK * 2 + 7];
    let download = vec![2; CHUNK * 2 + 9];
    let exchange = async {
        let (received, sent, (), ()) = tokio::join!(
            async {
                let mut data = Vec::new();
                reader.read_to_end(&mut data).await.unwrap();
                data
            },
            async {
                let mut data = Vec::new();
                peer_reader.read_to_end(&mut data).await.unwrap();
                data
            },
            async {
                writer.write_all(&download).await.unwrap();
                writer.shutdown().await.unwrap();
            },
            async {
                peer_writer.write_all(&upload).await.unwrap();
                peer_writer.shutdown().await.unwrap();
            },
        );
        assert_eq!(received, upload);
        assert_eq!(sent, download);
    };
    tokio::time::timeout(Duration::from_secs(3), exchange)
        .await
        .unwrap();
}

#[tokio::test]
async fn a_blocked_upgraded_writer_does_not_stall_other_streams() {
    let limiter = RateLimiter::default();
    let permit = limiter
        .request(ip(1))
        .unwrap()
        .classify(Traffic::Authenticated)
        .unwrap();
    let (transport, _blocked_peer) = tokio::io::duplex(1);
    let mut io = ScheduledIo::new(transport, permit.clone());
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        Pin::new(&mut io)
            .poll_write(&mut cx, &[1; CHUNK])
            .is_pending()
    );
    assert!(matches!(
        Pin::new(&mut io).poll_write(&mut cx, &[1; CHUNK]),
        Poll::Ready(Ok(1))
    ));
    assert!(
        Pin::new(&mut io)
            .poll_write(&mut cx, &[1; CHUNK])
            .is_pending()
    );
    let body = permit.response_body(Body::from("ready"));
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(1), body.collect())
            .await
            .unwrap()
            .unwrap()
            .to_bytes(),
        "ready"
    );
}

#[test]
fn byte_fairness_does_not_depend_on_upstream_frame_size() {
    let limiter = RateLimiter::default();
    let a = limiter
        .request(ip(1))
        .unwrap()
        .classify(Traffic::Authenticated)
        .unwrap();
    let b = limiter
        .request(ip(2))
        .unwrap()
        .classify(Traffic::Authenticated)
        .unwrap();
    let frames =
        stream::iter((0..8 * CHUNK).map(|_| Ok::<_, std::io::Error>(Bytes::from_static(b"x"))));
    let mut small_frames = a.request_body(Body::from_stream(frames));
    let mut large_frames = b.request_body(Body::from(vec![0; 8 * CHUNK]));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut small_frames).poll_frame(&mut cx).is_pending());
    assert!(Pin::new(&mut large_frames).poll_frame(&mut cx).is_pending());
    for _ in 0..4 {
        for body in [&mut small_frames, &mut large_frames] {
            let mut received = 0;
            while let Poll::Ready(Some(frame)) = Pin::new(&mut *body).poll_frame(&mut cx) {
                received += frame.unwrap().into_data().unwrap().len();
            }
            assert_eq!(received, CHUNK);
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_streams_share_one_ip_quantum_while_another_ip_is_ready() {
    use tokio::sync::{mpsc, oneshot};

    let limiter = RateLimiter::default();
    let many = limiter
        .request(ip(1))
        .unwrap()
        .classify(Traffic::Authenticated)
        .unwrap();
    let one = limiter
        .request(ip(2))
        .unwrap()
        .classify(Traffic::Authenticated)
        .unwrap();
    let mut paused = many.response_body(Body::from(vec![0; CHUNK]));
    let mut cx = Context::from_waker(Waker::noop());
    assert!(Pin::new(&mut paused).poll_frame(&mut cx).is_pending());

    let (grant_queued, queued) = oneshot::channel();
    let (take_grant, take) = oneshot::channel();
    let single = tokio::spawn(async move {
        let mut body = one.response_body(Body::from(vec![0; CHUNK * 2]));
        let first = body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap()
            .len();
        assert_eq!(first, CHUNK);
        grant_queued.send(()).unwrap();
        take.await.unwrap();
        body.frame()
            .await
            .unwrap()
            .unwrap()
            .into_data()
            .unwrap()
            .len()
    });
    queued.await.unwrap();

    let (polled, mut attempts) = mpsc::channel(8);
    let mut workers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let mut body = many.response_body(Body::from(vec![0; CHUNK]));
        let polled = polled.clone();
        workers.spawn(async move {
            let frame = body.frame();
            tokio::pin!(frame);
            assert!(futures_util::poll!(&mut frame).is_pending());
            let can_pass = futures_util::poll!(&mut frame).is_ready();
            polled.send(can_pass).await.unwrap();
            assert!(
                !can_pass,
                "another stream cannot bypass its IP's outstanding grant"
            );
            frame.await.unwrap().unwrap().into_data().unwrap().len()
        });
    }
    drop(polled);

    tokio::time::timeout(Duration::from_secs(2), async {
        for _ in 0..8 {
            assert_eq!(attempts.recv().await, Some(false));
        }
        take_grant.send(()).unwrap();
        assert_eq!(single.await.unwrap(), CHUNK);
        drop(paused);
        for _ in 0..8 {
            assert_eq!(workers.join_next().await.unwrap().unwrap(), CHUNK);
        }
    })
    .await
    .unwrap();
}

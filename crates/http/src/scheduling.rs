//! Byte scheduling at the application boundary, independent of link capacity.
//!
//! Each IP receives one quantum per round; its ready streams rotate within that turn.
//! Chunks can be split, so a grant never exceeds the IP's remaining credit.
//! Only pending grants are queued. Blocked I/O holds no place in the queue.
use std::{
    collections::VecDeque,
    net::IpAddr,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

pub(crate) const QUANTUM: usize = 16 * 1024;

#[derive(Clone, Default)]
pub(crate) struct Scheduler(Arc<Mutex<VecDeque<IpQueue>>>);

struct IpQueue {
    ip: IpAddr,
    byte_credit: usize,
    pending_requests: VecDeque<Arc<Mutex<ByteRequest>>>,
}

struct ByteRequest {
    requested_bytes: usize,
    granted_bytes: Option<usize>,
    waker: Waker,
}

/// Scheduling state for one stream. Dropping it cancels its pending byte request.
pub(crate) struct Stream {
    scheduler: Scheduler,
    ip: IpAddr,
    pending: Option<Arc<Mutex<ByteRequest>>>,
}

fn next_waker(queue: &VecDeque<IpQueue>) -> Option<Waker> {
    queue
        .iter()
        .find_map(|ip_queue| ip_queue.pending_requests.front())
        .map(|request| request.lock().expect("stream byte request").waker.clone())
}

impl Scheduler {
    pub(crate) fn stream(&self, ip: IpAddr) -> Stream {
        Stream {
            scheduler: self.clone(),
            ip,
            pending: None,
        }
    }

    fn dispatch(&self, caller: &Arc<Mutex<ByteRequest>>) {
        let mut queue = self.0.lock().expect("stream scheduler");
        // An empty front entry preserves credit for an immediately ready next frame.
        // Another waiter skips it rather than waiting for that stream to become ready.
        while queue
            .front()
            .is_some_and(|ip_queue| ip_queue.pending_requests.is_empty())
        {
            queue.pop_front();
        }
        let Some(mut ip_queue) = queue.pop_front() else {
            return;
        };
        let stream = ip_queue.pending_requests.pop_front().expect("ready stream");
        let mut request = stream.lock().expect("stream byte request");
        let amount = request.requested_bytes.min(ip_queue.byte_credit);
        request.granted_bytes = Some(amount);
        ip_queue.byte_credit -= amount;
        let wake = (!Arc::ptr_eq(&stream, caller)).then(|| request.waker.clone());
        drop(request);
        if ip_queue.byte_credit == 0 {
            if !ip_queue.pending_requests.is_empty() {
                ip_queue.byte_credit = QUANTUM;
                queue.push_back(ip_queue);
            }
        } else {
            queue.push_front(ip_queue);
        }
        // A granted stream may stop being polled (for example during reauthentication).
        // Wake the next waiter independently so it cannot block the queue.
        let next = next_waker(&queue);
        drop(queue);
        if let Some(waker) = wake {
            waker.wake();
        }
        if let Some(waker) = next {
            waker.wake();
        }
    }

    /// Reuse credit when the same IP has more data ready without yielding or blocking.
    fn continue_turn(&self, ip: IpAddr, amount: usize) -> Option<usize> {
        let mut queue = self.0.lock().expect("stream scheduler");
        let front = queue.front_mut()?;
        if front.ip != ip || !front.pending_requests.is_empty() {
            return None;
        }
        let amount = amount.min(front.byte_credit);
        front.byte_credit -= amount;
        let next = if front.byte_credit == 0 {
            queue.pop_front();
            next_waker(&queue)
        } else {
            None
        };
        drop(queue);
        if let Some(waker) = next {
            waker.wake();
        }
        Some(amount)
    }
}

impl Stream {
    pub(crate) fn poll_allowance(&mut self, cx: &mut Context<'_>, amount: usize) -> Poll<usize> {
        if let Some(pending) = &self.pending {
            let granted_bytes = {
                let mut request = pending.lock().expect("stream byte request");
                request.waker.clone_from(cx.waker());
                request.granted_bytes.take()
            };
            let granted_bytes = granted_bytes.or_else(|| {
                self.scheduler.dispatch(pending);
                pending
                    .lock()
                    .expect("stream byte request")
                    .granted_bytes
                    .take()
            });
            if let Some(amount) = granted_bytes {
                self.pending = None;
                return Poll::Ready(amount);
            }
            return Poll::Pending;
        }
        debug_assert!(amount > 0);
        if let Some(amount) = self.scheduler.continue_turn(self.ip, amount) {
            return Poll::Ready(amount);
        }
        let pending = Arc::new(Mutex::new(ByteRequest {
            requested_bytes: amount.min(QUANTUM),
            granted_bytes: None,
            waker: cx.waker().clone(),
        }));
        let mut queue = self.scheduler.0.lock().expect("stream scheduler");
        if let Some(ip_queue) = queue.iter_mut().find(|ip_queue| ip_queue.ip == self.ip) {
            ip_queue.pending_requests.push_back(pending.clone());
        } else {
            queue.push_back(IpQueue {
                ip: self.ip,
                byte_credit: QUANTUM,
                pending_requests: VecDeque::from([pending.clone()]),
            });
        }
        self.pending = Some(pending);
        drop(queue);
        // Yield once before dispatch, allowing other ready streams to enqueue.
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let mut queue = self.scheduler.0.lock().expect("stream scheduler");
        if let Some(pending) = &self.pending {
            for ip_queue in queue.iter_mut() {
                ip_queue
                    .pending_requests
                    .retain(|stream| !Arc::ptr_eq(stream, pending));
            }
        }
        queue.retain(|ip_queue| ip_queue.ip != self.ip || !ip_queue.pending_requests.is_empty());
        let next = next_waker(&queue);
        drop(queue);
        if let Some(waker) = next {
            waker.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        task::Wake,
    };

    #[derive(Default)]
    struct WakeCount(AtomicUsize);
    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    #[test]
    fn multiple_streams_do_not_buy_an_ip_extra_byte_credit() {
        let scheduler = Scheduler::default();
        let mut a = scheduler.stream(ip(1));
        let mut b = scheduler.stream(ip(1));
        let mut c = scheduler.stream(ip(1));
        let mut other = scheduler.stream(ip(2));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(a.poll_allowance(&mut cx, QUANTUM / 2).is_pending());
        assert!(b.poll_allowance(&mut cx, QUANTUM / 2).is_pending());
        assert!(c.poll_allowance(&mut cx, QUANTUM).is_pending());
        assert!(other.poll_allowance(&mut cx, QUANTUM).is_pending());
        // Two half-quantum chunks consume IP 1's entire turn, then IP 2 progresses.
        assert!(other.poll_allowance(&mut cx, QUANTUM).is_pending());
        assert!(other.poll_allowance(&mut cx, QUANTUM).is_pending());
        assert_eq!(other.poll_allowance(&mut cx, QUANTUM), Poll::Ready(QUANTUM));
        assert_eq!(
            a.poll_allowance(&mut cx, QUANTUM / 2),
            Poll::Ready(QUANTUM / 2)
        );
        assert_eq!(
            b.poll_allowance(&mut cx, QUANTUM / 2),
            Poll::Ready(QUANTUM / 2)
        );
        assert_eq!(c.poll_allowance(&mut cx, QUANTUM), Poll::Ready(QUANTUM));
    }

    #[test]
    fn a_granted_stream_need_not_be_polled_for_the_next_stream_to_progress() {
        let scheduler = Scheduler::default();
        let mut paused = scheduler.stream(ip(1));
        let mut ready = scheduler.stream(ip(2));
        let wake = Arc::new(WakeCount::default());
        let waker = Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(paused.poll_allowance(&mut cx, QUANTUM).is_pending());
        assert!(ready.poll_allowance(&mut cx, QUANTUM).is_pending());
        let before = wake.0.load(Ordering::Relaxed);
        assert!(ready.poll_allowance(&mut cx, QUANTUM).is_pending());
        assert!(wake.0.load(Ordering::Relaxed) > before);
        assert_eq!(ready.poll_allowance(&mut cx, QUANTUM), Poll::Ready(QUANTUM));
        drop(paused);
        assert!(scheduler.0.lock().unwrap().is_empty());
    }

    #[test]
    fn cancelling_the_first_waiter_wakes_and_unblocks_the_next() {
        let scheduler = Scheduler::default();
        let mut cancelled = scheduler.stream(ip(1));
        let mut next = scheduler.stream(ip(2));
        let wake = Arc::new(WakeCount::default());
        let waker = Waker::from(wake.clone());
        let mut cx = Context::from_waker(&waker);
        assert!(cancelled.poll_allowance(&mut cx, QUANTUM).is_pending());
        assert!(next.poll_allowance(&mut cx, QUANTUM).is_pending());
        let before = wake.0.load(Ordering::Relaxed);
        drop(cancelled);
        assert!(wake.0.load(Ordering::Relaxed) > before);
        assert_eq!(next.poll_allowance(&mut cx, QUANTUM), Poll::Ready(QUANTUM));
        assert!(scheduler.0.lock().unwrap().is_empty());
    }
}

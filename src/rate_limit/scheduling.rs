//! Round-robin byte scheduling by IP, with FIFO requests within each IP.
//! The queue contains pending or unclaimed grants. Idle streams hold no queue position.
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    sync::{Arc, Mutex},
    task::{Context, Poll, Waker},
};

pub(crate) const QUANTUM: usize = 16 * 1024;

#[derive(Clone, Default)]
pub(crate) struct Scheduler(Arc<Mutex<Schedule>>);

#[derive(Default)]
struct Schedule {
    queue: VecDeque<IpQueue>,
    /// Credit for immediately ready frames in the last IP's turn.
    turn: Option<(IpAddr, usize)>,
    /// Granted but unclaimed bytes, by request ID.
    granted: HashMap<u64, usize>,
    next_id: u64,
}

struct IpQueue {
    ip: IpAddr,
    unclaimed: usize,
    pending: VecDeque<ByteRequest>,
}

struct ByteRequest {
    id: u64,
    requested: usize,
    waker: Waker,
}

/// Scheduling state for one stream. Dropping it cancels its pending byte request.
pub(crate) struct Stream {
    scheduler: Scheduler,
    ip: IpAddr,
    /// The ID of the stream's queued or granted request.
    pending: Option<u64>,
}

impl Schedule {
    fn entry(&mut self, ip: IpAddr) -> &mut IpQueue {
        let index = self
            .queue
            .iter()
            .position(|entry| entry.ip == ip)
            .unwrap_or_else(|| {
                self.queue.push_back(IpQueue {
                    ip,
                    unclaimed: 0,
                    pending: VecDeque::new(),
                });
                self.queue.len() - 1
            });
        &mut self.queue[index]
    }

    fn first_ready(&self) -> Option<usize> {
        let ready = |entry: &IpQueue| entry.unclaimed < QUANTUM && !entry.pending.is_empty();
        // Keep serving the current IP while its FIFO has requests and credit.
        self.turn
            .and_then(|(ip, _)| {
                self.queue
                    .iter()
                    .position(|entry| entry.ip == ip && ready(entry))
            })
            .or_else(|| self.queue.iter().position(ready))
    }

    fn next_waker(&self) -> Option<Waker> {
        let head = self.queue[self.first_ready()?].pending.front()?;
        Some(head.waker.clone())
    }

    fn charge(&mut self, ip: IpAddr, requested: usize) -> usize {
        let credit = self
            .turn
            .filter(|(active, _)| *active == ip)
            .map_or(QUANTUM, |(_, credit)| credit);
        let amount = requested.min(credit);
        self.turn = (amount < credit).then_some((ip, credit - amount));
        amount
    }

    fn remove_idle(&mut self, ip: IpAddr) {
        if let Some(index) = self.queue.iter().position(|entry| entry.ip == ip)
            && self.queue[index].unclaimed == 0
            && self.queue[index].pending.is_empty()
        {
            self.queue.remove(index);
        }
    }

    /// A ready frame may finish an existing turn without reenqueuing or passing same-IP waiters.
    fn continue_turn(&mut self, ip: IpAddr, requested: usize) -> Option<usize> {
        if self.turn.is_none_or(|(active, _)| active != ip) {
            return None;
        }
        let entry = self.queue.iter().find(|entry| entry.ip == ip);
        let limit = match entry {
            Some(entry) if !entry.pending.is_empty() || entry.unclaimed == QUANTUM => return None,
            Some(entry) => QUANTUM - entry.unclaimed,
            None => QUANTUM,
        };
        let amount = self.charge(ip, requested.min(limit));
        if self.turn.is_none()
            && let Some(index) = self.queue.iter().position(|entry| entry.ip == ip)
        {
            let entry = self.queue.remove(index).expect("current turn");
            self.queue.push_back(entry);
        }
        Some(amount)
    }

    /// Grant the head request of the ready IP at `index`; returns its waker unless it is
    /// the caller's own request.
    fn dispatch(&mut self, index: usize, caller: u64) -> Option<Waker> {
        let entry = &mut self.queue[index];
        let ip = entry.ip;
        let limit = QUANTUM - entry.unclaimed;
        let request = entry.pending.pop_front().expect("ready stream");
        let amount = self.charge(ip, request.requested.min(limit));
        self.queue[index].unclaimed += amount;
        self.granted.insert(request.id, amount);
        if self.turn.is_none() {
            let entry = self.queue.remove(index).expect("current turn");
            self.queue.push_back(entry);
        }
        (request.id != caller).then_some(request.waker)
    }

    fn claim(&mut self, ip: IpAddr, id: u64) -> Option<usize> {
        let amount = self.granted.remove(&id)?;
        self.entry(ip).unclaimed -= amount;
        self.remove_idle(ip);
        Some(amount)
    }
}

impl Scheduler {
    pub(crate) fn stream(&self, ip: IpAddr) -> Stream {
        Stream {
            scheduler: self.clone(),
            ip,
            pending: None,
        }
    }
}

impl Stream {
    pub(crate) fn poll_allowance(&mut self, cx: &mut Context<'_>, amount: usize) -> Poll<usize> {
        debug_assert!(amount > 0);
        let mut schedule = self.scheduler.0.lock().expect("stream scheduler");
        let Some(pending) = self.pending else {
            if let Some(amount) = schedule.continue_turn(self.ip, amount) {
                return Poll::Ready(amount);
            }
            let id = schedule.next_id;
            schedule.next_id += 1;
            let request = ByteRequest {
                id,
                requested: amount.min(QUANTUM),
                waker: cx.waker().clone(),
            };
            if let Some((ip, _)) = schedule.turn
                && ip != self.ip
                && schedule.queue.is_empty()
            {
                schedule.turn = None;
            }
            schedule.entry(self.ip).pending.push_back(request);
            self.pending = Some(id);
            let eligible = schedule.first_ready().is_some();
            drop(schedule);
            // Yield once before dispatch so other ready streams can queue.
            if eligible {
                cx.waker().wake_by_ref();
            }
            return Poll::Pending;
        };

        if let Some(request) = schedule
            .entry(self.ip)
            .pending
            .iter_mut()
            .find(|request| request.id == pending)
        {
            request.waker.clone_from(cx.waker());
        }
        if let Some(amount) = schedule.claim(self.ip, pending) {
            self.pending = None;
            let next = schedule.next_waker();
            drop(schedule);
            if let Some(next) = next {
                next.wake();
            }
            return Poll::Ready(amount);
        }
        let mut wakers = Vec::new();
        let mut granted = None;
        while granted.is_none()
            && let Some(index) = schedule.first_ready()
        {
            if let Some(wake) = schedule.dispatch(index, pending) {
                wakers.push(wake);
            }
            granted = schedule.claim(self.ip, pending);
        }
        if granted.is_some() {
            self.pending = None;
        }
        if let Some(next) = schedule.next_waker() {
            wakers.push(next);
        }
        drop(schedule);
        for waker in wakers {
            waker.wake();
        }
        granted.map_or(Poll::Pending, Poll::Ready)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let Some(pending) = self.pending else { return };
        let mut schedule = self.scheduler.0.lock().expect("stream scheduler");
        if schedule.claim(self.ip, pending).is_none() {
            schedule
                .entry(self.ip)
                .pending
                .retain(|request| request.id != pending);
            schedule.remove_idle(self.ip);
        }
        let next = schedule.next_waker();
        drop(schedule);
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

    #[tokio::test]
    async fn an_idle_ip_starts_a_new_turn_after_another_ip_progresses() {
        let scheduler = Scheduler::default();
        let mut small = scheduler.stream(ip(1));
        let mut large = scheduler.stream(ip(2));
        let (first, received) = tokio::sync::oneshot::channel();
        let (second, resume) = tokio::sync::oneshot::channel();

        let a = tokio::spawn(async move {
            let allowed = std::future::poll_fn(|cx| small.poll_allowance(cx, 100)).await;
            assert_eq!(allowed, 100);
            first.send(()).unwrap();
            resume.await.unwrap();
            let next = std::future::poll_fn(|cx| small.poll_allowance(cx, QUANTUM)).await;
            assert_eq!(next, QUANTUM);
        });
        let b = tokio::spawn(async move {
            received.await.unwrap();
            let allowed = std::future::poll_fn(|cx| large.poll_allowance(cx, QUANTUM)).await;
            assert_eq!(allowed, QUANTUM);
            second.send(()).unwrap();
        });
        a.await.unwrap();
        b.await.unwrap();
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
        // Two half-quantum chunks consume IP 1's entire turn, then IP 2 progresses;
        // IP 1's third stream stays blocked until IP 1 claims its outstanding grant.
        assert_eq!(other.poll_allowance(&mut cx, QUANTUM), Poll::Ready(QUANTUM));
        assert!(c.poll_allowance(&mut cx, QUANTUM).is_pending());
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
        let paused_wake = Arc::new(WakeCount::default());
        let paused_waker = Waker::from(paused_wake.clone());
        let mut paused_cx = Context::from_waker(&paused_waker);
        let mut ready_cx = Context::from_waker(Waker::noop());
        assert!(paused.poll_allowance(&mut paused_cx, QUANTUM).is_pending());
        assert!(ready.poll_allowance(&mut ready_cx, QUANTUM).is_pending());
        let before = paused_wake.0.load(Ordering::Relaxed);
        assert_eq!(
            ready.poll_allowance(&mut ready_cx, QUANTUM),
            Poll::Ready(QUANTUM)
        );
        assert!(paused_wake.0.load(Ordering::Relaxed) > before);
        drop(paused);
        drop(ready);
        assert!(scheduler.0.lock().unwrap().queue.is_empty());
    }

    #[test]
    fn paused_sub_quantum_streams_do_not_stall_another_ip() {
        let scheduler = Scheduler::default();
        let mut paused_a = scheduler.stream(ip(1));
        let mut paused_b = scheduler.stream(ip(1));
        let mut ready = scheduler.stream(ip(2));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(paused_a.poll_allowance(&mut cx, QUANTUM / 2).is_pending());
        assert!(paused_b.poll_allowance(&mut cx, QUANTUM / 2).is_pending());
        assert!(ready.poll_allowance(&mut cx, QUANTUM).is_pending());
        assert_eq!(ready.poll_allowance(&mut cx, QUANTUM), Poll::Ready(QUANTUM));
        drop(paused_a);
        drop(paused_b);
        drop(ready);
        assert!(scheduler.0.lock().unwrap().queue.is_empty());
    }

    #[test]
    fn continue_turn_rotates_ip_when_exhausting_turn() {
        let scheduler = Scheduler::default();
        let mut a = scheduler.stream(ip(1));
        let mut b = scheduler.stream(ip(1));
        let mut c = scheduler.stream(ip(1));
        let mut other = scheduler.stream(ip(2));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(a.poll_allowance(&mut cx, QUANTUM / 2).is_pending());
        assert!(other.poll_allowance(&mut cx, QUANTUM).is_pending());
        // Grant `a` without claiming it yet, leaving IP 1 in `queue` with `unclaimed == QUANTUM / 2`
        // and `turn == Some((ip(1), QUANTUM / 2))`.
        {
            let mut schedule = scheduler.0.lock().unwrap();
            let pending = a.pending.unwrap();
            let _ = schedule.dispatch(0, pending);
        }
        // `b` finishes IP 1's remaining credit via `continue_turn`, rotating IP 1 behind IP 2.
        assert_eq!(
            b.poll_allowance(&mut cx, QUANTUM / 2),
            Poll::Ready(QUANTUM / 2)
        );
        assert_eq!(scheduler.0.lock().unwrap().queue[0].ip, ip(2));
        // A new request `c` from IP 1 must queue behind IP 2 rather than taking another turn first.
        assert!(c.poll_allowance(&mut cx, QUANTUM / 2).is_pending());
        assert_eq!(other.poll_allowance(&mut cx, QUANTUM), Poll::Ready(QUANTUM));
        assert_eq!(
            a.poll_allowance(&mut cx, QUANTUM / 2),
            Poll::Ready(QUANTUM / 2)
        );
        assert_eq!(
            c.poll_allowance(&mut cx, QUANTUM / 2),
            Poll::Ready(QUANTUM / 2)
        );
        assert!(scheduler.0.lock().unwrap().queue.is_empty());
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
        drop(next);
        assert!(scheduler.0.lock().unwrap().queue.is_empty());
    }
}

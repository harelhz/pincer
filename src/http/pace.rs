//! Request pacing: the user's --rate, plus an automatic slow-down when the
//! server asks for one or connections fail in bulk.
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

/// The first slow-down goes to at most 200 requests per second, each further one halves that.
const FIRST_GAP: Duration = Duration::from_millis(5);
const MAX_GAP: Duration = Duration::from_secs(5);
/// No server gets to stop the run for longer than this at once.
const MAX_PAUSE: Duration = Duration::from_secs(60);
/// How long everything must go well before the pace picks up again.
const CALM: Duration = Duration::from_secs(3);
/// This many failures, and more failures than answers, are "in bulk".
const BULK: u64 = 20;

/// Why to slow down, and with it what helps.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Trouble {
    /// The server says that there are too many requests: send fewer.
    Busy,
    /// Connections fail. Most often there are too many at once, so close some first.
    Lost,
}

impl Trouble {
    /// How long to wait in vain before giving up. Limits often count per minute.
    fn patience(self) -> Duration { Duration::from_secs(match self { Self::Busy => 120, Self::Lost => 30 }) }
}

pub struct Pace {
    /// Nanoseconds between requests: what the user asked for, and what is used now. 0 is no limit.
    floor: u64,
    gap: AtomicU64,
    /// Workers at full speed, and how many of them may run now.
    most: usize,
    workers: AtomicUsize,
    sent: AtomicU64,
    good: AtomicU64,
    bad: AtomicU64,
    /// Below full speed now, and at any time.
    slow: AtomicBool,
    slowed: AtomicBool,
    state: Mutex<State>,
}

struct State {
    next: Instant,
    /// End of the last pause, or the last time the pace picked up.
    changed: Instant,
    /// The same before the last slow-down. Answers to requests since then may still be on their way.
    before: Instant,
    why: Trouble,
    /// Slow-downs without a single ordinary answer in between, and the time spent waiting in them.
    strikes: u32,
    waited: Duration,
}

/// What to tell the user about a slow-down.
pub struct Slowed {
    pub first: bool,
    pub pause: Duration,
    /// Waiting has not helped, so this is the end.
    pub over: bool,
    limit: Option<f64>,
    workers: usize,
}

impl std::fmt::Display for Slowed {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self.limit {
            Some(r) if r >= 1.5 => write!(f, "slowing down to {r:.0} requests per second or less")?,
            Some(_) => f.write_str("slowing down to one request per second or less")?,
            None if self.workers > 1 => write!(f, "going on with {} connections", self.workers)?,
            None => f.write_str("going on with a single connection")?,
        }
        if self.pause > Duration::from_secs(4) { write!(f, " after {} seconds", self.pause.as_secs())?; }
        Ok(())
    }
}

impl Pace {
    pub fn new(rate: Option<u32>, workers: usize) -> Self {
        let floor = rate.filter(|r| *r > 0).map_or(0, |r| 1_000_000_000 / u64::from(r));
        let (now, zero, no) = (Instant::now(), || AtomicU64::new(0), || AtomicBool::new(false));
        let state = State { next: now, changed: now, before: now, why: Trouble::Busy, strikes: 0, waited: Duration::ZERO };
        let most = workers.max(1);
        Self { floor, gap: AtomicU64::new(floor), most, workers: AtomicUsize::new(most), sent: zero(), good: zero(), bad: zero(), slow: no(), slowed: no(), state: Mutex::new(state) }
    }

    pub fn sent(&self) -> u64 { self.sent.load(Relaxed) }
    /// Whether the run was ever slowed down.
    pub fn slowed(&self) -> bool { self.slowed.load(Relaxed) }
    /// How many workers may run now; never less than one.
    pub fn workers(&self) -> usize { self.workers.load(Relaxed) }

    /// Wait for permission to send one request.
    pub async fn turn(&self) {
        let gap = self.gap.load(Relaxed);
        if gap > 0 || self.slow.load(Relaxed) {
            let at = {
                let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
                let at = s.next.max(Instant::now());
                s.next = at + Duration::from_nanos(gap);
                at
            };
            // The timer ticks in milliseconds. Being early by less keeps the average exact.
            if at > Instant::now() + Duration::from_millis(1) { tokio::time::sleep_until(at.into()).await; }
        }
        self.sent.fetch_add(1, Relaxed);
    }

    /// The server gave an ordinary answer to a request sent at `at`.
    pub fn answered(&self, at: Instant) {
        // Only recent failures count.
        if self.good.fetch_add(1, Relaxed) >= 256 { self.good.store(0, Relaxed); self.bad.store(0, Relaxed); }
        if !self.slow.load(Relaxed) { return; }
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        // A refusal is often faster than a page, so the page may arrive after the next slow-down.
        if at >= s.before { (s.strikes, s.waited) = (0, Duration::ZERO); }
        let now = Instant::now();
        if now.saturating_duration_since(s.changed) < CALM { return; }
        s.changed = now;
        let gap = self.gap.load(Relaxed) / 3 * 2;
        let gap = if gap < FIRST_GAP.as_nanos() as u64 / 4 { self.floor } else { gap.max(self.floor) };
        self.gap.store(gap, Relaxed);
        // While connections still fail, the server does not want more of them.
        let w = self.workers();
        let w = if s.why == Trouble::Busy || self.bad.load(Relaxed) == 0 { (w + w / 2 + 1).min(self.most) } else { w };
        self.workers.store(w, Relaxed);
        self.slow.store(gap > self.floor || w < self.most, Relaxed);
    }

    /// A request failed. True for the one caller that should look into it because failures come in bulk.
    pub fn failed(&self) -> bool {
        let bad = self.bad.fetch_add(1, Relaxed) + 1;
        if bad < BULK || bad < self.good.load(Relaxed) { return false; }
        self.good.store(0, Relaxed);
        self.bad.swap(0, Relaxed) >= BULK
    }

    /// Slow down after a request started at `at` met trouble, and pause first:
    /// for as long as the server asks, or longer each time in a row. `None` if
    /// that request says nothing about the pace now in use.
    pub fn slow_down(&self, at: Instant, ask: Option<Duration>, why: Trouble) -> Option<Slowed> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if at < s.changed { return None; }
        let over = s.waited >= why.patience();
        let pause = ask.unwrap_or_default().max(Duration::from_secs(1 << s.strikes.min(6))).min(MAX_PAUSE);
        let w = self.workers();
        // If the server refused everything since the last time, then the pace is not the reason, and only waiting helps.
        if s.strikes == 0 || why == Trouble::Lost { self.workers.store((w / 2).max(1), Relaxed); }
        if s.strikes == 0 && (why == Trouble::Busy || w == 1) {
            let gap = Duration::from_nanos(self.gap.load(Relaxed).saturating_mul(2)).clamp(FIRST_GAP, MAX_GAP.max(Duration::from_nanos(self.floor)));
            self.gap.store(gap.as_nanos() as u64, Relaxed);
        }
        s.strikes += 1;
        s.waited += pause;
        s.why = why;
        s.before = s.changed;
        s.changed = Instant::now() + pause;
        s.next = s.changed;
        self.slow.store(true, Relaxed);
        let gap = self.gap.load(Relaxed);
        let limit = (why == Trouble::Busy || w == 1).then(|| 1e9 / gap.max(1) as f64);
        Some(Slowed { first: !self.slowed.swap(true, Relaxed), pause, over, limit, workers: self.workers() })
    }
}

/// Seconds from a Retry-After header. The date form is rare, a second is a fair guess for it.
pub fn retry_after(v: Option<&[u8]>) -> Option<Duration> {
    let v = std::str::from_utf8(v?).ok()?.trim();
    Some(Duration::from_secs(v.parse().unwrap_or(1)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Trouble::*;

    /// A moment after the pause of the last slow-down.
    fn later(p: &Pace) -> Instant { p.state.lock().unwrap().changed + Duration::from_millis(1) }

    #[test]
    fn slows_down_once_per_change_and_never_below_the_users_rate() {
        let p = Pace::new(Some(2), 64);
        let s = p.slow_down(Instant::now(), None, Busy).unwrap();
        assert!(s.first && !s.over && s.to_string() == "slowing down to one request per second or less", "{s}");
        assert!(p.slow_down(Instant::now(), None, Busy).is_none(), "requests sent before the pause ends are old news");
        assert_eq!((p.workers(), Pace::new(None, 1).workers(), Pace::new(None, 0).workers()), (32, 1, 1));
    }
    #[test]
    fn an_outage_is_waited_for_and_does_not_make_the_rest_slow() {
        let p = Pace::new(None, 64);
        let pauses: Vec<_> = std::iter::from_fn(|| p.slow_down(later(&p), None, Busy).filter(|s| !s.over).map(|s| s.pause.as_secs())).collect();
        assert_eq!(pauses, [1, 2, 4, 8, 16, 32, 60]);
        assert_eq!((p.workers(), p.gap.load(Relaxed)), (32, 5_000_000), "slowed down only once");
        // One ordinary answer, and there is new hope.
        p.answered(later(&p));
        assert!(!p.slow_down(later(&p), None, Busy).unwrap().over);
    }
    #[test]
    fn a_server_that_wants_too_much_patience_is_given_up() {
        let p = Pace::new(None, 8);
        let s = p.slow_down(Instant::now(), Some(Duration::from_secs(99_999)), Busy).unwrap();
        assert!(s.pause == MAX_PAUSE && s.to_string().ends_with("after 60 seconds"));
        assert!(!p.slow_down(later(&p), Some(Duration::from_secs(99_999)), Busy).unwrap().over);
        assert!(p.slow_down(later(&p), Some(Duration::from_secs(99_999)), Busy).unwrap().over);
        let p = Pace::new(None, 8);
        assert_eq!((0..9).position(|_| p.slow_down(later(&p), None, Lost).unwrap().over), Some(5));
    }
    #[test]
    fn a_page_that_is_slower_than_the_refusals_still_counts() {
        let p = Pace::new(None, 64);
        p.slow_down(Instant::now(), None, Busy).unwrap();
        let page = later(&p);
        p.slow_down(later(&p), None, Busy).unwrap();
        assert_eq!(p.workers(), 32);
        p.answered(page);
        assert_eq!(p.slow_down(later(&p), None, Busy).unwrap().pause.as_secs(), 1);
        assert_eq!(p.workers(), 16);
    }
    #[test]
    fn lost_connections_cost_workers_first() {
        let p = Pace::new(None, 4);
        for (workers, gap) in [(2, 0), (1, 0), (1, 5_000_000), (1, 10_000_000)] {
            p.slow_down(later(&p), None, Lost).unwrap();
            assert_eq!((p.workers(), p.gap.load(Relaxed)), (workers, gap));
            p.answered(later(&p));
        }
    }
    #[test]
    fn bulk_failures() {
        let p = Pace::new(None, 1);
        assert_eq!((0..40).filter(|_| p.failed()).count(), 2);
        (0..100).for_each(|_| p.answered(Instant::now()));
        assert!(!(0..99).any(|_| p.failed()) && p.failed());
    }
    #[tokio::test]
    async fn only_requests_that_went_out_are_counted() {
        let p = Pace::new(Some(1), 1);
        for _ in 0..3 { let _ = tokio::time::timeout(Duration::from_millis(5), p.turn()).await; }
        assert_eq!(p.sent(), 1);
    }
}

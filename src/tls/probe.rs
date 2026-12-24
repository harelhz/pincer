//! Finds out what a server accepts by asking for it, one ClientHello per connection.
use super::cert::{self, Kind};
use super::starttls::Starttls;
use super::suites::{self, CLASSIC, FALLBACK_SCSV, Kx, SSL3, Strength, TLS10, TLS12, TLS13, TLS13_GROUPS, UNASSIGNED};
use super::wire::{Answer, Flight, Hello, Reader, Style};
use crate::stop;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore, SemaphorePermit};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep, timeout, timeout_at};

/// Suites per hello. Some servers mishandle longer lists.
const CHUNK: usize = 64;
/// The same for servers that already failed on a normal hello.
const SMALL_CHUNK: usize = 12;
/// Extra probes per version to get past suites that make the server give up.
const MAX_SPLITS: usize = 150;
/// How many of those in a row may end in silence, which costs the full timeout each time.
const MAX_SILENT: usize = 8;
/// Handshakes that went silent after the ServerHello before the rest is no longer waited for.
const MAX_HALFWAY: usize = 3;
/// Longest audit, counted in full timeouts. Without it a tarpit could draw one out for hours.
const MAX_WAITS: u32 = 60;
const MAX_TIMEOUT: Duration = Duration::from_secs(600);
/// Different certificates kept per version.
const MAX_CHAINS: usize = 4;
const HANDSHAKE_FAILURE: u8 = 40;
const PROTOCOL_VERSION: u8 = 70;
const INSUFFICIENT_SECURITY: u8 = 71;
const INAPPROPRIATE_FALLBACK: u8 = 86;
const UNKNOWN_PSK_IDENTITY: u8 = 115;

const ALPN: &[&str] = &[
    "h2", "http/1.1", "http/1.0", "http/0.9", "spdy/3.1", "spdy/3", "h2c", "grpc-exp", "acme-tls/1", "dot", "mqtt", "ftp", "imap", "pop3",
    "managesieve", "smtp", "xmpp-client", "xmpp-server", "irc", "nntp", "sip/2", "postgresql", "tds/8.0", "ldap", "smb", "sunrpc", "webrtc", "stun.turn",
];

pub struct Endpoint {
    pub addr: SocketAddr,
    pub sni: Option<String>,
    pub starttls: Option<Starttls>,
    pub timeout: Duration,
    /// Limits the connections in flight, shared by all targets.
    slots: Arc<Semaphore>,
    /// Probes without a usable answer, so their result is unknown.
    pub lost: AtomicUsize,
    /// Handshakes that went silent after the ServerHello.
    halfway: AtomicUsize,
    /// Probes in a row that got no answer at all.
    silent: AtomicUsize,
    /// The server has said no with an alert, so closing or silence may well be an accident.
    polite: AtomicBool,
    /// Held while looking again at doubtful answers, one by one, as the load may have caused them.
    alone: Mutex<()>,
    until: Instant,
}

/// A suite the server agreed to, with its key exchange parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted { pub suite: u16, pub kx: Kx }

/// What one protocol version looks like.
#[derive(Clone, Debug, Default)]
pub struct Found {
    pub version: u16,
    pub suites: Vec<Accepted>,
    /// Whether the server's own order decides, if that could be told.
    pub server_order: Option<bool>,
    pub secure_renegotiation: bool,
    pub wants_client_cert: bool,
    pub compression: bool,
    pub chains: Vec<Vec<Vec<u8>>>,
    /// Key exchange groups, only for TLS 1.3.
    pub groups: Vec<u16>,
    /// The kind of hello that worked.
    pub style: Style,
}

/// Everything learned besides the suites.
#[derive(Clone, Debug, Default)]
pub struct Extras {
    pub fallback_scsv: Option<bool>,
    pub alpn: Vec<String>,
}

/// Suites taken from one offer, what was left of it, and how the server turned that down.
struct Drained { got: Vec<Flight>, left: Vec<u16>, last: Answer }

/// Everything one version accepted, and how many offers it took.
#[derive(Default)]
struct Catch { flights: Vec<Flight>, accepted: Vec<Accepted>, offers: usize }

impl Catch {
    fn add(&mut self, got: Vec<Flight>) {
        self.offers += usize::from(!got.is_empty());
        self.flights.extend(got);
    }
}

/// Give up on a job as soon as Ctrl-C is pressed.
pub async fn unless_stopped<T>(job: impl Future<Output = T>) -> Result<T, String> {
    tokio::select! { r = job => Ok(r), () = stop::wait() => Err("stopped".into()) }
}

/// Run jobs side by side and return their results in the order they were given.
pub async fn each<T: Send + 'static>(jobs: impl Iterator<Item = impl Future<Output = T> + Send + 'static>) -> Vec<T> {
    let mut set = JoinSet::new();
    for (i, j) in jobs.enumerate() { set.spawn(async move { (i, j.await) }); }
    let mut out = Vec::new();
    while let Some(r) = set.join_next().await { out.extend(r.ok()); }
    out.sort_by_key(|r| r.0);
    out.into_iter().map(|r| r.1).collect()
}

/// Did the server say that it shares no suite with us?
fn refused(a: &Answer) -> bool { matches!(a, Answer::Alert(HANDSHAKE_FAILURE | INSUFFICIENT_SECURITY)) }

fn is_chacha(suite: u16) -> bool { suites::name(suite).contains("CHACHA20") }

/// Servers may honour a client that puts ChaCha20 first, which would blur the picture.
fn chacha_last<'a>(list: impl Iterator<Item = &'a u16>) -> Vec<u16> {
    let (cha, mut other): (Vec<u16>, Vec<u16>) = list.partition(|s| is_chacha(**s));
    other.extend(cha);
    other
}

/// One copy of each certificate is enough, and a hostile server may send a new one every time.
fn worth_keeping(got: &[Flight], certs: &[Vec<u8>]) -> bool {
    let known = got.iter().filter(|g| !g.certs.is_empty());
    known.clone().count() < MAX_CHAINS && known.into_iter().all(|g| g.certs.first() != certs.first())
}

/// Does the server follow its own order? Only one that follows the client's picks the first suite
/// both times. Its own order need not be fixed: Go, for one, puts ChaCha20 before AES-GCM
/// unless the client does the opposite.
fn own_order(front: &[u16], back: &[u16], picked: (u16, u16)) -> bool {
    (front.first(), back.first()) != (Some(&picked.0), Some(&picked.1))
}

fn greeting() -> Vec<u16> {
    let mut list = suites::offer(TLS13);
    list.extend(suites::offer(TLS12).iter().take(CHUNK));
    list
}

impl Endpoint {
    pub fn new(addr: SocketAddr, sni: Option<String>, starttls: Option<Starttls>, timeout: Duration, slots: Arc<Semaphore>) -> Self {
        let timeout = timeout.clamp(Duration::from_millis(1), MAX_TIMEOUT);
        // Mail servers may pause before each greeting, so STARTTLS gets the time for that too.
        let waits = if starttls.is_some() { MAX_WAITS * 3 } else { MAX_WAITS };
        let until = Instant::now() + timeout.max(Duration::from_secs(5)) * waits;
        Self { addr, sni, starttls, timeout, slots, until, lost: AtomicUsize::new(0), halfway: AtomicUsize::new(0), silent: AtomicUsize::new(0), polite: AtomicBool::new(false), alone: Mutex::new(()) }
    }

    /// Has this audit used up all the time it gets?
    pub fn overdue(&self) -> bool { Instant::now() >= self.until }

    /// Does the server often go silent in the middle of a handshake?
    pub fn stalls_halfway(&self) -> bool { self.halfway.load(Relaxed) >= MAX_HALFWAY }

    /// A connection on which TLS can start, and the slot it occupies.
    pub async fn connect(&self) -> Result<(TcpStream, SemaphorePermit<'_>), String> {
        let slot = self.slots.acquire().await.map_err(|e| e.to_string())?;
        let mut s = match timeout(self.timeout, TcpStream::connect(self.addr)).await {
            Ok(r) => r.map_err(|e| e.to_string())?,
            Err(_) => return Err("no answer to the connection attempt".into()),
        };
        let _ = s.set_nodelay(true);
        if let Some(p) = self.starttls {
            // Mail servers like to pause before the greeting.
            timeout(self.timeout * 2, p.upgrade(&mut s)).await.map_err(|_| format!("the {} server did not get ready for TLS in time", p.name()))??;
        }
        Ok((s, slot))
    }

    async fn once(&self, h: &Hello<'_>) -> Answer {
        let (mut s, _slot) = match self.connect().await { Ok(c) => c, Err(e) => return Answer::Failed(e) };
        // With older versions on offer any answer will do, so stop at the ServerHello.
        // There is no point in waiting for more from a server that never sends it either.
        let mut r = Reader::new(if h.or_lower || self.stalls_halfway() { 0 } else { h.version });
        let deadline = Instant::now() + self.timeout;
        match timeout_at(deadline, s.write_all(&h.bytes())).await { Ok(Ok(())) => {} Ok(Err(_)) => return Answer::Closed, Err(_) => return Answer::Stalled }
        let mut buf = vec![0; 16_384];
        loop {
            match timeout_at(deadline, s.read(&mut buf)).await {
                Ok(Ok(0) | Err(_)) => return r.end(false),
                Ok(Ok(n)) => if let Some(a) = r.feed(buf.get(..n).unwrap_or_default()) { return a; },
                Err(_) => {
                    if r.halfway() { self.halfway.fetch_add(1, Relaxed); }
                    return r.end(true);
                }
            }
        }
    }

    /// Send a hello and return the answer, trying again when the answer may be an accident.
    pub async fn ask(&self, h: &Hello<'_>) -> Answer {
        for attempt in 1.. {
            if stop::requested() { return Answer::Failed("stopped".into()); }
            if self.overdue() { return Answer::Failed("the server is too slow".into()); }
            let a = unless_stopped(self.once(h)).await.unwrap_or_else(Answer::Failed);
            let polite = self.polite.load(Relaxed);
            let silent = if a == Answer::Stalled { self.silent.fetch_add(1, Relaxed) } else { self.silent.store(0, Relaxed); 0 };
            let enough = match a {
                Answer::Alert(_) => { self.polite.store(true, Relaxed); 1 }
                Answer::Failed(_) => 3,
                // This may be the server's way to say no, or a sign of overload. Twice is an
                // answer, except from a server that has better ways to say no.
                Answer::Closed => if polite { 4 } else { 2 },
                // Waiting twice is only worth it as long as silence is the exception.
                Answer::Stalled if polite && silent < 2 => 2,
                _ => 1,
            };
            if attempt >= enough {
                if matches!(a, Answer::Failed(_)) { self.lost.fetch_add(1, Relaxed); }
                return a;
            }
            sleep(Duration::from_millis(150 * attempt)).await;
        }
        Answer::Closed
    }

    fn hello<'a>(&'a self, version: u16, suites: &'a [u16]) -> Hello<'a> { Hello { version, suites, sni: self.sni.as_deref(), ..Default::default() } }

    /// The kind of hello a current browser sends: everything from TLS 1.0 to 1.3 at once.
    pub async fn greet(&self) -> Answer { self.ask(&Hello { or_lower: true, ..self.hello(TLS13, &greeting()) }).await }

    /// How this server turns down an offer without any suite it could know. An accident must
    /// not pass for a habit, as every later accident would then be taken for a refusal too.
    pub async fn habit(&self, version: u16, style: Style) -> Answer {
        let h = Hello { style, ..self.hello(version, &[UNASSIGNED]) };
        let mut a = self.ask(&h).await;
        for pause in [300, 900] {
            if !matches!(a, Answer::Closed | Answer::Failed(_)) || !self.polite.load(Relaxed) || stop::requested() || self.overdue() { break; }
            sleep(Duration::from_millis(pause)).await;
            a = self.ask(&h).await;
        }
        a
    }

    /// Is this answer to `greet` a failure, although the server knows a version and suite from it?
    pub fn broke_greeting(answer: &Answer, found: &[Found]) -> bool {
        let list = greeting();
        matches!(answer, Answer::Closed | Answer::Stalled | Answer::Alert(_))
            && found.iter().any(|f| f.version > SSL3 && f.suites.iter().any(|a| list.contains(&a.suite)))
    }

    /// Offer suites again and again without the ones already taken, until the server says no.
    async fn drain(&self, version: u16, mut left: Vec<u16>, style: Style) -> Drained {
        let mut got: Vec<Flight> = Vec::new();
        loop {
            let h = Hello { style, ..self.hello(version, &left) };
            let last = if left.is_empty() { Answer::Alert(HANDSHAKE_FAILURE) } else { self.ask(&h).await };
            match last {
                Answer::Hello(mut f) if f.version == version && h.offers(f.suite) => {
                    let suite = f.suite;
                    left.retain(|s| *s != suite);
                    if !worth_keeping(&got, &f.certs) { f.certs = Vec::new(); }
                    // Choosing a suite and then failing is not support.
                    if f.alert.is_none() { got.push(*f); }
                }
                last => return Drained { got, left, last },
            }
        }
    }

    async fn sweep(self: &Arc<Self>, version: u16, offer: &[u16], size: usize, style: Style) -> Vec<Drained> {
        each(offer.chunks(size).map(|c| {
            let (ep, c) = (self.clone(), c.to_vec());
            async move { ep.drain(version, c, style).await }
        })).await
    }

    /// Enumerate the suites of one version, or `None` if the server does not speak it.
    pub async fn version(self: Arc<Self>, version: u16) -> Option<Found> {
        let offer = suites::offer(version);
        let (first, rest) = offer.split_at_checked(CHUNK).unwrap_or((&offer, &[]));
        let mut style = Style::default();
        let (run, mut no) = tokio::join!(self.drain(version, first.to_vec(), style), self.habit(version, style));
        let nothing = |runs: &[Drained]| runs.iter().all(|r| r.got.is_empty());
        let mut runs = vec![run];
        if nothing(&runs) && runs.iter().all(|r| r.last == Answer::Alert(PROTOCOL_VERSION)) { return None; }
        if version != TLS13 {
            // A server that fails on everything may just not cope with our hello.
            let odd = nothing(&runs) && !runs.iter().any(|r| matches!(r.last, Answer::Hello(_)));
            let (more, small) = tokio::join!(
                self.sweep(version, rest, CHUNK, style),
                async { if odd { Some(self.drain(version, CLASSIC.to_vec(), Style { plain: true, ffdhe: false }).await) } else { None } }
            );
            runs.extend(more);
            if nothing(&runs) && small.is_some_and(|s| !s.got.is_empty()) {
                style.plain = true;
                (runs, no) = tokio::join!(self.sweep(version, &offer, SMALL_CHUNK, style), self.habit(version, style));
            }
        }
        let mut all = Catch::default();
        self.settle(version, runs, style, &no, &mut all).await;
        if all.flights.is_empty() && all.accepted.is_empty() { return None; }

        let wants_ffdhe = (TLS10..=TLS12).contains(&version) && !style.plain;
        let has = |s: &u16| all.flights.iter().any(|f| f.suite == *s);
        let missing: Vec<u16> = offer.iter().copied().filter(|s| wants_ffdhe && suites::ephemeral_dh(&suites::name(*s)) && !has(s)).collect();
        let (known, with_ffdhe) = (all.flights.len(), Style { ffdhe: true, ..style });
        let more = self.sweep(version, &missing, CHUNK, with_ffdhe).await;
        self.settle(version, more, with_ffdhe, &no, &mut all).await;
        if all.flights.len() > known { style = with_ffdhe; }
        let Catch { flights, mut accepted, offers } = all;
        // The suites of a single offer are already in the server's order.
        let sorted = offers == 1 && accepted.is_empty();

        let mut found = Found { version, style, ..Default::default() };
        found.secure_renegotiation = flights.iter().all(|f| f.secure_renegotiation);
        found.wants_client_cert = flights.iter().any(|f| f.wants_client_cert);
        accepted.extend(flights.iter().map(|f| Accepted { suite: f.suite, kx: f.kx }));
        let mut seen = HashSet::new();
        accepted.retain(|a| seen.insert(a.suite));
        for f in flights {
            if found.chains.len() < MAX_CHAINS && f.certs.first().is_some_and(|c| !found.chains.iter().any(|x| x.first() == Some(c))) { found.chains.push(f.certs); }
        }
        found.suites = accepted;
        let list: Vec<u16> = found.suites.iter().map(|a| a.suite).collect();
        let (order, compression, groups) = tokio::join!(self.server_order(version, &list, style), self.compresses(version, &list, style), self.groups(version));
        (found.server_order, found.compression, found.groups) = (order, compression, groups);
        self.sort(&mut found, sorted).await;
        Some(found)
    }

    async fn compresses(&self, version: u16, list: &[u16], style: Style) -> bool {
        if version == TLS13 { return false; }
        let a = self.ask(&Hello { compress: true, style, ..self.hello(version, list) }).await;
        matches!(a, Answer::Hello(f) if f.version == version && f.compression != 0)
    }

    /// The groups a TLS 1.3 server supports. It names its choice when a hello brings no key.
    async fn groups(self: &Arc<Self>, version: u16) -> Vec<u16> {
        if version != TLS13 { return Vec::new(); }
        each(TLS13_GROUPS.into_iter().map(|set| {
            let ep = self.clone();
            async move {
                let (all, mut left, mut got) = (suites::offer(TLS13), set.to_vec(), Vec::new());
                while !left.is_empty() {
                    let Answer::Hello(f) = ep.ask(&Hello { groups: Some(&left), ..ep.hello(TLS13, &all) }).await else { break };
                    let Some(at) = left.iter().position(|g| f.kx == Kx::Group(*g)) else { break };
                    got.push(left.remove(at));
                }
                got
            }
        })).await.concat()
    }

    /// Note what each run brought, and look again where the server did not end it with its usual
    /// refusal: it may have been overloaded, or tripped over a single suite. Halving the offer
    /// again and again leaves that one on its own.
    async fn settle(&self, version: u16, runs: Vec<Drained>, style: Style, no: &Answer, all: &mut Catch) {
        // Silence to every offer, even of suites that nobody has: splitting them would not help.
        if runs.iter().all(|r| r.got.is_empty() && r.last == Answer::Stalled) {
            if *no != Answer::Stalled { self.lost.fetch_add(runs.len(), Relaxed); }
            return;
        }
        let settled = |a: &Answer| refused(a) || a == no || matches!(a, Answer::Hello(f) if f.version != version);
        let mut queue = Vec::new();
        for r in runs {
            all.add(r.got);
            if !settled(&r.last) { queue.push(r.left); }
        }
        if queue.is_empty() { return; }
        let _alone = self.alone.lock().await;
        let mut silent = 0;
        for _ in 0..MAX_SPLITS {
            let Some(part) = queue.pop() else { return };
            let d = self.drain(version, part, style).await;
            if d.last != Answer::Stalled || !d.got.is_empty() { silent = 0; }
            all.add(d.got);
            if settled(&d.last) || matches!(d.last, Answer::Failed(_)) { continue; }
            silent += usize::from(d.last == Answer::Stalled);
            match d.left.as_slice() {
                // This alert means that an SRP suite was chosen, but not the user we did not name.
                [one] if d.last == Answer::Alert(UNKNOWN_PSK_IDENTITY) => all.accepted.push(Accepted { suite: *one, kx: Kx::Unknown }),
                [] | [_] => {}
                many => { let (a, b) = many.split_at(many.len() / 2); queue.extend([a.to_vec(), b.to_vec()]); }
            }
            if silent >= MAX_SILENT { break; }
        }
        self.lost.fetch_add(queue.len(), Relaxed);
    }

    /// Whether the server picks by its own preference: offer the same suites in two orders.
    async fn server_order(&self, version: u16, list: &[u16], style: Style) -> Option<bool> {
        if list.len() < 2 { return None; }
        let ask = |list: Vec<u16>| async move {
            match self.ask(&Hello { style, ..self.hello(version, &list) }).await { Answer::Hello(f) if f.version == version => Some(f.suite), _ => None }
        };
        let front = chacha_last(list.iter());
        let others = front.iter().filter(|s| !is_chacha(**s)).count();
        let mut back = front.clone();
        back.get_mut(..if others > 1 { others } else { list.len() })?.reverse();
        let (a, b) = tokio::join!(ask(front.clone()), ask(back.clone()));
        Some(own_order(&front, &back, (a?, b?)))
    }

    /// Put suites in the server's order if it has one, or else the best ones first.
    async fn sort(&self, found: &mut Found, sorted: bool) {
        let pos = |list: &[u16], s: u16| list.iter().position(|x| *x == s).unwrap_or(usize::MAX);
        if found.server_order != Some(true) {
            let offer = suites::offer(found.version);
            let strength = |a: &Accepted| suites::weakness(&suites::name(a.suite), a.kx).map_or(Strength::Strong, |w| w.0);
            found.suites.sort_by_key(|a| (std::cmp::Reverse(strength(a)), pos(&offer, a.suite)));
        } else if !sorted {
            let d = self.drain(found.version, chacha_last(found.suites.iter().map(|a| &a.suite)), found.style).await;
            let order: Vec<u16> = d.got.iter().map(|f| f.suite).collect();
            found.suites.sort_by_key(|a| pos(&order, a.suite));
        }
    }

    pub async fn extras(&self, found: &[Found]) -> Extras {
        let (Some(low), Some(high)) = (found.first(), found.last()) else { return Extras::default() };
        let ids = |f: &Found| f.suites.iter().map(|a| a.suite).collect::<Vec<_>>();
        let scsv = async {
            if low.version == high.version { return None; }
            let mut list = ids(low);
            list.push(FALLBACK_SCSV);
            match self.ask(&Hello { style: low.style, ..self.hello(low.version, &list) }).await {
                Answer::Alert(INAPPROPRIATE_FALLBACK) => Some(true),
                Answer::Hello(f) if f.version == low.version => Some(false),
                _ => None,
            }
        };
        let alpn = async {
            let clear = found.iter().rev().find(|f| (TLS10..=TLS12).contains(&f.version));
            let (mut left, mut got) = (ALPN.to_vec(), Vec::new());
            while !left.is_empty() && !stop::requested() {
                let chosen = match clear {
                    Some(f) => match self.ask(&Hello { alpn: &left, style: f.style, ..self.hello(f.version, &ids(f)) }).await { Answer::Hello(x) => x.alpn, _ => None },
                    None if high.version == TLS13 => cert::fetch(self, Kind::Any, &left).await.ok().and_then(|r| r.1),
                    None => None,
                };
                let Some(at) = chosen.and_then(|p| left.iter().position(|x| *x == p)) else { break };
                got.push(left.remove(at).to_string());
            }
            got
        };
        let (fallback_scsv, alpn) = tokio::join!(scsv, alpn);
        Extras { fallback_scsv, alpn }
    }
}

/// Versions between which a server can be pushed down by breaking handshakes.
pub fn can_downgrade(found: &[Found]) -> bool {
    found.len() > 1 && found.iter().any(|f| (SSL3..TLS12).contains(&f.version))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificates_do_not_pile_up() {
        let mut got: Vec<Flight> = Vec::new();
        for n in 0..100_u8 {
            // The same one twice, then the next.
            let mut f = Flight { certs: vec![vec![n / 2; 1000]], ..Default::default() };
            if !worth_keeping(&got, &f.certs) { f.certs = Vec::new(); }
            got.push(f);
        }
        let kept: Vec<_> = got.iter().filter_map(|f| f.certs.first()).map(|c| c[0]).collect();
        assert_eq!(kept, [0, 1, 2, 3]);
    }

    #[test]
    fn whose_order_counts() {
        let (front, back) = ([1, 2, 3], [3, 2, 1]);
        assert!(!own_order(&front, &back, (1, 3)));
        // A fixed order, and one that depends on what the client seems to like.
        for picked in [(1, 1), (3, 3), (2, 2), (1, 2), (2, 1)] { assert!(own_order(&front, &back, picked), "{picked:?}"); }
    }
}

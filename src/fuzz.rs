//! ffuf-style web fuzzer: put FUZZ anywhere in the URL, headers or body.
use crate::net::{self, ClientOpts, Page, fetch};
use crate::report::{Hit, Report};
use crate::ui;
use anyhow::{Context, Result, anyhow, bail};
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

pub const WORDS: &str = include_str!("../data/words.txt");
const BODY_CAP: usize = 4 << 20;

#[derive(clap::Args, Clone, Debug)]
pub struct FuzzArgs {
    /// Target URL; /FUZZ is appended when no keyword is used
    #[arg(short, long)]
    pub url: String,
    /// Wordlist file, optionally file:KEYWORD (repeatable). Default: built-in list
    #[arg(short, long)]
    pub wordlist: Vec<String>,
    /// HTTP method
    #[arg(short = 'X', long, default_value = "GET")]
    pub method: String,
    /// Extra header "Name: value" (repeatable)
    #[arg(short = 'H', long)]
    pub header: Vec<String>,
    /// Request body
    #[arg(short, long)]
    pub data: Option<String>,
    /// Extensions to add to FUZZ, e.g. php,txt,bak
    #[arg(short, long, value_delimiter = ',')]
    pub ext: Vec<String>,
    /// Concurrent requests
    #[arg(short, long, default_value_t = 64)]
    pub threads: usize,
    /// Maximum requests per second
    #[arg(long)]
    pub rate: Option<u32>,
    /// Request timeout in seconds
    #[arg(long, default_value_t = 10)]
    pub timeout: u64,
    /// Match status codes ("all" matches everything) [default: 200-299,301,302,307,401,403,405,500]
    #[arg(long)]
    pub mc: Option<String>,
    /// Match response size
    #[arg(long)]
    pub ms: Option<String>,
    /// Match word count
    #[arg(long)]
    pub mw: Option<String>,
    /// Match line count
    #[arg(long)]
    pub ml: Option<String>,
    /// Match body regex
    #[arg(long)]
    pub mr: Option<String>,
    /// Filter status codes
    #[arg(long)]
    pub fc: Option<String>,
    /// Filter response size
    #[arg(long)]
    pub fs: Option<String>,
    /// Filter word count
    #[arg(long)]
    pub fw: Option<String>,
    /// Filter line count
    #[arg(long)]
    pub fl: Option<String>,
    /// Filter body regex
    #[arg(long)]
    pub fr: Option<String>,
    /// Turn off automatic filtering of catch-all responses
    #[arg(long)]
    pub no_ac: bool,
    /// Follow redirects
    #[arg(short = 'L', long)]
    pub follow: bool,
    /// Recurse into directories this many levels deep
    #[arg(short, long, default_value_t = 0)]
    pub recursion: u32,
    /// Advance all wordlists together instead of trying every combination
    #[arg(long)]
    pub pitchfork: bool,
    /// Proxy, e.g. http://127.0.0.1:8080
    #[arg(short = 'x', long)]
    pub proxy: Option<String>,
}

impl FuzzArgs {
    pub fn simple(url: &str) -> Self {
        Self {
            url: url.into(),
            wordlist: vec![],
            method: "GET".into(),
            header: vec![],
            data: None,
            ext: vec![],
            threads: 64,
            rate: None,
            timeout: 10,
            mc: None,
            ms: None,
            mw: None,
            ml: None,
            mr: None,
            fc: None,
            fs: None,
            fw: None,
            fl: None,
            fr: None,
            no_ac: false,
            follow: false,
            recursion: 0,
            pitchfork: false,
            proxy: None,
        }
    }
}

#[derive(Default, Debug)]
struct Ranges(Vec<(u64, u64)>);
impl Ranges {
    fn parse(s: &str) -> Result<Self> {
        s.split(',')
            .map(|p| {
                let p = p.trim();
                if p == "all" {
                    return Ok((0, u64::MAX));
                }
                let (a, b) = p.split_once('-').unwrap_or((p, p));
                Ok((a.parse()?, b.parse()?))
            })
            .collect::<Result<_>>()
            .map(Self)
            .with_context(|| format!("bad number list {s:?}"))
    }
    fn has(&self, n: u64) -> bool {
        self.0.iter().any(|(a, b)| (*a..=*b).contains(&n))
    }
}

#[derive(Default)]
struct Rules {
    code: Ranges,
    size: Ranges,
    words: Ranges,
    lines: Ranges,
    re: Option<regex::Regex>,
}
impl Rules {
    fn new(
        c: Option<&str>,
        s: &Option<String>,
        w: &Option<String>,
        l: &Option<String>,
        r: &Option<String>,
    ) -> Result<Self> {
        let p = |o: Option<&str>| o.map_or(Ok(Ranges::default()), Ranges::parse);
        Ok(Self {
            code: p(c)?,
            size: p(s.as_deref())?,
            words: p(w.as_deref())?,
            lines: p(l.as_deref())?,
            re: r.as_deref().map(regex::Regex::new).transpose()?,
        })
    }
    fn any(&self, x: &Sample, p: &Page) -> bool {
        self.code.has(x.status.into())
            || self.size.has(x.size)
            || self.words.has(x.words as u64)
            || self.lines.has(x.lines as u64)
            || self.re.as_ref().is_some_and(|r| r.is_match(&p.text()))
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct Sample {
    status: u16,
    size: u64,
    words: usize,
    lines: usize,
}
impl Sample {
    fn of(p: &Page) -> Self {
        let words = p
            .body
            .split(u8::is_ascii_whitespace)
            .filter(|w| !w.is_empty())
            .count();
        let lines = if p.body.is_empty() {
            0
        } else {
            p.body.iter().filter(|b| **b == b'\n').count() + 1
        };
        Self {
            status: p.status,
            size: p.size,
            words,
            lines,
        }
    }
}

/// What the server says to things that cannot exist.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Noise {
    Exact(u16, u64),
    Shape(u16, usize, usize),
}
impl Noise {
    fn hit(&self, s: &Sample) -> bool {
        match *self {
            Self::Exact(c, z) => s.status == c && s.size == z,
            Self::Shape(c, w, l) => s.status == c && s.words == w && s.lines == l,
        }
    }
    fn learn(samples: &[Sample]) -> Vec<Self> {
        let mut out = Vec::new();
        for s in samples {
            // A page that echoes the path changes size but keeps its shape.
            let echoes = samples.iter().any(|o| {
                o.status == s.status && o.size != s.size && (o.words, o.lines) == (s.words, s.lines)
            });
            let n = if echoes {
                Self::Shape(s.status, s.words, s.lines)
            } else {
                Self::Exact(s.status, s.size)
            };
            if !out.contains(&n) {
                out.push(n);
            }
        }
        out
    }
}

struct Job {
    http: reqwest::Client,
    method: reqwest::Method,
    url: String,
    headers: Vec<(String, String)>,
    data: Option<String>,
}

type Subst<'a> = [(&'a str, String)];

fn fill(t: &str, s: &Subst) -> String {
    s.iter()
        .fold(t.to_string(), |acc, (k, v)| acc.replace(k, v))
}

impl Job {
    async fn send(&self, s: &Subst<'_>) -> Result<(String, Page)> {
        let url = fill(&self.url, s);
        let mut r = self.http.request(self.method.clone(), &url);
        for (k, v) in &self.headers {
            r = r.header(fill(k, s), fill(v, s));
        }
        if let Some(d) = &self.data {
            r = r.body(fill(d, s));
        }
        Ok((url, fetch(r, BODY_CAP).await?))
    }
}

struct Lists {
    sets: Vec<(String, Vec<String>)>,
    pitchfork: bool,
}
impl Lists {
    fn total(&self) -> usize {
        let n = self.sets.iter().map(|s| s.1.len());
        if self.pitchfork {
            n.min().unwrap_or(0)
        } else {
            n.product()
        }
    }
    fn get(&self, mut i: usize) -> Vec<(&str, String)> {
        self.sets
            .iter()
            .map(|(k, w)| {
                let j = if self.pitchfork {
                    i
                } else {
                    let j = i % w.len();
                    i /= w.len();
                    j
                };
                (k.as_str(), w[j].clone())
            })
            .collect()
    }
}

fn load(a: &FuzzArgs) -> Result<Lists> {
    let specs = if a.wordlist.is_empty() {
        vec![String::new()]
    } else {
        a.wordlist.clone()
    };
    let mut sets = Vec::new();
    for spec in specs {
        let (path, key) = match spec.rsplit_once(':') {
            Some((p, k))
                if !k.is_empty()
                    && k.chars()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit()) =>
            {
                (p.to_string(), k.to_string())
            }
            _ => (spec, "FUZZ".to_string()),
        };
        let raw = if path.is_empty() {
            WORDS.as_bytes().to_vec()
        } else {
            std::fs::read(&path).with_context(|| format!("cannot read wordlist {path}"))?
        };
        let text = String::from_utf8_lossy(&raw);
        let mut words = Vec::new();
        for w in text
            .lines()
            .map(|l| l.trim_end_matches('\r'))
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            words.push(w.to_string());
            if key == "FUZZ" {
                words.extend(
                    a.ext
                        .iter()
                        .map(|e| format!("{w}.{}", e.trim_start_matches('.'))),
                );
            }
        }
        let mut seen = HashSet::new();
        words.retain(|w| seen.insert(w.clone()));
        if words.is_empty() {
            bail!("wordlist {path} is empty");
        }
        if sets.iter().any(|(k, _)| *k == key) {
            bail!("keyword {key} is used twice; write file:OTHERKEY");
        }
        sets.push((key, words));
    }
    Ok(Lists {
        sets,
        pitchfork: a.pitchfork,
    })
}

fn random_word(n: usize) -> String {
    std::iter::repeat_with(fastrand::alphanumeric)
        .take(n)
        .collect()
}

async fn calibrate(job: &Job, lists: &Lists, ext: &[String]) -> Result<Vec<Noise>> {
    let mut samples = Vec::new();
    let mut last_err = None;
    let mut tails = vec![String::new(), String::new(), "/".into()];
    tails.extend(
        ext.iter()
            .map(|e| format!(".{}", e.trim_start_matches('.'))),
    );
    for (i, tail) in tails.iter().enumerate() {
        let sub: Vec<_> = lists
            .sets
            .iter()
            .map(|(k, _)| (k.as_str(), random_word(9 + i * 5) + tail))
            .collect();
        match job.send(&sub).await {
            Ok((_, p)) => samples.push(Sample::of(&p)),
            Err(e) => last_err = Some(e),
        }
    }
    if samples.is_empty() {
        return Err(last_err
            .unwrap_or_else(|| anyhow!("no response"))
            .context("target is not reachable"));
    }
    Ok(Noise::learn(&samples))
}

pub async fn run(a: &FuzzArgs) -> Result<Report> {
    let started = Instant::now();
    let mut url = if a.url.contains("://") {
        a.url.clone()
    } else {
        format!("http://{}", a.url)
    };
    let lists = Arc::new(load(a)?);
    let uses = |k: &str| {
        url.contains(k)
            || a.header.iter().any(|h| h.contains(k))
            || a.data.as_ref().is_some_and(|d| d.contains(k))
    };
    if lists.sets.len() == 1 && !uses(&lists.sets[0].0) {
        url = format!("{}/{}", url.trim_end_matches('/'), lists.sets[0].0);
    } else if let Some((k, _)) = lists.sets.iter().find(|(k, _)| !uses(k)) {
        bail!("keyword {k} does not appear in the URL, headers or body");
    }
    let mut rep = Report::new("fuzz", &url);
    let custom = a.ms.is_some() || a.mw.is_some() || a.ml.is_some() || a.mr.is_some();
    let mc = a.mc.as_deref().or(if custom {
        None
    } else {
        Some("200-299,301,302,307,401,403,405,500")
    });
    let matcher = Arc::new(Rules::new(mc, &a.ms, &a.mw, &a.ml, &a.mr)?);
    let filter = Arc::new(Rules::new(a.fc.as_deref(), &a.fs, &a.fw, &a.fl, &a.fr)?);
    let threads = net::socket_budget(a.threads);
    let http = net::client(ClientOpts {
        timeout: Duration::from_secs(a.timeout),
        follow: a.follow,
        pool: threads,
        proxy: a.proxy.as_deref(),
    })?;
    let mut headers = net::parse_headers(&a.header)?;
    if a.data.is_some()
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        headers.push((
            "Content-Type".into(),
            "application/x-www-form-urlencoded".into(),
        ));
    }
    let method = a.method.to_uppercase().parse().context("bad HTTP method")?;
    let limiter = a.rate.filter(|r| *r > 0).map(|r| {
        let mut t = tokio::time::interval(Duration::from_secs_f64(1.0 / f64::from(r)));
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Arc::new(tokio::sync::Mutex::new(t))
    });

    let recursable = url.ends_with("/FUZZ") && lists.sets.len() == 1;
    if a.recursion > 0 && !recursable {
        bail!("recursion needs a URL that ends in /FUZZ and one wordlist");
    }
    let mut queue = VecDeque::from([(url.clone(), 0u32)]);
    let mut visited = HashSet::from([url]);
    let (errors, sent) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));

    while let Some((url, depth)) = queue.pop_front() {
        ui::section(&ui::clean(&url));
        let job = Arc::new(Job {
            http: http.clone(),
            method: Clone::clone(&method),
            url: url.clone(),
            headers: headers.clone(),
            data: a.data.clone(),
        });
        let noise = match calibrate(&job, &lists, &a.ext).await {
            Ok(n) => Arc::new(if a.no_ac { vec![] } else { n }),
            Err(e) if depth == 0 => return Err(e),
            Err(e) => {
                ui::warn(&format!("skipping: {e:#}"));
                continue;
            }
        };
        println!(
            "{}",
            ui::dim(&format!(
                "{:<7}{:>9}{:>8}{:>7}{:>8}  URL",
                "STATUS", "SIZE", "WORDS", "LINES", "TIME"
            ))
        );
        let total = lists.total();
        let pb = ui::bar(total as u64, "fuzzing");
        let next = Arc::new(AtomicUsize::new(0));
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..threads.min(total) {
            let (job, lists, noise, pb, next) = (
                job.clone(),
                lists.clone(),
                noise.clone(),
                pb.clone(),
                next.clone(),
            );
            let (matcher, filter, limiter, errors, sent) = (
                matcher.clone(),
                filter.clone(),
                limiter.clone(),
                errors.clone(),
                sent.clone(),
            );
            set.spawn(async move {
                let mut hits = Vec::new();
                loop {
                    let i = next.fetch_add(1, Relaxed);
                    if i >= total {
                        return hits;
                    }
                    let sub = lists.get(i);
                    let mut res = Err(anyhow!("unsent"));
                    let mut t = Instant::now();
                    for _ in 0..2 {
                        if let Some(l) = &limiter {
                            l.lock().await.tick().await;
                        }
                        t = Instant::now();
                        sent.fetch_add(1, Relaxed);
                        res = job.send(&sub).await;
                        if res.is_ok() {
                            break;
                        }
                    }
                    pb.inc(1);
                    let Ok((url, page)) = res else {
                        errors.fetch_add(1, Relaxed);
                        continue;
                    };
                    let s = Sample::of(&page);
                    if !matcher.any(&s, &page)
                        || filter.any(&s, &page)
                        || noise.iter().any(|n| n.hit(&s))
                    {
                        continue;
                    }
                    let loc = page.header("location");
                    let hit = Hit {
                        input: sub
                            .iter()
                            .map(|x| x.1.as_str())
                            .collect::<Vec<_>>()
                            .join(" "),
                        url,
                        status: s.status,
                        size: s.size,
                        words: s.words,
                        lines: s.lines,
                        ms: t.elapsed().as_millis() as u64,
                        redirect: (!loc.is_empty()).then(|| ui::clean(&loc)),
                    };
                    ui::line(&pb, &row(&hit, job.url.contains("FUZZ")));
                    hits.push(hit);
                }
            });
        }
        let mut hits = Vec::new();
        while let Some(r) = set.join_next().await {
            hits.extend(r?);
        }
        pb.finish_and_clear();
        hits.sort_by(|a: &Hit, b| a.url.cmp(&b.url).then_with(|| a.input.cmp(&b.input)));
        if depth < a.recursion {
            for h in &hits {
                let is_dir = h.redirect.as_ref().is_some_and(|r| {
                    r.ends_with('/') && r.trim_end_matches('/').ends_with(h.input.trim_matches('/'))
                });
                let sub = format!("{}/FUZZ", h.url.trim_end_matches('/'));
                if (is_dir || h.url.ends_with('/'))
                    && !h.input.trim_matches('/').is_empty()
                    && visited.insert(sub.clone())
                {
                    queue.push_back((sub, depth + 1));
                }
            }
        }
        rep.hits.extend(hits);
    }
    rep.seconds = started.elapsed().as_secs_f64();
    let n = sent.load(Relaxed);
    println!();
    ui::info(&format!(
        "{} hits, {n} requests in {:.2}s ({:.0} req/s), {} errors",
        rep.hits.len(),
        rep.seconds,
        n as f64 / rep.seconds,
        errors.load(Relaxed)
    ));
    Ok(rep)
}

fn row(h: &Hit, in_url: bool) -> String {
    let code = h.status.to_string();
    let code = match h.status / 100 {
        2 => ui::green(&code),
        3 => ui::cyan(&code),
        4 => ui::yellow(&code),
        _ => ui::red(&code),
    };
    let what = if in_url {
        ui::clean(&h.url)
    } else {
        ui::clean(&h.input)
    };
    let to = h
        .redirect
        .as_ref()
        .map(|r| ui::dim(&format!(" → {r}")))
        .unwrap_or_default();
    format!(
        "{code}    {:>9}{:>8}{:>7}{:>6}ms  {what}{to}",
        h.size, h.words, h.lines, h.ms
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges() {
        let r = Ranges::parse("200-299,404").unwrap();
        assert!(r.has(204) && r.has(404) && !r.has(300));
        assert!(Ranges::parse("all").unwrap().has(999) && Ranges::parse("x").is_err());
    }
    #[test]
    fn combinations() {
        let set = |k: &str, n: usize| (k.to_string(), (0..n).map(|i| format!("{k}{i}")).collect());
        let mut l = Lists {
            sets: vec![set("A", 2), set("B", 3)],
            pitchfork: false,
        };
        let all: HashSet<_> = (0..l.total()).map(|i| format!("{:?}", l.get(i))).collect();
        assert_eq!(all.len(), 6);
        l.pitchfork = true;
        assert_eq!(l.total(), 2);
    }
    #[test]
    fn noise_shapes() {
        let s = |size| Sample {
            status: 200,
            size,
            words: 5,
            lines: 2,
        };
        assert!(
            Noise::learn(&[s(100), s(105)])
                .iter()
                .any(|n| n.hit(&s(140)))
        );
        assert!(
            !Noise::learn(&[s(100), s(100)])
                .iter()
                .any(|n| n.hit(&s(140)))
        );
    }
}

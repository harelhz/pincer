//! ffuf-style web fuzzer: put FUZZ anywhere in the URL, headers or body.
use crate::http::{raw::{Client, split}, until_stop};
use crate::report::{Hit, Report};
use crate::{net, stop, ui};
use anyhow::{Context, Result, bail};
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

mod job;
mod noise;
mod rules;
mod template;
mod words;

use job::Job;
use template::{Shot, Source};
pub use words::{Mode, WORDS};
use words::Lists;

#[derive(clap::Args, Clone, Debug)]
pub struct FuzzArgs {
    /// Target URL; /FUZZ is appended when no keyword is used
    #[arg(short, long, required_unless_present = "request", default_value = "", hide_default_value = true)]
    pub url: String,
    /// Wordlist file, optionally file:KEYWORD (repeatable), or - for standard input. Default: built-in list
    #[arg(short, long)]
    pub wordlist: Vec<String>,
    /// Take the request from a file as saved by Burp; its Host header names the target unless -u is given
    #[arg(long, value_name = "FILE")]
    pub request: Option<PathBuf>,
    /// Protocol for --request
    #[arg(long, default_value = "https", value_parser = ["https", "http"])]
    pub request_proto: String,
    /// HTTP method (POST if -d is used)
    #[arg(short = 'X', long, default_value = "GET")]
    pub method: String,
    /// Extra header "Name: value" (repeatable)
    #[arg(short = 'H', long)]
    pub header: Vec<String>,
    /// Cookies, e.g. "a=1; b=FUZZ"
    #[arg(short = 'b', long)]
    pub cookie: Option<String>,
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
    /// Match time to the first byte in milliseconds, e.g. ">500"
    #[arg(long)]
    pub mt: Option<String>,
    /// Match a regex in the body or headers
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
    /// Filter time to the first byte in milliseconds, e.g. "<100"
    #[arg(long)]
    pub ft: Option<String>,
    /// Filter a regex in the body or headers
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
    /// How to combine wordlists
    #[arg(long, value_enum, default_value_t)]
    pub mode: Mode,
    /// Same as --mode pitchfork
    #[arg(long, conflicts_with = "mode")]
    pub pitchfork: bool,
    /// Send words in the URL without encoding spaces and other illegal characters
    #[arg(long)]
    pub raw: bool,
    /// Proxy, e.g. http://127.0.0.1:8080 or socks5://127.0.0.1:1080
    #[arg(short = 'x', long)]
    pub proxy: Option<String>,
}

impl FuzzArgs {
    pub fn simple(url: &str) -> Self {
        Self {
            url: url.into(), wordlist: vec![], request: None, request_proto: "https".into(), method: "GET".into(), header: vec![], cookie: None,
            data: None, ext: vec![], threads: 64, rate: None, timeout: 10, mc: None, ms: None, mw: None, ml: None, mt: None, mr: None, fc: None,
            fs: None, fw: None, fl: None, ft: None, fr: None, no_ac: false, follow: false, recursion: 0, mode: Mode::Clusterbomb, pitchfork: false,
            raw: false, proxy: None,
        }
    }

    /// The request to send, from the command line or a file.
    fn source(&self) -> Result<Source> {
        let headers = net::parse_headers(&self.header)?;
        let mut s = match &self.request {
            Some(f) => {
                let raw = std::fs::read(f).with_context(|| format!("cannot read {}", f.display()))?;
                let mut s = Source::parse(&raw, &self.request_proto).with_context(|| format!("{} is not a raw HTTP request", f.display()))?;
                if self.method != "GET" { s.method = self.method.to_uppercase(); }
                for (k, v) in headers { s.set(&k, v); }
                s
            }
            None => {
                let url = self.url.split('#').next().unwrap_or("").trim();
                let method = if self.data.is_some() && self.method == "GET" { "POST".into() } else { self.method.to_uppercase() };
                Source { method, url: url.into(), headers, body: vec![] }
            }
        };
        if let Some(c) = &self.cookie {
            let old = s.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("cookie")).map(|(_, v)| format!("{v}; ")).unwrap_or_default();
            s.set("Cookie", old + c);
        }
        if let Some(d) = &self.data {
            s.body = d.clone().into_bytes();
            if !s.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-type")) { s.set("Content-Type", "application/x-www-form-urlencoded".into()); }
        }
        if s.method.is_empty() || !s.method.bytes().all(|b| b.is_ascii_graphic() || b >= 0x80) { bail!("bad HTTP method {:?}", s.method); }
        Ok(s)
    }
}

/// The URL without its login, since reports are passed on. If the login holds a keyword, then that is what is looked for.
fn public(url: &str, keys: &[&str]) -> String {
    let at = url.find("://").map_or(0, |i| i + 3);
    let end = url[at..].find(['/', '?']).map_or(url.len(), |i| at + i);
    match url[at..end].rfind('@') {
        Some(i) if !keys.iter().any(|k| url[at..at + i].contains(k)) => format!("{}{}", &url[..at], &url[at + i + 1..]),
        _ => url.into(),
    }
}

pub async fn run(a: &FuzzArgs) -> Result<Report> {
    let started = Instant::now();
    let mut src = a.source()?;
    // Reading a list from a terminal or a slow pipe must not keep Ctrl-C waiting. A plain
    // thread will do: the runtime would wait for its own ones before it lets the program end.
    let (tx, rx) = tokio::sync::oneshot::channel();
    let own = a.clone();
    std::thread::spawn(move || { let _ = tx.send(Lists::load(&own)); });
    let Some(lists) = until_stop(rx).await else { return Ok(Report::new("fuzz", &public(&src.url, &["FUZZ"]))) };
    let lists = Arc::new(lists.context("the wordlists could not be read")??);
    let keys = lists.keys();
    let sniper = lists.mode() == Mode::Sniper;
    if !sniper {
        let unused = keys.iter().find(|k| !src.contains(k));
        if let Some(k) = unused {
            if keys.len() > 1 || a.request.is_some() { bail!("keyword {k} does not appear in the request"); }
            if src.url.contains('?') { bail!("put {k} where the words should go, e.g. {}{k}", src.url); }
            src.url = format!("{}/{k}", src.url.trim_end_matches('/'));
        }
        if !keys.contains(&"FUZZ") && src.contains("FUZZ") { ui::warn("FUZZ is sent as it is, because every wordlist has another keyword"); }
    }
    let via = if a.request.is_some() && !a.url.is_empty() { Some(split(a.url.as_bytes())?.origin) } else { None };
    let shots = if sniper { src.snipe(keys[0])? } else { vec![src.clone()] }
        .iter().map(|s| Shot::new(s, &keys, a.raw, via.clone())).collect::<Result<Vec<_>>>()?;
    if a.recursion > 0 && (sniper || keys != ["FUZZ"] || !shots[0].recursable()) { bail!("recursion needs a URL that ends in /FUZZ and one wordlist"); }

    let mut rep = Report::new("fuzz", &public(&src.url, &keys));
    let threads = net::socket_budget(a.threads);
    let client = Client::new(Duration::from_secs(a.timeout.max(1)), a.proxy.as_deref())?;
    let run = job::Run::new(a, client, lists.clone())?;
    let positions = shots.len();
    let mut queue: VecDeque<_> = shots.into_iter().enumerate().map(|(i, s)| (s, 0, i + 1)).collect();
    let mut visited = HashSet::new();
    let mut first = true;

    while let Some((shot, depth, at)) = queue.pop_front() {
        if stop::requested() || run.gave_up() { break; }
        let name = if positions > 1 { format!(" (position {at} of {positions})") } else { String::new() };
        ui::section(&(ui::clean(&shot.url(&keys.iter().map(|k| k.as_bytes()).collect::<Vec<_>>())) + &name));
        let mut job = Job::new(&run, shot, (positions > 1).then_some(at));
        match until_stop(job.calibrate(a)).await {
            None => break,
            Some(Ok(())) => {}
            Some(Err(e)) if first => {
                let hint = a.request.is_some() && a.url.is_empty() && a.request_proto == "https" && format!("{e:#}").contains("TLS handshake");
                return Err(e.context(if hint { "target is not reachable with TLS; for plain HTTP add --request-proto http" } else { "target is not reachable" }));
            }
            Some(Err(e)) => { ui::warn(&format!("skipping: {e:#}")); continue; }
        }
        first = false;
        println!("{}", ui::dim(&format!("{:<7}{:>9}{:>8}{:>7}{:>8}  URL", "STATUS", "SIZE", "WORDS", "LINES", "TIME")));
        let (mut hits, dirs) = job.run(threads).await;
        hits.sort_by(|a: &Hit, b| a.url.cmp(&b.url).then_with(|| a.input.cmp(&b.input)));
        rep.hits.extend(hits);
        if depth < a.recursion {
            for (dir, shot) in dirs { if visited.insert(dir) { queue.push_back((shot, depth + 1, 1)); } }
        }
    }
    rep.interrupted |= run.gave_up();
    rep.seconds = started.elapsed().as_secs_f64();
    println!();
    ui::info(&format!("{} hits, {}", rep.hits.len(), run.summary(rep.seconds)));
    Ok(rep)
}

#[cfg(test)]
mod tests {
    #[test]
    fn logins_stay_out_of_reports() {
        let p = |u| super::public(u, &["FUZZ"]);
        assert_eq!([p("http://bob:p@ss@h:80/FUZZ"), p("bob:x@h"), p("http://h/a@b/FUZZ"), p("http://admin:FUZZ@h/")], ["http://h:80/FUZZ", "h", "http://h/a@b/FUZZ", "http://admin:FUZZ@h/"]);
    }
}

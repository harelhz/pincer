//! Which answers are shown.
use super::FuzzArgs;
use crate::http::raw::{Body, Reply};
use anyhow::{Context, Result, bail};
use regex::bytes::Regex;

const DEFAULT: &str = "200-299,301,302,307,401,403,405,500";

/// The numbers a user knows from ffuf, counted in the same way.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Sample { pub status: u16, pub size: u64, pub words: usize, pub lines: usize, pub ms: u64 }

impl Sample {
    pub fn of(r: &Reply) -> Self {
        let count = |c: u8| r.body.iter().filter(|b| **b == c).count() + 1;
        // An unread or broken body has no words worth counting.
        let (words, lines) = match r.state { Body::Whole => (count(b' '), count(b'\n')), Body::Cut => (1, 1), Body::Skipped => (0, 0) };
        Self { status: r.status, size: r.size, words, lines, ms: r.wait.as_millis() as u64 }
    }
}

#[derive(Default, Debug)]
struct Ranges(Vec<(u64, u64)>);
impl Ranges {
    fn parse(s: &str) -> Result<Self> {
        s.split(',').map(|p| {
            let p = p.trim();
            if p == "all" { return Ok((0, u64::MAX)); }
            let (a, b) = p.split_once('-').unwrap_or((p, p));
            let (a, b) = (a.trim().parse()?, b.trim().parse()?);
            if a > b { bail!("{p} is backwards"); }
            Ok((a, b))
        }).collect::<Result<_>>().map(Self).with_context(|| format!("bad number list {s:?}"))
    }
    /// `>100` or `<100`, in milliseconds.
    fn time(s: &str) -> Result<Self> {
        let n = |t: &str| t.trim().trim_end_matches("ms").parse::<u64>().with_context(|| format!("bad time {s:?}"));
        Ok(Self(vec![match s.trim().split_at_checked(1) {
            Some((">", t)) => (n(t)?.saturating_add(1), u64::MAX),
            Some(("<", t)) => (0, n(t)?.checked_sub(1).with_context(|| format!("nothing is faster than {s:?}"))?),
            _ => bail!("a time must look like '>100' or '<100' (milliseconds), got {s:?}"),
        }]))
    }
    fn has(&self, n: u64) -> bool { self.0.iter().any(|(a, b)| (*a..=*b).contains(&n)) }
}

#[derive(Default)]
struct Rules { code: Ranges, size: Ranges, words: Ranges, lines: Ranges, time: Ranges, re: Option<Regex> }
impl Rules {
    fn new([c, s, w, l, t, r]: [Option<&str>; 6]) -> Result<Self> {
        let p = |o: Option<&str>| o.map_or(Ok(Ranges::default()), Ranges::parse);
        Ok(Self { code: p(c)?, size: p(s)?, words: p(w)?, lines: p(l)?, time: t.map(Ranges::time).transpose()?.unwrap_or_default(), re: r.map(Regex::new).transpose()? })
    }
    fn any(&self, x: &Sample, r: &Reply) -> bool {
        self.code.has(x.status.into()) || self.size.has(x.size) || self.words.has(x.words as u64) || self.lines.has(x.lines as u64) || self.time.has(x.ms)
            || self.re.as_ref().is_some_and(|re| re.is_match(&r.body) || re.is_match(&r.head))
    }
}

pub struct Filter { keep: Rules, drop: Rules }
impl Filter {
    pub fn new(a: &FuzzArgs) -> Result<Self> {
        let own = [&a.ms, &a.mw, &a.ml, &a.mt, &a.mr].map(|s| s.as_deref());
        let [ms, mw, ml, mt, mr] = own;
        // Any matcher of the user replaces the default one.
        let mc = a.mc.as_deref().or(own.iter().all(Option::is_none).then_some(DEFAULT));
        Ok(Self {
            keep: Rules::new([mc, ms, mw, ml, mt, mr])?,
            drop: Rules::new([&a.fc, &a.fs, &a.fw, &a.fl, &a.ft, &a.fr].map(|s| s.as_deref()))?,
        })
    }
    pub fn shows(&self, s: &Sample, r: &Reply) -> bool { self.keep.any(s, r) && !self.drop.any(s, r) }
    /// The user asked for this very status code, not just for a range or everything.
    pub fn names(&self, code: u16) -> bool { self.keep.code.0.contains(&(code.into(), code.into())) }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges() {
        let r = Ranges::parse("200-299, 404").unwrap();
        assert!(r.has(204) && r.has(404) && !r.has(300));
        assert!(Ranges::parse("all").unwrap().has(999) && Ranges::parse("x").is_err() && Ranges::parse("300-200").is_err());
    }
    #[test]
    fn times() {
        let has = |s: &str, n| Ranges::time(s).unwrap().has(n);
        assert!(has(">100", 101) && !has(">100", 100) && has("<100", 99) && !has("<100", 100) && has("> 5ms", 6));
        for bad in ["100", "", "<0", ">x", "é"] { assert!(Ranges::time(bad).is_err(), "{bad}"); }
    }
    #[test]
    fn counts_like_ffuf() {
        let s = |body: &[u8], state| { let s = Sample::of(&Reply { status: 200, head: vec![], body: body.to_vec(), state, size: body.len() as u64, wait: Default::default(), cert: None }); (s.size, s.words, s.lines) };
        // Measured with ffuf on the same bodies.
        assert_eq!(s(b"", Body::Whole), (0, 1, 1));
        assert_eq!(s(b"two   spaces\t\n\nend  \n", Body::Whole), (21, 6, 4));
        assert_eq!(s(b"abc def", Body::Cut).1, 1);
        assert_eq!(s(b"", Body::Skipped).1, 0);
    }
}

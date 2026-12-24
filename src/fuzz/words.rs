//! Wordlists, and how several of them are combined.
use super::FuzzArgs;
use crate::ui;
use anyhow::{Context, Result, bail};
use std::collections::HashSet;

pub const WORDS: &str = include_str!("../../data/words.txt");

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Mode {
    /// Every combination of all wordlists
    #[default]
    Clusterbomb,
    /// All wordlists side by side; shorter ones start over
    Pitchfork,
    /// One wordlist, tried at each §marked§ position in turn
    Sniper,
}

/// Extensions as the user means them: `php, .txt` is `php` and `txt`.
pub fn extensions(list: &[String]) -> Vec<String> {
    list.iter().map(|e| e.trim().trim_start_matches('.').to_string()).filter(|e| !e.is_empty()).collect()
}

/// One wordlist in a single allocation. Words are bytes, because password lists are often not UTF-8.
#[derive(Default)]
pub struct Words { pub key: String, text: Vec<u8>, starts: Vec<usize> }

impl Words {
    pub fn len(&self) -> usize { self.starts.len() }
    pub fn is_empty(&self) -> bool { self.starts.is_empty() }
    pub fn get(&self, i: usize) -> &[u8] {
        let Some(&a) = self.starts.get(i) else { return &[] };
        &self.text[a..self.starts.get(i + 1).copied().unwrap_or(self.text.len())]
    }
    fn push(&mut self, parts: &[&[u8]]) {
        self.starts.push(self.text.len());
        for p in parts { self.text.extend_from_slice(p); }
    }
    fn dedup(self) -> Self {
        let mut seen = HashSet::with_capacity(self.len());
        let keep: Vec<usize> = (0..self.len()).filter(|i| seen.insert(self.get(*i))).collect();
        if keep.len() == self.len() { return self; }
        let mut out = Self { key: self.key.clone(), ..Default::default() };
        for i in keep { out.push(&[self.get(i)]); }
        out
    }
    /// Words that cannot exist should look like the real ones, so remember whether those are all numbers.
    pub fn numeric(&self) -> bool { (0..self.len()).all(|i| !self.get(i).is_empty() && self.get(i).iter().all(u8::is_ascii_digit)) }

    fn parse(key: String, raw: &[u8], ext: &[String], keep_all: bool) -> (Self, usize) {
        let mut out = Self { key, ..Default::default() };
        if raw.is_empty() { return (out, 0); }
        let raw = raw.strip_prefix(b"\xef\xbb\xbf").unwrap_or(raw);
        let lines = || raw.strip_suffix(b"\n").unwrap_or(raw).split(|b| *b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
        // Lists by DirBuster start with a licence. Later on a word may well start with '#', and some passwords do.
        let skip = if keep_all { 0 } else { lines().take_while(|l| *l == b"#" || l.starts_with(b"# ")).count() };
        for w in lines().skip(skip).filter(|l| keep_all || !l.is_empty()) {
            out.push(&[w]);
            for e in ext { out.push(&[w, b".", e.as_bytes()]); }
        }
        (out, skip)
    }
}

pub struct Lists { pub sets: Vec<Words>, mode: Mode }

impl Lists {
    pub fn load(a: &FuzzArgs) -> Result<Self> {
        let mode = if a.pitchfork { Mode::Pitchfork } else { a.mode };
        let specs = if a.wordlist.is_empty() { vec![String::new()] } else { a.wordlist.clone() };
        let ext = extensions(&a.ext);
        let mut sets: Vec<Words> = Vec::new();
        for spec in specs {
            let (path, key) = match spec.rsplit_once(':') {
                Some((p, k)) if !k.is_empty() && k.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') => (p, k),
                _ => (spec.as_str(), "FUZZ"),
            };
            if sets.iter().any(|s| s.key == key) { bail!("keyword {key} is used twice; write file:OTHERKEY"); }
            let raw = match path {
                "" => WORDS.as_bytes().to_vec(),
                "-" => { let mut b = Vec::new(); std::io::Read::read_to_end(&mut std::io::stdin(), &mut b).context("cannot read words from standard input")?; b }
                p => std::fs::read(p).with_context(|| format!("cannot read wordlist {p}"))?,
            };
            // Lists used side by side must stay in step, so nothing is left out of them.
            let side = mode == Mode::Pitchfork;
            let (mut words, skipped) = Words::parse(key.into(), &raw, if key == "FUZZ" { &ext } else { &[] }, side);
            drop(raw);
            if skipped > 0 { ui::info(&format!("{path}: skipped {skipped} comment lines at the top")); }
            if !side { words = words.dedup(); }
            if words.is_empty() { bail!("wordlist {path} is empty"); }
            sets.push(words);
        }
        let lists = Self { sets, mode };
        let longest = lists.sets.iter().map(Words::len).max().unwrap_or(0);
        if mode == Mode::Pitchfork && lists.sets.iter().any(|s| s.len() != longest) {
            ui::warn(&format!("the wordlists differ in length ({}); shorter ones start over", lists.sets.iter().map(|s| format!("{} {}", s.key, s.len())).collect::<Vec<_>>().join(", ")));
        }
        if mode == Mode::Sniper && lists.sets.len() != 1 { bail!("sniper mode takes one wordlist"); }
        lists.sets.iter().try_fold(1usize, |n, s| n.checked_mul(s.len())).context("too many combinations of words")?;
        Ok(lists)
    }

    pub fn mode(&self) -> Mode { self.mode }
    pub fn keys(&self) -> Vec<&str> { self.sets.iter().map(|s| s.key.as_str()).collect() }
    pub fn total(&self) -> usize {
        let n = self.sets.iter().map(Words::len);
        if self.mode == Mode::Pitchfork { n.max().unwrap_or(0) } else { n.product() }
    }
    /// The words of combination `i`, one per list.
    pub fn get<'a>(&'a self, mut i: usize, out: &mut Vec<&'a [u8]>) {
        out.clear();
        for s in &self.sets {
            out.push(s.get(i % s.len()));
            if self.mode != Mode::Pitchfork { i /= s.len(); }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn all(l: &Lists) -> Vec<String> {
        let mut w = Vec::new();
        (0..l.total()).map(|i| { l.get(i, &mut w); w.iter().map(|b| String::from_utf8_lossy(b)).collect::<Vec<_>>().join(" ") }).collect()
    }
    fn words(key: &str, text: &str) -> Words { Words::parse(key.into(), text.as_bytes(), &[], false).0 }

    #[test]
    fn combinations() {
        let mut l = Lists { sets: vec![words("A", "a\nb\n"), words("B", "1\n2\n3")], mode: Mode::Clusterbomb };
        assert_eq!(all(&l), ["a 1", "b 1", "a 2", "b 2", "a 3", "b 3"]);
        l.mode = Mode::Pitchfork;
        assert_eq!(all(&l), ["a 1", "b 2", "a 3"]);
    }
    #[test]
    fn lines_are_kept_as_they_are() {
        let raw = b"#\n# Copyright\n#\nadmin\r\n#1bitch\n\nse\xf1or\n trail \nadmin\n# late";
        let (w, skipped) = Words::parse("K".into(), raw, &[], false);
        let w = w.dedup();
        assert_eq!((0..w.len()).map(|i| w.get(i)).collect::<Vec<_>>(), [&b"admin"[..], b"#1bitch", b"se\xf1or", b" trail ", b"# late"]);
        assert_eq!(skipped, 3);
        // Side by side, every line counts, even an empty password.
        assert_eq!(Words::parse("K".into(), b"# a\n\nb\nb\n", &[], true).0.len(), 4);
    }
    #[test]
    fn words_with_extensions() {
        let (w, _) = Words::parse("FUZZ".into(), b"x\ny", &extensions(&["php".into(), " .bak".into(), "".into()]), false);
        assert_eq!((0..w.len()).map(|i| String::from_utf8_lossy(w.get(i)).into_owned()).collect::<Vec<_>>(), ["x", "x.php", "x.bak", "y", "y.php", "y.bak"]);
    }
    #[test]
    fn built_in_list_is_clean() {
        let w = words("FUZZ", WORDS);
        assert!(w.len() > 600 && w.len() == WORDS.lines().count(), "no blank lines or comments");
        assert_eq!(w.dedup().len(), WORDS.lines().count(), "no repeats");
        assert!(!words("N", WORDS).numeric() && words("N", "1\n20").numeric());
    }
}

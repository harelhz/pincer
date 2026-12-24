//! Unpacks gzip, for `sitemap.xml.gz` and for file stores that send compressed
//! scripts without being asked. Broken input gives whatever came before the damage.

use std::sync::LazyLock;

struct Bits<'a> { data: &'a [u8], pos: usize, acc: u32, n: u32 }

impl Bits<'_> {
    /// The next `n` bits, at most 16.
    fn take(&mut self, n: u32) -> Option<usize> {
        while self.n < n {
            self.acc |= u32::from(*self.data.get(self.pos)?) << self.n;
            self.pos += 1;
            self.n += 8;
        }
        let v = self.acc & ((1 << n) - 1);
        self.acc >>= n;
        self.n -= n;
        Some(v as usize)
    }
}

/// Canonical Huffman code: how many codes have each length, and the symbols in order.
struct Huffman { count: [usize; 16], symbols: Vec<usize> }

/// Built once, because a hostile file can hold millions of empty blocks.
static FIXED: LazyLock<(Huffman, Huffman)> = LazyLock::new(|| {
    let lengths: Vec<usize> = (0..288).map(|i| match i { 0..=143 => 8, 144..=255 => 9, 256..=279 => 7, _ => 8 }).collect();
    (Huffman::new(&lengths), Huffman::new(&[5; 30]))
});

impl Huffman {
    /// `lengths` holds the code length of each symbol, 0 to 15.
    fn new(lengths: &[usize]) -> Self {
        let (mut count, mut at) = ([0; 16], [0; 16]);
        for l in lengths { count[*l] += 1; }
        count[0] = 0;
        for i in 1..16 { at[i] = at[i - 1] + count[i - 1]; }
        let mut symbols = vec![0; lengths.len()];
        for (symbol, l) in lengths.iter().enumerate().filter(|l| *l.1 > 0) {
            symbols[at[*l]] = symbol;
            at[*l] += 1;
        }
        Self { count, symbols }
    }
    fn read(&self, b: &mut Bits) -> Option<usize> {
        // `first` is the first code of the current length and `index` its position in `symbols`.
        let (mut code, mut first, mut index) = (0usize, 0usize, 0usize);
        for n in &self.count[1..] {
            code |= b.take(1)?;
            let at = code.checked_sub(first)?;
            if at < *n { return self.symbols.get(index + at).copied(); }
            index += n;
            first = (first + n) << 1;
            code <<= 1;
        }
        None
    }
}

/// Base value and number of extra bits for each length and distance symbol.
fn scale(sym: usize, step: usize, base: usize) -> (usize, u32) {
    if sym < 2 * step { return (base + sym, 0); }
    let extra = sym / step - 1;
    (base + ((step + sym % step) << extra), extra as u32)
}

fn blocks(b: &mut Bits, cap: usize, out: &mut Vec<u8>) -> Option<()> {
    loop {
        let last = b.take(1)? == 1;
        let own;
        let (lit, dist) = match b.take(2)? {
            0 => {
                (b.acc, b.n) = (0, 0);
                let len = b.take(16)?;
                b.take(16)?;
                let rest = b.data.get(b.pos..)?;
                let part = rest.get(..len.min(cap - out.len())).unwrap_or(rest);
                out.extend_from_slice(part.get(..cap - out.len()).unwrap_or(part));
                b.pos += len;
                if last || out.len() >= cap { return Some(()); }
                continue;
            }
            1 => (&FIXED.0, &FIXED.1),
            2 => {
                let (lits, dists, codes) = (b.take(5)? + 257, b.take(5)? + 1, b.take(4)? + 4);
                let mut lens = [0; 19];
                for i in [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15].into_iter().take(codes) { lens[i] = b.take(3)?; }
                let code = Huffman::new(&lens);
                let mut all: Vec<usize> = Vec::new();
                while all.len() < lits + dists {
                    let (v, n) = match code.read(b)? {
                        16 => (*all.last()?, 3 + b.take(2)?),
                        17 => (0, 3 + b.take(3)?),
                        18 => (0, 11 + b.take(7)?),
                        v => (v, 1),
                    };
                    all.extend(std::iter::repeat_n(v, n));
                }
                own = (Huffman::new(all.get(..lits)?), Huffman::new(all.get(lits..lits + dists)?));
                (&own.0, &own.1)
            }
            _ => return None,
        };
        loop {
            if out.len() >= cap { return Some(()); }
            match lit.read(b)? {
                v @ 0..=255 => out.push(v as u8),
                256 => break,
                285 => copy(b, 258, dist, cap, out)?,
                v => {
                    let (base, extra) = scale(v - 257, 4, 3);
                    let len = base + b.take(extra)?;
                    copy(b, len, dist, cap, out)?;
                }
            }
        }
        if last { return Some(()); }
    }
}

/// Repeat `len` bytes from a distance that comes next in the stream.
fn copy(b: &mut Bits, len: usize, dist: &Huffman, cap: usize, out: &mut Vec<u8>) -> Option<()> {
    let (base, extra) = scale(dist.read(b)?, 2, 1);
    let from = out.len().checked_sub(base + b.take(extra)?)?;
    // The source may overlap what is being written.
    for i in from..from + len.min(cap - out.len()) { out.push(*out.get(i)?); }
    Some(())
}

/// Unpack at most `cap` bytes. `None` if this is not gzip.
pub fn unpack(data: &[u8], cap: usize) -> Option<Vec<u8>> {
    let [0x1f, 0x8b, 8, flags, _, _, _, _, _, _, rest @ ..] = data else { return None };
    let mut rest = rest;
    if flags & 4 != 0 {
        let len = usize::from(*rest.first()?) | usize::from(*rest.get(1)?) << 8;
        rest = rest.get(2 + len..)?;
    }
    // File name and comment, each ending in a zero byte.
    for bit in [8, 16] { if flags & bit != 0 { rest = rest.get(rest.iter().position(|c| *c == 0)? + 1..)?; } }
    if flags & 2 != 0 { rest = rest.get(2..)?; }
    let mut out = Vec::new();
    let _ = blocks(&mut Bits { data: rest, pos: 0, acc: 0, n: 0 }, cap, &mut out);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> { (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()).collect() }

    /// Written by zlib: a stored block, a fixed code, and a dynamic code behind a file name, comment and extra field.
    const STORED: &str = "1f8b0800000000000003011100eeff3c6c6f633e2f706c61696e3c2f6c6f633e16d4796d11000000";
    const FIXED: &str = "1f8b0800000000000003b3c9c94fb6d34fcbac484d41266df441e200b1597c301d000000";
    const FIXED_HEAD: &str = "1f8b0800000000000003";
    const DYNAMIC: &str = "1f8b081c0000000000030300616263736974656d61702e786d6c006e6f7465009d924b0ac3300c448fe4f827c96072996c032985debfb4ab64f166e19df1a0d17c343fef739fe775ece995b6997eaf99fe9f772423\
        d21019cc6608958e50e5a9c6bb8c0506bbaa2c90f99a23e485095904eb339e1a2241b6e5a27bded5997088b6c4cd884313bb98b0b3afe07439c2c21d071376165838dd10572d4e97c5679e0aaecb44936cb9b2af2c\
        92e78eb9fe60c7ce11ba98aa4bd0920c215e58b695704525a24851fff368be8a8c09344b060000";

    #[test]
    fn unpacks_every_block_type() {
        let text = |s: &str, cap| String::from_utf8(unpack(&hex(s), cap).unwrap()).unwrap();
        assert_eq!(text(STORED, 999), "<loc>/plain</loc>");
        assert_eq!(text(FIXED, 999), "<loc>/fixed/fixed/fixed</loc>");
        let want: String = (0..60).map(|i| format!("<url><loc>/p/{}</loc></url>", i * i % 97)).collect();
        assert_eq!(text(DYNAMIC, 9999), want);
        // Stops at the limit, and keeps what a cut-off file still gives.
        assert_eq!(text(DYNAMIC, 100), want[..100]);
        assert_eq!(text(STORED, 5), "<loc>");
        assert!(want.starts_with(&text(&DYNAMIC[..DYNAMIC.len() - 60], 9999)));
    }

    #[test]
    fn hostile_input() {
        let all: Vec<Vec<u8>> = [STORED, FIXED, DYNAMIC].map(hex).into();
        fastrand::seed(9);
        for _ in 0..20_000 {
            let mut d = fastrand::choice(&all).unwrap().clone();
            for _ in 0..fastrand::usize(1..6) { let i = fastrand::usize(10..d.len()); d[i] = fastrand::u8(..); }
            d.truncate(fastrand::usize(10..=d.len()));
            assert!(unpack(&d, 5000).is_none_or(|o| o.len() <= 5000));
        }
        assert_eq!(unpack(b"<html>", 10), None);
        // Nothing but empty blocks.
        let t = std::time::Instant::now();
        let mut d = hex(FIXED_HEAD);
        d.extend([0x02, 0x08, 0x20, 0x80, 0x00].repeat(400_000));
        assert_eq!(unpack(&d, 5000).map(|o| o.len()), Some(0));
        assert!(t.elapsed().as_secs() < 10, "{:?}", t.elapsed());
    }
}

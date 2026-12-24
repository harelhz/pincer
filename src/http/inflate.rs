//! Decoding of gzip and deflate bodies, so that matchers and checks see text.
//!
//! The input comes from the target: it may be cut off, corrupt or a bomb. The
//! decoder never fails, it returns what it could read, up to `cap` bytes.
use std::sync::LazyLock;

/// Blocks without any data that are put up with. Real encoders hardly ever
/// write one, but a few megabytes of them would take minutes to read.
const MAX_EMPTY: usize = 1000;

/// Decode a body by its Content-Encoding. `None` if this is not a known encoding or not what it claims to be.
pub fn decode(encoding: &str, body: &[u8], cap: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut whole = false;
    match encoding.trim().to_ascii_lowercase().as_str() {
        "gzip" => {
            // Several gzip members in a row are one file.
            let mut rest = body;
            while let Some(data) = gzip_header(rest) {
                let used = inflate(data, &mut out, cap);
                whole |= used.is_some();
                // Checksum and length follow each member.
                match used.and_then(|n| data.get(n + 8..)) { Some(r) if !r.is_empty() && out.len() < cap => rest = r, _ => break }
            }
        }
        "deflate" => {
            // The standard means zlib, some servers send bare deflate data.
            let zlib = matches!(body, [a, b, ..] if a & 15 == 8 && (u32::from(*a) << 8 | u32::from(*b)).is_multiple_of(31));
            whole = inflate(if zlib { &body[2..] } else { body }, &mut out, cap).is_some();
        }
        _ => return None,
    }
    // An empty page is a proper result too, but only if the data say so.
    (whole || !out.is_empty()).then_some(out)
}

/// The compressed data behind a gzip header.
fn gzip_header(b: &[u8]) -> Option<&[u8]> {
    let flags = *b.strip_prefix(&[0x1f, 0x8b, 8])?.first()?;
    let mut rest = b.get(10..)?;
    if flags & 4 != 0 {
        let n = usize::from(*rest.first()?) | usize::from(*rest.get(1)?) << 8;
        rest = rest.get(2 + n..)?;
    }
    // Zero-terminated file name and comment.
    for bit in [8, 16] {
        if flags & bit != 0 { rest = rest.get(rest.iter().position(|c| *c == 0)? + 1..)?; }
    }
    if flags & 2 != 0 { rest = rest.get(2..)?; }
    Some(rest)
}

struct Bits<'a> { data: &'a [u8], pos: usize, hold: u32, have: u32 }
impl Bits<'_> {
    fn take(&mut self, n: u32) -> Option<u32> {
        while self.have < n {
            self.hold |= u32::from(*self.data.get(self.pos)?) << self.have;
            self.pos += 1;
            self.have += 8;
        }
        let v = self.hold & ((1u32 << n) - 1);
        self.hold >>= n;
        self.have -= n;
        Some(v)
    }
}

/// A canonical Huffman code: how many codes there are of each length, and the symbols in code order.
struct Code { count: [u16; 16], symbols: Vec<u16> }
impl Code {
    fn new(lengths: &[u8]) -> Self {
        let mut count = [0; 16];
        for l in lengths { count[usize::from(l & 15)] += 1; }
        count[0] = 0;
        let mut symbols: Vec<u16> = (0..lengths.len() as u16).filter(|s| lengths[usize::from(*s)] > 0).collect();
        symbols.sort_by_key(|s| lengths[usize::from(*s)]);
        Self { count, symbols }
    }
    fn next(&self, b: &mut Bits) -> Option<u16> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for n in &self.count[1..] {
            code |= b.take(1)? as i32;
            let n = i32::from(*n);
            if code - n < first { return self.symbols.get(usize::try_from(index + code - first).ok()?).copied(); }
            index += n;
            first = (first + n) << 1;
            code <<= 1;
        }
        None
    }
}

const LEN: [(u16, u32); 29] = [
    (3, 0), (4, 0), (5, 0), (6, 0), (7, 0), (8, 0), (9, 0), (10, 0), (11, 1), (13, 1), (15, 1), (17, 1), (19, 2), (23, 2), (27, 2),
    (31, 2), (35, 3), (43, 3), (51, 3), (59, 3), (67, 4), (83, 4), (99, 4), (115, 4), (131, 5), (163, 5), (195, 5), (227, 5), (258, 0),
];
const DIST: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];

/// The code that every "fixed" block uses.
static FIXED: LazyLock<(Code, Code)> = LazyLock::new(|| {
    let mut l = [8u8; 288];
    l[144..256].fill(9);
    l[256..280].fill(7);
    (Code::new(&l), Code::new(&[5; 30]))
});

/// Append the inflated data to `out`. Returns how much input was used, or `None` if it ended early.
fn inflate(data: &[u8], out: &mut Vec<u8>, cap: usize) -> Option<usize> {
    let mut b = Bits { data, pos: 0, hold: 0, have: 0 };
    // Distances may not reach back into an earlier gzip member.
    let start = out.len();
    let mut empty = 0;
    loop {
        let before = out.len();
        let last = b.take(1)? == 1;
        match b.take(2)? {
            0 => {
                // Stored: starts at the next whole byte, and `take` never holds one in reserve.
                (b.hold, b.have) = (0, 0);
                let n = usize::from(*data.get(b.pos)?) | usize::from(*data.get(b.pos + 1)?) << 8;
                let from = b.pos + 4;
                let chunk = &data[from.min(data.len())..(from + n).min(data.len())];
                out.extend_from_slice(&chunk[..chunk.len().min(cap.saturating_sub(out.len()))]);
                b.pos = from + n;
                if out.len() >= cap || chunk.len() < n { return None; }
            }
            1 => block(&mut b, &FIXED.0, &FIXED.1, out, start, cap)?,
            2 => {
                let (lits, dists, n) = (b.take(5)? as usize + 257, b.take(5)? as usize + 1, b.take(4)? as usize + 4);
                let mut l = [0u8; 19];
                for i in [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15].into_iter().take(n) { l[i] = b.take(3)? as u8; }
                let code = Code::new(&l);
                let mut l: Vec<u8> = Vec::with_capacity(320);
                while l.len() < lits + dists {
                    let (v, n) = match code.next(&mut b)? {
                        16 => (*l.last()?, 3 + b.take(2)?),
                        17 => (0, 3 + b.take(3)?),
                        18 => (0, 11 + b.take(7)?),
                        s => (s as u8, 1),
                    };
                    l.extend(std::iter::repeat_n(v, n as usize));
                }
                let (a, d) = l.split_at(lits);
                block(&mut b, &Code::new(a), &Code::new(&d[..dists]), out, start, cap)?;
            }
            _ => return None,
        }
        if last { return Some(b.pos); }
        if out.len() == before { empty += 1; }
        if empty > MAX_EMPTY { return None; }
    }
}

fn block(b: &mut Bits, lit: &Code, dist: &Code, out: &mut Vec<u8>, start: usize, cap: usize) -> Option<()> {
    loop {
        match lit.next(b)? {
            256 => return Some(()),
            c @ 0..256 => out.push(c as u8),
            s => {
                let (base, extra) = *LEN.get(usize::from(s) - 257)?;
                let n = usize::from(base) + b.take(extra)? as usize;
                let d = usize::from(dist.next(b)?);
                let d = usize::from(*DIST.get(d)?) + b.take((d as u32 / 2).saturating_sub(1))? as usize;
                let from = out.len().checked_sub(d).filter(|f| *f >= start)?;
                // The copy may overlap what it is writing.
                for i in from..from + n { out.push(out[i]); }
            }
        }
        if out.len() >= cap { out.truncate(cap); return None; }
    }
}

#[cfg(test)]
mod tests {
    use super::decode;
    const TEXT: &[u8] = b"hello there\nthe password is hunter2\nbye";
    // Made with Python's gzip and zlib modules.
    const GZIP: &str = "1f8b08000000000002ffcb48cdc9c95728c9482d4ae502920a0589c5c5e5f945290a99c50a19a57925a945465c4995a9007ead19c827000000";
    const ZLIB: &str = "789ccb48cdc9c95728c9482d4ae502920a0589c5c5e5f945290a99c50a19a57925a945465c4995a90022d30e59";
    /// The numbers i * 7919 % 1000 for i below 60, each with a comma; uses a dynamic code.
    const DYNAMIC: &str = "78da0dcfb90d004008c4c0861c1c3ff4dfd86d46b042e3c7d9b1b14c0d3d4d5d51966404518e8f61f7b077f872396c37b3c5bca43da874b28dd8879f66b6580cd5dc147bc95a30e17419358fdc23df123e7836d6da25c1b9eb30a69f3827ce8a33e2b438254e8a139839615c3d714e1c153c15b80ab2c4d1b355c153811b1fd82a2db4";
    fn hex(s: &str) -> Vec<u8> {
        let s: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
        s.chunks(2).map(|c| u8::from_str_radix(std::str::from_utf8(c).unwrap(), 16).unwrap()).collect()
    }
    #[test]
    fn decodes_what_servers_send() {
        let (gz, z) = (hex(GZIP), hex(ZLIB));
        assert_eq!(decode("gzip", &gz, 1000).unwrap(), TEXT);
        assert_eq!(decode("GZIP ", &[&gz[..], &gz[..]].concat(), 1000).unwrap(), [TEXT, TEXT].concat());
        assert_eq!(decode("deflate", &z, 1000).unwrap(), TEXT);
        assert_eq!(decode("deflate", &z[2..z.len() - 4], 1000).unwrap(), TEXT);
        let want: String = (0..60).map(|i| format!("{},", i * 7919 % 1000)).collect();
        assert_eq!(decode("deflate", &hex(DYNAMIC), 1000).unwrap(), want.as_bytes());
        assert_eq!(decode("deflate", &hex("010c00f3ff73746f72656420626c6f636b"), 1000).unwrap(), b"stored block");
    }
    #[test]
    fn keeps_the_start_of_cut_and_huge_bodies() {
        let gz = hex(GZIP);
        assert_eq!(decode("gzip", &gz, 5).unwrap(), b"hello");
        assert!(TEXT.starts_with(&decode("gzip", &gz[..30], 1000).unwrap()));
    }
    #[test]
    fn unknown_or_wrong_encodings_are_left_alone() {
        assert_eq!(decode("br", TEXT, 1000), None);
        assert_eq!(decode("gzip", TEXT, 1000), None);
        assert_eq!(decode("gzip", b"", 1000), None);
    }
    #[test]
    fn an_empty_page_is_empty() {
        assert_eq!(decode("gzip", &hex("1f8b080000000000020303000000000000000000"), 1000), Some(vec![]));
        assert_eq!(decode("deflate", &hex("789c030000000001"), 1000), Some(vec![]));
    }
    #[test]
    fn empty_blocks_do_not_take_minutes() {
        // Fixed blocks that end at once: the bits 0 10 0000000, over and over.
        let mut b = vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff];
        let (mut hold, mut have) = (0u32, 0);
        for _ in 0..2_000_000 {
            hold |= 2 << have;
            have += 10;
            while have >= 8 { b.push(hold as u8); hold >>= 8; have -= 8; }
        }
        let start = std::time::Instant::now();
        assert_eq!(decode("gzip", &b, 1000), None);
        assert!(start.elapsed().as_secs() < 2, "{:?}", start.elapsed());
    }
    #[test]
    fn garbage_never_panics() {
        let good = [hex(GZIP), hex(DYNAMIC)];
        for i in 0..40_000 {
            let mut b = good[i % 2].clone();
            for _ in 0..fastrand::usize(1..4) { let i = fastrand::usize(..b.len()); b[i] = fastrand::u8(..); }
            b.truncate(fastrand::usize(..=b.len()));
            for e in ["gzip", "deflate"] { assert!(decode(e, &b, 500).is_none_or(|o| o.len() <= 500)); }
        }
    }
}

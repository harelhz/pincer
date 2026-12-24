//! The small part of ASN.1 BER that LDAP, SNMP, SPNEGO and CredSSP need.
use super::wire::{Conn, MAX};

pub const INT: u8 = 0x02;
pub const OCTETS: u8 = 0x04;
pub const OID: u8 = 0x06;
pub const ENUM: u8 = 0x0a;
pub const SEQ: u8 = 0x30;
pub const SET: u8 = 0x31;

/// One element: tag, shortest-form length, then the parts back to back.
pub fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut out = vec![tag];
    if body.len() < 0x80 {
        out.push(body.len() as u8);
    } else {
        let n: Vec<u8> = body.len().to_be_bytes().into_iter().skip_while(|b| *b == 0).collect();
        out.push(0x80 | n.len() as u8);
        out.extend(n);
    }
    out.extend(body);
    out
}

/// Non-negative integer. The leading zero keeps the sign bit clear.
pub fn int(tag: u8, v: u32) -> Vec<u8> {
    let b = v.to_be_bytes();
    let mut skip = b.iter().take(3).take_while(|x| **x == 0).count();
    let pad: &[u8] = if b[skip] & 0x80 == 0 { &[] } else if skip > 0 { skip -= 1; &[] } else { &[0] };
    tlv(tag, &[pad, &b[skip..]])
}

/// Walks sibling elements and stops at the first malformed one. It never
/// recurses, so nesting in the input cannot exhaust the stack.
#[derive(Clone)]
pub struct Ber<'a>(pub &'a [u8]);

impl<'a> Iterator for Ber<'a> {
    type Item = (u8, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        let (&tag, b) = self.0.split_first()?;
        if tag & 0x1f == 0x1f { return None; }
        let (&l, mut b) = b.split_first()?;
        let mut len = usize::from(l);
        if l >= 0x80 {
            let n = usize::from(l & 0x7f);
            if n == 0 || n > 4 { return None; }
            len = b.get(..n)?.iter().fold(0, |a, x| a << 8 | usize::from(*x));
            b = b.get(n..)?;
        }
        let v = b.get(..len)?;
        self.0 = b.get(len..)?;
        Some((tag, v))
    }
}

impl<'a> Ber<'a> {
    /// The next element, if it has this tag.
    pub fn want(&mut self, tag: u8) -> Option<&'a [u8]> { self.next().filter(|(t, _)| *t == tag).map(|(_, v)| v) }
    pub fn sub(&mut self, tag: u8) -> Option<Ber<'a>> { self.want(tag).map(Ber) }
    pub fn int(&mut self, tag: u8) -> Option<i64> { self.want(tag).and_then(num) }
}

pub fn num(b: &[u8]) -> Option<i64> {
    let first = *b.first()?;
    if b.len() > 8 { return None; }
    Some(b.iter().fold(if first & 0x80 == 0 { 0 } else { -1 }, |a, x| a << 8 | i64::from(*x)))
}

/// Read one whole element from the network and return it with its header.
pub async fn read(c: &mut Conn) -> Option<Vec<u8>> {
    let mut msg = c.exact(2).await?;
    let l = *msg.get(1)?;
    let mut len = usize::from(l);
    if l >= 0x80 {
        let n = usize::from(l & 0x7f);
        if n == 0 || n > 4 { return None; }
        let b = c.exact(n).await?;
        len = b.iter().fold(0, |a, x| a << 8 | usize::from(*x));
        msg.extend(b);
    }
    if len > MAX { return None; }
    msg.extend(c.exact(len).await?);
    Some(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deep::wire::tests::torture;
    #[test]
    fn round_trips() {
        for v in [0, 1, 127, 128, 255, 256, 32_767, 32_768, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
            assert_eq!(Ber(&int(INT, v)).int(INT), Some(i64::from(v)), "{v}");
        }
        assert_eq!(int(INT, 128), [2, 2, 0, 128]);
        assert_eq!(int(INT, 0xffff_ffff), [2, 5, 0, 255, 255, 255, 255]);
        assert_eq!(num(&[0xff]), Some(-1));
        let long = tlv(OCTETS, &[&[7; 300]]);
        assert_eq!(&long[..4], [4, 0x82, 1, 44]);
        assert_eq!(Ber(&long).want(OCTETS).unwrap().len(), 300);
    }
    #[test]
    fn rejects_bad_lengths() {
        for bad in [&[0x30][..], &[0x30, 5, 1], &[0x30, 0x80, 0, 0], &[4, 0x84, 255, 255, 255, 255], &[4, 0x85, 0, 0, 0, 0, 1, 1], &[0x1f, 1, 1]] {
            assert!(Ber(bad).next().is_none(), "{bad:?}");
        }
        torture(&tlv(SEQ, &[&int(INT, 70_000), &tlv(OCTETS, &[&[1; 200]])]), |b| {
            for (_, v) in Ber(b) { num(v); Ber(v).count(); }
        });
    }
}

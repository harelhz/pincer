//! NTLM without credentials: the server's challenge names the host, its domain
//! and the Windows build before anybody has logged in.
use super::ber::{OCTETS, OID, SEQ, tlv};
use super::wire::{Rd, date, filetime, find, utf16};
use super::Job;

const SIG: &[u8] = b"NTLMSSP\0";
// Unicode, OEM, request target, NTLM, always sign, extended session security,
// target info, version, 128 and 56 bit. No key exchange, so no session key is due.
const FLAGS: u32 = 0xa288_8207;
const ANONYMOUS: u32 = 0x800;
/// Windows 10.0 build 19041, NTLM revision 15.
const VERSION: [u8; 8] = [10, 0, 0x61, 0x4a, 0, 0, 0, 15];

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Challenge {
    pub host: String,
    pub domain: String,
    pub dns_host: String,
    pub dns_domain: String,
    pub forest: String,
    /// Major, minor, build. Samba and other look-alikes send build 0.
    pub version: (u8, u8, u16),
    /// Server clock in Unix seconds.
    pub time: Option<i64>,
    flags: u32,
}

/// Type 1 message.
pub fn negotiate() -> Vec<u8> {
    let mut m = [SIG, &1u32.to_le_bytes(), &FLAGS.to_le_bytes()].concat();
    // Empty domain and workstation, both pointing at the end of the message.
    for _ in 0..2 { m.extend([0, 0, 0, 0, 40, 0, 0, 0]); }
    m.extend(VERSION);
    m
}

/// Type 3 message of an anonymous (null) session: no user and no password.
pub fn anonymous(c: &Challenge) -> Vec<u8> {
    let mut m = [SIG, &3u32.to_le_bytes()].concat();
    // The LM response is a single zero byte, everything else is empty.
    m.extend([1, 0, 1, 0, 72, 0, 0, 0]);
    for _ in 0..5 { m.extend([0, 0, 0, 0, 73, 0, 0, 0]); }
    m.extend((c.flags & FLAGS | ANONYMOUS).to_le_bytes());
    m.extend(VERSION);
    m.push(0);
    m
}

/// Find and read a type 2 message anywhere in a reply, whatever wraps it.
pub fn challenge(reply: &[u8]) -> Option<Challenge> {
    let m = reply.get(find(reply, b"NTLMSSP\0\x02\0\0\0")?..)?;
    let mut r = Rd::at(m, 12);
    let field = |r: &mut Rd| { let n = r.le16()?; r.skip(2)?; Some((usize::from(n), r.le32()? as usize)) };
    let target = field(&mut r)?;
    let mut c = Challenge { flags: r.le32()?, ..Default::default() };
    r.skip(16)?;
    let info = field(&mut r).unwrap_or_default();
    if c.flags & 0x0200_0000 != 0 { c.version = (r.u8()?, r.u8()?, r.le16()?); }
    if let Some(t) = Rd::at(m, target.1).take(target.0) { c.domain = utf16(t); }
    let mut av = Rd::new(Rd::at(m, info.1).take(info.0).unwrap_or_default());
    for _ in 0..32 {
        let (Some(id @ 1..), Some(n)) = (av.le16(), av.le16()) else { break };
        let Some(v) = av.take(n.into()) else { break };
        match id {
            1 => c.host = utf16(v),
            2 => c.domain = utf16(v),
            3 => c.dns_host = utf16(v),
            4 => c.dns_domain = utf16(v),
            5 => c.forest = utf16(v),
            7 => c.time = Rd::new(v).le64().and_then(filetime),
            _ => {}
        }
    }
    Some(c)
}

const SPNEGO: &[u8] = &[0x2b, 6, 1, 5, 5, 2];
const NTLMSSP: &[u8] = &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10];

/// SPNEGO wrapping for the first token.
pub fn spnego_init(token: &[u8]) -> Vec<u8> {
    let mechs = tlv(0xa0, &[&tlv(SEQ, &[&tlv(OID, &[NTLMSSP])])]);
    let token = tlv(0xa2, &[&tlv(OCTETS, &[token])]);
    tlv(0x60, &[&tlv(OID, &[SPNEGO]), &tlv(0xa0, &[&tlv(SEQ, &[&mechs, &token])])])
}
/// SPNEGO wrapping for the tokens after that.
pub fn spnego_next(token: &[u8]) -> Vec<u8> { tlv(0xa1, &[&tlv(SEQ, &[&tlv(0xa2, &[&tlv(OCTETS, &[token])])])]) }

/// Client and server editions share build numbers, so both are named.
pub fn windows(v: (u8, u8, u16)) -> Option<String> {
    let name = match v {
        (_, _, 0) => return None,
        (5, 0, _) => "Windows 2000",
        (5, 1, _) => "Windows XP",
        (5, 2, _) => "Windows Server 2003",
        (6, 0, _) => "Windows Vista / Server 2008",
        (6, 1, _) => "Windows 7 / Server 2008 R2",
        (6, 2, _) => "Windows 8 / Server 2012",
        (6, 3, _) => "Windows 8.1 / Server 2012 R2",
        (10, 0, b) => match b {
            ..14_393 => "Windows 10",
            14_393 => "Windows 10 1607 / Server 2016",
            14_394..17_763 => "Windows 10",
            17_763 => "Windows 10 1809 / Server 2019",
            17_764..20_348 => "Windows 10",
            20_348 => "Windows Server 2022",
            20_349..25_398 => "Windows 11",
            25_398 => "Windows Server 23H2",
            26_100 => "Windows 11 24H2 / Server 2025",
            _ => "Windows 11",
        },
        _ => return None, // made up
    };
    Some(format!("{name} (build {}.{}.{})", v.0, v.1, v.2))
}

impl Job<'_> {
    /// Record what a challenge gives away.
    pub fn ntlm(&mut self, c: &Challenge) {
        self.fact("hostname", &c.host);
        // Machines outside a domain name themselves here.
        if c.domain != c.host { self.fact("domain", &c.domain); }
        if !c.dns_host.eq_ignore_ascii_case(&c.host) { self.fact("dns_hostname", &c.dns_host); }
        if c.dns_domain != c.dns_host && c.dns_domain != c.domain { self.fact("dns_domain", &c.dns_domain); }
        if c.forest != c.dns_domain { self.fact("forest", &c.forest); }
        if let Some(os) = windows(c.version) { self.fact("os", os); }
        if let Some(t) = c.time { self.clock(t); }
    }

    /// Record the server clock, and by how much it is off when that matters:
    /// Kerberos refuses clients that differ by more than five minutes.
    pub fn clock(&mut self, t: i64) {
        self.fact("time", date(t));
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        let skew = t.saturating_sub(now);
        if skew.abs() > 60 { self.fact("clock_skew", format!("{} {}", super::wire::span(skew.unsigned_abs()), if skew < 0 { "behind" } else { "ahead" })); }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::deep::wire::{tests::torture, to_utf16};

    /// Type 2 message laid out as in MS-NLMP 2.2.1.2.
    pub fn sample() -> Vec<u8> {
        let target = to_utf16("CORP");
        let mut info = Vec::new();
        for (id, v) in [(2u16, "CORP"), (1, "DC01"), (4, "corp.local"), (3, "dc01.corp.local"), (5, "corp.local")] {
            let v = to_utf16(v);
            info.extend(id.to_le_bytes());
            info.extend((v.len() as u16).to_le_bytes());
            info.extend(v);
        }
        info.extend([7, 0, 8, 0]);
        info.extend(133_500_000_000_000_000u64.to_le_bytes());
        info.extend([0; 4]);
        let (t, i) = (target.len() as u16, info.len() as u16);
        let mut m = [SIG, &2u32.to_le_bytes()].concat();
        m.extend([t.to_le_bytes(), t.to_le_bytes(), 56u16.to_le_bytes(), [0, 0]].concat());
        m.extend(0xa289_8205u32.to_le_bytes());
        m.extend([1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
        m.extend([i.to_le_bytes(), i.to_le_bytes(), (56 + t).to_le_bytes(), [0, 0]].concat());
        m.extend([10, 0, 0x63, 0x45, 0, 0, 0, 15]);
        m.extend(target);
        m.extend(info);
        m
    }

    #[test]
    fn reads_a_challenge() {
        let c = challenge(&spnego_next(&sample())).unwrap();
        assert_eq!((c.host.as_str(), c.domain.as_str(), c.dns_host.as_str()), ("DC01", "CORP", "dc01.corp.local"));
        assert_eq!(windows(c.version).unwrap(), "Windows 10 1809 / Server 2019 (build 10.0.17763)");
        assert_eq!(c.time, Some(1_705_526_400));
        torture(&sample(), |b| { challenge(b); });
        assert!(windows((6, 1, 0)).is_none() && windows((255, 255, 65535)).is_none());
    }
    #[test]
    fn messages_have_the_right_layout() {
        assert_eq!(negotiate().len(), 40);
        let m = anonymous(&Challenge::default());
        assert_eq!((m.len(), m[72]), (73, 0));
    }
}

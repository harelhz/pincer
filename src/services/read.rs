//! Facts from binary replies, for TCP and UDP alike. Every length here comes
//! from the target, so nothing is indexed without a check.
use crate::report::Service;
use crate::ui::short;
use std::fmt::Write;

pub fn text(b: &[u8]) -> String { String::from_utf8_lossy(b).into_owned() }
fn be16(b: &[u8], i: usize) -> Option<u16> { Some(u16::from_be_bytes([*b.get(i)?, *b.get(i + 1)?])) }
pub fn be32(b: &[u8], i: usize) -> Option<u32> { Some(u32::from_be_bytes(b.get(i..i.checked_add(4)?)?.try_into().ok()?)) }
fn after<'a>(b: &'a [u8], mark: &[u8]) -> Option<&'a [u8]> { b.windows(mark.len()).position(|w| w == mark).and_then(|i| b.get(i + mark.len()..)) }
/// Up to the first NUL.
pub fn cstr(b: &[u8]) -> String { text(b.split(|c| *c == 0).next().unwrap_or(b)) }

/// The value of an ASN.1 element with this tag, and what follows it. A value that was cut off is returned as far as it goes.
pub fn ber(b: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&[t, l], rest) = b.split_first_chunk::<2>()?;
    if t != tag { return None; }
    let (n, rest) = match l {
        0..=127 => (usize::from(l), rest),
        0x81..=0x84 => {
            let (len, rest) = rest.split_at_checked(usize::from(l & 0x7f))?;
            (len.iter().fold(0usize, |n, b| n << 8 | usize::from(*b)), rest)
        }
        _ => return None,
    };
    Some(rest.split_at(n.min(rest.len())))
}

/// Add details that a pattern cannot express.
pub fn refine(svc: &mut Service, d: &[u8]) {
    let _ = match svc.name.as_str() {
        "ms-sql" => mssql(svc, d),
        "oracle" => oracle(svc, d),
        "mongodb" => mongodb(svc, d),
        "ldap" => ldap(svc, d),
        "kerberos" => kerberos(svc, d),
        "domain" => d.get(2..).and_then(|m| dns_version(svc, m)),
        "rpcbind" => rpc(svc, d.get(4..).unwrap_or_default()),
        "telnet" => telnet(svc, d),
        "rtsp" | "sip" => server_header(svc, d),
        "minecraft" => minecraft(svc, d),
        "adb" => adb(svc, d),
        "pptp" => pptp(svc, d),
        // An SMB1 answer with dialect ffff only says that nothing on offer is acceptable.
        "microsoft-ds" if d.get(4) == Some(&0xff) && d.get(37..39) == Some(&[0xff, 0xff]) => { svc.product = "SMB".into(); Some(()) }
        "ms-wbt-server" => { svc.info = rdp(d).into(); Some(()) }
        "epmd" => { svc.info = short(&d.get(4..).map(text).unwrap_or_default().replace("name ", ""), 100); Some(()) }
        "x11" => { svc.info = if d.first() == Some(&1) { "accepts any client".into() } else { short(&d.get(8..).map(cstr).unwrap_or_default(), 60) }; Some(()) }
        "mqtt" => { svc.info = match d.get(3) { Some(0) => "anonymous clients accepted", Some(4 | 5) => "login required", _ => "" }.into(); Some(()) }
        "socks5" => { svc.info = if d.get(1) == Some(&0) { "no login needed" } else { "login required" }.into(); Some(()) }
        "nats" if after(d, b"\"auth_required\":true").is_some() => { svc.info = "login required".into(); Some(()) }
        "finger" => { svc.info = short(&text(d), 100); Some(()) }
        "vnc" => { svc.version = svc.version.split('.').map(|p| p.trim_start_matches('0')).map(|p| if p.is_empty() { "0" } else { p }).collect::<Vec<_>>().join("."); Some(()) }
        _ => None,
    };
}

pub fn sql_release(major: u32, minor: u32) -> &'static str {
    match (major, minor) {
        (8, _) => "2000", (9, _) => "2005", (10, 50..) => "2008 R2", (10, _) => "2008", (11, _) => "2012", (12, _) => "2014",
        (13, _) => "2016", (14, _) => "2017", (15, _) => "2019", (16, _) => "2022", (17, _) => "2025", _ => "",
    }
}

fn mssql(svc: &mut Service, d: &[u8]) -> Option<()> {
    // The first option holds the version: token, offset from the end of the header, length.
    let at = 8 + usize::from(be16(d, 9)?);
    let (major, minor, build) = (*d.get(at)?, *d.get(at + 1)?, be16(d, at + 2)?);
    svc.version = format!("{major}.{minor:02}.{build}");
    svc.info = sql_release(major.into(), minor.into()).into();
    Some(())
}

fn oracle(svc: &mut Service, d: &[u8]) -> Option<()> {
    let n: String = after(d, b"VSNNUM=")?.iter().take(10).take_while(|c| c.is_ascii_digit()).map(|c| char::from(*c)).collect();
    let v: u32 = n.parse().ok().filter(|v| *v > 0)?;
    // Since release 18 the parts are 8, 8, 8 and 8 bits wide, before that 8, 4, 8, 4 and 8.
    svc.version = if v >> 24 >= 18 { format!("{}.{}.{}.{}", v >> 24, v >> 16 & 255, v >> 8 & 255, v & 255) }
        else { format!("{}.{}.{}.{}.{}", v >> 24, v >> 20 & 15, v >> 12 & 255, v >> 8 & 15, v & 255) };
    Some(())
}

fn mongodb(svc: &mut Service, d: &[u8]) -> Option<()> {
    let wire = u32::from_le_bytes(after(d, b"maxWireVersion\0")?.first_chunk::<4>().copied()?);
    // The wire protocol version tells the release series.
    svc.version = match wire {
        3 => "3.0", 4 => "3.2", 5 => "3.4", 6 => "3.6", 7 => "4.0", 8 => "4.2", 9 => "4.4", 13 => "5.0", 17 => "6.0", 21 => "7.0", 25 => "8.0", _ => return None,
    }.into();
    svc.info = "release series, from the wire version".into();
    Some(())
}

/// First value of an attribute in a search result.
fn attribute(d: &[u8], name: &str) -> Option<String> {
    let key = [&[4, name.len() as u8], name.as_bytes()].concat();
    let (values, _) = ber(after(d, &key)?, 0x31)?;
    let v = short(&text(ber(values, 4)?.0), 200);
    (!v.is_empty()).then_some(v)
}

/// "DC=corp,DC=local" as "corp.local".
fn dn_domain(dn: &str) -> String {
    dn.split(',').filter_map(|p| p.trim().split_once('=')).filter(|(k, _)| k.eq_ignore_ascii_case("dc")).map(|(_, v)| v).collect::<Vec<_>>().join(".")
}

/// The root DSE: which directory it is and what it serves.
pub fn ldap(svc: &mut Service, d: &[u8]) -> Option<()> {
    let base = attribute(d, "defaultNamingContext").or_else(|| attribute(d, "namingContexts"));
    // This capability is Active Directory itself, whatever the attributes are called.
    let ad = after(d, b"1.2.840.113556.1.4.800").is_some();
    if ad { svc.product = "Microsoft Active Directory LDAP".into(); }
    else if after(d, b"OpenLDAProotDSE").is_some() { svc.product = "OpenLDAP".into(); }
    else if let Some(v) = attribute(d, "vendorName") {
        svc.product = short(&v, 60);
        svc.version = short(&attribute(d, "vendorVersion").unwrap_or_default(), 60);
    }
    let host = attribute(d, "dnsHostName");
    let domain = base.as_deref().map(dn_domain).unwrap_or_default();
    svc.info = [("domain", domain.as_str()), ("host", host.as_deref().unwrap_or(""))].iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join(", ");
    if let Some(b) = &base { svc.detail("base_dn", b); }
    svc.detail("dns_domain", &domain);
    if let Some(h) = &host { svc.detail("dns_hostname", h); }
    Some(())
}

pub fn kerberos(svc: &mut Service, d: &[u8]) -> Option<()> {
    let i = d.iter().take(5).position(|b| *b == 0x7e)?;
    let mut rest = ber(ber(d.get(i..)?, 0x7e)?.0, 0x30)?.0;
    while let Some(tag) = rest.first().copied() {
        let (v, next) = ber(rest, tag)?;
        rest = next;
        match tag {
            0xa4 => {
                let t = text(ber(v, 0x18)?.0);
                if t.len() == 15 && t.is_ascii() { svc.info = format!("server time: {}-{}-{} {}:{}:{} UTC", &t[..4], &t[4..6], &t[6..8], &t[8..10], &t[10..12], &t[12..14]); }
            }
            0xa9 => {
                let realm = short(&text(ber(v, 0x1b)?.0), 100);
                if !realm.is_empty() && realm != "PINCER" { let _ = write!(svc.info, ", realm: {realm}"); svc.detail("dns_domain", realm.to_lowercase()); }
            }
            _ => {}
        }
    }
    Some(())
}

/// The reply to `version.bind`, without the length that TCP puts in front.
pub fn dns_version(svc: &mut Service, m: &[u8]) -> Option<()> {
    let v = crate::dns::txt(m)?;
    let v = v.trim();
    if v.is_empty() { return None; }
    let named = |p: &str| v.get(..p.len()).filter(|h| h.eq_ignore_ascii_case(p)).and_then(|_| v.get(p.len()..)).map(|r| r.trim_start_matches([' ', '-', '/']).to_string());
    let product = ["dnsmasq", "unbound", "PowerDNS Authoritative Server", "PowerDNS Recursor", "Microsoft DNS", "Knot DNS", "NSD", "CoreDNS"];
    if let Some((p, rest)) = product.iter().find_map(|p| Some((p, named(p)?))) {
        (svc.product, svc.version) = ((*p).into(), short(&rest, 60));
    } else if v.starts_with("9.") {
        let (n, extra) = v.split_at(v.find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(v.len()));
        (svc.product, svc.version, svc.info) = ("ISC BIND".into(), n.into(), short(extra.trim_start_matches('-'), 60));
    } else { svc.info = format!("version.bind: {}", short(v, 80)); }
    Some(())
}

/// Reply to a call with xid "pncr". A program that is not there still proves that something speaks RPC.
pub fn rpc(svc: &mut Service, d: &[u8]) -> Option<()> {
    let accepted = be32(d, 8)? == 0 && matches!(be32(d, usize::try_from(be32(d, 16)?).ok()?.checked_add(20)?)?, 0 | 2);
    svc.name = if accepted { super::guess(svc.port) } else { "rpc" }.into();
    if svc.name == "unknown" { svc.name = "rpcbind".into(); }
    svc.product = "Sun RPC".into();
    if svc.name == "rpcbind" { svc.info = programs(d).unwrap_or_default(); }
    Some(())
}

/// Names of the programs in a port mapper listing.
fn programs(d: &[u8]) -> Option<String> {
    let mut at = usize::try_from(be32(d, 16)?).ok()?.checked_add(24)?;
    let mut seen = Vec::new();
    while be32(d, at)? == 1 && seen.len() < 40 {
        let n = be32(d, at + 4)?;
        let name = match n {
            100_000 => String::new(), 100_003 => "nfs".into(), 100_005 => "mountd".into(), 100_021 => "nlockmgr".into(), 100_024 => "status".into(),
            100_004 => "ypserv".into(), 100_007 => "ypbind".into(), 100_227 => "nfs_acl".into(), n => n.to_string(),
        };
        if !name.is_empty() && !seen.contains(&name) { seen.push(name); }
        at += 20;
    }
    Some(short(&seen.join(", "), 100))
}

fn telnet(svc: &mut Service, d: &[u8]) -> Option<()> {
    // Leave out the option negotiation: IAC, a verb and an option.
    let (mut out, mut i) = (Vec::new(), 0);
    while let Some(&c) = d.get(i) {
        if c != 255 { out.push(c); i += 1; continue; }
        i += match d.get(i + 1) {
            Some(251..=254) => 3,
            Some(250) => d.get(i..).and_then(|r| r.windows(2).position(|w| w == [255, 240])).map_or(d.len(), |n| n + 2),
            _ => 2,
        };
    }
    if svc.info.is_empty() { svc.info = text(&out).split_whitespace().collect::<Vec<_>>().join(" "); svc.info = short(&svc.info, 80); }
    Some(())
}

/// Product from the Server or User-Agent header of a SIP or RTSP reply.
fn server_header(svc: &mut Service, d: &[u8]) -> Option<()> {
    let t = text(d);
    let v = ["server:", "user-agent:"].iter().find_map(|k| t.lines().find_map(|l| l.get(..k.len()).filter(|h| h.eq_ignore_ascii_case(k)).and_then(|_| l.get(k.len()..))))?;
    (svc.product, svc.version, svc.info) = product(v);
    Some(())
}

/// Split "Apache/2.4.41 (Ubuntu)" or "Asterisk PBX 16.2.1" into product, version and the rest.
pub fn product(s: &str) -> (String, String, String) {
    let s = short(s, 200);
    // The version is the first word that starts with a digit, behind a slash or a space.
    let at = s.char_indices().find(|&(i, c)| i > 0 && c.is_ascii_digit() && s[..i].ends_with(['/', ' ', '(', 'v']) && (!s[..i].ends_with('v') || s[..i].ends_with(" v") || s[..i].ends_with("/v"))).map(|(i, _)| i);
    let first = s.split(['/', '(']).next().unwrap_or("");
    let Some(at) = at else { return (short(first, 60), String::new(), short(s.strip_prefix(first).unwrap_or("").trim_start_matches('/'), 80)) };
    let name = s[..at].trim_end_matches(['v', '/', '(', ' ']);
    // "nginx (Ubuntu) PHP/8.1": what the version belongs to is not the first product.
    if name.contains(['/', '(']) { return (short(first, 60), String::new(), short(s.strip_prefix(first).unwrap_or(""), 80)); }
    let rest = &s[at..];
    let end = rest.find([' ', ')', ';', ',']).unwrap_or(rest.len());
    (short(name, 60), short(&rest[..end], 60), short(rest[end..].trim_start_matches([')', ';', ',']), 80))
}

fn minecraft(svc: &mut Service, d: &[u8]) -> Option<()> {
    let start = d.iter().position(|b| *b == b'{')?;
    let v: serde_json::Value = serde_json::from_slice(d.get(start..)?).ok()?;
    let n = |k: &str| v.pointer(k).and_then(serde_json::Value::as_u64).unwrap_or(0);
    let about = v.pointer("/description/text").or_else(|| v.get("description")).and_then(serde_json::Value::as_str).unwrap_or("");
    svc.info = short(&format!("\"{}\" {}/{} players", short(about, 60), n("/players/online"), n("/players/max")), 100);
    Some(())
}

fn adb(svc: &mut Service, d: &[u8]) -> Option<()> {
    if !d.starts_with(b"CNXN") { svc.info = "asks for a key".into(); return Some(()); }
    // device::ro.product.name=..;ro.product.model=..;ro.product.device=..;
    let t = cstr(d.get(24..)?);
    svc.info = short(&format!("accepts anyone {}", t.split(';').filter_map(|p| p.split_once("ro.product.model=").map(|x| x.1)).next().unwrap_or("")), 80);
    Some(())
}

fn pptp(svc: &mut Service, d: &[u8]) -> Option<()> {
    let (host, vendor) = (short(&cstr(d.get(28..92)?), 60), short(&cstr(d.get(92..)?), 60));
    svc.product = vendor;
    if !host.is_empty() { svc.info = format!("host: {host}"); svc.detail("hostname", &host); }
    Some(())
}

/// What the RDP server chose from "TLS or network level authentication".
fn rdp(d: &[u8]) -> &'static str {
    match (d.get(11), d.get(15)) {
        (Some(2), Some(0)) | (None, _) => "standard RDP security",
        (Some(2), Some(1)) => "TLS",
        (Some(2), Some(_)) => "network level authentication",
        _ => "",
    }
}

/// sysDescr.0 in an SNMP reply.
pub fn sys_descr(d: &[u8]) -> Option<String> { Some(text(ber(after(d, b"\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00")?, 4)?.0)) }

#[cfg(test)]
mod tests {
    use super::super::probes::tlv;
    use super::*;

    fn svc(name: &str) -> Service { Service { name: name.into(), ..Default::default() } }

    #[test]
    fn server_strings() {
        for (s, want) in [
            ("Apache/2.4.41 (Ubuntu)", ("Apache", "2.4.41", "(Ubuntu)")), ("nginx", ("nginx", "", "")), ("nginx/1.18.0", ("nginx", "1.18.0", "")),
            ("Microsoft-IIS/10.0", ("Microsoft-IIS", "10.0", "")), ("HFS 2.3", ("HFS", "2.3", "")), ("Jetty(9.4.41.v20210516)", ("Jetty", "9.4.41.v20210516", "")),
            ("SimpleHTTP/0.6 Python/3.8.10", ("SimpleHTTP", "0.6", "Python/3.8.10")), ("Asterisk PBX 16.2.1~dfsg-1", ("Asterisk PBX", "16.2.1~dfsg-1", "")),
            ("Icecast 2.4.4", ("Icecast", "2.4.4", "")), ("Nexus/3.21.1-01 (OSS)", ("Nexus", "3.21.1-01", "(OSS)")), ("Apache (Debian) PHP/5.4", ("Apache", "", "(Debian) PHP/5.4")),
            ("GStreamer RTSP server", ("GStreamer RTSP server", "", "")), ("", ("", "", "")), ("WSGIServer/0.2 CPython/3.8", ("WSGIServer", "0.2", "CPython/3.8")),
            ("Werkzeug/2.0.1 Python/3.9", ("Werkzeug", "2.0.1", "Python/3.9")), ("H2O/v2", ("H2O", "2", "")), ("Apache/", ("Apache", "", "")),
        ] {
            let p = product(s);
            assert_eq!((p.0.as_str(), p.1.as_str(), p.2.as_str()), want, "{s}");
        }
    }

    #[test]
    fn database_versions() {
        let mut s = svc("ms-sql");
        refine(&mut s, b"\x04\x01\0\x25\0\0\x01\0\0\0\x15\0\x06\x01\0\x1b\0\x01\x02\0\x1c\0\x01\x03\0\x1d\0\0\xff\x0f\0\x07\xd0\0\x05\x02\0");
        assert_eq!((s.version.as_str(), s.info.as_str()), ("15.00.2000", "2019"));
        let mut s = svc("oracle");
        refine(&mut s, b"\0\x59\0\0\x04\0\0\0\"\0\0M(DESCRIPTION=(TMP=)(VSNNUM=186647552)(ERR=1189)");
        assert_eq!(s.version, "11.2.0.4.0");
        refine(&mut s, b"(VSNNUM=318767104)");
        assert_eq!(s.version, "19.0.0.0");
        let mut s = svc("mongodb");
        refine(&mut s, b"xxmaxWireVersion\0\x09\0\0\0");
        assert_eq!(s.version, "4.4");
    }

    #[test]
    fn directory_facts() {
        let attr = |k: &str, v: &str| tlv(0x30, &[&tlv(4, &[k.as_bytes()]), &tlv(0x31, &[&tlv(4, &[v.as_bytes()])])]);
        let list = [attr("defaultNamingContext", "DC=corp,DC=local"), attr("dnsHostName", "dc01.corp.local"), attr("supportedCapabilities", "1.2.840.113556.1.4.800")].concat();
        let d = tlv(0x30, &[b"\x02\x01\x01", &tlv(0x64, &[b"\x04\x00", &tlv(0x30, &[&list])])]);
        let mut s = svc("ldap");
        ldap(&mut s, &d);
        assert_eq!((s.product.as_str(), s.info.as_str()), ("Microsoft Active Directory LDAP", "domain: corp.local, host: dc01.corp.local"));
        assert_eq!((s.get("base_dn"), s.get("dns_hostname")), (Some("DC=corp,DC=local"), Some("dc01.corp.local")));
    }

    #[test]
    fn kerberos_error() {
        let e = tlv(0x7e, &[&tlv(0x30, &[b"\xa0\x03\x02\x01\x05\xa1\x03\x02\x01\x1e", &tlv(0xa4, &[&tlv(0x18, &[b"20261224113000Z"])]), b"\xa5\x03\x02\x01\x01\xa6\x03\x02\x01\x44", &tlv(0xa9, &[&tlv(0x1b, &[b"CORP.LOCAL"])])])]);
        let mut s = svc("kerberos");
        kerberos(&mut s, &e);
        assert_eq!(s.info, "server time: 2026-12-24 11:30:00 UTC, realm: CORP.LOCAL");
    }

    #[test]
    fn snmp_description() {
        let long = "Cisco IOS Software, C2900 Software (C2900-UNIVERSALK9-M), Version 15.2(4)M1, RELEASE SOFTWARE (fc1)\r\nTechnical Support: http://www.cisco.com/techsupport\r\nCompiled Thu 26-Jul-12";
        for t in ["Linux box 5.10.0-8-amd64 #1 SMP", long] {
            let d = [b"\x30\x81\xf0junk\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00".as_slice(), &tlv(4, &[t.as_bytes()])].concat();
            assert_eq!(sys_descr(&d).as_deref(), Some(t));
            assert_eq!(sys_descr(&d[..d.len() - 5]).unwrap(), t[..t.len() - 5]);
        }
        assert_eq!(sys_descr(b"\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00"), None);
    }

    #[test]
    fn telnet_text() {
        let mut s = svc("telnet");
        refine(&mut s, b"\xff\xfd\x18\xff\xfa\x18\x01\xff\xf0\r\nUbuntu 8.04\r\nbox login: ");
        assert_eq!(s.info, "Ubuntu 8.04 box login:");
        refine(&mut s, b"\xff");
    }

    #[test]
    fn hostile_input() {
        let names = ["ms-sql", "oracle", "mongodb", "ldap", "kerberos", "domain", "rpcbind", "telnet", "rtsp", "minecraft", "adb", "pptp", "ms-wbt-server", "epmd", "x11", "mqtt", "socks5", "vnc"];
        for _ in 0..40_000 {
            let b: Vec<u8> = std::iter::repeat_with(|| fastrand::choice([0u8, 1, 4, 0x18, 0x1b, 0x30, 0x31, 0x7e, 0x81, 0x84, 0xa4, 0xa9, 0xff, 250, fastrand::u8(..)]).unwrap_or(0)).take(fastrand::usize(0..60)).collect();
            refine(&mut svc(names[fastrand::usize(..names.len())]), &b);
            let _ = (sys_descr(&b), product(&text(&b)));
        }
    }
}

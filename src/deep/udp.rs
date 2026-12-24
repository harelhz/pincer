//! UDP services: SNMP system facts and the NetBIOS name table.
use super::Job;
use super::ber::{Ber, INT, OCTETS, OID, SEQ, int, num, tlv};
use super::wire::{Rd, text};
use crate::report::Severity;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::timeout;

/// Send a datagram, twice if the first one gets lost, and return the first
/// answer that `ok` accepts.
async fn ask<T>(addr: SocketAddr, wait: Duration, msg: &[u8], ok: impl Fn(&[u8]) -> Option<T>) -> Option<T> {
    let any = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let s = UdpSocket::bind(any).await.ok()?;
    s.connect(addr).await.ok()?;
    let mut buf = vec![0; 65_535];
    for _ in 0..2 {
        s.send(msg).await.ok()?;
        let wanted = async {
            loop {
                let n = s.recv(&mut buf).await.ok()?;
                if let Some(v) = buf.get(..n).and_then(&ok) { return Some(v); }
            }
        };
        match timeout(wait, wanted).await { Ok(r) => return r, Err(_) => continue }
    }
    None
}

/// 1.3.6.1.2.1.1.x.0, the "system" group.
const SYSTEM: [(u8, &str); 6] = [(1, "description"), (2, "object_id"), (3, "uptime"), (4, "contact"), (5, "hostname"), (6, "location")];

pub async fn snmp(j: &mut Job<'_>) -> Option<()> {
    let id = fastrand::u32(1..0x7fff_ffff);
    let all: Vec<u8> = SYSTEM.iter().map(|(n, _)| *n).collect();
    let mut versions = Vec::new();
    let mut facts = Vec::new();
    for (v, name) in [(1, "v2c"), (0, "v1")] {
        let mut r = ask(j.addr, j.cx.wait, &get_request(v, "public", id, &all), |b| response(b, id)).await;
        // SNMPv1 rejects the whole request if a single value is missing.
        if r.as_ref().is_some_and(Vec::is_empty) {
            r = ask(j.addr, j.cx.wait, &get_request(v, "public", id, &[1]), |b| response(b, id)).await;
        }
        if let Some(r) = r {
            versions.push(name);
            if facts.is_empty() { facts = r; }
        }
    }
    if versions.is_empty() { return None; }
    j.svc.name = "snmp".into();
    j.fact("community", "public");
    j.fact("versions", versions.join(", "));
    for (oid, value) in &facts {
        let Some((_, key)) = SYSTEM.iter().find(|(n, _)| oid.as_slice() == [0x2b, 6, 1, 2, 1, 1, *n, 0]) else { continue };
        if *key == "hostname" { j.host(value) } else { j.fact(key, value) }
    }
    if let Some(os) = j.svc.get("description").and_then(system) { j.fact("os", os); }
    let what = j.svc.get("description").unwrap_or("no system description").to_string();
    if j.svc.info.is_empty() || j.svc.info.contains("community") { j.svc.info = crate::ui::short(&what, 100); }
    j.add(Severity::Medium, "SNMP community \"public\" is accepted",
        format!("Anyone can read system, network and often process details. System: {what}"),
        "Remove the default community, use SNMPv3 with authentication and encryption, and limit access to the monitoring hosts.");
    Some(())
}

/// The operating system behind the two most common descriptions.
fn system(d: &str) -> Option<String> {
    if let Some((_, v)) = d.split_once("Windows Version ") {
        let mut n = v.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty());
        return super::ntlm::windows((n.next()?.parse().ok()?, n.next()?.parse().ok()?, n.next()?.parse().ok()?));
    }
    let mut w = d.split(' ');
    let (kernel, _host, release) = (w.next()?, w.next()?, w.next()?);
    matches!(kernel, "Linux" | "FreeBSD" | "OpenBSD" | "NetBSD" | "Darwin" | "SunOS").then(|| format!("{kernel} {release}"))
}

fn get_request(version: u32, community: &str, id: u32, items: &[u8]) -> Vec<u8> {
    let vars: Vec<u8> = items.iter().flat_map(|n| tlv(SEQ, &[&tlv(OID, &[&[0x2b, 6, 1, 2, 1, 1, *n, 0]]), &[5, 0]])).collect();
    let pdu = tlv(0xa0, &[&int(INT, id), &int(INT, 0), &int(INT, 0), &tlv(SEQ, &[&vars])]);
    tlv(SEQ, &[&int(INT, version), &tlv(OCTETS, &[community.as_bytes()]), &pdu])
}

/// Object id (still encoded) and printable value of everything in a response.
fn response(b: &[u8], id: u32) -> Option<Vec<(Vec<u8>, String)>> {
    let mut m = Ber(b).sub(SEQ)?;
    m.int(INT)?;
    m.want(OCTETS)?;
    let mut p = m.sub(0xa2)?;
    if p.int(INT)? != i64::from(id) { return None; }
    let error = p.int(INT)?;
    p.int(INT)?;
    if error != 0 { return Some(Vec::new()); }
    let vars = p.sub(SEQ)?.take(32).filter_map(|(_, v)| {
        let mut v = Ber(v);
        let oid = v.want(OID)?.to_vec();
        let (tag, val) = v.next()?;
        Some((oid, match tag {
            OCTETS => text(val),
            OID => dotted(val),
            0x43 => super::wire::span(num(val)?.max(0) as u64 / 100),
            INT | 0x41 | 0x42 => num(val)?.to_string(),
            _ => return None, // noSuchObject and friends
        }))
    });
    Some(vars.collect())
}

fn dotted(b: &[u8]) -> String {
    let mut out = String::new();
    let mut n = 0u64;
    for x in b.iter().take(128) {
        n = n.wrapping_shl(7) | u64::from(x & 0x7f);
        if x & 0x80 != 0 { continue; }
        if out.is_empty() {
            let first = (n / 40).min(2);
            out = format!("{first}.{}", n - first * 40);
        } else {
            out += &format!(".{n}");
        }
        n = 0;
    }
    out
}

/// First-level encoded NetBIOS name: 16 bytes, each split into two letters.
pub fn netbios_name(name: &str, pad: u8, kind: u8) -> Vec<u8> {
    let mut raw: Vec<u8> = name.bytes().take(15).collect();
    raw.resize(15, pad);
    raw.push(kind);
    let mut out = vec![32];
    out.extend(raw.iter().flat_map(|b| [b'A' + (b >> 4), b'A' + (b & 15)]));
    out.push(0);
    out
}

pub async fn netbios(j: &mut Job<'_>) -> Option<()> {
    let id = fastrand::u16(..);
    let mut q = id.to_be_bytes().to_vec();
    q.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    q.extend(netbios_name("*", 0, 0));
    q.extend([0, 0x21, 0, 1]);
    let t = ask(j.addr, j.cx.wait, &q, |b| name_table(b, id)).await?;
    j.svc.name = "netbios-ns".into();
    let pick = |kind: u8, group: bool| t.names.iter().find(|n| n.kind == kind && n.group == group).map(|n| n.name.clone()).unwrap_or_default();
    j.fact("hostname", pick(0, false));
    j.fact("domain", pick(0, true));
    let roles: Vec<String> = t.names.iter().filter_map(|n| Some(match (n.kind, n.group) {
        (0x20, false) => "file server",
        (0x1c, true) => "domain controller",
        (0x1b, false) => "domain master browser",
        (0x1d, false) => "master browser",
        (0x03, false) => "messenger",
        _ => return None,
    }.to_string())).collect();
    j.list("roles", &roles);
    j.list("names", &t.names.iter().map(|n| format!("{}<{:02x}>{}", n.name, n.kind, if n.group { " group" } else { "" })).collect::<Vec<_>>());
    if t.mac != [0; 6] { j.fact("mac", t.mac.map(|b| format!("{b:02x}")).join(":")); }
    let who = [pick(0, true), pick(0, false)].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join("\\");
    j.svc.info = crate::ui::short(&who, 80);
    Some(())
}

struct Name { name: String, kind: u8, group: bool }
struct Table { names: Vec<Name>, mac: [u8; 6] }

fn name_table(b: &[u8], id: u16) -> Option<Table> {
    let mut r = Rd::new(b);
    if r.be16()? != id || r.be16()? & 0x800f != 0x8000 { return None; }
    r.skip(8)?;
    r.cstr()?;
    if r.be16()? != 0x21 { return None; }
    r.skip(8)?;
    let count = r.u8()?;
    let mut names = Vec::new();
    for _ in 0..count {
        let raw = r.take(15)?;
        let (kind, flags) = (r.u8()?, r.be16()?);
        names.push(Name { name: crate::ui::clean(text(raw).trim_end_matches(['\0', ' '])), kind, group: flags & 0x8000 != 0 });
    }
    let mac = r.take(6).and_then(|m| m.try_into().ok()).unwrap_or_default();
    Some(Table { names, mac })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deep::wire::tests::torture;
    #[test]
    fn names_are_encoded_as_in_rfc_1001() {
        let n = netbios_name("*", 0, 0);
        assert_eq!((n.len(), &n[..4]), (34, &b"\x20CKA"[..]));
        assert_eq!(&netbios_name("AB", b' ', 0x20)[1..9], b"EBECCACA");
    }
    #[test]
    fn object_ids() {
        assert_eq!(dotted(&[0x2b, 6, 1, 4, 1, 0xbf, 8, 3, 2, 10]), "1.3.6.1.4.1.8072.3.2.10");
        assert_eq!(dotted(&[]), "");
        dotted(&[0xff; 200]);
    }
    #[test]
    fn systems() {
        assert_eq!(system("Linux web01 5.15.0-91-generic #101 SMP").unwrap(), "Linux 5.15.0-91-generic");
        let w = "Hardware: Intel64 Family 6 - Software: Windows Version 6.3 (Build 17763 Multiprocessor Free)";
        assert_eq!(system(w).unwrap(), "Windows 8.1 / Server 2012 R2 (build 6.3.17763)");
        assert!(system("HP ETHERNET MULTI-ENVIRONMENT").is_none() && system("").is_none());
    }
    #[test]
    fn snmp_answers() {
        let var = tlv(SEQ, &[&tlv(OID, &[&[0x2b, 6, 1, 2, 1, 1, 3, 0]]), &tlv(0x43, &[&[0x05, 0x26, 0x5c, 0x00]])]);
        let m = tlv(SEQ, &[&int(INT, 1), &tlv(OCTETS, &[b"public"]), &tlv(0xa2, &[&int(INT, 9), &int(INT, 0), &int(INT, 0), &tlv(SEQ, &[&var])])]);
        assert_eq!(response(&m, 9).unwrap()[0].1, "10d 00:00:00");
        assert!(response(&m, 8).is_none());
        torture(&m, |b| { response(b, 9); });
    }
    #[test]
    fn netbios_name_tables() {
        let mut b = b"\x00\x07\x84\0\0\0\0\x01\0\0\0\0".to_vec();
        b.extend(netbios_name("*", 0, 0));
        b.extend(b"\0\x21\0\x01\0\0\0\0\0\x2f\x02");
        b.extend(b"FILES01        \x20\x04\0CORP           \x00\x84\0\x00\x0c\x29\x01\x02\x03");
        let t = name_table(&b, 7).unwrap();
        assert_eq!((t.names[0].name.as_str(), t.names[0].kind, t.names[0].group), ("FILES01", 0x20, false));
        assert_eq!((t.names[1].name.as_str(), t.names[1].group, t.mac), ("CORP", true, [0, 12, 41, 1, 2, 3]));
        assert!(name_table(&b, 8).is_none());
        torture(&b, |b| { name_table(b, 7); });
    }
}

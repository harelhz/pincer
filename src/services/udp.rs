//! UDP services. Silence proves nothing there, so a port only counts as open
//! when a question in its own protocol gets an answer.
use super::probes::{dns_version, kerberos, ldap, netbios, rpc, sip, tlv};
use super::read::{self, be32, cstr, text};
use crate::net::Gate;
use crate::report::Service;
use crate::stop;
use crate::ui::short;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::UdpSocket;

/// Recognize a reply and add what it says. `None` if it is something else.
type Reader = fn(&mut Service, &[u8]) -> Option<()>;

struct Kind { port: u16, name: &'static str, ask: fn() -> Vec<Vec<u8>>, read: Reader }

const fn kind(port: u16, name: &'static str, ask: fn() -> Vec<Vec<u8>>, read: Reader) -> Kind { Kind { port, name, ask, read } }

const KINDS: &[Kind] = &[
    kind(53, "domain", || vec![dns_version()], |s, d| { answer(d)?; read::dns_version(s, d); Some(()) }),
    kind(161, "snmp", snmp, read_snmp),
    kind(123, "ntp", || vec![[&[0x23][..], &[0; 47]].concat(), b"\x16\x02\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00".to_vec()], read_ntp),
    kind(137, "netbios-ns", || vec![nbstat()], read_nbstat),
    kind(69, "tftp", || vec![b"\x00\x01pincer.txt\x00octet\x00".to_vec()], |s, d| {
        if d.first() != Some(&0) || !matches!(d.get(1), Some(3..=6)) { return None; }
        if d.get(1) == Some(&5) { s.info = format!("error: {}", short(&cstr(d.get(4..)?), 60)); }
        Some(())
    }),
    kind(500, "isakmp", || vec![ike()], read_ike),
    kind(5353, "mdns", || vec![crate::dns::query(0x1337, "_services._dns-sd._udp.local", 12)], |s, d| {
        answer(d)?;
        s.info = short(&crate::dns::pointers(d).iter().map(|p| p.trim_end_matches(".local").to_string()).collect::<Vec<_>>().join(", "), 120);
        Some(())
    }),
    kind(1900, "ssdp", || vec![b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n".to_vec()], |s, d| {
        let t = d.starts_with(b"HTTP/1.").then(|| text(d))?;
        s.info = short(&[header(&t, "server"), header(&t, "location")].join(" "), 140);
        Some(())
    }),
    kind(5060, "sip", || vec![sip("UDP")], |s, d| {
        if !d.starts_with(b"SIP/2.0 ") { return None; }
        read::refine(s, d);
        Some(())
    }),
    kind(111, "rpcbind", || vec![rpc(100_000, 2, 4)], read_rpc),
    kind(2049, "nfs", || vec![rpc(100_003, 3, 0)], read_rpc),
    kind(389, "ldap", || vec![ldap()], |s, d| { if d.first() != Some(&0x30) || !d.iter().take(16).any(|b| *b == 0x64) { return None; } read::ldap(s, d) }),
    kind(88, "kerberos", || vec![kerberos()], |s, d| { if d.first() != Some(&0x7e) { return None; } read::kerberos(s, d) }),
    kind(1434, "ms-sql-m", || vec![vec![2]], read_sql_browser),
    kind(623, "ipmi", || vec![b"\x06\x00\xff\x07\x00\x00\x00\x00\x00\x00\x00\x00\x00\x09\x20\x18\xc8\x81\x00\x38\x8e\x04\xb5".to_vec()], read_ipmi),
    kind(443, "quic", || vec![quic()], read_quic),
    kind(1194, "openvpn", || vec![[&[0x38][..], SESSION, &[0; 5]].concat()], |_, d| (d.first()? >> 3 == 8 && d.windows(8).any(|w| w == SESSION)).then_some(())),
    kind(1701, "l2tp", || vec![l2tp()], read_l2tp),
    kind(3478, "stun", || vec![[&b"\x00\x01\x00\x00\x21\x12\xa4\x42"[..], b"pincer-stun1"].concat()], read_stun),
    kind(3702, "ws-discovery", || vec![wsd()], |s, d| {
        let t = text(d);
        if !t.contains("ProbeMatches") { return None; }
        let tag = |k: &str| t.split_once(&format!("{k}>")).and_then(|(_, r)| r.split('<').next()).unwrap_or("").to_string();
        s.info = short(&format!("{} {}", tag("Types"), tag("XAddrs")), 140);
        Some(())
    }),
    kind(177, "xdmcp", || vec![b"\x00\x01\x00\x02\x00\x01\x00".to_vec()], |s, d| {
        if !matches!(d, [0, 1, 0, 5 | 6, ..]) { return None; }
        let mut rest = d.get(6..)?;
        let mut parts = Vec::new();
        while let Some((n, r)) = rest.split_at_checked(2) {
            let Some((v, r)) = r.split_at_checked(usize::from(u16::from_be_bytes([n[0], n[1]]))) else { break };
            if !v.is_empty() { parts.push(text(v)); }
            rest = r;
        }
        s.info = short(&parts.join(", "), 100);
        Some(())
    }),
    kind(427, "slp", || vec![slp()], |s, d| {
        if d.first() != Some(&2) || !matches!(d.get(1), Some(2 | 8 | 11)) { return None; }
        s.info = short(&d.split(|b| !(32..127).contains(b)).filter(|w| w.len() > 5).map(text).collect::<Vec<_>>().join(" "), 120);
        Some(())
    }),
    kind(520, "rip", || [1, 2].map(|v| [&[1, v][..], &[0; 21], &[16]].concat()).to_vec(), |s, d| {
        if !matches!(d, [2, 1 | 2, ..]) || d.len() % 20 != 4 { return None; }
        let nets: Vec<_> = d[4..].chunks(20).filter_map(|e| Some(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(e.get(4..8)?).ok()?).to_string())).collect();
        s.info = short(&format!("routes: {}", nets.join(", ")), 120);
        Some(())
    }),
    kind(5351, "nat-pmp", || vec![vec![0, 0]], |s, d| {
        if d.len() < 12 || !d.starts_with(&[0, 0x80]) { return None; }
        if d[2..4] == [0, 0] { s.info = format!("external address {}.{}.{}.{}", d[8], d[9], d[10], d[11]); }
        Some(())
    }),
    kind(5683, "coap", || vec![b"\x40\x01\x13\x37\xbb.well-known\x04core".to_vec()], |s, d| {
        if d.len() < 4 || d[0] >> 6 != 1 || !(2..=5).contains(&(d[1] >> 5)) { return None; }
        s.info = d.iter().position(|b| *b == 0xff).and_then(|i| d.get(i + 1..)).map(|p| short(&text(p), 100)).unwrap_or_default();
        Some(())
    }),
    kind(11211, "memcached", || vec![b"\x00\x01\x00\x00\x00\x01\x00\x00version\r\n".to_vec()], |s, d| super::sigs::apply(s, d.get(8..)?).then_some(())),
    kind(10001, "ubiquiti-discovery", || vec![b"\x01\x00\x00\x00".to_vec()], read_ubiquiti),
    kind(27015, "source-engine", || vec![b"\xff\xff\xff\xffTSource Engine Query\x00".to_vec()], |s, d| {
        let d = d.strip_prefix(b"\xff\xff\xff\xff")?;
        if d.first() == Some(&b'A') { return Some(()); } // it wants a challenge first
        if d.first() != Some(&b'I') { return None; }
        let f: Vec<_> = d.get(2..)?.split(|b| *b == 0).take(4).map(text).collect();
        s.info = short(&format!("\"{}\" map {}, {}", f.first()?, f.get(1)?, f.get(3)?), 120);
        Some(())
    }),
    kind(19132, "minecraft-bedrock", || vec![[&b"\x01\x00\x00\x00\x00\x00\x00\x13\x37"[..], RAKNET, b"pincer01"].concat()], |s, d| {
        if d.first() != Some(&0x1c) || !d.windows(16).any(|w| w == RAKNET) { return None; }
        let t = text(d.get(35..)?);
        let f: Vec<_> = t.split(';').collect();
        (s.product, s.version) = ("Minecraft Bedrock".into(), short(f.get(3)?, 20));
        s.info = short(f.get(1)?, 60);
        Some(())
    }),
    kind(44818, "ethernet-ip", || vec![[&[0x63][..], &[0; 23]].concat()], |s, d| {
        if !d.starts_with(&[0x63, 0]) || d.len() < 63 { return None; }
        (s.product, s.version) = (short(&text(d.get(63..63 + usize::from(d[62]))?), 60), format!("{}.{}", d[54], d[55]));
        Some(())
    }),
    kind(64738, "mumble", || vec![b"\x00\x00\x00\x00pincer01".to_vec()], |s, d| {
        if d.len() != 24 || &d[4..12] != b"pincer01" { return None; }
        (s.product, s.version) = ("Mumble".into(), format!("{}.{}.{}", d[1], d[2], d[3]));
        s.info = format!("{}/{} users", be32(d, 12)?, be32(d, 16)?);
        Some(())
    }),
    kind(19, "chargen", || vec![b"\r\n".to_vec()], |s, d| {
        // It counts through the character set, starting anywhere (RFC 864).
        if !d.windows(8).any(|w| w.windows(2).all(|p| p[1] == p[0].wrapping_add(1))) { return None; }
        s.info = format!("{} byte reply", d.len());
        Some(())
    }),
];

const SESSION: &[u8] = b"pincer\x13\x37";
const RAKNET: &[u8] = b"\x00\xff\xff\x00\xfe\xfe\xfe\xfe\xfd\xfd\xfd\xfd\x12\x34\x56\x78";

/// The ports `--udp` asks.
pub fn ports() -> impl Iterator<Item = u16> { KINDS.iter().map(|k| k.port) }

/// Ask one UDP port; `None` if nothing comes back.
pub async fn identify(addr: SocketAddr, wait: Duration, gate: &Gate) -> Option<Service> {
    let k = KINDS.iter().find(|k| k.port == addr.port())?;
    tokio::select! { r = ask(k, addr, wait, gate) => r, _ = stop::wait() => None }
}

async fn ask(k: &Kind, addr: SocketAddr, wait: Duration, gate: &Gate) -> Option<Service> {
    let any: SocketAddr = if addr.is_ipv6() { (std::net::Ipv6Addr::UNSPECIFIED, 0).into() } else { (std::net::Ipv4Addr::UNSPECIFIED, 0).into() };
    let s = UdpSocket::bind(any).await.ok()?;
    // TFTP, and some UPnP devices, answer from a new port, which a connected socket would discard.
    let loose = matches!(k.name, "tftp" | "ssdp");
    if !loose { s.connect(addr).await.ok()?; }
    let mut buf = vec![0u8; 9_000];
    let named = |name: &str, info: String| Service { name: name.into(), info, ..super::unknown(k.port, "udp") };
    for i in 0..2 {
        let questions = (k.ask)();
        for p in &questions {
            gate.pass().await;
            if loose { s.send_to(p, addr).await.ok()?; } else { s.send(p).await.ok()?; }
        }
        // What the replies say about the service, and a description of the first one that says nothing.
        let (mut found, mut odd): (Option<Service>, Option<Service>) = (None, None);
        let mut until = tokio::time::Instant::now() + wait * (i + 1);
        // Several questions can have several answers, so stay a moment after the first one.
        for _ in 0..16 {
            match tokio::time::timeout_at(until, s.recv_from(&mut buf)).await {
                Ok(Ok((n, from))) if from.ip() == addr.ip() => {
                    if found.is_none() && odd.is_none() { until = tokio::time::Instant::now() + Duration::from_millis(250); }
                    let d = &buf[..n];
                    if questions.iter().any(|q| q == d) {
                        odd.get_or_insert_with(|| named("echo", "sends back what it receives".into()));
                        continue;
                    }
                    // Each reply is read into a copy, so that one which makes no sense leaves no traces.
                    let mut svc = found.clone().unwrap_or_else(|| named(k.name, String::new()));
                    if (k.read)(&mut svc, d).is_some() { found = Some(svc); } else { odd.get_or_insert_with(|| named("unknown", format!("{n} byte reply"))); }
                }
                Ok(Ok(_)) => {}
                Ok(Err(_)) => return found.or(odd), // ICMP port unreachable
                Err(_) => break,
            }
        }
        if found.is_some() || odd.is_some() { return found.or(odd); }
    }
    None
}

/// Is this a DNS response to our question?
fn answer(d: &[u8]) -> Option<()> { (d.starts_with(b"\x13\x37") && d.get(2)? & 0x80 != 0).then_some(()) }

fn header<'a>(t: &'a str, k: &str) -> &'a str {
    t.lines().filter_map(|l| l.split_once(':')).find(|(n, _)| n.trim().eq_ignore_ascii_case(k)).map_or("", |(_, v)| v.trim())
}

/// GetRequest for sysDescr.0 with community "public" in v2c and v1, and the v3 question for
/// the engine, which gets an answer even where "public" does not.
fn snmp() -> Vec<Vec<u8>> {
    let get = |version: u8| {
        let bind = tlv(0x30, &[&tlv(0x30, &[b"\x06\x08\x2b\x06\x01\x02\x01\x01\x01\x00\x05\x00"])]);
        tlv(0x30, &[&[2, 1, version], &tlv(4, &[b"public"]), &tlv(0xa0, &[b"\x02\x04\x13\x37\x13\x37\x02\x01\x00\x02\x01\x00", &bind])])
    };
    let engine = tlv(0x30, &[b"\x02\x01\x03", &tlv(0x30, &[b"\x02\x02\x13\x37\x02\x03\x00\xff\xe3\x04\x01\x04\x02\x01\x03"]),
        &tlv(4, &[&tlv(0x30, &[b"\x04\x00\x02\x01\x00\x02\x01\x00\x04\x00\x04\x00\x04\x00"])]),
        &tlv(0x30, &[b"\x04\x00\x04\x00", &tlv(0xa0, &[b"\x02\x02\x13\x37\x02\x01\x00\x02\x01\x00\x30\x00"])])]);
    vec![get(1), get(0), engine]
}

fn read_snmp(s: &mut Service, d: &[u8]) -> Option<()> {
    let (message, _) = read::ber(d, 0x30)?;
    let (version, rest) = read::ber(message, 2)?;
    if version != [3] {
        // Only an agent that likes the community sends a response at all.
        read::ber(read::ber(rest, 4)?.1, 0xa2)?;
        s.info = format!("community 'public' accepted: {}", short(&read::sys_descr(d).unwrap_or_default(), 200));
        return Some(());
    }
    // Header, then the security parameters: engine id, boots and time.
    let (_, rest) = read::ber(rest, 0x30)?;
    let (sec, _) = read::ber(read::ber(rest, 4)?.0, 0x30)?;
    let (engine, _) = read::ber(sec, 4)?;
    if engine.len() < 5 { return None; } // RFC 3411; an empty one is the question
    let vendor = match be32(engine, 0).map(|n| n & 0x7fff_ffff) { Some(8072) => "Net-SNMP", Some(9) => "Cisco", Some(11) => "HP", Some(311) => "Microsoft", Some(2636) => "Juniper", Some(14988) => "MikroTik", Some(25506) => "H3C", Some(2011) => "Huawei", _ => "" };
    if s.info.is_empty() { s.info = "SNMPv3".into(); }
    if s.product.is_empty() { s.product = vendor.into(); }
    Some(())
}

fn read_ntp(s: &mut Service, d: &[u8]) -> Option<()> {
    match d.first()? & 7 {
        4 if d.len() >= 48 => {
            let secs = i64::from(be32(d, 40)?) - 2_208_988_800;
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok()?.as_secs() as i64;
            let skew = secs - now;
            s.info = format!("stratum {}{}", d[1], if skew.abs() > 2 && d[1] > 0 { format!(", clock {skew:+} s from ours") } else { String::new() });
        }
        6 if d.get(1).is_some_and(|b| b & 0x80 != 0) => {
            let t = text(d.get(12..)?);
            let field = |k: &str| t.split_once(&format!("{k}=\"")).and_then(|(_, r)| r.split('"').next()).unwrap_or("").to_string();
            let v = field("version");
            if let Some(v) = v.split_whitespace().nth(1) { (s.product, s.version) = ("ntpd".into(), short(v.split('@').next().unwrap_or(v), 40)); }
            s.detail("os", field("system"));
        }
        _ => return None,
    }
    Some(())
}

fn nbstat() -> Vec<u8> {
    // The name "*" is padded with zeros, not spaces.
    let star = netbios(&[b"*".as_slice(), &[0; 15]].concat());
    [&b"\x13\x37\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"[..], &star, b"\x00\x21\x00\x01"].concat()
}

fn read_nbstat(s: &mut Service, d: &[u8]) -> Option<()> {
    answer(d)?;
    // Header 12, name 34, type, class, ttl and length 10, then the number of names.
    let n = usize::from(*d.get(56)?);
    let (mut host, mut domain) = (String::new(), String::new());
    for e in d.get(57..)?.as_chunks::<18>().0.iter().take(n) {
        let name = short(&text(&e[..15]), 15);
        let group = e[16] & 0x80 != 0;
        match (e[15], group) { (0, false) if host.is_empty() => host = name, (0, true) if domain.is_empty() => domain = name, _ => {} }
    }
    s.info = [host.as_str(), &domain].iter().filter(|x| !x.is_empty()).copied().collect::<Vec<_>>().join(", ");
    s.detail("hostname", &host);
    s.detail("domain", &domain);
    if let Some(m) = d.get(57 + n * 18..63 + n * 18) && m != [0; 6] { s.detail("mac", m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")); }
    Some(())
}

/// IKEv1 main mode with the usual proposals.
fn ike() -> Vec<u8> {
    // (cipher, key bits, hash, group)
    let set: [(u8, u16, u8, u8); 6] = [(7, 256, 4, 14), (7, 256, 2, 14), (7, 128, 2, 2), (7, 256, 2, 2), (5, 0, 2, 2), (5, 0, 1, 2)];
    let mut transforms = Vec::new();
    for (i, (cipher, bits, hash, group)) in set.into_iter().enumerate() {
        let mut a = vec![0x80, 1, 0, cipher, 0x80, 2, 0, hash, 0x80, 3, 0, 1, 0x80, 4, 0, group, 0x80, 11, 0, 1, 0x80, 12, 0x70, 0x80];
        if bits > 0 { a.extend([0x80, 14]); a.extend(bits.to_be_bytes()); }
        transforms.extend([if i + 1 < set.len() { 3 } else { 0 }, 0, 0, a.len() as u8 + 8, i as u8 + 1, 1, 0, 0]);
        transforms.extend(a);
    }
    let n = transforms.len() as u16;
    let mut m = [SESSION, &[0; 8], &[1, 0x10, 2, 0, 0, 0, 0, 0]].concat();
    m.extend(u32::from(28 + 20 + n).to_be_bytes());
    m.extend([0, 0]);
    m.extend((20 + n).to_be_bytes());
    m.extend([0, 0, 0, 1, 0, 0, 0, 1, 0, 0]);
    m.extend((8 + n).to_be_bytes());
    m.extend([1, 1, 0, set.len() as u8]);
    m.extend(transforms);
    m
}

fn read_ike(s: &mut Service, d: &[u8]) -> Option<()> {
    if !d.starts_with(SESSION) || d.len() < 28 { return None; }
    // Whoever takes part in main mode adds a number of their own. Without one this is the question.
    if d[18] == 2 && d[8..16] == [0; 8] { return None; }
    let has = |id: &[u8]| d.windows(id.len()).any(|w| w == id);
    let vendor = if has(b"\x88\x2f\xe5\x6d\x6f\xd2\x0d\xbc\x22\x51\x61\x3b\x2e\xbe\x5b\xeb") { "strongSwan" }
        else if has(b"\x1e\x2b\x51\x69\x05\x99\x1c\x7d\x7c\x96\xfc\xbf\xb5\x87\xe4\x61") { "Microsoft Windows" }
        else if has(b"\x12\xf5\xf2\x8c\x45\x71\x68\xa9\x70\x2d\x9f\xe2\x74\xcc") { "Cisco" } else { "" };
    s.product = vendor.into();
    s.info = match (d[17] >> 4, d[18]) { (1, 2) => "IKEv1 main mode with a pre-shared key", (1, _) => "IKEv1, proposal refused", (2, _) => "IKEv2", _ => "" }.into();
    Some(())
}

fn read_rpc(s: &mut Service, d: &[u8]) -> Option<()> {
    if !d.starts_with(b"pncr\x00\x00\x00\x01") { return None; }
    read::rpc(s, d)
}

fn read_sql_browser(s: &mut Service, d: &[u8]) -> Option<()> {
    if d.first() != Some(&5) { return None; }
    let t = text(d.get(3..)?);
    let mut list = Vec::new();
    for i in t.split(";;").filter(|i| !i.is_empty()).take(20) {
        let f: Vec<_> = i.split(';').collect();
        let get = |k: &str| f.chunks(2).find(|p| p[0].eq_ignore_ascii_case(k)).and_then(|p| p.get(1)).copied().unwrap_or("");
        if list.is_empty() { s.version = short(get("Version"), 30); s.detail("hostname", get("ServerName")); }
        list.push(format!("{}\\{}{}", get("ServerName"), get("InstanceName"), if get("tcp").is_empty() { String::new() } else { format!(" on tcp {}", get("tcp")) }));
    }
    s.product = "Microsoft SQL Server Browser".into();
    s.info = short(&list.join(", "), 160);
    Some(())
}

fn read_ipmi(s: &mut Service, d: &[u8]) -> Option<()> {
    // A response to "get channel authentication capabilities".
    if !d.starts_with(b"\x06\x00\xff\x07") || d.get(15)? >> 2 != 7 || d.get(19) != Some(&0x38) { return None; }
    // RMCP 4, session header 10, message header 6, completion code, channel, then the authentication types.
    if d.get(20) == Some(&0) && let Some(auth) = d.get(22) {
        s.version = if auth & 0x80 != 0 && d.get(24).is_some_and(|x| x & 2 != 0) { "2.0" } else { "1.5" }.into();
        if auth & 1 != 0 { s.info = "authentication type \"none\" offered".into(); }
    }
    Some(())
}

/// A long header with a version that no server knows makes it list the ones it does.
fn quic() -> Vec<u8> {
    let mut v = [&b"\xc0\x1a\x2a\x3a\x4a\x08"[..], SESSION, &[8], SESSION].concat();
    v.resize(1200, 0);
    v
}

fn read_quic(s: &mut Service, d: &[u8]) -> Option<()> {
    if d.first()? & 0x80 == 0 || be32(d, 1)? != 0 { return None; }
    let a = usize::from(*d.get(5)?);
    let b = usize::from(*d.get(6 + a)?);
    let list: Vec<_> = d.get(7 + a + b..)?.as_chunks::<4>().0.iter().take(20).filter_map(|v| match *v {
        [0, 0, 0, 1] => Some("v1".to_string()),
        [0x6b, 0x33, 0x43, 0xcf] => Some("v2".into()),
        [0xff, 0, 0, n] => Some(format!("draft-{n}")),
        [b'Q', ..] => Some(text(v)),
        _ => None, // reserved to keep implementations honest
    }).collect();
    s.info = short(&format!("versions: {}", list.join(", ")), 100);
    Some(())
}

fn l2tp() -> Vec<u8> {
    let mut m = b"\xc8\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec();
    for (kind, value) in [(0u8, &b"\x00\x01"[..]), (2, b"\x01\x00"), (7, b"pincer"), (3, b"\x00\x00\x00\x03"), (9, b"\x13\x37"), (10, b"\x00\x04")] {
        m.extend([0x80, 6 + value.len() as u8, 0, 0, 0, kind]);
        m.extend(value);
    }
    let n = (m.len() as u16).to_be_bytes();
    m[2..4].copy_from_slice(&n);
    m
}

fn read_l2tp(s: &mut Service, d: &[u8]) -> Option<()> {
    // The message type comes first: 2 accepts the tunnel, 4 closes it, 1 would be our own question.
    if d.len() < 12 || d[0] & 0xc0 != 0xc0 || d[1] & 15 != 2 || matches!(d.get(14..20), Some([0, 0, 0, 0, 0, 1])) { return None; }
    let mut rest = d.get(12..)?;
    let mut said = Vec::new();
    while let Some(h) = rest.first_chunk::<6>() {
        let n = usize::from(u16::from_be_bytes([h[0] & 3, h[1]]));
        let Some(v) = rest.get(6..n) else { break };
        if matches!(h[5], 7 | 8) && h[2..5] == [0, 0, 0] && !v.is_empty() { said.push(text(v)); }
        rest = rest.get(n..).unwrap_or_default();
    }
    s.info = short(&said.join(", "), 100);
    Some(())
}

fn read_stun(s: &mut Service, d: &[u8]) -> Option<()> {
    if !d.starts_with(&[1]) || d.get(4..8)? != b"\x21\x12\xa4\x42" { return None; }
    let mut rest = d.get(20..)?;
    while let Some(h) = rest.first_chunk::<4>() {
        let n = usize::from(u16::from_be_bytes([h[2], h[3]]));
        if h[..2] == [0x80, 0x22] { (s.product, s.version, s.info) = read::product(&text(rest.get(4..4 + n)?).replacen('-', "/", 1)); }
        rest = rest.get(4 + n.next_multiple_of(4)..).unwrap_or_default();
    }
    Some(())
}

fn wsd() -> Vec<u8> {
    let id = format!("{:08x}-1337-4000-8000-{:012x}", fastrand::u32(..), fastrand::u64(..1 << 48));
    format!("<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" \
        xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\"><soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>\
        <wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action><wsa:MessageID>urn:uuid:{id}</wsa:MessageID></soap:Header>\
        <soap:Body><wsd:Probe/></soap:Body></soap:Envelope>").into_bytes()
}

fn slp() -> Vec<u8> {
    let kind = b"service:service-agent";
    let mut m = b"\x02\x01\x00\x00\x00\x00\x00\x00\x00\x00\x13\x37\x00\x02en\x00\x00".to_vec();
    m.extend((kind.len() as u16).to_be_bytes());
    m.extend(kind);
    m.extend(b"\x00\x07DEFAULT\x00\x00\x00\x00");
    m[4] = m.len() as u8;
    m
}

fn read_ubiquiti(s: &mut Service, d: &[u8]) -> Option<()> {
    if !d.starts_with(&[1, 0]) || d.len() < 7 { return None; }
    let (mut rest, mut said) = (d.get(4..)?, Vec::new());
    while let Some(h) = rest.first_chunk::<3>() {
        let n = usize::from(u16::from_be_bytes([h[1], h[2]]));
        let Some(v) = rest.get(3..3 + n) else { break };
        match h[0] { 0x0b => s.detail("hostname", text(v)), 0x03 => s.version = short(&text(v), 40), 0x14 | 0x0c if said.is_empty() => said.push(text(v)), _ => {} }
        rest = rest.get(3 + n..).unwrap_or_default();
    }
    (s.product, s.info) = ("Ubiquiti".into(), short(&said.join(" "), 60));
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(port: u16, d: &[u8]) -> Option<Service> {
        let k = KINDS.iter().find(|k| k.port == port)?;
        let mut s = super::super::unknown(port, "udp");
        s.name = k.name.into();
        (k.read)(&mut s, d)?;
        Some(s)
    }

    /// One file per question, for a look with tshark: `PINCER_UDP_DUMP=dir cargo test udp_dump`.
    #[test]
    fn udp_dump() {
        assert!(KINDS.len() >= 30);
        for k in KINDS { assert!((k.ask)().iter().all(|p| !p.is_empty()), "{}", k.name); }
        let Some(dir) = std::env::var_os("PINCER_UDP_DUMP") else { return };
        for k in KINDS {
            for (i, p) in (k.ask)().iter().enumerate() { std::fs::write(std::path::Path::new(&dir).join(format!("{}-{i}.bin", k.port)), p).unwrap(); }
        }
    }

    #[test]
    fn lengths_are_right() {
        let be = |b: &[u8]| b.iter().fold(0usize, |n, b| n << 8 | usize::from(*b));
        assert_eq!(be(&ike()[24..28]), ike().len());
        assert_eq!(be(&l2tp()[2..4]), l2tp().len());
        assert_eq!(be(&slp()[2..5]), slp().len());
        assert_eq!(nbstat().len(), 50);
        assert_eq!(quic().len(), 1200);
    }

    #[test]
    fn replies() {
        let info = |port, d: &[u8]| read(port, d).map(|s| [s.product, s.version, s.info].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" "));
        let mut nb = b"\x13\x37\x84\0\0\0\0\x01\0\0\0\0\x20CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\0\0\x21\0\x01\0\0\0\0\0\x65\x03".to_vec();
        for (n, kind, flags) in [("DC01", 0u8, 4u8), ("CORP", 0, 0x84), ("DC01", 0x20, 4)] { nb.extend(format!("{n:<15}").bytes()); nb.extend([kind, flags, 0]); }
        nb.extend(b"\x00\x0c\x29\x01\x02\x03");
        assert_eq!(info(137, &nb).unwrap(), "DC01, CORP");
        assert_eq!(read(137, &nb).unwrap().get("mac"), Some("00:0c:29:01:02:03"));
        let sql = b"\x05\x5b\0ServerName;WIN-SQL;InstanceName;SQLEXPRESS;IsClustered;No;Version;15.0.2000.5;tcp;1433;;";
        assert_eq!(info(1434, sql).unwrap(), "Microsoft SQL Server Browser 15.0.2000.5 WIN-SQL\\SQLEXPRESS on tcp 1433");
        let ntp = b"\x16\x82\0\x01\0\0\0\0\0\0\0\x40version=\"ntpd 4.2.8p15@1.3728-o Wed Sep 23 2020 (1)\", system=\"Linux/5.4.0\"";
        assert_eq!(info(123, ntp).unwrap(), "ntpd 4.2.8p15");
        assert_eq!(info(5351, b"\0\x80\0\0\0\0\x10\0\xc0\0\x02\x07").unwrap(), "external address 192.0.2.7");
        assert_eq!(info(64738, b"\0\x01\x03\x04pincer01\0\0\0\x02\0\0\0\x64\0\x01\0\0").unwrap(), "Mumble 1.3.4 2/100 users");
        assert_eq!(info(443, b"\x80\0\0\0\0\x08pincer\x13\x37\x08pincer\x13\x37\0\0\0\x01\xff\0\0\x1d\x0a\x1a\x2a\x3a").unwrap(), "versions: v1, draft-29");
        assert_eq!(info(623, b"\x06\0\xff\x07\0\0\0\0\0\0\0\0\0\x10\x81\x1c\x63\x20\0\x38\0\x01\x97\x04\x03\0\0\0\0\x09").unwrap(), "2.0 authentication type \"none\" offered");
        assert_eq!(info(69, b"\0\x05\0\x01File not found\0").unwrap(), "error: File not found");
        assert_eq!(info(1900, b"HTTP/1.1 200 OK\r\nLOCATION: http://10.0.0.1:5000/rootDesc.xml\r\nSERVER: Linux/3.14 UPnP/1.0 MiniUPnPd/2.1\r\n\r\n").unwrap(), "Linux/3.14 UPnP/1.0 MiniUPnPd/2.1 http://10.0.0.1:5000/rootDesc.xml");
        assert_eq!(info(27015, b"\xff\xff\xff\xffI\x11My Server\0de_dust2\0cstrike\0Counter-Strike\0rest").unwrap(), "\"My Server\" map de_dust2, Counter-Strike");
        assert_eq!(info(11211, b"\0\x01\0\0\0\x01\0\0VERSION 1.4.15\r\n").unwrap(), "Memcached 1.4.15");
        assert_eq!(info(3478, b"\x01\x01\0\x0c\x21\x12\xa4\x42pincer-stun1\x80\x22\0\x08Coturn-4").unwrap(), "Coturn 4");
        let mut v3 = snmp()[2].clone();
        // The same message with an engine id of Net-SNMP filled in.
        v3 = tlv(0x30, &[b"\x02\x01\x03", &tlv(0x30, &[b"\x02\x02\x13\x37"]), &tlv(4, &[&tlv(0x30, &[&tlv(4, &[b"\x80\0\x1f\x88\x80\x01\x02"])])]), &v3[..4]]);
        assert_eq!(info(161, &v3).unwrap(), "Net-SNMP SNMPv3");
        for port in ports() { assert!(read(port, b"").is_none() && read(port, b"\x99").is_none(), "{port}"); }
    }

    #[test]
    fn questions_and_garbage_are_no_answers() {
        for k in KINDS {
            for q in (k.ask)() {
                // Most protocols mark the direction. For the rest `ask` compares the reply with the question.
                if !matches!(k.name, "chargen" | "tftp" | "openvpn" | "slp" | "ethernet-ip" | "coap") { assert!(read(k.port, &q).is_none(), "{} reads its own question", k.name); }
            }
            assert!(read(k.port, &[0x99; 48]).is_none(), "{}", k.name);
        }
        // The right first bytes of RMCP, SNMP and L2TP, but no response.
        assert!(read(623, b"\x06\0\xff\x07\0\0\0\0\0\0\0\0\0\x10\x81\x18\x63\x20\0\x38\0\x01\x97\x04\x03\0\0\0\0\x09").is_none());
        assert!(read(161, &tlv(0x30, &[b"\x02\x01\x01", &tlv(4, &[b"public"]), &tlv(0xa1, &[b"\x02\x01\x01\x02\x01\0\x02\x01\0"])])).is_none());
        assert!(read(1701, b"\xc8\x02\0\x14\0\x01\0\0\0\0\0\x01\x80\x08\0\0\0\0\0\x02").is_some());
        assert!(read(10001, b"\x01\0\0\0").is_none());
        assert!(read(19, b"hello there, this is no chargen").is_none() && read(19, b" !\"#$%&'()*+,-./012345\r\n").is_some());
    }

    /// Every question goes to a server that has nothing to do with the protocol.
    #[tokio::test]
    async fn strangers_get_no_name() {
        let gate = Gate::new(None, 100);
        for (reply, name, info) in [(None, "echo", "sends back what it receives"), (Some([0x99u8; 33]), "unknown", "33 byte reply")] {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let at = s.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let mut b = [0; 2048];
                while let Ok((n, from)) = s.recv_from(&mut b).await {
                    // More than once, because the second reply used to be judged by what the first one left behind.
                    for _ in 0..3 { let _ = s.send_to(reply.as_ref().map_or(&b[..n], |r| r), from).await; }
                }
            });
            let mut set = tokio::task::JoinSet::new();
            for k in KINDS {
                let gate = gate.clone();
                set.spawn(async move { (k, ask(k, at, Duration::from_millis(1500), &gate).await.unwrap()) });
            }
            for (k, got) in set.join_all().await {
                assert_eq!((got.name.as_str(), got.info.as_str()), (name, info), "{}", k.name);
                assert!(super::super::findings(at, &got).is_empty(), "{}", k.name);
            }
            server.abort();
        }
    }

    #[test]
    fn hostile_replies() {
        for k in KINDS {
            // What each service echoes back is the best start for something almost right.
            let seeds: Vec<Vec<u8>> = (k.ask)().into_iter().chain([b"\x01\x01\0\x0c\x21\x12\xa4\x42pincer-stun1\x80\x22\xff\xff".to_vec(), b"\x02\x02\0\0".to_vec(), vec![5, 9, 9, 59, 59], vec![1, 0, 0, 9, 0x0b, 0xff, 0xff]]).collect();
            for _ in 0..3_000 {
                let mut d = seeds[fastrand::usize(..seeds.len())].clone();
                for _ in 0..fastrand::usize(0..6) { if let Some(b) = fastrand::choice(d.iter_mut()) { *b = fastrand::u8(..); } }
                d.truncate(fastrand::usize(..=d.len()));
                read(k.port, &d);
            }
        }
    }
}

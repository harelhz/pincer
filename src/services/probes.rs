//! Questions that make a silent service say what it is. All of them only ask:
//! a version, a capability list or the start of a handshake.
use std::sync::LazyLock;

pub struct Probe {
    /// Ports where this is the first thing to try.
    pub ports: &'static [u16],
    /// Place in the queue on ports that nothing else explains; `None` keeps it to its own ports.
    pub rank: Option<u8>,
    /// Also worth a try inside TLS.
    pub tls: bool,
    pub data: Vec<u8>,
}

/// ASN.1 element with a definite length.
pub fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let mut v = vec![tag];
    match body.len() {
        n @ 0..=127 => v.push(n as u8),
        n @ 128..=255 => v.extend([0x81, n as u8]),
        n => { v.push(0x82); v.extend((n as u16).to_be_bytes()); }
    }
    v.extend(body);
    v
}

/// Ask a directory server about itself (the root DSE), which needs no login.
pub fn ldap() -> Vec<u8> {
    let attrs: Vec<u8> = ["*", "vendorName", "vendorVersion", "namingContexts"].iter().flat_map(|a| tlv(4, &[a.as_bytes()])).collect();
    let search = tlv(0x63, &[b"\x04\x00\x0a\x01\x00\x0a\x01\x00\x02\x01\x00\x02\x01\x00\x01\x01\x00", &tlv(0x87, &[b"objectClass"]), &tlv(0x30, &[&attrs])]);
    tlv(0x30, &[b"\x02\x01\x01", &search])
}

/// AS-REQ for a realm that does not exist. The error names the real realm and the clock.
pub fn kerberos() -> Vec<u8> {
    let name = |kind: u8, parts: &[&[u8]]| {
        let list: Vec<u8> = parts.iter().flat_map(|p| tlv(0x1b, &[p])).collect();
        tlv(0x30, &[&tlv(0xa0, &[&[2, 1, kind]]), &tlv(0xa1, &[&tlv(0x30, &[&list])])])
    };
    let body = tlv(0x30, &[
        &tlv(0xa0, &[b"\x03\x05\x00\x50\x80\x00\x10"]),
        &tlv(0xa1, &[&name(1, &[b"pincer"])]),
        &tlv(0xa2, &[&tlv(0x1b, &[b"PINCER"])]),
        &tlv(0xa3, &[&name(2, &[b"krbtgt", b"PINCER"])]),
        &tlv(0xa5, &[&tlv(0x18, &[b"20370913024805Z"])]),
        &tlv(0xa7, &[b"\x02\x04\x13\x37\x13\x37"]),
        &tlv(0xa8, &[b"\x30\x09\x02\x01\x12\x02\x01\x11\x02\x01\x17"]),
    ]);
    tlv(0x6a, &[&tlv(0x30, &[&tlv(0xa1, &[b"\x02\x01\x05"]), &tlv(0xa2, &[b"\x02\x01\x0a"]), &tlv(0xa4, &[&body])])])
}

/// Sun RPC call without credentials, as it goes over UDP.
pub fn rpc(program: u32, version: u32, procedure: u32) -> Vec<u8> {
    let mut v = b"pncr".to_vec();
    for w in [0, 2, program, version, procedure, 0, 0, 0, 0] { v.extend(u32::to_be_bytes(w)); }
    v
}

/// `version.bind` in class CHAOS, which name servers answer about themselves.
pub fn dns_version() -> Vec<u8> {
    let mut q = crate::dns::query(0x1337, "version.bind", 16);
    if let Some(c) = q.last_mut() { *c = 3; }
    q
}

/// OPTIONS for SIP. Without `rport` the answer would go to port 5060 of this machine.
pub fn sip(over: &str) -> Vec<u8> {
    format!("OPTIONS sip:pincer SIP/2.0\r\nVia: SIP/2.0/{over} pincer;branch=z9hG4bKpincer1;rport\r\nMax-Forwards: 70\r\nTo: <sip:pincer>\r\n\
        From: <sip:pincer>;tag=1\r\nCall-ID: 1@pincer\r\nCSeq: 1 OPTIONS\r\nContact: <sip:pincer>\r\nAccept: application/sdp\r\nContent-Length: 0\r\n\r\n").into_bytes()
}

/// Prefix with a big-endian length of 2 or 4 bytes.
fn framed(size: usize, d: Vec<u8>) -> Vec<u8> {
    let n = (d.len() as u32).to_be_bytes();
    [&n[4 - size..], &d].concat()
}

/// NetBIOS name in its encoded form, padded with spaces.
pub fn netbios(name: &[u8]) -> Vec<u8> {
    let mut v = vec![32];
    for i in 0..16 {
        let c = name.get(i).copied().unwrap_or(b' ');
        v.extend([b'A' + (c >> 4), b'A' + (c & 15)]);
    }
    v.push(0);
    v
}

/// SMB1 negotiate that offers these dialects.
fn smb(dialects: &[&str]) -> Vec<u8> {
    let list: Vec<u8> = dialects.iter().flat_map(|d| [b"\x02", d.as_bytes(), b"\0"].concat()).collect();
    let mut m = b"\xffSMB\x72\x00\x00\x00\x00\x18\x01\x28\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xfe\x00\x00\x00\x00\x00".to_vec();
    m.extend((list.len() as u16).to_le_bytes());
    m.extend(list);
    framed(4, m)
}

/// A server with SMB2 always picks that when it is on offer, so SMB1 has to be asked for alone.
pub static SMB1: LazyLock<Vec<u8>> = LazyLock::new(|| smb(&["NT LM 0.12"]));

fn tns() -> Vec<u8> {
    let ask = b"(CONNECT_DATA=(COMMAND=version))";
    let mut m = b"\x00\x00\x00\x00\x01\x00\x00\x00\x01\x36\x01\x2c\x00\x00\x08\x00\x7f\xff\x7f\x08\x00\x00\x00\x01".to_vec();
    m.extend((ask.len() as u16).to_be_bytes());
    m.extend(b"\x00\x3a\x00\x00\x00\x00\x00\x00");
    m.resize(58, 0);
    m.extend(ask);
    let n = (m.len() as u16).to_be_bytes();
    m[..2].copy_from_slice(&n);
    m
}

fn mongodb() -> Vec<u8> {
    let mut m = b"\x37\x13\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00\x00\x00\x00\x00admin.$cmd\x00\x00\x00\x00\x00\xff\xff\xff\xff".to_vec();
    m.extend(b"\x13\x00\x00\x00\x10isMaster\x00\x01\x00\x00\x00\x00");
    [&(m.len() as u32 + 4).to_le_bytes()[..], &m].concat()
}

fn minecraft() -> Vec<u8> {
    let hello = b"\x00\xff\xff\xff\xff\x0f\x06pincer\x63\xdd\x01"; // any version, port 25565, "status please"
    [&[hello.len() as u8][..], hello, b"\x01\x00"].concat()
}

/// DCE/RPC bind to the endpoint mapper. Every RPC port answers a bind, even if only to refuse it.
const MSRPC: &[u8] = b"\x05\x00\x0b\x03\x10\x00\x00\x00\x48\x00\x00\x00\x01\x00\x00\x00\xb8\x10\xb8\x10\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x01\x00\
\x08\x83\xaf\xe1\x1f\x5d\xc9\x11\x91\xa4\x08\x00\x2b\x14\xa0\xfa\x03\x00\x00\x00\x04\x5d\x88\x8a\xeb\x1c\xc9\x11\x9f\xe8\x08\x00\x2b\x10\x48\x60\x02\x00\x00\x00";
/// TDS prelogin with an empty version and "encryption possible".
const MSSQL: &[u8] = b"\x12\x01\x00\x2f\x00\x00\x00\x00\x00\x00\x1a\x00\x06\x01\x00\x20\x00\x01\x02\x00\x21\x00\x01\x03\x00\x22\x00\x04\x04\x00\x26\x00\x01\xff\
\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00";
/// "Do you speak TLS?" The answer is a single letter.
pub const POSTGRES: &[u8] = b"\x00\x00\x00\x08\x04\xd2\x16\x2f";
const RDP: &[u8] = b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03\x00\x00\x00";
const ADB: &[u8] = b"CNXN\x00\x00\x00\x01\x00\x00\x10\x00\x07\x00\x00\x00\x32\x02\x00\x00\xbc\xb1\xa7\xb1host::\x00";
const CQL: &[u8] = b"\x04\x00\x00\x00\x05\x00\x00\x00\x00";
const KAFKA: &[u8] = b"\x00\x00\x00\x10\x00\x12\x00\x00pncr\x00\x06pincer";
const PPTP_HEAD: &[u8] = b"\x00\x9c\x00\x01\x1a\x2b\x3c\x4d\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03\x00\x00\x00\x03\x00\x00\x00\x00";

pub static PROBES: LazyLock<Vec<Probe>> = LazyLock::new(|| {
    let mut v = Vec::new();
    let mut add = |ports: &'static [u16], rank: u8, tls: bool, data: Vec<u8>| v.push(Probe { ports, rank: (rank > 0).then_some(rank), tls, data });
    add(&[3389, 3388], 1, false, RDP.to_vec());
    add(&[445, 139], 1, false, smb(&["NT LM 0.12", "SMB 2.002", "SMB 2.???"]));
    add(&[139], 0, false, [&b"\x81\x00\x00\x44"[..], &netbios(b"*SMBSERVER"), &netbios(b"PINCER")].concat());
    add(&[5432, 5433], 1, false, POSTGRES.to_vec());
    add(&[6379, 6380, 16379], 1, true, b"PING\r\n".to_vec());
    add(&[135, 1025, 1026, 1027, 1028, 1029, 49152, 49153, 49154, 49155, 49156, 49157, 49158, 49664, 49665, 49666, 49667, 49668, 49669, 49670], 1, false, MSRPC.to_vec());
    add(&[1433], 1, false, MSSQL.to_vec());
    add(&[389, 3268, 636, 3269], 2, true, ldap());
    add(&[1883, 8883], 2, true, b"\x10\x12\x00\x04MQTT\x04\x02\x00\x0a\x00\x06pincer".to_vec());
    add(&[5672, 5671], 2, true, b"AMQP\x00\x00\x09\x01".to_vec());
    add(&[27017, 27018, 27019], 2, true, mongodb());
    add(&[1099, 1098, 1090, 9010], 2, false, b"JRMI\x00\x02\x4b".to_vec());
    add(&[5005, 8787], 2, false, b"JDWP-Handshake".to_vec());
    add(&[1234, 1337, 2159, 3333], 3, false, b"$qSupported#37".to_vec());
    add(&[11211], 3, true, b"version\r\n".to_vec());
    add(&[2181], 3, false, b"srvr".to_vec());
    add(&[1521, 1522, 1526], 3, false, tns());
    add(&[6000, 6001, 6002], 3, false, b"l\x00\x0b\x00\x00\x00\x00\x00\x00\x00\x00\x00".to_vec());
    add(&[8009], 3, false, b"\x12\x34\x00\x01\x0a".to_vec());
    add(&[111, 32768], 3, false, [&b"\x80\x00\x00\x28"[..], &rpc(100_000, 2, 4)].concat());
    add(&[1080, 9050], 4, false, b"\x05\x01\x00".to_vec());
    add(&[5555], 4, false, ADB.to_vec());
    add(&[53], 4, false, framed(2, dns_version()));
    add(&[88], 4, false, framed(4, kerberos()));
    add(&[554, 8554], 4, false, b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n".to_vec());
    add(&[5060, 5061], 4, true, sip("TCP"));
    add(&[2049], 0, false, [&b"\x80\x00\x00\x28"[..], &rpc(100_003, 3, 0)].concat());
    add(&[25565], 0, false, minecraft());
    add(&[9042], 0, false, CQL.to_vec());
    add(&[9092, 9093], 0, true, KAFKA.to_vec());
    add(&[4369], 0, false, b"\x00\x01n".to_vec());
    add(&[9418], 0, false, b"002bgit-upload-pack /pincer\0host=localhost\0".to_vec());
    add(&[79], 0, false, b"\r\n".to_vec());
    add(&[70], 0, false, b"\r\n".to_vec());
    add(&[113], 0, false, b"1,1\r\n".to_vec());
    add(&[515], 0, false, b"\x03default\n".to_vec());
    add(&[548], 0, false, [&b"\x00\x03\x00\x01"[..], &[0; 12]].concat());
    add(&[1723], 0, false, { let mut p = PPTP_HEAD.to_vec(); p.resize(156, 0); p[28..34].copy_from_slice(b"pincer"); p });
    add(&[7001, 7002], 0, false, b"t3 12.2.1\nAS:255\nHL:19\nMS:10000000\n\n".to_vec());
    add(&[10050], 0, false, b"ZBXD\x01\x0d\x00\x00\x00\x00\x00\x00\x00agent.version".to_vec());
    add(&[7687], 0, true, b"\x60\x60\xb0\x17\x00\x00\x04\x04\x00\x00\x01\x04\x00\x00\x00\x03\x00\x00\x00\x00".to_vec());
    v
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths_are_right() {
        let be = |b: &[u8]| b.iter().fold(0usize, |n, b| n << 8 | usize::from(*b));
        for p in [smb(&["NT LM 0.12", "SMB 2.002", "SMB 2.???"]), SMB1.clone()] { assert_eq!(be(&p[..4]), p.len() - 4); }
        assert_eq!(SMB1.len(), 51);
        assert_eq!(be(&tns()[..2]), tns().len());
        assert_eq!(tns().windows(8).position(|w| w == b"(CONNECT"), Some(58));
        assert_eq!(be(&MSSQL[2..4]), MSSQL.len());
        assert_eq!(usize::from(MSRPC[8]), MSRPC.len());
        assert_eq!(be(&KAFKA[..4]), KAFKA.len() - 4);
        assert_eq!(u32::from_le_bytes(mongodb()[..4].try_into().unwrap()) as usize, mongodb().len());
        assert_eq!(netbios(b"*SMBSERVER").len() * 2, 0x44);
        // ADB: checksum of the payload, and the command inverted.
        assert_eq!(u32::from_le_bytes(ADB[16..20].try_into().unwrap()), ADB[24..].iter().map(|b| u32::from(*b)).sum::<u32>());
        assert_eq!(u32::from_le_bytes(ADB[20..24].try_into().unwrap()), !u32::from_le_bytes(*b"CNXN"));
        assert!(PROBES.iter().any(|p| p.data.starts_with(b"002b") && p.data.len() == 0x2b));
    }
}

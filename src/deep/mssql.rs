//! Microsoft SQL Server: version, encryption policy and NTLM facts.
use super::wire::{Conn, MAX, Rd, tls_config, to_utf16};
use super::{Job, ntlm};
use crate::report::Severity;
use std::io::{Read, Write};
use tokio_rustls::rustls::{self, ClientConnection};

const LOGIN7: u8 = 0x10;
const PRELOGIN: u8 = 0x12;
/// Encryption values of the prelogin message.
const OFF: u8 = 0;
const NOT_SUPPORTED: u8 = 2;
const REQUIRED: u8 = 3;

pub async fn run(j: &mut Job<'_>) -> Option<()> {
    let mut c = Conn::open(j.addr, j.cx.wait).await?;
    let p = prelogin(&mut c, OFF).await?;
    let v = p.version;
    j.svc.name = "ms-sql".into();
    j.product("Microsoft SQL Server", &format!("{}.{:02}.{}", v.0, v.1, v.2));
    if let Some(r) = release(v.0, v.1) { j.fact("release", format!("SQL Server {r}")); }
    j.fact("encryption", match p.encryption { OFF => "login only", 1 | REQUIRED => "required", _ => "not supported" });
    if p.encryption == NOT_SUPPORTED {
        j.add(Severity::Low, "SQL Server does not support encryption", "Passwords are only scrambled with a fixed pattern on their way to the server.",
            "Install a certificate and turn on Force Encryption.");
    }
    drop(c);

    // Say that this client cannot encrypt. Unless the server insists, the
    // login that triggers the NTLM challenge then travels in clear.
    let mut c = Conn::open(j.addr, j.cx.wait).await?;
    let reply = if prelogin(&mut c, NOT_SUPPORTED).await?.encryption == NOT_SUPPORTED {
        c.send(&packet(LOGIN7, &login7(&ntlm::negotiate()))).await?;
        receive(&mut c).await?
    } else {
        drop(c);
        let mut c = Conn::open(j.addr, j.cx.wait).await?;
        prelogin(&mut c, 1).await?;
        encrypted_login(&mut c, j.name).await?
    };
    j.ntlm(&ntlm::challenge(&reply)?);
    Some(())
}

fn release(major: u8, minor: u8) -> Option<&'static str> {
    Some(match (major, minor) {
        (8, _) => "2000", (9, _) => "2005", (10, 50..) => "2008 R2", (10, _) => "2008", (11, _) => "2012", (12, _) => "2014",
        (13, _) => "2016", (14, _) => "2017", (15, _) => "2019", (16, _) => "2022", (17, _) => "2025", _ => return None,
    })
}

fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![kind, 1];
    m.extend((body.len() as u16 + 8).to_be_bytes());
    m.extend([0, 0, 1, 0]);
    m.extend(body);
    m
}

/// One message, which may span several packets.
async fn receive(c: &mut Conn) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    // Empty packets are valid, so the size alone would not end this.
    for _ in 0..1000 {
        let h = c.exact(8).await?;
        let mut r = Rd::new(&h);
        let (_, status, len) = (r.u8()?, r.u8()?, usize::from(r.be16()?));
        out.extend(c.exact(len.checked_sub(8)?).await?);
        if status & 1 != 0 || out.len() > MAX { return Some(out); }
    }
    None
}

struct Prelogin { version: (u8, u8, u16), encryption: u8 }

async fn prelogin(c: &mut Conn, encryption: u8) -> Option<Prelogin> {
    // Option table: type, offset, length. Version, encryption, instance,
    // thread and MARS, all empty apart from the encryption wish.
    let mut b = vec![0, 0, 26, 0, 6, 1, 0, 32, 0, 1, 2, 0, 33, 0, 1, 3, 0, 34, 0, 4, 4, 0, 38, 0, 1, 0xff];
    b.extend([15, 0, 0, 0, 0, 0, encryption, 0, 0, 0, 0, 0, 0]);
    c.send(&packet(PRELOGIN, &b)).await?;
    parse_prelogin(&receive(c).await?)
}

fn parse_prelogin(b: &[u8]) -> Option<Prelogin> {
    let mut r = Rd::new(b);
    let (mut version, mut encryption) = (None, NOT_SUPPORTED);
    for _ in 0..32 {
        let kind = r.u8()?;
        if kind == 0xff { break; }
        let (off, len) = (r.be16()?, r.be16()?);
        let mut v = Rd::new(Rd::at(b, off.into()).take(len.into())?);
        match kind {
            0 => version = Some((v.u8()?, v.u8()?, v.be16()?)),
            1 => encryption = v.u8()?,
            _ => {}
        }
    }
    Some(Prelogin { version: version.filter(|v| v.0 >= 7)?, encryption })
}

/// Login request that carries an NTLM token instead of a user and password.
fn login7(token: &[u8]) -> Vec<u8> {
    const FIXED: usize = 94;
    let name = to_utf16("pincer");
    let mut b = vec![0; 4];
    b.extend(0x7400_0004u32.to_le_bytes()); // TDS 7.4
    b.extend(4096u32.to_le_bytes());
    b.extend([0; 12]);
    b.extend([0xe0, 0x83, 0, 0]); // integrated security
    b.extend([0; 8]);
    // Offset and length of host, user, password, application, server, extension,
    // library, language and database. Only the host is filled in.
    for i in 0..9 {
        let (at, len) = if i == 0 { (FIXED, name.len() / 2) } else { (FIXED + name.len(), 0) };
        b.extend((at as u16).to_le_bytes());
        b.extend((len as u16).to_le_bytes());
    }
    b.extend([0; 6]);
    let at = (FIXED + name.len()) as u16;
    let n = token.len() as u16;
    for (at, len) in [(at, n), (at + n, 0), (at + n, 0)] { b.extend(at.to_le_bytes()); b.extend(len.to_le_bytes()); }
    b.extend([0; 4]);
    b.extend(name);
    b.extend(token);
    let len = (b.len() as u32).to_le_bytes();
    b.splice(..4, len);
    b
}

/// The same login for servers that force encryption. TDS wraps the TLS
/// handshake in its own packets, so rustls is driven by hand.
async fn encrypted_login(c: &mut Conn, name: Option<&str>) -> Option<Vec<u8>> {
    let host = name.unwrap_or("sql").to_string().try_into().ok()?;
    let mut tls = ClientConnection::new(tls_config(&[&rustls::version::TLS12])?, host).ok()?;
    let mut out = Vec::new();
    for _ in 0..20 {
        while tls.wants_write() { tls.write_tls(&mut out).ok()?; }
        if !out.is_empty() { c.send(&packet(PRELOGIN, &out)).await?; out.clear(); }
        if !tls.is_handshaking() { break; }
        let data = receive(c).await?;
        feed(&mut tls, &data)?;
    }
    tls.writer().write_all(&packet(LOGIN7, &login7(&ntlm::negotiate()))).ok()?;
    while tls.wants_write() { tls.write_tls(&mut out).ok()?; }
    c.send(&out).await?;
    let mut clear = Vec::new();
    for _ in 0..20 {
        let data = c.some().await?;
        feed(&mut tls, &data)?;
        let mut b = [0; 8192];
        while let Ok(n @ 1..) = tls.reader().read(&mut b) { clear.extend_from_slice(b.get(..n)?); }
        // The header of the first packet says how much to expect.
        if Rd::at(&clear, 2).be16().is_some_and(|n| clear.len() >= n.into()) { return Some(clear); }
    }
    None
}

fn feed(tls: &mut ClientConnection, mut data: &[u8]) -> Option<()> {
    while !data.is_empty() {
        if tls.read_tls(&mut data).ok()? == 0 { return None; }
        tls.process_new_packets().ok()?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deep::wire::tests::torture;
    #[test]
    fn layouts() {
        let l = login7(&[9; 40]);
        assert_eq!(l.len(), 94 + 12 + 40);
        assert_eq!(Rd::new(&l).le32(), Some(l.len() as u32));
        // The SSPI field points at the token.
        let mut r = Rd::at(&l, 78);
        assert_eq!((r.le16(), r.le16()), (Some(106), Some(40)));
        assert_eq!(l[106], 9);
    }
    #[test]
    fn reads_prelogin() {
        let b = [0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 0xff, 15, 0, 0x07, 0xd0, 0, 0, 3];
        let p = parse_prelogin(&b).unwrap();
        assert_eq!((p.version, p.encryption), ((15, 0, 2000), REQUIRED));
        torture(&b, |b| { parse_prelogin(b); });
    }
}

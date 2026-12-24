//! SMB: dialects, signing, NTLM host facts, null sessions and share names.
use super::wire::{Conn, MAX, Rd, filetime, find, text, to_utf16, utf16};
use super::{Job, ntlm};
use crate::report::Severity;
use std::net::SocketAddr;
use std::time::Duration;

const DIALECTS: [(u16, &str); 5] = [(0x202, "2.0.2"), (0x210, "2.1"), (0x300, "3.0"), (0x302, "3.0.2"), (0x311, "3.1.1")];
const MORE_PROCESSING: u32 = 0xc000_0016;
const PENDING: u32 = 0x103;
const BUFFER_OVERFLOW: u32 = 0x8000_0005;
/// Shares whose access rights are looked up; servers can have thousands.
const TRIED: usize = 32;

// SMB2 commands.
const NEGOTIATE: u16 = 0;
const SESSION_SETUP: u16 = 1;
const TREE_CONNECT: u16 = 3;
const CREATE: u16 = 5;
const READ: u16 = 8;
const IOCTL: u16 = 11;

pub async fn run(j: &mut Job<'_>) -> Option<()> {
    let (addr, wait) = (j.addr, j.cx.wait);
    // Port 139 is the same server behind an older transport. If both are open,
    // file its problems under 445, where they merge with the ones found there.
    let modern = SocketAddr::new(addr.ip(), 445);
    if addr.port() == 139 && Conn::open(modern, wait).await.is_some() { j.at = modern; }

    // A server only names the best dialect it shares with the client, so ask
    // for each one separately.
    let mut set = tokio::task::JoinSet::new();
    for (i, (d, _)) in DIALECTS.into_iter().enumerate() {
        set.spawn(async move { (i, matches!(Smb::negotiate(addr, wait, &[d]).await, Some((_, n)) if n.dialect == d)) });
    }
    let v1 = smb1(j).await;
    let mut spoken = [false; DIALECTS.len()];
    while let Some(r) = set.join_next().await {
        if let Ok((i, yes)) = r && let Some(s) = spoken.get_mut(i) { *s = yes; }
    }
    let mut names: Vec<String> = v1.iter().map(|_| "SMBv1".into()).collect();
    names.extend(DIALECTS.iter().zip(spoken).filter(|(_, yes)| *yes).map(|((_, n), _)| n.to_string()));
    j.list("dialects", &names);
    if !names.is_empty() { j.confirm("microsoft-ds"); }

    if let Some(required) = v1 {
        j.add(Severity::Medium, "SMBv1 is enabled",
            "The server still speaks the 1990s dialect that WannaCry spread through. It has no real integrity protection; check the patch level for MS17-010.",
            "Turn SMBv1 off: Set-SmbServerConfiguration -EnableSMB1Protocol $false, or 'server min protocol = SMB2' in Samba.");
        if names.len() == 1 { signing(j, required); }
    }
    let (mut c, n) = Smb::negotiate(addr, wait, &DIALECTS.map(|d| d.0)).await?;
    signing(j, n.security & 2 != 0);
    j.fact("encryption", match n.cipher { 1 => "AES-128-CCM", 2 => "AES-128-GCM", 3 => "AES-256-CCM", 4 => "AES-256-GCM", _ => "not supported" });
    j.list("auth", &n.mechs());
    let time = filetime(n.time);

    let opened = c.login(j).await;
    if let Some(t) = time { j.clock(t); }
    // Since Windows 10 this is zero, and some servers just repeat the clock.
    if let Some(t) = filetime(n.start).filter(|t| time.is_some_and(|now| *t < now - 5)) { j.fact("boot_time", super::wire::date(t)); }
    let kind = opened?;
    j.fact("anonymous", format!("{kind} accepted"));
    let shares = c.shares(addr).await.unwrap_or_default();
    if shares.is_empty() {
        j.add(Severity::Info, "SMB null session accepted", "A session without user name and password was set up, but it could not list shares.",
            "Set RestrictAnonymous=1 on Windows, or 'restrict anonymous = 2' in Samba.");
        return None;
    }
    // Connecting to a share is enough to learn the rights, nothing is opened.
    let mut open = Vec::new();
    let mut all = Vec::new();
    for s in shares.iter().take(TRIED) {
        let rights = if s.kind & 0xffff == 0 && s.name != "IPC$" { c.tree(addr, &s.name).await } else { None };
        let what = rights.and_then(|r| match (r & 1 != 0, r & 2 != 0) {
            (_, true) => Some("read, write"),
            (true, _) => Some("read"),
            _ => None,
        });
        all.push(match what { Some(w) => format!("{} ({w})", s.name), None => s.name.clone() });
        if what.is_some() { open.extend(all.last().cloned()); }
    }
    all.extend(shares.iter().skip(TRIED).map(|s| s.name.clone()));
    j.list("shares", &all);
    if open.is_empty() {
        j.add(Severity::Low, "SMB shares can be listed without a login", super::join(&all, 400),
            "Set 'restrict anonymous = 2' in Samba, or RestrictNullSessAccess=1 on Windows.");
    } else {
        j.add(Severity::Medium, "SMB shares open without a login",
            format!("Share permissions let a {kind} into: {}. File permissions may still limit what is readable.{}", super::join(&open, 400),
                if shares.len() > TRIED { format!(" Only {TRIED} of {} shares were tried.", shares.len()) } else { String::new() }),
            "Remove 'guest ok' or the Everyone/Anonymous entries from these shares.");
    }
    None
}

fn signing(j: &mut Job<'_>, required: bool) {
    j.fact("signing", if required { "required" } else { "not required" });
    if !required {
        j.add(Severity::Medium, "SMB signing is not required",
            "Whoever can intercept or coerce a login can relay it to this server (NTLM relay).",
            "Require signing by group policy (Microsoft network server: Digitally sign communications (always)) or 'server signing = mandatory' in Samba.");
    }
}

/// Connect, with the NetBIOS session handshake that only port 139 needs.
async fn open(addr: SocketAddr, wait: Duration) -> Option<Conn> {
    let mut c = Conn::open(addr, wait).await?;
    if addr.port() == 139 {
        let mut req = vec![0x81, 0, 0, 68];
        for (name, kind) in [("*SMBSERVER", 0x20), ("PINCER", 0)] {
            req.extend(super::udp::netbios_name(name, b' ', kind));
        }
        c.send(&req).await?;
        if *c.exact(4).await?.first()? != 0x82 { return None; }
    }
    Some(c)
}

async fn exchange(c: &mut Conn, msg: &[u8]) -> Option<Vec<u8>> {
    let mut out = (msg.len() as u32).to_be_bytes().to_vec();
    out.extend(msg);
    c.send(&out).await?;
    receive(c).await
}

async fn receive(c: &mut Conn) -> Option<Vec<u8>> {
    let h = c.exact(4).await?;
    let mut r = Rd::new(&h);
    if r.u8()? != 0 { return None; }
    let len = usize::from(r.u8()?) << 16 | usize::from(r.be16()?);
    if len > MAX { return None; }
    c.exact(len).await
}

struct Nego { security: u16, dialect: u16, time: u64, start: u64, cipher: u16, blob: Vec<u8> }

impl Nego {
    fn parse(msg: &[u8]) -> Option<Self> {
        let mut r = Rd::at(body(msg, NEGOTIATE)?, 2);
        let (security, dialect, contexts) = (r.le16()?, r.le16()?, r.le16()?);
        r.skip(16)?;
        let caps = r.le32()?;
        r.skip(12)?;
        let (time, start) = (r.le64()?, r.le64()?);
        let (off, len) = (r.le16()?, r.le16()?);
        let blob = Rd::at(msg, off.into()).take(len.into()).unwrap_or_default().to_vec();
        // Before 3.1.1 encryption was a capability bit and always AES-128-CCM.
        let mut cipher = u16::from(matches!(dialect, 0x300 | 0x302) && caps & 0x40 != 0);
        if dialect == 0x311 {
            let mut at = r.le32()? as usize;
            for _ in 0..contexts.min(16) {
                let mut c = Rd::at(msg, at);
                let (Some(kind), Some(n)) = (c.le16(), c.le16()) else { break };
                c.skip(4)?;
                if kind == 2 { c.skip(2)?; cipher = c.le16()?; }
                at = at.checked_add(8 + usize::from(n).next_multiple_of(8))?;
            }
        }
        Some(Self { security, dialect, time, start, cipher, blob })
    }

    fn mechs(&self) -> Vec<String> {
        const KNOWN: [(&[u8], &str); 4] = [
            (&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 1, 2, 2], "Kerberos"),
            (&[0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 1, 2, 2], "Kerberos"),
            (&[0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10], "NTLM"),
            (&[0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 30], "NegoEx"),
        ];
        let mut v: Vec<String> = KNOWN.iter().filter(|(oid, _)| find(&self.blob, oid).is_some()).map(|(_, n)| n.to_string()).collect();
        v.dedup();
        v
    }
}

/// The part after a successful (or "go on") SMB2 response header.
fn body(msg: &[u8], cmd: u16) -> Option<&[u8]> {
    let mut r = Rd::new(msg);
    if r.take(4)? != b"\xfeSMB" { return None; }
    r.skip(4)?;
    let status = r.le32()?;
    if r.le16()? != cmd || !matches!(status, 0 | MORE_PROCESSING | BUFFER_OVERFLOW) { return None; }
    msg.get(64..)
}
fn status(msg: &[u8]) -> Option<u32> { Rd::at(msg, 8).le32() }

struct Share { name: String, kind: u32 }

/// An SMB2 connection. No request here changes anything on the server.
struct Smb { c: Conn, id: u64, session: u64, tree: u32 }

impl Smb {
    async fn negotiate(addr: SocketAddr, wait: Duration, dialects: &[u16]) -> Option<(Self, Nego)> {
        let mut s = Self { c: open(addr, wait).await?, id: 0, session: 0, tree: 0 };
        let reply = s.call(NEGOTIATE, &negotiate_body(dialects)).await?;
        let n = Nego::parse(&reply)?;
        Some((s, n))
    }

    async fn call(&mut self, cmd: u16, body: &[u8]) -> Option<Vec<u8>> {
        let mut m = b"\xfeSMB\x40\0\0\0\0\0\0\0".to_vec();
        m.extend([cmd.to_le_bytes(), 8u16.to_le_bytes()].concat());
        m.extend([0; 8]);
        m.extend(self.id.to_le_bytes());
        m.extend([0; 4]);
        m.extend(self.tree.to_le_bytes());
        m.extend(self.session.to_le_bytes());
        m.extend([0; 16]);
        m.extend(body);
        self.id += 1;
        let mut reply = exchange(&mut self.c, &m).await?;
        // "Pending" only announces that the real answer comes later.
        for _ in 0..8 {
            if status(&reply)? != PENDING { return Some(reply); }
            reply = receive(&mut self.c).await?;
        }
        None
    }

    async fn auth(&mut self, token: &[u8]) -> Option<Vec<u8>> {
        let mut b = vec![25, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 88, 0];
        b.extend((token.len() as u16).to_le_bytes());
        b.extend([0; 8]);
        b.extend(token);
        let r = self.call(SESSION_SETUP, &b).await?;
        self.session = Rd::at(&r, 40).le64()?;
        Some(r)
    }

    /// Record the NTLM challenge, then try a session with no user at all.
    async fn login(&mut self, j: &mut Job<'_>) -> Option<&'static str> {
        let r = self.auth(&ntlm::spnego_init(&ntlm::negotiate())).await?;
        let c = ntlm::challenge(&r)?;
        // Samba claims Windows 6.1 without a build number.
        if c.version == (6, 1, 0) { j.product("Samba", ""); }
        j.ntlm(&c);
        let r = self.auth(&ntlm::spnego_next(&ntlm::anonymous(&c))).await?;
        if status(&r)? != 0 { return None; }
        let flags = Rd::at(body(&r, SESSION_SETUP)?, 2).le16()?;
        Some(if flags & 1 != 0 { "guest session" } else { "null session" })
    }

    /// Connect to a share and return the access rights it grants.
    async fn tree(&mut self, addr: SocketAddr, share: &str) -> Option<u32> {
        let path = to_utf16(&format!("\\\\{}\\{share}", addr.ip()));
        let mut b = vec![9, 0, 0, 0, 72, 0];
        b.extend(u16::try_from(path.len()).ok()?.to_le_bytes());
        b.extend(path);
        self.tree = 0;
        let r = self.call(TREE_CONNECT, &b).await?;
        let rights = Rd::at(body(&r, TREE_CONNECT)?, 12).le32()?;
        self.tree = Rd::at(&r, 36).le32()?;
        Some(rights)
    }

    /// Ask the server service for its share list over the srvsvc pipe.
    async fn shares(&mut self, addr: SocketAddr) -> Option<Vec<Share>> {
        self.tree(addr, "IPC$").await?;
        let name = to_utf16("srvsvc");
        let mut b = vec![57, 0, 0, 0, 2, 0, 0, 0];
        b.extend([0; 16]);
        b.extend(0x0012_019fu32.to_le_bytes()); // read and write the pipe itself
        b.extend([0, 0, 0, 0, 7, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 120, 0]);
        b.extend((name.len() as u16).to_le_bytes());
        b.extend([0; 8]);
        b.extend(name);
        let r = self.call(CREATE, &b).await?;
        let pipe = Rd::at(body(&r, CREATE)?, 64).take(16)?.to_vec();

        let ack = self.pipe(&pipe, &rpc_bind()).await?;
        if *ack.get(2)? != 12 { return None; }
        let mut frag = self.pipe(&pipe, &share_enum(addr)).await?;
        let mut data = Vec::new();
        while data.len() < MAX && self.fragment(&pipe, &mut frag, &mut data).await == Some(false) {}
        // If the reply breaks off, the names received so far still count.
        parse_shares(&data)
    }

    /// Move one DCE/RPC response fragment from `buf` to `data`, without its
    /// 24-byte header. `Some(true)` after the last one.
    async fn fragment(&mut self, pipe: &[u8], buf: &mut Vec<u8>, data: &mut Vec<u8>) -> Option<bool> {
        while buf.len() < 24 { buf.extend(self.read(pipe).await?); }
        let mut r = Rd::at(buf, 2);
        if r.u8()? != 2 { return None; }
        let last = r.u8()? & 2 != 0;
        r.skip(4)?;
        let len = usize::from(r.le16()?);
        // An empty fragment would go on forever.
        if len <= 24 { return None; }
        while buf.len() < len { buf.extend(self.read(pipe).await?); }
        data.extend(buf.get(24..len)?);
        *buf = buf.split_off(len);
        Some(last)
    }

    /// Write a request to the pipe and read the answer in one step.
    async fn pipe(&mut self, id: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let mut b = vec![57, 0, 0, 0, 0x17, 0xc0, 0x11, 0];
        b.extend(id);
        b.extend([120, 0, 0, 0]);
        b.extend((data.len() as u32).to_le_bytes());
        b.extend([0; 12]);
        b.extend([0, 0x40, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]); // up to 16 KiB, "this is an FSCTL"
        b.extend(data);
        let r = self.call(IOCTL, &b).await?;
        let mut f = Rd::at(body(&r, IOCTL)?, 32);
        let (off, len) = (f.le32()? as usize, f.le32()? as usize);
        Some(Rd::at(&r, off).take(len)?.to_vec())
    }

    async fn read(&mut self, id: &[u8]) -> Option<Vec<u8>> {
        let mut b = vec![49, 0, 80, 0, 0, 0x40, 0, 0];
        b.extend([0; 8]);
        b.extend(id);
        b.extend([0; 16]);
        b.push(0); // the variable part may not be empty
        let r = self.call(READ, &b).await?;
        let mut f = Rd::at(body(&r, READ)?, 2);
        let off = usize::from(f.u8()?);
        f.skip(1)?;
        let len = f.le32()? as usize;
        Some(Rd::at(&r, off).take(len).filter(|d| !d.is_empty())?.to_vec())
    }
}

fn negotiate_body(dialects: &[u16]) -> Vec<u8> {
    let mut b = vec![36, 0];
    b.extend((dialects.len() as u16).to_le_bytes());
    b.extend([1, 0, 0, 0, 0x7f, 0, 0, 0]); // signing possible, all capabilities
    b.extend(fastrand::u128(..).to_le_bytes());
    let modern = dialects.contains(&0x311);
    let list: Vec<u8> = dialects.iter().flat_map(|d| d.to_le_bytes()).collect();
    if !modern {
        b.extend([0; 8]);
        b.extend(list);
        return b;
    }
    // Contexts start on an 8-byte boundary counted from the 64-byte header.
    let at = (64 + 36 + list.len()).next_multiple_of(8);
    b.extend((at as u32).to_le_bytes());
    b.extend([3, 0, 0, 0]);
    b.extend(list);
    b.resize(at - 64, 0);
    let salt = [fastrand::u128(..).to_le_bytes(), fastrand::u128(..).to_le_bytes()].concat();
    let integrity = [&[1, 0, 32, 0, 1, 0][..], &salt].concat(); // SHA-512
    let encryption = vec![4, 0, 2, 0, 1, 0, 4, 0, 3, 0]; // GCM before CCM
    let signing = vec![3, 0, 2, 0, 1, 0, 0, 0]; // GMAC, CMAC, HMAC-SHA256
    for (kind, data) in [(1u16, integrity), (2, encryption), (8, signing)] {
        b.resize(b.len().next_multiple_of(8), 0);
        b.extend(kind.to_le_bytes());
        b.extend((data.len() as u16).to_le_bytes());
        b.extend([0; 4]);
        b.extend(data);
    }
    b
}

/// DCE/RPC header plus body; `kind` 11 is bind, 0 is request.
fn rpc(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![5, 0, kind, 3, 0x10, 0, 0, 0];
    m.extend((body.len() as u16 + 16).to_le_bytes());
    m.extend([0, 0, 1, 0, 0, 0]);
    m.extend(body);
    m
}

fn rpc_bind() -> Vec<u8> {
    let mut b = vec![0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0];
    // srvsvc 4b324fc8-1670-01d3-1278-5a47bf6ee188 v3.0
    b.extend([0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 1, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88, 3, 0, 0, 0]);
    // NDR 8a885d04-1ceb-11c9-9fe8-08002b104860 v2
    b.extend([4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0, 0]);
    rpc(11, &b)
}

/// NetrShareEnum, level 1: names, types and comments.
fn share_enum(addr: SocketAddr) -> Vec<u8> {
    let server = to_utf16(&format!("\\\\{}\0", addr.ip()));
    let n = (server.len() / 2) as u32;
    let mut b = Vec::new();
    for v in [0x20000, n, 0, n] { b.extend(u32::to_le_bytes(v)); }
    b.extend(server);
    b.resize(b.len().next_multiple_of(4), 0);
    for v in [1, 1, 0x20004, 0, 0, u32::MAX, 0x20008, 0] { b.extend(u32::to_le_bytes(v)); }
    let mut r = (b.len() as u32).to_le_bytes().to_vec();
    r.extend([0, 0, 15, 0]);
    r.extend(b);
    rpc(0, &r)
}

fn parse_shares(b: &[u8]) -> Option<Vec<Share>> {
    let mut r = Rd::new(b);
    if r.le32()? != 1 { return None; }
    r.skip(8)?;
    let count = r.le32()?;
    if r.le32()? == 0 { return Some(Vec::new()); }
    r.skip(4)?;
    let mut kinds = Vec::new();
    // The names follow after the whole table, so all of it has to be read. It
    // cannot be longer than the message.
    for _ in 0..count {
        let (name, kind, note) = (r.le32()?, r.le32()?, r.le32()?);
        kinds.push((name != 0, kind, note != 0));
    }
    let mut string = |there: bool| -> Option<String> {
        if !there { return Some(String::new()); }
        r.skip(8)?;
        let n = (r.le32()? as usize).checked_mul(2)?;
        let s = utf16(r.take(n)?);
        r.skip(n.next_multiple_of(4) - n)?;
        Some(s)
    };
    let mut out = Vec::new();
    for (name, kind, note) in kinds {
        let Some(s) = string(name) else { break };
        out.push(Share { name: s, kind });
        if string(note).is_none() { break; }
    }
    Some(out)
}

/// `Some(signing required)` if the server speaks SMBv1. Its session setup
/// reply also names the exact Windows edition or Samba version.
async fn smb1(j: &mut Job<'_>) -> Option<bool> {
    let mut c = open(j.addr, j.cx.wait).await?;
    let r = exchange(&mut c, &smb1_msg(0x72, true, &[], b"\x02NT LM 0.12\0")).await?;
    let n = parse_smb1(&r)?;
    let mut words = vec![0xff, 0, 0, 0, 0xff, 0xff, 2, 0, 1, 0, 0, 0, 0, 0];
    let mut data;
    if n.extended {
        let token = ntlm::spnego_init(&ntlm::negotiate());
        words.extend((token.len() as u16).to_le_bytes());
        data = token;
    } else {
        words.extend([1, 0, 0, 0]); // anonymous: one zero byte as password
        data = vec![0];
    }
    words.extend([0, 0, 0, 0, 0x5c, 0, 0, if n.extended { 0x80 } else { 0 }]);
    // Unicode strings are aligned to two bytes, counted from the header.
    if !(32 + 1 + words.len() + 2 + data.len()).is_multiple_of(2) { data.push(0); }
    data.extend([0; 4]); // two empty strings: client OS and LAN manager
    if !n.extended { data.extend([0; 4]); } // and account and domain
    let reply = exchange(&mut c, &smb1_msg(0x73, n.extended, &words, &data)).await;
    if let Some(r) = reply { native_os(j, &r, n.extended); }
    Some(n.signing)
}

fn smb1_msg(cmd: u8, extended: bool, words: &[u8], data: &[u8]) -> Vec<u8> {
    // Unicode, NT status codes, long names, and extended security if wanted.
    let flags = if extended { 0xc8 } else { 0xc0 };
    let mut m = vec![0xff, b'S', b'M', b'B', cmd, 0, 0, 0, 0, 0x18, 1, flags];
    m.extend([0; 12]);
    m.extend([0xff, 0xff, 0x37, 0x13, 0, 0, 1, 0]);
    m.push((words.len() / 2) as u8);
    m.extend(words);
    m.extend((data.len() as u16).to_le_bytes());
    m.extend(data);
    m
}

struct Smb1 { signing: bool, extended: bool }

fn parse_smb1(m: &[u8]) -> Option<Smb1> {
    let mut r = Rd::new(m);
    if r.take(5)? != b"\xffSMB\x72" || r.le32()? != 0 { return None; }
    let mut r = Rd::at(m, 32);
    // Index 0xffff means "none of these dialects".
    if r.u8()? < 17 || r.le16()? != 0 { return None; }
    let mode = r.u8()?;
    r.skip(16)?;
    let caps = r.le32()?;
    Some(Smb1 { signing: mode & 8 != 0, extended: caps & 0x8000_0000 != 0 })
}

fn native_os(j: &mut Job<'_>, m: &[u8], extended: bool) -> Option<()> {
    if m.get(..5)? != b"\xffSMB\x73" { return None; }
    let unicode = Rd::at(m, 10).le16()? & 0x8000 != 0;
    let mut r = Rd::at(m, 32);
    let words = usize::from(r.u8()?) * 2;
    let blob = if extended { Rd::at(m, r.pos() + 6).le16()?.into() } else { 0 };
    r.skip(words)?;
    r.skip(2)?;
    if let Some(c) = ntlm::challenge(r.take(blob)?) { j.ntlm(&c); }
    if unicode && !r.pos().is_multiple_of(2) { r.skip(1)?; }
    let mut string = || {
        if !unicode { return r.cstr().map(text); }
        let n = r.rest().as_chunks::<2>().0.iter().position(|c| *c == [0, 0])? * 2;
        let s = utf16(r.take(n)?);
        r.skip(2)?;
        Some(s)
    };
    let (os, lm) = (string()?, string().unwrap_or_default());
    if let Some(v) = lm.strip_prefix("Samba") {
        j.product("Samba", v.trim());
    } else if os.starts_with("Windows") {
        // More precise than a build number: it names the edition.
        j.svc.details.retain(|d| d.key != "os");
        j.fact("os", os);
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deep::wire::tests::torture;

    #[test]
    fn replies_are_read_with_care() {
        // Negotiate reply, dialect 3.1.1, signing required, AES-256-GCM.
        let mut m = b"\xfeSMB\x40\0\0\0\0\0\0\0\0\0\x01\0".to_vec();
        m.resize(64, 0);
        m.extend([65, 0, 3, 0, 0x11, 3, 1, 0]);
        m.resize(64 + 40, 0);
        m.extend(133_500_000_000_000_000u64.to_le_bytes());
        m.extend([0; 8]);
        m.extend([128, 0, 10, 0, 144, 0, 0, 0]);
        m.extend([0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10, 0, 0, 0, 0, 0, 0]);
        m.extend([2, 0, 4, 0, 0, 0, 0, 0, 1, 0, 4, 0]);
        let n = Nego::parse(&m).unwrap();
        assert_eq!((n.security, n.dialect, n.cipher, n.mechs()), (3, 0x311, 4, vec!["NTLM".to_string()]));
        torture(&m, |b| { Nego::parse(b).map(|n| n.mechs()); });

        let mut m = smb1_msg(0x72, true, &[0; 34], b"");
        m[35] = 8;
        m[32 + 23] = 0x80;
        assert!(parse_smb1(&m).is_some_and(|s| s.signing && s.extended));
        torture(&m, |b| { parse_smb1(b); });
    }

    #[test]
    fn old_servers_name_their_exact_version() {
        let cx = crate::deep::Ctx { http: reqwest::Client::new(), wait: Duration::ZERO };
        let reply = |os: &str, lm: &str| {
            let token = ntlm::tests::sample();
            let mut words = vec![0xff, 0, 0, 0, 0, 0];
            words.extend((token.len() as u16).to_le_bytes());
            let mut data = token;
            if data.len().is_multiple_of(2) { data.push(0); } // 43 bytes come before it
            for s in [os, lm] { data.extend(to_utf16(s)); data.extend([0, 0]); }
            smb1_msg(0x73, true, &words, &data)
        };
        let run = |m: &[u8]| {
            let mut svc = crate::report::Service::default();
            native_os(&mut Job::new(([127, 0, 0, 1], 445).into(), None, &mut svc, &cx), m, true);
            svc
        };
        let s = run(&reply("Windows 7 Professional 7601 Service Pack 1", "Windows 7 Professional 6.1"));
        assert_eq!((s.get("os"), s.get("hostname")), (Some("Windows 7 Professional 7601 Service Pack 1"), Some("DC01")));
        let s = run(&reply("Unix", "Samba 3.0.20-Debian"));
        assert_eq!((s.product.as_str(), s.version.as_str()), ("Samba", "3.0.20-Debian"));
        torture(&reply("Unix", "Samba 4"), |b| { run(b); });
    }

    #[test]
    fn negotiate_layout() {
        let b = negotiate_body(&[0x202, 0x311]);
        let at = Rd::at(&b, 28).le32().unwrap() as usize;
        assert_eq!((at % 8, at), (0, 104));
        // Three contexts, each on its own boundary.
        let mut at = at - 64;
        for kind in [1, 2, 8] {
            let mut r = Rd::at(&b, at);
            assert_eq!(r.le16(), Some(kind));
            at += 8 + usize::from(r.le16().unwrap()).next_multiple_of(8);
        }
        assert_eq!(negotiate_body(&[0x210]).len(), 38);
    }

    #[test]
    fn share_list() {
        let mut b = Vec::new();
        for v in [1u32, 1, 0x20000, 2, 0x20004, 2, 1, 0, 1, 1, 0x8000_0003, 0] { b.extend(v.to_le_bytes()); }
        for s in ["pub\0", "\0", "IPC$\0"] {
            let n = s.len() as u32;
            for v in [n, 0, n] { b.extend(v.to_le_bytes()); }
            b.extend(to_utf16(s));
            b.resize(b.len().next_multiple_of(4), 0);
        }
        let s = parse_shares(&b).unwrap();
        assert_eq!(s.iter().map(|s| (s.name.as_str(), s.kind & 0xffff)).collect::<Vec<_>>(), [("pub", 0), ("IPC$", 3)]);
        torture(&b, |b| { parse_shares(b); });
    }

    #[test]
    fn very_long_share_list() {
        const N: u32 = 1500;
        let mut b: Vec<u8> = [1, 1, 0x20000, N, 0x20004, N].iter().flat_map(|v: &u32| v.to_le_bytes()).collect();
        for _ in 0..N { b.extend([1u32, 0, 1].iter().flat_map(|v| v.to_le_bytes())); }
        for i in 0..N {
            for s in [format!("data{i:04}\0"), "x\0".into()] {
                let n = s.len() as u32;
                b.extend([n, 0, n].iter().flat_map(|v| v.to_le_bytes()));
                b.extend(to_utf16(&s));
                b.resize(b.len().next_multiple_of(4), 0);
            }
        }
        let s = parse_shares(&b).unwrap();
        assert_eq!((s.len(), s[0].name.as_str(), s[1499].name.as_str()), (1500, "data0000", "data1499"));
        // A list that breaks off is still worth its beginning.
        assert!(parse_shares(&b[..b.len() / 2]).is_some_and(|s| s.len() > 100 && s[100].name == "data0100"));
    }
}

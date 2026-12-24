//! ONC RPC: registered programs, NFS versions and exported directories.
use super::Job;
use super::wire::{Conn, MAX, Rd, text};
use crate::report::Severity;
use std::net::SocketAddr;
use std::time::Duration;

const PORTMAP: u32 = 100_000;
const NFS: u32 = 100_003;
const MOUNTD: u32 = 100_005;

enum Reply { Data(Vec<u8>), Versions(u32, u32) }

/// Call a procedure without arguments and without credentials.
async fn call(c: &mut Conn, prog: u32, vers: u32, proc: u32) -> Option<Reply> {
    let id = fastrand::u32(..);
    // Record mark (last fragment, 40 bytes), then the call header.
    let words = [0x8000_0028, id, 0, 2, prog, vers, proc, 0, 0, 0, 0];
    c.send(&words.map(u32::to_be_bytes).concat()).await?;
    let mut msg = Vec::new();
    // Empty fragments are valid, so the size alone would not end this.
    for _ in 0..10_000 {
        let h = Rd::new(&c.exact(4).await?).be32()?;
        msg.extend(c.exact((h & 0x7fff_ffff) as usize).await?);
        if h >> 31 != 0 { return reply(&msg, id); }
        if msg.len() > MAX { return None; }
    }
    None
}

fn reply(msg: &[u8], id: u32) -> Option<Reply> {
    let mut r = Rd::new(msg);
    if (r.be32()?, r.be32()?, r.be32()?) != (id, 1, 0) { return None; }
    r.skip(4)?;
    let n = r.be32()? as usize;
    r.skip(n.checked_next_multiple_of(4)?)?;
    match r.be32()? {
        0 => Some(Reply::Data(r.rest().to_vec())),
        2 => Some(Reply::Versions(r.be32()?, r.be32()?)),
        _ => None,
    }
}

struct Program { prog: u32, vers: u32, udp: bool, port: u16 }

async fn programs(c: &mut Conn) -> Option<Vec<Program>> {
    match call(c, PORTMAP, 2, 4).await? { Reply::Data(d) => Some(parse_programs(&d)), Reply::Versions(..) => None }
}

fn parse_programs(d: &[u8]) -> Vec<Program> {
    let mut r = Rd::new(d);
    let mut one = || {
        if r.be32()? != 1 { return None; }
        let (prog, vers, proto, port) = (r.be32()?, r.be32()?, r.be32()?, r.be32()?);
        Some(Program { prog, vers, udp: proto == 17, port: u16::try_from(port).ok()? })
    };
    std::iter::from_fn(&mut one).take(1000).collect()
}

fn program_name(n: u32) -> String {
    match n {
        100_000 => "portmapper", 100_001 => "rstatd", 100_002 => "rusersd", NFS => "nfs", 100_004 => "ypserv", MOUNTD => "mountd",
        100_007 => "ypbind", 100_009 => "yppasswdd", 100_011 => "rquotad", 100_021 => "nlockmgr", 100_024 => "status",
        100_068 => "cmsd", 100_083 => "ttdbserverd", 100_227 => "nfs_acl", 150_001 => "pcnfsd", 391_002 => "sgi_fam",
        _ => return n.to_string(),
    }.into()
}

pub async fn rpcbind(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.conn().await?;
    let list = programs(&mut c).await?;
    j.svc.name = "rpcbind".into();
    // One entry per program: "nfs 3-4 tcp/2049".
    let mut seen: Vec<(u32, bool, u16)> = Vec::new();
    for p in &list { if !seen.contains(&(p.prog, p.udp, p.port)) { seen.push((p.prog, p.udp, p.port)); } }
    seen.sort_unstable();
    let names: Vec<String> = seen.iter().map(|&(prog, udp, port)| {
        let v = || list.iter().filter(|p| (p.prog, p.udp, p.port) == (prog, udp, port)).map(|p| p.vers);
        let (lo, hi) = (v().min().unwrap_or(0), v().max().unwrap_or(0));
        let v = if lo == hi { lo.to_string() } else { format!("{lo}-{hi}") };
        format!("{} {v} {}/{port}", program_name(prog), if udp { "udp" } else { "tcp" })
    }).collect();
    j.list("programs", &names);
    exports(j, &list).await
}

pub async fn nfs(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.conn().await?;
    // No server has version 99, and the refusal names the real range.
    match call(&mut c, NFS, 99, 0).await? {
        Reply::Versions(lo, hi) if hi <= 99 => j.fact("versions", if lo == hi { lo.to_string() } else { format!("{lo}-{hi}") }),
        _ => return None,
    }
    j.svc.name = "nfs".into();
    let mut c = Conn::open(SocketAddr::new(j.addr.ip(), 111), j.cx.wait).await?;
    let list = programs(&mut c).await?;
    exports(j, &list).await
}

/// Ask the mount daemon what it exports and to whom.
async fn exports(j: &mut Job<'_>, list: &[Program]) -> Option<()> {
    let m = list.iter().filter(|p| p.prog == MOUNTD && !p.udp && p.port > 0).max_by_key(|p| p.vers)?;
    let e = fetch_exports(SocketAddr::new(j.addr.ip(), m.port), m.vers, j.cx.wait).await?;
    let show = |e: &Export| format!("{} ({})", e.dir, if e.public() { "everyone".into() } else { e.clients.join(" ") });
    j.list("exports", &e.iter().map(show).collect::<Vec<_>>());
    let open: Vec<&Export> = e.iter().filter(|e| e.public()).collect();
    if open.is_empty() { return None; }
    let sensitive = open.iter().any(|e| matches!(e.dir.trim_end_matches('/'), "" | "/etc" | "/home" | "/root" | "/var" | "/usr") || e.dir.starts_with("/home/") || e.dir.starts_with("/root/"));
    let names = open.iter().map(|e| e.dir.clone()).collect::<Vec<_>>();
    // Name the NFS port, so that the finding is the same whichever service led here.
    j.at = SocketAddr::new(j.addr.ip(), list.iter().find(|p| p.prog == NFS && !p.udp).map_or(2049, |p| p.port));
    j.add(if sensitive { Severity::High } else { Severity::Medium }, "NFS exports are open to every host",
        format!("Any machine that reaches the server can mount {}. Unless Kerberos is required, file owners are taken from the client, so other users' files are readable too.", super::join(&names, 350)),
        "Name the allowed hosts in /etc/exports instead of *, keep root_squash, or use Kerberos (sec=krb5p).");
    Some(())
}

struct Export { dir: String, clients: Vec<String> }
impl Export {
    fn public(&self) -> bool { self.clients.is_empty() || self.clients.iter().any(|c| matches!(c.as_str(), "*" | "(everyone)" | "0.0.0.0/0" | "0.0.0.0/0.0.0.0" | "::/0")) }
}

async fn fetch_exports(addr: SocketAddr, vers: u32, wait: Duration) -> Option<Vec<Export>> {
    let mut c = Conn::open(addr, wait).await?;
    match call(&mut c, MOUNTD, vers, 5).await? { Reply::Data(d) => parse_exports(&d), Reply::Versions(..) => None }
}

fn parse_exports(d: &[u8]) -> Option<Vec<Export>> {
    let mut r = Rd::new(d);
    let string = |r: &mut Rd| {
        let n = r.be32()? as usize;
        let s = crate::ui::short(&text(r.take(n)?), 200);
        r.skip(n.next_multiple_of(4) - n)?;
        Some(s)
    };
    let mut out = Vec::new();
    while r.be32()? == 1 && out.len() < 1000 {
        let mut e = Export { dir: string(&mut r)?, clients: Vec::new() };
        while r.be32()? == 1 && e.clients.len() < 1000 { e.clients.push(string(&mut r)?); }
        out.push(e);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deep::wire::tests::torture;
    fn xdr(s: &str) -> Vec<u8> {
        let mut v = (s.len() as u32).to_be_bytes().to_vec();
        v.extend(s.as_bytes());
        v.resize(v.len().next_multiple_of(4), 0);
        v
    }
    #[test]
    fn export_lists() {
        let yes = 1u32.to_be_bytes().to_vec();
        let no = vec![0; 4];
        let b = [yes.clone(), xdr("/srv/data"), yes.clone(), xdr("10.0.0.0/8"), yes.clone(), xdr("web"), no.clone(), yes.clone(), xdr("/pub"), no.clone(), no].concat();
        let e = parse_exports(&b).unwrap();
        assert_eq!((e.len(), e[0].dir.as_str(), e[0].clients.len(), e[0].public(), e[1].public()), (2, "/srv/data", 2, false, true));
        torture(&b, |b| { parse_exports(b); });
    }
    #[test]
    fn program_lists() {
        let b: Vec<u8> = [1u32, NFS, 3, 6, 2049, 1, MOUNTD, 3, 17, 70_000, 0].iter().flat_map(|v| v.to_be_bytes()).collect();
        let p = parse_programs(&b);
        assert_eq!((p.len(), p[0].port), (1, 2049));
        torture(&b, |b| { parse_programs(b); });
        let r = [7u32, 1, 0, 0, 5, 0, 0, 2, 3, 4].map(u32::to_be_bytes).concat();
        assert!(matches!(reply(&r, 7), Some(Reply::Versions(3, 4))));
        torture(&r, |b| { reply(b, 7); });
    }
}

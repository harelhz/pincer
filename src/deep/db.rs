//! Databases and caches: who gets in without a login, and what they say.
use super::Job;
use super::wire::{Conn, MAX, Rd, text};
use crate::report::Severity;

// ---- MongoDB ----

/// The few BSON types a server reply needs. Nested documents keep their raw
/// bytes and are only read when asked for, so nothing recurses.
#[derive(Debug, Clone, PartialEq)]
enum Bson<'a> { Num(f64), Str(String), Doc(&'a [u8]), Other }

fn bson(b: &[u8]) -> Vec<(String, Bson<'_>)> {
    let mut r = Rd::new(b);
    let mut out = Vec::new();
    if r.skip(4).is_none() { return out; }
    while out.len() < 1000 {
        let mut one = || {
            let kind = r.u8()?;
            if kind == 0 { return None; }
            let name = text(r.cstr()?);
            let v = match kind {
                1 => Bson::Num(f64::from_bits(r.le64()?)),
                2 | 13 | 14 => { let n = r.le32()? as usize; Bson::Str(text(r.take(n)?).trim_end_matches('\0').into()) }
                3 | 4 => {
                    let n = r.clone().le32()? as usize;
                    Bson::Doc(r.take(n)?)
                }
                5 => { let n = r.le32()? as usize; r.skip(n.checked_add(1)?)?; Bson::Other }
                7 => { r.skip(12)?; Bson::Other }
                8 => Bson::Num(r.u8()?.into()),
                9 | 17 => { r.skip(8)?; Bson::Other }
                10 | 6 => Bson::Other,
                11 => { r.cstr()?; r.cstr()?; Bson::Other }
                16 => Bson::Num((r.le32()? as i32).into()),
                18 => Bson::Num(r.le64()? as i64 as f64),
                19 => { r.skip(16)?; Bson::Other }
                _ => return None,
            };
            Some((name, v))
        };
        match one() { Some(v) => out.push(v), None => break }
    }
    out
}

struct Doc<'a>(Vec<(String, Bson<'a>)>);
impl<'a> Doc<'a> {
    fn get(&self, k: &str) -> Option<&Bson<'a>> { self.0.iter().find(|(n, _)| n == k).map(|(_, v)| v) }
    fn num(&self, k: &str) -> f64 { if let Some(Bson::Num(n)) = self.get(k) { *n } else { 0.0 } }
    fn str(&self, k: &str) -> &str { if let Some(Bson::Str(s)) = self.get(k) { s } else { "" } }
    fn items(&self, k: &str) -> Vec<(String, Bson<'a>)> { if let Some(Bson::Doc(d)) = self.get(k) { bson(d) } else { Vec::new() } }
}

/// `{ command: 1, extra..: true, $db: "admin" }`
fn mongo_command(name: &str, flags: &[&str], db: bool) -> Vec<u8> {
    let mut b = vec![16];
    b.extend(name.as_bytes());
    b.extend([0, 1, 0, 0, 0]);
    for f in flags { b.push(8); b.extend(f.as_bytes()); b.extend([0, 1]); }
    if db { b.extend(b"\x02$db\0\x06\0\0\0admin\0"); }
    b.push(0);
    let mut out = (b.len() as u32 + 4).to_le_bytes().to_vec();
    out.extend(b);
    out
}

/// Run a read-only command and return the reply document.
async fn mongo(c: &mut Conn, name: &str, flags: &[&str], modern: bool) -> Option<Vec<u8>> {
    let id = fastrand::i32(1..);
    let (op, body) = if modern {
        (2013u32, [vec![0; 5], mongo_command(name, flags, true)].concat())
    } else {
        // OP_QUERY, all that servers before 3.6 know. Newer ones still take
        // the first "isMaster" in this form.
        let mut b = vec![0; 4];
        b.extend(b"admin.$cmd\0\0\0\0\0\xff\xff\xff\xff");
        b.extend(mongo_command(name, flags, false));
        (2004, b)
    };
    let mut m = (body.len() as u32 + 16).to_le_bytes().to_vec();
    m.extend(id.to_le_bytes());
    m.extend([0; 4]);
    m.extend(op.to_le_bytes());
    m.extend(body);
    c.send(&m).await?;
    let h = c.exact(16).await?;
    let mut r = Rd::new(&h);
    let len = (r.le32()? as usize).checked_sub(16).filter(|n| *n <= MAX)?;
    r.skip(4)?;
    let (to, op) = (r.le32()?, r.le32()?);
    let b = c.exact(len).await?;
    if to != id as u32 { return None; }
    // Skip what precedes the document: flags and section kind, or the OP_REPLY fields.
    Some(b.get(match op { 2013 => 5, 1 => 20, _ => return None }..)?.to_vec())
}

pub async fn mongodb(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.conn().await?;
    let hello = mongo(&mut c, "isMaster", &[], false).await?;
    let hello = Doc(bson(&hello));
    if hello.num("ok") != 1.0 { return None; }
    j.svc.name = "mongodb".into();
    let modern = hello.num("maxWireVersion") >= 6.0;
    if !hello.str("setName").is_empty() {
        j.fact("replica_set", hello.str("setName"));
        let hosts: Vec<String> = hello.items("hosts").into_iter().filter_map(|(_, v)| if let Bson::Str(s) = v { Some(s) } else { None }).collect();
        j.list("members", &hosts);
    }
    if hello.str("msg") == "isdbgrid" { j.fact("role", "sharding router (mongos)"); }
    if let Some(b) = mongo(&mut c, "buildInfo", &[], modern).await {
        j.product("MongoDB", Doc(bson(&b)).str("version"));
    }
    let list = mongo(&mut c, "listDatabases", &["nameOnly"], modern).await?;
    let list = Doc(bson(&list));
    if list.num("ok") != 1.0 {
        // 13 is "Unauthorized". Anything else says nothing about access.
        if list.num("code") == 13.0 || list.str("errmsg").contains("auth") { j.fact("auth", "required"); }
        return None;
    }
    let names: Vec<String> = list.items("databases").iter().filter_map(|(_, d)| if let Bson::Doc(d) = d { Some(Doc(bson(d)).str("name").to_string()) } else { None }).collect();
    j.fact("anonymous", "full access");
    j.list("databases", &names);
    j.add(Severity::High, "MongoDB accepts unauthenticated commands", format!("Databases readable without a login: {}", super::join(&names, 400)),
        "Enable authorization (security.authorization: enabled), create users, and bind to internal addresses only.");
    Some(())
}

// ---- Redis ----

/// Send a command and read one bulk, status or error reply.
async fn redis_command(c: &mut Conn, cmd: &str) -> Option<String> {
    c.send(format!("{cmd}\r\n").as_bytes()).await?;
    let l = c.line().await?;
    match l.strip_prefix('$') {
        Some(n) => { let n: usize = n.parse().ok()?; c.exact(n.checked_add(2)?).await.map(|b| text(&b)) }
        None => Some(l),
    }
}

const REDIS_FIX: &str = "Set requirepass or ACL users, keep protected-mode on, and bind to internal addresses only.";

pub async fn redis(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.conn().await?;
    let info = redis_command(&mut c, "INFO").await?;
    if info.starts_with("-NOAUTH") || info.contains("Authentication required") { j.svc.name = "redis".into(); j.fact("auth", "required"); return None; }
    if info.starts_with("-NOPERM") { j.svc.name = "redis".into(); j.fact("auth", "limited by access rules"); return None; }
    if info.starts_with("-ERR unknown command") {
        // INFO can be renamed, which hides the version but protects nothing.
        let r = redis_command(&mut c, "PING").await?;
        if r.starts_with("-NOAUTH") { j.svc.name = "redis".into(); j.fact("auth", "required"); }
        if r != "+PONG" { return None; }
        j.svc.name = "redis".into();
        j.svc.product = "Redis".into();
        j.fact("anonymous", "commands accepted");
        j.add(Severity::High, "Redis accepts unauthenticated commands", "INFO is disabled, but other commands work without a login, which usually means that all data can be read and changed.", REDIS_FIX);
        return Some(());
    }
    if info.starts_with("-DENIED") { j.svc.name = "redis".into(); j.fact("auth", "protected mode, only local clients"); return None; }
    let get = |k: &str| info.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(':')).unwrap_or("").trim();
    if get("redis_version").is_empty() { return None; }
    j.svc.name = "redis".into();
    match get("valkey_version") { "" => j.product("Redis", get("redis_version")), v => j.product("Valkey", v) }
    j.fact("os", get("os"));
    for (key, field) in [("mode", "redis_mode"), ("role", "role"), ("master", "master_host"), ("config_file", "config_file"), ("executable", "executable")] { j.fact(key, get(field)); }
    if get("redis_mode") == "sentinel" { return sentinel(j, &info); }
    let dbs: Vec<String> = info.lines().filter_map(|l| l.trim().split_once(':')).filter(|(k, _)| k.strip_prefix("db").is_some_and(|n| n.parse::<u16>().is_ok()))
        .map(|(k, v)| format!("{k} ({})", v.split(',').next().unwrap_or(""))).collect();
    j.fact("anonymous", "full access");
    j.list("databases", &dbs);
    j.add(Severity::High, "Redis accepts unauthenticated commands",
        format!("Anyone can read and change all data, and often write files as the Redis user. Stored: {}", if dbs.is_empty() { "nothing yet".into() } else { super::join(&dbs, 300) }), REDIS_FIX);
    Some(())
}

/// A sentinel stores no data. It watches the servers that do and tells clients
/// which of them to use, which is what an attacker would change.
fn sentinel(j: &mut Job<'_>, info: &str) -> Option<()> {
    // "master0:name=orders,status=ok,address=10.0.0.5:6379,slaves=2,sentinels=3"
    let masters: Vec<String> = info.lines().filter(|l| l.starts_with("master")).filter_map(|l| {
        let field = |k: &str| l.split([',', ':']).find_map(|f| f.strip_prefix(k));
        let (_, address) = l.split_once("address=")?;
        Some(format!("{} ({})", field("name=")?, address.split(',').next()?.trim()))
    }).collect();
    j.fact("anonymous", "full access");
    j.list("masters", &masters);
    j.add(Severity::High, "Redis Sentinel accepts unauthenticated commands",
        format!("Anyone can see where the Redis servers are, and can point clients to another one. Watched: {}", if masters.is_empty() { "nothing yet".into() } else { super::join(&masters, 300) }),
        "Set requirepass in sentinel.conf (Redis 6.2 or newer) and bind to internal addresses only.");
    Some(())
}

// ---- Memcached ----

pub async fn memcached(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.conn().await?;
    c.send(b"stats\r\n").await?;
    let mut stats = Vec::new();
    for _ in 0..500 {
        let l = c.line().await?;
        if l == "END" { break; }
        if l.contains("unauthenticated") { j.fact("auth", "required"); return None; }
        let mut w = l.splitn(3, ' ');
        if w.next() != Some("STAT") { return None; }
        stats.push((w.next()?.to_string(), w.next().unwrap_or("").to_string()));
    }
    let get = |k: &str| stats.iter().find(|(n, _)| n == k).map_or("", |(_, v)| v.as_str());
    if get("version").is_empty() { return None; }
    j.svc.name = "memcached".into();
    j.product("Memcached", get("version"));
    j.fact("anonymous", "full access");
    j.fact("items", get("curr_items"));
    j.fact("bytes", get("bytes"));
    if let Ok(s) = get("uptime").parse() { j.fact("uptime", super::wire::span(s)); }
    j.add(Severity::Medium, "Memcached is reachable",
        format!("It answers without a login{}. Cached sessions and tokens can be read and replaced.", match get("curr_items") { "" => String::new(), n => format!(" and holds {n} items") }),
        "Bind it to localhost or an internal network, block the port, and disable UDP (-U 0).");
    Some(())
}

// ---- MySQL and MariaDB ----

pub async fn mysql(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.conn().await?;
    let h = c.exact(4).await?;
    let mut r = Rd::new(&h);
    let len = usize::from(r.le16()?) | usize::from(r.u8()?) << 16;
    let g = parse_greeting(&c.exact(len).await?)?;
    j.svc.name = "mysql".into();
    let g = match g {
        Greeting::Hello(g) => g,
        // "Host x is not allowed to connect": the server is there but filters.
        Greeting::Refused(m) => { j.fact("refused", m); return None; }
    };
    let (product, version) = match g.version.split_once("-MariaDB") {
        Some((v, _)) => ("MariaDB", v.trim_start_matches("5.5.5-")),
        None => ("MySQL", g.version.as_str()),
    };
    j.product(product, version);
    j.fact("auth", &g.plugin);
    j.fact("tls", if g.tls { "supported" } else { "not supported" });
    if !g.tls {
        j.add(Severity::Low, &format!("{product} does not support encryption"), "Queries and results cross the network in clear text, and logins can be captured for offline guessing.",
            "Configure ssl_cert and ssl_key, then set require_secure_transport=ON.");
    }
    if g.plugin == "mysql_old_password" {
        j.add(Severity::Medium, &format!("{product} uses the pre-4.1 password hash"), "The old hash can be broken in seconds once a login is captured.", "Upgrade, set old_passwords=0 and reset every password.");
    }
    Some(())
}

struct Hello { version: String, tls: bool, plugin: String }
enum Greeting { Hello(Hello), Refused(String) }

fn parse_greeting(b: &[u8]) -> Option<Greeting> {
    let mut r = Rd::new(b);
    match r.u8()? {
        0xff => { r.skip(2)?; return Some(Greeting::Refused(text(r.rest()).trim_start_matches("#HY000").into())); }
        10 => {}
        _ => return None,
    }
    let version = text(r.cstr()?);
    r.skip(4 + 8 + 1)?;
    let low = r.le16()?;
    let mut g = Hello { version, tls: low & 0x800 != 0, plugin: String::new() };
    // Everything after the low capability bits is missing in ancient servers.
    let mut more = || {
        r.skip(3)?;
        let high = r.le16()?;
        let n = r.u8()?;
        r.skip(10)?;
        if low & 0x8000 != 0 { r.skip(usize::from(n.saturating_sub(8)).max(13))?; }
        if high & 8 != 0 { let p = r.rest(); return Some(text(p.split(|b| *b == 0).next()?)); }
        None
    };
    g.plugin = more().unwrap_or_else(|| if low & 0x8000 != 0 { "mysql_native_password" } else { "mysql_old_password" }.into());
    Some(Greeting::Hello(g))
}

// ---- PostgreSQL ----

const NO_TRUST: &str = "Replace \"trust\" with scram-sha-256 in pg_hba.conf and limit the allowed addresses.";

pub async fn postgres(j: &mut Job<'_>) -> Option<()> {
    let mut c = Conn::open(j.addr, j.cx.wait).await?;
    c.send(b"\0\0\0\x08\x04\xd2\x16\x2f").await?;
    let tls = match c.exact(1).await?.first()? { b'S' => true, b'N' => false, _ => return None };
    // The answer is that one byte. "SSH-2.0" also starts with an S.
    if c.pending() { return None; }
    if tls { c = j.upgrade(c).await?; }
    // Name the default administrator but send no password. The answer is the
    // login method, or a session if the server trusts everybody.
    let mut m = 196_608u32.to_be_bytes().to_vec();
    m.extend(b"user\0postgres\0database\0postgres\0application_name\0pincer\0\0");
    c.send(&[&(m.len() as u32 + 4).to_be_bytes()[..], &m].concat()).await?;
    let mut trusted = false;
    let mut admin = false;
    // Whether the server has no such user; it only says so after the login.
    let mut nobody = false;
    for i in 0..100 {
        let Some((kind, b)) = pg_message(&mut c).await else { break };
        if i == 0 {
            if !matches!(kind, b'R' | b'E' | b'v') { return None; }
            j.svc.name = "postgresql".into();
            j.svc.product = "PostgreSQL".into();
            j.fact("tls", if tls { "supported" } else { "not supported" });
            if !tls {
                j.add(Severity::Low, "PostgreSQL does not support encryption", "Queries and results cross the network in clear text.",
                    "Set ssl = on with a certificate, and use hostssl instead of host in pg_hba.conf.");
            }
        }
        match kind {
            b'R' => match Rd::new(&b).be32()? {
                0 => trusted = true,
                m => {
                    let sasl = || text(b.get(4..).unwrap_or_default()).split('\0').filter(|s| !s.is_empty()).map(str::to_ascii_lowercase).collect::<Vec<_>>().join(", ");
                    j.fact("auth", match m { 3 => "password in clear text".into(), 5 => "md5".into(), 7 | 9 => "gss/sspi".into(), 10 => sasl(), n => format!("method {n}") });
                    if m == 3 && !tls {
                        j.add(Severity::Medium, "PostgreSQL asks for passwords in clear text", "The server wants the bare password over an unencrypted connection.",
                            "Use scram-sha-256 in pg_hba.conf and turn on ssl.");
                    }
                    return None;
                }
            },
            b'S' => {
                let mut p = Rd::new(&b);
                let (k, v) = (text(p.cstr()?), text(p.cstr()?));
                if k == "server_version" { j.product("PostgreSQL", v.split(' ').next().unwrap_or("")); }
                admin |= k == "is_superuser" && v == "on";
            }
            b'E' => {
                let e = pg_field(&b, b'M');
                // Refused after a trusted login only means the database is missing.
                if !trusted { j.fact(if e.contains("pg_hba.conf") { "refused" } else { "message" }, &e); return None; }
                nobody = pg_field(&b, b'C') == "28000"; // the text may be translated
                break;
            }
            b'Z' => break,
            _ => {}
        }
    }
    let _ = c.send(b"X\0\0\0\x04").await;
    if !trusted { return None; }
    j.fact("auth", "trust");
    if nobody {
        j.add(Severity::High, "PostgreSQL accepts logins without a password", "It never asks for one, but it has no user \"postgres\". Whoever knows or guesses an existing user name gets in.", NO_TRUST);
        return None;
    }
    j.fact("anonymous", if admin { "login as superuser postgres" } else { "login as postgres" });
    j.add(if admin { Severity::Critical } else { Severity::High }, "PostgreSQL accepts logins without a password",
        if admin { "The superuser \"postgres\" gets in without a password, which includes running programs on the server." } else { "The user \"postgres\" gets in without a password." },
        NO_TRUST);
    Some(())
}

/// Type and content of the next message.
async fn pg_message(c: &mut Conn) -> Option<(u8, Vec<u8>)> {
    let h = c.exact(5).await?;
    let mut r = Rd::new(&h);
    let (kind, len) = (r.u8()?, r.be32()? as usize);
    Some((kind, c.exact(len.checked_sub(4)?).await?))
}

/// One field of an error response: M is the message, C its code.
fn pg_field(b: &[u8], kind: u8) -> String {
    b.split(|c| *c == 0).find_map(|f| f.strip_prefix(&[kind])).map(text).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deep::wire::tests::torture;
    #[test]
    fn bson_documents() {
        let mut inner = b"\x12\0\0\0\x02name\0\x03\0\0\0ab\0\0".to_vec();
        inner[0] = inner.len() as u8;
        let mut b = b"\0\0\0\0\x01ok\0\0\0\0\0\0\0\xf0\x3f\x03d\0".to_vec();
        b.extend(&inner);
        b.extend(b"\x10n\0\xff\xff\xff\xff\0");
        let d = Doc(bson(&b));
        assert_eq!((d.num("ok"), d.num("n"), d.items("d").len()), (1.0, -1.0, 1));
        let Some(Bson::Doc(x)) = d.get("d") else { panic!() };
        assert_eq!(Doc(bson(x)).str("name"), "ab");
        torture(&b, |b| { let d = Doc(bson(b)); d.items("d"); });
        let c = mongo_command("listDatabases", &["nameOnly"], true);
        assert_eq!(c.len(), c[0] as usize);
        assert_eq!(Doc(bson(&c)).str("$db"), "admin");
    }
    #[test]
    fn mysql_greetings() {
        let mut b = b"\x0a8.0.36-0ubuntu0.22.04.1\0\x08\0\0\0abcdefgh\0\xff\xff\xff\x02\0\xff\xdf\x15".to_vec();
        b.extend([0; 10]);
        b.extend(b"abcdefghijkl\0caching_sha2_password\0");
        let Some(Greeting::Hello(g)) = parse_greeting(&b) else { panic!() };
        assert_eq!((g.version.as_str(), g.tls, g.plugin.as_str()), ("8.0.36-0ubuntu0.22.04.1", true, "caching_sha2_password"));
        let Some(Greeting::Refused(m)) = parse_greeting(b"\xff\x6a\x04Host 'x' is not allowed") else { panic!() };
        assert_eq!(m, "Host 'x' is not allowed");
        torture(&b, |b| { parse_greeting(b); });
    }
}

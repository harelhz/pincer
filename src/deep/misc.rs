//! rsync, MQTT, VNC, X11, AMQP and ZooKeeper.
use super::Job;
use super::wire::{Conn, Rd, text};
use crate::report::Severity;

// ---- rsync ----

/// Greeting exchange, then the first request: a module name or "#list".
async fn rsync_open(j: &mut Job<'_>, request: &str) -> Option<Conn> {
    let mut c = j.conn().await?;
    if !c.line().await?.starts_with("@RSYNCD: ") { return None; }
    c.send(format!("@RSYNCD: 31.0\n{request}\n").as_bytes()).await?;
    Some(c)
}

/// Modules to select, each on a connection of its own.
const TRIED: usize = 20;

pub async fn rsync(j: &mut Job<'_>) -> Option<()> {
    let mut c = rsync_open(j, "#list").await?;
    j.svc.name = "rsync".into();
    let mut modules = Vec::new();
    for _ in 0..2000 {
        let Some(l) = c.line().await.filter(|_| modules.len() < 200) else { break };
        if l.starts_with("@RSYNCD: EXIT") || l.starts_with("@ERROR") { break; }
        // Names are padded to 15 characters and followed by a tab, which tells
        // them from the lines of the welcome message.
        if let Some((name, note)) = l.split_once('\t').filter(|(n, _)| n.len() >= 15) {
            let m = (name.trim().to_string(), note.trim().to_string());
            if !modules.contains(&m) { modules.push(m); }
        }
    }
    let mut open = Vec::new();
    let mut shown = Vec::new();
    let mut tried = 0;
    for (name, note) in &modules {
        // Selecting a module shows whether it wants a password. The
        // connection is dropped before any file is requested.
        let mut state = "";
        tried += 1;
        if tried <= TRIED && let Some(mut c) = rsync_open(j, name).await {
            for _ in 0..50 {
                let Some(l) = c.line().await else { break };
                if l.starts_with("@RSYNCD: AUTHREQD") { state = "password"; break; }
                if l.starts_with("@RSYNCD: OK") { state = "open"; open.push(name.clone()); break; }
                // A line of the welcome message that only looked like a module.
                if l.starts_with("@ERROR: Unknown module") { state = "unknown"; break; }
                if l.starts_with("@ERROR") { state = "denied"; break; }
            }
        }
        if state == "unknown" { continue; }
        let tags: Vec<&str> = [state, note].into_iter().filter(|s| !s.is_empty()).collect();
        shown.push(if tags.is_empty() { name.clone() } else { format!("{name} ({})", tags.join(", ")) });
    }
    j.list("modules", &shown);
    if tried > TRIED { j.fact("untested", format!("{} of {tried} modules", tried - TRIED)); }
    if open.is_empty() { return None; }
    j.fact("anonymous", "modules open without a password");
    j.add(Severity::Medium, "rsync modules are open without a password", format!("Anyone can list and copy files from: {}", super::join(&open, 400)),
        "Set 'auth users' and 'secrets file' for each module, and 'hosts allow' for the clients that need it.");
    Some(())
}

// ---- MQTT ----

fn mqtt_string(s: &str) -> Vec<u8> { [&(s.len() as u16).to_be_bytes()[..], s.as_bytes()].concat() }
/// Our packets are all short enough for a one-byte length.
fn mqtt_packet(kind: u8, body: &[u8]) -> Vec<u8> { [&[kind, body.len() as u8], body].concat() }

async fn mqtt_read(c: &mut Conn) -> Option<(u8, Vec<u8>)> {
    let kind = *c.exact(1).await?.first()?;
    let mut len = 0;
    for i in 0..4 {
        let b = usize::from(*c.exact(1).await?.first()?);
        len |= (b & 0x7f) << (7 * i);
        if b & 0x80 == 0 { return Some((kind, c.exact(len).await?)); }
    }
    None
}

pub async fn mqtt(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.conn().await?;
    let client = format!("pincer-{:06x}", fastrand::u32(..0x100_0000));
    // Version 3.1.1, clean session, 10 s keep-alive, no will, no login.
    c.send(&mqtt_packet(0x10, &[mqtt_string("MQTT"), vec![4, 2, 0, 10], mqtt_string(&client)].concat())).await?;
    let (0x20, ack) = mqtt_read(&mut c).await? else { return None };
    j.svc.name = if j.tls { "mqtts" } else { "mqtt" }.into();
    match ack.get(1)? {
        0 => {}
        4 | 5 => { j.fact("auth", "required"); return None; }
        n => { j.fact("refused", format!("code {n}")); return None; }
    }
    j.fact("anonymous", "connect allowed");
    // The broker's own status topic. Reading it needs a subscription, which
    // ends with this session.
    c.send(&mqtt_packet(0x82, &[vec![0, 1], mqtt_string("$SYS/broker/version"), vec![0]].concat())).await?;
    for _ in 0..5 {
        let Some((kind, b)) = mqtt_read(&mut c).await else { break };
        if kind & 0xf0 != 0x30 { continue; }
        let mut r = Rd::new(&b);
        let n = r.be16()?;
        r.skip(n.into())?;
        // "mosquitto version 2.0.18"
        let v = text(r.rest());
        let (product, version) = v.split_once(" version ").unwrap_or((&v, ""));
        j.product(product, version);
        break;
    }
    let _ = c.send(&[0xe0, 0]).await;
    j.add(Severity::Medium, "MQTT broker accepts anonymous clients", "Without a login anyone may be able to read sensor data and publish commands, depending on the topic rules.",
        "Set allow_anonymous false (Mosquitto), create users and restrict topics with an ACL.");
    Some(())
}

// ---- VNC ----

fn vnc_type(n: u32) -> String {
    match n {
        1 => "None", 2 => "VNC password", 5 | 6 | 13 | 129 | 130 | 133 => "RSA-AES", 16 => "Tight", 17 => "Ultra", 18 => "TLS", 19 => "VeNCrypt",
        20 => "SASL", 21 => "MD5", 22 => "xvp", 30 => "Apple DH", 33 | 35 | 36 => "Apple", 113 => "MSLogon", 256 => "Plain", 257 => "TLSNone", 258 => "TLSVnc",
        259 => "TLSPlain", 260 => "X509None", 261 => "X509Vnc", 262 => "X509Plain", 263 => "TLSSASL", 264 => "X509SASL", _ => return format!("type {n}"),
    }.into()
}

pub async fn vnc(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.conn().await?;
    let hello = text(&c.exact(12).await?);
    let (major, minor) = hello.strip_prefix("RFB ")?.trim().split_once('.')?;
    let version = (major.parse::<u32>().ok()?, minor.parse::<u32>().ok()?);
    j.svc.name = "vnc".into();
    if j.svc.version.is_empty() { j.svc.version = format!("{}.{}", version.0, version.1); }
    // Apple and RealVNC announce versions of their own; 3.8 suits them all.
    let old = version < (3, 7);
    c.send(match version { (3, 7) => b"RFB 003.007\n", _ if old => b"RFB 003.003\n", _ => b"RFB 003.008\n" }).await?;
    let mut types: Vec<u32> = Vec::new();
    let mut refused = false;
    if old {
        let t = Rd::new(&c.exact(4).await?).be32()?;
        if t == 0 { refused = true; } else { types.push(t); }
    } else {
        let n = *c.exact(1).await?.first()?;
        refused = n == 0;
        types.extend(c.exact(n.into()).await?.iter().map(|t| u32::from(*t)));
    }
    if refused {
        let n = Rd::new(&c.exact(4).await?).be32()?;
        j.fact("refused", text(&c.exact((n as usize).min(1000)).await?));
        return None;
    }
    // VeNCrypt wraps other types, and "TLSNone" still means no password.
    if types.contains(&19) {
        types.extend(vencrypt(&mut c).await.unwrap_or_default());
    }
    j.list("auth", &types.iter().map(|t| vnc_type(*t)).collect::<Vec<_>>());
    if types.iter().any(|t| matches!(t, 1 | 257 | 260)) {
        j.fact("anonymous", "no password needed");
        j.add(Severity::Critical, "VNC works without a password", "Anyone who connects sees and controls the desktop.",
            "Set a password or better user authentication, and reach VNC only through SSH or a VPN.");
    } else if types.iter().all(|t| matches!(t, 2 | 16)) {
        // TightVNC adds a type of its own that leads to the same password.
        j.add(Severity::Low, "VNC uses only the classic password login", "Passwords are cut to 8 characters, can be guessed offline from a captured login, and the session is not encrypted.",
            "Use TLS or RSA-AES security types, or reach VNC only through SSH or a VPN.");
    }
    Some(())
}

async fn vencrypt(c: &mut Conn) -> Option<Vec<u32>> {
    c.send(&[19]).await?;
    if c.exact(2).await? != [0, 2] { return None; }
    c.send(&[0, 2]).await?;
    let h = c.exact(2).await?;
    if *h.first()? != 0 { return None; }
    let list = c.exact(usize::from(*h.get(1)?) * 4).await?;
    let mut r = Rd::new(&list);
    Some(std::iter::from_fn(|| r.be32()).collect())
}

// ---- X11 ----

pub async fn x11(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.conn().await?;
    // Little-endian, protocol 11.0, no authorization data.
    c.send(&[b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0]).await?;
    let h = c.exact(8).await?;
    let mut r = Rd::new(&h);
    let (state, reason, major) = (r.u8()?, r.u8()?, r.le16()?);
    r.skip(2)?;
    let b = c.exact(usize::from(r.le16()?) * 4).await?;
    if major != 11 { return None; }
    j.svc.name = "x11".into();
    if state != 1 {
        // Error text such as "No protocol specified".
        let n = if state == 0 { usize::from(reason) } else { b.len() };
        j.fact("auth", "required");
        j.fact("message", text(b.get(..n.min(b.len()))?));
        return None;
    }
    let mut r = Rd::new(&b);
    let release = r.le32()?;
    r.skip(12)?;
    let n = r.le16()?;
    r.skip(14)?;
    let vendor = crate::ui::clean(&text(r.take(n.into())?));
    j.product(&vendor, &if vendor.contains("X.Org") { xorg_version(release) } else { release.to_string() });
    j.fact("anonymous", "display is open");
    j.add(Severity::Critical, "X11 display accepts any client", "Anyone who connects can record keystrokes, take screenshots and type into every window.",
        "Run 'xhost -', start X with -nolisten tcp and use SSH X forwarding.");
    Some(())
}

/// X.Org packs 1.20.13 as 12013000. Since version 21 the leading 1 is only
/// there for old clients and not part of the name.
fn xorg_version(n: u32) -> String {
    let v = [n / 10_000_000, n / 100_000 % 100, n / 1000 % 100, n % 1000].map(|n| n.to_string());
    v.get(usize::from(n >= 12_100_000)..).unwrap_or_default().join(".").trim_end_matches(".0").to_string()
}

// ---- AMQP ----

pub async fn amqp(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.conn().await?;
    c.send(b"AMQP\0\0\x09\x01").await?;
    let h = c.exact(8).await?;
    if h.starts_with(b"AMQP") {
        // The server answers with the version it wants and hangs up.
        j.svc.name = "amqp".into();
        // One byte for the layer (plain, TLS or SASL), then the version.
        j.fact("versions", h.get(5..)?.iter().map(u8::to_string).collect::<Vec<_>>().join("."));
        if h.get(4) == Some(&3) { j.fact("auth", "SASL"); }
        return None;
    }
    let mut r = Rd::new(&h);
    let (kind, _channel, len) = (r.u8()?, r.be16()?, r.be32()? as usize);
    if kind != 1 { return None; }
    // One byte of the frame has already been read; the end marker follows it.
    let mut b = h.get(7..)?.to_vec();
    b.extend(c.exact(len).await?);
    let s = parse_start(&b)?;
    j.svc.name = if j.tls { "amqps" } else { "amqp" }.into();
    let get = |k: &str| s.props.iter().find(|(n, _)| n == k).map_or("", |(_, v)| v.as_str());
    j.product(get("product"), get("version"));
    j.fact("platform", get("platform"));
    j.fact("cluster", get("cluster_name"));
    // RabbitMQ names clusters after their first node: rabbit@host.
    if let Some((_, host)) = get("cluster_name").split_once('@') { j.host(host); }
    j.list("auth", &s.mechanisms.split_whitespace().map(str::to_string).collect::<Vec<_>>());
    if !j.tls && s.mechanisms.split_whitespace().any(|m| m == "PLAIN" || m == "AMQPLAIN") {
        j.add(Severity::Low, "AMQP accepts passwords without encryption", "The broker offers a plain password login on an unencrypted port.",
            "Serve AMQP over TLS (port 5671) and close the plain listener.");
    }
    Some(())
}

#[derive(Debug)]
struct Start { props: Vec<(String, String)>, mechanisms: String }

/// Connection.Start: server properties, login mechanisms, locales.
fn parse_start(b: &[u8]) -> Option<Start> {
    let mut r = Rd::new(b);
    if (r.be16()?, r.be16()?) != (10, 10) { return None; }
    r.skip(2)?;
    let mut t = Rd::new(r.string()?);
    let mut props = Vec::new();
    while props.len() < 100 {
        let mut one = || {
            let n = t.u8()?;
            let name = text(t.take(n.into())?);
            let v = match t.u8()? {
                b'S' | b'x' => text(t.string()?),
                b'F' | b'A' => { t.string()?; String::new() }
                b't' => (t.u8()? != 0).to_string(),
                b'b' | b'B' => { t.skip(1)?; String::new() }
                b's' | b'u' => { t.skip(2)?; String::new() }
                b'I' | b'i' => t.be32()?.to_string(),
                b'f' => { t.skip(4)?; String::new() }
                b'D' => { t.skip(5)?; String::new() }
                b'l' | b'L' | b'd' | b'T' => { t.skip(8)?; String::new() }
                b'V' => String::new(),
                _ => return None,
            };
            Some((name, v))
        };
        match one() { Some(p) => props.push(p), None => break }
    }
    Some(Start { props, mechanisms: text(r.string()?) })
}

// ---- ZooKeeper ----

pub async fn zookeeper(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.conn().await?;
    c.send(b"srvr").await?;
    let s = text(&c.all(16_384).await);
    if s.contains("not in the whitelist") { j.svc.name = "zookeeper".into(); j.product("ZooKeeper", ""); return None; }
    // "Zookeeper version: 3.4.13-2d71af4dbe22557fda74f9a9b4309b15a7487f03, built on ..."
    let get = |k: &str| s.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix(": ")).unwrap_or("");
    let v = get("Zookeeper version");
    if v.is_empty() { return None; }
    j.svc.name = "zookeeper".into();
    j.product("ZooKeeper", v.split(['-', ',']).next().unwrap_or(""));
    j.fact("mode", get("Mode"));
    j.fact("nodes", get("Node count"));
    // More talkative, but switched off by default since 3.5.
    let mut c = j.conn().await?;
    c.send(b"envi").await?;
    let env = text(&c.all(16_384).await);
    let get = |k: &str| env.lines().find_map(|l| l.strip_prefix(k)?.strip_prefix('=')).unwrap_or("").to_string();
    j.host(&get("host.name"));
    j.fact("os", format!("{} {}", get("os.name"), get("os.version")).trim());
    j.fact("java", get("java.version"));
    if !env.contains("not in the whitelist") && !get("host.name").is_empty() {
        j.add(Severity::Low, "ZooKeeper reveals its environment", "The \"envi\" command shows host name, Java version, class path and user to anyone. ZooKeeper itself has no login unless ACLs are set.",
            "Limit 4lw.commands.whitelist to srvr, and allow only cluster members and clients to connect.");
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deep::wire::tests::torture;
    fn long(s: &[u8]) -> Vec<u8> { [&(s.len() as u32).to_be_bytes()[..], s].concat() }
    #[test]
    fn xorg_versions() {
        assert_eq!((xorg_version(12_013_000), xorg_version(12_101_004), xorg_version(12_601_000)), ("1.20.13".into(), "21.1.4".into(), "26.1".into()));
    }
    #[test]
    fn amqp_start() {
        let mut t = Vec::new();
        for (k, v) in [("product", "RabbitMQ"), ("version", "3.12.1"), ("cluster_name", "rabbit@mq01")] {
            t.push(k.len() as u8);
            t.extend(k.as_bytes());
            t.push(b'S');
            t.extend(long(v.as_bytes()));
        }
        t.extend(b"\x0ccapabilitiesF");
        t.extend(long(b"\x01at\x01"));
        let b = [vec![0, 10, 0, 10, 0, 9], long(&t), long(b"PLAIN AMQPLAIN"), long(b"en_US")].concat();
        let s = parse_start(&b).unwrap();
        assert_eq!((s.props.len(), s.props[2].1.as_str(), s.mechanisms.as_str()), (4, "rabbit@mq01", "PLAIN AMQPLAIN"));
        torture(&b, |b| { parse_start(b); });
    }
}

//! The line-based protocols: FTP, SMTP, IMAP and POP3.
use super::wire::{Conn, b64, text, unb64};
use super::{Job, ntlm};
use crate::report::Severity;

/// Send a command and collect the reply, which FTP and SMTP format alike:
/// "250-first", "250-more", "250 last". An empty command just reads.
async fn command(c: &mut Conn, cmd: &str) -> Option<(u16, Vec<String>)> {
    if !cmd.is_empty() { c.send(format!("{cmd}\r\n").as_bytes()).await?; }
    let mut lines = Vec::new();
    let mut code = 0;
    for _ in 0..200 {
        let l = c.line().await?;
        let n = l.get(..3).and_then(|n| n.parse().ok());
        if code == 0 { code = n?; }
        let last = n == Some(code) && l.as_bytes().get(3) != Some(&b'-');
        // Continuation lines need not repeat the code.
        lines.push(if n == Some(code) { l.get(4..).unwrap_or("").to_string() } else { l.trim().to_string() });
        if last { return Some((code, lines)); }
    }
    None
}

pub async fn ftp(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.greeted().await?;
    let (220, hello) = command(&mut c, "").await? else { return None };
    let mut secure = j.tls;
    // Unknown until the server has said yes or no.
    let mut tls = secure.then_some(true);
    let mut is_ftp = hello.iter().any(|l| l.to_ascii_uppercase().contains("FTP"));
    if let Some((211, features)) = command(&mut c, "FEAT").await {
        is_ftp = true;
        if !secure { tls = Some(features.iter().map(|f| f.to_ascii_uppercase()).any(|f| f.starts_with("AUTH") && f.contains("TLS"))); }
        let known = features.get(1..features.len().saturating_sub(1)).unwrap_or_default();
        j.list("features", &known.iter().map(|f| f.split(' ').next().unwrap_or("").to_string()).collect::<Vec<_>>());
    }
    if tls != Some(true) && let Some(mut t) = j.greeted().await && let Some((220, _)) = command(&mut t, "").await {
        // Some servers hide FEAT until login, so ask directly on a connection of its own.
        match command(&mut t, "AUTH TLS").await { Some((234, _)) => tls = Some(true), Some((500.., _)) => tls = Some(false), _ => {} }
    }
    let login = ftp_login(&mut c).await;
    // Mail servers say 220 as well, but they do not know USER.
    if !is_ftp && login.as_ref().is_none_or(|(code, _)| matches!(code, 500..=504)) { return None; }
    j.confirm(if secure { "ftps" } else { "ftp" });
    if !secure && let Some(yes) = tls { j.fact("starttls", if yes { "supported" } else { "not supported" }); }
    if tls == Some(false) {
        j.add(Severity::Low, "FTP does not support encryption", "User names, passwords and files cross the network in clear text.",
            "Enable FTPS (AUTH TLS) or switch to SFTP.");
    }
    let (mut code, reply) = login?;
    if code != 230 && tls == Some(true) && !secure && wants_tls(&reply) {
        // Refused for lack of encryption, which says nothing about the user.
        c = j.greeted().await?;
        command(&mut c, "").await?;
        if command(&mut c, "AUTH TLS").await?.0 != 234 { return None; }
        c = j.upgrade(c).await?;
        code = ftp_login(&mut c).await?.0;
        secure = true;
    }
    if code != 230 { return None; }
    j.fact("anonymous", "login allowed");
    if let Some((215, s)) = command(&mut c, "SYST").await { j.fact("system", s.join(" ")); }
    // The data connection is only encrypted if asked for.
    let private = secure && command(&mut c, "PBSZ 0").await.is_some() && matches!(command(&mut c, "PROT P").await, Some((200, _)));
    let list = listing(j, &mut c, private).await;
    let writable: Vec<String> = list.iter().filter(|l| world_writable(l)).map(|l| file_name(l)).collect();
    let names: Vec<String> = list.iter().map(|l| file_name(l)).filter(|n| !matches!(n.as_str(), "" | "." | "..")).collect();
    j.list("listing", &names);
    let mut detail = if names.is_empty() { "The top-level directory is empty or cannot be listed.".to_string() } else { format!("Top level: {}", super::join(&names, 300)) };
    if !writable.is_empty() { detail += &format!(". World-writable: {}", super::join(&writable, 150)); }
    j.add(Severity::Medium, "Anonymous FTP login is allowed", detail, "Disable anonymous access (anonymous_enable=NO in vsftpd) unless these files are meant to be public.");
    command(&mut c, "QUIT").await?;
    Some(())
}

async fn ftp_login(c: &mut Conn) -> Option<(u16, String)> {
    let mut r = command(c, "USER anonymous").await?;
    if r.0 == 331 { r = command(c, "PASS anonymous@example.com").await?; }
    Some((r.0, r.1.join(" ")))
}
/// "530 Anonymous sessions must use encryption.", "550 SSL/TLS required on the
/// control channel", "503 Use AUTH first."
fn wants_tls(reply: &str) -> bool {
    let s = reply.to_ascii_uppercase();
    ["TLS", "SSL", "ENCRYPT", "SECURE", "USE AUTH"].iter().any(|w| s.contains(w))
}

/// Top-level directory through a passive data connection.
async fn listing(j: &mut Job<'_>, c: &mut Conn, private: bool) -> Vec<String> {
    let port = match command(c, "EPSV").await {
        Some((229, l)) => epsv_port(&l.join(" ")),
        _ => match command(c, "PASV").await { Some((227, l)) => pasv_port(&l.join(" ")), _ => None },
    };
    let Some(port) = port else { return Vec::new() };
    // Connect back to the server itself. The address in a PASV reply may be
    // wrong behind NAT, and could point pincer at somebody else.
    let mut addr = j.addr;
    addr.set_port(port);
    let Some(mut data) = Conn::open(addr, j.cx.wait).await else { return Vec::new() };
    if !matches!(command(c, "LIST").await, Some((100..=199, _))) { return Vec::new(); }
    if private {
        let Some(t) = j.upgrade(data).await else { return Vec::new() };
        data = t;
    }
    let raw = text(&data.all(65_536).await);
    drop(data);
    let _ = command(c, "").await;
    raw.lines().map(str::to_string).filter(|l| !l.starts_with("total ")).take(500).collect()
}

/// "Entering Extended Passive Mode (|||40123|)"
fn epsv_port(s: &str) -> Option<u16> {
    let (_, s) = s.split_once('(')?;
    let mut p = s.split(s.chars().next()?);
    p.nth(3)?.parse().ok().filter(|p| *p > 0)
}
/// "Entering Passive Mode (127,0,0,1,156,187)"
fn pasv_port(s: &str) -> Option<u16> {
    let n: Vec<u16> = s.split(|c: char| !c.is_ascii_digit()).filter(|s| !s.is_empty()).filter_map(|s| s.parse().ok()).collect();
    let [.., hi @ 0..=255, lo @ 0..=255] = n[..] else { return None };
    if n.len() < 6 { return None; }
    Some(hi << 8 | lo).filter(|p| *p > 0)
}

/// Name in a Unix ("drwxr-xr-x 2 ftp ftp 4096 Jan 1 12:00 pub") or DOS
/// ("01-31-26 12:00PM <DIR> pub") style line. Names may contain spaces.
fn file_name(l: &str) -> String {
    let skip = if l.starts_with(|c: char| c.is_ascii_digit()) { 3 } else { 8 };
    let mut rest = l.trim();
    for _ in 0..skip {
        let Some((_, r)) = rest.split_once(char::is_whitespace) else { return l.trim().to_string() };
        rest = r.trim_start();
    }
    rest.split(" -> ").next().unwrap_or(rest).to_string()
}
fn world_writable(l: &str) -> bool { matches!(l.as_bytes(), [b'd' | b'-', _, _, _, _, _, _, _, b'w', ..]) }

pub async fn smtp(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.greeted().await?;
    if command(&mut c, "").await?.0 != 220 { return None; }
    // A reserved name (RFC 2606) that says nothing about the tester.
    const HELLO: &str = "EHLO pincer.invalid";
    let (250, caps) = command(&mut c, HELLO).await? else { return None };
    j.confirm(if j.tls { "smtps" } else { "smtp" });
    // The first line starts with the server's own name.
    let own = caps.first().and_then(|l| l.split(' ').next()).filter(|n| is_domain(n)).map(str::to_string);
    let mut caps = caps.get(1..).unwrap_or_default().to_vec();
    let starttls = has(&caps, "STARTTLS");
    let early = auth_methods(&caps);
    let names: Vec<String> = caps.iter().map(|c| c.split([' ', '=']).next().unwrap_or("").to_string()).filter(|c| !c.is_empty()).collect();
    j.list("capabilities", &names);
    if !j.tls {
        if !starttls {
            j.add(Severity::Low, "Mail server does not offer STARTTLS", "Mail and logins cross the network in clear text.", "Install a certificate and enable STARTTLS.");
        }
        if early.iter().any(|m| m == "PLAIN" || m == "LOGIN") { clear_text_login(j, "SMTP", "smtpd_tls_auth_only = yes in Postfix"); }
    }
    let mut auth = early;
    let mut c = Some(c);
    if starttls && !j.tls && let Some(mut t) = c.take() {
        // From here on the plain connection is of no use, whatever happens.
        let ready = matches!(command(&mut t, "STARTTLS").await, Some((220, _)));
        let t = if ready { j.upgrade(t).await } else { None };
        j.fact("starttls", if t.is_some() { "supported" } else { "offered, but TLS 1.2 or newer did not work" });
        if let Some(mut t) = t && let Some((250, after)) = command(&mut t, HELLO).await {
            caps = after;
            for m in auth_methods(&caps) { if !auth.contains(&m) { auth.push(m); } }
            c = Some(t);
        }
    } else if !j.tls {
        j.fact("starttls", "not supported");
    }
    j.list("auth", &auth);
    if let Some(mut c) = c {
        if auth_methods(&caps).iter().any(|m| m == "NTLM") {
            // Two-step form first, as Exchange expects it. The login is then dropped.
            if let Some((334, _)) = command(&mut c, "AUTH NTLM").await
                && let Some((334, l)) = command(&mut c, &b64(&ntlm::negotiate())).await
                && let Some(m) = l.first().and_then(|l| unb64(l)).and_then(|m| ntlm::challenge(&m))
            { j.ntlm(&m); }
            command(&mut c, "*").await;
        }
        command(&mut c, "QUIT").await;
    }
    // After NTLM, which knows the internal name and not just the public one.
    if let Some(n) = own { j.host(&n); }
    Some(())
}

/// A full host name, as opposed to a greeting such as "Hello" or "mail".
fn is_domain(s: &str) -> bool {
    s.contains('.') && s.len() <= 253 && !s.ends_with(".invalid") && s.rsplit('.').next().is_some_and(|t| t.bytes().any(|b| b.is_ascii_alphabetic()))
        && s.split('.').all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
}

fn has(caps: &[String], name: &str) -> bool { caps.iter().any(|c| c.split(' ').next().is_some_and(|w| w.eq_ignore_ascii_case(name))) }

/// "AUTH PLAIN LOGIN", or "AUTH=PLAIN LOGIN" as very old servers write it.
fn auth_methods(caps: &[String]) -> Vec<String> {
    let mut out: Vec<String> = caps.iter().map(|c| c.to_ascii_uppercase())
        .filter_map(|c| c.strip_prefix("AUTH").and_then(|c| c.strip_prefix([' ', '='])).map(str::to_string))
        .flat_map(|c| c.split_whitespace().map(str::to_string).collect::<Vec<_>>()).collect();
    out.sort();
    out.dedup();
    out
}

const DOVECOT: &str = "in Dovecot auth_allow_cleartext = no, before 2.4 disable_plaintext_auth = yes";

fn clear_text_login(j: &mut Job<'_>, proto: &str, how: &str) {
    j.add(Severity::Low, &format!("{proto} accepts passwords without encryption"),
        "The server offers a plain password login before TLS, so clients can leak credentials to anyone on the path.",
        &format!("Only allow logins after TLS ({how})."));
}

/// An NTLM login up to the server's challenge, then called off. IMAP and POP3
/// both go on with "+ <base64>".
async fn ntlm_facts(j: &mut Job<'_>, c: &mut Conn, start: &str) -> Option<()> {
    c.send(format!("{start}\r\n").as_bytes()).await?;
    if !c.line().await?.starts_with('+') { return None; }
    c.send(format!("{}\r\n", b64(&ntlm::negotiate())).as_bytes()).await?;
    let m = unb64(c.line().await?.strip_prefix('+')?)?;
    j.ntlm(&ntlm::challenge(&m)?);
    c.send(b"*\r\n").await?;
    c.line().await.map(drop)
}

pub async fn imap(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.greeted().await?;
    if !c.line().await?.starts_with("* ") { return None; }
    c.send(b"a1 CAPABILITY\r\n").await?;
    let mut caps = Vec::new();
    for _ in 0..50 {
        let Some(l) = c.line().await else { break };
        if l.starts_with("a1 ") { break; }
        if let Some(l) = l.strip_prefix("* CAPABILITY ") { caps = l.split_whitespace().map(str::to_ascii_uppercase).collect(); }
    }
    if caps.is_empty() { return None; }
    j.confirm(if j.tls { "imaps" } else { "imap" });
    j.list("capabilities", &caps);
    let mut auth: Vec<String> = caps.iter().filter_map(|c| c.strip_prefix("AUTH=")).map(str::to_string).collect();
    let login = !has(&caps, "LOGINDISABLED");
    if login { auth.push("LOGIN".into()); }
    j.list("auth", &auth);
    if !j.tls {
        j.fact("starttls", if has(&caps, "STARTTLS") { "supported" } else { "not supported" });
        if login || auth.iter().any(|a| a == "PLAIN") { clear_text_login(j, "IMAP", DOVECOT); }
    }
    if auth.iter().any(|a| a == "NTLM") { ntlm_facts(j, &mut c, "a2 AUTHENTICATE NTLM").await; }
    let _ = c.send(b"a3 LOGOUT\r\n").await;
    Some(())
}

pub async fn pop3(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.greeted().await?;
    let hello = c.line().await?;
    if !hello.starts_with("+OK") { return None; }
    c.send(b"CAPA\r\n").await?;
    let mut caps = Vec::new();
    if c.line().await?.starts_with("+OK") {
        for _ in 0..100 {
            let l = c.line().await?;
            if l == "." { break; }
            caps.push(l);
        }
    }
    j.confirm(if j.tls { "pop3s" } else { "pop3" });
    // Without CAPA nothing is known about the login, so claim nothing.
    if caps.is_empty() { return None; }
    j.list("capabilities", &caps);
    let mut auth: Vec<String> = caps.iter().filter_map(|c| c.strip_prefix("SASL ")).flat_map(str::split_whitespace).map(str::to_string).collect();
    if has(&caps, "USER") { auth.push("USER".into()); }
    if hello.contains('<') && hello.contains('@') { auth.push("APOP".into()); }
    j.list("auth", &auth);
    if !j.tls {
        j.fact("starttls", if has(&caps, "STLS") { "supported" } else { "not supported" });
        if auth.iter().any(|a| matches!(a.as_str(), "USER" | "PLAIN" | "LOGIN")) { clear_text_login(j, "POP3", DOVECOT); }
    }
    if auth.iter().any(|a| a == "NTLM") { ntlm_facts(j, &mut c, "AUTH NTLM").await; }
    let _ = c.send(b"QUIT\r\n").await;
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn passive_ports() {
        assert_eq!(epsv_port("Entering Extended Passive Mode (|||40123|)"), Some(40123));
        assert_eq!(pasv_port("Entering Passive Mode (127,0,0,1,156,187)."), Some(40123));
        for bad in ["", "(", "()", "(|||", "(|||99999|)", "é(é"] { assert_eq!(epsv_port(bad), None, "{bad}"); }
        for bad in ["", "(1,2)", "(1,2,3,4,999,1)", "(127,0,0,1,0,0)"] { assert_eq!(pasv_port(bad), None, "{bad}"); }
    }
    #[test]
    fn listings() {
        assert_eq!(file_name("drwxr-xr-x    2 0        0            4096 Mar 01 10:00 my files"), "my files");
        assert_eq!(file_name("lrwxrwxrwx 1 0 0 4 Mar 01 2024 a -> b"), "a");
        assert_eq!(file_name("01-31-26  12:00PM       <DIR>          in etpub"), "in etpub");
        assert_eq!(file_name("odd"), "odd");
        assert!(world_writable("drwxrwxrwx 2 ftp ftp") && !world_writable("drwxr-xr-x") && !world_writable("d"));
    }
    #[test]
    fn smtp_auth_lines() {
        let caps = ["AUTH PLAIN LOGIN", "AUTH=LOGIN PLAIN", "AUTHX", "SIZE 1"].map(String::from);
        assert_eq!(auth_methods(&caps), ["LOGIN", "PLAIN"]);
        assert!(has(&caps, "size") && !has(&caps, "STARTTLS"));
        for (name, yes) in [("mx1.corp.local", true), ("Hello", false), ("pincer.invalid", false), ("127.0.0.1", false), ("a..b", false), ("[::1].x", false)] {
            assert_eq!(is_domain(name), yes, "{name}");
        }
    }
}

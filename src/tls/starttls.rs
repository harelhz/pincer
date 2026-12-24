//! Asking a plain-text service to switch to TLS.
use super::wire::Fields;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Starttls { Smtp, Imap, Pop3, Ftp, Postgres, Mysql, Ldap }

type Step<T> = Result<T, String>;

/// Longest answer accepted from a server before TLS starts.
const MAX_REPLY: usize = 16 * 1024;
const POSTGRES_SSL: &[u8] = b"\x00\x00\x00\x08\x04\xd2\x16\x2f";
/// Extended request 1.3.6.1.4.1.1466.20037.
const LDAP_START: &[u8] = b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037";
const MYSQL_SSL: usize = 0x0800;

impl Starttls {
    /// The protocol to use on a well-known port, or `None` where TLS starts at once.
    pub fn for_port(port: u16) -> Option<Self> {
        Some(match port {
            25 | 587 | 2525 => Self::Smtp,
            143 => Self::Imap,
            110 => Self::Pop3,
            21 | 2121 => Self::Ftp,
            5432 => Self::Postgres,
            3306 => Self::Mysql,
            389 | 3268 => Self::Ldap,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Smtp => "SMTP", Self::Imap => "IMAP", Self::Pop3 => "POP3", Self::Ftp => "FTP",
            Self::Postgres => "PostgreSQL", Self::Mysql => "MySQL", Self::Ldap => "LDAP",
        }
    }

    /// Talk until the server is ready for a ClientHello. The caller sets the time limit.
    pub async fn upgrade(self, s: &mut TcpStream) -> Step<()> {
        match self {
            Self::Smtp => {
                expect(&reply(s, numbered).await?, "220")?;
                let hello = ask(s, "EHLO pincer.invalid\r\n", numbered).await?;
                if !hello.to_ascii_uppercase().contains("STARTTLS") { return Err(self.missing()); }
                expect(&ask(s, "STARTTLS\r\n", numbered).await?, "220")
            }
            Self::Ftp => {
                expect(&reply(s, numbered).await?, "220")?;
                expect(&ask(s, "AUTH TLS\r\n", numbered).await?, "234")
            }
            Self::Pop3 => {
                expect(&reply(s, line).await?, "+OK")?;
                expect(&ask(s, "STLS\r\n", line).await?, "+OK")
            }
            Self::Imap => {
                expect(&reply(s, line).await?, "* OK")?;
                // Untagged lines may come before the tagged answer.
                let text = ask(s, "p1 STARTTLS\r\n", |t| tagged(t).is_some()).await?;
                expect(tagged(&text).unwrap_or(&text), "p1 OK")
            }
            Self::Postgres => {
                send(s, POSTGRES_SSL).await?;
                match s.read_u8().await {
                    Ok(b'S') => Ok(()),
                    Ok(b'N') => Err(self.missing()),
                    Ok(_) => Err("this is not a PostgreSQL server".into()),
                    Err(e) => Err(e.to_string()),
                }
            }
            Self::Mysql => mysql(s).await,
            Self::Ldap => {
                send(s, LDAP_START).await?;
                let msg = collect(s, |b| b.first().is_some_and(|t| *t != 0x30) || ber(&mut Fields(b)).is_some()).await?;
                match ldap_result(&msg) {
                    Some(0) => Ok(()),
                    Some(code) => Err(format!("the server refused StartTLS (LDAP result {code})")),
                    None => Err("this is not an LDAP server".into()),
                }
            }
        }
    }

    fn missing(self) -> String { format!("the {} server does not offer TLS", self.name()) }
}

async fn send(s: &mut TcpStream, data: &[u8]) -> Step<()> { s.write_all(data).await.map_err(|e| e.to_string()) }

/// Read until `done` likes what has arrived.
async fn collect(s: &mut TcpStream, done: impl Fn(&[u8]) -> bool) -> Step<Vec<u8>> {
    let mut all = Vec::new();
    let mut buf = [0; 2048];
    while !done(&all) {
        if all.len() > MAX_REPLY { return Err("the answer before TLS is too long".into()); }
        match s.read(&mut buf).await {
            Ok(0) => return Err("the server closed the connection before TLS started".into()),
            Ok(n) => all.extend(buf.iter().take(n)),
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(all)
}

async fn reply(s: &mut TcpStream, done: impl Fn(&str) -> bool) -> Step<String> {
    let b = collect(s, |b| b.ends_with(b"\n") && done(&String::from_utf8_lossy(b))).await?;
    Ok(String::from_utf8_lossy(&b).into_owned())
}

async fn ask(s: &mut TcpStream, cmd: &str, done: impl Fn(&str) -> bool) -> Step<String> {
    send(s, cmd.as_bytes()).await?;
    reply(s, done).await
}

fn line(_: &str) -> bool { true }

/// The last line of an SMTP or FTP answer repeats the number of the first, without a dash after it.
/// Lines in between may hold any text.
fn numbered(text: &str) -> bool {
    let code = text.get(..3).filter(|c| c.bytes().all(|b| b.is_ascii_digit()));
    code.zip(text.lines().last()).is_some_and(|(c, l)| l.strip_prefix(c).is_some_and(|rest| !rest.starts_with('-')))
}

fn tagged(text: &str) -> Option<&str> { text.lines().find(|l| l.starts_with("p1 ")) }

fn expect(text: &str, start: &str) -> Step<()> {
    let head = text.get(..start.len()).unwrap_or(text);
    if head.eq_ignore_ascii_case(start) { return Ok(()); }
    Err(format!("unexpected answer before TLS: {}", crate::ui::short(text, 80)))
}

/// Read the server's greeting and answer with an SSLRequest. MySQL counts broken handshakes, so
/// a server with a low max_connect_errors may refuse this address for a while after an audit.
async fn mysql(s: &mut TcpStream) -> Step<()> {
    let size = |b: &[u8]| b.get(..3).map(|n| n.iter().rev().fold(0, |n, b| (n << 8) | usize::from(*b)));
    let msg = collect(s, |b| size(b).is_some_and(|n| b.len() >= n + 4)).await?;
    match mysql_flags(msg.get(4..).unwrap_or_default()) {
        Ok(flags) if flags & MYSQL_SSL == 0 => return Err(Starttls::Mysql.missing()),
        Ok(_) => {}
        Err(e) => return Err(e),
    }
    // Long password, 4.1 protocol, SSL, secure connection, plugin auth; 16 MiB packets; utf8.
    let mut p = vec![32, 0, 0, 1];
    p.extend(0x0008_8A01_u32.to_le_bytes());
    p.extend(0x0100_0000_u32.to_le_bytes());
    p.push(33);
    p.resize(36, 0);
    send(s, &p).await
}

/// The lower capability flags in a MySQL greeting.
fn mysql_flags(greeting: &[u8]) -> Step<usize> {
    let mut f = Fields(greeting);
    let bad = || "this is not a MySQL server".to_string();
    match f.num(1) {
        Some(10) => {}
        Some(255) => return Err(format!("MySQL refused the connection: {}", crate::ui::short(&String::from_utf8_lossy(greeting.get(3..).unwrap_or_default()), 120))),
        _ => return Err(bad()),
    }
    let version = f.0.iter().position(|b| *b == 0).ok_or_else(bad)?;
    // Version with its zero, connection id, first part of the challenge, filler.
    f.take(version + 1 + 4 + 8 + 1).ok_or_else(bad)?;
    f.take(2).map(|b| usize::from(b[0]) | (usize::from(b[1]) << 8)).ok_or_else(bad)
}

/// One BER element: its tag and content.
fn ber<'a>(f: &mut Fields<'a>) -> Option<(usize, &'a [u8])> {
    let tag = f.num(1)?;
    let len = match f.num(1)? {
        n @ 0..=127 => n,
        n @ 129..=132 => f.num(n - 128)?,
        _ => return None,
    };
    Some((tag, f.take(len)?))
}

/// Result code of an LDAP extended response.
fn ldap_result(msg: &[u8]) -> Option<usize> {
    let mut seq = Fields(ber(&mut Fields(msg)).filter(|e| e.0 == 0x30)?.1);
    ber(&mut seq)?; // message id
    let response = ber(&mut seq).filter(|e| e.0 == 0x78)?.1;
    let code = ber(&mut Fields(response)).filter(|e| e.0 == 0x0A)?.1;
    Fields(code).num(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ldap_answers() {
        assert_eq!(ldap_result(b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00"), Some(0));
        // Active Directory uses long lengths.
        assert_eq!(ldap_result(b"\x30\x84\x00\x00\x00\x10\x02\x01\x01\x78\x84\x00\x00\x00\x07\x0a\x01\x34\x04\x00\x04\x00"), Some(0x34));
        assert_eq!(ldap_result(b"HTTP/1.1 400 Bad Request\r\n"), None);
        assert!(ber(&mut Fields(b"\x30\x84\xff\xff\xff\xff\x00")).is_none());
        assert_eq!(usize::from(LDAP_START[1]) + 2, LDAP_START.len());
    }

    #[test]
    fn mysql_greetings() {
        let greeting = |flags: [u8; 2]| [b"\x0a8.0.36\0\x01\0\0\0ABCDEFGH\0".as_slice(), &flags, b"\x21\x02\x00"].concat();
        assert_eq!(mysql_flags(&greeting([0xff, 0xff])).unwrap() & MYSQL_SSL, MYSQL_SSL);
        assert_eq!(mysql_flags(&greeting([0xff, 0xf7])).unwrap() & MYSQL_SSL, 0);
        assert!(mysql_flags(b"\xff\x6a\x04Host '10.0.0.1' is not allowed").unwrap_err().contains("not allowed"));
        for cut in 0..20 { assert!(mysql_flags(&greeting([0; 2])[..cut]).is_err()); }
    }

    #[test]
    fn answers_end_where_they_should() {
        assert!(!numbered("250-mx\r\n250-SIZE 1\r\n") && numbered("250-mx\r\n250 STARTTLS\r\n") && numbered("220 hi\r\n") && numbered("220\r\n"));
        assert!(!numbered("220-Hi\r\n2 users online\r\n") && !numbered("220-Hi\r\n221 of them\r\n") && !numbered("HTTP/1.1 400\r\n") && !numbered(""));
        assert!(expect("220 ready", "220").is_ok() && expect("p1 ok go", "p1 OK").is_ok() && expect("5é", "220").is_err());
        assert_eq!(tagged("* CAPABILITY\r\np1 OK go\r\n"), Some("p1 OK go"));
    }
}

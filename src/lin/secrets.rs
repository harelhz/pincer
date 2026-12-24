//! Credentials in files: which files are worth opening, and what to say about them.
use super::access::{read_bytes, readable};
use super::{Ctx, Lead, Section, When, files};
use crate::report::Severity::{self, *};
use crate::win::mask;
use std::collections::HashSet;
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

mod patterns;
use patterns::{Hit, Text, find};

pub fn masked(v: &str, show: bool) -> String { mask(v, show) }

/// A secret in a command line, where `$x` is a variable.
pub fn in_command(text: &str) -> Option<(String, String)> { find(text, Text::Shell).map(|h| (h.key, h.value)) }
/// A secret in one line of a config file.
pub fn in_config(text: &str) -> Option<(String, String)> { find(text, Text::Config).map(|h| (h.key, h.value)) }

/// Blank out secrets in text that is shown for context.
pub fn hide(text: &str, show: bool) -> String {
    let mut t = text.to_string();
    if show { return t; }
    for _ in 0..8 {
        let Some((_, v)) = in_command(&t) else { break };
        t = t.replace(&v, &mask(&v, false));
    }
    t
}

/// What a directory means for the search. Worked out once per directory.
#[derive(Clone, Copy, Debug)]
pub struct Zone { skip: bool, configs: bool, loot: bool, mail: bool, home: bool, near: bool }

/// Trees full of examples, translations and packages.
const NOISE: &[&str] = &["/node_modules/", "/site-packages/", "/dist-packages/", "/.cache/", "/.cargo/", "/.rustup/", "/usr/share/", "/usr/lib/", "/usr/lib64/", "/usr/lib32/", "/usr/src/", "/usr/include/", "/share/doc/", "/share/man/", "/.git/objects/", "/go/pkg/", "/var/lib/docker/",
    "/var/lib/containers/", "/var/lib/flatpak/", "/var/lib/snapd/", "/etc/ssl/certs/", "/etc/ca-certificates/", "/.local/share/Trash/", "/var/lib/dpkg/", "/var/lib/pacman/", "/var/lib/apt/", "/var/lib/rpm/", "/locale/", "/locales/", "/i18n/", "/lang/", "/langs/",
    "/languages/", "/translations/", "/gems/", "/vendor/bundle/", "/nix/store/"];
/// Applications that keep their real configuration in there.
const APPS: &[&str] = &["/usr/share/tomcat", "/usr/share/wordpress/", "/usr/share/phpmyadmin/", "/usr/share/nginx/", "/usr/share/webapps/"];

/// `dir` ends with a slash.
pub fn zone(dir: &str) -> Zone {
    let starts = |list: &[&str]| list.iter().any(|p| dir.starts_with(p));
    let deep = dir.matches('/').count();
    Zone {
        skip: NOISE.iter().any(|n| dir.contains(n)) && !starts(APPS),
        configs: !starts(&["/usr/", "/var/", "/run/"]) || starts(&["/usr/local/", "/usr/share/", "/var/www/", "/var/backups/", "/var/lib/", "/var/mail/", "/var/spool/", "/var/opt/"]),
        // Besides the usual places also top-level directories such as /backup, but not what is below them.
        loot: starts(&["/home/", "/opt/", "/srv/", "/root/", "/var/www/", "/var/backups/", "/var/opt/"]) || (deep <= 2 && !starts(&["/tmp/", "/etc/", "/usr/", "/var/", "/run/", "/boot/"])),
        mail: starts(&["/var/mail/", "/var/spool/mail/"]),
        home: dir.starts_with("/home/"),
        near: deep <= 4,
    }
}

/// Files whose name tells what they hold: (name, text that must be in there, title, severity, what to do with it).
fn named(name: &str, dir: &str) -> Option<(&'static str, &'static str, Severity, &'static str)> {
    let kind = match name {
        ".git-credentials" => ("://", "Git credentials", High, "It holds user names and passwords in clear text."),
        ".netrc" | "_netrc" => ("password", "netrc credentials", High, "It holds user names and passwords in clear text."),
        ".pgpass" => (":", "PostgreSQL passwords", High, "It holds passwords in clear text; psql uses it by itself."),
        ".my.cnf" => ("pass", "MySQL client password", High, "It holds a database password in clear text."),
        ".vault-token" => ("", "Vault token", High, "It gives access to the secrets in HashiCorp Vault."),
        "credentials" if dir.ends_with("/.aws/") => ("aws_secret_access_key", "AWS credentials", High, "Use them with the aws command; start with: aws sts get-caller-identity."),
        "credentials.db" | "application_default_credentials.json" => ("", "Google Cloud credentials", High, "They give access to the cloud account of the owner."),
        "kubeconfig" | "admin.conf" | "config" if name != "config" || dir.ends_with("/.kube/") => ("apiVersion", "Kubernetes config", High, "Use it with kubectl --kubeconfig; start with: auth can-i --list."),
        "config.json" if dir.ends_with("/.docker/") => ("\"auth\"", "Docker registry logins", High, "The logins are only base64 encoded."),
        ".htpasswd" => (":", "Web password hashes", Medium, "Crack them with john or hashcat and try the passwords for other accounts."),
        "krb5.keytab" => ("", "Kerberos keytab", High, "Its keys work like the password of the account: kinit -k -t."),
        _ if name.ends_with(".kdbx") || name.ends_with(".kdb") => ("", "KeePass database", Medium, "Crack its master password with keepass2john, or look for a key file."),
        _ if name.ends_with(".psafe3") => ("", "Password Safe database", Medium, "Crack its master password with hashcat."),
        _ => return None,
    };
    Some(kind)
}

/// Configuration of a web application, where the database password is usually the way on.
fn is_app_config(name: &str) -> bool {
    matches!(name, "wp-config.php" | "configuration.php" | "settings.php" | "config.php" | "config.inc.php" | "database.php" | "db.php" | "tomcat-users.xml" | "local.xml" | "parameters.yml" | "database.yml" | "settings.py" | "web.config" | "appsettings.json") || name.starts_with(".env")
}

fn wanted(name: &str) -> bool {
    let ext = name.rsplit_once('.').map_or("", |x| x.1);
    matches!(ext, "secrets" | "env" | "conf" | "cnf" | "cfg" | "config" | "ini" | "php" | "yml" | "yaml" | "json" | "xml" | "properties" | "bak" | "old" | "sql" | "toml" | "sh" | "bash" | "txt" | "py" | "inc" | "js" | "ts" | "rb" | "pl" | "java" | "cs" | "go"
        | "jsp" | "asp" | "aspx" | "md" | "key" | "pem" | "ppk" | "ldif" | "tfvars" | "tfstate" | "nmconnection" | "orig" | "save" | "swp" | "dist" | "local" | "ovpn" | "cred" | "creds" | "secret" | "passwd" | "service" | "rdp" | "vnc" | "eml")
        || matches!(name, "fstab" | "creds" | "credentials" | "password" | "passwords" | "pass" | "secrets" | "secret" | "config" | "auth" | "Dockerfile" | "Jenkinsfile" | "hosts.equiv" | ".s3cfg" | ".npmrc" | ".pypirc" | ".wgetrc" | ".curlrc" | "chap-secrets" | "pap-secrets" | "sasl_passwd" | "passwd.client" | "inventory" | "hosts")
        || name.starts_with(".env") || name.ends_with("_key") || name.starts_with("id_") || name.starts_with("shadow") || name.ends_with('~')
}

const TRY: &str = "Try it with su and ssh: passwords are often reused.";
const PROTECT: &str = "Change the secret and make the file readable only for the account that needs it (chmod 600 or 640).";

/// Look into one file. `dir` ends with a slash.
pub fn look(cx: &Ctx, zone: Zone, dir: &str, name: &str, p: &Path, m: &Metadata, out: &Section) {
    // The hashes of the system are reported by `files`.
    if zone.skip || m.len() == 0 || files::HASHES.iter().any(|h| p == Path::new(h)) { return; }
    let me = &cx.me;
    // Our own home holds our own keys: worth a line, but no lead. The files of a service account in the web root are.
    let own = m.uid() == me.uid && zone.home;
    let owner = format!("Owner {}, mode {:o}", me.owner(m.uid()), m.mode() & 0o777);
    let path = p.to_string_lossy();
    let push = |sev: Severity, title: &str, detail: String, fix: &str| out.push(Lead::new(if own { sev.min(Low) } else { sev }, "credentials", title, detail, &path).fix(fix).when(When::Maybe));

    if let Some((needle, title, sev, how)) = named(name, dir) {
        if readable(p) && (needle.is_empty() || read_bytes(p, 256 * 1024).is_some_and(|b| String::from_utf8_lossy(&b).contains(needle))) { push(sev, title, format!("{owner}. {how}"), PROTECT); }
        return;
    }
    let ext = name.rsplit_once('.').map_or("", |x| x.1);
    if zone.mail {
        if !own && name != me.name && readable(p) { push(High, "Readable mailbox", format!("{owner}, {} KB. Mails of administrators often hold passwords.", m.len().div_ceil(1024)), "Only the owner should be able to read a mailbox (chmod 600)."); }
        return;
    }
    // Debian keeps copies of its package lists in /var/backups; they hold nothing.
    let stock = dir == "/var/backups/" && ["dpkg.", "apt.", "alternatives."].iter().any(|x| name.starts_with(x));
    let loot = matches!(ext, "tar" | "tgz" | "gz" | "bz2" | "xz" | "zst" | "zip" | "7z" | "rar" | "db" | "sqlite" | "sqlite3" | "db3" | "pcap" | "pcapng" | "p12" | "pfx" | "jks" | "keystore" | "vmdk" | "dump");
    if loot {
        if zone.loot && !own && !stock && readable(p) { push(Medium, "Readable archive or database", format!("{owner}, {} KB. Backups and databases often hold passwords, hashes and keys: copy it and look inside.", m.len().div_ceil(1024)), "Keep backups and databases where only their service and root can read them."); }
        return;
    }
    let history = name.ends_with("_history");
    // Notes and scripts often have no ending. Large files without one are programs and data.
    let bare = !name.contains('.') && m.len() < 64 * 1024 && (zone.loot || dir.starts_with("/usr/local/") || dir.starts_with("/etc/cron."));
    // Everybody knows the own files best, so only the ones near the top of the home are worth the time.
    let mine = own && !name.starts_with("id_") && !zone.near;
    if !history && !name.starts_with(".env") && (!zone.configs || mine || !(bare || wanted(name))) { return; }
    // The interesting part of a huge dump is as likely at the start as anywhere.
    let Some(b) = read_bytes(p, 512 * 1024) else { return };
    if b.iter().take(4096).any(|c| *c == 0) { return; }
    let text = String::from_utf8_lossy(&b);
    if let Some(locked) = private_key(&text) {
        // The key that Debian generates for examples.
        if name.contains("snakeoil") { return; }
        let what = if locked { "It has a passphrase: crack it with ssh2john or openssl." } else { "It has no passphrase: use it with ssh -i for its owner and for root, or for the TLS service it belongs to." };
        return push(if locked { Medium } else { High }, "Private key", format!("{owner}. {what}"), "Replace the key and make the new one readable only for its owner (chmod 600).");
    }

    let kind = Text::of(name, &text);
    // One finding with the first few values, so that a placeholder near the top cannot hide the real one.
    // Values in comments are weaker leads: many are examples from the package.
    let (mut seen, mut live, mut notes) = (HashSet::new(), Vec::new(), Vec::new());
    if patterns::hint(&text) {
        for (i, l) in text.lines().enumerate().filter(|(_, l)| l.len() < 256 * 1024) {
            let t = l.trim_start();
            let comment = t.starts_with(['#', ';']) || t.starts_with("//") || t.starts_with("<!--") || (t.starts_with('*') && kind == Text::Code);
            let mut rest = if comment { t.trim_start_matches(['#', ';', '/', ' ', '*']) } else { t };
            // A minified file has everything on one line.
            for _ in 0..8 {
                let Some(Hit { key, value, end }) = find(rest, kind) else { break };
                rest = rest.get(end..).unwrap_or("");
                if (comment && !value.bytes().any(|b| b.is_ascii_digit())) || !seen.insert(value.clone()) { continue; }
                if comment { &mut notes } else { &mut live }.push(format!("line {}: {key} = {}", i + 1, mask(&value, cx.show)));
            }
            if live.len() > 200 { break; }
        }
    }
    if live.is_empty() { live.extend(logins(name, &text).into_iter().map(|(line, user, v)| format!("line {line}: login {user} = {}", mask(v, cx.show)))); }
    let (hits, sev, title) = if live.is_empty() { (notes, Low, "Possible secret in a comment") } else {
        // In a history the password is often the one of somebody else, also in our own.
        let strong = !own && (history || is_app_config(name));
        (live, if strong { High } else { Medium }, if history { "Secret in a command history" } else { "Possible secret" })
    };
    if hits.is_empty() { return; }
    let more = if hits.len() > 4 { format!("; {} more", hits.len() - 4) } else { String::new() };
    let list = hits.iter().take(4).cloned().collect::<Vec<_>>().join("; ") + &more;
    let detail = if sev >= Medium && !own { format!("{list}. {TRY}") } else { list };
    if history && own { out.push(Lead::new(Medium, "credentials", title, format!("{detail}. {TRY}"), &path).fix("Delete the line from the history and change the password.").when(When::Maybe)); } else { push(sev, title, detail, PROTECT); }
}

/// Is there a private key, and does it need a passphrase?
fn private_key(text: &str) -> Option<bool> {
    if text.starts_with("PuTTY-User-Key-File") { return Some(!text.contains("Encryption: none")); }
    let at = text.find("PRIVATE KEY-----")?;
    // Code that only looks for this marker has no key behind it.
    let begin = text[..at].rfind("-----BEGIN ")?;
    if at - begin > 40 || !text[at..].contains("-----END ") { return None; }
    // The new format names its cipher in the first bytes: "openssh-key-v1", then "none".
    let body: String = text[at..].lines().skip(1).take(2).collect();
    let sealed = body.starts_with("b3BlbnNzaC1rZXktdjEA") && !body.starts_with("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU");
    Some(sealed || text[begin..].contains("ENCRYPTED"))
}

/// Files that have nothing but logins, without a word that says so: (line, user, password).
fn logins<'a>(name: &str, text: &'a str) -> Vec<(usize, &'a str, &'a str)> {
    let word = |s: &str, min: usize| (min..=64).contains(&s.len()) && !s.contains(|c: char| c.is_whitespace() || "=:<>{}".contains(c));
    let odd = |s: &str| !s.bytes().all(|b| b.is_ascii_lowercase()) && !s.starts_with(['/', '$', '-']);
    let lines = || text.lines().enumerate().map(|(i, l)| (i + 1, l.trim())).filter(|(_, l)| !l.is_empty() && !l.starts_with(['#', ';']) && !(l.starts_with('[') && l.ends_with(']'))).take(1000);
    let low = name.to_lowercase();
    let from: fn(&'a str) -> Option<(&'a str, &'a str)> = match name {
        // client server secret addresses
        "chap-secrets" | "pap-secrets" => |l| { let mut w = l.split_whitespace(); Some((w.next()?, w.nth(1)?.trim_matches('"'))) },
        // [server]:port user:password
        "sasl_passwd" => |l| l.split_whitespace().nth(1)?.split_once(':'),
        // server:user:password
        "passwd.client" => |l| l.split_once(':')?.1.split_once(':'),
        _ if ["auth", "login", "cred", "pass", "secret", "user"].iter().any(|k| low.contains(k)) && (!name.contains('.') || [".txt", ".lst", ".list", ".bak", ".old"].iter().any(|e| low.ends_with(e))) => |l| l.split_once(':'),
        _ => |_| None,
    };
    let pairs: Vec<_> = lines().filter_map(|(i, l)| from(l).map(|(u, p)| (i, u, p.trim()))).filter(|(_, u, p)| word(u, 2) && word(p, 6) && odd(p)).collect();
    if !pairs.is_empty() || text.len() > 200 || !["auth", "login", "cred", "pass", "secret"].iter().any(|k| low.contains(k)) { return pairs; }
    // `auth-user-pass` of OpenVPN: a user name, then a password, and nothing else.
    let all: Vec<_> = lines().collect();
    match all.as_slice() { [(_, user), (i, pass)] if word(user, 2) && word(pass, 6) => vec![(*i, user, pass)], _ => vec![] }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hides_every_secret() {
        for (t, want) in [
            ("mysqldump -u root --password=Sup3rS3cretPw app", "mysqldump -u root --password=Sup**** app"),
            ("mysql -u root -pSup3rS3cretPw; curl -u bob:An0therOne99 http://x", "mysql -u root -pSup****; curl -u bob:An0**** http://x"),
            ("/opt/run.sh --all $PASSWORD", "/opt/run.sh --all $PASSWORD"),
        ] { assert_eq!(hide(t, false), want); assert_eq!(hide(t, true), t); }
    }

    #[test]
    fn keys() {
        let pem = |head: &str, body: &str| format!("-----BEGIN {head}PRIVATE KEY-----\n{body}\n-----END {head}PRIVATE KEY-----\n");
        assert_eq!(private_key(&pem("RSA ", "abc")), Some(false));
        assert_eq!(private_key(&pem("RSA ", "Proc-Type: 4,ENCRYPTED\nabc")), Some(true));
        assert_eq!(private_key(&pem("ENCRYPTED ", "abc")), Some(true));
        assert_eq!(private_key(&pem("OPENSSH ", "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ")), Some(false));
        assert_eq!(private_key(&pem("OPENSSH ", "b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHI")), Some(true));
        assert_eq!(private_key("PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\n"), Some(false));
        for no in ["if '-----BEGIN RSA PRIVATE KEY-----' in s:", "PRIVATE KEY-----", ""] { assert_eq!(private_key(no), None, "{no}"); }
    }

    #[test]
    fn login_files() {
        for (n, t, want) in [("auth.txt", "vpnuser\nV9nAuthFile\n", (2, "vpnuser", "V9nAuthFile")), ("creds.txt", "bob:C0lonPair9\n", (1, "bob", "C0lonPair9")), ("chap-secrets", "# Secrets\nbob * \"PppCh4pSec\" *\n", (2, "bob", "PppCh4pSec")),
            ("sasl_passwd", "[smtp.x.org]:587 bob@x.org:P0stfixSasl\n", (1, "bob@x.org", "P0stfixSasl")), ("passwd.client", "mail.x.org:bob:Ex1mClient\n", (1, "bob", "Ex1mClient")), ("users", "al:Us3rs0nly\n", (1, "al", "Us3rs0nly"))] { assert_eq!(logins(n, t), [want], "{n}"); }
        for (n, t) in [("notes.txt", "vpnuser\nV9nAuthFile\n"), ("auth.txt", "one\n"), ("pass.txt", "a b\nc d e f g\n"), ("auth.conf", "[auth]\nmethod=x\n"), ("passwd", "root:x:0:0:root:/root:/bin/sh\n"), ("users.txt", "http://x.org\nname:value\nhome:/home/bob\n"), ("chap-secrets", "# client server secret\n"), ("sasl_passwd", ""), ("readme.txt", "bob:C0lonPair9\n"), ("Makefile", "all:Pr0gram\n"), ("user-makefile", "all:$(PROGRAM)\n")] { assert_eq!(logins(n, t), [], "{n}"); }
    }

    #[test]
    fn zones() {
        for (d, configs, loot) in [("/home/al/", true, true), ("/backup/", true, true), ("/", true, true), ("/etc/x/", true, false), ("/var/log/", false, false), ("/var/lib/app/", true, false), ("/usr/local/etc/", true, false), ("/usr/bin/", false, false), ("/tmp/", true, false)] {
            let z = zone(d);
            assert_eq!((z.skip, z.configs, z.loot), (false, configs, loot), "{d}");
        }
        assert!(zone("/usr/share/doc/").skip && zone("/opt/x/node_modules/y/").skip && !zone("/usr/share/tomcat9/etc/").skip && !zone("/opt/repo/.git/").skip);
    }
}

//! Stored credentials: Credential Manager, the registry and files. A file is
//! only reported when it really holds a secret, and secrets are masked.
use super::{Cx, READ_DATA, Token, parse, stop, sys};
use super::parse::{Row, base64, elements, unescape};
use super::sys::par;
use crate::report::{Finding, Severity::{self, *}};
use regex::{Regex, RegexSet};
use std::collections::BTreeSet;
use std::sync::LazyLock;

const ROTATE: &str = "Change the password, and delete this copy.";

pub(super) fn check(cx: &Cx) -> Vec<Finding> {
    let mut out = manager(&cx.sys.run("cmdkey", &["/list"]).unwrap_or_default(), &cx.token);
    out.extend(registry(cx));
    out.extend(hives(cx));
    out.extend(answer_files(cx));
    out.extend(policy_files(cx));
    out.extend(server_files(cx));
    out.extend(homes(cx));
    out
}

/// Credential Manager. The labels are translated, the target types are not.
fn manager(text: &str, me: &Token) -> Vec<Finding> {
    // Every PC with a Microsoft account has these, and they open nothing.
    let usual = ["virtualapp/didlogical", "sso_pop_", "windowslive:", "xblgrts", "xbl|", "microsoftoffice", "onedrive cached credential", "msteams_", "teamsiv/", "teamskey/"];
    let (mut runas, mut other) = (BTreeSet::new(), BTreeSet::new());
    for l in text.lines() {
        if let Some((_, who)) = l.split_once("Domain:interactive=") {
            if who.trim().to_lowercase() != me.name { runas.insert(who.trim().to_string()); }
        } else if let Some((kind, target)) = l.split_once(":target=").or_else(|| l.split_once(":batch=")) {
            let kind = kind.split_whitespace().last().unwrap_or("");
            let low = format!("{kind}:{target}").to_lowercase();
            if !usual.iter().any(|u| low.contains(u)) { other.insert(format!("{} ({kind})", target.trim())); }
        }
    }
    let mut out: Vec<_> = runas.into_iter().take(20).map(|who| Finding::new(High, "credentials", "Saved credentials for another account", format!("Programs can be started as {who} without knowing the password: runas /savecred /user:\"{who}\" cmd"), &who)
        .fix(format!("Delete the entry: cmdkey \"/delete:Domain:interactive={who}\""))).collect();
    if !other.is_empty() { out.push(Finding::new(Info, "credentials", "Entries in Credential Manager", other.into_iter().take(30).collect::<Vec<_>>().join(", "), "")); }
    out
}

/// Programs that keep passwords in the registry: key, names of the values, what it is.
const STORES: &[(&str, &[&str], &str, &str)] = &[
    (r"HKCU\Software\SimonTatham\PuTTY\Sessions", &["ProxyPassword"], "PuTTY proxy password", "It is stored in clear text."),
    (r"HKLM\SOFTWARE\RealVNC", &["Password"], "RealVNC password", VNC), (r"HKLM\SOFTWARE\WOW6432Node\RealVNC", &["Password"], "RealVNC password", VNC), (r"HKCU\Software\RealVNC", &["Password"], "RealVNC password", VNC),
    (r"HKLM\SOFTWARE\TightVNC\Server", TIGHT, "TightVNC password", VNC), (r"HKLM\SOFTWARE\WOW6432Node\TightVNC\Server", TIGHT, "TightVNC password", VNC), (r"HKCU\Software\TightVNC\Server", TIGHT, "TightVNC password", VNC),
    (r"HKLM\SOFTWARE\TigerVNC", &["Password"], "TigerVNC password", VNC), (r"HKCU\Software\TigerVNC", &["Password"], "TigerVNC password", VNC),
    (r"HKLM\SOFTWARE\ORL\WinVNC3", &["Password"], "WinVNC password", VNC), (r"HKCU\Software\ORL\WinVNC3", &["Password"], "WinVNC password", VNC),
    (r"HKLM\SOFTWARE\TeamViewer", TEAM, "TeamViewer password", "Older versions encrypt it with a key that is the same everywhere and public (CVE-2019-18988)."),
    (r"HKLM\SOFTWARE\WOW6432Node\TeamViewer", TEAM, "TeamViewer password", "Older versions encrypt it with a key that is the same everywhere and public (CVE-2019-18988)."),
];
const TIGHT: &[&str] = &["Password", "PasswordViewOnly", "ControlPassword"];
const TEAM: &[&str] = &["SecurityPasswordAES", "OptionsPasswordAES", "ProxyPasswordAES", "ServerPasswordAES"];
const VNC: &str = "VNC only scrambles it with a fixed, public key, so it can be turned back into the password.";

fn registry(cx: &Cx) -> Vec<Finding> {
    let mut out = Vec::new();
    for ((_, names, title, how), rows) in par(STORES, |s| cx.tree(s.0, None).unwrap_or_default()) {
        for r in rows.iter().filter(|r| !r.data.trim().is_empty() && names.iter().any(|n| n.eq_ignore_ascii_case(&r.name))) {
            out.push(Finding::new(High, "credentials", title, format!("{}: {}. {how}", r.name, cx.mask(r.data.trim())), &r.key).fix(ROTATE));
        }
    }
    let scp = r"HKCU\Software\Martin Prikryl\WinSCP 2";
    let rows = cx.tree(scp, None).unwrap_or_default();
    let master = rows.iter().any(|r| r.name == "UseMasterPassword" && parse::number(&r.data) == Some(1));
    let sessions: Vec<&Row> = rows.iter().filter(|r| r.name == "Password" && !r.data.trim().is_empty() && r.key.contains(r"\Sessions\")).collect();
    if let Some(first) = sessions.first() {
        let names = sessions.iter().filter_map(|r| r.key.rsplit('\\').next()).take(10).collect::<Vec<_>>().join(", ");
        out.push(if master { Finding::new(Info, "credentials", "WinSCP sessions with a master password", format!("Saved for {names}, but not readable without the master password."), &first.key) } else {
            Finding::new(High, "credentials", "WinSCP passwords", format!("Saved for {names}. WinSCP only scrambles them, so they can be turned back into the passwords."), &first.key).fix("Set a master password in WinSCP (Preferences, Security), or use SSH keys.")
        });
    }
    // Here the name of the value is the secret, and its data the access: 1 is none, 2 only notifies, 4 reads, 8 also writes.
    for r in cx.key(r"HKLM\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities").rows() {
        let access = parse::number(&r.data).unwrap_or(4);
        if access < 4 { continue; }
        let write = access >= 8;
        out.push(Finding::new(if write { High } else { Medium }, "credentials", "SNMP community", format!("{} may {} this machine over the network, and the same name is often used on other devices.", cx.mask(&r.name), if write { "read and change settings of" } else { "read users, processes and software of" }), &r.key)
            .fix("Remove the SNMP service, or use a random community name with a list of permitted managers."));
    }
    let agent = cx.sys.run("reg", &["query", r"HKCU\Software\OpenSSH\Agent\Keys"]).unwrap_or_default();
    let keys = parse::reg_keys(&agent).iter().filter(|k| k.to_lowercase().contains(r"\keys\")).count();
    if keys > 0 { out.push(Finding::new(Medium, "credentials", "SSH keys in the agent", format!("{keys} private keys are loaded in the OpenSSH agent. Any program of this user can log on to other machines with them, and can recover the keys themselves."), r"HKCU\Software\OpenSSH\Agent\Keys").fix("Remove keys that are not in use with ssh-add -d, or all of them with ssh-add -D. Keys in hardware cannot be copied.")); }
    out
}

/// The local password database and old copies of it.
fn hives(cx: &Cx) -> Vec<Finding> {
    let root = &cx.env.root;
    let mut out = Vec::new();
    // The live hive is locked, so opening it always fails. Its access list tells, and only a shadow copy can be read.
    let hive = format!(r"{root}\System32\config\SAM");
    if let Some(w) = cx.can(&hive, READ_DATA) {
        let tail = root.get(3..).unwrap_or("Windows");
        let copy = (1..=64).map(|i| format!(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy{i}\{tail}\System32\config\SAM")).find(|p| cx.sys.read(p, 1).is_some());
        let (sev, how) = match &copy {
            Some(p) => (Critical, format!("A shadow copy can be read right now: {p}.")),
            None => (High, "The file itself is locked, and no shadow copy was found to read it from. The next restore point or update makes one.".to_string()),
        };
        out.push(Finding::new(sev, "credentials", "SAM hive readable by users (CVE-2021-36934)", format!("The hives hold the password hashes of all local accounts, which is enough to log on as Administrator. {how} Granted by {w}"), hive)
            .fix(format!("Install the updates of August 2021 or later, then run icacls {root}\\system32\\config\\*.* /inheritance:e and delete all shadow copies.")));
    }
    for p in [r"repair\SAM", r"repair\SYSTEM", r"System32\config\RegBack\SAM", r"System32\config\RegBack\SYSTEM"].map(|p| format!(r"{root}\{p}")) {
        // Since Windows 10 1803 these copies exist, but are empty.
        if cx.sys.read(&p, 1).is_some_and(|b| !b.is_empty()) && cx.exposed(&p) {
            out.push(Finding::new(Critical, "credentials", "Readable copy of a password hive", "SAM and SYSTEM together give the password hashes of all local accounts, which is enough to log on as Administrator.", p).fix("Delete the copy and change the local passwords."));
        }
    }
    out
}

static ANSWER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<(?:\w+:)?(AdministratorPassword|DomainAdminPassword|Password)(?:\s(?:[^>]*[^>/])?)?>(.*?)</(?:\w+:)?(?:AdministratorPassword|DomainAdminPassword|Password)\s*>").unwrap());

/// Passwords in an answer file of Windows Setup: line, element and value.
fn answers(text: &str) -> Vec<(usize, String, String)> {
    ANSWER.captures_iter(text).filter_map(|c| {
        let (name, body) = (&c[1], &c[2]);
        let value = elements(body, "Value").first().map_or(body, |v| v).trim();
        let value = match value.strip_prefix("<![CDATA[").and_then(|v| v.strip_suffix("]]>")) {
            Some(v) => v.to_string(),
            None if value.contains('<') => return None,
            None => unescape(value),
        };
        // Setup overwrites passwords once they are used.
        if value.is_empty() || value.contains("SENSITIVE*DATA") { return None; }
        let hidden = elements(body, "PlainText").first().is_some_and(|p| p.trim().eq_ignore_ascii_case("false"));
        // The hidden form is the password with the name of the element behind it, in Base64.
        let plain = base64(&value).filter(|_| hidden).map(|b| String::from_utf16_lossy(&b.as_chunks().0.iter().map(|c| u16::from_le_bytes(*c)).collect::<Vec<_>>()))
            .map(|p| p.strip_suffix(name).map(String::from).unwrap_or(p)).unwrap_or(value);
        let line = text.get(..c.get(0)?.start())?.matches('\n').count() + 1;
        (!plain.is_empty()).then(|| (line, name.to_string(), plain))
    }).take(10).collect()
}

fn answer_files(cx: &Cx) -> Vec<Finding> {
    let (root, drive) = (&cx.env.root, cx.env.get("SystemDrive"));
    let mut files = BTreeSet::new();
    for dir in [drive.to_string(), format!(r"{root}\Panther"), format!(r"{root}\Panther\Unattend"), format!(r"{root}\System32\Sysprep"), format!(r"{root}\System32\Sysprep\Panther")] {
        for name in ["unattend.xml", "autounattend.xml", "unattended.xml", "sysprep.xml", "unattend.xml.vmimport"] { files.insert(format!(r"{dir}\{name}")); }
    }
    // Setup remembers where the answer file came from.
    if let Some(p) = cx.key(r"HKLM\SYSTEM\Setup").get("UnattendFile").map(|p| cx.env.command(p)).filter(|p| parse::absolute(p)) { files.insert(p); }
    let mut seen = BTreeSet::new();
    files.iter().filter(|p| seen.insert(p.to_lowercase()) && !stop::requested()).filter_map(|p| {
        let found = answers(&cx.text(p)?);
        if found.is_empty() || !cx.exposed(p) { return None; }
        let list = found.iter().map(|(n, k, v)| format!("line {n}: {k} = {}", cx.mask(v))).collect::<Vec<_>>().join(", ");
        Some(Finding::new(High, "credentials", "Password in an unattended install file", format!("{list}. It is usually that of a local administrator, and the same on every machine installed this way."), p).fix("Delete the file, change the password, and use Windows LAPS for local administrators."))
    }).collect()
}

static CPASSWORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)\bcpassword\s*=\s*"([^"]+)""#).unwrap());
static POLICY_USER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)\b(?:userName|accountName|runAs)\s*=\s*"([^"]+)""#).unwrap());

/// Copies of group policies with passwords, which every computer of the domain keeps.
fn policy_files(cx: &Cx) -> Vec<Finding> {
    cx.walk(&format!(r"{}\Microsoft\Group Policy\History", cx.env.get("ProgramData")), 8).iter().filter(|p| p.to_lowercase().ends_with(".xml") && !stop::requested()).filter_map(|p| {
        let text = cx.text(p)?;
        CPASSWORD.captures(&text)?;
        let users: BTreeSet<_> = POLICY_USER.captures_iter(&text).map(|c| unescape(&c[1])).collect();
        Some(Finding::new(High, "credentials", "Password in a group policy preference", format!("The cpassword of {} is encrypted with a key that Microsoft published (MS14-025), so it can be decrypted at once.", if users.is_empty() { "an account".into() } else { users.into_iter().take(5).collect::<Vec<_>>().join(", ") }), p)
            .fix("Delete the preference from the group policy, not just the cached file, and change the password."))
    }).take(20).collect()
}

static CONNECTION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?i)\b(?:password|pwd)\s*=\s*(?:"([^"]+)"|'([^']+)'|&quot;(.+?)&quot;|([^;"'\s<>&]+))"#).unwrap());
static MACHINE_KEY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?is)<machineKey\b[^>]*\bvalidationKey\s*=\s*"[0-9a-f]{40,}""#).unwrap());

/// The first password in a configuration file, with its line.
fn config_secret(text: &str) -> Option<(usize, String)> {
    text.lines().enumerate().filter(|(_, l)| l.len() < 4000).find_map(|(i, l)| {
        CONNECTION.captures_iter(l).find_map(|c| c.iter().skip(1).flatten().next().map(|m| m.as_str().trim().to_string()))
            .filter(|v| !v.is_empty() && !v.starts_with(['[', '$', '{', '%', '*'])).map(|v| (i + 1, v))
    })
}

/// Web servers and management agents.
fn server_files(cx: &Cx) -> Vec<Finding> {
    let (root, data) = (&cx.env.root, cx.env.get("ProgramData"));
    let mut files = vec![
        format!(r"{root}\System32\inetsrv\config\applicationHost.config"), format!(r"{root}\Microsoft.NET\Framework64\v4.0.30319\Config\web.config"), format!(r"{root}\Microsoft.NET\Framework\v4.0.30319\Config\web.config"),
    ];
    files.extend(cx.walk(&format!(r"{}\inetpub\wwwroot", cx.env.get("SystemDrive")), 4).into_iter().filter(|p| {
        let n = p.rsplit('\\').next().unwrap_or("").to_lowercase();
        n == "web.config" || (n.starts_with("appsettings") && n.ends_with(".json"))
    }).take(200));
    let mut out = Vec::new();
    for p in &files {
        if stop::requested() { break; }
        let Some(text) = cx.text(p).filter(|_| cx.exposed(p)) else { continue };
        let secret = if p.to_lowercase().ends_with(".json") { json_connection(&text) } else { config_secret(&text) };
        if let Some((line, v)) = secret {
            out.push(Finding::new(High, "credentials", "Password in a web server configuration", format!("line {line}: {}. Accounts of applications often have rights on the database or on other servers.", cx.mask(&v)), p).fix("Use a managed service account with integrated security, or encrypt the section with aspnet_regiis -pe. Change the password."));
        }
        if MACHINE_KEY.is_match(&text) {
            out.push(Finding::new(Medium, "credentials", "Fixed ASP.NET machine key", "With this key anybody can sign a ViewState of his own, which the site unpacks and runs as code of the application pool.", p).fix("Create a new key, and let only administrators and the application pool read the file."));
        }
    }
    for dir in [format!(r"{data}\McAfee\Common Framework"), format!(r"{data}\McAfee\Agent\DB")] {
        let p = format!(r"{dir}\SiteList.xml");
        // An empty password, which every site without a login has, is encrypted as well and always starts like this.
        if cx.text(&p).is_some_and(|t| elements(&t, "Password").iter().map(|v| v.trim()).any(|v| !v.is_empty() && !v.starts_with("f2mwBTzPQd"))) && cx.exposed(&p) {
            out.push(Finding::new(High, "credentials", "Password in the McAfee site list", "It opens the update share and is encrypted with a key that is public.", p).fix("Use an account that can only read this share, and change its password."));
        }
    }
    out
}

/// `"ConnectionStrings": { "Default": "Server=...;Password=..." }`
fn json_connection(text: &str) -> Option<(usize, String)> {
    config_secret(text).or_else(|| text.lines().enumerate().filter(|(_, l)| l.len() < 4000).find_map(|(i, l)| {
        let (k, v) = l.split_once(':')?;
        let v = v.trim().trim_end_matches(',').trim().strip_prefix('"')?.strip_suffix('"')?;
        (k.to_lowercase().trim().trim_matches('"').ends_with("password") && v.len() > 3 && !v.starts_with(['$', '{', '%', '<', '*'])).then(|| (i + 1, v.to_string()))
    }))
}

/// Files in a user profile: path, title, severity, and a text that must be in it, if any.
const PROFILE: &[(&str, &str, Severity, &str)] = &[
    (r".aws\credentials", "AWS access keys", High, "aws_secret_access_key"),
    (r".azure\accessTokens.json", "Azure tokens", High, "\"accessToken\":"),
    (r".azure\msal_token_cache.bin", "Azure token cache", Medium, ""),
    // The database is there without a login too.
    (r"AppData\Roaming\gcloud\credentials.db", "Google Cloud credentials", High, "\"refresh_token\":"), (r"AppData\Roaming\gcloud\credentials.db", "Google Cloud credentials", High, "\"private_key\":"),
    (r"AppData\Roaming\gcloud\application_default_credentials.json", "Google Cloud credentials", High, "\"refresh_token\":"), (r"AppData\Roaming\gcloud\application_default_credentials.json", "Google Cloud credentials", High, "\"private_key\":"),
    (r".kube\config", "Kubernetes credentials", High, "client-key-data:"), (r".kube\config", "Kubernetes credentials", High, "token:"),
    (r".docker\config.json", "Docker registry login", High, "\"auth\":"),
    (r".git-credentials", "Git credentials", High, "://"), (r"_netrc", "Password in _netrc", High, "password"), (r".netrc", "Password in .netrc", High, "password"),
    (r".npmrc", "npm token", High, "_authToken="), (r".pypirc", "PyPI password", High, "password"), (r".vault-token", "HashiCorp Vault token", High, ""),
    (r"AppData\Roaming\postgresql\pgpass.conf", "PostgreSQL passwords", High, ":"),
    (r"AppData\Roaming\FileZilla\sitemanager.xml", "FileZilla passwords", High, "<Pass"), (r"AppData\Roaming\FileZilla\recentservers.xml", "FileZilla passwords", High, "<Pass"),
    (r"AppData\Local\Microsoft\Remote Desktop Connection Manager\RDCMan.settings", "Remote Desktop Connection Manager passwords", Medium, "<password>"),
    (r"AppData\Roaming\mRemoteNG\confCons.xml", "mRemoteNG passwords", High, "Password=\""),
];

fn homes(cx: &Cx) -> Vec<Finding> {
    let mine = parse::tidy(&cx.sys.var("USERPROFILE").unwrap_or_default());
    let mut out = Vec::new();
    let mut homes = Vec::new();
    if !mine.is_empty() { homes.push((mine.clone(), true)); }
    let base = parse::parent(&mine).filter(|b| b.to_lowercase().ends_with(r"\users")).map_or_else(|| format!(r"{}\Users", cx.env.get("SystemDrive")), String::from);
    for (name, is_dir) in cx.sys.list(&base).unwrap_or_default().into_iter().take(500) {
        let p = format!(r"{base}\{name}");
        if is_dir && !p.eq_ignore_ascii_case(&mine) && !["public", "default", "default user", "all users"].contains(&name.to_lowercase().as_str()) { homes.push((p, false)); }
    }
    for (home, own) in &homes {
        if stop::requested() { break; }
        if !own {
            // Administrators may look into every profile, other users into none.
            if cx.token.elevated() || cx.sys.list(home).is_none_or(|l| l.is_empty()) { continue; }
            out.push(Finding::new(Medium, "credentials", "Profile of another user is readable", "You can list it. Documents, scripts and settings in it often hold passwords.", home).fix(format!("Remove the access of other users: icacls \"{home}\" /remove:g *S-1-5-32-545 *S-1-1-0 *S-1-5-11")));
        }
        let mut told = BTreeSet::new();
        for (file, title, sev, need) in PROFILE {
            let p = format!(r"{home}\{file}");
            let text = |b: &[u8]| if p.ends_with(".db") { String::from_utf8_lossy(b).into_owned() } else { sys::text(b) };
            if cx.sys.read(&p, 1 << 20).filter(|b| !b.is_empty()).is_some_and(|b| need.is_empty() || holds(&text(&b), need)) && told.insert(p.clone()) {
                out.push(Finding::new(*sev, "credentials", title, "Whoever runs a program as this user can copy them and log on elsewhere.", p).fix("Delete them when they are not needed. Prefer credentials that expire soon or that the system keeps encrypted."));
            }
        }
        out.extend(keys(cx, home));
        out.extend(history(cx, home));
    }
    out
}

/// Whether a marker is followed by a value. `"auth": ""`, `<Pass></Pass>` and `password =` hold no secret.
fn holds(text: &str, marker: &str) -> bool {
    text.match_indices(marker).filter_map(|(i, _)| text.get(i + marker.len()..)).any(|rest| {
        // FileZilla marks passwords that need its master password with "crypt".
        let value = if marker.starts_with('<') && !marker.ends_with('>') { rest.split_once('>').filter(|r| !r.0.contains("\"crypt\"")).map_or("", |r| r.1) } else if marker.ends_with(['"', '>']) { rest } else {
            let v = rest.lines().next().unwrap_or("").trim_start_matches([' ', '\t', '=', ':']);
            v.strip_prefix(['"', '\'']).unwrap_or(v)
        };
        value.starts_with(|c: char| !c.is_whitespace() && !"\"'{}[],<$%".contains(c)) && !value.starts_with("null")
    })
}

/// Private keys that are not protected by a passphrase.
fn keys(cx: &Cx, home: &str) -> Vec<Finding> {
    let dir = format!(r"{home}\.ssh");
    let list: Vec<_> = cx.sys.list(&dir).unwrap_or_default().into_iter().filter(|(n, d)| !d && !n.ends_with(".pub")).take(100)
        .filter(|(n, _)| cx.sys.read(&format!(r"{dir}\{n}"), 1 << 16).is_some_and(|b| open_key(&sys::text(&b)))).map(|(n, _)| n).collect();
    if list.is_empty() { return vec![]; }
    vec![Finding::new(Medium, "credentials", "SSH private keys without a passphrase", format!("{}. Whoever copies them can log on to the machines that trust them; known_hosts often names those.", list.join(", ")), dir).fix("Protect them with ssh-keygen -p, or replace them with keys in hardware.")]
}

fn open_key(text: &str) -> bool {
    if text.starts_with("PuTTY-User-Key-File-") { return text.lines().any(|l| l.trim_end() == "Encryption: none"); }
    let Some((_, body)) = text.split_once("PRIVATE KEY-----") else { return false };
    // The new format names its cipher at the start: "openssh-key-v1", then the text "none".
    text.trim_start().starts_with("-----BEGIN ") && !text.contains("ENCRYPTED") && (!text.contains("BEGIN OPENSSH") || body.trim_start().starts_with("b3BlbnNzaC1rZXktdjEAAAAABG5vbmU"))
}

const TYPED: &[&str] = &[
    r#"(?i)\bConvertTo-SecureString\s+(?:-String\s+)?["']([^"']+)["']"#,
    r#"(?i)\bConvertTo-SecureString\b.*?-String\s+["']?([^"'\s]+)"#,
    r#"(?i)\bConvertTo-SecureString\s+(?:-(?:AsPlainText|Force)\s+)*["']?([^"'\s-][^"'\s]*)["']?\s+-(?:AsPlainText|Force)"#,
    r#"(?i)\bConvertTo-SecureString\s+(?:-(?:AsPlainText|Force)\s+)+["']([^"']+)["']"#,
    r#"(?i)\bnet1?(?:\.exe)?\s+user\s+(?:"[^"]+"|[^\s;|&<>]+)\s+["']?([^\s"'/*][^\s"']*)"#,
    r#"(?i)\bnet1?(?:\.exe)?\s+use\b.*?/u(?:ser)?:(?:"[^"]+"|\S+)\s+["']?([^\s"'/*][^\s"']*)"#,
    r#"(?i)\bnet1?(?:\.exe)?\s+use\s+(?:\S:\s+)?\\\\\S+\s+["']?([^\s"'/*][^\s"']*)["']?\s+/u(?:ser)?:"#,
    r#"(?i)\bcmdkey\b.*?/pass(?:word)?:["']?([^\s"']+)"#,
    r#"(?i)\bschtasks\b.*?/rp\s+["']?([^\s"'/*][^\s"']*)"#,
    r#"(?i)\bpsexec(?:64)?(?:\.exe)?\b.*?\s-p\s+["']?([^\s"']+)"#,
    r#"(?i)\b(?:plink|pscp|psftp|putty|winscp)(?:\.exe|\.com)?\b.*?\s-pw\s+["']?([^\s"']+)"#,
    r#"\bsshpass\b.*?\s-p\s*["']?([^\s"']+)"#,
    r#"\bmysql(?:dump|admin)?(?:\.exe)?\b.*?\s-p([^\s"']+)"#,
    r#"(?i)\bcurl(?:\.exe)?\b.*?\s(?:-u|--user)\s*["']?[^\s:"'/]+:([^\s"']+)"#,
    r#"(?i)\b(?:[wx]free|m)rdp\b.*?/p:["']?([^\s"']+)"#,
    r#"(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@"']+:([^\s/@"']+)@"#,
    r#"(?i)(?:^|\s)(?:--?|/)(?:password|passwd|pass|pwd)(?:\s*[=:]\s*|\s+)["']?([^\s"']{4,})"#,
    // The name may go on with "_key" or "2", but PasswordFile and PasswordNeverExpires are something else.
    // Brackets inside a value are fine, at its end they are a function call.
    r#"(?i)(?:password|passwd|secret|api_?key|auth_?token|access_?token)(?:_?(?:key|base|plain|text|value|string|[0-9]+))*["']?\s*=\s*["']?([^\s"'()\[\]{};,]{6,}|[^\s"'()\[\]{};,]+\([^\s"'()]*\)[^\s"'()\[\]{};,]+)(?:[\s"';,\]}]|$)"#,
    r"\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|glpat-[\w-]{20,}|xox[baprs]-[\w-]{10,})\b",
];
/// The first one tells in a single pass whether any of them fits, which is false for nearly every line.
static COMMANDS: LazyLock<(RegexSet, Vec<Regex>)> = LazyLock::new(|| (RegexSet::new(TYPED).unwrap(), TYPED.iter().map(|r| Regex::new(r).unwrap()).collect()));

/// Passwords that somebody typed on a command line, with the line number.
fn typed(text: &str) -> Vec<(usize, String)> {
    // $passwordFile = 'C:\x.txt' and $tokenUrl = 'https://...' name a place.
    let path = |v: &str| parse::absolute(v) || v.starts_with(r"\\") || v.starts_with("http://") || v.starts_with("https://");
    let (any, each) = &*COMMANDS;
    let one = |l: &str| each.iter().flat_map(|r| r.captures_iter(l)).map(|c| c[1].to_string()).find(|v| {
        // Variables, prompts and the next switch are not passwords.
        !v.starts_with(['$', '(', '%', '-', '<', '@', '*', '|', '&', '>', ';', '{', '[']) && !v.contains(">&") && !path(v) && !["read-", "get-", "new-", "import-", "invoke-", "select-", "join-", "convert", "true", "false", "null"].iter().any(|j| v.to_lowercase().starts_with(j))
    });
    text.lines().enumerate().take_while(|_| !stop::requested()).filter(|(_, l)| l.len() < 4000 && any.is_match(l)).filter_map(|(i, l)| Some((i + 1, one(l)?))).collect()
}

fn history(cx: &Cx, home: &str) -> Vec<Finding> {
    let dir = format!(r"{home}\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine");
    let mut names: BTreeSet<String> = cx.sys.list(&dir).unwrap_or_default().into_iter().filter(|(n, d)| !d && n.to_lowercase().ends_with("_history.txt")).map(|(n, _)| n).take(20).collect();
    names.insert("ConsoleHost_history.txt".into());
    names.iter().filter_map(|n| {
        let p = format!(r"{dir}\{n}");
        // Long histories count too, so this one may be larger than other files.
        let found = typed(&sys::text(&cx.sys.read(&p, 16 << 20)?));
        if found.is_empty() { return None; }
        let list = found.iter().take(5).map(|(l, v)| format!("line {l}: {}", cx.mask(v))).collect::<Vec<_>>().join(", ");
        let more = found.len().saturating_sub(5);
        Some(Finding::new(High, "credentials", "Password in the PowerShell history", format!("{list}{}. PowerShell keeps every command for good, and such a password often fits other accounts and servers.", if more > 0 { format!(" and {more} more") } else { String::new() }), p)
            .fix("Delete those lines and change the passwords. Use Get-Credential instead of typing them into commands."))
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_manager() {
        let me = Token::new("\"pc\\bob\",\"S-1-5-21-1-2-3-1001\"", "", "");
        let clean = "\r\nCurrently stored credentials:\r\n\r\n    Target: MicrosoftAccount:target=SSO_POP_Device\r\n    Type: Generic \r\n    User: 02abc\r\n    Saved for this logon only\r\n    \r\n    \
            Target: WindowsLive:target=virtualapp/didlogical\r\n    Type: Generic \r\n    User: 02abc\r\n    Local machine persistence\r\n    \r\n";
        assert!(manager(clean, &me).is_empty() && manager("\r\nCurrently stored credentials:\r\n\r\n* NONE *\r\n", &me).is_empty());
        for (target, user) in [("Target", "User"), ("Ziel", "Benutzer"), ("Cible ", "Utilisateur "), ("Destino", "Usuario")] {
            let t = format!("{clean}    {target}: Domain:interactive=PC\\Administrator\r\n    Type: Domain Password\r\n    {user}: PC\\Administrator\r\n    \r\n    {target}: Domain:target=TERMSRV/dc01\r\n    \r\n    {target}: LegacyGeneric:target=git:https://github.com\r\n    \r\n    {target}: Domain:interactive=PC\\bob\r\n");
            let f = manager(&t, &me);
            assert_eq!(f.iter().map(|f| (f.severity, f.target.as_str())).collect::<Vec<_>>(), [(High, r"PC\Administrator"), (Info, "")]);
            assert_eq!(f[1].detail, "TERMSRV/dc01 (Domain), git:https://github.com (LegacyGeneric)");
        }
    }
    #[test]
    fn answer_file_passwords() {
        let wiped = "<unattend><UserAccounts><AdministratorPassword>*SENSITIVE*DATA*DELETED*</AdministratorPassword></UserAccounts><AutoLogon><Password>*SENSITIVE*DATA*DELETED*</Password></AutoLogon></unattend>";
        assert!(answers(wiped).is_empty());
        assert!(answers("<Password></Password><Password><Value></Value><PlainText>true</PlainText></Password><Password/><LastPassword>x</LastPassword>").is_empty());
        let one = |t: &str| answers(t).into_iter().next().unwrap();
        assert_eq!(one("<a>\r\n<b>\r\n<Password>\r\n  <Value>S3cret&amp;1</Value>\r\n  <PlainText>true</PlainText>\r\n</Password>"), (3, "Password".into(), "S3cret&1".into()));
        assert_eq!(one("<wcm:Password wcm:action=\"add\">Domain1!</wcm:Password>").2, "Domain1!");
        // base64 of "PassAdministratorPassword" in UTF-16LE
        let b64 = "UABhAHMAcwBBAGQAbQBpAG4AaQBzAHQAcgBhAHQAbwByAFAAYQBzAHMAdwBvAHIAZAA=";
        assert_eq!(one(&format!("<AdministratorPassword><Value>{b64}</Value><PlainText>false</PlainText></AdministratorPassword>")).2, "Pass");
        assert_eq!(one(&format!("<AdministratorPassword><Value>{b64}</Value><PlainText>true</PlainText></AdministratorPassword>")).2, b64);
    }
    #[test]
    fn typed_passwords() {
        for (l, want) in [
            ("$p = ConvertTo-SecureString 'S3cret!' -AsPlainText -Force", "S3cret!"), ("ConvertTo-SecureString -AsPlainText -Force -String Winter26", "Winter26"), ("ConvertTo-SecureString -String \"a b\" -AsPlainText", "a b"),
            ("net user bob Passw0rd /add", "Passw0rd"), ("net.exe user \"John Doe\" Passw0rd", "Passw0rd"), (r"net use z: \\srv\c$ /user:corp\adm Passw0rd", "Passw0rd"), (r"net use \\srv\c$ Passw0rd /user:adm", "Passw0rd"),
            ("cmdkey /add:srv /user:adm /pass:Passw0rd", "Passw0rd"), ("mysql --password=hunter22 -u x", "hunter22"), ("Connect-X -Password hunter22", "hunter22"), ("$env:API_KEY = 'abcdef123456'", "abcdef123456"),
            (r"psexec \\srv -u adm -p Passw0rd cmd", "Passw0rd"), ("schtasks /create /tn x /ru adm /rp Passw0rd", "Passw0rd"), ("plink -ssh u@h -pw Passw0rd", "Passw0rd"),
        ] { assert_eq!(typed(l), [(1, want.to_string())], "{l}"); }
        for l in ["dir", "Get-Date", "net user", "net user bob", "net user bob /delete", "net user bob *", "net use", r"net use z: \\srv\share /persistent:yes", r"net use \\srv\share", "$p = Read-Host -AsSecureString", "ssh -p 2222 host", "docker run -p 8080:80 x",
            "Connect-X -Password $pass", "$password = Read-Host", "$cred = Get-Credential", "$password = ConvertTo-SecureString $x -AsPlainText -Force", "Get-Help about_Passwords", "cd C:\\passwords", "$secret = (Get-Item x)", "git commit -m 'fix password = bug'"] {
            assert!(typed(l).is_empty(), "{l}: {:?}", typed(l));
        }
        assert_eq!(typed("dir\r\n\r\nnet user bob Passw0rd\r\n")[0].0, 3);
    }
    #[test]
    fn configuration_files() {
        assert_eq!(config_secret("<x>\n<add name=\"a\" connectionString=\"Server=db;User ID=sa;Password=Sa1!;Encrypt=true\" />").unwrap(), (2, "Sa1!".into()));
        assert_eq!(config_secret(r#"<processModel userName="corp\web" password="Pa ss" />"#).unwrap().1, "Pa ss");
        for no in ["<add connectionString=\"Server=.;Integrated Security=true\" />", r#"<processModel password="[enc:IISWASOnlyAesProvider:abc:enc]" />"#, r#"<x password="" />"#, "Password=;", "<!-- passwords -->", "minRequiredPasswordLength=\"6\""] { assert!(config_secret(no).is_none(), "{no}"); }
        assert_eq!(json_connection("{\n \"Smtp\": {\n  \"Password\": \"hunter22\",").unwrap(), (3, "hunter22".into()));
        assert_eq!(json_connection("\"Default\": \"Server=db;Pwd=hunter22;\"").unwrap().1, "hunter22");
        assert!(json_connection("\"RequirePassword\": true,\n\"Password\": \"\"").is_none());
        assert!(MACHINE_KEY.is_match(&format!("<machineKey decryption=\"AES\" validationKey=\"{}\"", "0A".repeat(32))) && !MACHINE_KEY.is_match("<machineKey validationKey=\"AutoGenerate,IsolateApps\""));
    }
    #[test]
    fn markers_need_a_value() {
        for (t, m) in [("{\"auths\":{\"x\":{\"auth\": \"dTpw\"}}}", "\"auth\":"), ("aws_secret_access_key = abc", "aws_secret_access_key"), ("machine x login y password z", "password"), ("https://u:p@h", "://"), ("<Pass encoding=\"base64\">eA==</Pass>", "<Pass"), ("<Pass>x</Pass>", "<Pass"),
            ("host:5432:db:u:p", ":"), ("<Node Password=\"abc\"", "Password=\""), ("    token: abc", "token:"), ("    client-key-data: LS0t", "client-key-data:"), ("{\"accessToken\": \"ey\"}", "\"accessToken\":"), ("<password>x</password>", "<password>")] { assert!(holds(t, m), "{t}"); }
        for (t, m) in [("{\"auths\":{\"x\":{}},\"credsStore\":\"desktop\"}", "\"auth\":"), ("\"auth\": \"\"", "\"auth\":"), ("aws_secret_access_key =\r\n", "aws_secret_access_key"), ("<Pass></Pass>", "<Pass"), ("<Pass encoding=\"base64\"></Pass>", "<Pass"), ("Password=\"\" Hostname=\"x\"", "Password=\""), ("{\"auth\": \"\" }", "\"auth\":"), ("token: null", "token:"), ("    certificate-authority-data: LS0t", "client-key-data:"), ("", "x")] { assert!(!holds(t, m), "{t}"); }
    }
    #[test]
    fn commands_that_hold_no_password() {
        for l in ["net user bob | findstr Active", "net user bob && dir", "net user bob > out.txt", "net user bob; dir", "net user bob 2>&1", "plink -P 22 host", "pscp -P 2222 a.txt u@h:", "$passwordFile = 'C:\\data\\pw.txt'", "$secretPath = \"$env:TEMP\\x.txt\"",
            "net use Z: \\\\srv\\share /user:corp\\adm", "net use z: \\\\srv\\share /user:adm *", "$tokenPassword = $env:PW", "docker login --password-stdin", "docker login -u u --password-stdin reg", "$accessTokenUrl = 'https://login.example/token'", "Get-ADUser bob -Properties PasswordLastSet, PasswordNeverExpires",
            "net user bob /passwordreq:yes", "Set-ADUser bob -PasswordNeverExpires:$true", "New-LocalUser bob -NoPassword", "Set-LocalUser -Name bob -PasswordNeverExpires 1", "curl -u admin https://x", "git clone https://github.com/a/b", "ssh user@host:22", "mysql -u root -p", "mysql -u root -p shop",
            "Disabled=false,Expired=false,PasswordNeverExpires=false,PasswordNotRequired=20260101", "key_password_command=/path/to/cmd", "postgres://{user}:{password}@{host}", "@password = Password.create(new_password)", "$password = Get-Content .\\pw", "$password = Import-Clixml x", "mysql -u root -p[password]"] {
            assert!(typed(l).is_empty(), "{l}: {:?}", typed(l));
        }
    }
    #[test]
    fn more_ways_to_type_a_password() {
        for (l, want) in [
            ("ConvertTo-SecureString Winter2026! -AsPlainText -Force", "Winter2026!"), ("curl -u admin:Passw0rd https://x", "Passw0rd"), ("curl.exe --user \"admin:Passw0rd\" https://x", "Passw0rd"), ("mysql -u root -pPassw0rd shop", "Passw0rd"),
            ("git clone https://bob:Passw0rd@git.corp.local/x.git", "Passw0rd"), ("sshpass -p Passw0rd ssh u@h", "Passw0rd"), ("xfreerdp /v:srv /u:adm /p:Passw0rd", "Passw0rd"), ("net user bob Passw0rd | Out-Null", "Passw0rd"),
            ("set DB_PASSWORD=Passw0rd", "Passw0rd"), ("docker run -e 'MSSQL_SA_PASSWORD=yourStrong(!)Password' x", "yourStrong(!)Password"), ("$password2 = 'Passw0rd'", "Passw0rd"), ("$env:SESSION_SECRET_KEY=\"Passw0rd\"", "Passw0rd"), ("[string]$adminPassword='Passw0rd';", "Passw0rd"),
            ("Set-ADAccountPassword bob -NewPassword (ConvertTo-SecureString -AsPlainText 'Passw0rd' -Force)", "Passw0rd"),
        ] { assert_eq!(typed(l), [(1, want.to_string())], "{l}"); }
    }
    #[test]
    fn values_that_are_no_secret() {
        for (t, m) in [("<Pass encoding=\"crypt\" pubkey=\"abc\">Zm9v</Pass>", "<Pass"), ("//registry.npmjs.org/:_authToken=${NPM_TOKEN}", "_authToken="), ("password = %PYPI%", "password")] { assert!(!holds(t, m), "{t}"); }
        assert!(holds("<Pass encoding=\"crypt\">Zm9v</Pass>\n<Pass encoding=\"base64\">Zm9v</Pass>", "<Pass"));
    }
    #[test]
    fn odd_answer_files() {
        let one = |t: &str| answers(t).into_iter().map(|a| a.2).collect::<Vec<_>>();
        assert_eq!(one("<Password><Value>a&lt;b&gt;c</Value></Password>"), ["a<b>c"]);
        assert_eq!(one("<Password/>\n<UserAccounts><Password>Real1!</Password></UserAccounts>"), ["Real1!"]);
        assert_eq!(one("<Password>\n<Value><![CDATA[x<y]]></Value></Password>"), ["x<y"]);
        assert_eq!(one("<Password Path='a/b'>Real2!</Password>"), ["Real2!"]);
        // The hidden form of an empty password holds only the name.
        assert!(one("<Password><Value>UABhAHMAcwB3AG8AcgBkAA==</Value><PlainText>false</PlainText></Password>").is_empty());
    }
    #[test]
    fn a_long_history_is_quick() {
        // 16 MB, the most that is read.
        let text = "Get-ChildItem -Path C:\\Projects\\demo -Recurse | Where-Object { $_.Length -gt 1mb }\r\n".repeat(200_000);
        let t = std::time::Instant::now();
        assert!(typed(&text).is_empty() && t.elapsed() < std::time::Duration::from_secs(10), "{:?}", t.elapsed());
    }
    #[test]
    fn private_keys() {
        assert!(open_key("-----BEGIN RSA PRIVATE KEY-----\nMII") && open_key("-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ"));
        assert!(!open_key("-----BEGIN OPENSSH PRIVATE KEY-----\r\nb3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHI") && !open_key("-----BEGIN ENCRYPTED PRIVATE KEY-----\n") && !open_key("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED") && !open_key("ssh-ed25519 AAAA"));
    }
}

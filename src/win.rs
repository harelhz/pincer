//! winpeas-style audit. It drives built-in Windows commands and parses their
//! output with plain functions, so the logic is testable on any platform.
use crate::report::{
    Finding, Report,
    Severity::{self, *},
};
use crate::ui;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

fn sh(cmd: &str, args: &[&str]) -> String {
    Command::new(cmd)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// Privileges that commonly lead to SYSTEM.
const PRIVS: &[(&str, Severity, &str)] = &[
    (
        "SeImpersonatePrivilege",
        High,
        "Token impersonation (potato family) can reach SYSTEM.",
    ),
    (
        "SeAssignPrimaryTokenPrivilege",
        High,
        "Token impersonation (potato family) can reach SYSTEM.",
    ),
    (
        "SeBackupPrivilege",
        High,
        "Any file can be read, including the SAM and SYSTEM hives.",
    ),
    (
        "SeRestorePrivilege",
        High,
        "Any file or registry key can be written.",
    ),
    ("SeDebugPrivilege", High, "SYSTEM processes can be opened."),
    (
        "SeTakeOwnershipPrivilege",
        High,
        "Any object can be taken over.",
    ),
    (
        "SeLoadDriverPrivilege",
        High,
        "A vulnerable signed driver can be loaded.",
    ),
    (
        "SeTcbPrivilege",
        Critical,
        "Acts as part of the operating system.",
    ),
    (
        "SeCreateTokenPrivilege",
        Critical,
        "Arbitrary tokens can be created.",
    ),
    (
        "SeManageVolumePrivilege",
        Medium,
        "Can lead to arbitrary file writes.",
    ),
];

/// Groups by SID, which unlike names does not depend on the display language.
const GROUPS: &[(&str, Severity, &str)] = &[
    ("S-1-5-32-544", High, "Administrators"),
    ("S-1-5-32-551", High, "Backup Operators"),
    ("S-1-5-32-549", High, "Server Operators"),
    ("S-1-5-32-548", Medium, "Account Operators"),
    ("S-1-5-32-550", Medium, "Print Operators"),
    ("S-1-5-32-578", Medium, "Hyper-V Administrators"),
    ("S-1-5-32-573", Low, "Event Log Readers"),
];

fn held_privs(text: &str) -> Vec<&'static (&'static str, Severity, &'static str)> {
    PRIVS
        .iter()
        .filter(|p| {
            text.lines()
                .any(|l| l.split_whitespace().next() == Some(p.0))
        })
        .collect()
}

/// Rows of `reg query`: (key, value name, data).
fn reg_rows(text: &str) -> Vec<(String, String, String)> {
    let (mut key, mut out) = (String::new(), Vec::new());
    for l in text.lines() {
        let l = l.trim_end();
        if l.starts_with("HKEY_") {
            key = l.to_string();
            continue;
        }
        let Some(row) = l.strip_prefix("    ") else {
            continue;
        };
        let Some(pos) = row.find("    REG_") else {
            continue;
        };
        let rest = row[pos..].trim_start();
        let data = rest.split_once("    ").map_or("", |x| x.1);
        out.push((key.clone(), row[..pos].to_string(), data.to_string()));
    }
    out
}

fn reg(key: &str, value: &str) -> Option<String> {
    reg_rows(&sh("reg", &["query", key, "/v", value]))
        .into_iter()
        .next()
        .map(|r| r.2)
}
fn reg_num(key: &str, value: &str) -> Option<u32> {
    dword(&reg(key, value)?)
}
fn dword(s: &str) -> Option<u32> {
    u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok()
}

/// Executable part of a service ImagePath, and whether it is unquoted with spaces.
fn image_path(raw: &str) -> Option<(String, bool)> {
    let raw = raw.trim();
    let raw = raw.strip_prefix(r"\??\").unwrap_or(raw);
    if let Some(q) = raw.strip_prefix('"') {
        return Some((q.split('"').next()?.to_string(), false));
    }
    let end = raw.to_ascii_lowercase().find(".exe")? + 4;
    let exe = raw.get(..end)?;
    Some((exe.to_string(), exe.contains(' ')))
}

fn expand(p: &str) -> String {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let low = p.to_ascii_lowercase();
    for pre in ["%systemroot%", r"\systemroot", "%windir%"] {
        if low.starts_with(pre) {
            return root + &p[pre.len()..];
        }
    }
    if low.starts_with("system32") {
        return format!(r"{root}\{p}");
    }
    p.to_string()
}

/// Lines of `icacls` output that let low-privileged principals write.
fn weak_acl(text: &str, me: &str) -> Vec<String> {
    let me = me.to_lowercase();
    text.lines()
        .filter_map(|l| {
            let low = l.to_lowercase();
            let who = [
                "everyone:",
                r"builtin\users:",
                r"authenticated users:",
                r"\interactive:",
            ]
            .iter()
            .any(|w| low.contains(w))
                || (!me.is_empty() && low.contains(&format!("{me}:")));
            let perms = l.rsplit_once(":(").map(|x| format!("({}", x.1))?;
            let write = ["(F)", "(M)", "(W)", "WD", "GW", "GA", "WDAC", "WO"]
                .iter()
                .any(|p| perms.contains(p))
                && !perms.contains("(DENY)");
            // Inherit-only entries do not apply to the object itself.
            (who && write && !perms.contains("(IO)")).then(|| l.trim().to_string())
        })
        .collect()
}

fn writable(path: &str, me: &str) -> Option<String> {
    let w = weak_acl(&sh("icacls", &[path]), me);
    (!w.is_empty()).then(|| w.join("; "))
}

pub fn run(show: bool) -> Report {
    let started = Instant::now();
    let me = std::env::var("USERDOMAIN")
        .map(|d| format!("{d}\\"))
        .unwrap_or_default()
        + &std::env::var("USERNAME").unwrap_or_default();
    let mut rep = Report::new("peas", &std::env::var("COMPUTERNAME").unwrap_or_default());
    let mut part = |title: &str, list: Vec<Finding>| {
        ui::section(title);
        if list.is_empty() {
            println!("{}", ui::dim("nothing found"));
        }
        for f in &list {
            println!("{}", f.show());
        }
        rep.findings.extend(list);
    };
    part("System", system());
    part("Privileges and groups", identity());
    part("Services", services(&me));
    part("Registry misconfiguration", registry(show));
    part("Autostart and PATH", autostart(&me));
    part("Credentials", credentials(show));
    rep.sort();
    rep.seconds = started.elapsed().as_secs_f64();
    println!();
    ui::info(&format!("{} in {:.1}s", rep.summary(), rep.seconds));
    rep
}

fn system() -> Vec<Finding> {
    let k = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let get = |v| reg(k, v).unwrap_or_default();
    let mut out = vec![Finding::new(
        Info,
        "system",
        "Operating system",
        format!(
            "{} {} build {}.{}",
            get("ProductName"),
            get("DisplayVersion"),
            get("CurrentBuild"),
            reg_num(k, "UBR").unwrap_or(0)
        ),
        "",
    )];
    let fixes: Vec<_> = sh("wmic", &["qfe", "get", "HotFixID"])
        .split_whitespace()
        .filter(|w| w.starts_with("KB"))
        .map(String::from)
        .collect();
    if !fixes.is_empty() {
        out.push(Finding::new(
            Info,
            "system",
            "Installed hotfixes",
            fixes.join(" "),
            "",
        ));
    }
    let ports: Vec<_> = sh("netstat", &["-ano", "-p", "tcp"])
        .lines()
        .filter(|l| l.contains("127.0.0.1:") && l.contains("0.0.0.0:0"))
        .filter_map(|l| l.split_whitespace().nth(1).map(String::from))
        .collect();
    if !ports.is_empty() {
        out.push(Finding::new(
            Info,
            "network",
            "Services only reachable locally",
            ports.join(" "),
            "",
        ));
    }
    out
}

fn identity() -> Vec<Finding> {
    let mut out: Vec<_> = held_privs(&sh("whoami", &["/priv"]))
        .into_iter()
        .map(|p| Finding::new(p.1, "token", p.0, p.2, ""))
        .collect();
    let g = sh("whoami", &["/groups", "/fo", "csv", "/nh"]);
    for (sid, sev, name) in GROUPS {
        if g.lines().any(|l| l.contains(&format!("\"{sid}\""))) {
            let note = if *name == "Administrators" && g.contains("S-1-16-8192") {
                "Medium integrity: a UAC prompt stands between you and full admin."
            } else {
                ""
            };
            out.push(Finding::new(
                *sev,
                "groups",
                format!("Member of {name}"),
                note,
                "",
            ));
        }
    }
    out
}

fn services(me: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for (key, _, data) in reg_rows(&sh(
        "reg",
        &[
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Services",
            "/s",
            "/v",
            "ImagePath",
        ],
    )) {
        let name = key.rsplit('\\').next().unwrap_or("").to_string();
        let Some((exe, unquoted)) = image_path(&data) else {
            continue;
        };
        let exe = expand(&exe);
        let in_windows = exe.to_ascii_lowercase().contains(r"\windows\");
        if unquoted && !in_windows {
            // Exploitable only if a directory along the path is writable.
            let mut hole = None;
            for (i, _) in exe.match_indices(' ') {
                if let Some(dir) = exe[..i].rfind('\\').map(|p| &exe[..=p])
                    && let Some(w) = writable(dir, me)
                {
                    hole = Some(format!("{dir} is writable: {w}"));
                    break;
                }
            }
            let sev = if hole.is_some() { High } else { Low };
            out.push(Finding::new(
                sev,
                "services",
                format!("Unquoted path in service {name}"),
                hole.unwrap_or_else(|| "No writable directory along the path.".into()),
                &exe,
            ));
        }
        if in_windows {
            continue;
        }
        if let Some(w) = writable(&exe, me) {
            out.push(Finding::new(
                Critical,
                "services",
                format!("Writable binary for service {name}"),
                w,
                &exe,
            ));
        }
    }
    out
}

fn registry(show: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    let inst = r"SOFTWARE\Policies\Microsoft\Windows\Installer";
    if ["HKLM", "HKCU"]
        .iter()
        .all(|h| reg_num(&format!(r"{h}\{inst}"), "AlwaysInstallElevated") == Some(1))
    {
        out.push(Finding::new(
            Critical,
            "registry",
            "AlwaysInstallElevated is on",
            "Any user can install an MSI as SYSTEM.",
            "",
        ));
    }
    let win = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    if let Some(p) = reg(win, "DefaultPassword").filter(|p| !p.is_empty()) {
        out.push(Finding::new(
            High,
            "registry",
            "Autologon password in the registry",
            format!(
                "{} / {}",
                reg(win, "DefaultUserName").unwrap_or_default(),
                mask(&p, show)
            ),
            win,
        ));
    }
    let pol = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    if reg_num(pol, "EnableLUA") == Some(0) {
        out.push(Finding::new(Medium, "registry", "UAC is disabled", "", pol));
    }
    if reg_num(pol, "LocalAccountTokenFilterPolicy") == Some(1) {
        out.push(Finding::new(
            Medium,
            "registry",
            "Remote local admins get full tokens",
            "Pass-the-hash works with any local admin.",
            pol,
        ));
    }
    let lsa = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa";
    if reg_num(lsa, "RunAsPPL").unwrap_or(0) == 0 {
        out.push(Finding::new(
            Low,
            "registry",
            "LSA protection is not enforced by the registry",
            "",
            lsa,
        ));
    }
    if reg_num(
        r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
        "UseLogonCredential",
    ) == Some(1)
    {
        out.push(Finding::new(
            High,
            "registry",
            "WDigest keeps clear-text passwords in memory",
            "",
            "",
        ));
    }
    let wu = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
    if let Some(u) = reg(wu, "WUServer").filter(|u| u.starts_with("http://")) {
        out.push(Finding::new(
            High,
            "registry",
            "WSUS over plain HTTP",
            u,
            wu,
        ));
    }
    out
}

fn autostart(me: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    for k in [
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    ] {
        for (_, name, data) in reg_rows(&sh("reg", &["query", k])) {
            if let Some((exe, _)) = image_path(&data)
                && let Some(w) = writable(&expand(&exe), me)
            {
                out.push(Finding::new(
                    High,
                    "autostart",
                    format!("Writable autostart program {name}"),
                    w,
                    exe,
                ));
            }
        }
    }
    let home = std::env::var("USERPROFILE")
        .unwrap_or_default()
        .to_lowercase();
    for d in std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()) {
        let d = d.to_string_lossy().into_owned();
        // Directories in the user's own profile are writable by design.
        if d.is_empty() || (!home.is_empty() && d.to_lowercase().starts_with(&home)) {
            continue;
        }
        if let Some(w) = writable(&d, me) {
            out.push(Finding::new(
                High,
                "path",
                "Writable directory in PATH",
                w,
                d,
            ));
        }
    }
    out
}

fn credentials(show: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    let keys = sh("cmdkey", &["/list"]);
    let targets: Vec<_> = keys
        .lines()
        .filter(|l| l.contains("target="))
        .map(str::trim)
        .collect();
    if !targets.is_empty() {
        out.push(Finding::new(
            Medium,
            "credentials",
            "Saved credentials",
            format!("{} (usable with runas /savecred)", targets.join("; ")),
            "",
        ));
    }
    for (key, name, data) in reg_rows(&sh(
        "reg",
        &["query", r"HKCU\Software\SimonTatham\PuTTY\Sessions", "/s"],
    )) {
        if name == "ProxyPassword" && !data.is_empty() {
            out.push(Finding::new(
                High,
                "credentials",
                "PuTTY proxy password",
                mask(&data, show),
                key,
            ));
        }
    }
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let user = std::env::var("USERPROFILE").unwrap_or_default();
    let files: [(Severity, &str, String); 14] = [
        (
            High,
            "Unattended install file",
            format!(r"{root}\Panther\Unattend.xml"),
        ),
        (
            High,
            "Unattended install file",
            format!(r"{root}\Panther\Unattend\Unattend.xml"),
        ),
        (
            High,
            "Unattended install file",
            format!(r"{root}\System32\Sysprep\unattend.xml"),
        ),
        (
            High,
            "Unattended install file",
            format!(r"{root}\System32\Sysprep\sysprep.xml"),
        ),
        (Critical, "Readable SAM copy", format!(r"{root}\repair\SAM")),
        (
            Critical,
            "Readable SAM copy",
            format!(r"{root}\System32\config\RegBack\SAM"),
        ),
        (
            Critical,
            "Readable SAM hive",
            format!(r"{root}\System32\config\SAM"),
        ),
        (
            Low,
            "IIS configuration",
            r"C:\inetpub\wwwroot\web.config".into(),
        ),
        (
            Medium,
            "PowerShell history",
            format!(
                r"{user}\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
            ),
        ),
        (High, "AWS credentials", format!(r"{user}\.aws\credentials")),
        (
            High,
            "Azure tokens",
            format!(r"{user}\.azure\accessTokens.json"),
        ),
        (High, "Git credentials", format!(r"{user}\.git-credentials")),
        (Medium, "SSH private key", format!(r"{user}\.ssh\id_rsa")),
        (
            Medium,
            "SSH private key",
            format!(r"{user}\.ssh\id_ed25519"),
        ),
    ];
    for (sev, title, p) in files {
        let p = PathBuf::from(p);
        if readable(&p) {
            out.push(Finding::new(
                sev,
                "credentials",
                title,
                "",
                p.to_string_lossy(),
            ));
        }
    }
    out
}

fn readable(p: &Path) -> bool {
    use std::io::Read;
    std::fs::File::open(p)
        .and_then(|mut f| f.read(&mut [0u8; 1]))
        .is_ok_and(|n| n > 0)
}

pub fn mask(s: &str, show: bool) -> String {
    if show {
        return s.to_string();
    }
    let n = s.chars().count();
    s.chars()
        .take(if n > 8 { 3 } else { 1 })
        .collect::<String>()
        + "****"
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn privileges() {
        let t = "Privilege Name                Description                               State\n\
                 SeImpersonatePrivilege        Impersonate a client after authentication Enabled\n\
                 SeChangeNotifyPrivilege       Bypass traverse checking                  Enabled\n";
        assert_eq!(
            held_privs(t).iter().map(|p| p.0).collect::<Vec<_>>(),
            ["SeImpersonatePrivilege"]
        );
    }
    #[test]
    fn registry_rows() {
        let t = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\Services\\Foo\r\n    ImagePath    REG_EXPAND_SZ    C:\\Program Files\\Foo Bar\\foo.exe -k run\r\n\r\nEnd of search: 1 match(es) found.\r\n";
        let r = reg_rows(t);
        assert_eq!(r.len(), 1);
        assert_eq!(
            (r[0].1.as_str(), r[0].2.as_str()),
            ("ImagePath", r"C:\Program Files\Foo Bar\foo.exe -k run")
        );
        assert_eq!(dword("0x1"), Some(1));
    }
    #[test]
    fn image_paths() {
        assert_eq!(
            image_path(r"C:\Program Files\Foo Bar\foo.exe -k run"),
            Some((r"C:\Program Files\Foo Bar\foo.exe".into(), true))
        );
        assert_eq!(
            image_path(r#""C:\Program Files\a b.exe" -x"#),
            Some((r"C:\Program Files\a b.exe".into(), false))
        );
        assert!(!image_path(r"C:\Foo\foo.exe --name a b").unwrap().1);
        assert_eq!(image_path(r"\SystemRoot\System32\drivers\x.sys"), None);
    }
    #[test]
    fn acls() {
        let t = "C:\\x.exe BUILTIN\\Users:(I)(RX)\n         Everyone:(I)(F)\n         BUILTIN\\Administrators:(F)\n         BUILTIN\\Users:(OI)(CI)(IO)(F)\n         PC\\bob:(M)\n";
        assert_eq!(weak_acl(t, r"PC\bob").len(), 2);
        assert_eq!(weak_acl(t, "").len(), 1);
    }
}

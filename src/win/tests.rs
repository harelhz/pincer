//! Whole machines, played from tables: a fake `reg`, `icacls`, `whoami`, `sc`,
//! `schtasks` and so on, printing what the real ones print. Clean installations
//! must stay quiet, weak ones must be reported, in every language.
use super::*;
use crate::report::Severity;
use machine::*;

mod machine;
mod review;

fn check(m: &Machine) -> Report { audit(m, false, |_, _| ()) }
fn over(r: &Report, s: Severity) -> Vec<String> { r.findings.iter().filter(|f| f.severity > s).map(|f| format!("{} {} [{}] {}", f.severity.name(), f.title, f.target, f.detail)).collect() }

fn installations(lang: &'static Lang) -> Vec<Machine> {
    vec![
        Machine::new(lang, "Windows 10 Pro", "22H2", "19045", false), Machine::new(lang, "Windows 10 Pro", "24H2", "26100", false), Machine::new(lang, "Windows 10 Home", "23H2", "22631", false),
        Machine::new(lang, "Windows Server 2019 Standard", "1809", "17763", true), Machine::new(lang, "Windows Server 2022 Datacenter", "21H2", "20348", true),
    ]
}

#[test]
fn clean_installations_are_quiet() {
    for lang in [&EN, &DE, &FR, &ES] {
        for m in installations(lang) {
            let r = check(&m);
            assert_eq!(over(&r, Low), [""; 0]);
            assert!(r.count(Low) <= 2, "{:?}", over(&r, Info));
            assert!(!r.findings.iter().any(|f| f.title.starts_with("Some checks are incomplete")));
        }
    }
}

#[test]
fn clean_installations_for_administrators() {
    for lang in [&EN, &DE, &FR, &ES] {
        for mut m in installations(lang) {
            m.admin(false);
            let r = check(&m);
            assert_eq!(r.findings.iter().filter(|f| f.severity > Low).map(|f| (f.severity, f.title.as_str())).collect::<Vec<_>>(), [(High, "Member of Administrators")]);
        }
        for mut m in installations(lang) {
            m.admin(true);
            let r = check(&m);
            assert_eq!(over(&r, Low), [""; 0]);
            assert!(r.findings.iter().any(|f| f.title == "Running as administrator"));
        }
        for mut m in installations(lang) {
            m.me = (r"nt authority\system".into(), "S-1-5-18".into());
            m.groups = vec![(r"BUILTIN\Administrators".into(), "S-1-5-32-544".into()), ("Everyone".into(), "S-1-1-0".into()), (r"NT AUTHORITY\Authenticated Users".into(), "S-1-5-11".into()), (r"Mandatory Label\System Mandatory Level".into(), "S-1-16-16384".into())];
            m.privileges = vec!["SeTcbPrivilege", "SeDebugPrivilege", "SeImpersonatePrivilege"];
            assert_eq!(over(&check(&m), Low), [""; 0]);
        }
    }
}

#[test]
fn hundreds_of_services_start_few_processes() {
    let m = Machine::new(&EN, "Windows 10 Pro", "22H2", "19045", false);
    check(&m);
    let log = m.log.lock().unwrap();
    let count = |t: &str| log.iter().filter(|l| l.starts_with(t)).count();
    // One icacls for each file and directory outside the system directories, none twice.
    let mut icacls: Vec<_> = log.iter().filter(|l| l.starts_with("icacls")).collect();
    assert!(icacls.len() < 45, "{icacls:#?}");
    let all = icacls.len();
    icacls.sort();
    icacls.dedup();
    assert_eq!(icacls.len(), all);
    assert_eq!((count("whoami"), count("schtasks"), count("powershell")), (3, 1, 1));
    assert!(count("reg") < 60, "{}", count("reg"));
    // Copies of per-user services and the drivers of Windows are not asked about.
    assert!(!log.iter().any(|l| l == "sc sdshow cbdhsvc_3f2a1" || l == "sc sdshow ACPI" || l.contains(r"icacls C:\Windows\system32")));
}

/// Severity and target of the finding with this title.
fn at<'r>(r: &'r Report, title: &str) -> Option<(Severity, &'r str)> { r.findings.iter().find(|f| f.title == title).map(|f| (f.severity, f.target.as_str())) }

const USERS_M: &[&str] = &[r"NT AUTHORITY\SYSTEM:(I)(F)", r"BUILTIN\Users:(I)(M)"];

fn weak(lang: &'static Lang, server: bool) -> Machine {
    let mut m = if server { Machine::new(lang, "Windows Server 2019 Standard", "1809", "17763", true) } else { Machine::new(lang, "Windows 10 Pro", "24H2", "26100", false) };
    let sys = "LocalSystem";
    m.group(r"CORP\Domain Users", "S-1-5-21-1-2-3-513");
    m.group(r"CORP\Developers", "S-1-5-21-1-2-3-1120");
    m.group(r"CORP\DnsAdmins", "S-1-5-21-1-2-3-1101");
    m.service("plain", r"C:\App1\svc.exe", sys, "0x2", "0x10", Some((r"C:\App1\svc.exe", USERS_M)));
    m.service("rxw", r"C:\App2\svc.exe", sys, "0x2", "0x10", Some((r"C:\App2\svc.exe", &[r"BUILTIN\Users:(I)(RX,W)"])));
    m.service("mdc", r"C:\App3\svc.exe", sys, "0x2", "0x10", Some((r"C:\App3\svc.exe", &[r"NT AUTHORITY\Authenticated Users:(I)(M,DC)"])));
    m.service("devs", r"C:\App4\svc.exe", sys, "0x2", "0x10", Some((r"C:\App4\svc.exe", &[r"CORP\Developers:(I)(M)"])));
    m.service("domain", r"C:\App5\svc.exe", sys, "0x2", "0x10", Some((r"C:\App5\svc.exe", &[r"CORP\Domain Users:(I)(F)"])));
    m.service("noext", r"C:\App6\agent -k run", sys, "0x2", "0x10", Some((r"C:\App6\agent.exe", &["Everyone:(F)"])));
    m.service("driver", r"\??\C:\Vendor\kdrv.sys", "", "0x3", "0x1", Some((r"C:\Vendor\kdrv.sys", &["Everyone:(F)"])));
    m.service("wintemp", r"C:\Windows\Temp\upd.exe", sys, "0x2", "0x10", Some((r"C:\Windows\Temp\upd.exe", &["Everyone:(F)"])));
    m.service("progdata", r"%ProgramData%\Foo\svc.exe", sys, "0x2", "0x10", Some((r"C:\ProgramData\Foo\svc.exe", &[r"BUILTIN\Users:(M)"])));
    m.service("quoteless", r"%ProgramFiles%\Acme Tool\svc.exe -x", sys, "0x2", "0x10", Some((r"C:\Program Files\Acme Tool\svc.exe", &[r"BUILTIN\Users:(I)(RX)"])));
    m.service("hole", r"C:\Open Dir\My App\svc.exe -x", sys, "0x2", "0x10", Some((r"C:\Open Dir\My App\svc.exe", &[r"BUILTIN\Users:(I)(RX)"])));
    m.open(r"C:\Open Dir", &[r"BUILTIN\Users:(OI)(CI)(RX)", r"BUILTIN\Users:(CI)(WD,AD)"]);
    m.open(r"C:\Open Dir\My App", &[r"BUILTIN\Users:(OI)(CI)(RX)"]);
    m.service("script", r"C:\Windows\system32\cmd.exe /c C:\scripts\run.bat", sys, "0x2", "0x10", Some((r"C:\scripts\run.bat", USERS_M)));
    m.service("mine", r"C:\Me\svc.exe", r".\bob", "0x4", "0x10", Some((r"C:\Me\svc.exe", USERS_M)));
    m.service("disabled", r"C:\Dis\svc.exe", sys, "0x4", "0x10", Some((r"C:\Dis\svc.exe", USERS_M)));
    m.service("lowacct", r"C:\Low\svc.exe", r"NT AUTHORITY\LocalService", "0x2", "0x10", Some((r"C:\Low\svc.exe", USERS_M)));
    m.service("beside", r"C:\App13\svc.exe", sys, "0x2", "0x10", Some((r"C:\App13\svc.exe", &[r"BUILTIN\Users:(I)(RX)"])));
    m.open(r"C:\App13", &[r"BUILTIN\Users:(I)(OI)(CI)(RX)", r"BUILTIN\Users:(I)(CI)(AD)", r"BUILTIN\Users:(I)(CI)(WD)"]);
    m.service("dll", r"%SystemRoot%\System32\svchost.exe -k x", sys, "0x2", "0x20", Some((r"C:\Vend\s.dll", &["Everyone:(F)"])));
    m.set(&format!(r"{SVC}\dll\Parameters"), &[("ServiceDll", "REG_EXPAND_SZ", r"C:\Vend\s.dll")]);
    m.service("nssm", r"C:\Tools17\nssm.exe", sys, "0x2", "0x10", Some((r"C:\Tools17\nssm.exe", &[r"BUILTIN\Users:(RX)"])));
    m.open(r"C:\Tools17", &[r"BUILTIN\Users:(OI)(CI)(RX)"]);
    m.set(&format!(r"{SVC}\nssm\Parameters"), &[("Application", "REG_EXPAND_SZ", r"C:\Real17\node.exe"), ("AppParameters", "REG_EXPAND_SZ", r"C:\Real17\app.js --log C:\Real17\log.txt")]);
    m.open(r"C:\Real17", &[r"BUILTIN\Users:(OI)(CI)(RX)"]);
    m.open(r"C:\Real17\node.exe", &[r"BUILTIN\Users:(RX)"]);
    m.open(r"C:\Real17\app.js", &["Everyone:(F)"]);
    m.open(r"C:\Real17\log.txt", &["Everyone:(F)"]);
    m.service("gone", r"C:\Removed\old.exe", sys, "0x2", "0x10", None);
    m.service("umlaut", r"C:\Müller\svc.exe", sys, "0x2", "0x10", Some((r"C:\Müller\svc.exe", &["Everyone:(I)(F)"])));
    m.service("config", r"%SystemRoot%\system32\vssvc.exe", r".\bob", "0x3", "0x10", None);
    m.sc.insert("config".into(), "D:(A;;CCDCLCSWRPWPLOCRRC;;;AU)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)".into());
    m.service("regkey", r"%SystemRoot%\system32\vssvc.exe", sys, "0x3", "0x10", None);
    m.keys.insert(r"SYSTEM\CurrentControlSet\Services\regkey".into(), "O:BAG:SYD:PAI(A;CI;KR;;;BU)(A;CI;KA;;;BA)(A;CI;CCDCLCSWRPRC;;;IU)".into());

    let nt = r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint";
    m.set(nt, &[("RestrictDriverInstallationToAdministrators", "REG_DWORD", "0x0"), ("NoWarningNoElevationOnInstall", "REG_DWORD", "0x1")]);
    let wu = r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
    m.set(wu, &[("WUServer", "REG_SZ", "HTTP://wsus.corp.local:8530")]);
    m.set(&format!(r"{wu}\AU"), &[("UseWUServer", "REG_DWORD", "0x1")]);
    for h in ["HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER"] { m.set(&format!(r"{h}\SOFTWARE\Policies\Microsoft\Windows\Installer"), &[("AlwaysInstallElevated", "REG_DWORD", "0x1")]); }
    m.set(&format!(r"{NT}\Winlogon"), &[("DefaultUserName", "REG_SZ", "admin"), ("DefaultPassword", "REG_SZ", "Autumn2026!"), ("AltDefaultPassword", "REG_SZ", "Winter2026!"), ("Shell", "REG_SZ", r"explorer.exe,C:\Kiosk\shell.exe")]);
    m.open(r"C:\Kiosk\shell.exe", USERS_M);
    m.set(r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Lsa", &[("LmCompatibilityLevel", "REG_DWORD", "0x1")]);
    m.set(r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest", &[("UseLogonCredential", "REG_DWORD", "0x1")]);
    m.set(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", &[("LocalAccountTokenFilterPolicy", "REG_DWORD", "0x1"), ("ConsentPromptBehaviorAdmin", "REG_DWORD", "0x0")]);

    m.set(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", &[("Rdl", "REG_SZ", r"rundll32.exe C:\ProgramData\x\t.dll,Start")]);
    m.open(r"C:\ProgramData\x\t.dll", &["Everyone:(F)"]);
    m.set(r"HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", &[("Once", "REG_SZ", r#""C:\Once\o.exe" /q"#)]);
    m.open(r"C:\Once\o.exe", USERS_M);
    m.keys.insert(r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(), "O:SYG:SYD:(A;CI;KR;;;BU)(A;;KW;;;AU)".into());
    m.open(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp", &[r"BUILTIN\Users:(OI)(CI)(F)"]);
    m.set(r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Environment", &[("Path", "REG_EXPAND_SZ", r#"%SystemRoot%\system32;C:\Users\bob\AppData\Local\Programs\Python\Python312\;C:\OldTool\bin;"C:\Program Files\Gone\bin";D:\nothere"#)]);
    m.open(r"C:\Users\bob\AppData\Local\Programs\Python\Python312", &[r"PC\bob:(I)(OI)(CI)(F)"]);
    m.open(r"C:\Program Files\Loose", &[r"BUILTIN\Users:(OI)(CI)(M)"]);

    m.task(r"\Backup", "S-1-5-18", "", "powershell.exe", r#"-File "C:\jobs\backup.ps1" -q"#, "");
    m.open(r"C:\jobs\backup.ps1", USERS_M);
    m.task(r"\Relative", r"CORP\svc-job", "", "cmd.exe", r"/c .\run.cmd", r"C:\work");
    m.open(r"C:\work", &[r"BUILTIN\Users:(OI)(CI)(RX)"]);
    m.open(r"C:\work\run.cmd", &[r"BUILTIN\Users:(RX)", r"BUILTIN\Users:(AD)"]);
    m.task(r"\Own", r"PC\bob", "", r"C:\Me\svc.exe", "", "");

    m.set(r"HKEY_LOCAL_MACHINE\SOFTWARE\TightVNC\Server", &[("Password", "REG_BINARY", "D7A514D8C556AADE"), ("RfbPort", "REG_DWORD", "0x170c")]);
    m.set(r"HKEY_CURRENT_USER\Software\Martin Prikryl\WinSCP 2\Sessions\root@srv", &[("HostName", "REG_SZ", "srv"), ("Password", "REG_SZ", "A35C4A5B")]);
    m.set(r"HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\x", &[("ProxyPassword", "REG_SZ", "hunter2hunter2")]);
    m.set(r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities", &[("corp-private", "REG_DWORD", "0x8")]);
    m.open(r"C:\Windows\System32\config\SAM", &[r"NT AUTHORITY\SYSTEM:(I)(F)", r"BUILTIN\Users:(I)(RX)"]);
    m.file(r"C:\Windows\Panther\Unattend\autounattend.xml", "<AutoLogon>\r\n<Password>\r\n<Value>Setup2026!</Value>\r\n</Password></AutoLogon>");
    m.file(r"C:\ProgramData\Microsoft\Group Policy\History\{6AC1786C-016F-11D2-945F-00C04fB984F9}\Machine\Preferences\Groups\Groups.xml", r#"<Groups><User name="x"><Properties action="U" cpassword="j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw" userName="local\admin"/></User></Groups>"#);
    m.file(r"C:\inetpub\wwwroot\shop\web.config", "<configuration>\r\n<add name=\"db\" connectionString=\"Server=db;User ID=sa;Password=Sa-Passw0rd\" />");
    m.file(r"C:\Users\bob\.aws\credentials", "[default]\naws_secret_access_key = abcdefabcdef\n");
    m.file(r"C:\Users\bob\.docker\config.json", "{\"auths\": {}}");
    m.file(r"C:\Users\bob\.ssh\id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQ\n");
    m.file(r"C:\Users\bob\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt", "dir\r\nnet user svc Passw0rd123 /add\r\n");
    m.file(r"C:\Users\eve\notes.txt", "x");
    let target = lang.target;
    m.text.insert("cmdkey", format!("\r\n    {target}: Domain:interactive=PC\\Administrator\r\n    Type: Domain Password\r\n    User: PC\\Administrator\r\n    \r\n    {target}: Domain:target=TERMSRV/dc01\r\n"));
    m.text.insert("netstat", "  TCP    127.0.0.1:3306         0.0.0.0:0              LISTENING       1234\r\n  TCP    [::1]:5432             [::]:0                 LISTENING       4321\r\n".into());
    m
}

/// What must be found on the weak machine, whatever its language.
const EXPECTED: &[(Severity, &str, &str)] = &[
    (Critical, "Writable binary for service plain", r"C:\App1\svc.exe"), (Critical, "Writable binary for service rxw", r"C:\App2\svc.exe"), (Critical, "Writable binary for service mdc", r"C:\App3\svc.exe"),
    (Critical, "Writable binary for service devs", r"C:\App4\svc.exe"), (Critical, "Writable binary for service domain", r"C:\App5\svc.exe"), (Critical, "Writable binary for service noext", r"C:\App6\agent.exe"),
    (High, "Writable driver for service driver", r"C:\Vendor\kdrv.sys"), (Critical, "Writable binary for service wintemp", r"C:\Windows\Temp\upd.exe"), (Critical, "Writable binary for service progdata", r"C:\ProgramData\Foo\svc.exe"),
    (Low, "Unquoted path in service quoteless", r"C:\Program Files\Acme Tool\svc.exe"), (High, "Unquoted path in service hole", r"C:\Open Dir\My App\svc.exe"), (Critical, "Writable script for service script", r"C:\scripts\run.bat"),
    (Low, "Writable binary for service disabled", r"C:\Dis\svc.exe"), (High, "Writable binary for service lowacct", r"C:\Low\svc.exe"), (High, "Writable directory of service beside", r"C:\App13"),
    (Critical, "Writable library for service dll", r"C:\Vend\s.dll"), (Critical, "Writable script for service nssm", r"C:\Real17\app.js"), (Critical, "Missing binary of service gone can be created", r"C:\Removed\old.exe"),
    (Critical, "Writable binary for service umlaut", r"C:\Müller\svc.exe"), (Critical, "Service config can be reconfigured", "config"), (Critical, "Writable registry key of service regkey", r"HKLM\SYSTEM\CurrentControlSet\Services\regkey"),
    (High, "Users can install printer drivers", r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint"), (High, "WSUS over plain HTTP", r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"),
    (Critical, "AlwaysInstallElevated is on", r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer"), (High, "Autologon password in the registry", r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"),
    (High, "WDigest keeps clear-text passwords in memory", r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"), (Medium, "NTLM version 1 is sent", r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa"),
    (Medium, "Remote local admins get full tokens", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"), (Medium, "UAC elevates without asking", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"),
    (High, "Writable program in Winlogon Shell", r"C:\Kiosk\shell.exe"), (High, "Writable autostart program Rdl", r"C:\ProgramData\x\t.dll"), (High, "Writable autostart program Once", r"C:\Once\o.exe"),
    (High, "Writable registry key with commands for all users", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"), (High, "Writable startup folder", r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"),
    (High, "Writable directory in the machine PATH", r"C:\Users\bob\AppData\Local\Programs\Python\Python312"), (High, "Missing directory in the machine PATH can be created", r"C:\OldTool\bin"), (Medium, "Writable program directory", r"C:\Program Files\Loose"),
    (Critical, "Writable program of task Backup", r"C:\jobs\backup.ps1"), (High, "Writable program of task Relative", r"C:\work\run.cmd"),
    (High, "TightVNC password", r"HKEY_LOCAL_MACHINE\SOFTWARE\TightVNC\Server"), (High, "WinSCP passwords", r"HKEY_CURRENT_USER\Software\Martin Prikryl\WinSCP 2\Sessions\root@srv"), (High, "PuTTY proxy password", r"HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\x"),
    (High, "SNMP community", r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities"), (High, "SAM hive readable by users (CVE-2021-36934)", r"C:\Windows\System32\config\SAM"),
    (High, "Password in an unattended install file", r"C:\Windows\Panther\Unattend\autounattend.xml"), (High, "Password in a web server configuration", r"C:\inetpub\wwwroot\shop\web.config"), (High, "AWS access keys", r"C:\Users\bob\.aws\credentials"),
    (Medium, "SSH private keys without a passphrase", r"C:\Users\bob\.ssh"), (High, "Password in the PowerShell history", r"C:\Users\bob\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"),
    (High, "Saved credentials for another account", r"PC\Administrator"), (Medium, "Profile of another user is readable", r"C:\Users\eve"), (High, "Member of DnsAdmins", r"corp\dnsadmins"),
    (High, "Password in a group policy preference", r"C:\ProgramData\Microsoft\Group Policy\History\{6AC1786C-016F-11D2-945F-00C04fB984F9}\Machine\Preferences\Groups\Groups.xml"),
    (Info, "Services only reachable locally", ""), (Info, "Entries in Credential Manager", ""),
];

#[test]
fn weak_machine_in_four_languages() {
    for lang in [&EN, &DE, &FR, &ES] {
        for server in [false, true] {
            let r = check(&weak(lang, server));
            for (sev, title, target) in EXPECTED { assert_eq!(at(&r, title), Some((*sev, *target)), "{title}\n{:#?}", over(&r, Info)); }
            // The service that runs as the user himself is not worth a word, and neither is his own task.
            assert!(!r.findings.iter().any(|f| f.title.contains("mine") || f.title.contains("Own") || f.target.contains("log.txt") || f.target.contains(r"Gone\bin")));
            for f in r.findings.iter().filter(|f| f.severity >= Medium) {
                assert!(!f.fix.is_empty() && f.detail.len() > 40 && !f.fix.ends_with('…') && !f.detail.ends_with('…'), "{f:#?}");
            }
            let text = serde_json::to_string(&r).unwrap();
            for secret in ["Autumn2026", "Winter2026", "hunter2", "D7A514D8C556AADE", "corp-private", "Setup2026", "Sa-Passw0rd", "Passw0rd123", "abcdefabcdef"] { assert!(!text.contains(secret), "{secret}"); }
        }
    }
}

#[test]
fn secrets_are_shown_on_request() {
    let r = audit(&weak(&EN, false), true, |_, _| ());
    let text = serde_json::to_string(&r).unwrap();
    for secret in ["Autumn2026!", "Winter2026!", "hunter2hunter2", "D7A514D8C556AADE", "corp-private", "Setup2026!", "Sa-Passw0rd", "Passw0rd123"] { assert!(text.contains(secret), "{secret}"); }
}

#[test]
fn elevated_audits_judge_for_normal_users() {
    let mut m = weak(&EN, false);
    m.admin(true);
    let r = check(&m);
    // The whole list applies to every user of the machine, so it stays the same for an administrator.
    for title in ["Writable binary for service plain", "Service config can be reconfigured", "Writable registry key of service regkey", "Password in an unattended install file", "Missing directory in the machine PATH can be created"] { assert!(at(&r, title).is_some(), "{title}"); }
    // Only an administrator can look into another profile, so that says nothing.
    assert_eq!(at(&r, "Profile of another user is readable"), None);
    assert!(!r.findings.iter().any(|f| f.title.starts_with("Se") && f.title.ends_with("Privilege")));
}

#[test]
fn service_accounts() {
    let mut m = Machine::new(&EN, "Windows Server 2022 Datacenter", "21H2", "20348", true);
    m.me = (r"iis apppool\defaultapppool".into(), "S-1-5-82-3006700770-424185619-1745488364-794895919-4004696415".into());
    m.groups = [("Everyone", "S-1-1-0"), (r"BUILTIN\Users", "S-1-5-32-545"), (r"NT AUTHORITY\SERVICE", "S-1-5-6"), (r"NT AUTHORITY\Authenticated Users", "S-1-5-11"), (r"BUILTIN\IIS_IUSRS", "S-1-5-32-568"), (r"Mandatory Label\High Mandatory Level", "S-1-16-12288")].map(|(n, s)| (n.to_string(), s.to_string())).into();
    m.privileges = vec!["SeAssignPrimaryTokenPrivilege", "SeChangeNotifyPrivilege", "SeImpersonatePrivilege"];
    let r = check(&m);
    // A high integrity level is normal for services and does not make them administrators.
    assert_eq!(r.findings.iter().filter(|f| f.severity > Low).map(|f| f.title.as_str()).collect::<Vec<_>>(), ["SeImpersonatePrivilege", "SeAssignPrimaryTokenPrivilege"]);
}

#[test]
fn quiet_where_the_setting_has_no_effect() {
    let mut m = Machine::new(&EN, "Windows 10 Pro", "22H2", "19045", false);
    let wu = r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
    m.set(wu, &[("WUServer", "REG_SZ", "http://wsus.corp.local:8530")]);
    m.set(&format!(r"{wu}\AU"), &[("UseWUServer", "REG_DWORD", "0x0")]);
    m.set(r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Installer", &[("AlwaysInstallElevated", "REG_DWORD", "0x1")]);
    m.set(r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint", &[("RestrictDriverInstallationToAdministrators", "REG_DWORD", "0x0")]);
    m.set(&format!(r"{SVC}\Spooler"), &[("Start", "REG_DWORD", "0x4")]);
    m.open(r"C:\Kiosk\shell.exe", &[r"BUILTIN\Users:(RX)"]);
    m.open(r"C:\Kiosk", &[r"BUILTIN\Users:(OI)(CI)(RX)"]);
    m.set(&format!(r"{NT}\Winlogon"), &[("Shell", "REG_SZ", r"C:\Kiosk\shell.exe"), ("Userinit", "REG_SZ", r"USERINIT.EXE")]);
    let r = check(&m);
    assert_eq!(over(&r, Low), [""; 0]);
    assert_eq!((at(&r, "Users can install printer drivers").unwrap().0, at(&r, "Winlogon Shell is not the default")), (Low, Some((Low, r"C:\Kiosk\shell.exe"))));
}

#[test]
fn blocked_tools_are_told_and_replaced() {
    let mut m = weak(&EN, false);
    m.missing.extend(["powershell", "whoami", "schtasks"]);
    m.open_keys.extend([(r"SYSTEM\CurrentControlSet\Services\regkey".to_string(), acl::SET_VALUE), (r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters".into(), acl::SET_VALUE), (r"SYSTEM\CurrentControlSet\Services\RpcEptMapper".into(), acl::CREATE_SUB_KEY)]);
    m.service("RpcEptMapper", r"%SystemRoot%\system32\svchost.exe -k RPCSS", r"NT AUTHORITY\NetworkService", "0x2", "0x20", None);
    // The files of the task store, in their own encoding.
    let xml = "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Task version=\"1.2\"><RegistrationInfo><URI>\\Stored</URI></RegistrationInfo><Principals><Principal id=\"A\"><UserId>S-1-5-18</UserId></Principal></Principals><Actions><Exec><Command>C:\\App1\\svc.exe</Command></Exec></Actions></Task>";
    m.files.insert(r"C:\Windows\System32\Tasks\Stored".into(), [0xff, 0xfe].into_iter().chain(xml.encode_utf16().flat_map(u16::to_le_bytes)).collect());
    let r = check(&m);
    for title in ["Writable registry key of service regkey", "Writable registry key of service Dnscache", "Keys can be added below service RpcEptMapper", "Writable binary for service plain", "Writable program of task Stored", "Writable directory in the machine PATH"] { assert!(at(&r, title).is_some(), "{title}\n{:#?}", over(&r, Info)); }
    let note = r.findings.iter().find(|f| f.title.starts_with("Some checks are incomplete")).unwrap();
    assert!(note.detail.contains("whoami: not available") && note.detail.contains("schtasks"));

    // With nothing at all there is nothing to claim.
    m.missing.extend(["reg", "icacls", "sc", "cmdkey", "netstat"]);
    m.files.clear();
    assert_eq!(over(&check(&m), Info), [""; 0]);
}

#[test]
fn tasks_by_what_they_gain() {
    let machine = |admin: Option<bool>, enabled: bool| {
        let mut m = Machine::new(&FR, "Windows 10 Pro", "22H2", "19045", false);
        if let Some(elevated) = admin { m.admin(elevated); }
        for (name, user, group, file) in [(r"\Mine", r"PC\bob", "", "mine"), (r"\System", r"AUTORITE NT\Système", "", "system"), (r"\Everybody", "", "S-1-5-32-545", "all"), (r"\Service", "S-1-5-19", "", "service")] {
            m.task(name, user, group, &format!(r"C:\Jobs\{file}.exe"), "", "");
            m.open(&format!(r"C:\Jobs\{file}.exe"), USERS_M);
        }
        m.open(r"C:\Jobs", &[r"BUILTIN\Users:(OI)(CI)(RX)"]);
        if !enabled { let t = m.text.get_mut("tasks").unwrap(); *t = t.replace("<Enabled>true", "<Enabled>false"); }
        let r = check(&m);
        ["Mine", "System", "Everybody", "Service"].map(|n| at(&r, &format!("Writable program of task {n}")).map(|f| f.0))
    };
    assert_eq!(machine(None, true), [None, Some(Critical), Some(High), Some(High)]);
    // A task of a limited administrator that asks for full rights gets them without a prompt.
    assert_eq!(machine(Some(false), true), [Some(Medium), Some(Critical), Some(High), Some(High)]);
    // Seen with full rights, the same task lets every other user become this administrator.
    assert_eq!(machine(Some(true), true), [Some(High), Some(Critical), Some(High), Some(High)]);
    assert_eq!(machine(None, false), [None, Some(Low), Some(Low), Some(Low)]);
}

#[test]
fn versions_and_hotfixes() {
    let line = |m: &Machine, t: &str| check(m).findings.into_iter().find(|f| f.title == t).unwrap().detail;
    let mut m = Machine::new(&EN, "Windows 10 Pro", "24H2", "26100", false);
    assert_eq!(line(&m, "Operating system"), "Windows 11 Pro 24H2 build 26100.2022");
    assert_eq!(line(&m, "Installed hotfixes"), "KB5043080 KB5044285");
    m.missing.insert("powershell");
    assert!(line(&m, "Installed hotfixes").contains("The build number 26100.2022 tells"));
    let old = Machine::new(&EN, "Windows Server 2019 Standard", "1809", "17763", true);
    assert_eq!((line(&old, "Operating system"), line(&old, "Installed hotfixes")), ("Windows Server 2019 Standard 1809 build 17763.2022".into(), "KB5044020 KB5044273".into()));
}

#[test]
fn local_services_are_named() {
    let r = check(&weak(&EN, false));
    assert_eq!(r.findings.iter().find(|f| f.title == "Services only reachable locally").unwrap().detail, "127.0.0.1:3306 (mysqld.exe, pid 1234), [::1]:5432 (pid 4321)");
}

#[test]
fn shadow_copies_make_the_hive_critical() {
    let mut m = weak(&EN, false);
    m.file(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Windows\System32\config\SAM", "regf");
    assert_eq!(at(&check(&m), "SAM hive readable by users (CVE-2021-36934)").unwrap().0, Critical);
}

#[test]
fn groups_and_silent_elevation() {
    let mut m = Machine::new(&DE, "Windows 10 Pro", "22H2", "19045", false);
    m.admin(false);
    for (n, s) in [(r"CORP\Domänen-Admins", "S-1-5-21-1-2-3-512"), (r"CORP\Unternehmensadministratoren", "S-1-5-21-1-2-3-519"), (r"CORP\Richtlinien-Ersteller-Besitzer", "S-1-5-21-1-2-3-520"), (r"CORP\x", "S-1-5-21-1-2-3-1512"), (r"VORDEFINIERT\Remotedesktopbenutzer", "S-1-5-32-555")] { m.group(n, s); }
    m.set(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", &[("ConsentPromptBehaviorAdmin", "REG_DWORD", "0x0")]);
    let r = check(&m);
    assert_eq!(at(&r, "Member of Domain Admins"), Some((Critical, r"corp\domänen-admins")));
    assert_eq!((at(&r, "Member of Enterprise Admins").unwrap().0, at(&r, "Member of Group Policy Creator Owners").unwrap().0, at(&r, "Member of Remote Desktop Users").unwrap().0), (Critical, High, Info));
    assert!(r.findings.iter().find(|f| f.title == "Member of Administrators").unwrap().detail.contains("elevation is silent"));
    assert!(!r.findings.iter().any(|f| f.target == r"corp\x"));
}

#[test]
fn system_directories() {
    let m = Machine::new(&EN, "Windows 10 Pro", "22H2", "19045", false);
    let cx = Cx::new(&m, false);
    for yes in [r"C:\Windows\System32\x.exe", r"c:\windows\SysWOW64\a\b.dll", r"C:\Windows\system32", r"C:\Windows\System32\tasksched\x"] { assert!(cx.system_file(yes), "{yes}"); }
    for no in [r"C:\Windows\Temp\x.exe", r"C:\Windows\Tasks\x.exe", r"D:\Apps\Windows\System32\svc.exe", r"C:\Windows\System32\..\Temp\x.exe", r"C:\Windows\System32\Tasks\x", r"C:\Windows\System32\spool\drivers\color\x.exe", r"C:\Windows\System32evil\x.exe", r"C:\Windows2\System32\x"] { assert!(!cx.system_file(no), "{no}"); }
}

/// A machine whose tools and files print damaged and hostile text.
struct Noisy(Machine, Mutex<fastrand::Rng>);

impl Noisy {
    fn garble(&self, s: String) -> String {
        let mut rng = self.1.lock().unwrap();
        let bad: Vec<char> = "\x1b\u{202e}\0\"'%\\/:;()<>|*? \r\n\u{fffd}üß𝕏&#,=.".chars().collect();
        let mut c: Vec<char> = s.chars().collect();
        for _ in 0..c.len() / 60 {
            let i = rng.usize(..c.len());
            match rng.u8(..6) {
                0 => c.truncate(i.max(1)),
                1 => { let bit: Vec<char> = c[i..].iter().take(40).copied().collect(); c.splice(i..i, bit); }
                2 => { c.drain(i..(i + 30).min(c.len())); if c.is_empty() { break; } }
                _ => c[i] = rng.choice(&bad).copied().unwrap(),
            }
        }
        c.into_iter().collect()
    }
}

impl Sys for Noisy {
    fn run(&self, tool: &'static str, args: &[&str]) -> Option<String> { self.0.run(tool, args).map(|t| self.garble(t)) }
    fn var(&self, name: &str) -> Option<String> { self.0.var(name).map(|v| self.garble(v)) }
    fn read(&self, path: &str, cap: usize) -> Option<Vec<u8>> { self.0.read(path, cap).map(|b| self.garble(sys::text(&b)).into_bytes()) }
    fn list(&self, dir: &str) -> Option<Vec<(String, bool)>> { self.0.list(dir).map(|l| l.into_iter().map(|(n, d)| (self.garble(n), d)).collect()) }
    fn exists(&self, path: &str) -> Option<bool> { self.0.exists(path) }
    fn key_rights(&self, _: &str) -> u32 { self.1.lock().unwrap().u32(..) }
    fn failures(&self) -> Vec<String> { vec![] }
}

#[test]
fn damaged_output_is_survived_and_cleaned() {
    let mut found = 0;
    for seed in 0..60 {
        let r = audit(&Noisy(weak(&DE, seed % 2 == 0), Mutex::new(fastrand::Rng::with_seed(seed))), seed % 3 == 0, |_, _| ());
        found += r.findings.len();
        for f in &r.findings {
            for t in [&f.title, &f.detail, &f.target, &f.fix] { assert!(!t.contains(|c: char| c.is_control() || c == '\u{202e}'), "{seed}: {f:?}"); }
        }
    }
    assert!(found > 600, "{found}");
}

#[test]
fn advice_is_never_cut_off() {
    for n in [100, 120, 121, 5000] {
        let f = Finding::new(High, "x", "x", "x", "x").fix(lock_down(&"ü".repeat(n), true));
        assert!(f.fix.ends_with("*S-1-5-11") && f.fix.contains("<path>") == (n > 120), "{}", f.fix);
    }
}

#[test]
fn masks() {
    assert_eq!((mask("hunter2hunter2", false), mask("short", false), mask("", false), mask("äöü", true)), ("hun****".into(), "s****".into(), "****".into(), "äöü".into()));
}

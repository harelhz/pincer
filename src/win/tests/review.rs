//! Regression tests for mistakes that an independent review found.
use super::*;
use std::time::Duration;

fn win10() -> Machine { Machine::new(&EN, "Windows 10 Pro", "22H2", "19045", false) }
fn titles(r: &Report, s: Severity) -> Vec<&str> { r.findings.iter().filter(|f| f.severity > s).map(|f| f.title.as_str()).collect() }
fn detail<'r>(r: &'r Report, title: &str) -> &'r str { r.findings.iter().find(|f| f.title == title).map_or("", |f| f.detail.as_str()) }

#[test]
fn groups_that_the_token_lacks_give_nothing() {
    // A web application pool is not logged on interactively.
    let mut m = win10();
    m.groups.retain(|g| g.1 != "S-1-5-4");
    m.service("inter", r"C:\Inter\svc.exe", "LocalSystem", "0x2", "0x10", Some((r"C:\Inter\svc.exe", &[r"NT AUTHORITY\INTERACTIVE:(M)"])));
    m.open(r"C:\Inter", &[r"BUILTIN\Users:(RX)"]);
    assert_eq!(over(&check(&m), Low), [""; 0]);
    // An administrator asks for the others, who are.
    m.admin(true);
    assert_eq!(titles(&check(&m), Low), ["Writable binary for service inter"]);
}

#[test]
fn one_directory_is_judged_by_its_worst_program() {
    let mut m = win10();
    for (name, start) in [("a", "0x4"), ("b", "0x2")] { m.service(name, &format!(r"C:\Shared\{name}.exe"), "LocalSystem", start, "0x10", Some((&format!(r"C:\Shared\{name}.exe"), &[r"BUILTIN\Users:(RX)"]))); }
    m.open(r"C:\Shared", &[r"BUILTIN\Users:(OI)(CI)(RX)", r"BUILTIN\Users:(CI)(WD,AD)"]);
    let r = check(&m);
    assert_eq!(r.findings.iter().filter(|f| f.target == r"C:\Shared").map(|f| (f.severity, f.title.as_str())).collect::<Vec<_>>(), [(High, "Writable directory of service b")]);
}

#[test]
fn one_directory_is_told_once() {
    let mut m = win10();
    for n in ["a", "b", "c"] {
        m.open(&format!(r"C:\Jobs\{n}.exe"), &[r"BUILTIN\Users:(RX)"]);
        m.task(&format!(r"\{n}"), if n == "b" { "S-1-5-18" } else { "S-1-5-19" }, "", &format!(r"C:\Jobs\{n}.exe"), "", "");
        m.set(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run", &[(n, "REG_SZ", &format!(r"C:\Jobs\{n}.exe"))]);
    }
    m.open(r"C:\Jobs", &[r"BUILTIN\Users:(OI)(CI)(RX)", r"BUILTIN\Users:(CI)(WD,AD)"]);
    let r = check(&m);
    for c in ["tasks", "autostart"] { assert_eq!(r.findings.iter().filter(|f| f.category == c && f.target == r"C:\Jobs").count(), 1, "{c}: {:#?}", over(&r, Low)); }
}

#[test]
fn programs_of_an_administrator_matter_to_others() {
    // Seen by the administrator himself: normal users can still take over his account.
    let mut m = win10();
    m.admin(true);
    m.task(r"\Own", r"PC\bob", "", r"C:\Own\job.exe", "", "");
    m.open(r"C:\Own\job.exe", USERS_M);
    m.service("ownsvc", r"C:\Own\svc.exe", r".\bob", "0x2", "0x10", Some((r"C:\Own\svc.exe", USERS_M)));
    let r = check(&m);
    assert!(at(&r, "Writable program of task Own").is_some() && at(&r, "Writable binary for service ownsvc").is_some(), "{:#?}", over(&r, Low));
}

#[test]
fn new_keys_below_image_options_are_enough() {
    let mut m = win10();
    m.keys.insert(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options".into(), "O:SYG:SYD:(A;CI;KR;;;BU)(A;;LC;;;AU)".into());
    m.set(&format!(r"{NT}\Image File Execution Options"), &[]);
    assert!(titles(&check(&m), Medium).iter().any(|t| t.contains("registry key")), "{:#?}", over(&check(&m), Low));
}

#[test]
fn consent_levels() {
    for (level, always) in [("0x1", true), ("0x2", true), ("0x3", true), ("0x4", true), ("0x5", false)] {
        let mut m = win10();
        m.admin(false);
        m.set(r"HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System", &[("ConsentPromptBehaviorAdmin", "REG_DWORD", level)]);
        assert_eq!(detail(&check(&m), "Member of Administrators").contains("always ask"), always, "{level}");
    }
}

#[test]
fn snmp_rights() {
    for (right, sev) in [("0x1", None), ("0x2", None), ("0x4", Some(Medium)), ("0x8", Some(High)), ("0x10", Some(High))] {
        let mut m = win10();
        m.set(r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\SNMP\Parameters\ValidCommunities", &[("corp-read", "REG_DWORD", right)]);
        assert_eq!(at(&check(&m), "SNMP community").map(|f| f.0), sev, "{right}");
    }
}

#[test]
fn advice_never_breaks_windows() {
    // Resetting the list of a directory that everything shares would do more harm than the finding.
    let mut m = win10();
    m.service("temp", r"C:\Windows\Temp\upd.exe", "LocalSystem", "0x2", "0x10", Some((r"C:\Windows\Temp\upd.exe", &[r"BUILTIN\Users:(RX)"])));
    m.service("root", r"C:\svc.exe", "LocalSystem", "0x2", "0x10", Some((r"C:\svc.exe", &[r"BUILTIN\Users:(RX)"])));
    m.open(r"C:\", &[r"BUILTIN\Users:(OI)(CI)(RX)", r"BUILTIN\Users:(WD,AD)"]);
    m.task(r"\data", "S-1-5-18", "", r"C:\ProgramData\job.exe", "", "");
    m.open(r"C:\ProgramData\job.exe", &[r"BUILTIN\Users:(RX)"]);
    let r = check(&m);
    for dir in [r"C:\Windows\Temp", r"C:\", r"C:\ProgramData"] {
        let f = r.findings.iter().find(|f| f.target == dir && f.title.contains("irectory")).unwrap_or_else(|| panic!("{dir}: {:#?}", over(&r, Low)));
        assert!(!f.fix.contains("icacls") && f.fix.contains("Move"), "{f:#?}");
    }
}

#[test]
fn pieces_of_unquoted_paths() {
    let mut m = win10();
    m.service("dots", r"C:\Open\Tool 2.0 beta\svc.exe", "LocalSystem", "0x2", "0x10", Some((r"C:\Open\Tool 2.0 beta\svc.exe", &[r"BUILTIN\Users:(RX)"])));
    m.open(r"C:\Open\Tool 2.0 beta", &[r"BUILTIN\Users:(RX)"]);
    m.open(r"C:\Open", &[r"BUILTIN\Users:(RX)", r"BUILTIN\Users:(WD)"]);
    assert!(detail(&check(&m), "Unquoted path in service dots").starts_with(r"C:\Open\Tool.exe would run"));
    // Without an extension of its own, only what has no dot gets one.
    let mut m = win10();
    m.service("dots", r"C:\Open\Tool2.0 beta\svc.exe", "LocalSystem", "0x2", "0x10", Some((r"C:\Open\Tool2.0 beta\svc.exe", &[r"BUILTIN\Users:(RX)"])));
    m.open(r"C:\Open\Tool2.0 beta", &[r"BUILTIN\Users:(RX)"]);
    m.open(r"C:\Open", &[r"BUILTIN\Users:(RX)", r"BUILTIN\Users:(WD)"]);
    assert!(detail(&check(&m), "Unquoted path in service dots").starts_with(r"C:\Open\Tool2.0 would run"), "{:#?}", over(&check(&m), Info));
}

#[test]
fn program_without_extension_and_with_arguments() {
    let mut m = win10();
    m.service("bare", r"C:\Bare\agent run fast", "LocalSystem", "0x2", "0x10", Some((r"C:\Bare\agent.exe", USERS_M)));
    m.open(r"C:\Bare", &[r"BUILTIN\Users:(OI)(CI)(RX)"]);
    let r = check(&m);
    assert_eq!(at(&r, "Writable binary for service bare"), Some((Critical, r"C:\Bare\agent.exe")), "{:#?}", over(&r, Info));
    // Its arguments are no path with spaces.
    assert_eq!(at(&r, "Unquoted path in service bare"), None);
}

#[test]
fn administrator_without_known_privileges() {
    let mut m = win10();
    m.admin(true);
    m.privileges.clear();
    let r = check(&m);
    assert!(!detail(&r, "Running as administrator").contains("with ."), "{}", detail(&r, "Running as administrator"));
}

#[test]
fn answer_file_is_told_once() {
    let mut m = win10();
    m.file(r"C:\Windows\Panther\unattend.xml", "<Password><Value>Setup2026!</Value></Password>");
    m.set(r"HKEY_LOCAL_MACHINE\SYSTEM\Setup", &[("UnattendFile", "REG_SZ", r"C:\WINDOWS\panther\Unattend.xml")]);
    assert_eq!(titles(&check(&m), Low), ["Password in an unattended install file"]);
}

#[test]
fn long_text_takes_no_time() {
    let n = 1 << 20;
    for (what, text) in [("path", format!(r"C:\{}", "a.".repeat(n / 2))), ("plain", "a".repeat(n)), ("percent", "%".repeat(n)), ("quotes", "\" ".repeat(n / 2)), ("spaces", format!(r"C:\{}", " x".repeat(n / 2)))] {
        let t = Instant::now();
        let _ = (parse::code_paths(&text), parse::image_path(&text), parse::unescape(&text));
        assert!(t.elapsed() < Duration::from_secs(3), "{what}: {:?}", t.elapsed());
    }
    for (what, text) in [("entities", "&".repeat(n)), ("elements", "<A>".repeat(n / 3)), ("open", "<A".repeat(n / 2))] {
        let t = Instant::now();
        let _ = (parse::unescape(&text), parse::elements(&text, "A"));
        assert!(t.elapsed() < Duration::from_secs(3), "{what}: {:?}", t.elapsed());
    }
}

/// A machine where some calls of a tool get no answer, for example because they took too long.
struct Deaf(Machine, &'static [&'static str]);
impl Sys for Deaf {
    fn run(&self, tool: &'static str, args: &[&str]) -> Option<String> { if self.1.iter().any(|d| args.last() == Some(d)) { None } else { self.0.run(tool, args) } }
    fn var(&self, name: &str) -> Option<String> { self.0.var(name) }
    fn read(&self, path: &str, cap: usize) -> Option<Vec<u8>> { self.0.read(path, cap) }
    fn list(&self, dir: &str) -> Option<Vec<(String, bool)>> { self.0.list(dir) }
    fn exists(&self, path: &str) -> Option<bool> { self.0.exists(path) }
    fn key_rights(&self, key: &str) -> u32 { self.0.key_rights(key) }
    fn failures(&self) -> Vec<String> { vec!["reg: took too long".into()] }
}

#[test]
fn a_lost_answer_is_not_taken_for_a_default() {
    let machine = || {
        let mut m = win10();
        m.service("low", r"C:\Low\svc.exe", r"NT AUTHORITY\LocalService", "0x4", "0x10", Some((r"C:\Low\svc.exe", USERS_M)));
        m.service("drv", r"\??\C:\Low\drv.sys", "", "0x1", "0x1", Some((r"C:\Low\drv.sys", USERS_M)));
        m
    };
    let r = audit(&Deaf(machine(), &["ObjectName", "Start", "Type"]), false, |_, _| ());
    let service = detail(&r, "Writable binary for service low");
    assert!(service.contains("an unknown account") && service.contains("unknown start type") && !service.contains("SYSTEM"), "{service}");
    assert_eq!(at(&r, "Writable binary for service low").unwrap().0, High);
    assert!(detail(&r, "Writable driver for service drv").contains("part of the kernel"));
}

#[test]
fn new_services_in_the_registry() {
    let mut m = win10();
    m.set(SVC, &[]);
    m.keys.insert(r"SYSTEM\CurrentControlSet\Services".into(), "O:SYG:SYD:(A;CI;KR;;;BU)(A;;LC;;;AU)(A;CI;KA;;;BA)".into());
    assert_eq!(at(&check(&m), "You can add services in the registry"), Some((Critical, r"HKLM\SYSTEM\CurrentControlSet\Services")));
    // The same where only Windows itself can be asked.
    let mut m = win10();
    m.missing.insert("powershell");
    m.open_keys.insert(r"SYSTEM\CurrentControlSet\Services".into(), acl::CREATE_SUB_KEY);
    assert!(at(&check(&m), "You can add services in the registry").is_some());
}

#[test]
fn letters_that_the_console_lacks_are_told() {
    let note = |m: &Machine| detail(&check(m), "Some checks are incomplete because Windows tools did not answer").to_string();
    let mut m = win10();
    assert_eq!(note(&m), "");
    m.service("hebrew", r"C:\????\svc.exe", "LocalSystem", "0x2", "0x10", None);
    assert!(note(&m).contains("chcp 65001"), "{}", note(&m));
    // A group of question marks may be any group, so it matches none.
    let mut m = win10();
    m.group(r"CORP\?????", "S-1-5-21-1-2-3-1190");
    m.service("x", r"C:\X\svc.exe", "LocalSystem", "0x2", "0x10", Some((r"C:\X\svc.exe", &[r"CORP\?????:(F)"])));
    m.open(r"C:\X", &[r"BUILTIN\Users:(RX)"]);
    assert!(note(&m).contains("chcp 65001") && at(&check(&m), "Writable binary for service x").is_none());
}

#[test]
fn registry_lists_that_never_came() {
    // An administrator can open every key, so there is no other way to find out.
    let mut m = win10();
    m.admin(true);
    m.missing.insert("powershell");
    assert!(detail(&check(&m), "Some checks are incomplete because Windows tools did not answer").contains("powershell"));
}

#[test]
fn commands_in_advice_work_in_powershell() {
    // Brackets and semicolons are syntax there, and `sc` writes a file.
    let mut m = weak(&EN, false);
    m.sc.insert("scmanager".into(), "D:(A;;CCDC;;;AU)(A;;KA;;;BA)".into());
    let r = check(&m);
    let cut = |s: &str| s.split('"').step_by(2).collect::<String>();
    let (mut icacls, mut sc) = (0, 0);
    for f in &r.findings {
        for (word, n) in [("icacls \"", &mut icacls), ("sc.exe sdset", &mut sc)] {
            let Some(i) = f.fix.find(word) else { continue };
            *n += 1;
            assert!(!cut(&f.fix[i..]).contains(['(', ';', '|', '{', '$']), "{}", f.fix);
        }
        assert!(!f.fix.contains("sc sd") && !f.detail.contains("sc sd"), "{f:?}");
    }
    assert!(icacls > 10 && sc == 2, "{icacls} {sc}");
    let f = r.findings.iter().find(|f| f.title == "Unquoted path in service hole").unwrap();
    assert!(f.fix.contains(r"HKLM\SYSTEM\CurrentControlSet\Services\hole in regedit") && !f.fix.contains("sc config"), "{f:?}");
}

#[test]
fn a_file_that_can_be_deleted_is_protected_by_its_directory() {
    let mut m = win10();
    m.service("del", r"C:\Del\svc.exe", "LocalSystem", "0x2", "0x10", Some((r"C:\Del\svc.exe", &[r"BUILTIN\Users:(RX)"])));
    m.open(r"C:\Del", &[r"BUILTIN\Users:(OI)(CI)(RX)", r"BUILTIN\Users:(CI)(WD,AD,DC)"]);
    let r = check(&m);
    let f = r.findings.iter().find(|f| f.title == "Writable binary for service del").unwrap();
    assert!(f.detail.contains("delete it and put another file in its place") && f.fix.contains("icacls \"C:\\Del\" "), "{f:#?}");
}

#[test]
fn tasks_of_the_system_seen_by_the_system() {
    let mut m = win10();
    m.admin(true);
    m.me = (r"nt authority\system".into(), "S-1-5-18".into());
    m.task(r"\Job", "S-1-5-18", "", r"C:\Job\job.exe", "", "");
    m.open(r"C:\Job\job.exe", USERS_M);
    assert_eq!(at(&check(&m), "Writable program of task Job"), Some((Critical, r"C:\Job\job.exe")));
}

#[test]
fn services_that_may_never_start_again() {
    let machine = |start: &str, rights: &str| {
        let mut m = win10();
        m.service("late", r"C:\Late\svc.exe", "LocalSystem", start, "0x10", Some((r"C:\Late\svc.exe", USERS_M)));
        m.sc.insert("late".into(), format!("D:(A;;{rights};;;AU)(A;;KA;;;BA)"));
        let r = check(&m);
        (at(&r, "Writable binary for service late").unwrap().0, detail(&r, "Writable binary for service late").to_string())
    };
    let (sev, text) = machine("0x3", "CCLCSWLORC");
    assert!(sev == High && text.contains("You may not start it yourself"), "{text}");
    let (sev, text) = machine("0x3", "CCLCSWRPLORC");
    assert!(sev == Critical && text.contains("You may start it yourself"), "{text}");
    assert_eq!(machine("0x2", "CCLCSWLORC").0, Critical);
}

#[test]
fn drivers_need_a_signature() {
    let r = check(&weak(&EN, false));
    assert!(detail(&r, "Writable driver for service driver").contains("signed one with a known hole"));
    assert!(!detail(&r, "Writable binary for service plain").contains("signed"));
}

#[test]
fn printer_prompts() {
    for (value, want) in [("0x0", Medium), ("0x1", High), ("0x2", High)] {
        let mut m = win10();
        m.set(r"HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint", &[("RestrictDriverInstallationToAdministrators", "REG_DWORD", "0x0"), ("UpdatePromptSettings", "REG_DWORD", value)]);
        assert_eq!(at(&check(&m), "Users can install printer drivers").unwrap().0, want, "{value}");
    }
}

#[test]
fn domain_controllers_have_no_local_administrator() {
    for (kind, told) in [("WinNT", true), ("ServerNT", true), ("LanmanNT", false)] {
        let mut m = Machine::new(&EN, "Windows Server 2022 Standard", "21H2", "20348", true);
        m.set(r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", &[("Domain", "REG_SZ", "corp.local")]);
        m.set(r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\ProductOptions", &[("ProductType", "REG_SZ", kind)]);
        assert_eq!(at(&check(&m), "The local administrator password is not managed").is_some(), told, "{kind}");
    }
}

#[test]
fn support_depends_on_the_edition() {
    let ended = |build: &str, edition: &str, server: bool| {
        let mut m = Machine::new(&EN, "Windows 10", "x", build, server);
        m.set(NT, &[("EditionID", "REG_SZ", edition)]);
        at(&check(&m), "This Windows version gets no free updates any more").map(|f| f.0)
    };
    // The server of the same build was supported for seven years more than the client.
    let mut m = Machine::new(&EN, "Windows Server 2012", "x", "9200", true);
    assert!(detail(&check(&m), "This Windows version gets no free updates any more").contains("ended on 2023-10-10"));
    m.set(NT, &[("InstallationType", "REG_SZ", "Client"), ("EditionID", "REG_SZ", "Professional")]);
    assert!(detail(&check(&m), "This Windows version gets no free updates any more").contains("ended on 2016-01-12"));
    // Dates long past, so that this test does not change with the calendar.
    assert_eq!((ended("17763", "Professional", false), ended("17763", "ServerStandard", true)), (Some(Low), None));
    assert_eq!((ended("16299", "Enterprise", false), ended("7601", "Professional", false), ended("99999", "Professional", false)), (Some(Low), Some(Medium), None));
}

#[test]
fn credentials_by_name() {
    let mut m = win10();
    m.text.insert("cmdkey", "    Target: LegacyGeneric:target=msteams_adalsso/adal_context_0\r\n    Target: LegacyGeneric:target=teamsIv/teams\r\n    Target: LegacyGeneric:target=git:https://teams.example\r\n    Target: Domain:interactive=CORP\\John Doe\r\n".into());
    m.set(r"HKEY_CURRENT_USER\Software\TigerVNC\WinVNC4", &[("Password", "REG_BINARY", "D7A514D8C556AADE")]);
    m.file(r"C:\inetpub\wwwroot\api\appsettings.Production.JSON", "{\n \"Smtp\": {\n  \"Password\": \"hunter22\",");
    m.file(r"C:\Users\bob\.ssh\work.ppk", "PuTTY-User-Key-File-3: ssh-ed25519\r\nEncryption: none\r\nComment: x\r\n");
    m.file(r"C:\Users\bob\.ssh\safe.ppk", "PuTTY-User-Key-File-3: ssh-ed25519\r\nEncryption: aes256-cbc\r\nComment: x\r\n");
    let r = check(&m);
    assert_eq!(detail(&r, "Entries in Credential Manager"), "git:https://teams.example (LegacyGeneric)");
    // The name has a space, so without quotes the command would not work.
    assert!(detail(&r, "Saved credentials for another account").contains("/user:\"CORP\\John Doe\" cmd"));
    assert!(at(&r, "TigerVNC password").is_some() && at(&r, "Password in a web server configuration").is_some());
    let keys = detail(&r, "SSH private keys without a passphrase");
    assert!(keys.contains("work.ppk") && !keys.contains("safe.ppk"), "{keys}");
}

#[test]
fn each_key_with_its_own_abuse() {
    for (key, word) in [(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment", "missing DLL"), (r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", "AppInit_DLLs"), (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", "when they log on")] {
        let mut m = win10();
        m.set(&format!(r"HKEY_LOCAL_MACHINE\{key}"), &[]);
        m.keys.insert(key.into(), "O:SYG:SYD:(A;CI;KR;;;BU)(A;;KW;;;AU)".into());
        let r = check(&m);
        assert!(detail(&r, "Writable registry key with commands for all users").contains(word), "{key}: {:#?}", over(&r, Low));
    }
}

#[test]
fn files_of_programs_without_a_login() {
    let list = |p: &str| format!("<ns:SiteLists><SiteList><HttpSite Name=\"McAfeeHttp\"><UserName></UserName><Password Encrypted=\"1\">{p}</Password></HttpSite></SiteList></ns:SiteLists>");
    // An SQLite database starts with a binary header, so it looks like UTF-16.
    let db = |rows: &str| format!("SQLite format 3\0\u{10}\0\u{1}\u{1}\0@{}CREATE TABLE \"credentials\" (account_id TEXT PRIMARY KEY, value BLOB){}{rows}", "\0".repeat(400), "\0".repeat(800));
    for (site, rows, want) in [("f2mwBTzPQdtnY6QNOsVexH9psAU8z0HbZ2OkDTrFXsR/abAFPM9B3Q==", "", false), ("jWbTyS7BL1Hj7PkO5Di/QhhYmcGj5cOoZ2OkDTrFXsR/abAFPM9B3Q==", "bob@example.com{\n  \"refresh_token\": \"1//0gabcdef\"}", true)] {
        let mut m = win10();
        m.file(r"C:\ProgramData\McAfee\Common Framework\SiteList.xml", &list(site));
        m.file(r"C:\Users\bob\AppData\Roaming\gcloud\credentials.db", &db(rows));
        let r = check(&m);
        for t in ["Password in the McAfee site list", "Google Cloud credentials"] { assert_eq!(at(&r, t).is_some(), want, "{t}: {:#?}", over(&r, Low)); }
    }
}

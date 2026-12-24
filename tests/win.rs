//! The Windows audit from end to end with real processes: small scripts with the
//! names of the Windows tools print what those print, in the code page of the
//! console. The rules themselves are tested in src/win/tests.rs.
#![cfg(unix)]
use pincer::report::{Report, Severity::*};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

/// Runs only as a child process of the tests below, with the fake tools as its whole PATH.
#[test]
fn child() {
    let Some(out) = std::env::var_os("PINCER_WIN_REPORT") else { return };
    if let Some(ms) = std::env::var("PINCER_WIN_STOP").ok().and_then(|s| s.parse().ok()) {
        std::thread::spawn(move || { std::thread::sleep(Duration::from_millis(ms)); pincer::stop::request(); });
    }
    pincer::win::run(false).save(Path::new(&out)).unwrap();
}

struct Fake { dir: PathBuf }

impl Fake {
    /// `reg` and the others print the file that belongs to their arguments, or nothing.
    fn new(name: &str) -> Self {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("win-{name}"));
        for d in ["bin", "out", "cwd"] { std::fs::create_dir_all(dir.join(d)).unwrap(); }
        let f = Self { dir };
        for t in ["reg", "icacls", "whoami", "sc", "schtasks", "cmdkey", "netstat", "tasklist", "wmic", "powershell"] { f.tool(t, "exit 1"); }
        f
    }
    fn tool(&self, name: &str, body: &str) {
        let p = self.dir.join("bin").join(name);
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    /// A tool with an answer for each of some patterns of arguments. Lines end like on Windows, letters are in code page 850.
    fn answers(&self, name: &str, list: &[(&str, &str)]) {
        let mut body = String::from("case \"$*\" in\n");
        for (i, (args, text)) in list.iter().enumerate() {
            let file = self.dir.join("out").join(format!("{name}{i}"));
            let bytes: Vec<u8> = text.replace('\n', "\r\n").chars().map(|c| match c { 'ä' => 0x84, 'Ä' => 0x8e, 'ü' => 0x81, c => u8::try_from(c).unwrap() }).collect();
            std::fs::write(&file, bytes).unwrap();
            body += &format!("{args}) exec /bin/cat '{}';;\n", file.display());
        }
        self.tool(name, &(body + "esac\nexit 1"));
    }
    /// A file whose name is a Windows path, in the directory where the audit runs.
    fn file(&self, path: &str, text: &str) { std::fs::write(self.dir.join("cwd").join(path), text).unwrap(); }
    fn run(&self, stop: Option<u64>, more: &[(&str, &str)]) -> (Report, String, Duration) {
        let out = self.dir.join("report.json");
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", "child", "--nocapture"]).env_clear().current_dir(self.dir.join("cwd")).env("PATH", self.dir.join("bin")).env("PINCER_WIN_REPORT", &out);
        c.envs([("SystemRoot", r"C:\Windows"), ("USERPROFILE", r"C:\Users\bob"), ("USERNAME", "bob"), ("USERDOMAIN", "PC"), ("COMPUTERNAME", "PC")]).envs(more.iter().copied());
        if let Some(ms) = stop { c.env("PINCER_WIN_STOP", ms.to_string()); }
        let t = Instant::now();
        let Output { status, stdout, stderr } = c.output().unwrap();
        assert!(status.success(), "{}", String::from_utf8_lossy(&stderr));
        (serde_json::from_slice(&std::fs::read(out).unwrap()).unwrap(), String::from_utf8(stdout).unwrap(), t.elapsed())
    }
}

const WHO: &[(&str, &str)] = &[
    ("/user*", "\"pc\\bob\",\"S-1-5-21-1-2-3-1002\"\n"),
    ("/groups*", "\"Jeder\",\"Bekannte Gruppe\",\"S-1-1-0\",\"x\"\n\"VORDEFINIERT\\Benutzer\",\"Alias\",\"S-1-5-32-545\",\"x\"\n\"NT-AUTORITÄT\\Authentifizierte Benutzer\",\"Bekannte Gruppe\",\"S-1-5-11\",\"x\"\n"),
    ("/priv*", "\"SeChangeNotifyPrivilege\",\"Beschreibung\",\"Aktiviert\"\n"),
];

fn german(name: &str) -> Fake {
    let f = Fake::new(name);
    f.answers("whoami", WHO);
    let svc = r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services";
    f.answers("reg", &[
        ("*'/s /v ImagePath'", &format!("\n{svc}\\Dienst\n    ImagePath    REG_EXPAND_SZ    \"C:\\Müller\\svc.exe\" -k\n\n{svc}\\EventLog\n    ImagePath    REG_EXPAND_SZ    %SystemRoot%\\System32\\svchost.exe -k x\n\nSuchergebnisse: 2 übereinstimmende Zeichenfolge(n) gefunden.\n")),
        ("*'/s /v ObjectName'", &format!("\n{svc}\\Dienst\n    ObjectName    REG_SZ    LocalSystem\n\n{svc}\\EventLog\n    ObjectName    REG_SZ    NT AUTHORITY\\LocalService\n")),
        ("*'/s /v Start'", &format!("\n{svc}\\Dienst\n    Start    REG_DWORD    0x2\n")),
        ("*'NT\\CurrentVersion'", "\nHKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\n    ProductName    REG_SZ    Windows 10 Pro\n    CurrentBuild    REG_SZ    26100\n    DisplayVersion    REG_SZ    24H2\n\n"),
    ]);
    f.answers("icacls", &[("*ller?svc.exe", "C:\\Müller\\svc.exe NT-AUTORITÄT\\SYSTEM:(I)(F)\n                  VORDEFINIERT\\Benutzer:(I)(RX,W)\n\n1 Dateien erfolgreich verarbeitet, bei 0 Dateien ist ein Verarbeitungsfehler aufgetreten.\n")]);
    f.answers("sc", &[("'sdshow EventLog'", "\nD:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)\n")]);
    f
}

#[test]
fn german_console() {
    let f = german("german");
    f.file(r"C:\Windows\Panther\unattend.xml", "<x><AdministratorPassword>\r\n<Value>Geheim\x1b[31m2026!</Value></AdministratorPassword></x>");
    let (rep, text, _) = f.run(None, &[]);
    let got: Vec<_> = rep.findings.iter().filter(|f| f.severity > Info).map(|f| (f.severity, f.title.as_str(), f.target.as_str())).collect();
    assert_eq!(got, [
        (Critical, "Service EventLog can be reconfigured", "EventLog"), (Critical, "Writable binary for service Dienst", r"C:\Müller\svc.exe"),
        (High, "Password in an unattended install file", r"C:\Windows\Panther\unattend.xml"),
    ]);
    assert!(text.contains("Windows 11 Pro 24H2 build 26100") && text.contains(r"VORDEFINIERT\Benutzer:(I)(RX,W)") && text.contains("fix: "));
    // The summary gives the order and what to do, and leaves the explanation to the sections above.
    let (above, below) = text.split_once("══ Look at these first\n").unwrap();
    assert!(above.contains("runs as SYSTEM") && !below.contains("runs as SYSTEM") && below.contains("Writable binary for service Dienst") && below.contains("fix: "));
    // Every section is there, no colour codes in a pipe and no whole password.
    for s in ["System", "Services", "Scheduled tasks", "Credentials", "Look at these first"] { assert!(text.contains(&format!("══ {s}\n")), "{s}"); }
    assert!(!text.contains('\x1b') && !text.contains("2026!") && !rep.interrupted && rep.tool == "peas" && rep.target == "PC");
}

#[test]
fn colour_can_be_forced() {
    let f = german("colour");
    let (_, text, _) = f.run(None, &[("CLICOLOR_FORCE", "1")]);
    assert!(text.contains("\x1b[1;97;41mCRITICAL\x1b[0m"));
    let (_, text, _) = f.run(None, &[("CLICOLOR_FORCE", "1"), ("NO_COLOR", "1")]);
    assert!(!text.contains('\x1b'));
}

#[test]
fn a_stop_keeps_what_was_found() {
    let f = german("stop");
    // The tasks never answer, and neither does the child that the tool leaves behind with its pipe.
    f.tool("schtasks", "/bin/sleep 25 &\nexec /bin/sleep 25");
    let (rep, text, took) = f.run(Some(1500), &[]);
    assert!(took < Duration::from_millis(3000), "{took:?}");
    assert!(rep.interrupted && rep.findings.iter().any(|f| f.title == "Writable binary for service Dienst"));
    assert!(text.contains("══ Scheduled tasks\nstopped") && text.contains("Look at these first") && text.contains("critical"));
    // Before anything has answered it ends just as fast.
    f.tool("whoami", "exec /bin/sleep 25");
    let (rep, _, took) = f.run(Some(300), &[]);
    assert!(took < Duration::from_millis(1800) && rep.interrupted && rep.findings.iter().all(|f| f.severity == Info), "{took:?}");
}

#[test]
fn nothing_works() {
    let f = Fake::new("nothing");
    for t in ["reg", "icacls", "whoami", "sc", "schtasks", "cmdkey", "netstat", "tasklist", "wmic", "powershell"] { f.tool(t, "kill -9 $$"); }
    std::fs::write(f.dir.join("bin/icacls"), "not a program").unwrap();
    std::fs::set_permissions(f.dir.join("bin/icacls"), std::fs::Permissions::from_mode(0o644)).unwrap();
    let (rep, text, _) = f.run(None, &[]);
    // No news is not good news here, and the report says so.
    let [note] = rep.findings.as_slice() else { panic!("{:#?}", rep.findings) };
    assert!(note.severity == Info && note.detail.contains("icacls: not available") && note.detail.contains("reg: crashed or was killed"), "{note:?}");
    assert!(text.contains("Some checks are incomplete"));
    // Tools that a policy keeps from answering are no better.
    for t in ["reg", "whoami", "icacls"] { f.tool(t, "echo 'ERROR: disabled by your administrator.' >&2; exit 1"); }
    let (rep, _, _) = f.run(None, &[]);
    assert!(rep.findings.last().is_some_and(|f| f.detail.contains("whoami: gives no answer") && f.detail.contains("reg: gives no answer")), "{:#?}", rep.findings);
}

/// A tool that prints without end must neither fill the memory nor hold up the rest.
#[test]
fn endless_output() {
    let f = german("endless");
    f.tool("cmdkey", "while :; do echo '    Target: Domain:interactive=PC\\a'; done");
    let (rep, _, took) = f.run(Some(4000), &[]);
    assert!(took < Duration::from_secs(6), "{took:?}");
    assert!(rep.findings.iter().any(|f| f.title == "Writable binary for service Dienst"));
}

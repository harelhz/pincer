//! Pure parsers for tool output, command lines and file contents.
use std::collections::HashMap;

/// `s` without `prefix`, ignoring case, if a space follows.
pub(super) fn strip_prefix<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = s.get(prefix.len()..)?;
    (s.get(..prefix.len())?.eq_ignore_ascii_case(prefix) && rest.starts_with(' ')).then_some(rest)
}

/// Rows of quoted CSV as `whoami /fo csv` and `tasklist /fo csv` print it.
pub(super) fn csv(text: &str) -> Vec<Vec<String>> {
    text.lines().filter_map(|l| Some(l.trim().strip_prefix('"')?.strip_suffix('"')?.split("\",\"").map(String::from).collect())).collect()
}

/// A value in the output of `reg query`.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Row { pub key: String, pub name: String, pub data: String }

pub(super) fn reg_rows(text: &str) -> Vec<Row> {
    let (mut key, mut out) = (String::new(), Vec::new());
    for l in text.lines().map(|l| l.trim_end_matches('\r')) {
        if l.starts_with("HKEY_") { key = l.trim_end().to_string(); continue; }
        let Some((name, rest)) = l.strip_prefix("    ").and_then(|r| r.split_once("    REG_")) else { continue };
        out.push(Row { key: key.clone(), name: name.into(), data: rest.split_once("    ").map_or("", |x| x.1).into() });
    }
    out
}

/// Keys in the output of `reg query`, with or without values.
pub(super) fn reg_keys(text: &str) -> Vec<&str> { text.lines().map(str::trim_end).filter(|l| l.starts_with("HKEY_")).collect() }

/// Numbers are printed in hex, and some settings are stored as text.
pub(super) fn number(s: &str) -> Option<u32> {
    let s = s.trim();
    s.strip_prefix("0x").map_or_else(|| s.parse().ok(), |h| u32::from_str_radix(h, 16).ok())
}

/// Variables as a service sees them. Those of the current user are left out on
/// purpose: %APPDATA% in a task of somebody else is not our own directory.
pub(super) struct Env { vars: HashMap<String, String>, pub root: String }

impl Env {
    /// `var` reads the environment, `rows` are the values of the machine environment in the registry.
    pub(super) fn new(var: impl Fn(&str) -> Option<String>, rows: &[Row]) -> Self {
        let root = var("SystemRoot").filter(|r| absolute(r)).unwrap_or_else(|| r"C:\Windows".into());
        let drive = root.get(..2).unwrap_or("C:").to_string();
        // A 32-bit program gets the 32-bit directories under the plain names.
        let var = |n: &str| match n { "ProgramFiles" => var("ProgramW6432"), "CommonProgramFiles" => var("CommonProgramW6432"), _ => None }.or_else(|| var(n));
        let mut env = Self { vars: HashMap::new(), root: root.trim_end_matches('\\').to_string() };
        for (name, default) in [
            ("ProgramFiles", r"\Program Files"), ("ProgramFiles(x86)", r"\Program Files (x86)"), ("ProgramW6432", r"\Program Files"), ("ProgramData", r"\ProgramData"),
            ("ALLUSERSPROFILE", r"\ProgramData"), ("CommonProgramFiles", r"\Program Files\Common Files"), ("CommonProgramFiles(x86)", r"\Program Files (x86)\Common Files"),
            ("CommonProgramW6432", r"\Program Files\Common Files"), ("PUBLIC", r"\Users\Public"),
        ] { env.vars.insert(name.to_lowercase(), var(name).unwrap_or_else(|| format!("{drive}{default}"))); }
        env.vars.extend([("systemroot".into(), env.root.clone()), ("windir".into(), env.root.clone()), ("systemdrive".into(), drive)]);
        // Values may refer to each other in any order.
        for _ in 0..2 {
            for r in rows.iter().take(1000) {
                let v = env.expand(&r.data);
                env.vars.insert(r.name.to_lowercase(), v);
            }
        }
        env
    }

    pub(super) fn get(&self, name: &str) -> &str { self.vars.get(&name.to_lowercase()).map_or("", String::as_str) }

    /// Replace every %NAME% that is known. Values are not expanded again.
    pub(super) fn expand(&self, s: &str) -> String {
        let (mut out, mut rest) = (String::new(), s);
        while let Some((a, b)) = rest.split_once('%') {
            out.push_str(a);
            match b.split_once('%').and_then(|(name, tail)| Some((self.vars.get(&name.to_lowercase())?, tail))) {
                Some((v, tail)) if out.len() < 0x1_0000 => { out.push_str(v); rest = tail; }
                _ => { out.push('%'); rest = b; }
            }
        }
        out + rest
    }

    /// A command line as the system starts it: variables replaced, and the path forms that only
    /// the kernel and the service manager know turned into ordinary ones.
    pub(super) fn command(&self, raw: &str) -> String {
        // Windows starts no command line that is longer than this.
        let raw = raw.trim();
        let s = self.expand(raw.char_indices().nth(0x7fff).and_then(|(i, _)| raw.get(..i)).unwrap_or(raw));
        let (quote, s) = match s.strip_prefix('"') { Some(r) => ("\"", r), None => ("", s.as_str()) };
        let s = [r"\??\", r"\\?\", r"\\.\"].iter().find_map(|p| s.strip_prefix(p)).unwrap_or(s);
        let low = s.to_ascii_lowercase();
        let tail = |n: usize| s.get(n..).unwrap_or("");
        if low.starts_with(r"\systemroot\") { return format!("{quote}{}{}", self.root, tail(r"\systemroot".len())); }
        if ["system32\\", "syswow64\\"].iter().any(|d| low.starts_with(d)) { return format!(r"{quote}{}\{s}", self.root); }
        format!("{quote}{s}")
    }
}

/// `C:\...`, also with forward slashes. Everything else is relative or on another machine.
pub(super) fn absolute(p: &str) -> bool { matches!(p.as_bytes(), [d, b':', b'\\' | b'/', ..] if d.is_ascii_alphabetic()) }

/// One spelling for each path: backslashes, no doubled ones and none at the end.
pub(super) fn tidy(p: &str) -> String {
    let mut out = String::with_capacity(p.len());
    for c in p.trim().chars().map(|c| if c == '/' { '\\' } else { c }) {
        if c != '\\' || !out.ends_with('\\') { out.push(c); }
    }
    if out.len() > 3 { out.truncate(out.trim_end_matches('\\').len()); }
    out
}

/// The directory of a file or directory. A drive keeps its backslash, since `C:` means something else.
pub(super) fn parent(p: &str) -> Option<&str> {
    let i = p.trim_end_matches('\\').rfind('\\')?;
    p.get(..if p.get(..i)?.ends_with(':') { i + 1 } else { i }).filter(|d| !d.is_empty())
}

pub(super) fn extension(p: &str) -> String {
    p.rsplit('\\').next().and_then(|n| n.rsplit_once('.')).map(|x| x.1.to_ascii_lowercase()).unwrap_or_default()
}

/// What Windows tries when it takes the text before a space for a program. It adds the extension only where there is no dot.
pub(super) fn piece(p: &str) -> String { if p.rsplit('\\').next().is_some_and(|n| n.contains('.')) { p.into() } else { format!("{p}.exe") } }

/// The program in a service ImagePath or another command line, and whether it is an
/// unquoted path with spaces, which Windows tries to run piece by piece.
pub(super) fn image_path(cmd: &str) -> Option<(String, bool)> {
    let cmd = cmd.trim();
    if let Some(q) = cmd.strip_prefix('"') {
        let q = q.split('"').next()?.trim();
        if q.is_empty() { return None; }
        return Some((piece(&tidy(q)), false));
    }
    let low = cmd.to_ascii_lowercase();
    let end = [".exe", ".sys", ".com", ".bat", ".cmd"].iter().flat_map(|x| low.match_indices(x).map(|m| m.0 + 4))
        .filter(|e| low.get(*e..).is_some_and(|r| r.is_empty() || r.starts_with(char::is_whitespace))).min();
    let exe = match end {
        Some(e) => tidy(cmd.get(..e)?),
        None => match cmd.split(" -").next()?.split(" /").next()?.trim() { "" => return None, p => tidy(p) + ".exe" },
    };
    // Drivers are opened by name, so the rule about spaces does not apply to them.
    let gap = exe.contains(' ') && !exe.to_ascii_lowercase().ends_with(".sys");
    Some((exe, gap))
}

const SCRIPTS: &[&str] = &["bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "hta", "py", "pyw", "pl", "rb"];

pub(super) fn is_script(p: &str) -> bool { SCRIPTS.contains(&extension(p).as_str()) }
fn is_code(ext: &str) -> bool { let e = ext.to_ascii_lowercase(); SCRIPTS.contains(&e.as_str()) || ["exe", "dll", "com", "jar", "msi", "cpl", "ocx", "sys"].contains(&e.as_str()) }

/// Every absolute path to a program, library or script in a command line. `C:\Windows\system32\cmd.exe /c C:\x\run.bat` has two.
pub(super) fn code_paths(cmd: &str) -> Vec<String> {
    let (mut out, mut i) = (Vec::new(), 0);
    while let Some(rest) = cmd.get(i..).filter(|r| !r.is_empty()) {
        // Looking ahead only where a path starts keeps this fast for long text.
        let start = absolute(rest) && !cmd.get(..i).is_some_and(|b| b.ends_with(|c: char| c.is_alphanumeric()));
        let seg = rest.get(3..).filter(|_| start).map_or("", |r| r.split(['"', '<', '>', '|', '*', '?', ',', ':']).next().unwrap_or(""));
        let end = seg.match_indices('.').find_map(|(p, _)| {
            let tail = seg.get(p + 1..)?;
            let ext = tail.split(|c: char| !c.is_ascii_alphanumeric()).next()?;
            let after = tail.get(ext.len()..)?;
            (is_code(ext) && (after.is_empty() || after.starts_with(|c: char| c.is_whitespace() || "';)&]}".contains(c)))).then_some(3 + p + 1 + ext.len())
        });
        i += match end.and_then(|e| Some((e, rest.get(..e)?))) {
            Some((e, p)) => { out.push(tidy(p)); e }
            None => rest.chars().next().map_or(1, char::len_utf8),
        };
    }
    out
}

/// The inside of every `<name ...>` element, with whatever elements it contains.
pub(super) fn elements<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let (open, close) = (format!("<{name}"), format!("</{name}>"));
    let (mut out, mut rest) = (Vec::new(), xml);
    while let Some(at) = rest.find(&open) {
        rest = rest.get(at + open.len()..).unwrap_or("");
        if !rest.starts_with(['>', '/', ' ', '\t', '\r', '\n']) { continue; }
        let Some((attrs, body)) = rest.split_once('>') else { break };
        rest = body;
        if attrs.ends_with('/') { out.push(""); continue; }
        let Some((inner, tail)) = body.split_once(&close) else { break };
        out.push(inner);
        rest = tail;
    }
    out
}

/// The text of the first element with this name.
pub(super) fn element(xml: &str, name: &str) -> Option<String> { elements(xml, name).first().map(|s| unescape(s.trim())) }

pub(super) fn unescape(s: &str) -> String {
    let (mut out, mut rest) = (String::with_capacity(s.len()), s);
    while let Some((a, b)) = rest.split_once('&') {
        out.push_str(a);
        // The longest one that exists here is &#1114111;
        let hit = b.bytes().take(10).position(|c| c == b';').and_then(|i| Some((b.get(..i)?, b.get(i + 1..)?))).and_then(|(name, tail)| Some((match name {
            "amp" => '&', "lt" => '<', "gt" => '>', "quot" => '"', "apos" => '\'',
            _ => char::from_u32(match name.strip_prefix("#x") { Some(h) => u32::from_str_radix(h, 16).ok()?, None => name.strip_prefix('#')?.parse().ok()? })?,
        }, tail)));
        rest = match hit { Some((c, tail)) => { out.push(c); tail } None => { out.push('&'); b } };
    }
    out + rest
}

pub(super) fn base64(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in s.trim().trim_end_matches('=').bytes().filter(|c| !c.is_ascii_whitespace()) {
        let v = match c { b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26, b'0'..=b'9' => c - b'0' + 52, b'+' => 62, b'/' => 63, _ => return None };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); acc &= (1 << bits) - 1; }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_rows() {
        let t = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\Services\\Foo\r\n    ImagePath    REG_EXPAND_SZ    C:\\Program Files\\Foo Bar\\foo.exe -k run\r\n    A b    REG_DWORD    0x1f\r\n    Empty    REG_SZ    \r\n    (Default)    REG_SZ\r\n\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\Services\\Bar\r\n\r\nSuchergebnisse: 1 Übereinstimmung(en) gefunden.\r\n";
        let r = reg_rows(t);
        assert_eq!(r.iter().map(|r| (r.name.as_str(), r.data.as_str())).collect::<Vec<_>>(), [("ImagePath", r"C:\Program Files\Foo Bar\foo.exe -k run"), ("A b", "0x1f"), ("Empty", ""), ("(Default)", "")]);
        assert_eq!((number(&r[1].data), number("1"), number("x"), number("0xfffffffff")), (Some(31), Some(1), None, None));
        assert_eq!(reg_keys(t).len(), 2);
    }
    #[test]
    fn csv_rows() {
        // The last column of a label is empty, which must not shift the others.
        let r = csv("\"Mandatory Label\\Medium Mandatory Level\",\"Label\",\"S-1-16-8192\",\"\"\r\nERROR: x\r\n");
        assert_eq!(r, [["Mandatory Label\\Medium Mandatory Level", "Label", "S-1-16-8192", ""]]);
    }

    fn env() -> Env {
        let rows = [("Path", r"%SystemRoot%\system32;%JAVA_HOME%\bin"), ("JAVA_HOME", r"%ProgramFiles%\Java"), ("TEMP", r"%SystemRoot%\TEMP"), ("windir", "%SystemRoot%")]
            .map(|(n, d)| Row { key: String::new(), name: n.into(), data: d.into() });
        Env::new(|v| match v { "SystemRoot" => Some(r"C:\WINDOWS".into()), "LOCALAPPDATA" => Some(r"C:\Users\bob\AppData\Local".into()), _ => None }, &rows)
    }
    #[test]
    fn variables() {
        let e = env();
        for (raw, want) in [
            (r"%ProgramData%\Foo\svc.exe", r"C:\ProgramData\Foo\svc.exe"), (r"%PROGRAMFILES%\Acme\svc.exe -x", r"C:\Program Files\Acme\svc.exe -x"),
            (r"%ProgramFiles(x86)%\a.exe", r"C:\Program Files (x86)\a.exe"), (r#""%windir%\a.exe" b"#, r#""C:\WINDOWS\a.exe" b"#),
            (r"\SystemRoot\System32\drivers\x.sys", r"C:\WINDOWS\System32\drivers\x.sys"), (r"System32\drivers\x.sys", r"C:\WINDOWS\System32\drivers\x.sys"),
            (r"\??\C:\Vendor\k.sys", r"C:\Vendor\k.sys"), (r#""\\?\C:\a b\x.exe" -k"#, r#""C:\a b\x.exe" -k"#), (r"%SystemDrive%\x", r"C:\x"),
            ("100% real", "100% real"), ("%", "%"), ("%%", "%%"), (r"%nope%\x %TEMP%", r"%nope%\x C:\WINDOWS\TEMP"), ("", ""),
            // The value of the current user would be wrong for every other account.
            (r"%LOCALAPPDATA%\OneDrive.exe", r"%LOCALAPPDATA%\OneDrive.exe"),
        ] { assert_eq!(e.command(raw), want); }
        assert_eq!(e.get("PATH"), r"C:\WINDOWS\system32;C:\Program Files\Java\bin");
    }
    #[test]
    fn image_paths() {
        for (cmd, exe, gap) in [
            (r"C:\Program Files\Foo Bar\foo.exe -k run", r"C:\Program Files\Foo Bar\foo.exe", true), (r#""C:\Program Files\a b.exe" -x"#, r"C:\Program Files\a b.exe", false),
            (r"C:\Foo\foo.exe --name a b", r"C:\Foo\foo.exe", false), (r"C:\App7\agent -k run", r"C:\App7\agent.exe", false), (r#""C:\App 7\agent" -k"#, r"C:\App 7\agent.exe", false),
            (r"C:\A b\x.sys", r"C:\A b\x.sys", false), (r"C:\my.exe.d\a.exe /svc", r"C:\my.exe.d\a.exe", false), (r"C:/App/run.EXE", r"C:\App\run.EXE", false),
            (r"C:\\App\\x.exe", r"C:\App\x.exe", false), (r#""C:\x.exe"#, r"C:\x.exe", false),
        ] { assert_eq!(image_path(cmd), Some((exe.into(), gap)), "{cmd}"); }
        for none in ["", "  ", "\"\"", "\"", " -k", "-k"] { assert!(image_path(none).is_none_or(|p| !absolute(&p.0)), "{none:?}"); }
        assert_eq!(image_path(""), None);
    }
    #[test]
    fn code_in_command_lines() {
        for (cmd, want) in [
            (r"C:\Windows\system32\cmd.exe /c C:\scripts\run.bat", vec![r"C:\Windows\system32\cmd.exe", r"C:\scripts\run.bat"]),
            (r"rundll32.exe C:\ProgramData\x\t.dll,Start", vec![r"C:\ProgramData\x\t.dll"]),
            (r#""C:\Program Files\Py 3\python.exe" "C:\svc dir\app.py" --x"#, vec![r"C:\Program Files\Py 3\python.exe", r"C:\svc dir\app.py"]),
            (r"C:\App\agent -c C:\x\y.dll", vec![r"C:\x\y.dll"]), (r"powershell -File C:/jobs/nightly.ps1; exit", vec![r"C:\jobs\nightly.ps1"]),
            (r"powershell -c & 'C:\jobs\a b.ps1'", vec![r"C:\jobs\a b.ps1"]), (r"C:\foo.com\bar.exe", vec![r"C:\foo.com\bar.exe"]), (r"C:\x\data.json", vec![]),
            (r"node.exe C:\srv\app.js", vec![r"C:\srv\app.js"]), (r"C:\Größe\übung.exe ü", vec![r"C:\Größe\übung.exe"]), ("http://x.y/z.exe", vec![]), ("C:", vec![]), (r"C:\", vec![]), ("ü", vec![]),
        ] { assert_eq!(code_paths(cmd), want, "{cmd}"); }
    }
    #[test]
    fn directories() {
        for (p, want) in [(r"C:\a\b.exe", Some(r"C:\a")), (r"C:\b.exe", Some("C:\\")), ("C:\\", None), (r"C:\a\", Some("C:\\")), ("b.exe", None), ("", None)] { assert_eq!(parent(p), want, "{p}"); }
        assert_eq!((tidy(r"C:\a\\b\"), tidy("C:/"), tidy("C:\\"), extension(r"C:\a.b\c"), extension(r"C:\a.b\c.EXE")), (r"C:\a\b".into(), "C:\\".into(), "C:\\".into(), String::new(), "exe".into()));
    }
    #[test]
    fn xml_text() {
        let x = "<Tasks><Task version=\"1\"><A>1 &amp; 2 &lt;&#65;&#x42;&quot; &bad; &</A><A/><B x='1' /></Task><Task>\n<A>3</A></Task><Task";
        assert_eq!(elements(x, "Task").len(), 2);
        assert_eq!(elements(x, "A"), ["1 &amp; 2 &lt;&#65;&#x42;&quot; &bad; &", "", "3"]);
        assert_eq!(element(x, "A").unwrap(), "1 & 2 <AB\" &bad; &");
        assert!(element(x, "C").is_none() && elements("<A", "A").is_empty() && elements("<A>x", "A").is_empty());
    }
    #[test]
    fn base64_text() {
        assert_eq!(base64("UABhAHMAcwA=").unwrap(), b"P\0a\0s\0s\0");
        assert!(base64("a*b").is_none() && base64("").unwrap().is_empty());
    }
}

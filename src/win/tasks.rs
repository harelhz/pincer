//! Scheduled tasks. `schtasks /query /xml` prints the same element names in every language.
use super::services::Account;
use super::sys::par;
use super::{Cx, How, Plant, worst};
use super::parse::{absolute, code_paths, element, elements, is_script, parent, tidy};
use crate::report::{Finding, Severity::{self, *}};
use std::collections::BTreeMap;

#[derive(Debug, PartialEq)]
struct Task {
    name: String,
    /// UserId or GroupId, a name or a SID.
    user: String,
    group: String,
    highest: bool,
    enabled: bool,
    /// Command with arguments, and the working directory.
    actions: Vec<(String, String)>,
}

/// More tasks than this do not exist on real machines.
const MAX: usize = 5000;

fn parse(xml: &str) -> Vec<Task> {
    xml.split("</Task>").take(MAX).filter_map(|one| {
        let (before, body) = one.split_at(one.rfind("<Task ").or_else(|| one.rfind("<Task>"))?);
        // schtasks puts the name in a comment in front; the files of the task store have it inside.
        let comment = before.rsplit_once("<!--").and_then(|(_, c)| c.split_once("-->")).map(|(c, _)| c.trim().to_string());
        // Triggers have a UserId too, and Enabled occurs in triggers and settings.
        let principal = elements(body, "Principals").first().copied().unwrap_or("");
        let settings = elements(body, "Settings").first().copied().unwrap_or("");
        Some(Task {
            name: comment.filter(|c| !c.is_empty()).or_else(|| element(body, "URI")).unwrap_or_default(),
            user: element(principal, "UserId").unwrap_or_default(),
            group: element(principal, "GroupId").unwrap_or_default(),
            highest: element(principal, "RunLevel").as_deref() == Some("HighestAvailable"),
            enabled: element(settings, "Enabled").is_none_or(|e| !e.eq_ignore_ascii_case("false")),
            actions: elements(body, "Exec").iter().filter_map(|x| {
                let cmd = element(x, "Command")?;
                let args = element(x, "Arguments").unwrap_or_default();
                // Unlike a service, a task keeps program and arguments apart, so quotes are optional.
                let cmd = if cmd.starts_with('"') { cmd } else { format!("\"{cmd}\"") };
                Some((format!("{cmd} {args}"), element(x, "WorkingDirectory").unwrap_or_default()))
            }).collect(),
        })
    }).collect()
}

/// The tasks as files. Normal users may open many of them, but rarely list the directory.
fn from_store(cx: &Cx) -> Vec<Task> {
    cx.walk(&format!(r"{}\System32\Tasks", cx.env.root), 8).iter().take(MAX).filter_map(|p| parse(&cx.text(p)?).pop()).collect()
}

/// Who runs a task, and how much is gained by running code in it.
fn rate(cx: &Cx, t: &Task) -> Option<(String, Severity)> {
    let account = if !t.user.is_empty() || t.group.is_empty() { Account::of(&t.user, &cx.token, &cx.host) } else { Account::EachUser };
    let (who, sev) = match (&account, t.user.is_empty()) {
        // Without any account it belongs to whoever registered it.
        (Account::System, true) => ("the user who created it".to_string(), High),
        (Account::Me, _) if t.highest && cx.token.has(super::acl::ADMINS) && !cx.token.elevated() => ("you, but with full administrator rights and without a UAC prompt".to_string(), Medium),
        (Account::EachUser, _) => (format!("each member of {} who logs on", if t.group.to_uppercase().starts_with("S-1-") { group_name(&t.group) } else { &t.group }), High),
        (a, _) => (a.show().to_string(), a.worth()?),
    };
    Some((who, if t.enabled { sev } else { Low }))
}

fn group_name(sid: &str) -> &str {
    match sid.to_uppercase().as_str() { "S-1-5-32-544" => "Administrators", "S-1-5-32-545" => "Users", "S-1-1-0" => "Everyone", "S-1-5-4" => "Interactive", "S-1-5-11" => "Authenticated Users", _ => sid }
}

/// Files that a task runs, and its working directory if that decides which files.
fn targets(cx: &Cx, cmd: &str, dir: &str) -> (Vec<String>, Option<String>) {
    let cmd = cx.env.command(cmd);
    let mut files = code_paths(&cmd);
    if let Some((p, _)) = cx.program(&cmd) && absolute(&p) && !files.iter().any(|f| f.eq_ignore_ascii_case(&p)) { files.push(p); }
    let dir = tidy(cx.env.command(dir).trim_matches('"'));
    if !absolute(&dir) { return (files, None); }
    // powershell -File .\backup.ps1 depends on the working directory.
    for word in cmd.split([' ', '"', '\'', ',', '=']).filter(|w| !w.contains(':') && !w.starts_with(['\\', '-', '%'])) {
        let w = tidy(word);
        let w = w.strip_prefix(r".\").unwrap_or(&w);
        if is_script(w) && !w.contains("..") { files.push(tidy(&format!(r"{dir}\{w}"))); }
    }
    (files, Some(dir))
}

pub(super) fn check(cx: &Cx) -> Vec<Finding> {
    let mut tasks = parse(&cx.sys.run("schtasks", &["/query", "/xml", "ONE"]).unwrap_or_default());
    if tasks.is_empty() { tasks = from_store(cx); }
    // The same script in several tasks is one problem; keep the task that gains the most.
    let mut files: BTreeMap<String, (String, &Task, String, Severity)> = BTreeMap::new();
    let mut dirs: BTreeMap<String, (String, &Task, String, Severity)> = BTreeMap::new();
    for t in &tasks {
        let Some((who, sev)) = rate(cx, t) else { continue };
        for (cmd, dir) in &t.actions {
            let (f, d) = targets(cx, cmd, dir);
            for (map, list) in [(&mut files, f), (&mut dirs, d.into_iter().collect())] {
                for p in list {
                    let e = map.entry(p.to_lowercase()).or_insert_with(|| (p, t, who.clone(), sev));
                    if sev > e.3 { (e.1, e.2, e.3) = (t, who.clone(), sev); }
                }
            }
        }
    }
    let files: Vec<_> = files.into_values().collect();
    let mut out = Vec::new();
    let mut told = Vec::new();
    for (found, plant) in par(&files, |f| cx.plant(&f.0)) {
        let (file, t, who, sev) = found;
        let Some(Plant { how, why, fix }) = plant else { continue };
        let detail = format!("{why} It runs as {who}{}.", if t.enabled { "" } else { ", but the task is disabled" });
        let name = t.name.trim_start_matches('\\');
        told.push(parent(file).unwrap_or("").to_lowercase());
        let (sev, title, at) = match how {
            How::Beside => ((*sev).min(High), format!("Writable program directory of task {name}"), parent(file).unwrap_or(file)),
            How::Replace => (*sev, format!("Writable program of task {name}"), file.as_str()),
            How::Create => (*sev, format!("Missing program of task {name} can be created"), file.as_str()),
        };
        out.push((found.3, Finding::new(sev, "tasks", title, detail, at).fix(fix)));
    }
    let mut out = worst(out);
    let dirs: Vec<_> = dirs.into_values().filter(|d| !told.contains(&d.0.to_lowercase()) && !cx.system_file(&d.0)).collect();
    for ((dir, t, who, sev), w) in par(&dirs, |d| cx.can(&d.0, super::ADD_FILE | super::TAKE)) {
        let Some(w) = w else { continue };
        out.push(Finding::new((*sev).min(Medium), "tasks", format!("Writable working directory of task {}", t.name.trim_start_matches('\\')),
            format!("You can add files there ({w}). A library or script that the program looks for without a path is taken from it. It runs as {who}."), dir).fix(cx.protect(dir, true)));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_layouts() {
        let task = |name: &str| format!("<!-- {name} -->\r\n<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n  <RegistrationInfo>\r\n    <URI>{name}</URI>\r\n  </RegistrationInfo>\r\n  \
            <Triggers>\r\n    <LogonTrigger>\r\n      <Enabled>false</Enabled>\r\n      <UserId>PC\\eve</UserId>\r\n    </LogonTrigger>\r\n  </Triggers>\r\n  <Principals>\r\n    <Principal id=\"Author\">\r\n      <UserId>S-1-5-18</UserId>\r\n      <RunLevel>HighestAvailable</RunLevel>\r\n    </Principal>\r\n  </Principals>\r\n  \
            <Settings>\r\n    <Enabled>true</Enabled>\r\n  </Settings>\r\n  <Actions Context=\"Author\">\r\n    <Exec>\r\n      <Command>C:\\Program Files\\a &amp; b\\x.exe</Command>\r\n      <Arguments>-f &quot;C:\\s\\y.ps1&quot;</Arguments>\r\n      <WorkingDirectory>C:\\s</WorkingDirectory>\r\n    </Exec>\r\n  </Actions>\r\n</Task>\r\n");
        let one = format!("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n<Tasks>\r\n{}\r\n{}</Tasks>\r\n", task(r"\A"), task(r"\Größe\B"));
        let t = parse(&one);
        assert_eq!(t.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), [r"\A", r"\Größe\B"]);
        assert_eq!((t[0].user.as_str(), t[0].highest, t[0].enabled), ("S-1-5-18", true, true));
        assert_eq!(t[0].actions, [(r#""C:\Program Files\a & b\x.exe" -f "C:\s\y.ps1""#.to_string(), r"C:\s".to_string())]);
        // Without ONE, and in the task store, every task is a document of its own.
        let own = task(r"\A").replacen("<!-- \\A -->", "<?xml version=\"1.0\" encoding=\"UTF-16\"?>", 1);
        assert_eq!(parse(&own)[0].name, r"\A");
        assert_eq!(parse(&format!("{own}\r\n\r\n{own}")).len(), 2);
    }
    #[test]
    fn broken_input() {
        for x in ["", "ERROR: Access is denied.", "<Task>", "</Task>", "</Task></Task>", "<Task><Exec></Task>", "<Tasks></Tasks>"] { assert!(parse(x).iter().all(|t| t.actions.is_empty()), "{x}"); }
        assert_eq!(parse("</Task><Task a=\"b\"><Actions><Exec><Command>x</Command></Exec></Actions></Task>").iter().filter(|t| !t.actions.is_empty()).count(), 1);
    }
}

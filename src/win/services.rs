//! Services: who may reconfigure them, and who may change what they run.
use super::{Cx, How, Plant, Token, worst};
use super::acl::{self, CHANGE_CONFIG, CREATE_SERVICE, CREATE_SUB_KEY, Kind, SET_VALUE, START, SYSTEM, TAKE};
use super::parse::{absolute, code_paths, extension, image_path, number, parent, piece, tidy};
use super::sys::par;
use crate::report::{Finding, Severity::{self, *}};
use std::collections::{BTreeMap, HashMap};

const ROOT: &str = r"HKLM\SYSTEM\CurrentControlSet\Services";
/// A machine has a few hundred. The limit keeps a broken registry from starting processes for hours.
const MAX: usize = 2000;

/// The account that a service or task runs as.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Account { System, Kernel, Me, EachUser, Other(String) }

impl Account {
    /// From the ObjectName of a service or the UserId of a task, which may be a name or a SID.
    pub(super) fn of(name: &str, me: &Token, host: &str) -> Self {
        let low = name.trim().to_lowercase();
        let (domain, user) = low.rsplit_once('\\').unwrap_or(("", &low));
        let same = |a: &str, b: &str| !a.is_empty() && a == b;
        let (my_domain, my_name) = me.name.rsplit_once('\\').unwrap_or(("", &me.name));
        // A dot or no domain at all stands for this machine.
        let local = my_domain == host.to_lowercase() && matches!(domain, "" | ".");
        // An administrator asks what others could do, and to them his own programs are a way up.
        if !me.elevated() && (same(&low, &me.sid) || same(&low, &me.name) || (local && same(user, my_name))) { return Self::Me; }
        let known = |sid: &str, a: &str| low == sid || user.replace(' ', "") == a;
        if low.is_empty() || low == SYSTEM || ["system", "localsystem", "système", "sistema"].contains(&user) { return Self::System; }
        for (sid, squeezed, nice) in [("s-1-5-19", "localservice", "LocalService"), ("s-1-5-20", "networkservice", "NetworkService")] {
            if known(sid, squeezed) { return if me.sid == sid { Self::Me } else { Self::Other(nice.into()) }; }
        }
        Self::Other(name.trim().into())
    }
    pub(super) fn show(&self) -> &str {
        match self { Self::System => "SYSTEM", Self::Kernel => "part of the kernel", Self::Me => "you", Self::EachUser => "each user who logs on", Self::Other(n) => n }
    }
    /// How much is gained by running code as this account; None if nothing is.
    pub(super) fn worth(&self) -> Option<Severity> {
        match self {
            Self::System => Some(Critical),
            Self::Me => None,
            // A replaced driver must still be signed, and other accounts are one step short of SYSTEM.
            _ => Some(High),
        }
    }
}

struct Service {
    name: String,
    image: String,
    account: Account,
    start: u32,
    kind: u32,
    /// Files that the service loads besides its program: the DLL of a svchost service, or what a wrapper starts.
    more: Vec<String>,
}

impl Service {
    fn disabled(&self) -> bool { self.start == 4 }
    /// Runs in user mode, unlike drivers.
    fn program(&self) -> bool { self.kind & 0x30 != 0 }
    fn runs(&self) -> String {
        let start = match self.start { 0 | 1 => "and starts with the system", 2 => "and starts automatically", 3 => "and is started on demand", 4 => "but is disabled", _ => "with an unknown start type" };
        format!("{} runs as {} {start}.", self.name, self.account.show())
    }
}

/// Name of a service, the values in its key, and files named elsewhere.
type Raw<'a> = (String, HashMap<&'a str, String>, Vec<String>);

/// Join the columns that were queried one by one, keyed by service.
fn collect(cx: &Cx, columns: &[(&str, Option<Vec<super::Row>>)]) -> BTreeMap<String, Service> {
    let mut all: BTreeMap<String, Raw> = BTreeMap::new();
    for (column, rows) in columns {
        for r in rows.iter().flatten() {
            let Some((_, tail)) = r.key.split_once(r"\CurrentControlSet\Services\") else { continue };
            let (name, below) = tail.split_once('\\').unwrap_or((tail, ""));
            if all.len() >= MAX && !all.contains_key(&name.to_lowercase()) { continue; }
            let s = all.entry(name.to_lowercase()).or_insert_with(|| (name.to_string(), HashMap::new(), Vec::new()));
            match *column {
                // These sit in the service itself. Below it, the same names mean other things.
                "ImagePath" | "ObjectName" | "Start" | "Type" if below.is_empty() => { s.1.insert(column, r.data.trim().to_string()); }
                "ImagePath" | "ObjectName" | "Start" | "Type" => {}
                _ if below.is_empty() || below.eq_ignore_ascii_case("Parameters") => {
                    let cmd = cx.env.command(&r.data);
                    let mut found = code_paths(&cmd);
                    let whole = tidy(cmd.trim_matches('"'));
                    // Arguments also name data files, the other values always name a program.
                    if found.is_empty() && *column != "AppParameters" && absolute(&whole) { found.push(if extension(&whole).is_empty() { whole + ".exe" } else { whole }); }
                    s.2.extend(found);
                }
                _ => {}
            }
        }
    }
    // Without an answer about a column, a missing value does not stand for the default.
    let lost = |c: &str| columns.iter().any(|(name, rows)| *name == c && rows.is_none());
    let (no_account, no_start, no_type) = (lost("ObjectName"), lost("Start"), lost("Type"));
    all.into_iter().filter(|(_, s)| s.1.contains_key("ImagePath") || !s.2.is_empty()).map(|(k, (name, v, more))| {
        let get = |c: &str| v.get(c).map_or("", String::as_str);
        let driver = no_type && image_path(get("ImagePath")).is_some_and(|p| extension(&p.0) == "sys");
        let kind = number(get("Type")).unwrap_or(if driver { 0x1 } else { 0x10 });
        let account = match kind {
            k if k & 0x30 == 0 => Account::Kernel,
            // Per-user services have no account of their own.
            k if k & 0x40 != 0 => Account::EachUser,
            _ if no_account => Account::Other("an unknown account".into()),
            _ => Account::of(get("ObjectName"), &cx.token, &cx.host),
        };
        (k, Service { image: cx.env.command(get("ImagePath")), start: number(get("Start")).unwrap_or(if no_start { u32::MAX } else { 3 }), name, account, kind, more })
    }).collect()
}

pub(super) fn check(cx: &Cx) -> Vec<Finding> {
    let names = ["ImagePath", "ObjectName", "Start", "Type", "ServiceDll", "Application", "AppParameters", "FailureCommand"];
    let columns: Vec<_> = par(&names, |v| cx.tree(ROOT, Some(v))).into_iter().map(|(v, rows)| (*v, rows)).collect();
    let all = collect(cx, &columns);
    let (rights, keys) = std::thread::scope(|s| {
        let keys = s.spawn(|| key_acls(cx));
        (service_rights(cx, &all), keys.join().unwrap_or(&[]))
    });
    let mut out = manager(cx);
    out.extend(reconfigurable(&all, &rights));
    out.extend(writable_keys(cx, &all, keys));
    out.extend(files(cx, &all, &rights));
    out.extend(unquoted(cx, &all));
    out
}

/// The rights of the user on the service itself, and the rules that give them.
type Rights = BTreeMap<String, (u32, String)>;

fn service_rights(cx: &Cx, all: &BTreeMap<String, Service>) -> Rights {
    // Drivers of the system and the copies of per-user services all have the same, safe descriptor.
    let ask: Vec<_> = all.iter().filter(|(_, s)| (s.program() && s.kind & 0x80 == 0) || (!s.program() && absolute(&s.image) && !cx.system_file(&s.image))).collect();
    par(&ask, |(_, s)| {
        let sd = acl::sddl(&cx.sys.run("sc", &["sdshow", &s.name])?, Kind::Service)?;
        let (yes, by) = cx.token.granted_sddl(&sd);
        let by = by.iter().filter(|a| a.mask & (CHANGE_CONFIG | TAKE) != 0).map(|a| a.text.as_str()).collect::<Vec<_>>().join(" ");
        Some((yes, by))
    }).into_iter().filter_map(|((k, _), r)| Some(((*k).clone(), r?))).collect()
}

/// Whether anybody may add services.
fn manager(cx: &Cx) -> Vec<Finding> {
    let Some(sd) = cx.sys.run("sc", &["sdshow", "scmanager"]).and_then(|t| acl::sddl(&t, Kind::Service)) else { return vec![] };
    let (yes, by) = cx.token.granted_sddl(&sd);
    if yes & (CREATE_SERVICE | TAKE) == 0 { return vec![]; }
    vec![Finding::new(Critical, "services", "You can create services", format!("A new service runs any command as SYSTEM. The service manager grants it: {}", by.iter().map(|a| a.text.as_str()).collect::<Vec<_>>().join(" ")), "scmanager")
        .fix("Restore the default access list from an elevated prompt with sc.exe sdset scmanager. On a clean installation it is \"D:(A;;CC;;;AU)(A;;CCLCRPRC;;;IU)(A;;CCLCRPRC;;;SU)(A;;CCLCRPWPRC;;;SY)(A;;KA;;;BA)S:(AU;FA;KA;;;WD)\".")]
}

fn reconfigurable(all: &BTreeMap<String, Service>, rights: &Rights) -> Vec<Finding> {
    rights.iter().filter(|(_, r)| r.0 & (CHANGE_CONFIG | TAKE) != 0).filter_map(|(k, (yes, by))| {
        let s = all.get(k)?;
        let how = if yes & CHANGE_CONFIG != 0 { "You can change its configuration: a command as binPath and LocalSystem as account gives SYSTEM" } else { "You can change its access list and with that its configuration, up to running a command as SYSTEM" };
        let start = if yes & START != 0 { "you may also start it" } else { "it needs a restart, for example a reboot" };
        Some(Finding::new(Critical, "services", format!("Service {} can be reconfigured", s.name), format!("{how}; {start}. {} Granted by {}", s.runs(), if by.is_empty() { "ownership" } else { by }), &s.name)
            .fix(format!("Restore the default permissions: sc.exe sdset \"{}\" \"D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)\"", s.name)))
    }).collect()
}

/// What the user may do with a registry key that decides what the system runs.
pub(super) struct KeyAcl { pub key: String, pub rights: u32, pub by: String }

/// Other keys with commands or libraries for everybody.
pub(super) const RUN_KEYS: &[&str] = &[
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon", r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows",
    IMAGE_OPTIONS, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
];

/// Here a new subkey is as good as a value.
pub(super) const IMAGE_OPTIONS: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

/// Access to registry keys, asked once for all of them. No built-in tool but PowerShell prints
/// these lists, so where it is blocked Windows is asked about each key directly.
pub(super) fn key_acls<'a>(cx: &'a Cx) -> &'a [KeyAcl] {
    cx.keys.get_or_init(|| {
        let paths = [r"SYSTEM\CurrentControlSet\Services", r"SYSTEM\CurrentControlSet\Services\*", r"SYSTEM\CurrentControlSet\Services\*\Parameters"].iter().chain(RUN_KEYS)
            .map(|k| format!(r"'HKLM:\{k}'")).collect::<Vec<_>>().join(",");
        let script = format!("Get-Acl -Path {paths} -ErrorAction SilentlyContinue | ForEach-Object {{ $_.PSPath + '|' + $_.Sddl }}");
        let text = cx.sys.run("powershell", &["-NoProfile", "-NonInteractive", "-Command", &script]).unwrap_or_default();
        let list: Vec<_> = text.lines().filter_map(|l| {
            let (path, sd) = l.trim().split_once('|')?;
            let key = path.split_once(r"HKEY_LOCAL_MACHINE\")?.1;
            let sd = acl::sddl(sd, Kind::Key)?;
            let (rights, by) = cx.token.granted_sddl(&sd);
            let by = by.iter().filter(|a| a.mask & (SET_VALUE | CREATE_SUB_KEY | TAKE) != 0).map(|a| a.text.as_str()).collect::<Vec<_>>().join(" ");
            Some(KeyAcl { key: key.into(), rights, by })
        }).collect();
        // An administrator may write to all of them, which is not worth telling.
        if !list.is_empty() || cx.token.elevated() { return list; }
        let services = cx.sys.run("reg", &["query", ROOT]).unwrap_or_default();
        let mut keys: Vec<String> = super::parse::reg_keys(&services).iter().filter_map(|k| k.split_once(r"HKEY_LOCAL_MACHINE\")).map(|k| k.1.to_string()).take(MAX).collect();
        keys.extend(keys.clone().iter().map(|k| format!(r"{k}\Parameters")));
        keys.extend(RUN_KEYS.iter().map(|k| k.to_string()));
        keys.extend(ROOT.strip_prefix(r"HKLM\").map(String::from));
        keys.sort_unstable();
        keys.dedup();
        keys.into_iter().map(|key| KeyAcl { rights: cx.sys.key_rights(&key), key, by: String::new() }).filter(|k| k.rights != 0).collect()
    })
}

fn writable_keys(cx: &Cx, all: &BTreeMap<String, Service>, keys: &[KeyAcl]) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    for k in keys {
        if ROOT.ends_with(&k.key) && k.key.ends_with(r"\Services") && k.rights & (CREATE_SUB_KEY | TAKE) != 0 {
            out.push(Finding::new(Critical, "services", "You can add services in the registry", format!("A new subkey with ImagePath, Type and Start is a service that runs a command of your own as SYSTEM after the next restart.{}", if k.by.is_empty() { String::new() } else { format!(" Granted by {}", k.by) }), ROOT)
                .fix(format!("Remove write access for normal users from {ROOT} with regedit. Only SYSTEM and administrators need it.")));
        }
        let Some((_, tail)) = k.key.split_once(r"CurrentControlSet\Services\") else { continue };
        let (name, below) = tail.split_once('\\').unwrap_or((tail, ""));
        let Some(s) = all.get(&name.to_lowercase()) else { continue };
        let by = if k.by.is_empty() { String::new() } else { format!(" Granted by {}", k.by) };
        let path = format!(r"HKLM\{}", k.key);
        let fix = format!("Remove write access for normal users from the key with regedit, or in PowerShell with Set-Acl on 'HKLM:\\{}'. Only SYSTEM and administrators need it.", k.key);
        if k.rights & (SET_VALUE | TAKE) != 0 {
            // Parameters matter only where they name something that is loaded.
            if !below.is_empty() && s.more.is_empty() { continue; }
            let how = if below.is_empty() { "You can set ImagePath to a command of your own and ObjectName to LocalSystem; it runs as SYSTEM when the service starts next." } else { "You can replace the library or program named there, which the service loads at its next start." };
            let sev = if below.is_empty() { Some(Critical) } else { s.account.worth() };
            let Some(sev) = sev else { continue };
            out.push(Finding::new(sev, "services", format!("Writable registry key of service {}", s.name), format!("{how} {}{by}", s.runs()), path).fix(fix));
        } else if k.rights & CREATE_SUB_KEY != 0 && below.is_empty() && !cx.token.elevated() {
            out.push(Finding::new(Medium, "services", format!("Keys can be added below service {}", s.name), format!("A new subkey Performance can name a DLL that a SYSTEM process loads when performance counters are read.{by}"), path).fix(fix));
        }
    }
    out
}

/// Programs, drivers, libraries and scripts of all services.
fn files(cx: &Cx, all: &BTreeMap<String, Service>, rights: &Rights) -> Vec<Finding> {
    // One program often serves several services, and is one problem.
    let mut by_file: BTreeMap<String, (String, Vec<&Service>)> = BTreeMap::new();
    for s in all.values().filter(|s| s.account.worth().is_some()) {
        let main = cx.program(&s.image).map(|p| p.0).filter(|p| absolute(p));
        for f in main.into_iter().chain(code_paths(&s.image)).chain(s.more.iter().cloned()) {
            let e = by_file.entry(f.to_lowercase()).or_insert_with(|| (f, Vec::new()));
            if !e.1.iter().any(|x| std::ptr::eq(*x, s)) { e.1.push(s); }
        }
    }
    let list: Vec<_> = by_file.into_values().collect();
    let mut out = Vec::new();
    for ((file, users), plant) in par(&list, |(f, _)| cx.plant(f)) {
        let Some(Plant { how, why, fix }) = plant else { continue };
        let may_start = |s: &Service| rights.get(&s.name.to_lowercase()).map(|r| r.0 & START != 0);
        // One that is only started on demand, and not by the user, may never run again.
        let waits = |s: &Service| s.start == 3 && may_start(s) == Some(false);
        // Judge by the service that gains the most.
        let rate = |s: &Service| if s.disabled() { Low } else { s.account.worth().unwrap_or(Low).min(if how == How::Beside || waits(s) { High } else { Critical }) };
        let Some(s) = users.iter().max_by_key(|s| rate(s)) else { continue };
        let others: Vec<_> = users.iter().filter(|x| !std::ptr::eq(**x, *s)).map(|x| x.name.as_str()).take(5).collect();
        let start = if s.disabled() { "" } else if may_start(s) == Some(true) { " You may start it yourself." } else if s.start <= 2 { " It runs again after a reboot." } else if waits(s) { " You may not start it yourself, so wait until something else does." } else { "" };
        let also = if others.is_empty() { String::new() } else { format!(" Also used by {}.", others.join(", ")) };
        let what = match extension(file).as_str() { "sys" => "driver", "dll" => "library", _ if super::is_script(file) => "script", _ => "binary" };
        let signed = if what == "driver" { " Windows loads only signed drivers, so it takes a signed one with a known hole." } else { "" };
        let detail = format!("{why} {}{start}{signed}{also}", s.runs());
        let (sev, gain) = (rate(s), if s.disabled() { Low } else { s.account.worth().unwrap_or(Low) });
        let (title, at) = match how {
            How::Beside => (format!("Writable directory of service {}", s.name), parent(file).unwrap_or(file)),
            How::Replace => (format!("Writable {what} for service {}", s.name), file.as_str()),
            How::Create => (format!("Missing {what} of service {} can be created", s.name), file.as_str()),
        };
        out.push((gain, Finding::new(sev, "services", title, detail, at).fix(fix)));
    }
    worst(out)
}

/// A command for this would need other quotes in each shell, so name the place instead.
fn quote(service: &str) -> String { format!(r"Open {ROOT}\{service} in regedit and put quotes around the path of the program in ImagePath, but not around its arguments.") }

fn unquoted(cx: &Cx, all: &BTreeMap<String, Service>) -> Vec<Finding> {
    let list: Vec<_> = all.values().filter(|s| s.program() && s.account.worth().is_some())
        .filter_map(|s| Some((s, cx.program(&s.image).filter(|p| p.1 && absolute(&p.0) && !cx.system_file(&p.0))?.0))).collect();
    let (mut out, mut harmless) = (Vec::new(), Vec::new());
    for ((s, exe), hole) in par(&list, |(_, exe)| {
        // Windows tries the text before every space as a program first: C:\Program.exe, then C:\Program Files\My.exe.
        exe.match_indices(' ').take(64).find_map(|(i, _)| {
            let first = piece(exe.get(..i)?);
            let w = cx.can(parent(&first)?, super::ADD_FILE | TAKE)?;
            Some(format!("{first} would run instead, and you can create it ({w})."))
        })
    }) {
        match hole {
            Some(why) => out.push(Finding::new(if s.disabled() { Low } else { High }, "services", format!("Unquoted path in service {}", s.name), format!("{why} {}", s.runs()), exe)
                .fix(quote(&s.name))),
            None => harmless.push((s, exe)),
        }
    }
    match harmless.as_slice() {
        [] => {}
        [(s, exe)] => out.push(Finding::new(Low, "services", format!("Unquoted path in service {}", s.name), "No directory along the path is writable for you, so this is only a mistake to correct.", exe).fix(quote(&s.name))),
        many => out.push(Finding::new(Low, "services", format!("Unquoted paths in {} services", many.len()), format!("No directory along these paths is writable for you, so these are only mistakes to correct: {}", many.iter().map(|m| m.0.name.as_str()).collect::<Vec<_>>().join(", ")), "").fix(quote("<service>"))),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accounts() {
        let me = Token::new("\"pc\\bob\",\"S-1-5-21-1-2-3-1001\"", "", "");
        let of = |n: &str| Account::of(n, &me, "PC");
        for s in ["", "LocalSystem", "localSystem", r".\LocalSystem", r"NT AUTHORITY\SYSTEM", "SYSTEM", "S-1-5-18", r"NT-AUTORITÄT\SYSTEM", r"AUTORITE NT\Système"] { assert_eq!(of(s), Account::System, "{s}"); }
        for s in [r".\bob", r"PC\Bob", "S-1-5-21-1-2-3-1001", "bob"] { assert_eq!(of(s), Account::Me, "{s}"); }
        for s in [r"CORP\bob", "bobby", r"NT SERVICE\MSSQLSERVER", r"PC\LocalAdmin"] { assert_eq!(of(s), Account::Other(s.into()), "{s}"); }
        for s in [r"NT AUTHORITY\LocalService", r"NT AUTHORITY\Local Service", "S-1-5-19"] { assert_eq!(of(s), Account::Other("LocalService".into()), "{s}"); }
        // A domain user is not the local account of the same name.
        assert_eq!(Account::of(r".\bob", &Token::new("\"corp\\bob\",\"S-1-5-21-9-9-9-1001\"", "", ""), "PC"), Account::Other(r".\bob".into()));
        let service = Token::new("\"nt authority\\network service\",\"S-1-5-20\"", "", "");
        assert_eq!(Account::of(r"NT AUTHORITY\NetworkService", &service, "PC"), Account::Me);
    }
}

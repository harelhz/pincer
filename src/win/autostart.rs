//! What runs when somebody logs on, the search path of the system and the
//! directories of installed programs.
use super::acl::{ADD_DIR, ADD_FILE, CREATE_SUB_KEY, SET_VALUE, TAKE};
use super::parse::{absolute, code_paths, tidy};
use super::services::{IMAGE_OPTIONS, RUN_KEYS, key_acls};
use super::sys::par;
use super::{CHANGE, Cx, How, lock_down, worst};
use crate::report::{Finding, Severity::*};
use std::collections::{BTreeMap, BTreeSet};

const WINLOGON: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

pub(super) fn check(cx: &Cx) -> Vec<Finding> {
    let mut out = run_keys(cx);
    winlogon(cx, &mut out);
    out.extend(startup_folder(cx));
    out.extend(search_path(cx));
    out.extend(program_folders(cx));
    for k in key_acls(cx).iter().filter(|k| RUN_KEYS.iter().any(|r| r.eq_ignore_ascii_case(&k.key))) {
        let images = k.key.eq_ignore_ascii_case(IMAGE_OPTIONS);
        if k.rights & (SET_VALUE | TAKE | if images { CREATE_SUB_KEY } else { 0 }) == 0 { continue; }
        let low = k.key.to_lowercase();
        let abuse = if images { "A subkey with the name of a program and a value Debugger starts your own program in its place, for whoever runs it. With sethc.exe that even works as SYSTEM on the logon screen." }
            else if low.ends_with("environment") { "Variables there apply to services too. With a directory of your own in Path, services load a missing DLL from it after the next restart." }
            else if low.ends_with(r"\windows") { "A DLL named in AppInit_DLLs is loaded into the programs of all users, unless Secure Boot is on." }
            else { "A value of your own there runs in the session of others, administrators included, when they log on next." };
        out.push(Finding::new(High, "autostart", "Writable registry key with commands for all users", format!("{abuse}{}", if k.by.is_empty() { String::new() } else { format!(" Granted by {}", k.by) }), format!(r"HKLM\{}", k.key))
            .fix("Remove write access for normal users from the key with regedit. Only SYSTEM and administrators need it."));
    }
    out
}

/// Programs that start for every user.
fn run_keys(cx: &Cx) -> Vec<Finding> {
    let sources: Vec<_> = RUN_KEYS.iter().take(5).copied().collect();
    let mut files: BTreeMap<String, (String, String)> = BTreeMap::new();
    for (_, key) in par(&sources, |k| cx.key(&format!(r"HKLM\{k}"))) {
        for r in key.rows() {
            let cmd = cx.env.command(&r.data);
            for f in code_paths(&cmd).into_iter().chain(cx.program(&cmd).map(|p| p.0).filter(|p| absolute(p))) { files.entry(f.to_lowercase()).or_insert_with(|| (f, r.name.clone())); }
        }
    }
    let files: Vec<_> = files.into_values().collect();
    worst(par(&files, |(f, _)| cx.plant(f)).into_iter().filter_map(|((file, name), plant)| {
        let p = plant?;
        let (title, at) = match p.how {
            How::Replace => (format!("Writable autostart program {name}"), file.as_str()),
            How::Create => (format!("Missing autostart program {name} can be created"), file.as_str()),
            How::Beside => (format!("Writable directory of autostart program {name}"), super::parent(file)?),
        };
        Some((High, Finding::new(High, "autostart", title, format!("{} It starts for every user who logs on, administrators included.", p.why), at).fix(p.fix)))
    }).collect())
}

/// Userinit and Shell start with every session. Both are lists separated by commas.
fn winlogon(cx: &Cx, out: &mut Vec<Finding>) {
    let k = cx.key(WINLOGON);
    let root = cx.env.root.to_lowercase();
    for (name, usual) in [("Userinit", "userinit.exe"), ("Shell", "explorer.exe")] {
        for part in k.get(name).unwrap_or("").split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let cmd = cx.env.command(part);
            let low = cmd.trim_matches('"').to_lowercase();
            if [usual.to_string(), format!(r"{root}\{usual}"), format!(r"{root}\system32\{usual}")].contains(&low) { continue; }
            let plant = code_paths(&cmd).into_iter().chain(cx.program(&cmd).map(|p| p.0)).find_map(|f| cx.plant(&f));
            out.push(match plant {
                Some(p) => Finding::new(High, "autostart", format!("Writable program in Winlogon {name}"), format!("{} It starts with the session of every user, administrators included.", p.why), &cmd)
                    .fix(format!("Set {name} back to {usual}, or move the program to a directory that only administrators can write to.")),
                None => Finding::new(Low, "autostart", format!("Winlogon {name} is not the default"), "It starts with the session of every user. This is normal for a kiosk, and a common place to hide malware.", &cmd),
            });
        }
    }
}

fn startup_folder(cx: &Cx) -> Vec<Finding> {
    let dir = format!(r"{}\Microsoft\Windows\Start Menu\Programs\StartUp", cx.env.get("ProgramData"));
    let abuse = "Everything in it starts when a user logs on, administrators included.";
    if let Some(w) = cx.can(&dir, ADD_FILE | TAKE) {
        return vec![Finding::new(High, "autostart", "Writable startup folder", format!("You can add programs to it ({w}). {abuse}"), &dir).fix(lock_down(&dir, true))];
    }
    let files: Vec<_> = cx.sys.list(&dir).unwrap_or_default().into_iter().filter(|(n, is_dir)| !is_dir && !n.eq_ignore_ascii_case("desktop.ini")).map(|(n, _)| format!(r"{dir}\{n}")).take(100).collect();
    par(&files, |f| cx.can(f, CHANGE)).into_iter().filter_map(|(f, w)| {
        Some(Finding::new(High, "autostart", "Writable file in the startup folder", format!("You can change it ({}). {abuse}", w?), f).fix(lock_down(f, false)))
    }).collect()
}

/// Services look for programs and missing libraries in the machine PATH. The part of the
/// user is only used by his own programs, and the environment of this process mixes both.
fn search_path(cx: &Cx) -> Vec<Finding> {
    let dirs: BTreeSet<String> = cx.env.get("Path").split(';').map(|d| tidy(d.trim().trim_matches('"'))).filter(|d| absolute(d) && !cx.system_file(d)).take(500).collect();
    let dirs: Vec<_> = dirs.into_iter().collect();
    let abuse = "Several services that run as SYSTEM look for missing libraries in PATH, for example WptsExtensions.dll of the task scheduler. A DLL with such a name there runs with their rights.";
    par(&dirs, |d| (cx.can(d, ADD_FILE | TAKE), cx.creatable(d, ADD_DIR))).into_iter().filter_map(|(d, found)| match found {
        (Some(w), _) => Some(Finding::new(High, "path", "Writable directory in the machine PATH", format!("You can add files to it ({w}). {abuse}"), d)
            .fix("Remove it from the Path of the system. Users who need it can have it in their own PATH. If it has to stay, let only administrators write to it.")),
        (None, Some(w)) => Some(Finding::new(High, "path", "Missing directory in the machine PATH can be created", format!("You can create it ({w}). {abuse}"), d).fix("Remove the entry from the Path of the system.")),
        _ => None,
    }).collect()
}

/// Programs that others start by hand. Installers like to open their directory for everybody.
fn program_folders(cx: &Cx) -> Vec<Finding> {
    let mut dirs = BTreeSet::new();
    for base in ["ProgramFiles", "ProgramFiles(x86)"].map(|v| tidy(cx.env.get(v))) {
        for (name, is_dir) in cx.sys.list(&base).unwrap_or_default().into_iter().take(300) {
            // The two for Store apps have special lists and are open by design.
            if is_dir && !["windowsapps", "modifiablewindowsapps"].contains(&name.to_lowercase().as_str()) { dirs.insert(format!(r"{base}\{name}")); }
        }
    }
    let dirs: Vec<_> = dirs.into_iter().collect();
    let open: Vec<_> = par(&dirs, |d| cx.can(d, ADD_FILE | TAKE)).into_iter().filter_map(|(d, w)| Some((d, w?))).collect();
    open.into_iter().map(|(d, w)| Finding::new(Medium, "programs", "Writable program directory", format!("You can add or replace files in it ({w}). Whoever starts the program from there runs your code, for example an administrator."), d).fix(lock_down(d, true))).collect()
}

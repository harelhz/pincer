//! Privileges and groups of the current user.
use super::{Cx, acl::{ADMINS, SYSTEM}, parse};
use crate::report::{Finding, Severity::{self, *}};

/// Privileges that commonly lead to SYSTEM, with what they allow.
const PRIVILEGES: &[(&str, Severity, &str)] = &[
    ("SeTcbPrivilege", Critical, "Acts as part of the operating system, so it can log on as anybody."),
    ("SeCreateTokenPrivilege", Critical, "Can make a token with any groups, SYSTEM included."),
    ("SeImpersonatePrivilege", High, "A SYSTEM service that is lured into connecting to a local pipe or COM object can be impersonated (the potato family of tools)."),
    ("SeAssignPrimaryTokenPrivilege", High, "A SYSTEM token from a lured service can be given to a new process (the potato family of tools)."),
    ("SeBackupPrivilege", High, "Reads any file, for example with robocopy /b, including the SAM and SYSTEM hives with the local password hashes."),
    ("SeRestorePrivilege", High, "Writes any file and registry key, for example the program of a service that runs as SYSTEM."),
    ("SeDebugPrivilege", High, "Opens SYSTEM processes, which is enough to run code in them or to read passwords from LSASS."),
    ("SeTakeOwnershipPrivilege", High, "Takes over any file or registry key, for example the program of a service, and then rewrites its access list."),
    ("SeLoadDriverPrivilege", High, "Loads drivers. A signed driver with a known hole gives code in the kernel."),
    ("SeRelabelPrivilege", High, "Raises the integrity level of objects, which opens SYSTEM processes."),
    ("SeTrustedCredManAccessPrivilege", High, "Reads the saved credentials of other users from Credential Manager."),
    ("SeManageVolumePrivilege", Medium, "Can change the access lists of a whole volume, which ends in writing to system directories."),
];

/// Groups with a fixed SID.
const GROUPS: &[(&str, Severity, &str, &str)] = &[
    ("S-1-5-32-551", High, "Backup Operators", "May read every file and hive, for example the SAM database over the remote registry."),
    ("S-1-5-32-549", High, "Server Operators", "May change and start services, which run as SYSTEM."),
    ("S-1-5-32-548", Medium, "Account Operators", "May create users and change most groups of the domain."),
    ("S-1-5-32-550", Medium, "Print Operators", "May load printer drivers on domain controllers, which run in the kernel."),
    ("S-1-5-32-578", Medium, "Hyper-V Administrators", "Controls all virtual machines and their disks, which is full access to every guest."),
    ("S-1-5-32-556", Medium, "Network Configuration Operators", "May change network settings and DNS servers. On systems without the update of January 2025 it leads to SYSTEM (CVE-2025-21293)."),
    ("S-1-5-32-573", Low, "Event Log Readers", "Logs often contain command lines with passwords."),
    ("S-1-5-32-580", Info, "Remote Management Users", "May log on over WinRM."),
    ("S-1-5-32-555", Info, "Remote Desktop Users", "May log on over RDP."),
];

/// Domain groups by the last part of the SID.
const DOMAIN: &[(&str, Severity, &str, &str)] = &[
    ("512", Critical, "Domain Admins", "Full control of the domain."),
    ("519", Critical, "Enterprise Admins", "Full control of the whole forest."),
    ("518", Critical, "Schema Admins", "May change the schema and with it the rights on every new object of the forest."),
    ("520", High, "Group Policy Creator Owners", "May create group policies, which run commands on every computer they are linked to."),
    ("526", High, "Key Admins", "May add sign-in keys to accounts and take them over (shadow credentials)."),
    ("527", High, "Enterprise Key Admins", "May add sign-in keys to accounts and take them over (shadow credentials)."),
];

/// Groups without a fixed number. These names are the same in every language.
const NAMED: &[(&str, Severity, &str)] = &[
    ("DnsAdmins", High, "Manages the DNS server, usually a domain controller. On systems without current updates it may also name a DLL that the service loads as SYSTEM."),
    ("Exchange Windows Permissions", High, "May change the access list of the domain on older Exchange installations, which allows DCSync."),
    ("Organization Management", High, "Controls Exchange and, on older installations, the access list of the domain."),
    ("docker-users", Medium, "Containers of the Docker service can mount the disk of the host and write to it with full rights."),
];

fn held(text: &str) -> Vec<&'static (&'static str, Severity, &'static str)> {
    // A disabled privilege can be enabled at any time, so the state column does not matter.
    let names: Vec<String> = parse::csv(text).into_iter().filter_map(|r| r.into_iter().next()).collect();
    PRIVILEGES.iter().filter(|p| names.iter().any(|n| n == p.0)).collect()
}

pub(super) fn check(cx: &Cx) -> Vec<Finding> {
    let t = &cx.token;
    let privileges = held(&cx.sys.run("whoami", &["/priv", "/fo", "csv", "/nh"]).unwrap_or_default());
    let mut out = Vec::new();
    if t.sid == SYSTEM {
        return vec![Finding::new(Info, "token", "Running as SYSTEM", "Nothing is left to gain on this machine.", &t.name)];
    }
    if t.elevated() && t.has(ADMINS) {
        // These come with every administrator token and say nothing new.
        let by = privileges.iter().map(|p| p.0).take(3).collect::<Vec<_>>().join(", ");
        out.push(Finding::new(Info, "token", "Running as administrator", format!("SYSTEM is one step away{}. Write access is reported only where users without these rights have it too.", if by.is_empty() { by } else { format!(", for example with {by}") }), &t.name));
    } else {
        let fix = "Take the right away from this account in secpol.msc, Local Policies, User Rights Assignment. A service that needs it by default should be limited to the privileges it uses (sc.exe privs).";
        out.extend(privileges.iter().map(|p| Finding::new(p.1, "token", p.0, p.2, "").fix(fix)));
        if t.has(ADMINS) {
            let pol = cx.key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System");
            let note = match (pol.num("EnableLUA"), pol.num("ConsentPromptBehaviorAdmin")) {
                (Some(0), _) => "UAC is off, so new processes have full rights already.",
                (_, Some(0)) => "This process is limited, but elevation is silent: no prompt appears (ConsentPromptBehaviorAdmin is 0).",
                (_, Some(1..=4)) => "This process is limited, and UAC is set to always ask.",
                _ => "This process is limited. Only a UAC prompt stands in the way, and UAC is not a security boundary: there are many ways around it at the default level.",
            };
            out.push(Finding::new(High, "groups", "Member of Administrators", note, &t.name).fix("Use an account without administrator rights for daily work, and set UAC to always notify."));
        }
    }
    let fix = "Remove the account from the group, or use a separate account for this task.";
    for (name, sid) in t.groups() {
        let found = GROUPS.iter().find(|g| g.0.eq_ignore_ascii_case(sid)).map(|g| (g.1, g.2, g.3))
            .or_else(|| DOMAIN.iter().find(|g| sid.starts_with("s-1-5-21-") && sid.rsplit('-').next() == Some(g.0)).map(|g| (g.1, g.2, g.3)))
            .or_else(|| NAMED.iter().find(|g| sid.starts_with("s-1-5-21-") && name.rsplit('\\').next().is_some_and(|n| n.eq_ignore_ascii_case(g.0))).map(|g| (g.1, g.0, g.2)));
        if let Some((sev, title, abuse)) = found { out.push(Finding::new(sev, "groups", format!("Member of {title}"), abuse, name).fix(fix)); }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn privileges_in_any_language() {
        for t in [
            "\"SeImpersonatePrivilege\",\"Impersonate a client after authentication\",\"Enabled\"\r\n\"SeChangeNotifyPrivilege\",\"Bypass traverse checking\",\"Enabled\"\r\n",
            "\"SeImpersonatePrivilege\",\"Annehmen der Clientidentität nach Authentifizierung\",\"Aktiviert\"\r\n\"SeShutdownPrivilege\",\"Herunterfahren des Systems\",\"Deaktiviert\"\r\n",
            "\"SeImpersonatePrivilege\",\"Emprunter l'identité d'un client après l'authentification\",\"Désactivé\"\r\n",
        ] { assert_eq!(held(t).iter().map(|p| p.0).collect::<Vec<_>>(), ["SeImpersonatePrivilege"]); }
    }
}

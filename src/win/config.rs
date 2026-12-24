//! Machine-wide settings in the registry that weaken the whole system.
use super::{Cx, Finding, Severity::*};

const POLICIES: &str = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
const LSA: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa";
const WINLOGON: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
const UPDATE: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
const PRINT: &str = r"HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint";

pub(super) fn check(cx: &Cx) -> Vec<Finding> {
    let mut out = Vec::new();
    installer(cx, &mut out);
    autologon(cx, &mut out);
    uac(cx, &mut out);
    lsa(cx, &mut out);
    updates(cx, &mut out);
    printing(cx, &mut out);
    let smb = r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
    if cx.key(smb).num("SMB1") == Some(1) {
        out.push(Finding::new(Medium, "registry", "SMB version 1 is switched on", "The old protocol has no protection against tampering, and unpatched systems can be taken over through it (MS17-010).", smb)
            .fix("In PowerShell: Set-SmbServerConfiguration -EnableSMB1Protocol $false"));
    }
    out
}

fn installer(cx: &Cx, out: &mut Vec<Finding>) {
    let key = r"SOFTWARE\Policies\Microsoft\Windows\Installer";
    if ["HKLM", "HKCU"].iter().all(|h| cx.key(&format!(r"{h}\{key}")).num("AlwaysInstallElevated") == Some(1)) {
        out.push(Finding::new(Critical, "registry", "AlwaysInstallElevated is on", "Every MSI package is installed as SYSTEM, whoever starts it. A package with a command of your own (msiexec /quiet /i) gives SYSTEM at once.", format!(r"HKLM\{key}"))
            .fix("Disable the policy \"Always install with elevated privileges\" for both computer and user, or delete AlwaysInstallElevated in HKLM and HKCU."));
    }
}

fn autologon(cx: &Cx, out: &mut Vec<Finding>) {
    let k = cx.key(WINLOGON);
    for (value, user, domain) in [("DefaultPassword", "DefaultUserName", "DefaultDomainName"), ("AltDefaultPassword", "AltDefaultUserName", "AltDefaultDomainName")] {
        let Some(p) = k.get(value) else { continue };
        let who = [k.get(domain), k.get(user)].into_iter().flatten().collect::<Vec<_>>().join("\\");
        out.push(Finding::new(High, "registry", "Autologon password in the registry", format!("{value} of {}: {}. Every user of this machine can read it and log on as that account.", if who.is_empty() { "an unnamed account" } else { &who }, cx.mask(p)), WINLOGON)
            .fix(format!("Delete the value {value} and change the password. If autologon is needed, set it with Sysinternals Autologon, which stores it as an LSA secret.")));
    }
}

fn uac(cx: &Cx, out: &mut Vec<Finding>) {
    let k = cx.key(POLICIES);
    if k.num("EnableLUA") == Some(0) {
        out.push(Finding::new(Medium, "registry", "UAC is disabled", "Programs of administrators always run with full rights, so whatever gets into one of them owns the machine without a prompt.", POLICIES).fix("Set EnableLUA to 1 and restart."));
    } else if k.num("ConsentPromptBehaviorAdmin") == Some(0) {
        out.push(Finding::new(Medium, "registry", "UAC elevates without asking", "Any program of an administrator can get full rights silently (ConsentPromptBehaviorAdmin is 0).", POLICIES).fix("Set ConsentPromptBehaviorAdmin to 2, which always asks on the secure desktop."));
    }
    if k.num("LocalAccountTokenFilterPolicy") == Some(1) {
        out.push(Finding::new(Medium, "registry", "Remote local admins get full tokens", "The password or hash of any local administrator is enough to run commands here over the network (pass the hash), not only that of the built-in one.", POLICIES)
            .fix("Delete LocalAccountTokenFilterPolicy, and give every machine its own local administrator password with Windows LAPS."));
    }
}

fn lsa(cx: &Cx, out: &mut Vec<Finding>) {
    let k = cx.key(LSA);
    // Since Windows 11 22H2 new installations protect LSA without this value.
    let recent = cx.key(super::system::CURRENT).num("CurrentBuild").is_some_and(|b| b >= 22621);
    if k.read() && k.num("RunAsPPL").unwrap_or(0) == 0 && !recent {
        out.push(Finding::new(Low, "registry", "LSA protection is not enforced by the registry", "An administrator can read passwords and hashes of logged-on users from the memory of LSASS.", LSA).fix("Set RunAsPPL to 1 and restart, after a test for old smart card or password filter drivers."));
    }
    if let Some(level @ 0..=2) = k.num("LmCompatibilityLevel") {
        out.push(Finding::new(Medium, "registry", "NTLM version 1 is sent", format!("LmCompatibilityLevel is {level}. Whoever makes this machine log on to a server of his own gets a response that can be cracked to the NT hash, whatever the password is."), LSA).fix("Set LmCompatibilityLevel to 5, or delete it for the default of 3."));
    }
    if k.num("NoLMHash") == Some(0) {
        out.push(Finding::new(Medium, "registry", "LM hashes are stored", "NoLMHash is 0. LM hashes in the SAM database are cracked in minutes.", LSA).fix("Set NoLMHash to 1 and change all local passwords."));
    }
    let w = r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest";
    if cx.key(w).num("UseLogonCredential") == Some(1) {
        out.push(Finding::new(High, "registry", "WDigest keeps clear-text passwords in memory", "An administrator can read the password of everybody who logs on from the memory of LSASS. This is off by default, so somebody switched it on.", w).fix("Set UseLogonCredential to 0, and change the passwords used on this machine since."));
    }
}

fn updates(cx: &Cx, out: &mut Vec<Finding>) {
    // The server is ignored unless the second key says to use it.
    let k = cx.key(UPDATE);
    let Some(u) = k.get("WUServer").filter(|u| u.to_ascii_lowercase().starts_with("http://")) else { return };
    if cx.key(&format!(r"{UPDATE}\AU")).num("UseWUServer") != Some(1) { return; }
    out.push(Finding::new(High, "registry", "WSUS over plain HTTP", format!("Updates come from {u}. Whoever can redirect that connection, for example with ARP spoofing in the same network, can offer a signed Microsoft tool with arguments of his choice as an update, and it runs as SYSTEM. Before the updates of September 2020 a local user only had to change his proxy settings (CVE-2020-1013)."), UPDATE)
        .fix("Give the WSUS server a certificate and set WUServer and WUStatusServer to its https:// address."));
}

fn printing(cx: &Cx, out: &mut Vec<Finding>) {
    let k = cx.key(PRINT);
    if k.num("RestrictDriverInstallationToAdministrators") != Some(0) { return; }
    // Without the spooler there is nothing to attack.
    let off = cx.key(r"HKLM\SYSTEM\CurrentControlSet\Services\Spooler").num("Start") == Some(4);
    let silent = k.num("NoWarningNoElevationOnInstall") == Some(1) || matches!(k.num("UpdatePromptSettings"), Some(1 | 2));
    let sev = if off { Low } else if silent { High } else { Medium };
    out.push(Finding::new(sev, "registry", "Users can install printer drivers", format!("Connecting to a printer on a server of your own loads its driver, a DLL, as SYSTEM (PrintNightmare, CVE-2021-34527). This works on patched systems too when the policy allows it.{}", if off { " The spooler service is disabled at the moment." } else { "" }), PRINT)
        .fix("Delete RestrictDriverInstallationToAdministrators or set it to 1, and set NoWarningNoElevationOnInstall and UpdatePromptSettings to 0. Disable the Spooler service where nothing is printed."));
}

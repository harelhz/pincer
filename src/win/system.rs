//! The operating system, its patch level and services that listen only locally.
use super::{Cx, parse};
use crate::report::{Finding, Severity::*, now};
use std::collections::{BTreeMap, BTreeSet};

/// Title of the first finding, which every machine has.
pub(super) const OS: &str = "Operating system";
pub(super) const CURRENT: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion";

/// Last day with free security updates of each build, by edition: Home and Pro, Enterprise and Education, LTSC, IoT LTSC, server.
const SUPPORT: &[(u32, [&str; 5])] = &[
    (7601, ["2020-01-14", "2020-01-14", "", "", "2020-01-14"]), (9200, ["2016-01-12", "2016-01-12", "", "", "2023-10-10"]), (9600, ["2023-01-10", "2023-01-10", "", "", "2023-10-10"]),
    (10240, ["2017-05-09", "2017-05-09", "2025-10-14", "2025-10-14", ""]), (10586, ["2017-10-10", "2018-04-10", "", "", ""]), (14393, ["2018-04-10", "2019-04-09", "2026-10-13", "2026-10-13", "2027-01-12"]),
    (15063, ["2018-10-09", "2019-10-08", "", "", ""]), (16299, ["2019-04-09", "2020-10-13", "", "", ""]), (17134, ["2019-11-12", "2021-05-11", "", "", ""]),
    (17763, ["2020-11-10", "2021-05-11", "2029-01-09", "2029-01-09", "2029-01-09"]), (18362, ["2020-12-08", "2020-12-08", "", "", "2020-12-08"]), (18363, ["2021-05-11", "2022-05-10", "", "", "2021-05-11"]),
    (19041, ["2021-12-14", "2021-12-14", "", "", "2021-12-14"]), (19042, ["2022-05-10", "2023-05-09", "", "", "2022-08-09"]), (19043, ["2022-12-13", "2022-12-13", "", "", ""]),
    (19044, ["2023-06-13", "2024-06-11", "2027-01-12", "2032-01-13", ""]), (19045, ["2025-10-14", "2025-10-14", "", "", ""]), (20348, ["", "", "", "", "2031-10-14"]),
    (22000, ["2023-10-10", "2024-10-08", "", "", ""]), (22621, ["2024-10-08", "2025-10-14", "", "", ""]), (22631, ["2025-11-11", "2026-11-10", "", "", ""]),
    (25398, ["", "", "", "", "2025-10-24"]), (26100, ["2026-10-13", "2027-10-12", "2029-10-09", "2034-10-10", "2034-11-14"]), (26200, ["2027-10-12", "2028-10-10", "", "", ""]),
];

pub(super) fn check(cx: &Cx) -> Vec<Finding> {
    let k = cx.key(CURRENT);
    let get = |v| k.get(v).unwrap_or("");
    let build = parse::number(get("CurrentBuild")).unwrap_or(0);
    let patch = k.num("UBR").map(|u| format!(".{u}")).unwrap_or_default();
    // Windows 11 still calls itself Windows 10 in the registry.
    let name = if build >= 22000 { get("ProductName").replace("Windows 10", "Windows 11") } else { get("ProductName").to_string() };
    let release = k.get("DisplayVersion").or_else(|| k.get("ReleaseId")).unwrap_or("");
    let mut out = Vec::new();
    if build > 0 {
        let title = [name.as_str(), release].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
        out.push(Finding::new(Info, "system", OS, format!("{title} build {build}{patch}"), ""));
        out.extend(support(build, if get("InstallationType").starts_with("Server") { "Server" } else { get("EditionID") }, &now()));
        out.push(hotfixes(cx, &format!("{build}{patch}")));
    }
    let domain = cx.key(r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters");
    if let Some(d) = domain.get("Domain") {
        out.push(Finding::new(Info, "system", "Member of a domain", d, ""));
        out.extend(laps(cx));
    }
    let ports = local_ports(&cx.sys.run("netstat", &["-ano"]).unwrap_or_default());
    if !ports.is_empty() {
        let names: BTreeMap<String, String> = parse::csv(&cx.sys.run("tasklist", &["/fo", "csv", "/nh"]).unwrap_or_default()).into_iter()
            .filter_map(|r| { let mut r = r.into_iter(); let name = r.next()?; Some((r.next()?, name)) }).collect();
        let list: Vec<_> = ports.iter().map(|(at, pid)| format!("{at} ({})", names.get(pid).map_or_else(|| format!("pid {pid}"), |n| format!("{n}, pid {pid}")))).collect();
        out.push(Finding::new(Info, "network", "Services only reachable locally", list.join(", "), ""));
    }
    out
}

/// A guess from the version alone: extended updates are not visible here.
fn support(build: u32, edition: &str, today: &str) -> Option<Finding> {
    let (_, dates) = SUPPORT.iter().find(|s| s.0 == build)?;
    let is = |list: &[&str]| list.iter().any(|p| edition.starts_with(p));
    let end = if is(&["Server"]) && !is(&["ServerRdsh"]) { dates[4] } else if is(&["IoTEnterpriseS"]) { dates[3] } else if is(&["EnterpriseS"]) { dates[2] }
        else if is(&["Core", "Professional"]) { dates[0] } else if is(&["Enterprise", "Education", "IoTEnterprise", "ServerRdsh"]) { dates[1] }
        // Better silent than wrong about an edition we do not know.
        else { dates.iter().take(4).max()? };
    if end.is_empty() || today.get(..10)? <= end { return None; }
    // Everything before Windows 10 has public exploits that work on every installation.
    let (sev, how) = if build < 10240 { (Medium, "Public local exploits exist for bugs found since then.") } else { (Low, "Bugs found since then stay open.") };
    Some(Finding::new(sev, "system", "This Windows version gets no free updates any more", format!("Support ended on {end}. {how} This is judged by the build number and edition; extended security updates (ESU) are not taken into account."), "").fix("Upgrade to a supported version, or use extended security updates until that is done."))
}

fn hotfixes(cx: &Cx, build: &str) -> Finding {
    let kb = |t: String| t.split_whitespace().filter(|w| w.strip_prefix("KB").is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))).map(String::from).collect::<BTreeSet<_>>();
    // wmic is gone from new versions of Windows 11.
    let mut list = kb(cx.sys.run("wmic", &["qfe", "get", "HotFixID"]).unwrap_or_default());
    if list.is_empty() { list = kb(cx.sys.run("powershell", &["-NoProfile", "-NonInteractive", "-Command", "(Get-HotFix).HotFixID"]).unwrap_or_default()); }
    let detail = if list.is_empty() { format!("The list is not available. The build number {build} tells the patch level: compare it with the release history of Microsoft.") } else { list.into_iter().collect::<Vec<_>>().join(" ") };
    Finding::new(Info, "system", "Installed hotfixes", detail, "")
}

fn laps(cx: &Cx) -> Option<Finding> {
    // A domain controller has no local accounts.
    if cx.key(r"HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions").get("ProductType") == Some("LanmanNT") { return None; }
    let keys = [
        cx.key(r"HKLM\SOFTWARE\Microsoft\Policies\LAPS"), cx.key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS"), cx.key(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS\Config"),
        cx.key(r"HKLM\SOFTWARE\Policies\Microsoft Services\AdmPwd"),
    ];
    if keys.iter().any(|k| !k.read() || k.num("BackupDirectory").is_some_and(|b| b > 0) || k.num("AdmPwdEnabled") == Some(1)) { return None; }
    Some(Finding::new(Low, "system", "The local administrator password is not managed", "No policy of Windows LAPS was found. If machines share the password, one of them opens all others.", "").fix("Turn on Windows LAPS with a group policy or Intune."))
}

/// Listening TCP sockets on the loopback addresses, with the process id. The state column is translated, a foreign port of 0 is not.
fn local_ports(text: &str) -> Vec<(String, String)> {
    let set: BTreeSet<_> = text.lines().filter_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        let &[proto, local, remote, .., pid] = f.as_slice() else { return None };
        (proto == "TCP" && (local.starts_with("127.") || local.starts_with("[::1]:")) && remote.ends_with(":0")).then(|| (local.to_string(), pid.to_string()))
    }).take(100).collect();
    set.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loopback_listeners() {
        let t = "\r\nAktive Verbindungen\r\n\r\n  Proto  Lokale Adresse         Remoteadresse          Status           PID\r\n  TCP    0.0.0.0:135            0.0.0.0:0              ABHÖREN         900\r\n  \
            TCP    127.0.0.1:3306         0.0.0.0:0              ABHÖREN         1234\r\n  TCP    127.0.0.1:50000        127.0.0.1:3306         HERGESTELLT     77\r\n  TCP    [::1]:5432             [::]:0                 ABHÖREN         4321\r\n  \
            TCP    127.0.0.5:8000         0.0.0.0:0              ABHÖREN         78\r\n  UDP    127.0.0.1:1900         *:*                                    55\r\n  TCP    [::]:135               [::]:0                 ABHÖREN         900\r\n";
        let got = local_ports(t);
        assert_eq!(got.iter().map(|(a, p)| (a.as_str(), p.as_str())).collect::<Vec<_>>(), [("127.0.0.1:3306", "1234"), ("127.0.0.5:8000", "78"), ("[::1]:5432", "4321")]);
    }
    #[test]
    fn end_of_support() {
        let s = |b, edition, day| support(b, edition, day).map(|f| f.severity);
        assert_eq!(s(7601, "Professional", "2024-05-01 00:00:00 UTC"), Some(Medium));
        assert_eq!((s(19045, "Core", "2025-10-14 10:00:00 UTC"), s(19045, "Core", "2025-10-15 10:00:00 UTC")), (None, Some(Low)));
        assert_eq!((s(20348, "Server", "2026-01-01"), s(20348, "Core", "2099-01-01"), s(99999, "Core", "2099-01-01")), (None, None, None));
        // The same build is supported for years longer in some editions.
        let on = |day| ["ProfessionalN", "Education", "EnterpriseS", "IoTEnterpriseS", "", "Something"].map(|e| s(19044, e, day).is_some());
        assert_eq!(on("2023-12-01"), [true, false, false, false, false, false]);
        assert_eq!(on("2026-12-24"), [true, true, false, false, false, false]);
        assert_eq!(on("2027-02-01"), [true, true, true, false, false, false]);
        assert_eq!((s(26100, "ServerRdsh", "2028-01-01"), s(26100, "Server", "2028-01-01"), s(26100, "", "2028-01-01")), (Some(Low), None, None));
        assert!(SUPPORT.iter().flat_map(|s| s.1).all(|d| d.is_empty() || (d.len() == 10 && d.starts_with("20"))));
        assert!(SUPPORT.is_sorted_by_key(|s| s.0));
    }
}

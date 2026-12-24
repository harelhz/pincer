//! Known holes in the kernel and in glibc, judged by version and build.
//!
//! Distributions fix bugs without a new upstream version. Where something
//! tells more than the version (Ubuntu's build number, the day of the build)
//! that decides; everywhere else the finding says that it is a guess.
use super::access::{list, read, read_bytes};
use super::{Lead, Section, When};
use crate::report::{Severity::*, ver};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

/// What a kernel exploit needs as an ordinary user, which many systems switch off.
#[derive(Clone, Copy, PartialEq)]
enum Needs { Nothing, UserNs, Bpf, AfAlg, Esp }

struct Bug {
    cve: &'static str,
    name: &'static str,
    /// First affected and first fixed mainline version. Both are empty for bugs that only Ubuntu has;
    /// without the second one only the day of the build decides.
    from: &'static [u32],
    fixed: &'static [u32],
    /// Year and month in which the fix or the bug became public.
    public: (u32, u32),
    /// Fixes in stable branches.
    stable: &'static [&'static [u32]],
    /// First fixed Ubuntu build per series, `4.4.0-45` as [4, 4, 0, 45].
    ubuntu: &'static [&'static [u32]],
    needs: Needs,
}

/// Ubuntu series that got no fix because their support had ended.
const NEVER: u32 = u32::MAX;

const BUGS: &[Bug] = &[
    Bug { cve: "CVE-2016-5195", public: (2016, 10), name: "Dirty COW", from: &[2, 6, 22], fixed: &[4, 8, 3], needs: Needs::Nothing,
        stable: &[&[4, 7, 9], &[4, 4, 26], &[4, 1, 35], &[3, 18, 44], &[3, 16, 38], &[3, 12, 66], &[3, 10, 104], &[3, 4, 113], &[3, 2, 83]],
        ubuntu: &[&[3, 2, 0, 113], &[3, 13, 0, 100], &[3, 19, 0, 73], &[4, 4, 0, 45], &[4, 8, 0, 26]] },
    Bug { cve: "CVE-2017-16995", public: (2017, 12), name: "eBPF verifier sign extension", from: &[4, 4], fixed: &[4, 14, 9], needs: Needs::Bpf, stable: &[&[4, 9, 72]], ubuntu: &[&[4, 4, 0, 119]] },
    Bug { cve: "CVE-2021-3490", public: (2021, 5), name: "eBPF 32-bit bounds", from: &[5, 7], fixed: &[5, 13], needs: Needs::Bpf, stable: &[&[5, 12, 4], &[5, 11, 21], &[5, 10, 37]], ubuntu: &[&[5, 8, 0, 53], &[5, 11, 0, 17]] },
    Bug { cve: "CVE-2021-22555", public: (2021, 4), name: "Netfilter heap write", from: &[2, 6, 19], fixed: &[5, 12], needs: Needs::UserNs,
        stable: &[&[5, 11, 15], &[5, 10, 31], &[5, 4, 113], &[4, 19, 188], &[4, 14, 231], &[4, 9, 267], &[4, 4, 267]], ubuntu: &[] },
    Bug { cve: "CVE-2022-0847", public: (2022, 2), name: "Dirty Pipe", from: &[5, 8], fixed: &[5, 16, 11], needs: Needs::Nothing, stable: &[&[5, 15, 25], &[5, 10, 102]], ubuntu: &[] },
    Bug { cve: "CVE-2023-0386", public: (2023, 1), name: "OverlayFS copy-up", from: &[5, 11], fixed: &[6, 2], needs: Needs::UserNs, stable: &[&[6, 1, 9], &[5, 15, 91]], ubuntu: &[] },
    Bug { cve: "CVE-2024-1086", public: (2024, 1), name: "nf_tables use-after-free", from: &[3, 15], fixed: &[6, 8], needs: Needs::UserNs,
        stable: &[&[6, 7, 3], &[6, 6, 15], &[6, 1, 76], &[5, 15, 149], &[5, 10, 210], &[5, 4, 269], &[4, 19, 307]], ubuntu: &[] },
    Bug { cve: "CVE-2026-31431", public: (2026, 4), name: "Copy Fail", from: &[4, 14], fixed: &[], needs: Needs::AfAlg, stable: &[], ubuntu: &[] },
    Bug { cve: "CVE-2026-43284", public: (2026, 5), name: "Dirty Frag", from: &[4, 10], fixed: &[], needs: Needs::Esp, stable: &[], ubuntu: &[] },
    Bug { cve: "CVE-2015-1328", public: (2015, 6), name: "Ubuntu OverlayFS", from: &[], fixed: &[], stable: &[], needs: Needs::UserNs, ubuntu: &[&[3, 13, 0, 55], &[3, 16, 0, 41], &[3, 19, 0, 21]] },
    Bug { cve: "CVE-2021-3493", public: (2021, 4), name: "Ubuntu OverlayFS capabilities", from: &[], fixed: &[], stable: &[], needs: Needs::UserNs,
        ubuntu: &[&[4, 4, 0, 209], &[4, 8, 0, NEVER], &[4, 10, 0, NEVER], &[4, 11, 0, NEVER], &[4, 13, 0, NEVER], &[4, 15, 0, 142], &[4, 18, 0, NEVER], &[5, 0, 0, NEVER], &[5, 3, 0, NEVER], &[5, 4, 0, 72], &[5, 8, 0, 50]] },
    Bug { cve: "CVE-2023-2640 and CVE-2023-32629", public: (2023, 7), name: "GameOver(lay)", from: &[], fixed: &[], stable: &[], needs: Needs::UserNs, ubuntu: &[&[5, 4, 0, 155], &[5, 19, 0, 50], &[6, 2, 0, 26]] },
];

/// The upstream version behind a distribution kernel. Debian's `uname -r` stops at 6.1.0
/// and Ubuntu's at 5.15.0; the stable release is only in /proc/version(_signature).
fn upstream(rel: &str, version: &str, signature: &str) -> String {
    if let Some(v) = signature.split_whitespace().last().filter(|v| v.starts_with(|c: char| c.is_ascii_digit())) { return v.into(); }
    if let Some((_, v)) = version.rsplit_once(" Debian ") { return v.split_whitespace().next().unwrap_or(rel).into(); }
    rel.into()
}

/// How sure it is that a kernel in the affected range has the bug.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Odds { Sure(&'static str), Guess, Slim }

/// Months since the year 0, to compare dates.
const fn month(year: u32, month: u32) -> u32 { year * 12 + month - 1 }

/// The month in which the kernel was built, from the end of /proc/version: `Tue Nov 14 13:30:08 UTC 2023`,
/// `Mon, 14 Dec 2026 17:35:41 +0000` or `(2024-11-22)`. Long lines are cut off by the kernel.
/// Systems with reproducible builds have a date of the seventies there, which says nothing.
fn built(version: &str) -> Option<u32> {
    const MONTHS: &str = "JanFebMarAprMayJunJulAugSepOctNovDec";
    let year = |w: &str| w.parse().ok().filter(|y| w.len() == 4 && (2005..2100).contains(y));
    let w: Vec<&str> = version.split(|c: char| c.is_whitespace() || "(),".contains(c)).filter(|w| !w.is_empty()).collect();
    w.iter().enumerate().rev().find_map(|(i, x)| {
        let mut iso = x.split('-');
        if let (Some(y), Some(m), Some(d), None) = (iso.next().and_then(year), iso.next().and_then(|m| m.parse().ok()), iso.next(), iso.next()) { return (d.len() == 2 && (1..=12).contains(&m)).then(|| month(y, m)); }
        let m = MONTHS.find(*x).filter(|at| x.len() == 3 && at % 3 == 0)?;
        w.get(i + 1..)?.iter().take(5).find_map(|x| year(x)).map(|y| month(y, m as u32 / 3 + 1))
    })
}

/// The same from the date of the kernel's file, which packages keep.
fn file_month(rel: &str) -> Option<u32> {
    let t = [format!("/boot/vmlinuz-{rel}"), format!("/lib/modules/{rel}/vmlinuz"), format!("/lib/modules/{rel}/modules.builtin")].iter().find_map(|p| std::fs::metadata(p).ok())?.mtime();
    // An average month is exact enough.
    u32::try_from(t / 2_629_746).ok().map(|n| month(1970, 1) + n).filter(|m| *m >= month(2005, 1))
}

/// Does somebody port fixes to this kernel without raising its version?
fn patched_by_vendor(rel: &str, version: &str) -> bool {
    ["Ubuntu", "ebian", "Red Hat", "SUSE", "suse"].iter().any(|n| version.contains(n)) || [".el", ".fc", ".amzn", ".uek", ".cm2", ".azl", ".ph", "-default", "-generic", "-aws", "-azure", "-gcp", "-kali"].iter().any(|n| rel.contains(n))
}

/// Bugs in the range of this kernel, and how likely it has them.
fn hits(rel: &str, version: &str, signature: &str, built: Option<u32>) -> Vec<(&'static Bug, Odds)> {
    let base = upstream(rel, version, signature);
    let v: Vec<u32> = ver(base.split('-').next().unwrap_or("")).into_iter().take(3).collect();
    let build: Vec<u32> = if version.contains("Ubuntu") || signature.starts_with("Ubuntu") { ver(rel).into_iter().take(4).collect() } else { vec![] };
    if v.len() < 2 { return vec![]; }
    let vendor = patched_by_vendor(rel, version) || !signature.is_empty();
    BUGS.iter().filter_map(|b| {
        if build.len() == 4 && let Some(u) = b.ubuntu.iter().find(|u| u[..3] == build[..3]) { return (build.as_slice() < *u).then_some((b, Odds::Sure("Ubuntu's build number is older than the one with the fix"))); }
        let branch = b.stable.iter().find(|f| v[..2] == f[..2]);
        let date_only = b.fixed.is_empty();
        if b.from.is_empty() || v.as_slice() < b.from || (!date_only && v.as_slice() >= b.fixed) || branch.is_some_and(|f| v.as_slice() >= *f) { return None; }
        // Vendors get to know of a bug some weeks early, so the months around the date prove nothing.
        let public = month(b.public.0, b.public.1);
        Some((b, match built {
            Some(m) if m + 1 < public => Odds::Sure("The kernel was built before there was a fix"),
            Some(m) if date_only && m > public + 1 => return None,
            _ if date_only => Odds::Slim,
            _ if !vendor && branch.is_some() => Odds::Sure("This kernel goes by the versions of kernel.org, and this one is older than the fix"),
            Some(m) if vendor && m > public + 1 => Odds::Slim,
            _ => Odds::Guess,
        }))
    }).collect()
}

pub fn check(rel: &str, out: &Section) {
    let set = |p: &str| read(format!("/proc/sys/{p}")).trim().to_string();
    // The usual stopgap is a file in modprobe.d that keeps a module from being loaded.
    let blocked = |module: &str| ["/etc/modprobe.d", "/usr/lib/modprobe.d", "/run/modprobe.d"].iter().flat_map(list).any(|f| f.to_string_lossy().contains("dirty") && module == "esp4" || read(&f).lines().any(|l| { let w: Vec<_> = l.split_whitespace().collect(); matches!(w.as_slice(), ["install" | "blacklist", m, ..] if *m == module) }));
    let off = |n: Needs| {
        let userns = || (set("kernel/unprivileged_userns_clone") == "0" || set("user/max_user_namespaces") == "0" || set("kernel/apparmor_restrict_unprivileged_userns") == "1").then_some("unprivileged user namespaces, which are off here");
        match n {
            Needs::Nothing => None,
            Needs::UserNs => userns(),
            Needs::Bpf => (!matches!(set("kernel/unprivileged_bpf_disabled").as_str(), "" | "0")).then_some("bpf for ordinary users, which is off here"),
            Needs::AfAlg => blocked("algif_aead").then_some("the module algif_aead, which is blocked here"),
            Needs::Esp => blocked("esp4").then_some("the module esp4, which is blocked here").or_else(userns),
        }
    };
    let version = read("/proc/version");
    for (b, odds) in hits(rel, &version, &read("/proc/version_signature"), built(&version).or_else(|| file_month(rel))) {
        let (sev, note) = match (off(b.needs), odds) {
            (Some(n), _) => (Low, format!("The known exploits need {n}.")),
            (_, Odds::Sure(why)) => (High, format!("{why}. Look for a public exploit for this kernel, and try it last: if it fails, the machine may crash.")),
            (_, Odds::Guess) => (Medium, "Based on the version only: distributions fix bugs without changing it. A kernel exploit that fails can crash the machine.".into()),
            (_, Odds::Slim) => (Low, "The version is in range, but the kernel was built after the fix came out or its date is unknown, so the distribution has probably fixed it. Compare the release with its security advisory.".into()),
        };
        out.push(Lead::new(sev, "kernel", format!("Kernel version in range for {}", b.name), format!("{}, gives root. {note}", b.cve), rel).fix("Install the current kernel package and reboot.").when(When::Maybe).about("kernel"));
    }
    glibc(out);
}

/// CVE-2023-4911: the dynamic loader of glibc 2.34 to 2.38 trips over GLIBC_TUNABLES in SUID programs.
fn glibc(out: &Section) {
    /// The day the bug was reported to the distributions, 4 September 2023.
    const REPORTED: i64 = 1_693_785_600;
    let arch = std::env::consts::ARCH;
    let Some(p) = [format!("/lib/{arch}-linux-gnu/libc.so.6"), format!("/usr/lib/{arch}-linux-gnu/libc.so.6"), "/lib64/libc.so.6".into(), "/usr/lib64/libc.so.6".into(), "/usr/lib/libc.so.6".into()].into_iter().find(|p| Path::new(p).is_file()) else { return };
    let b = read_bytes(&p, 16 << 20).unwrap_or_default();
    let Some(banner) = super::elf::strings(&b).find(|s| s.contains("GNU C Library (")) else { return };
    if !tunables(banner) { return; }
    let old = unfixed(Path::new(&p), REPORTED);
    let note = if old { "The library is older than the fix. Based on version and date only." } else { "The library was built after the bug was reported, so the distribution has probably fixed it." };
    out.push(Lead::new(if old { High } else { Info }, "kernel", "glibc in range for Looney Tunables", format!("CVE-2023-4911: a crafted GLIBC_TUNABLES gives root through any SUID program such as su. {note}"), &p).fix("Update the package glibc or libc6.").when(When::Maybe));
}

/// Is this a glibc with the bug, as far as the version tells? Debian 11 had the faulty change in its 2.31.
fn tunables(banner: &str) -> bool {
    let v = ver(banner.rsplit_once(" version ").map_or("", |x| x.1));
    let package = banner.split_once("GLIBC ").and_then(|x| x.1.split([')', ' ']).next()).map(ver).unwrap_or_default();
    // Release numbers with the fix: Ubuntu 2.35-0ubuntu3.4, Debian 2.36-9+deb12u3 and so on.
    const FIXED: &[&[u32]] = &[&[2, 35, 0, 3, 4], &[2, 37, 0, 2, 1], &[2, 38, 1, 6], &[2, 36, 9, 12, 3], &[2, 31, 13, 11, 7]];
    if let Some(f) = FIXED.iter().find(|f| package.get(..3).is_some_and(|p| p == &f[..3])) { return package.as_slice() < *f && (f[1] != 31 || package.get(3) == Some(&11)); }
    v.len() >= 2 && (34..=38).contains(&v[1]) && v[0] == 2
}

/// Could a file still have a bug that was reported on that day? Distributions fix bugs without
/// changing the version, but what they built earlier cannot have the fix.
pub fn unfixed(file: &Path, reported: i64) -> bool {
    let built = std::fs::metadata(file).map_or(0, |m| m.mtime());
    let packaged = ["/var/lib/dpkg/status", "/var/lib/rpm", "/usr/lib/sysimage/rpm", "/lib/apk/db/installed", "/usr/lib/apk/db/installed"].iter().any(|p| Path::new(p).exists());
    // Without packages that carry fixes the version alone decides. NixOS dates every file to 1970.
    !packaged || (2..reported).contains(&built)
}

#[cfg(test)]
mod tests {
    use super::*;
    const DEBIAN: &str = "Linux version 6.1.0-28-amd64 (debian-kernel@lists.debian.org) (gcc-12 (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40) #1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)";
    fn names(rel: &str, version: &str, sig: &str) -> Vec<&'static str> { hits(rel, version, sig, None).iter().filter(|h| h.1 != Odds::Slim).map(|h| h.0.name).collect() }

    #[test]
    fn mainline() {
        let h = |v| names(v, "", "");
        assert!(h("5.10.50-generic").contains(&"Dirty Pipe") && !h("5.10.102").contains(&"Dirty Pipe") && !h("5.4.0").contains(&"Dirty Pipe"));
        assert!(h("4.4.0-21-generic").contains(&"Dirty COW") && h("3.10.0-514.el7.x86_64").contains(&"Dirty COW"));
        for fine in ["6.17.1-arch1", "5.11.22", "4.19.310", "", "x", "7"] { assert!(!h(fine).iter().any(|n| ["Netfilter heap write", "nf_tables use-after-free"].contains(n)) || fine == "5.11.22", "{fine}: {:?}", h(fine)); }
        for (v, n) in [("5.11.22", "Netfilter heap write"), ("4.9.270", "Netfilter heap write"), ("4.4.270", "Netfilter heap write"), ("4.19.310", "nf_tables use-after-free"), ("3.10.108", "Dirty COW"), ("3.18.50", "Dirty COW")] { assert!(!h(v).contains(&n), "{v} {n}"); }
        assert!(h("4.14.8").contains(&"eBPF verifier sign extension") && !h("4.14.9").contains(&"eBPF verifier sign extension"));
        assert!(BUGS.iter().filter(|b| b.from.is_empty()).all(|b| !h("5.4.0-20-generic").contains(&b.name)), "bugs of Ubuntu only need an Ubuntu kernel");
    }

    #[test]
    fn debian() {
        assert_eq!(upstream("6.1.0-28-amd64", DEBIAN, ""), "6.1.119-1");
        assert!(names("6.1.0-28-amd64", DEBIAN, "").is_empty());
        assert_eq!(names("6.1.0-1-amd64", &DEBIAN.replace("6.1.119-1", "6.1.7-1"), ""), ["OverlayFS copy-up", "nf_tables use-after-free"]);
        assert_eq!(upstream("6.17.1-arch1", "Linux version 6.17.1-arch1", ""), "6.17.1-arch1");
    }

    #[test]
    fn ubuntu() {
        let u = |rel: &str, sig: &str| names(rel, "Linux version (Ubuntu 9.4.0)", sig);
        assert_eq!(u("5.15.0-91-generic", "Ubuntu 5.15.0-91.101-generic 5.15.131\n"), ["nf_tables use-after-free"]);
        assert!(u("4.4.0-21-generic", "Ubuntu 4.4.0-21.37-generic 4.4.6").contains(&"Dirty COW") && !u("4.4.0-45-generic", "Ubuntu 4.4.0-45.66-generic 4.4.21").contains(&"Dirty COW"));
        for (rel, name, want) in [("3.13.0-54-generic", "Ubuntu OverlayFS", true), ("3.13.0-55-generic", "Ubuntu OverlayFS", false), ("5.4.0-71-generic", "Ubuntu OverlayFS capabilities", true), ("5.4.0-72-generic", "Ubuntu OverlayFS capabilities", false),
            ("4.18.0-25-generic", "Ubuntu OverlayFS capabilities", true), ("6.2.0-25-generic", "GameOver(lay)", true), ("6.2.0-26-generic", "GameOver(lay)", false), ("5.15.0-50-generic", "GameOver(lay)", false), ("4.4.0-116-generic", "eBPF verifier sign extension", true), ("4.4.0-119-generic", "eBPF verifier sign extension", false)] {
            assert_eq!(u(rel, "").contains(&name), want, "{rel} {name}");
        }
    }

    #[test]
    fn build_dates() {
        for (t, want) in [("Linux version 5.15.0-91-generic (buildd@lcy02) (gcc 11.4.0) #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023", Some((2023, 11))), ("Linux version 7.3.9-arch1-1 #1 SMP PREEMPT_DYNAMIC Mon, 14 Dec 2026 17:35:41 +0000", Some((2026, 12))), (DEBIAN, Some((2024, 11))),
            ("#1-NixOS SMP Tue Jan  1 00:00:00 UTC 1980", None), ("#15~22.04.1-Ubuntu SMP PREEMPT_DYNAMIC Fri Jan 12 18:54:30 UTC 2", None), ("", None), ("Jan", None), ("2024-13-01", None), ("Mar 2 2020", Some((2020, 3)))] {
            assert_eq!(built(t), want.map(|(y, m)| month(y, m)), "{t}");
        }
        assert!(file_month("no-such-kernel").is_none());
    }

    #[test]
    fn what_the_build_date_proves() {
        let odds = |rel: &str, version: &str, b: Option<(u32, u32)>, name: &str| hits(rel, version, "", b.map(|b| month(b.0, b.1))).iter().find(|h| h.0.name == name).map(|h| match h.1 { Odds::Sure(_) => "sure", Odds::Guess => "guess", Odds::Slim => "slim" });
        // Red Hat never changes the version, so only the date tells.
        for (b, want) in [(Some((2015, 11)), "sure"), (Some((2016, 9)), "guess"), (Some((2016, 11)), "guess"), (Some((2020, 6)), "slim"), (None, "guess")] { assert_eq!(odds("3.10.0-327.el7.x86_64", "", b, "Dirty COW"), Some(want), "{b:?}"); }
        assert_eq!(odds("5.14.0-362.8.1.el9_3.x86_64", "", Some((2023, 11)), "nf_tables use-after-free"), Some("sure"));
        assert_eq!(odds("5.14.0-503.el9.x86_64", "", Some((2024, 9)), "nf_tables use-after-free"), Some("slim"));
        // Kernels straight from kernel.org have what their version says, whenever they were built.
        assert_eq!(odds("5.10.50", "", Some((2025, 1)), "Dirty Pipe"), Some("sure"));
        assert_eq!(odds("4.4.200", "", Some((2025, 1)), "eBPF verifier sign extension"), Some("guess"), "no fix is known for 4.4");
        for (b, want) in [(Some((2025, 11)), "sure"), (Some((2026, 4)), "slim"), (None, "slim")] { assert_eq!(odds("6.12.60", "", b, "Copy Fail"), Some(want), "{b:?}"); }
        assert_eq!(odds("7.3.9-arch1-1", "", Some((2026, 12)), "Copy Fail"), None);
        assert_eq!(odds("4.9.0-19-amd64", "", Some((2022, 6)), "Copy Fail"), None);
        for (rel, version, want) in [("6.1.0-28-amd64", DEBIAN, true), ("5.14.21-150500.53-default", "", true), ("6.6.10-1-lts", "(linux-lts@archlinux)", false), ("5.10.198-0-virt", "(buildozer@build-3-19-x86_64)", false)] { assert_eq!(patched_by_vendor(rel, version), want, "{rel}"); }
    }

    #[test]
    fn glibc_versions() {
        let banner = |p: &str, v: &str| format!("GNU C Library ({p}) stable release version {v}.");
        for (p, v, want) in [("Ubuntu GLIBC 2.35-0ubuntu3.1", "2.35", true), ("Ubuntu GLIBC 2.35-0ubuntu3.4", "2.35", false), ("Ubuntu GLIBC 2.35-0ubuntu3.10", "2.35", false), ("Debian GLIBC 2.36-9+deb12u1", "2.36", true), ("Debian GLIBC 2.36-9+deb12u3", "2.36", false),
            ("Debian GLIBC 2.31-13+deb11u5", "2.31", true), ("Debian GLIBC 2.31-13+deb11u7", "2.31", false), ("Ubuntu GLIBC 2.31-0ubuntu9.9", "2.31", false), ("GNU libc", "2.34", true), ("GNU libc", "2.33", false), ("GNU libc", "2.39", false)] {
            assert_eq!(tunables(&banner(p, v)), want, "{p}");
        }
        assert!(!tunables("") && !tunables("GNU C Library ("));
    }

    #[test]
    fn damaged_versions() {
        super::super::access::tests::mangle(DEBIAN, |t| { hits(t, t, t, built(t)); tunables(t); });
        super::super::access::tests::mangle("GNU C Library (Ubuntu GLIBC 2.35-0ubuntu3.1) stable release version 2.35.", |t| { tunables(t); });
        super::super::access::tests::mangle("Ubuntu 5.15.0-91.101-generic 5.15.131", |t| { hits("5.15.0-91-generic", "", t, None); hits(t, "Ubuntu", "", None); });
        super::super::access::tests::mangle("#1 SMP Tue Nov 14 13:30:08 UTC 2023 (2024-11-22)", |t| { built(t); });
    }
}

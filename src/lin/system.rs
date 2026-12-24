//! The machine itself: versions, hardening switches, and containers.
use super::access::{Kind, read, readable};
use super::elf::cap_names;
use super::{Ctx, Lead, Section, When, kernel};
use crate::report::Severity::*;
use std::path::Path;

/// Capabilities with which root in a container gets out of it. MKNOD and DAC_OVERRIDE are in the default set of Docker and mean nothing.
const ESCAPES: &[&str] = &["sys_admin", "sys_module", "sys_ptrace", "dac_read_search", "sys_rawio"];

pub fn check(cx: &Ctx, out: &Section) {
    let rel = read("/proc/sys/kernel/osrelease").trim().to_string();
    let os = read("/etc/os-release");
    let pretty = os.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or("Linux").trim_matches('"');
    out.push(Lead::new(Info, "system", "Operating system", format!("{pretty}, kernel {rel}, {}", std::env::consts::ARCH), ""));
    kernel::check(&rel, out);
    container(cx, out);
    if read("/proc/sys/kernel/randomize_va_space").trim() == "0" { out.push(Lead::new(Low, "hardening", "ASLR is disabled", "Memory addresses are the same in every run, which makes exploits for SUID programs and services simple.", "").fix("sysctl kernel.randomize_va_space=2")); }
    if cx.me.uid != 0 && read("/proc/sys/kernel/yama/ptrace_scope").trim() == "0" { out.push(Lead::new(Low, "hardening", "ptrace is unrestricted", "You can attach to other processes of the same user, also to a shell in which sudo needs no password for some minutes.", "").fix("sysctl kernel.yama.ptrace_scope=1")); }
    let away: Vec<_> = cx.me.mounts.iter().filter(|(_, m)| m.kind == Kind::Remote && m.fs != "autofs").map(|(p, m)| format!("{} ({})", p.display(), m.fs)).collect();
    if !away.is_empty() { out.push(Lead::new(Info, "system", "Network and FUSE mounts were not searched", format!("{}. A dead server would block the audit there; have a look yourself.", away.join(", ")), "")); }
}

fn container(cx: &Ctx, out: &Section) {
    let groups = read("/proc/1/cgroup") + &read("/proc/self/cgroup");
    const TOKEN: &str = "/var/run/secrets/kubernetes.io/serviceaccount/token";
    let kind = read("/run/systemd/container");
    // A virtual machine of Windows, although systemd calls it a container.
    if kind.trim() == "wsl" { return out.push(Lead::new(Info, "system", "Running in the Windows Subsystem for Linux", "The drives of Windows are under /mnt, with the rights of the Windows user.", "")); }
    let boxed = !kind.trim().is_empty() || ["/.dockerenv", "/run/.containerenv", "/var/run/secrets/kubernetes.io"].iter().any(|p| Path::new(p).exists())
        || ["docker", "kubepods", "lxc", "containerd"].iter().any(|k| groups.contains(k)) || std::env::var_os("KUBERNETES_SERVICE_HOST").is_some();
    if !boxed { return; }
    out.push(Lead::new(Info, "container", "Running in a container", format!("{} Root in here is not root on the host: look for sockets, tokens and mounts that lead out.", kind.trim()), ""));
    // The bounding set shows what root in this container could do, also when we are not root yet.
    let caps = read("/proc/self/status").lines().find_map(|l| l.strip_prefix("CapBnd:")).and_then(|c| u64::from_str_radix(c.trim(), 16).ok()).unwrap_or(0);
    let extra: Vec<_> = cap_names(caps).into_iter().filter(|c| ESCAPES.contains(c)).map(|c| format!("cap_{c}")).collect();
    if !extra.is_empty() && !whole_host(&read("/proc/self/uid_map")) {
        out.push(Lead::new(Info, "container", "Container has its own user namespace", format!("{}: root in here has these rights only inside of the container.", extra.join(", ")), ""));
    } else if !extra.is_empty() {
        out.push(Lead::new(High, "container", "Container has dangerous capabilities", format!("{}. Root in here can get to the host with them, for example by mounting its disk or loading a kernel module.{}", extra.join(", "), if cx.me.uid == 0 { "" } else { " You have to become root in here first." }), "")
            .fix("Start the container without --privileged and without --cap-add for these.").when(if cx.me.uid == 0 { When::Now } else { When::Maybe }));
    }
    if readable(Path::new(TOKEN)) {
        out.push(Lead::new(Medium, "container", "Kubernetes service account token", "Use it against the API server; start with: kubectl auth can-i --list. The right to create pods is enough to take over the node.", TOKEN).fix("Set automountServiceAccountToken: false where a pod does not need the API, and give the account the fewest rights possible."));
    }
    let disks = host_disks(&read("/proc/self/mountinfo"));
    // A volume with a disk of its own looks the same, but has no system on it.
    let (system, data): (Vec<_>, Vec<_>) = disks.into_iter().partition(|d| Path::new(d).join("etc/passwd").exists());
    if !data.is_empty() { out.push(Lead::new(Info, "container", "A disk is mounted as a volume", data.join(", "), "")); }
    if let Some(d) = system.first() { out.push(Lead::new(High, "container", "A whole disk of the host is mounted", format!("{}. Its files, such as etc/shadow and root/.ssh, are the ones of the host.", system.join(", ")), d).fix("Mount only the directory that the container needs, and read-only if possible.").when(When::Now)); }
}

/// Are the users in here the ones of the host? Otherwise root in here is an ordinary user out there.
fn whole_host(uid_map: &str) -> bool { uid_map.split_whitespace().eq(["0", "0", "4294967295"]) }

/// Mount points in a container that show a real disk from its root on. Volumes show a directory further down.
fn host_disks(mountinfo: &str) -> Vec<String> {
    mountinfo.lines().filter_map(|l| {
        let (a, b) = l.split_once(" - ")?;
        let (a, b): (Vec<_>, Vec<_>) = (a.split(' ').collect(), b.split(' ').collect());
        (*a.get(3)? == "/" && *a.get(4)? != "/" && b.get(1)?.starts_with("/dev/") && matches!(*b.first()?, "ext4" | "ext3" | "xfs" | "btrfs" | "f2fs")).then(|| a[4].to_string())
    }).take(10).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disks_in_a_container() {
        let t = "600 500 0:50 / / rw - overlay overlay rw,lowerdir=x\n601 600 8:1 /var/lib/docker/containers/x/hosts /etc/hosts rw - ext4 /dev/sda1 rw\n602 600 8:1 / /host rw,relatime master:1 - ext4 /dev/sda1 rw\n603 600 0:5 / /dev rw - tmpfs tmpfs rw\nbad\n1 2 3 - x\n";
        assert_eq!(host_disks(t), ["/host"]);
    }

    #[test]
    fn user_namespaces() {
        assert!(whole_host("         0          0 4294967295\n") && !whole_host("         0     100000      65536\n") && !whole_host(""));
    }

    #[test]
    fn escape_capabilities() {
        let names = |bits| cap_names(bits).into_iter().filter(|c| ESCAPES.contains(c)).count();
        assert_eq!((names(0xa804_25fb), names(0x1ff_ffff_ffff)), (0, 5), "Docker's default set and a privileged container");
    }

    #[test]
    fn damaged_mount_table() { super::super::access::tests::mangle("602 600 8:1 / /host rw,relatime master:1 - ext4 /dev/sda1 rw\n", |t| { host_disks(t); }); }
}

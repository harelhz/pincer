//! Single files and sockets that matter wherever the walk goes.
use super::access::{access, list, read, readable};
use super::{Ctx, Lead, Section, When};
use crate::report::Severity::*;
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};

/// Files with password hashes that only root and the group shadow may read.
pub const HASHES: &[&str] = &["/etc/shadow", "/etc/shadow-", "/etc/shadow~", "/etc/shadow.bak", "/etc/shadow.old", "/var/backups/shadow.bak", "/etc/gshadow", "/etc/gshadow-", "/etc/security/opasswd"];

pub fn check(cx: &Ctx, out: &Section) {
    sockets(cx, out);
    exports(&read("/etc/exports"), out);
    let me = &cx.me;
    if me.uid == 0 { return; }

    let hashes = HASHES.iter().map(|p| match *p {
        "/etc/security/opasswd" => (*p, High, "It has the hashes of old passwords. New ones are often similar."),
        p if p.contains("gshadow") => (p, Medium, "It may have password hashes of groups. Crack them with john or hashcat."),
        p => (p, High, "Crack the hashes in it with john or hashcat."),
    });
    for (p, sev, how) in hashes.chain([
        ("/etc/sudoers", Medium, "It shows which accounts can become root and how. Look for NOPASSWD."),
        ("/dev/mem", High, "It is the memory of the machine, with all passwords and keys in use."), ("/dev/kmem", High, "It is the memory of the kernel."),
    ]) {
        if readable(Path::new(p)) { out.push(Lead::new(sev, "files", "Protected file is readable", how, p).fix(format!("chmod o-rwx {p}, and check who is in its group.")).when(if sev == High { When::Now } else { When::Maybe })); }
    }
    // Without the right to list the directory the walk does not see these.
    for p in ["/root/.ssh/id_rsa", "/root/.ssh/id_ed25519", "/root/.ssh/id_ecdsa", "/root/.bash_history", "/root/.my.cnf", "/root/.aws/credentials"] {
        let p = Path::new(p);
        if readable(p) && !p.parent().is_some_and(readable) { out.push(Lead::new(High, "files", "Private file of root is readable", if p.to_string_lossy().contains("id_") { "Use the key: ssh -i FILE root@localhost." } else { "Read it: it may hold passwords." }, p.to_string_lossy()).fix("chmod -R go-rwx /root").when(When::Now)); }
    }
    if readable(Path::new("/root")) { out.push(Lead::new(Low, "files", "Home directory of root is open", "Its files can be listed. Look for scripts, notes, histories and backups that can be read too.", "/root").fix("chmod 700 /root")); }
    for (dev, at) in disks(&read("/proc/self/mounts")) {
        if std::fs::metadata(&dev).is_ok_and(|m| m.file_type().is_block_device()) && readable(Path::new(&dev)) {
            out.push(Lead::new(High, "files", "Disk device is readable", format!("It holds {at}: read any file with debugfs {dev}, such as /etc/shadow."), &dev).fix(format!("chown root:disk {dev}; chmod 660 {dev}, and take people out of the group disk.")).when(When::Now));
        }
    }

    // Everybody loads libraries from these directories after the next ldconfig.
    for c in list("/etc/ld.so.conf.d").into_iter().filter(|p| p.extension().is_some_and(|x| x == "conf")).chain([PathBuf::from("/etc/ld.so.conf")]) {
        for d in read(&c).lines().map(|l| l.split('#').next().unwrap_or("").trim()).filter(|l| l.starts_with('/')) {
            let p = Path::new(d);
            let why = me.hijack(p).map(|h| (h.why, h.about)).or_else(|| me.fills(p).then(|| (format!("{d} is writable for everybody"), p.into())));
            let Some((why, about)) = why else { continue };
            out.push(Lead::new(High, "files", "Library directory is writable", format!("{why}. Put a changed copy of a common library there: after the next ldconfig, for example by a package update, programs of root load it."), c.to_string_lossy())
                .fix(format!("Take the directory out of {}, or make {} writable by root only.", c.display(), about.display())).when(When::Later).about(about));
        }
    }
}

/// Whoever may talk to a container daemon is root on its host. In a container this is also of interest for root.
fn sockets(cx: &Ctx, out: &Section) {
    let boxed = Path::new("/.dockerenv").exists() || Path::new("/run/.containerenv").exists() || Path::new("/var/run/secrets/kubernetes.io").exists();
    if cx.me.uid == 0 && !boxed { return; }
    for (s, how) in [
        ("/var/run/docker.sock", "docker run -v /:/mnt --rm -it alpine chroot /mnt sh, or the same with curl --unix-socket"), ("/run/containerd/containerd.sock", "ctr -a SOCKET run --privileged --mount type=bind,src=/,dst=/mnt,options=rbind"),
        ("/run/podman/podman.sock", "podman --url unix://SOCKET run -v /:/mnt -it alpine chroot /mnt sh"), ("/run/crio/crio.sock", "crictl --runtime-endpoint unix://SOCKET, with a pod that mounts /"),
        ("/var/lib/lxd/unix.socket", "a privileged container with the disk / of the host"), ("/var/snap/lxd/common/lxd/unix.socket", "a privileged container with the disk / of the host"),
        ("/var/lib/incus/unix.socket", "a privileged container with the disk / of the host"), ("/run/incus/unix.socket", "a privileged container with the disk / of the host"),
    ] {
        if !std::fs::metadata(s).is_ok_and(|m| m.file_type().is_socket()) || access(Path::new(s), libc::W_OK).is_err() { continue; }
        out.push(Lead::new(High, "files", "Container runtime socket is writable", format!("It gives root on the host: {}.", how.replace("SOCKET", s)), s).fix(format!("chown root:root {s}; chmod 600 {s}. Do not mount it into containers.")).when(When::Now));
    }
}

/// Devices behind the parts of the file system where secrets are.
fn disks(mounts: &str) -> Vec<(String, &str)> {
    mounts.lines().filter_map(|l| { let mut f = l.split(' '); Some((f.next()?, f.next()?)) }).filter(|(d, at)| d.starts_with("/dev/") && ["/", "/home", "/var", "/etc", "/root", "/srv"].contains(at)).map(|(d, at)| (d.to_string(), at)).take(10).collect()
}

fn exports(text: &str, out: &Section) {
    for l in text.replace("\\\n", " ").lines().map(str::trim).filter(|l| !l.starts_with('#') && l.contains("no_root_squash")) {
        let dir = l.split_whitespace().next().unwrap_or("");
        out.push(Lead::new(High, "nfs", "NFS export with no_root_squash", format!("{l}. On a machine that may mount it, become root, copy a shell to it, chown it to root and set its SUID bit; then run it here from {dir}."), "/etc/exports")
            .fix("Remove no_root_squash, and mount exported directories with nosuid.").when(When::Now).about(format!("export {dir}")));
    }
}

#[cfg(test)]
mod tests {
    use super::super::collect;
    use super::*;
    #[test]
    fn nfs_and_disks() {
        let f = collect(|o| exports("# /x *(no_root_squash)\n/srv/nfs *(rw,no_root_squash)\n/ok 10.0.0.0/8(ro)\n/long 10.0.0.1(rw) \\\n  10.0.0.2(rw,no_root_squash)\n", o));
        assert_eq!(f.iter().map(|f| f.detail.split(' ').next().unwrap()).collect::<Vec<_>>(), ["/srv/nfs", "/long"]);
        assert_eq!(disks("/dev/sda2 / ext4 rw 0 0\nproc /proc proc rw 0 0\n/dev/sdb1 /media/x vfat rw 0 0\n\n"), [("/dev/sda2".to_string(), "/")]);
    }
}

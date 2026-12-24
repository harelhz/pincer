//! The real pincer-peas in a small system of its own, with planted mistakes.
//!
//! The jail is a tmpfs in a user, mount, PID and network namespace, so the audit
//! never sees the files of whoever runs the tests. Root in there is not root out
//! here, but SUID bits, owners and groups work as on a real system.
#![cfg(target_os = "linux")]
use pincer::report::{Finding, Report, Severity::{self, *}};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

const NAMESPACES: &[&str] = &["--map-auto", "--map-root-user", "--mount", "--pid", "--fork", "--kill-child", "--net", "--ipc", "--uts"];

/// Builds a tidy system in $J. bob (1000) runs the audit, alice (1001) is somebody else.
const SKELETON: &str = r#"
set -e
mount -t tmpfs -o mode=755 jail "$J"; cd "$J"
mkdir -p etc/{cron.d,cron.daily,systemd/system,ssh,profile.d} proc dev tmp opt srv run stub pp home/{alice,bob} root usr/{bin,local/bin,lib/systemd/system} var/{www/html,mail,backups,lib,spool/cron}
ln -s usr/bin bin
for d in null zero urandom; do : > dev/$d; mount --bind /dev/$d dev/$d; done
cp "$BIN" pp/pincer-peas
cp "$(readlink -f "$(command -v bash)")" usr/bin/sh
for l in $(ldd "$BIN" usr/bin/sh | grep -o '/[^ :)]*' | grep -v "^$PWD" | sort -u); do [ -f "$l" ] && [ "$l" != "$BIN" ] && cp -L --parents "$l" .; done
printf 'root:x:0:0:root:/root:/bin/sh\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\nbob:x:1000:1000::/home/bob:/bin/sh\nalice:x:1001:1001::/home/alice:/bin/sh\nnobody:x:65534:65534::/:/bin/false\n' > etc/passwd
printf 'root:x:0:\ndocker:x:970:\nbob:x:1000:\nalice:x:1001:\ndevs:x:2000:bob\n' > etc/group
printf 'root:$6$saltsalt$0123456789012345678901234567890123:19000:0:99999:7:::\n' > etc/shadow; chmod 600 etc/shadow
printf 'PRETTY_NAME="Jail"\n' > etc/os-release
script() { printf '#!/bin/sh\n%s\n' "${3:-:}" > "$1"; chmod "${2:-755}" "$1"; }
# Our sudo prints what the test wants.
script usr/bin/sudo 755 'f=/stub/rules; [ "$1" = -V ] && f=/stub/version; while IFS= read -r l; do printf "%s\n" "$l"; done < $f'
echo 'Sudo version 1.9.17p2' > stub/version; : > stub/rules
chown 1000:1000 home/bob; chown 1001:1001 home/alice; chmod 700 root; chmod 1777 tmp
mount -t proc proc proc
# peas UID GROUPS OPTIONS...
peas() { local u=$1 g=$2; shift 2; env -i PATH=/usr/local/bin:/usr/bin NO_COLOR=1 chroot --userspec="$u:$u" --groups="$g" . /pp/pincer-peas "$@"; }
"#;

/// Is there a way to build the jail here? Says so once if not.
fn available() -> bool {
    static YES: OnceLock<bool> = OnceLock::new();
    *YES.get_or_init(|| {
        let ok = Command::new("unshare").args(NAMESPACES).args(["sh", "-c", "chroot --userspec=1000:1000 / true && command -v bash ldd mount"]).stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok_and(|s| s.success());
        if !ok { eprintln!("skipped: needs unshare with user namespaces and entries in /etc/subuid and /etc/subgid"); }
        ok
    })
}

/// Runs a script after the skeleton. $OUT is a directory outside of the jail for results.
fn jail(name: &str, script: &str) -> Option<(Output, PathBuf)> {
    if !available() { return None; }
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("peas-{name}"));
    let (root, out) = (dir.join("root"), dir.join("out"));
    for d in [&root, &out] { std::fs::create_dir_all(d).unwrap(); }
    // From a file: a command line can be seen in the jail, and the audit would find the secrets in it.
    let file = dir.join("setup");
    std::fs::write(&file, format!("{SKELETON}\n{script}")).unwrap();
    let r = Command::new("timeout").args(["--signal=KILL", "60", "unshare"]).args(NAMESPACES).arg("bash").arg(&file)
        .env("J", &root).env("OUT", &out).env("BIN", env!("CARGO_BIN_EXE_pincer-peas")).stdin(Stdio::null()).output().unwrap();
    Some((r, out))
}

/// Like `jail`, for scripts that leave one report.
fn audit(name: &str, script: &str) -> Option<(Report, String)> {
    let (r, out) = jail(name, &format!("{script}\ncp tmp/r.json \"$OUT/r.json\""))?;
    let text = String::from_utf8_lossy(&r.stdout).into_owned();
    assert!(r.status.success(), "{text}\n{}", String::from_utf8_lossy(&r.stderr));
    Some((Report::load(&out.join("r.json")).unwrap(), text))
}

/// The kernel is the one of the machine that runs the tests, so it does not count.
fn list(r: &Report, from: Severity) -> String { r.findings.iter().filter(|f| f.severity >= from && f.category != "kernel").map(|f| format!("{:?} {} [{}] {}\n", f.severity, f.title, f.target, f.detail)).collect() }

/// A finding of this severity with these words in its title, and in its target or detail.
fn found(r: &Report, sev: Severity, title: &str, about: &str) -> bool {
    r.findings.iter().any(|f: &Finding| f.severity == sev && f.title.contains(title) && (f.target.contains(about) || f.detail.contains(about)))
}

#[test]
fn a_tidy_system_is_quiet() {
    let Some((r, text)) = audit("tidy", r#"
        printf 'SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n17 * * * * root cd / && run-parts --report /etc/cron.hourly\n25 6 * * * root test -x /usr/sbin/anacron || { cd / && run-parts --report /etc/cron.daily; }\n' > etc/crontab
        script etc/cron.daily/logrotate 755 'test -x /usr/sbin/logrotate || exit 0; /usr/sbin/logrotate /etc/logrotate.conf >> /var/log/rotate.log 2>&1'
        printf '*/5 * * * * www-data [ -x /usr/bin/php ] && php /var/www/cron.php > /dev/null 2>&1\n' > etc/cron.d/php
        printf '[Service]\nType=notify\nEnvironmentFile=-/etc/default/ssh\nExecStartPre=/usr/sbin/sshd -t\nExecStart=/usr/sbin/sshd -D $SSHD_OPTS\n' > usr/lib/systemd/system/ssh.service
        printf '[Service]\nUser=www-data\nWorkingDirectory=/tmp\nExecStart=/bin/sh -c "cd /var/www && exec /usr/bin/sh ./run.sh"\n' > etc/systemd/system/web.service
        for p in su passwd mount newgrp; do cp usr/bin/sh usr/bin/$p; chmod 4755 usr/bin/$p; done
        printf 'PermitRootLogin prohibit-password\n#PasswordAuthentication yes\n' > etc/ssh/sshd_config
        printf '# requirepass foobared\npassword_encryption = scram-sha-256\npasswd: files systemd\npassword_file=/etc/app/secret\n' > etc/app.conf
        printf -- '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n' > etc/ssl.key; chmod 600 etc/ssl.key
        echo x > var/backups/dpkg.status.1.gz; echo mail > var/mail/bob; chown 1000 var/mail/bob
        printf 'export EDITOR=vi\n' > home/bob/.bashrc; printf 'token = 0123456789abcdef0123\n' > home/bob/app.conf; chown -R 1000:1000 home/bob
        peas 1000 1000 -o /tmp/r.json"#) else { return };
    assert_eq!(list(&r, Medium), "", "{text}");
    assert!(text.contains("Look at these first") == r.findings.iter().any(|f| f.severity >= Medium), "{text}");
    assert!(!r.interrupted && r.seconds < 3.0, "{} s", r.seconds);
}

/// One mistake each, and what has to be said about it: severity, title, and words from the target or detail.
const PLANTED: &[(&str, Severity, &str, &str)] = &[
    // Cron
    ("script opt/job.sh 777; echo '* * * * * root /opt/job.sh --all' >> etc/crontab", Critical, "Cron job of root runs something you can change", "/opt/job.sh is writable"),
    ("mkdir opt/drop; chmod 777 opt/drop; echo '* * * * * root cd /opt/drop && tar czf /root/b.tgz *' >> etc/crontab", Critical, "Cron job of root uses a wildcard", "--checkpoint-action"),
    ("mkdir -p opt/a/b; script opt/a/b/deep.sh; chmod 777 opt/a; echo '* * * * * root /opt/a/b/deep.sh' >> etc/crontab", Critical, "Cron job of root runs something", "/opt/a is a writable directory"),
    ("mkdir opt/parts; script opt/parts/one 777; echo '* * * * * root run-parts /opt/parts' >> etc/crontab", Critical, "Cron job of root runs something", "/opt/parts/one"),
    ("printf 'PATH=/home/bob/bin:/usr/bin\\n* * * * * root helper\\n' > etc/cron.d/path", Critical, "Cron job of root runs something", "helper is looked up in /home/bob/bin first"),
    ("script opt/inner.sh 777; script opt/outer.sh 755 'sh /opt/inner.sh'; echo '* * * * * root /opt/outer.sh' >> etc/crontab", Critical, "Cron job of root runs something", "(in /opt/outer.sh)"),
    ("script opt/alice.sh 777; echo '* * * * * alice /opt/alice.sh' >> etc/crontab", High, "Cron job of alice runs something", "/opt/alice.sh"),
    ("script opt/fed.sh 777; echo '* * * * * root cat /opt/fed.sh | sh' >> etc/crontab", Critical, "Cron job of root runs something", "/opt/fed.sh is writable"),
    ("script opt/su.sh 777; echo '* * * * * root su - alice -c \"/opt/su.sh --all\"' >> etc/crontab", High, "Cron job of alice runs something", "/opt/su.sh is writable"),
    ("mkdir opt/web; chmod 777 opt/web; echo '* * * * * root cd /opt/web && python3 -m app' >> etc/crontab", Critical, "Cron job of root loads code from a directory", "/opt/web is writable"),
    // systemd
    ("script opt/off.sh 777; printf '[Service]\\nExecStart=/opt/off.sh\\n[Install]\\nWantedBy=multi-user.target\\n' > usr/lib/systemd/system/off.service", Medium, "Service of root runs something", "it is not enabled"),
    ("script opt/on.sh 777; mkdir etc/systemd/system/multi-user.target.wants; printf '[Service]\\nExecStart=/opt/on.sh\\n[Install]\\nWantedBy=multi-user.target\\n' > usr/lib/systemd/system/on.service; ln -s /usr/lib/systemd/system/on.service etc/systemd/system/multi-user.target.wants/", Critical, "Service of root runs something", "/opt/on.sh"),
    ("echo x > opt/server.py; chmod 666 opt/server.py; printf '[Service]\\nExecStart=/usr/bin/python3 -u \"/opt/server.py\"\\n' > etc/systemd/system/py.service", Critical, "Service of root runs something", "/opt/server.py"),
    ("mkdir etc/systemd/system/a.service.d; printf '[Service]\\nExecStart=/usr/bin/true\\n' > etc/systemd/system/a.service; echo > etc/systemd/system/a.service.d/o.conf; chmod 666 etc/systemd/system/a.service.d/o.conf", Critical, "Writable system file", "/etc/systemd/system/a.service.d/o.conf"),
    ("printf '[Service]\\nExecStart=/usr/bin/true\\n' > opt/linked.service; chmod 666 opt/linked.service; ln -s /opt/linked.service etc/systemd/system/", Critical, "Unit file is writable", "/opt/linked.service"),
    ("echo A=1 > opt/env; chmod 666 opt/env; printf '[Service]\\nEnvironmentFile=/opt/env\\nExecStart=/usr/bin/true\\n' > etc/systemd/system/e.service", Critical, "loads variables from a file you can change", "/opt/env"),
    ("script opt/plus.sh 777; printf '[Service]\\nUser=www-data\\nExecStart=/usr/bin/true\\nExecStartPre=+/opt/plus.sh\\n' > etc/systemd/system/p.service", Critical, "Service of root runs something", "/opt/plus.sh"),
    // sudo and doas
    ("printf '    (root) NOPASSWD: /usr/bin/find\\n' >> stub/rules", Critical, "sudo rule: (root) NOPASSWD: /usr/bin/find", "gtfobins/find/#sudo"),
    ("script opt/rule.sh 777; printf '    (root) NOPASSWD: /opt/rule.sh\\n' >> stub/rules", Critical, "sudo rule: (root) NOPASSWD: /opt/rule.sh", "Put your commands there"),
    ("script usr/bin/check 755 './initdb.sh'; printf '    (root) NOPASSWD: /usr/bin/check\\n' >> stub/rules", Critical, "sudo rule: (root) NOPASSWD: /usr/bin/check", "initdb.sh is taken from the directory you are in"),
    ("printf '    (ALL, !root) NOPASSWD: ALL\\n' >> stub/rules", High, "sudo rule: (ALL, !root) NOPASSWD: ALL", "sudo -u USER -i"),
    ("printf '    (root) /usr/bin/less\\n' >> stub/rules", Medium, "sudo rule: (root) /usr/bin/less", "Needs your password"),
    ("printf '    (root) NOPASSWD: /opt/dump --password=Sup3rS3cretPw app\\n' >> stub/rules", Medium, "sudo rule: (root) NOPASSWD: /opt/dump --password=Sup**** app", "Find out what"),
    ("script usr/bin/doas; printf 'permit nopass bob as root cmd vim\\n' > etc/doas.conf", Critical, "doas rule", "gtfobins/vim/#sudo"),
    // Privileged programs
    ("cp usr/bin/sh usr/bin/find; chmod 4755 usr/bin/find", Critical, "SUID root", "gtfobins/find/#suid"),
    ("cp usr/bin/sh opt/custom; chmod 4755 opt/custom", High, "SUID root", "/opt/custom"),
    ("cp usr/bin/sh usr/bin/ssh-agent; chmod 4755 usr/bin/ssh-agent", Critical, "SUID root", "gtfobins/ssh-agent/#suid"),
    ("cp usr/bin/sh opt/allcaps; setcap =ep opt/allcaps", High, "File capabilities", "all capabilities. "),
    ("cp usr/bin/sh usr/bin/pkexec; chmod 4755 usr/bin/pkexec; touch -d 2020-01-01 usr/bin/pkexec", High, "SUID root", "PwnKit"),
    // Write access
    ("chmod 666 etc/passwd", Critical, "Writable system file", "/etc/passwd"),
    ("chmod 664 etc/crontab; chgrp 2000 etc/crontab", High, "Writable system file", "/etc/crontab"),
    ("echo x > etc/sudoers; chmod 664 etc/sudoers; chgrp 2000 etc/sudoers", Medium, "Writable system file", "/etc/sudoers"),
    ("echo : > etc/profile.d/x.sh; chmod 666 etc/profile.d/x.sh", High, "Writable program", "/etc/profile.d/x.sh"),
    ("script usr/local/bin/tool; chown 1000 usr/local/bin/tool", High, "Writable program", "/usr/local/bin/tool"),
    ("echo : > home/alice/.bashrc; chmod 666 home/alice/.bashrc", High, "Writable file of another user", "run as alice"),
    ("chown 0:2000 srv; chmod 775 srv", Medium, "Writable system directory", "/srv"),
    ("script opt/acl.sh; setfacl -m u:1000:rwx opt/acl.sh", High, "Writable program", "/opt/acl.sh"),
    ("cp usr/bin/sh usr/bin/python3; setcap cap_setuid+ep usr/bin/python3", Critical, "File capabilities", "gtfobins/python/#capabilities"),
    // Sockets
    ("python3 -c 'import socket, time; s = socket.socket(1); s.bind(\"tmp/tmux-dev\"); time.sleep(40)' & sleep 0.5; chmod 777 tmp/tmux-dev", High, "tmux session of another user", "tmux -S /tmp/tmux-dev attach"),
    ("ln -s ../run var/run; python3 -c 'import socket; socket.socket(1).bind(\"run/docker.sock\")'; chmod 666 run/docker.sock", High, "Container runtime socket is writable", "/var/run/docker.sock"),
    ("ip link set lo up; python3 -c 'import socket, time; s = socket.socket(10); s.bind((\"::1\", 28080)); s.listen(); time.sleep(40)' & sleep 0.5", Info, "Services only reachable locally", "28080 (root)"),
    // Files that must not be readable
    ("chmod 644 etc/shadow", High, "Protected file is readable", "/etc/shadow"),
    ("mkdir home/alice/.ssh; printf -- '-----BEGIN RSA PRIVATE KEY-----\\nabc\\n-----END RSA PRIVATE KEY-----\\n' > home/alice/.ssh/backup.key", High, "Private key", "no passphrase"),
    ("printf \"<?php\\ndefine( 'DB_PASSWORD', 'W0rdPr3ssDB' );\\n\" > var/www/html/wp-config.php", High, "Possible secret", "DB_PASSWORD = W0r****"),
    ("echo 'mysql -u root -pH1storyPw' > home/alice/.bash_history", High, "Secret in a command history", "H1s****"),
    ("printf 'root password: N0Extens10n\\n' > home/alice/notes", Medium, "Possible secret", "N0E****"),
    ("printf 'bob:C0lonPair9\\n' > opt/creds.txt", Medium, "Possible secret", "login bob = C0l****"),
    ("mkdir backup; echo x > backup/site.tar.gz", Medium, "Readable archive or database", "/backup/site.tar.gz"),
    ("echo hi > var/mail/alice", High, "Readable mailbox", "/var/mail/alice"),
    // The rest
    ("mkdir home/bob/lib; mkdir etc/ld.so.conf.d; echo /home/bob/lib > etc/ld.so.conf.d/x.conf", High, "Library directory is writable", "/home/bob"),
    ("echo '/srv *(rw,no_root_squash)' > etc/exports", High, "NFS export with no_root_squash", "/srv"),
    ("echo 'toor:x:0:0::/root:/bin/sh' >> etc/passwd", Medium, "Second uid 0 account: toor", "/etc/passwd"),
    ("chroot . /bin/sh -c 'read x <> /stub/wait' app --password=Pr0cessPw & sleep 0.2", High, "Secret on the command line of a process of root", "Pr0****"),
    ("", High, "Member of docker", "docker run"),
];

/// Some mistakes can only be planted with a tool that not every machine has.
fn plantable(command: &str) -> bool {
    let missing = ["setfacl", "setcap", "python3 -c", "ip link"].iter().filter(|t| command.contains(*t)).map(|t| t.split(' ').next().unwrap()).find(|t| {
        !Command::new("sh").args(["-c", &format!("command -v {t}")]).stdout(Stdio::null()).status().is_ok_and(|s| s.success())
    });
    if let Some(t) = missing { eprintln!("skipped, there is no {t}: {command}"); }
    missing.is_none()
}

#[test]
fn planted_mistakes_are_found() {
    let planted: Vec<_> = PLANTED.iter().filter(|p| plantable(p.0)).collect();
    let plant: String = planted.iter().map(|p| format!("{}\n", p.0)).collect();
    let Some((r, text)) = audit("planted", &format!(r#"
        mkfifo stub/wait; cat etc/shadow > etc/shadow.old; chmod 644 etc/shadow.old
        printf 'Matching Defaults entries for bob on jail:\n    env_reset, secure_path=/usr/bin\n\nUser bob may run the following commands on jail:\n' > stub/rules
        {plant}
        peas 1000 1000,970,2000 -o /tmp/r.json"#)) else { return };
    let missing: Vec<_> = planted.iter().filter(|p| !found(&r, p.1, p.2, p.3)).map(|p| (p.1, p.2, p.3)).collect();
    assert!(missing.is_empty(), "missing: {missing:#?}\n{}", list(&r, Info));

    // Whoever reads a finding has to learn what it is good for, and how to get rid of it.
    for f in r.findings.iter().filter(|f| f.severity >= Medium) { assert!(f.detail.len() > 20 && !f.fix.is_empty(), "{f:?}"); }
    for secret in ["W0rdPr3ssDB", "Sup3rS3cretPw", "H1storyPw", "Pr0cessPw"] { assert!(!text.contains(secret) && !list(&r, Info).contains(secret), "{secret} is not masked"); }

    // The summary: worst first, not too long, and one entry for the same file however often it is found.
    let top = text.split("Look at these first").nth(1).unwrap();
    let entries: Vec<_> = top.lines().filter(|l| l.get(2..4) == Some(". ")).collect();
    assert_eq!(entries.len(), 15, "{top}");
    assert!(entries[0].contains("CRITICAL") && entries.iter().all(|e| e.contains("CRITICAL") || e.contains("HIGH")), "{top}");
    assert!(top.contains("fix: ") && top.contains("more of high or critical severity"));
}

#[test]
fn it_works_without_threads() {
    let Some((r, _)) = audit("limits", r#"
        script opt/job.sh 777; echo '* * * * * root /opt/job.sh' > etc/crontab; echo 'password=Abc12345x' > opt/a.conf
        peas() { env -i PATH=/usr/bin NO_COLOR=1 chroot --userspec=1000:1000 --groups=1000 . /bin/sh -c 'ulimit -u 1; exec /pp/pincer-peas -o /tmp/r.json'; }; peas"#) else { return };
    assert!(found(&r, Critical, "Cron job of root runs something", "/opt/job.sh") && found(&r, Medium, "Possible secret", "Abc****"), "{}", list(&r, Info));
    assert!(!r.findings.iter().any(|f| f.title.contains("Part of the audit")), "{}", list(&r, Info));
}

/// A FUSE mount whose daemon never answers, and a job, a service, a link and a PATH entry that lead there.
#[test]
fn a_dead_mount_costs_no_time_and_no_findings() {
    if !std::path::Path::new("/dev/fuse").exists() || !plantable("python3 -c") { return eprintln!("skipped: needs /dev/fuse and python3"); }
    let Some((r, _)) = audit("dead", r#"
        mkdir -p mnt/dead
        python3 -c 'if True:
            import ctypes, os, time
            fd = os.open("/dev/fuse", os.O_RDWR)
            ctypes.CDLL(None).mount(b"dead", b"mnt/dead", b"fuse.sshfs", 0, f"fd={fd},rootmode=40000,user_id=0,group_id=0,allow_other".encode())
            time.sleep(40)' & sleep 1
        script opt/job.sh 777; ln -s /mnt/dead/y opt/link
        printf '* * * * * root /mnt/dead/x.sh\n* * * * * root /opt/link\n* * * * * root /opt/job.sh\n' > etc/crontab
        printf '[Service]\nEnvironmentFile=/mnt/dead/env\nExecStart=/mnt/dead/run\n' > etc/systemd/system/a.service; printf '[Service]\nExecStart=/opt/job.sh\n' > etc/systemd/system/b.service
        env -i PATH=/usr/bin:/mnt/dead/bin chroot --userspec=1000:1000 --groups=1000 . /pp/pincer-peas -o /tmp/r.json"#) else { return };
    if !found(&r, Info, "Network and FUSE mounts were not searched", "/mnt/dead") { return eprintln!("skipped: FUSE cannot be mounted here"); }
    assert!(r.seconds < 3.0 && !r.findings.iter().any(|f| f.title.contains("Part of the audit")), "{} s\n{}", r.seconds, list(&r, Low));
    assert!(found(&r, Critical, "Cron job of root", "/opt/job.sh") && found(&r, Critical, "Service of root", "/opt/job.sh"), "{}", list(&r, Low));
}

/// Things that look like a way in at first sight, and are none.
#[test]
fn harmless_things_stay_harmless() {
    let Some((r, text)) = audit("harmless", r#"
        script home/bob/app.sh; chown 1000 home/bob/app.sh; script home/bob/exe
        printf '* * * * * root su bob -c /home/bob/app.sh\n* * * * * root sudo -u bob /home/bob/app.sh\n* * * * * root echo -1000 > /proc/self/oom_score_adj; cat /dev/fd/0; /proc/self/exe x\n* * * * * root ~bob/app.sh\n' > etc/crontab
        printf '[Service]\nUser=1000\nExecStart=/home/bob/app.sh\n' > etc/systemd/system/own.service
        printf 'Matching Defaults entries for bob on jail:\n    env_reset, secure_path=/usr/bin\n\nUser bob may run the following commands on jail:\n    (root) NOPASSWD: list\n    (bob) NOPASSWD: ALL\n' > stub/rules
        printf 'permit nopass bob\n' > etc/doas.conf
        python3 -c 'import socket; socket.socket(1).bind("tmp/tmux-dead")' && chmod 777 tmp/tmux-dead
        cp usr/bin/sh usr/bin/wall; chgrp 5 usr/bin/wall; chmod 2755 usr/bin/wall
        printf "<?php return ['password' => 'required|min:8', 'token_ttl' => '36000000000']; \n" > var/www/html/config.php
        (exec -a /proc/self/exe chroot . /bin/sh -c 'read x <> /stub/wait' app) & sleep 0.2
        peas 1000 1000 -o /tmp/r.json"#) else { return };
    assert_eq!(list(&r, Medium), "", "{text}");
    assert!(found(&r, Info, "doas rule", "not installed"), "{}", list(&r, Info));
}

#[test]
fn sudo_says_no() {
    let Some((r, _)) = audit("no-sudo", r#"
        script usr/bin/sudo 755 '[ "$1" = -V ] && { echo "Sudo version 1.9.17p2"; exit; }; echo "Sorry, user bob may not run sudo on jail." >&2; exit 1'
        peas 1000 1000 -o /tmp/r.json"#) else { return };
    assert!(found(&r, Info, "This user has no sudo rights", ""), "{}", list(&r, Info));
}

#[test]
fn a_writable_root_is_one_finding() {
    for (name, dir, what) in [("root", ".", "/"), ("etc", "etc", "/etc"), ("units", "etc/systemd/system", "/etc/systemd/system")] {
        let Some((r, _)) = audit(name, &format!("chmod 777 {dir}\npeas 1000 1000 -o /tmp/r.json")) else { return };
        let f: Vec<_> = r.findings.iter().filter(|f| f.severity >= Medium).collect();
        assert!(f.iter().any(|f| f.severity == Critical && f.target == what), "{what}: {f:#?}");
        assert!(f.len() <= 3, "{what}: {f:#?}");
    }
}

#[test]
fn rights_come_from_the_effective_user() {
    // bob starts a SUID program of alice, as after a first step.
    let Some((r, _)) = audit("effective", r#"
        script opt/alice.sh; chown 1001 opt/alice.sh; script opt/bob.sh; chown 1000 opt/bob.sh
        printf '* * * * * root /opt/alice.sh\n* * * * * root /opt/bob.sh\n' > etc/crontab
        chown 1001:1001 pp/pincer-peas; chmod 4755 pp/pincer-peas
        peas 1000 1000 -o /tmp/r.json"#) else { return };
    assert!(found(&r, Info, "alice (uid 1001)", "groups"), "{}", list(&r, Info));
    assert!(found(&r, Critical, "Cron job of root", "/opt/alice.sh") && !r.findings.iter().any(|f| f.severity > Info && f.detail.contains("/opt/bob.sh")), "{}", list(&r, Low));
}

#[test]
fn hostile_files_do_not_stop_it() {
    let Some((r, _)) = audit("hostile", r#"
        mkfifo srv/a.conf home/alice/.env etc/cron.d/f stub/never; chmod 666 stub/never
        ln -s loop srv/loop; ln -s /srv srv/up; ln -s /dev/zero srv/zero.conf
        d=srv; for i in $(seq 1 300); do d=$d/dddddddddd; done; mkdir -p "$d"; echo 'password=D33pDown1' > "$d/x.conf"
        mkdir srv/many; (cd srv/many; seq -f 'f%g.txt' 1 20000 | xargs touch)
        printf 'password=\xff\xfe\x00\n' > srv/bin.conf; printf 'x%.0s' $(seq 1 100000) > srv/long.json
        printf '\033]0;evil\007password=\033[31mR3dS3cret' > "srv/$(printf 'a\033[2Jb').conf"
        printf '[Service]\nExecStart=\\\n' > etc/systemd/system/x.service; printf '\\\n%%%%\n* * *\n@\n@reboot\n@reboot root\n' > etc/crontab
        # A sudo that waits for a server that does not answer.
        script usr/bin/sudo 755 '[ "$1" = -V ] && { echo "Sudo version 1.9.17p2"; exit; }; read x <> /stub/never'
        peas 1000 1000 -o /tmp/r.json > "$OUT/text""#) else { return };
    assert!(r.seconds < 8.0, "{} s", r.seconds);
    assert!(found(&r, Low, "sudo did not answer", "") && found(&r, Medium, "Possible secret", "D33****"), "{}", list(&r, Low));
    let text = std::fs::read(PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("peas-hostile/out/text")).unwrap();
    assert!(!text.contains(&0x1b) && !text.contains(&7), "escape sequences reach the terminal");
}

#[test]
fn ctrl_c_keeps_the_results() {
    let Some((r, _)) = audit("stop", r#"
        chmod 644 etc/shadow; mkfifo stub/never; chmod 666 stub/never
        script usr/bin/sudo 755 '[ "$1" = -V ] && { echo "Sudo version 1.9.17p2"; exit; }; read x <> /stub/never'
        peas 1000 1000 --watch 40 -o /tmp/r.json > tmp/text 2>&1 &
        sleep 1.5; t=$(date +%s%N)
        for p in proc/[0-9]*; do [ "$(readlink "$p/exe")" = "$PWD/pp/pincer-peas" ] && kill -INT "${p#proc/}"; done
        wait; echo $(( ($(date +%s%N) - t) / 1000000 )) > "$OUT/ms""#) else { return };
    let ms: u32 = std::fs::read_to_string(PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("peas-stop/out/ms")).unwrap().trim().parse().unwrap();
    assert!(ms < 2000, "{ms} ms after Ctrl-C");
    assert!(!r.findings.iter().any(|f| f.title.contains("did not")), "stopping is no fault of the system: {}", list(&r, Low));
    assert!(r.interrupted && found(&r, High, "Protected file is readable", "/etc/shadow"), "{}", list(&r, Low));
}

#[test]
fn watch_sees_jobs_that_nobody_lists() {
    let Some((r, _)) = audit("watch", r#"
        # Takes 50 ms, because a job of less than a millisecond can be missed on a busy machine.
        mkfifo stub/never; script opt/hidden.sh 777 'read -t 0.05 x <> /stub/never; :'
        (for i in 1 2 3 4 5 6; do sleep 0.4; chroot . /bin/sh /opt/hidden.sh --token=T0kenOnTheLine; done) &
        peas 1000 1000 --watch 2 --fast -o /tmp/r.json"#) else { return };
    assert!(found(&r, Critical, "Process of root runs something you can change", "/opt/hidden.sh"), "{}", list(&r, Info));
    assert!(found(&r, Info, "New process", "root: /bin/sh /opt/hidden.sh --token=T0k****"), "{}", list(&r, Info));
    assert!(r.seconds >= 2.0 && r.seconds < 5.0, "{} s", r.seconds);
}

#[test]
fn options_and_reports() {
    let Some((r, _)) = jail("options", r#"
        echo 'password=Opt10nTest' > opt/x.conf; set +e
        try() { peas 1000 1000 "$@" > tmp/o 2>&1; echo "$? $(grep -c Credentials tmp/o) $(grep -c Opt10nTest tmp/o) $*"; }
        try -o /tmp/r.txt; try -o; try -o /root/r.json; try --nope; try --watch 0; try --help
        : > tmp/old.json; chmod 644 tmp/old.json; chown 1000 tmp/old.json
        try --fast; try --show-secrets -o /tmp/old.json -o /tmp/new.html; stat -c '%a %n' tmp/old.json tmp/new.html; ls tmp
        # A reader that goes away is no reason to lose the report.
        peas 1000 1000 -o /tmp/pipe.json | head -1; echo "${PIPESTATUS[0]}"; [ -s tmp/pipe.json ] && echo saved
        # Root of the machine sees everything, so nothing is a finding about write access.
        peas 0 0 | grep -c Writable"#) else { return };
    let text = String::from_utf8_lossy(&r.stdout).into_owned();
    for want in ["2 0 0 -o /tmp/r.txt", "2 0 0 -o\n", "2 0 0 -o /root/r.json", "2 0 0 --nope", "2 0 0 --watch 0", "0 0 0 --help", "0 0 0 --fast", "0 1 2 --show-secrets", "600 tmp/old.json", "600 tmp/new.html", "0\nsaved\n0\n"] { assert!(text.contains(want), "{want:?} is missing in\n{text}\n{}", String::from_utf8_lossy(&r.stderr)); }
    assert!(!text.lines().any(|l| l == "r.txt"), "a refused output file was left behind");
}

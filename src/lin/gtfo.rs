//! Programs that give a shell or access to files when they run with extra
//! rights. The names and techniques follow gtfobins.github.io.

/// What such a program does for us, worst first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Power {
    /// Starts a shell or a command.
    Shell,
    /// Writes or changes any file, or the system itself.
    Write,
    /// Reads any file.
    Read,
    /// Connects to any local socket.
    Connect,
}

impl Power {
    pub fn gives(self) -> &'static str {
        match self {
            Self::Shell => "can start a shell",
            Self::Write => "can change any file or the accounts of the system",
            Self::Read => "can read any file, such as /etc/shadow or the SSH keys of root",
            Self::Connect => "can talk to every local socket, such as the one of Docker",
        }
    }
}

const SHELL: &str = " aa-exec agetty aoss ansible-playbook ansible-test apt apt-get aptitude aria2c ash at awk bash batcat bconsole bpftrace bundle bundler busctl busybox byebug c89 c99 cabal capsh cdist certbot chroot choom cobc composer cowsay cowthink cpan \
cpio cpulimit crash crontab csh csvtool dash dc debugfs distcc dmesg dmsetup dnf docker dotnet dpkg dstat dvips easy_install ed elvish emacs enscript env ex expect facter find fish flock ftp fzf g++ gawk gcc gdb gem genie ghc ghci gimp ginsh git \
grc gtester hping3 iftop ionice ip irb ispell java jjs joe journalctl jrunscript jtag julia knife ksh kubectl latex latexmk ld.so ldconfig less lftp loginctl logsave ltrace lua lualatex luatex mail make man mawk minicom more mount msfconsole msgfilter \
multitime mysql nano nawk ncdu ncftp needrestart neofetch nice nmap node nohup npm nroff nsenter octave openvpn openvt opkg pdb pdflatex pdftex perf perl perlbug pexec pg php pic pico pidstat pip pkexec pkg posh pry psftp psql puppet pwsh python \
rake rc restic rlwrap rpm rpmdb rpmquery rpmverify rsync ruby run-mailcap run-parts runscript rview rvim sash scanmem scp screen script sed service setarch setlock sftp sg slsh smbclient snap socat softlimit split sqlite3 sqlmap ssh ssh-agent \
ssh-keygen sshpass start-stop-daemon stdbuf strace su sudo sysctl systemctl systemd-resolve tar task taskset tasksh tclsh tcpdump tdbtool telnet tex time timedatectl timeout tmate tmux top torify torsocks tshark unshare valgrind vi view vigr vim \
vimdiff vipw virsh watch wish wireshark xargs xdg-user-dir xdotool xelatex xetex yarn yash yum zathura zip zsh zypper nc ncat ";
const WRITE: &str = " chmod chown chgrp cp csplit curl dd dos2unix dosbox exiftool install ln lwp-download mv openssl pandoc patch setfacl shuf tee tftp unsquashfs unzip update-alternatives varnishncsa wget ";
const READ: &str = " 7z 7za 7zr ab ar arj arp as ascii-xfr ascii85 aspell atobm base32 base58 base64 basenc basez bc bridge bzip2 cat clamscan cmp column comm cupsfilter cut date dialog diff dig efax eqn espeak expand file fmt fold gcore genisoimage grep egrep fgrep \
zgrep gzip hd head hexdump highlight iconv jq join ksshell links look mosquitto msgattrib msgcat msgconv msgmerge msguniq mtr nasm nft nl nm ntpdate od paste pr ptx readelf red redcarpet rev soelim sort ss ssh-keyscan strings tac tail tbl terraform tic troff ul \
unexpand uniq uudecode uuencode w3m wall wc whiptail xmodmap xmore xxd xz yelp zcat zsoelim ";
/// No entry on GTFOBins, because giving full control is what they are for.
const DIRECT: &str = " adduser addgroup chpasswd ctr groupmod incus insmod kmod lxc lxd machinectl modprobe nerdctl passwd podman setcap systemd-run useradd usermod visudo ";

/// Programs with a "suid" technique: they keep the extra rights.
const SUID: &str = " aa-exec ab agetty ar arj arp as ascii-xfr ash aspell atobm base32 base64 basenc basez bash bc bridge busctl busybox bzip2 cabal capsh cat chmod choom chown chroot clamscan cmp column comm cp cpio cpulimit csh csplit csvtool cupsfilter curl cut \
dash date dd debugfs dialog diff dig distcc dmsetup docker dosbox ed efax elvish emacs env eqn espeak expand expect file find fish flock fmt fold gawk gcore gdb genie genisoimage gimp grep gtester gzip hd head hexdump highlight hping3 iconv install \
ionice ip ispell jjs join jq jrunscript julia ksh ksshell kubectl ld.so less links logsave look lua make minicom more mosquitto msgattrib msgcat msgconv msgfilter msgmerge msguniq multitime mv nasm nawk ncftp nft nice nl nm nmap node nohup ntpdate \
od openssl openvpn pandoc paste perf perl pexec pg php pidstat pr ptx python rc readelf restic rev rlwrap rsync run-parts rview rvim sash scanmem sed setarch setfacl setlock shuf soelim softlimit sort sqlite3 ss ssh-agent ssh-keygen ssh-keyscan sshpass \
start-stop-daemon stdbuf strace strings sysctl systemctl tac tail taskset tbl tclsh tee terraform tftp tic time timeout troff ul unexpand uniq unshare unsquashfs unzip update-alternatives uudecode uuencode varnishncsa view vigr vim vimdiff vipw w3m \
watch wc wget whiptail xargs xdotool xmodmap xmore xxd xz yash zsh zsoelim ";
/// Programs with a "capabilities" technique, given cap_setuid.
const CAPABLE: &str = " gdb node perl php python ruby rview rvim view vim vimdiff ";

/// They offer a shell from within, whatever arguments they were started with.
const INTERACTIVE: &str = " vi vim view rview rvim vimdiff ex ed nano pico joe emacs less more pg man mysql psql sqlite3 ftp sftp lftp gdb top ncdu iftop minicom screen tmux w3m msfconsole smbclient telnet debugfs bconsole vipw vigr visudo zathura ";

/// Names that people also give to scripts and programs of their own. Outside of the usual
/// directories such a file is taken for one of those.
const EVERYDAY: &str = " ab ar as at bridge crash date dialog diff edit fetch file highlight install join jtag knife link links look mail make more next patch pic pg rc red scp screen script service snap sort split start task time top view watch wall ";
const PLACES: &[&str] = &["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/", "/usr/local/sbin/", "/usr/games/", "/snap/bin/"];

fn has(list: &str, name: &str) -> bool { !name.is_empty() && list.contains(&format!(" {name} ")) }

/// Name in the lists. Debian installs vim as vim.basic, nc as nc.traditional and perl as perl5.36-x86_64-linux-gnu.
fn entry(path: &str) -> Option<&str> {
    let n = path.rsplit('/').next().unwrap_or(path);
    let n = n.find("-linux-").and_then(|i| n[..i].rfind('-')).map_or(n, |i| &n[..i]);
    let variant = n.split_once('.').filter(|x| matches!(x.1, "basic" | "tiny" | "nox" | "gtk" | "gtk3" | "athena" | "motif" | "openbsd" | "traditional" | "distrib")).map_or("", |x| x.0);
    let bare = n.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let alias = |n| match n { "nodejs" => "node", "netcat" => "nc", "mariadb" => "mysql", "bat" => "batcat", "pip3" => "pip", "ncat" => "nc", _ => n };
    // `gcc-13` as well as `python3.12`, but not `python3-config`.
    let known = [n, variant, bare, bare.trim_end_matches('-')].into_iter().map(alias).find(|x| [SHELL, WRITE, READ, DIRECT].iter().any(|l| has(l, x)))?;
    let elsewhere = path.contains('/') && !PLACES.iter().any(|d| path.strip_prefix(d) == Some(path.rsplit('/').next().unwrap_or(path)));
    (!elsewhere || !has(EVERYDAY, known)).then_some(known)
}

pub fn power(path: &str) -> Option<Power> {
    let e = entry(path)?;
    // The OpenBSD version of nc cannot start programs, but it can talk to every socket.
    if path.ends_with("nc.openbsd") { return Some(Power::Connect); }
    Some(if has(SHELL, e) { Power::Shell } else if has(READ, e) { Power::Read } else { Power::Write })
}

/// `GTFOBins: vim, technique "sudo"`, only where there is such an entry.
pub fn technique(path: &str, kind: &str) -> Option<String> {
    let e = entry(path)?;
    let known = match kind { "suid" => has(SUID, e), "capabilities" => has(CAPABLE, e), _ => !has(DIRECT, e) };
    known.then(|| format!("GTFOBins: {e}, technique \"{kind}\" (gtfobins.github.io/gtfobins/{e}/#{kind})"))
}

/// Does the first argument limit the program so much that a pattern after it gives no shell?
pub fn tame(path: &str, args: &[&str]) -> bool {
    let (Some(e), Some(first)) = (entry(path), args.iter().find(|a| !a.starts_with('-'))) else { return false };
    if args.iter().position(|a| a.contains('*')).is_none_or(|i| args.iter().position(|a| a == first) >= Some(i)) { return false; }
    match e {
        "systemctl" => matches!(*first, "start" | "stop" | "restart" | "reload" | "try-restart" | "reload-or-restart" | "kill" | "is-active" | "is-enabled" | "is-failed" | "reset-failed" | "disable" | "mask" | "unmask" | "daemon-reload"),
        // The first argument is the path of the script that `service` starts.
        "service" => true,
        "docker" | "podman" => matches!(*first, "ps" | "images" | "logs" | "stats" | "start" | "stop" | "restart" | "inspect" | "version" | "info" | "pull" | "rm" | "rmi" | "kill" | "top"),
        _ => false,
    }
}

/// With arguments that are fixed by a rule only programs that take commands while they run are of use.
pub fn interactive(path: &str, args: &[&str]) -> bool {
    let Some(e) = entry(path) else { return false };
    let pager = !args.contains(&"--no-pager");
    match e {
        "journalctl" => pager,
        "crontab" => args.contains(&"-e"),
        "systemctl" => pager && args.iter().any(|a| matches!(*a, "status" | "cat" | "show")),
        "git" => pager && args.iter().any(|a| matches!(*a, "log" | "diff" | "show" | "help" | "blame" | "reflog")),
        "mysql" | "psql" => !args.iter().any(|a| a.starts_with("-e") || a.starts_with("-c") || a.starts_with("--execute") || a.starts_with("--command")),
        // Shells and interpreters without a script wait for commands.
        "ash" | "bash" | "busybox" | "csh" | "dash" | "fish" | "ksh" | "yash" | "zsh" | "python" | "perl" | "php" | "lua" | "node" | "irb" | "ghci" | "su" | "sudo" | "expect" | "tclsh" => args.iter().all(|a| a.starts_with('-') && !matches!(*a, "-c" | "-e" | "-m")),
        _ => has(INTERACTIVE, e),
    }
}

/// SUID and SGID programs that ship with ordinary distributions.
const NORMAL: &str = " su sudo sudoedit sudo-rs su-rs sudoedit-rs mount umount passwd chfn chsh gpasswd newgrp chage expiry unix_chkpwd pkexec \
polkit-agent-helper-1 fusermount fusermount3 dbus-daemon-launch-helper ssh-keysign newuidmap newgidmap ping ping6 traceroute6 traceroute6.iputils \
snap-confine chrome-sandbox chromium-sandbox Xorg.wrap crontab at wall write write.ul bsd-write ssh-agent mount.nfs mount.cifs mount.ntfs-3g ntfs-3g mount.smb3 mount.davfs \
ksu doas sg vmware-user-suid-wrapper utempter dotlockfile dotlock mlocate plocate locate pam_extrausers_chkpwd unix2_chkpwd \
pam_timestamp_check userhelper usernetctl pppd VBoxHeadless VBoxNetAdpCtl VBoxNetDHCP VBoxNetNAT VBoxSDL VirtualBoxVM VBoxVolInfo \
bwrap grub2-set-bootflag firejail mount.ecryptfs_private suexec cockpit-session postdrop postqueue sendmail lockdev staprun \
kismet_cap_linux_wifi mtr-packet authopen exim4 procmail lxc-user-nic screen polkit-explicit-grant-helper groupmems vlock-main \
nvidia-modprobe libgtop_server2 qemu-bridge-helper mailq newaliases camel-lock-helper-1.2 slock xlock abrt-action-install-debuginfo-to-abrt-cache \
kcheckpass kscreenlocker_greet ssh-keysign.real pt_chown pwupd unix_update dmcrypt-get-device Xorg docker-user-proxy seunshare rcp rlogin rsh passwdqc systemd-homework ";

/// Of those, the ones that never belong to root with a SUID bit: they are SGID for a group of their own.
const SGID_ONLY: &str = " ssh-agent wall write write.ul bsd-write mlocate plocate locate dotlockfile dotlock utempter postdrop postqueue lockdev ";

/// Is this a program of the distribution, going by its name, its place and the kind of rights?
pub fn normal(path: &str, suid_root: bool) -> bool {
    let n = path.rsplit('/').next().unwrap_or(path);
    has(NORMAL, n) && !(suid_root && has(SGID_ONLY, n)) && ["/usr/bin/", "/usr/sbin/", "/usr/lib", "/bin/", "/sbin/", "/lib", "/opt/google/", "/opt/microsoft/", "/opt/brave.com/", "/snap/", "/run/wrappers/", "/nix/store/"].iter().any(|d| path.starts_with(d))
}

#[cfg(test)]
mod tests {
    use super::*;
    use Power::*;

    #[test]
    fn known_programs() {
        for (p, want) in [
            ("/usr/bin/python3.12", Some(Shell)), ("/usr/bin/find", Some(Shell)), ("vim.basic", Some(Shell)), ("/bin/nc.traditional", Some(Shell)), ("/bin/nc.openbsd", Some(Connect)), ("ncat", Some(Shell)), ("perl5.30-x86_64-linux-gnu", Some(Shell)),
            ("nodejs", Some(Shell)), ("mariadb", Some(Shell)), ("gcc-13", Some(Shell)), ("mount", Some(Shell)), ("ln", Some(Write)), ("7z", Some(Read)), ("base64", Some(Read)), ("cp", Some(Write)), ("useradd", Some(Write)), ("tee", Some(Write)),
            ("/usr/bin/install", Some(Write)), ("/opt/app/install", None), ("/opt/app/service", None), ("/opt/app/x/find", Some(Shell)), ("/usr/bin/x/install", None), ("/opt/python3", Some(Shell)), ("mail", Some(Shell)), ("/usr/sbin/nft", Some(Read)), ("setcap", Some(Write)), ("chattr", None),
            ("php8.1", Some(Shell)), ("lua5.4", Some(Shell)), ("ld.so", Some(Shell)),
            ("python3-config", None), ("php5enmod", None), ("ip6tables", None), ("/opt/mail.sh", None), ("/opt/service.py", None), ("/opt/thing", None), ("whois", None), ("", None), ("/", None), ("ping", None), ("123", None),
        ] { assert_eq!(power(p), want, "{p}"); }
    }

    #[test]
    fn techniques() {
        assert!(technique("/usr/bin/find", "suid").unwrap().contains("gtfobins/find/#suid"));
        assert!(technique("/usr/bin/python3.12", "capabilities").unwrap().contains("python, technique \"capabilities\""));
        for (p, k) in [("tar", "suid"), ("find", "capabilities"), ("useradd", "sudo"), ("thing", "sudo")] { assert_eq!(technique(p, k), None, "{p} {k}"); }
        // Every program with a suid technique must be known as such.
        for list in [SUID, CAPABLE] { for n in list.split_whitespace() { assert!(power(n).is_some(), "{n}"); } }
    }

    #[test]
    fn fixed_arguments() {
        for (p, a, want) in [("vim", "/etc/hosts", true), ("less", "/var/log/x", true), ("systemctl", "restart nginx", false), ("systemctl", "status nginx", true), ("systemctl", "status nginx --no-pager", false), ("tar", "xf /x", false),
            ("python3", "/opt/x.py", false), ("python3", "-i", true), ("bash", "", true), ("git", "pull", false), ("git", "log", true), ("cat", "/var/log/x", false), ("mysql", "-u root", true), ("mysql", "-e status", false), ("thing", "", false)] {
            assert_eq!(interactive(p, &a.split_whitespace().collect::<Vec<_>>()), want, "{p} {a}");
        }
    }

    #[test]
    fn a_verb_can_tame() {
        for (p, a, want) in [("systemctl", "restart *", true), ("systemctl", "--no-pager restart *", true), ("systemctl", "* nginx", false), ("systemctl", "status *", false), ("systemctl", "edit *", false), ("service", "nginx *", true), ("service", "* start", false), ("docker", "logs *", true), ("docker", "exec *", false), ("tar", "cf *", false), ("systemctl", "restart nginx", false), ("systemctl", "", false)] {
            assert_eq!(tame(p, &a.split_whitespace().collect::<Vec<_>>()), want, "{p} {a}");
        }
    }

    #[test]
    fn standard_programs_need_a_standard_place() {
        assert!(normal("/usr/bin/passwd", true) && normal("/usr/lib/openssh/ssh-keysign", true) && normal("/bin/su", true) && normal("/usr/bin/ssh-agent", false));
        assert!(!normal("/home/alice/ping", true) && !normal("/opt/x/passwd", true) && !normal("/usr/bin/find", true) && !normal("/usr/bin/ssh-agent", true));
    }
}

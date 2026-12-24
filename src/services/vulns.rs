//! Exposed services, and versions with well-known holes.
use super::read;
use crate::report::{Finding, Service, Severity::{self, *}, ver};
use std::net::SocketAddr;

/// A version range with a known hole. A banner only shows the version, not whether
/// a distribution patched it, so all of these say "check".
struct Hint {
    product: &'static str,
    /// First affected version and the first one that is not.
    range: [&'static [u32]; 2],
    severity: Severity,
    cve: &'static str,
    what: &'static str,
    fix: &'static str,
}

const fn hint(product: &'static str, from: &'static [u32], before: &'static [u32], severity: Severity, cve: &'static str, what: &'static str, fix: &'static str) -> Hint {
    Hint { product, range: [from, before], severity, cve, what, fix }
}

const HINTS: &[Hint] = &[
    hint("vsftpd", &[2, 3, 4], &[2, 3, 5], High, "CVE-2011-2523", "The 2.3.4 download was replaced for a few days with a copy that opens a root shell on port 6200.", "Install a current vsftpd from the distribution."),
    hint("ProFTPD", &[1, 3, 5], &[1, 3, 6], High, "CVE-2015-3306", "With mod_copy, 1.3.5 lets anyone copy files on the server without a login.", "Update to 1.3.5a or later, or unload mod_copy."),
    hint("ProFTPD", &[1, 3, 3], &[1, 3, 4], High, "OSVDB-69562", "The 1.3.3c source archive was replaced for some days with a copy that has a backdoor.", "Install a current ProFTPD from the distribution."),
    hint("WU-FTPD", &[2, 4], &[2, 6, 1], High, "CVE-2000-0573", "Versions up to 2.6.0 run code sent with SITE EXEC after any login, also an anonymous one.", "Replace WU-FTPD, which has been abandoned for years."),
    hint("OpenSSH", &[8, 5], &[9, 8], Low, "CVE-2024-6387", "regreSSHion: a race condition in 8.5p1 to 9.7p1 on Linux can give root, with many hours of attempts.", "Update to OpenSSH 9.8 or the patched package, or set LoginGraceTime 0."),
    hint("OpenSSH", &[2, 3], &[7, 8], Low, "CVE-2018-15473", "Versions up to 7.7 reveal which user names exist.", "Update to OpenSSH 7.8 or later."),
    hint("libssh", &[0, 6], &[0, 7, 6], High, "CVE-2018-10933", "A client can skip the login by claiming that it already succeeded.", "Update to libssh 0.7.6, 0.8.4 or later."),
    hint("libssh", &[0, 8], &[0, 8, 4], High, "CVE-2018-10933", "A client can skip the login by claiming that it already succeeded.", "Update to libssh 0.7.6, 0.8.4 or later."),
    hint("Dropbear", &[0], &[2016, 74], Medium, "CVE-2016-7406", "Format characters in a user name can run code in versions before 2016.74.", "Update to Dropbear 2016.74 or later."),
    hint("Erlang/OTP SSH", &[3], &[4, 15, 3, 12], High, "CVE-2025-32433", "Commands run before the login in the SSH server of OTP 25 and older.", "Update to OTP 25.3.2.20, 26.2.5.11, 27.3.3 or later."),
    hint("Erlang/OTP SSH", &[5], &[5, 1, 4, 8], High, "CVE-2025-32433", "Commands run before the login in the SSH server of OTP 26.", "Update to OTP 26.2.5.11, 27.3.3 or later."),
    hint("Erlang/OTP SSH", &[5, 2], &[5, 2, 10], High, "CVE-2025-32433", "Commands run before the login in the SSH server of OTP 27.", "Update to OTP 27.3.3 or later."),
    hint("Exim", &[4, 87], &[4, 92], High, "CVE-2019-10149", "4.87 to 4.91 run commands from a crafted recipient address as root.", "Update to Exim 4.92 or later."),
    hint("Exim", &[4], &[4, 90, 1], High, "CVE-2018-6789", "A buffer overflow in base64 decoding allows code execution before the login.", "Update to Exim 4.90.1 or later."),
    hint("Exim", &[4, 92], &[4, 94, 2], Medium, "CVE-2020-28018", "One of the \"21Nails\" bugs: a use after free with TLS. Versions before 4.94.2 are affected.", "Update to Exim 4.94.2 or later."),
    hint("Samba", &[3], &[3, 0, 25], Medium, "CVE-2007-2447", "With \"username map script\" set, a user name can run commands as root.", "Update Samba, or remove the \"username map script\" option."),
    hint("Samba", &[3, 5], &[4, 4, 14], High, "CVE-2017-7494", "SambaCry: a client that can write to a share can run code as root.", "Update to Samba 4.6.4, 4.5.10, 4.4.14 or later."),
    hint("Samba", &[4, 5], &[4, 5, 10], High, "CVE-2017-7494", "SambaCry: a client that can write to a share can run code as root.", "Update to Samba 4.6.4, 4.5.10, 4.4.14 or later."),
    hint("Samba", &[4, 6], &[4, 6, 4], High, "CVE-2017-7494", "SambaCry: a client that can write to a share can run code as root.", "Update to Samba 4.6.4, 4.5.10, 4.4.14 or later."),
    hint("Apache", &[2, 4, 49], &[2, 4, 51], High, "CVE-2021-41773 and CVE-2021-42013", "Encoded dots in the path read files outside the web root, and run commands where CGI is on, unless \"Require all denied\" protects the file system.", "Update to Apache 2.4.51 or later."),
    hint("nginx", &[1, 3, 9], &[1, 4, 1], High, "CVE-2013-2028", "A chunked request overflows the stack in 1.3.9 to 1.4.0.", "Update nginx."),
    hint("Microsoft-IIS", &[6], &[6, 1], Medium, "CVE-2017-7269", "With WebDAV on, a long If header runs code on IIS 6.0, which gets no more fixes.", "Replace Windows Server 2003."),
    hint("Apache Tomcat", &[9], &[9, 0, 99], Low, "CVE-2025-24813", "If the default servlet may write, a partial PUT can run code in versions before 9.0.99, 10.1.35 and 11.0.3.", "Update Tomcat and keep the default servlet read-only."),
    hint("Apache Tomcat", &[10, 1], &[10, 1, 35], Low, "CVE-2025-24813", "If the default servlet may write, a partial PUT can run code in versions before 9.0.99, 10.1.35 and 11.0.3.", "Update Tomcat and keep the default servlet read-only."),
    hint("Apache Tomcat", &[11], &[11, 0, 3], Low, "CVE-2025-24813", "If the default servlet may write, a partial PUT can run code in versions before 9.0.99, 10.1.35 and 11.0.3.", "Update Tomcat and keep the default servlet read-only."),
    hint("Apache Tomcat", &[7], &[7, 0, 82], Low, "CVE-2017-12617", "If the default servlet may write, a PUT request can upload a JSP.", "Update Tomcat and keep the default servlet read-only."),
    hint("Apache Tomcat", &[8, 5], &[8, 5, 23], Low, "CVE-2017-12617", "If the default servlet may write, a PUT request can upload a JSP.", "Update Tomcat and keep the default servlet read-only."),
    hint("Jenkins", &[1], &[2, 442], High, "CVE-2024-23897", "The command line interface returns lines of any file on the server without a login.", "Update to Jenkins 2.442, LTS 2.426.3 or later."),
    hint("Grafana", &[8], &[8, 0, 7], High, "CVE-2021-43798", "Plugin URLs with ../ read any file without a login.", "Update to Grafana 8.0.7, 8.1.8, 8.2.7, 8.3.1 or later."),
    hint("Grafana", &[8, 1], &[8, 1, 8], High, "CVE-2021-43798", "Plugin URLs with ../ read any file without a login.", "Update to Grafana 8.0.7, 8.1.8, 8.2.7, 8.3.1 or later."),
    hint("Grafana", &[8, 2], &[8, 2, 7], High, "CVE-2021-43798", "Plugin URLs with ../ read any file without a login.", "Update to Grafana 8.0.7, 8.1.8, 8.2.7, 8.3.1 or later."),
    hint("Grafana", &[8, 3], &[8, 3, 1], High, "CVE-2021-43798", "Plugin URLs with ../ read any file without a login.", "Update to Grafana 8.0.7, 8.1.8, 8.2.7, 8.3.1 or later."),
    hint("Elasticsearch", &[0], &[1, 2], High, "CVE-2014-3120", "Search requests can run Java code in versions before 1.2.", "Update Elasticsearch and keep it off public networks."),
    hint("Elasticsearch", &[1, 3], &[1, 3, 8], High, "CVE-2015-1427", "Groovy scripts in a search can leave the sandbox and run commands.", "Update Elasticsearch and keep it off public networks."),
    hint("Elasticsearch", &[1, 4], &[1, 4, 3], High, "CVE-2015-1427", "Groovy scripts in a search can leave the sandbox and run commands.", "Update Elasticsearch and keep it off public networks."),
    hint("CouchDB", &[1], &[1, 7], High, "CVE-2017-12635", "A crafted user document makes anyone an administrator.", "Update CouchDB."),
    hint("CouchDB", &[2], &[2, 1, 1], High, "CVE-2017-12635", "A crafted user document makes anyone an administrator.", "Update CouchDB."),
    hint("CouchDB", &[2, 1, 1], &[3, 2, 2], Medium, "CVE-2022-24706", "The Erlang port of a default installation accepts a known cookie and runs code. Check whether port 4369 is reachable.", "Update to CouchDB 3.2.2 or later and set a secret Erlang cookie."),
    hint("Webmin", &[1, 890], &[1, 930], High, "CVE-2019-15107", "Downloads of 1.890 to 1.920 have a backdoor in the password change page.", "Update to Webmin 1.930 or later."),
    hint("Nexus Repository", &[3], &[3, 68, 1], High, "CVE-2024-4956", "A crafted URL reads any file without a login.", "Update to Nexus Repository 3.68.1 or later."),
    hint("Rejetto HFS", &[2], &[2, 4], High, "CVE-2014-6287 and CVE-2024-23692", "Search and template requests run commands without a login in HFS 2.x up to 2.3m.", "Replace HFS 2, which is no longer maintained, with version 3."),
    hint("Icecast", &[0], &[2, 0, 2], High, "CVE-2004-1561", "Many request headers overflow a buffer in Icecast up to 2.0.1 and run code on Windows.", "Update Icecast."),
    hint("Oracle WebLogic Server", &[10, 3, 6], &[10, 3, 7], Medium, "CVE-2020-14882", "Without the October 2020 patches, the console runs code without a login. The version does not show the patch level.", "Install the latest Critical Patch Update."),
    hint("Oracle WebLogic Server", &[12, 1, 3], &[12, 1, 4], Medium, "CVE-2020-14882", "Without the October 2020 patches, the console runs code without a login. The version does not show the patch level.", "Install the latest Critical Patch Update."),
    hint("Oracle WebLogic Server", &[12, 2, 1, 3], &[12, 2, 1, 5], Medium, "CVE-2020-14882", "Without the October 2020 patches, the console runs code without a login. The version does not show the patch level.", "Install the latest Critical Patch Update."),
    hint("Apache ActiveMQ", &[5], &[5, 15, 16], High, "CVE-2023-46604", "An OpenWire message makes the broker load a class from the network and run code.", "Update to ActiveMQ 5.15.16, 5.16.7, 5.17.6, 5.18.3 or later."),
    hint("Apache ActiveMQ", &[5, 16], &[5, 16, 7], High, "CVE-2023-46604", "An OpenWire message makes the broker load a class from the network and run code.", "Update to ActiveMQ 5.15.16, 5.16.7, 5.17.6, 5.18.3 or later."),
    hint("Apache ActiveMQ", &[5, 17], &[5, 17, 6], High, "CVE-2023-46604", "An OpenWire message makes the broker load a class from the network and run code.", "Update to ActiveMQ 5.15.16, 5.16.7, 5.17.6, 5.18.3 or later."),
    hint("Apache ActiveMQ", &[5, 18], &[5, 18, 3], High, "CVE-2023-46604", "An OpenWire message makes the broker load a class from the network and run code.", "Update to ActiveMQ 5.15.16, 5.16.7, 5.17.6, 5.18.3 or later."),
    hint("MySQL", &[5, 1], &[5, 1, 63], Medium, "CVE-2012-2122", "On some builds, about one in 256 logins with a wrong password succeeds.", "Update MySQL."),
    hint("MySQL", &[5, 5], &[5, 5, 24], Medium, "CVE-2012-2122", "On some builds, about one in 256 logins with a wrong password succeeds.", "Update MySQL."),
    hint("Redis", &[2, 6], &[6, 2, 20], Medium, "CVE-2025-49844", "RediShell: whoever can run Lua scripts can run code on the server.", "Update to Redis 6.2.20, 7.2.11, 7.4.6, 8.0.4, 8.2.2 or later, and require a login."),
    hint("Redis", &[7], &[7, 2, 11], Medium, "CVE-2025-49844", "RediShell: whoever can run Lua scripts can run code on the server.", "Update to Redis 6.2.20, 7.2.11, 7.4.6, 8.0.4, 8.2.2 or later, and require a login."),
    hint("Redis", &[7, 4], &[7, 4, 6], Medium, "CVE-2025-49844", "RediShell: whoever can run Lua scripts can run code on the server.", "Update to Redis 6.2.20, 7.2.11, 7.4.6, 8.0.4, 8.2.2 or later, and require a login."),
    hint("Redis", &[8], &[8, 0, 4], Medium, "CVE-2025-49844", "RediShell: whoever can run Lua scripts can run code on the server.", "Update to Redis 6.2.20, 7.2.11, 7.4.6, 8.0.4, 8.2.2 or later, and require a login."),
    hint("Redis", &[8, 2], &[8, 2, 2], Medium, "CVE-2025-49844", "RediShell: whoever can run Lua scripts can run code on the server.", "Update to Redis 6.2.20, 7.2.11, 7.4.6, 8.0.4, 8.2.2 or later, and require a login."),
    hint("Memcached", &[1], &[1, 4, 33], Medium, "CVE-2016-8704", "Integer overflows in the binary protocol run code in versions before 1.4.33.", "Update Memcached and bind it to localhost."),
    hint("Netatalk", &[2], &[3, 1, 12], High, "CVE-2018-1160", "An out-of-bounds write runs code before the login in versions before 3.1.12.", "Update to Netatalk 3.1.12 or later."),
    hint("UnrealIRCd", &[3, 2, 8, 1], &[3, 2, 8, 2], High, "CVE-2010-2075", "The 3.2.8.1 download was replaced for months with a copy that runs any command sent to it.", "Install a current UnrealIRCd and rebuild the host if the copy was the bad one."),
];

/// Some version numbers do not say what they seem to say.
fn applies(h: &Hint, version: &str) -> bool {
    let v = ver(version);
    if v.is_empty() || v.as_slice() < h.range[0] || v.as_slice() >= h.range[1] { return false; }
    match (h.product, h.cve) {
        // Letters mark fixed releases: 1.3.5a and later are not affected, and only 1.3.3c had the backdoor.
        ("ProFTPD", "CVE-2015-3306") => version == "1.3.5" || version.starts_with("1.3.5rc"),
        ("ProFTPD", _) => version == "1.3.3c",
        // Long-term releases have three parts, 2.426.3 has the fix and so do later lines.
        ("Jenkins", _) if v.len() >= 3 => v.as_slice() < &[2, 426, 3][..],
        _ => true,
    }
}

/// Does the banner name a distribution? Those fix holes without changing the version.
fn packaged(s: &str) -> bool {
    let s = s.to_lowercase();
    ["ubuntu", "debian", "+deb", "~deb", ".el", "centos", "red hat", "fedora", "raspbian", "suse"].iter().any(|d| s.contains(d))
}

fn versions(at: &str, s: &Service, out: &mut Vec<Finding>) {
    // An application and the web server in front of it can both have holes.
    let server = s.get("server").map(read::product);
    let all = [Some((s.product.clone(), s.version.clone(), s.info.clone())), server];
    for (product, version, extra) in all.into_iter().flatten() {
        let version = version.split_whitespace().next().unwrap_or("").to_string();
        for h in HINTS.iter().filter(|h| h.product == product && applies(h, &version)) {
            let distro = packaged(&version) || packaged(&extra);
            let sure = if distro { "This looks like a distribution package, which may be fixed without a new version number." } else { "This is a guess from the version alone." };
            out.push(Finding::new(if distro { h.severity.min(Medium) } else { h.severity }, "network",
                format!("Check {product} for {}", h.cve), format!("The service says {product} {version}. {} {sure}", h.what), at).fix(h.fix));
        }
    }
}

/// Exposure problems and well-known vulnerable versions.
pub fn findings(addr: SocketAddr, s: &Service) -> Vec<Finding> {
    let at = SocketAddr::new(addr.ip(), s.port).to_string();
    let mut out = Vec::new();
    let mut add = |sev, title: &str, detail: &str, fix: &str| out.push(Finding::new(sev, "network", title, detail, &at).fix(fix));
    let udp = s.proto == "udp";
    match s.name.as_str() {
        "redis" if s.info == "no authentication" => add(High, "Redis accepts unauthenticated commands",
            "Anyone who reaches the port can read and change all data, and often write files on the server.", "Set requirepass or ACLs, keep protected-mode on and bind Redis to localhost."),
        "memcached" if udp => add(Medium, "Memcached answers over UDP",
            "Small requests with a forged sender cause huge replies, which makes the server a weapon for denial of service (CVE-2018-1000115).", "Start memcached with -U 0."),
        "memcached" => add(Medium, "Memcached is reachable", "Memcached has no login by default, so cached data such as sessions can be read and changed.", "Bind it to localhost or limit the port with a firewall."),
        "telnet" => add(Medium, "Telnet is enabled", "Passwords cross the network in clear text.", "Use SSH and switch Telnet off."),
        "microsoft-ds" | "netbios-ssn" if s.product.contains("v1") => add(Medium, "SMBv1 is enabled",
            "The old protocol has no protection against tampering. On unpatched Windows it is the way in for EternalBlue, so check for MS17-010 (CVE-2017-0144).", "Turn SMBv1 off: Set-SmbServerConfiguration -EnableSMB1Protocol $false, or \"server min protocol = SMB2\" in Samba."),
        "docker" if !s.tls => add(Critical, "Docker API exposed without TLS", "The API answers without a login. Whoever may also start containers with it can mount the disk of the host, which means root there.", "Remove the tcp:// listener, or require client certificates (--tlsverify)."),
        // A program with commands of its own can have the same prompt.
        "shell" if s.product.is_empty() => add(High, "A command prompt answers without a login", "The port greets with the bare prompt of a shell. If it runs system commands this is a backdoor, or the leftover of somebody else's attack.", "Find the process behind the port. If it is a shell, treat the host as compromised."),
        "shell" => add(Critical, "A command shell answers without a login", "The port greets with a shell prompt. This is a backdoor, or the leftover of somebody else's attack.", "Find the process behind the port, and treat the host as compromised."),
        "jdwp" => add(High, "Java debug port is open", "The debugger protocol has no login and can run any code in the process.", "Remove -agentlib:jdwp from the command line, or bind it to localhost."),
        "gdbserver" => add(High, "GDB server is reachable", "Whoever connects can start programs and change files on this machine.", "Stop gdbserver, or bind it to localhost and use an SSH tunnel."),
        "adb" if s.info.starts_with("accepts") => add(High, "Android debug bridge accepts anyone", "Whoever reaches the port gets a shell on the device.", "Turn off network debugging (adb usb)."),
        "drb" => add(High, "Ruby DRb service is reachable", "Distributed Ruby has no login, and most services let a client run code.", "Bind it to localhost or use an access list (DRb.install_acl)."),
        "ajp13" => add(Medium, "Tomcat AJP connector is reachable", "AJP trusts whoever connects. Tomcat before 9.0.31, 8.5.51 and 7.0.100 also returns files of the application, so check for Ghostcat (CVE-2020-1938).",
            "Remove the connector from server.xml, or bind it to localhost and set a secret."),
        "epmd" => add(Low, "Erlang port mapper is reachable", "It lists the Erlang nodes. Whoever knows or guesses the cookie of a node can run code on it.", "Limit port 4369 and the node ports to the cluster, and use a random cookie."),
        "java-rmi" => add(Low, "Java RMI registry is reachable", "Remote objects often accept serialized data, so check what is registered there.", "Limit the port to the hosts that need it."),
        "x11" if s.info == "accepts any client" => add(Critical, "X11 display accepts any client", "Anyone who connects can watch the screen and type on the keyboard.", "Run xhost - and start the X server with -nolisten tcp."),
        "mqtt" | "mqtts" if s.info.starts_with("anonymous") => add(Medium, "MQTT broker accepts anonymous clients", "Without a login, anyone may be able to read and send messages.", "Set allow_anonymous false and create users."),
        "socks5" if s.info.starts_with("no login") => add(Medium, "SOCKS proxy works without a login", "Anyone can use this host to reach what it can reach.", "Require a login, or limit who may connect."),
        "finger" => add(Low, "Finger tells who is logged in", "User names help with password guessing.", "Switch the finger service off."),
        "snmp" if s.info.starts_with("community") => add(Medium, "SNMP community \"public\" is accepted", "Anyone can read the system description, interfaces, processes and more.", "Use SNMPv3, or at least a secret community and an access list."),
        "tftp" => add(Low, "TFTP is reachable", "TFTP has no login. Whoever knows a file name can fetch it, and boot files often hold passwords.", "Limit it to the network where devices boot."),
        "ipmi" => add(Medium, "IPMI is reachable", "By design, IPMI 2.0 gives everyone who knows a user name a hash of the password to crack (CVE-2013-4786).", "Put management controllers in a network of their own and use long random passwords."),
        "chargen" => add(Low, "Chargen answers over UDP", "Requests with a forged sender flood that address with replies.", "Switch the chargen service off."),
        _ => {}
    }
    versions(&at, s, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn titles(product: &str, version: &str, info: &str) -> Vec<(Severity, String)> {
        let s = Service { port: 1, product: product.into(), version: version.into(), info: info.into(), ..Default::default() };
        findings("10.0.0.1:1".parse().unwrap(), &s).into_iter().map(|f| (f.severity, f.title.rsplit(' ').next().unwrap_or("").to_string())).collect()
    }
    fn cves(product: &str, version: &str) -> Vec<String> { titles(product, version, "").into_iter().map(|t| t.1).collect() }

    #[test]
    fn affected_and_fixed_versions() {
        // The last affected and the first fixed release of each range.
        for (product, bad, good) in [
            ("vsftpd", "2.3.4", "2.3.5"), ("ProFTPD", "1.3.5", "1.3.5e"), ("ProFTPD", "1.3.3c", "1.3.3d"), ("WU-FTPD", "2.6.0", "2.6.2"), ("libssh", "0.8.3", "0.8.4"),
            ("libssh", "0.7.5", "0.7.6"), ("Dropbear", "2015.71", "2016.74"), ("Erlang/OTP SSH", "5.2.9", "5.2.10"), ("Erlang/OTP SSH", "5.1.4.7", "5.1.4.8"), ("Erlang/OTP SSH", "4.15.3.11", "4.15.3.12"),
            ("Samba", "3.0.20", "3.0.25"), ("Samba", "4.5.9", "4.5.16"), ("Samba", "4.6.3", "4.6.4"), ("Apache", "2.4.50", "2.4.51"), ("nginx", "1.4.0", "1.4.1"), ("Microsoft-IIS", "6.0", "7.5"),
            ("Apache Tomcat", "9.0.98", "9.0.99"), ("Apache Tomcat", "8.5.22", "8.5.23"), ("Apache Tomcat", "11.0.2", "11.0.3"), ("Jenkins", "2.441", "2.442"), ("Jenkins", "2.426.2", "2.426.3"), ("Jenkins", "2.319.1", "2.440.1"),
            ("Grafana", "8.3.0", "8.3.1"), ("Grafana", "8.2.6", "8.2.7"), ("Elasticsearch", "1.1.1", "1.7.0"), ("Elasticsearch", "1.4.2", "1.4.3"), ("CouchDB", "3.1.1", "3.2.2"), ("Webmin", "1.920", "1.930"), ("Webmin", "1.890", "1.881"),
            ("Nexus Repository", "3.21.1", "3.68.1"), ("Rejetto HFS", "2.3", "3.0"), ("Rejetto HFS", "2.3m", "2.4"), ("Icecast", "2.0.1", "2.4.4"), ("Apache ActiveMQ", "5.15.15", "5.15.16"), ("Apache ActiveMQ", "5.18.2", "5.18.3"),
            ("MySQL", "5.5.23", "5.5.24"), ("Redis", "7.2.10", "7.2.11"), ("Redis", "7.4.5", "7.4.6"), ("Redis", "8.0.3", "8.0.4"), ("Redis", "8.2.1", "8.2.2"), ("Redis", "6.2.19", "6.2.20"), ("Memcached", "1.4.32", "1.4.33"), ("Netatalk", "3.1.10", "3.1.12"), ("UnrealIRCd", "3.2.8.1", "3.2.10"), ("Oracle WebLogic Server", "12.2.1.4.0", "14.1.2.0.0"),
        ] {
            assert!(!cves(product, bad).is_empty(), "{product} {bad} is affected");
            assert!(cves(product, good).is_empty(), "{product} {good} is fixed: {:?}", cves(product, good));
        }
        assert_eq!(cves("Exim", "4.89"), ["CVE-2019-10149", "CVE-2018-6789"]);
        // 4.90.1 introduces itself as 4.90_1, and has the fix for one of the two.
        assert_eq!((cves("Exim", "4.90").len(), cves("Exim", "4.90_1")), (2, vec!["CVE-2019-10149".to_string()]));
        assert_eq!(cves("Exim", "4.96"), Vec::<String>::new());
        assert_eq!(cves("OpenSSH", "9.6p1"), ["CVE-2024-6387"]);
        assert_eq!(cves("OpenSSH", "7.2p2"), ["CVE-2018-15473"]);
        for v in ["8.4p1", "9.8p1", "10.0", ""] { assert!(cves("OpenSSH", v).is_empty(), "{v}"); }
    }

    #[test]
    fn packages_are_less_certain() {
        assert_eq!(titles("ProFTPD", "1.3.5", "")[0].0, High);
        assert_eq!(titles("ProFTPD", "1.3.5", "(Debian)")[0].0, Medium);
        assert_eq!(titles("OpenSSH", "9.6p1", "Ubuntu-3ubuntu13.5")[0].0, Low);
    }

    #[test]
    fn the_server_behind_an_application_counts_too() {
        let mut s = Service { port: 80, name: "http".into(), product: "Grafana".into(), version: "10.0.0".into(), ..Default::default() };
        s.detail("server", "Apache/2.4.49 (Unix)");
        let f = findings("[::1]:80".parse().unwrap(), &s);
        assert_eq!((f.len(), f[0].target.as_str()), (1, "[::1]:80"));
        assert!(f[0].title.contains("CVE-2021-41773") && !f[0].fix.is_empty());
    }

    #[test]
    fn healthy_services_are_quiet() {
        for (name, product, info) in [("ssh", "OpenSSH", ""), ("redis", "Redis", "authentication required"), ("mqtt", "", "login required"), ("socks5", "", "login required"), ("microsoft-ds", "SMB 2+", ""), ("adb", "", "asks for a key"), ("https", "nginx", "200")] {
            let s = Service { name: name.into(), product: product.into(), info: info.into(), ..Default::default() };
            assert!(findings("10.0.0.1:1".parse().unwrap(), &s).is_empty(), "{name}");
        }
    }

    #[test]
    fn a_bare_prompt_is_less_certain() {
        let f = |product: &str| findings("10.0.0.1:1".parse().unwrap(), &Service { name: "shell".into(), product: product.into(), ..Default::default() }).remove(0);
        assert_eq!((f("Command shell").severity, f("").severity), (Critical, High));
        assert!(f("").title.contains("prompt"));
    }

    #[test]
    fn every_hint_is_complete() {
        for h in HINTS {
            assert!(h.range[0] < h.range[1] && h.what.ends_with('.') && h.fix.ends_with('.'), "{} {}", h.product, h.cve);
            assert!(h.cve.starts_with("CVE-") || h.cve.starts_with("OSVDB-"), "{}", h.cve);
        }
    }
}

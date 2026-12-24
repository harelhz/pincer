//! What known services say first, or in reply to a probe.
use crate::report::Service;
use crate::ui::short;
use regex::bytes::Regex;
use std::sync::LazyLock;

/// (service, product, pattern). Group 1 is the version, group 2 is extra info. The first match wins, so
/// precise patterns come before general ones.
const TABLE: &[(&str, &str, &str)] = &[
    // Text can come before the SSH version, hence (?m).
    ("ssh", "OpenSSH for Windows", r"(?m)^SSH-[\d.]+-OpenSSH_for_Windows_([\w.]+)"),
    ("ssh", "OpenSSH", r"(?m)^SSH-[\d.]+-OpenSSH[_-]([\w.]+)[ ]*([^\r\n]*)"),
    ("ssh", "Dropbear", r"(?m)^SSH-[\d.]+-dropbear_?([\w.]*)"),
    ("ssh", "libssh", r"(?m)^SSH-[\d.]+-libssh[_-]([\d.]+)"),
    ("ssh", "Erlang/OTP SSH", r"(?m)^SSH-[\d.]+-Erlang(?:/([\d.]+))?"),
    ("ssh", "Cisco SSH", r"(?m)^SSH-[\d.]+-Cisco-([\d.]+)"),
    ("ssh", "Apache MINA SSHD", r"(?m)^SSH-[\d.]+-(?:APACHE-SSHD|SSHD-CORE)-([\d.]+)"),
    ("ssh", "Bitvise SSH Server", r"(?m)^SSH-[\d.]+-[\d.]+ FlowSsh: Bitvise SSH Server \(WinSSHD\) ?([\d.]*)"),
    ("ssh", "MikroTik RouterOS sshd", r"(?m)^SSH-[\d.]+-ROSSSH"),
    ("ssh", "paramiko", r"(?m)^SSH-[\d.]+-paramiko_([\d.]+)"),
    ("ssh", "ProFTPD mod_sftp", r"(?m)^SSH-[\d.]+-mod_sftp(?:/([\d.]+))?"),
    ("ssh", "", r"(?m)^SSH-[\d.]+-()([^\r\n]+)"),
    // Said instead of a version to clients that come too often.
    ("ssh", "OpenSSH", r"^()(Exceeded MaxStartups|Not allowed at this time)\r\n"),

    // A greeting can have a welcome text in front, hence (?s).
    ("ftp", "vsftpd", r"(?s)^220[ -].*?vsFTPd ([\d.]+)"),
    ("ftp", "vsftpd", r"^500 OOPS: ()(vsftpd: [^\r\n]*)"),
    ("ftp", "ProFTPD", r"(?s)^220[ -].*?ProFTPD (\d[\w.]*) ?(?:Server)? ?(\([^)\r\n]*\))?"),
    ("ftp", "ProFTPD", r"(?s)^220[ -].*?ProFTPD"),
    ("ftp", "Pure-FTPd", r"(?s)^220[ -].*?Pure-FTPd"),
    ("ftp", "FileZilla Server", r"(?s)^220[ -].*?FileZilla Server ?(?:version )?([\d.]*)"),
    ("ftp", "Microsoft ftpd", r"(?s)^220[ -].*?Microsoft FTP Service"),
    ("ftp", "Wing FTP Server", r"(?s)^220[ -].*?Wing FTP Server ?([\d.]*)"),
    ("ftp", "Serv-U", r"(?s)^220[ -].*?Serv-U FTP Server v?([\d.]+)"),
    ("ftp", "WU-FTPD", r"(?s)^220[ -].*?\(Version wu-([\w.-]+)"),
    ("ftp", "pyftpdlib", r"(?s)^220[ -].*?pyftpdlib(?: based)? ?(?:ftpd )?([\d.]*)"),
    ("ftp", "CrushFTP", r"(?s)^220[ -].*?CrushFTP"),
    ("ftp", "FreeFloat FTP Server", r"(?is)^220[ -].*?FreeFloat FTP Server(?: \(Version ([\d.]+)\))?"),
    ("ftp", "HP JetDirect ftpd", r"^220 JD FTP Server Ready"),

    ("smtp", "Postfix", r"(?s)^220[ -].*?ESMTP Postfix ?()(\([^)\r\n]*\))?"),
    ("smtp", "Exim", r"(?s)^220[ -].*?Exim ([\d.]+(?:_\d+)?) ?(Ubuntu|Debian)?"),
    ("smtp", "Sendmail", r"(?s)^220[ -].*?Sendmail ([\w.]+)"),
    ("smtp", "Microsoft ESMTP", r"(?s)^220[ -].*?Microsoft ESMTP MAIL Service(?:, Version: ([\d.]+))?"),
    ("smtp", "OpenSMTPD", r"(?s)^220[ -].*?ESMTP OpenSMTPD"),
    ("smtp", "Haraka", r"(?s)^220[ -].*?ESMTP Haraka[/ ]?([\d.]*)"),
    ("smtp", "MailHog", r"(?s)^220[ -].*?ESMTP MailHog"),
    ("smtp", "MDaemon", r"(?s)^220[ -].*?ESMTP MDaemon ([\d.]+)"),
    ("smtp", "", r"^220[ -][^\r\n]*SMTP()([^\r\n]*)"),
    ("ftp", "", r"(?i)^220[ -][^\r\n]*FTP()([^\r\n]*)"),

    ("pop3", "Dovecot", r"^\+OK[^\r\n]*Dovecot ?()(\([^)\r\n]*\))?"),
    ("pop3", "Cyrus", r"^\+OK[^\r\n]*Cyrus POP3 v?([\d.]+)"),
    ("pop3", "Microsoft Exchange", r"^\+OK The Microsoft Exchange POP3"),
    ("redis", "Redis", r"^(?:-ERR (?:unknown command ['`]|wrong number of arguments|Protocol error|max number of clients|operation not permitted)|\+PONG|-NOAUTH|-NOPERM|-DENIED|-LOADING)"),
    ("weblogic-nodemgr", "WebLogic Node Manager", r"^-ERR Invalid command name"),
    ("pop3", "", r"^(?:\+OK|-ERR)()([^\r\n]*)"),
    ("imap", "Dovecot", r"^\* OK[^\r\n]*Dovecot ?()(\([^)\r\n]*\))?"),
    ("imap", "Courier", r"^\* OK[^\r\n]*Courier-IMAP"),
    ("imap", "Cyrus", r"^\* OK[^\r\n]*Cyrus IMAP v?([\d.]+)"),
    ("imap", "Microsoft Exchange", r"^\* OK The Microsoft Exchange IMAP4"),
    ("imap", "", r"^\* (?:OK|PREAUTH|BYE)()([^\r\n]*)"),
    ("nntp", "INN", r"^20[01] [^\r\n]*InterNetNews[^\r\n]* INN ([\d.]+)"),
    ("nntp", "Microsoft NNTP", r"^20[01] NNTP Service [\d.]+ Version: ([\d.]+)"),
    ("nntp", "", r"(?i)^(?:20[01]|400|502) ()([^\r\n]*(?:nntp|usenet|news)[^\r\n]*)"),

    ("mysql", "MariaDB", r"(?s-u)^.[\x00\x01]\x00\x00\x0a(?:5\.5\.5-)?([\d.]+)-MariaDB"),
    ("mysql", "MySQL", r"(?s-u)^.[\x00\x01]\x00\x00\x0a([\d.]+[^\x00]*)\x00"),
    ("mysql", "MariaDB", r"(?s-u)^.\x00\x00[\x00\x01]\xff()..(?:#HY000)?(.*MariaDB server)"),
    ("mysql", "MySQL", r"(?s-u)^.\x00\x00[\x00\x01]\xff()..(?:#HY000)?([\x20-\x7e]*MySQL server)"),
    ("mysql", "MySQL/MariaDB", r"(?s-u)^.\x00\x00[\x00\x01]\xff()..(?:#HY000)?(Host [\x20-\x7e]+)"),
    ("mysqlx", "MySQL X protocol", r"(?-u)^\x05\x00\x00\x00\x0b\x08\x05\x1a\x00"),
    ("postgresql", "PostgreSQL", r"^[SN]$"),
    ("postgresql", "PostgreSQL", r"(?s-u)^E\x00\x00..S(?:FATAL|ERROR)"),
    ("ms-sql", "Microsoft SQL Server", r"(?s-u)^\x04\x01\x00.\x00\x00[\x00\x01]\x00\x00\x00.\x00\x06\x01"),
    ("oracle", "Oracle TNS listener", r"(?s-u)^\x00.\x00\x00[\x02\x04\x05\x06\x0b]\x00\x00\x00(?:.*VSNNUM|.*\(ERR=|$)"),
    ("oracle", "Oracle TNS listener", r"(?s-u)^\x00.\x00\x00[\x04\x05].{3,12}\(DESCRIPTION="),
    ("mongodb", "MongoDB", r"(?s-u)^.{12}\x01\x00\x00\x00.{20}.*(?:ismaster|maxWireVersion|maxBsonObjectSize)"),
    ("cassandra", "Apache Cassandra", r"(?s-u)^[\x81-\x85].{8}.*CQL_VERSION\x00.\x00.([\d.]+)"),
    ("cassandra", "Apache Cassandra", r"(?s-u)^[\x81-\x85]\x00.{2}\x00.*Invalid or unsupported protocol version"),
    ("memcached", "Memcached", r"^VERSION ([\w.]+)"),
    ("zookeeper", "ZooKeeper", r"^Zookeeper version: ([\d.]+)"),
    ("zookeeper", "ZooKeeper", r"^srvr is not executed because it is not in the whitelist"),
    ("elasticsearch-transport", "Elasticsearch", r"^This is not an? HTTP port"),
    ("neo4j", "Neo4j Bolt", r"(?-u)^\x00[\x00-\x09][\x00-\x09][\x01-\x05]$"),

    ("amqp", "RabbitMQ", r"(?s-u)^\x01\x00\x00.{4}\x00\x0a\x00\x0a.*RabbitMQ.*\x07versionS\x00\x00\x00.([\d.]+)"),
    ("amqp", "", r"(?s-u)^\x01\x00\x00.{4}\x00\x0a\x00\x0a"),
    ("amqp", "", r"(?-u)^AMQP[\x00-\x03]"),
    ("mqtt", "", r"(?-u)^\x20\x02[\x00\x01][\x00-\x05]$"),
    ("kafka", "Apache Kafka", r"(?s-u)^\x00\x00..pncr\x00\x00\x00\x00.."),
    ("nats", "NATS", r#"^INFO \{.*"version":"([\w.-]+)""#),
    ("activemq", "Apache ActiveMQ", r"(?s-u)^\x00\x00..\x01ActiveMQ.*ProviderVersion\x09\x00.([\d.]+)"),
    ("activemq", "Apache ActiveMQ", r"(?s-u)^\x00\x00..\x01ActiveMQ"),
    ("stomp", "Apache ActiveMQ", r"^ERROR\n(?:[\w-]+:[^\n]*\n)*?message:()(Unknown STOMP action[^\n]*)"),
    ("stomp", "", r"^ERROR\n(?:[\w-]+:[^\n]*\n)*?message:()([^\n]*)"),

    ("ms-wbt-server", "Remote Desktop", r"(?s-u)^\x03\x00\x00.[\x06\x0e]\xd0"),
    ("microsoft-ds", "SMB (v1 enabled)", r"(?s-u)^\x00...\xffSMB"),
    ("microsoft-ds", "SMB 2+", r"(?s-u)^\x00...\xfeSMB"),
    ("netbios-ssn", "NetBIOS session service", r"(?-u)^(?:\x82\x00\x00\x00|\x83\x00\x00\x01[\x80-\x8f])$"),
    ("msrpc", "Microsoft Windows RPC", r"(?-u)^\x05\x00[\x0c\x0d]\x03\x10\x00\x00\x00"),
    ("http-rpc-epmap", "Microsoft Windows RPC over HTTP", r"^ncacn_http/([\d.]+)"),
    ("ldap", "", r"(?s-u)^\x30.{1,5}\x02\x01\x01[\x64\x65]"),
    ("kerberos", "", r"(?s-u)^(?:\x00\x00..)?\x7e.{1,3}\x30.{1,3}\xa0\x03\x02\x01\x05\xa1\x03\x02\x01\x1e"),
    ("rpcbind", "", r"(?s-u)^\x80\x00\x00.pncr\x00\x00\x00\x01"),
    ("vnc", "Apple Remote Desktop", r"^RFB (003\.889)"),
    ("vnc", "", r"^RFB (\d+\.\d+)"),
    ("x11", "X11", r"(?s-u)^[\x00\x01\x02].\x0b\x00\x00\x00"),
    ("telnet", "", r"(?-u)^\xff[\xfb-\xfe]"),
    ("gdbserver", "GDB server", r"^\+?\$[^#]*PacketSize=[0-9a-f]+"),
    ("adb", "Android Debug Bridge", r"(?s-u)^(?:CNXN.{16}\xbc\xb1\xa7\xb1|AUTH.{16}\xbe\xaa\xab\xb7|STLS.{16}\xac\xab\xb3\xac)"),
    ("shell", "Command shell", r"^(?:\x1b\][^\x07]*\x07|\x1b\[[\d;?]*[a-zA-Z])*()([\w.-]+@[\w.-]+:[^\r\n]*[#$] ?)$"),
    ("shell", "Command shell", r"^(?:ba|da|k|z)?sh: (?:cannot set terminal process group|no job control in this shell)"),
    ("shell", "Command shell", r"^(?:\x1b\[[\d;?]*[a-zA-Z])*(?:\[[\w.-]+@[\w.-]+ [^\]\r\n]*\]|(?:ba|da|k|z)?sh-[\d.]+)[#$] $"),
    // What `sh -i` says, but a program with commands of its own could say it too.
    ("shell", "", r"^(?:\x1b\[[\d;?]*[a-zA-Z])*()([#$]) $"),
    ("shell", "Windows command shell", r"^Microsoft Windows \[Version ([\d.]+)\][\s\S]*[A-Z]:\\[^\r\n]*>$"),

    ("domain", "", r"(?s-u)^\x00.\x13\x37[\x80-\x87]"),
    ("rtsp", "", r"^RTSP/1\.0 \d{3}"),
    ("sip", "", r"^SIP/2\.0 \d{3}"),
    ("irc", "", r"(?i)^(?::\S+ (?:NOTICE|451|439|020)|NOTICE) "),
    ("irc", "", r"^ERROR :()([^\r\n]*)"),
    ("rsync", "", r"^@RSYNCD: ([\d.]+)"),
    ("svnserve", "Subversion", r"^\( success \( \d+ \d+ \("),
    ("git", "Git daemon", r"^[0-9a-f]{4}ERR ()([^\n]*)"),
    ("epmd", "Erlang port mapper", r"(?s-u)^\x00\x00\x11\x11"),
    ("minecraft", "Minecraft", r#"(?s-u)^[\x00-\xff]{2,8}\{.*"version":\{[^}]*"name":"([^"]+)""#),
    ("ajp13", "Apache JServ", r"(?-u)^AB\x00\x01\x09"),
    ("java-rmi", "Java RMI", r"(?s-u)^\x4e\x00[\x01-\xff][\w.:-]+\x00\x00"),
    ("jdwp", "Java debug port", r"^JDWP-Handshake"),
    ("drb", "Ruby DRb", r"(?s-u)^\x00\x00\x00\x03\x04\x08F.*DRb::"),
    ("weblogic-t3", "Oracle WebLogic Server", r"^HELO:([\d.]+)\.(?:true|false)"),
    ("socks5", "", r"(?-u)^\x05[\x00\xff]$"),
    ("finger", "", r"(?i)^(?:Login\s+Name\s|No one logged on|finger: |[^\r\n]*\r?\n?Login:? +Name )"),
    ("finger", "", r"(?i)^(?:Login|User): \S+\s+(?:Name|Real name):"),
    ("gopher", "", r"^[0-9ghiIT+][^\t\r\n]*\t[^\t\r\n]*\t[^\t\r\n]*\t\d+"),
    ("ident", "", r"^\d+ ?, ?\d+ ?: ?(?:ERROR|USERID)"),
    ("printer", "", r"(?i)^(?:no entries\s|printer: |[^\r\n]*(?:unknown printer|is ready and printing)|(?:[\w./-]+: )?[\w./-]*lpd(?: \[[^\]\r\n]*\])?: )"),
    ("afp", "Netatalk", r"(?s-u)^\x01\x03\x00\x01.{12}.*Netatalk ?([\d.]+)"),
    ("afp", "Apple Filing Protocol", r"(?-u)^\x01\x03\x00\x01\x00\x00\x00\x00"),
    ("pptp", "", r"(?-u)^\x00\x9c\x00\x01\x1a\x2b\x3c\x4d\x00\x02"),
    ("zabbix-agent", "Zabbix agent", r"(?s-u)^ZBXD\x01.{8}(\d[\d.]*)"),
    ("varnish-cli", "Varnish CLI", r"^(?:107 \d+ +\n[a-z]{32}\n|200 \d+ +\n-+\nVarnish Cache CLI)"),
    ("asterisk-ami", "Asterisk Call Manager", r"^Asterisk Call Manager/([\d.]+)"),
    ("clamav", "ClamAV", r"^(?:UNKNOWN COMMAND[\n\x00]$|ClamAV ([\d.]+))"),
    ("jetdirect", "", r"^@PJL"),
    ("telnet", "MikroTik RouterOS telnetd", r"^MikroTik v([\d.]+)[\s\S]*Login: ?$"),
    // Many programs ask for a password, so without option negotiation only the words of a login count.
    ("telnet", "", r"(?i)(?:^|[\r\n ])login: ?$"),
    ("telnet", "", r"^\s*User Access Verification\s+(?:Username|Password): ?$"),
];

static SIGS: LazyLock<Vec<(&str, &str, Regex)>> =
    LazyLock::new(|| TABLE.iter().filter_map(|(n, p, r)| Some((*n, *p, Regex::new(r).ok()?))).collect());

/// Does any signature know this reply?
pub fn known(data: &[u8]) -> bool { !data.is_empty() && SIGS.iter().any(|(_, _, re)| re.is_match(data)) }

/// Name the service after what it said.
pub fn apply(svc: &mut Service, data: &[u8]) -> bool {
    if data.is_empty() { return false; }
    let Some((name, product, c)) = SIGS.iter().find_map(|(n, p, re)| Some((n, p, re.captures(data)?))) else { return false };
    let g = |i: usize| c.get(i).map(|m| short(&String::from_utf8_lossy(m.as_bytes()), 80)).unwrap_or_default();
    (svc.name, svc.product, svc.version, svc.info) = ((*name).into(), (*product).into(), g(1), g(2));
    super::read::refine(svc, data);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pattern_compiles() {
        assert_eq!(SIGS.len(), TABLE.len());
        assert!(TABLE.len() >= 100, "{}", TABLE.len());
    }

    /// service, product, version
    fn id(b: &[u8]) -> (String, String, String) {
        let mut s = Service::default();
        apply(&mut s, b);
        (s.name, s.product, s.version)
    }

    #[test]
    fn realistic_banners() {
        let cases: &[(&[u8], &str, &str, &str)] = &[
            (b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n", "ssh", "OpenSSH", "9.6p1"),
            (b"Authorized use only\r\nSSH-2.0-OpenSSH_7.4\r\n", "ssh", "OpenSSH", "7.4"),
            (b"SSH-2.0-OpenSSH_for_Windows_8.1\r\n", "ssh", "OpenSSH for Windows", "8.1"),
            (b"SSH-2.0-dropbear_2019.78\r\n", "ssh", "Dropbear", "2019.78"),
            (b"SSH-2.0-libssh_0.8.1\r\n", "ssh", "libssh", "0.8.1"),
            (b"SSH-2.0-Erlang/5.2.9\r\n", "ssh", "Erlang/OTP SSH", "5.2.9"),
            (b"SSH-1.99-Cisco-1.25\n", "ssh", "Cisco SSH", "1.25"),
            (b"SSH-2.0-APACHE-SSHD-2.8.0\r\n", "ssh", "Apache MINA SSHD", "2.8.0"),
            (b"SSH-2.0-8.35 FlowSsh: Bitvise SSH Server (WinSSHD) 8.35\r\n", "ssh", "Bitvise SSH Server", "8.35"),
            (b"SSH-2.0-ROSSSH\r\n", "ssh", "MikroTik RouterOS sshd", ""),
            (b"SSH-2.0-Go\r\n", "ssh", "", ""),
            (b"220 (vsFTPd 2.3.4)\r\n", "ftp", "vsftpd", "2.3.4"),
            (b"220-Welcome to the lab\r\n220 ProFTPD 1.3.5 Server (Debian) [::ffff:10.0.0.1]\r\n", "ftp", "ProFTPD", "1.3.5"),
            (b"220 ProFTPD Server (ProFTPD Default Installation) [10.0.0.1]\r\n", "ftp", "ProFTPD", ""),
            (b"220---------- Welcome to Pure-FTPd [privsep] [TLS] ----------\r\n", "ftp", "Pure-FTPd", ""),
            (b"220-FileZilla Server 0.9.60 beta\r\n220-written by Tim Kosse\r\n", "ftp", "FileZilla Server", "0.9.60"),
            (b"220 Microsoft FTP Service\r\n", "ftp", "Microsoft ftpd", ""),
            (b"220 Wing FTP Server 6.3.8 ready...\r\n", "ftp", "Wing FTP Server", "6.3.8"),
            (b"220 Serv-U FTP Server v6.4 for WinSock ready...\r\n", "ftp", "Serv-U", "6.4"),
            (b"220 pyftpdlib 1.5.4 ready.\r\n", "ftp", "pyftpdlib", "1.5.4"),
            (b"220 FreeFloat Ftp Server (Version 1.00).\r\n", "ftp", "FreeFloat FTP Server", "1.00"),
            (b"220 JD FTP Server Ready\r\n", "ftp", "HP JetDirect ftpd", ""),
            (b"220 mx.corp.test ESMTP Postfix (Ubuntu)\r\n", "smtp", "Postfix", ""),
            (b"220 mail ESMTP Exim 4.89 Mon, 01 Jan 2024 00:00:00 +0000\r\n", "smtp", "Exim", "4.89"),
            (b"220 box ESMTP Sendmail 8.14.4/8.14.4; Mon, 1 Jan 2024\r\n", "smtp", "Sendmail", "8.14.4"),
            (b"220 EX01 Microsoft ESMTP MAIL Service, Version: 10.0.14393.0 ready at  Mon\r\n", "smtp", "Microsoft ESMTP", "10.0.14393.0"),
            (b"220 obsd ESMTP OpenSMTPD\r\n", "smtp", "OpenSMTPD", ""),
            (b"220 mailhog.example ESMTP MailHog\r\n", "smtp", "MailHog", ""),
            (b"220 mx.corp.test ESMTP ready\r\n", "smtp", "", ""),
            (b"+OK Dovecot (Ubuntu) ready.\r\n", "pop3", "Dovecot", ""),
            (b"-ERR [SYS/TEMP] too many connections\r\n", "pop3", "", ""),
            (b"+OK The Microsoft Exchange POP3 service is ready.\r\n", "pop3", "Microsoft Exchange", ""),
            (b"* OK [CAPABILITY IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+ STARTTLS] Dovecot (Debian) ready.\r\n", "imap", "Dovecot", ""),
            (b"* OK mail Cyrus IMAP v2.3.7-Invoca-RPM-2.3.7-7.el5_6.4 server ready\r\n", "imap", "Cyrus", "2.3.7"),
            (b"200 news.corp.test InterNetNews NNRP server INN 2.5.4 ready (transit mode)\r\n", "nntp", "INN", "2.5.4"),
            (b"J\0\0\0\x0a5.5.5-10.11.6-MariaDB-0+deb12u1\0abc", "mysql", "MariaDB", "10.11.6"),
            (b"J\0\0\0\x0a8.0.36-0ubuntu0.22.04.1\0abc", "mysql", "MySQL", "8.0.36-0ubuntu0.22.04.1"),
            (b"E\0\0\0\xffj\x04Host '10.0.0.1' is not allowed to connect to this MySQL server", "mysql", "MySQL", ""),
            (b"\x05\0\0\0\x0b\x08\x05\x1a\0", "mysqlx", "MySQL X protocol", ""),
            (b"N", "postgresql", "PostgreSQL", ""),
            (b"-NOAUTH Authentication required.\r\n", "redis", "Redis", ""),
            (b"-ERR unknown command 'HELP'\r\n", "redis", "Redis", ""),
            (b"-ERR unknown command `HELP`, with args beginning with: \r\n", "redis", "Redis", ""),
            (b"-ERR unknown command\r\n", "pop3", "", ""),
            (b"-ERR operation not permitted\r\n", "redis", "Redis", ""),
            (b"VERSION 1.4.31\r\n", "memcached", "Memcached", "1.4.31"),
            (b"Zookeeper version: 3.4.13-2d71af4dbe22557fda74f9a9b4309b15a7487f03, built on 06/29/2018 04:05 GMT\nLatency", "zookeeper", "ZooKeeper", "3.4.13"),
            (b"This is not an HTTP port", "elasticsearch-transport", "Elasticsearch", ""),
            (b"\x84\0\0\0\x06\0\0\0\x4c\0\x03\0\x11PROTOCOL_VERSIONS\0\x01\0\x044/v4\0\x0bCOMPRESSION\0\x01\0\x03lz4\0\x0bCQL_VERSION\0\x01\0\x053.4.4", "cassandra", "Apache Cassandra", "3.4.4"),
            (b"\x01\0\0\0\0\x01\xff\0\x0a\0\x0a\0\x09\0\0\x01\xda\x07productS\0\0\0\x08RabbitMQ\x07versionS\0\0\0\x053.8.9\0", "amqp", "RabbitMQ", "3.8.9"),
            (b"AMQP\0\x01\0\0", "amqp", "", ""),
            (b"\x20\x02\0\x05", "mqtt", "", ""),
            (b"\0\0\0\x10pncr\0\0\0\0\0\x01\0\x12\0\0\0\x03", "kafka", "Apache Kafka", ""),
            (b"INFO {\"server_id\":\"NCX\",\"version\":\"2.9.1\",\"go\":\"go1.19\",\"auth_required\":true}\r\n", "nats", "NATS", "2.9.1"),
            (b"\0\0\x01\x3c\x01ActiveMQ\0\0\0\x0c\x01\0\0\x01\x2a\0\0\0\x0c\0\x0fProviderVersion\x09\0\x065.15.3", "activemq", "Apache ActiveMQ", "5.15.3"),
            (b"\x03\0\0\x13\x0e\xd0\0\0\x12\x34\0\x02\x1f\x08\0\x02\0\0\0", "ms-wbt-server", "Remote Desktop", ""),
            (b"\0\0\0\x47\xfeSMB@\0", "microsoft-ds", "SMB 2+", ""),
            (b"\0\0\0\x47\xffSMBr", "microsoft-ds", "SMB (v1 enabled)", ""),
            (b"\x82\0\0\0", "netbios-ssn", "NetBIOS session service", ""),
            (b"\x05\0\x0c\x03\x10\0\0\0\x44\0\0\0\x01\0\0\0", "msrpc", "Microsoft Windows RPC", ""),
            (b"ncacn_http/1.0", "http-rpc-epmap", "Microsoft Windows RPC over HTTP", "1.0"),
            (b"RFB 003.008\n", "vnc", "", "3.8"),
            (b"\0\x16\x0b\0\0\0\x06\0No protocol specified\n", "x11", "X11", ""),
            (b"\xff\xfd\x18\xff\xfd\x20", "telnet", "", ""),
            (b"MikroTik v6.42 (stable)\r\nLogin: ", "telnet", "MikroTik RouterOS telnetd", "6.42"),
            (b"\r\nUser Access Verification\r\n\r\nUsername: ", "telnet", "", ""),
            (b"root@metasploitable:/# ", "shell", "Command shell", ""),
            (b"bash: cannot set terminal process group (812): Inappropriate ioctl for device\r\nbash: no job control in this shell\r\n[root@box /]# ", "shell", "Command shell", ""),
            (b"[root@box ~]# ", "shell", "Command shell", ""),
            (b"sh-4.2$ ", "shell", "Command shell", ""),
            (b"# ", "shell", "", ""),
            (b"+$PacketSize=47ff;QPassSignals+;multiprocess+#c6", "gdbserver", "GDB server", ""),
            (b"Microsoft Windows [Version 6.1.7601]\r\nCopyright (c) 2009 Microsoft Corporation.\r\n\r\nC:\\Windows\\system32>", "shell", "Windows command shell", "6.1.7601"),
            (b"RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: GStreamer RTSP server\r\n\r\n", "rtsp", "GStreamer RTSP server", ""),
            (b"SIP/2.0 200 OK\r\nVia: x\r\nServer: Asterisk PBX 16.2.1~dfsg-1\r\n\r\n", "sip", "Asterisk PBX", "16.2.1~dfsg-1"),
            (b":irc.lab NOTICE AUTH :*** Looking up your hostname...\r\n", "irc", "", ""),
            (b"NOTICE AUTH :*** Checking Ident\r\n", "irc", "", ""),
            (b"@RSYNCD: 31.0\n", "rsync", "", "31.0"),
            (b"( success ( 2 2 ( ) ( edit-pipeline svndiff1 absent-entries ) ) ) ", "svnserve", "Subversion", ""),
            (b"0038ERR access denied or repository not exported: /pincer", "git", "Git daemon", ""),
            (b"\0\0\x11\x11name rabbit at port 25672\n", "epmd", "Erlang port mapper", ""),
            (b"\xc8\x01\0\xc5\x01{\"description\":{\"text\":\"A Minecraft Server\"},\"players\":{\"max\":20,\"online\":0},\"version\":{\"name\":\"1.16.5\",\"protocol\":754}}", "minecraft", "Minecraft", "1.16.5"),
            (b"AB\0\x01\x09", "ajp13", "Apache JServ", ""),
            (b"\x4e\0\x0910.0.0.99\0\0\xc3\x50", "java-rmi", "Java RMI", ""),
            (b"JDWP-Handshake", "jdwp", "Java debug port", ""),
            (b"\0\0\0\x03\x04\x08F\0\0\x03\xe2\x04\x08o:\x16DRb::DRbConnError\x07", "drb", "Ruby DRb", ""),
            (b"HELO:12.2.1.3.0.false\nAS:2048\nHL:19\n\n", "weblogic-t3", "Oracle WebLogic Server", "12.2.1.3.0"),
            (b"\x05\0", "socks5", "", ""),
            (b"Login     Name       Tty      Idle  Login Time   Office     Office Phone\r\nroot      root       tty1\r\n", "finger", "", ""),
            (b"No one logged on.\r\n", "finger", "", ""),
            (b"iWelcome\tfake\t(NULL)\t0\r\n1Files\t/files\tgopher.lab\t70\r\n.\r\n", "gopher", "", ""),
            (b"1 , 1 : ERROR : INVALID-PORT\r\n", "ident", "", ""),
            (b"no entries\n", "printer", "", ""),
            (b"\x01\x03\0\x01\0\0\0\0\0\0\x01\xb8\0\0\0\0\0\x18\0\x28\0\x40\0\x72\x9f\xfb\x04box\0\x0eNetatalk3.1.10", "afp", "Netatalk", "3.1.10"),
            (b"ZBXD\x01\x05\0\0\0\0\0\0\x006.0.4", "zabbix-agent", "Zabbix agent", "6.0.4"),
            (b"107 59      \nixslvvxrgkjptxmcgnnsdxsvdmvfympg\n\nAuthentication required.\n\n", "varnish-cli", "Varnish CLI", ""),
            (b"Asterisk Call Manager/2.10.4\r\n", "asterisk-ami", "Asterisk Call Manager", "2.10.4"),
            (b"500 OOPS: vsftpd: refusing to run with writable root inside chroot()\r\n", "ftp", "vsftpd", ""),
            (b"E\0\0\x01\xffj\x04Host '10.0.0.1' is not allowed to connect to this MariaDB server", "mysql", "MariaDB", ""),
            (b"E\0\0\0\x2cSFATAL\0VFATAL\0C0A000\0Munsupported protocol\0\0", "postgresql", "PostgreSQL", ""),
            (b"\x84\0\0\0\0\0\0\0\x4d\0\0\0\x0a\0\x47Invalid or unsupported protocol version (66); the lowest supported version is 3", "cassandra", "Apache Cassandra", ""),
            (b"srvr is not executed because it is not in the whitelist.\n", "zookeeper", "ZooKeeper", ""),
            (b"\x01\0\0\0\0\x01\x3f\0\x0a\0\x0a\0\x09\0\0\x01\x1a\x07productS\0\0\0\x04Qpid", "amqp", "", ""),
            (b"\0\0\0\xf0\x01ActiveMQ\0\0\0\x0c\x01\0\0\0\xde\0\0\0\x09", "activemq", "Apache ActiveMQ", ""),
            (b"ERROR :Closing Link: [10.0.0.1] (Throttled)\r\n", "irc", "", ""),
            (b"Login: root           \t\t\tName: root\r\nDirectory: /root\r\n", "finger", "", ""),
            (b"SSH-2.0-paramiko_2.7.1\r\n", "ssh", "paramiko", "2.7.1"),
            (b"SSH-2.0-mod_sftp/0.9.9\r\n", "ssh", "ProFTPD mod_sftp", "0.9.9"),
            (b"Exceeded MaxStartups\r\n", "ssh", "OpenSSH", ""),
            (b"Not allowed at this time\r\n", "ssh", "OpenSSH", ""),
            (b"220 lab FTP server (Version wu-2.6.0(1) Mon Feb 28 10:30:36 EST 2000) ready.\r\n", "ftp", "WU-FTPD", "2.6.0"),
            (b"220-Welcome to the lab\r\n220 CrushFTP Server Ready!\r\n", "ftp", "CrushFTP", ""),
            (b"220 lab FTP server ready.\r\n", "ftp", "", ""),
            (b"220 mx.corp.test ESMTP Haraka/2.8.24 ready\r\n", "smtp", "Haraka", "2.8.24"),
            (b"220 mx.corp.test ESMTP Haraka 2.7.2 ready\r\n", "smtp", "Haraka", "2.7.2"),
            (b"220 mx.corp.test ESMTP MDaemon 13.0.5; Mon, 01 Jan 2024 00:00:00 +0000\r\n", "smtp", "MDaemon", "13.0.5"),
            (b"220 ubuntu ESMTP Exim 4.90_1 Ubuntu Mon, 01 Jan 2024 00:00:00 +0000\r\n", "smtp", "Exim", "4.90_1"),
            (b"+OK mail Cyrus POP3 v2.3.7-Invoca-RPM-2.3.7-7.el5_6.4 server ready <1.2@mail>\r\n", "pop3", "Cyrus", "2.3.7"),
            (b"-ERR Invalid command name 'GET'\r\n", "weblogic-nodemgr", "WebLogic Node Manager", ""),
            (b"* OK [CAPABILITY IMAP4rev1 UIDPLUS] Courier-IMAP ready. Copyright 1998-2011 Double Precision, Inc.\r\n", "imap", "Courier", ""),
            (b"* OK The Microsoft Exchange IMAP4 service is ready.\r\n", "imap", "Microsoft Exchange", ""),
            (b"* OK IMAP4rev1 Service Ready\r\n", "imap", "", ""),
            (b"200 NNTP Service 6.0.3790.3959 Version: 6.0.3790.3959 Posting Allowed \r\n", "nntp", "Microsoft NNTP", "6.0.3790.3959"),
            (b"200 news.corp.test NNTP service ready, posting permitted\r\n", "nntp", "", ""),
            (b"V\0\0\0\xffi\x04Host 'lab' is blocked because of many connection errors; unblock with 'mysqladmin flush-hosts'", "mysql", "MySQL/MariaDB", ""),
            (b"\x04\x01\0\x25\0\0\x01\0\0\0\x15\0\x06\x01\0\x1b\0\x01\x02\0\x1c\0\x01\x03\0\x1d\0\0\xff\x0f\0\x07\xd0\0\x05\x02\0", "ms-sql", "Microsoft SQL Server", "15.00.2000"),
            (b"\0\x59\0\0\x04\0\0\0\"\0\0M(DESCRIPTION=(TMP=)(VSNNUM=186647552)(ERR=1189)", "oracle", "Oracle TNS listener", "11.2.0.4.0"),
            (b"\0\x3a\0\0\x05\0\0\0\0\x30(DESCRIPTION=(ADDRESS=(PROTOCOL=tcp)(HOST=db)(PORT=1521)))", "oracle", "Oracle TNS listener", ""),
            (b"\x80\0\0\0\x01\0\0\0\x37\x13\0\0\x01\0\0\0\x08\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\x01\0\0\0\x5c\0\0\0\x08ismaster\0\x01\x10maxWireVersion\0\x09\0\0\0\0", "mongodb", "MongoDB", "4.4"),
            (b"\0\0\x04\x04", "neo4j", "Neo4j Bolt", ""),
            (b"ERROR\nmessage:Unknown command\ncontent-type:text/plain\nversion:1.0,1.1,1.2\n\n\0", "stomp", "", ""),
            (b"ERROR\ncontent-type:text/plain\nmessage:Unknown STOMP action: GET\n\n\0\n", "stomp", "Apache ActiveMQ", ""),
            (b"\x30\x0c\x02\x01\x01\x65\x07\x0a\x01\x01\x04\0\x04\0", "ldap", "", ""),
            (b"\0\0\0\x1a\x7e\x18\x30\x16\xa0\x03\x02\x01\x05\xa1\x03\x02\x01\x1e\xa6\x03\x02\x01\x44\xa9\x05\x1b\x03LAB", "kerberos", "", ""),
            (b"\x80\0\0\x18pncr\0\0\0\x01\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", "rpcbind", "Sun RPC", ""),
            (b"RFB 003.889\n", "vnc", "Apple Remote Desktop", "3.889"),
            (b"CNXN\x01\0\0\x01\0\0\x10\0\x0e\0\0\0\x32\x05\0\0\xbc\xb1\xa7\xb1device::ro.x=1", "adb", "Android Debug Bridge", ""),
            (b"\0\x1e\x13\x37\x81\x05\0\x01\0\0\0\0\0\0", "domain", "", ""),
            (b"RTSP/1.0 200 OK\r\nCSeq: 1\r\n\r\n", "rtsp", "", ""),
            (b"SIP/2.0 404 Not Found\r\nCSeq: 1 OPTIONS\r\n\r\n", "sip", "", ""),
            (b"\x01\x03\0\x01\0\0\0\0\0\0\x01\xb8\0\0\0\0\0\x18\0\x28\0\x40\0\x72\x9f\xfb\x04iMac", "afp", "Apple Filing Protocol", ""),
            (b"\0\x9c\0\x01\x1a\x2b\x3c\x4d\0\x02\0\0\x01\0\x01\0", "pptp", "", ""),
            (b"UNKNOWN COMMAND\n", "clamav", "ClamAV", ""),
            (b"ClamAV 0.103.2/26191/Sat Jun  5 11:07:54 2021\n", "clamav", "ClamAV", "0.103.2"),
            (b"@PJL INFO ID\r\n\"HP LaserJet 4\"\r\n", "jetdirect", "", ""),
            (b"lab: lpd: Your host does not have line printer access\n", "printer", "", ""),
            (b"box login: ", "telnet", "", ""),
        ];
        // Every row is there for a reason: something real has to match it, or a more precise one, first.
        for (i, (name, product, re)) in SIGS.iter().enumerate() {
            if !cases.iter().any(|(b, ..)| SIGS.iter().position(|(_, _, r)| r.is_match(b)) == Some(i)) { panic!("no banner for {name} {product} {re}"); }
        }
        for (banner, name, product, version) in cases {
            let got = id(banner);
            assert_eq!((got.0.as_str(), got.1.as_str(), got.2.as_str()), (*name, *product, *version), "{}", String::from_utf8_lossy(banner));
        }
    }

    #[test]
    fn unknown_text_stays_unknown() {
        for b in [&b""[..], b"hello\r\n", b"OK\n", b"\x01\x02\x03", b"220 ready\r\n", b"ERROR: bad input\r\n", b"-1\r\n", b"451 4.7.1 Try again later\r\n", b"## Welcome ##\r\n", b"cost: 5$ \r\n",
            // Programs that ask for something are no telnet, a queue is no printer, and a header needs the right check value.
            b"Welcome to my vault!\nEnter the password: ", b"Username: ", b"1. Add\n2. Delete\n$ ", b"Job queue: 5 waiting\n", b"no entries", b"CNXN\x01\0\0\x01\0\0\x10\0\x0e\0\0\0\x32\x05\0\0\x01\x02\x03\x04device::", b"UNKNOWN COMMAND: GET\n", b"ERROR\r\nERROR\r\n"] { assert_eq!(id(b).0, "", "{b:?}"); }
    }

    #[test]
    fn random_bytes_do_no_harm() {
        for _ in 0..20_000 {
            let mut b: Vec<u8> = std::iter::repeat_with(|| fastrand::u8(..)).take(fastrand::usize(0..90)).collect();
            // Start like something with a parser behind it.
            let heads: &[&[u8]] = &[b"", b"\x30\x84\0\0\0\x20\x02\x01\x01\x64", b"\x04\x01\0\x2f\0\0\0\0\0\0", b"\0\x40\0\0\x04\0\0\0", b"\0\0\x11\x11name ", b"\x7e\x40\x30\x3e\xa0\x03\x02\x01\x05\xa1\x03\x02\x01\x1e", b"\0\x40\x13\x37\x84", b"\x80\0\0\x18pncr\0\0\0\x01"];
            b.splice(0..0, heads[fastrand::usize(..heads.len())].iter().copied());
            id(&b);
        }
    }
}

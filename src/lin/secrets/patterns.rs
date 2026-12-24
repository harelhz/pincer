//! What a password looks like in a config file, a script, program source or a history.
use regex::Regex;
use std::sync::LazyLock;

pub struct Hit {
    pub key: String,
    pub value: String,
    /// Where to go on searching.
    pub end: usize,
}

/// What the text is. It decides whether a bare word or a `$word` can be a password.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Text { Config, Shell, Code }

impl Text {
    /// Goes by the ending of the name, or by the first line of a script without one.
    pub fn of(name: &str, text: &str) -> Self {
        if let Some(l) = text.strip_prefix("#!").and_then(|t| t.lines().next()) { return if ["python", "perl", "ruby", "php", "node", "lua"].iter().any(|i| l.contains(i)) { Self::Code } else { Self::Shell }; }
        match name.rsplit_once('.').map_or("", |x| x.1) {
            "py" | "php" | "inc" | "js" | "ts" | "rb" | "pl" | "java" | "cs" | "go" | "jsp" | "asp" | "aspx" => Self::Code,
            "sh" | "bash" | "yml" | "yaml" => Self::Shell,
            _ if name.ends_with("_history") || matches!(name, "Dockerfile" | "Jenkinsfile") => Self::Shell,
            _ => Self::Config,
        }
    }
}

/// Cheap test first: everything below is ten times slower.
static HINT: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)pass|pwd|pw\b|\bldap|\bredis-cli\b|\bopenssl\b|zip\s|\b7z|\bmongo|\bauth\s*=|@(?:tcp|unix)\(|\bgetConnection\b|\bidentified\b|secret|_?key|token|psk|rootpw|community|://[^/\s]*@|\s-U|\bcurl\b|\bmysql|\bPDO\b|\|\s*sudo\b|\$(?:1|2[abxy]|5|6|y|apr1|P|H)\$|AKIA|gh[pousr]_|glpat-|xox[baprs]-|sk_live_|AIza"));
pub fn hint(text: &str) -> bool { HINT.is_match(text) }

fn re(p: &str) -> Regex { Regex::new(p).unwrap() }

/// No secret is longer. Counting in the patterns themselves would make them slow and huge.
const LONGEST: usize = 256;

/// Tokens with a form of their own.
static TOKEN: LazyLock<Regex> = LazyLock::new(|| re(
    r"\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,}|glpat-[A-Za-z0-9_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[0-9a-zA-Z]{20,}|AIza[A-Za-z0-9_-]{35})\b"));

/// Hashes of crypt(3), PHP and Apache.
static HASH: LazyLock<Regex> = LazyLock::new(|| re(r"\$(?:1|2[abxy]|5|6|y|7|apr1|P|H|argon2id?)\$[./A-Za-z0-9=,$+]{20,}"));

/// Assignments. Each captures the key and then the value, quoted (taken whole) or bare (up to a blank).
static ASSIGN: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    // "psk" and "pass" only as whole words, or deepskyblue and passive are found as well.
    let key = r"(?:[\w.-]*(?:passw(?:or)?d|passwort|passphrase|pwd|secret|api_?key|token|private_?key|bindpw)[\w-]*|[\w.-]*pw|(?:[\w.-]*[_.-])?psk|(?:[\w.-]*[_.-]|db|user|root|admin|sql|my)?pass(?:[_-]?\d+)?)";
    let value = r#"(?:"([^"\n]{4,})"|'([^'\n]{4,})'|([^\s"'<>,;]{4,}))"#;
    [
        // password = x, 'password' => 'x', $c['db_password'] == "x", password: str = "x"
        format!(r#"(?i)\b({key})\b["']?\]?\s*(?::\s*[a-z]\w*(?:\[\w+\])?\s*=|=>|:=|={{1,3}}|:)\s*{value}"#),
        // define('DB_PASSWORD', 'x')
        format!(r#"(?i)\bdefine\s*\(\s*["']({key})["']\s*,\s*{value}"#),
        // <password>x</password>
        format!(r#"(?i)<({key})(?:\s[^<>]*)?>()()([^<>\n]{{4,}})</"#),
        // <property name="password" value="x"/> and <entry key="password">x</entry>
        format!(r#"(?i)\b(?:name|key)\s*=\s*["']({key})["']\s+value\s*=\s*{value}"#),
        format!(r#"(?i)\b(?:name|key)\s*=\s*["']({key})["']\s*>()()([^<>\n]{{4,}})<"#),
    ].iter().map(|p| re(p)).collect()
});

/// The first is only believed when the value has a digit, the second when it has letters as well.
const PROSE: &str = "password in words";
const TWO_WORDS: &str = "password ";
/// Credentials in URLs, on command lines, in calls, in SQL and in "keyword value" config files:
/// the user name where there is one, then the password.
static LOOSE: LazyLock<Vec<(&str, Regex)>> = LazyLock::new(|| {
    // An option of a program, up to the end of the command.
    let option = |program: &str, flag: &str| format!(r#"\b(?:{program})\b()[^|;\n]*?\s{flag}["']?([^\s"'$-][^\s"'$]{{2,}})"#);
    let arg = r#"(?:"[^"\n]*"|'[^'\n]*'|[$\w.>\[\]-]+)"#;
    [
        ("login", r#"\b[a-z][a-z0-9+.-]*://([^\s:/@"']*):([^\s/@"'$<{]{3,})@"#.to_string()),
        ("sshpass", r#"\bsshpass\s+()-p\s*["']?([^\s"'$]{3,})"#.into()),
        ("mysql -p", r#"\b(?:mysql|mariadb)(?:dump|admin|-dump|-admin|import)?\b()[^|;\n]*?\s-p["']?([^\s"'$]{3,})"#.into()),
        ("login", r#"\bcurl\b[^|;\n]*?\s(?:-u|--user)[\s=]*["']?([^\s"':]+):([^\s"'$]{3,})"#.into()),
        ("login", r#"\s(?:-U|--user)[\s=]*["']?([^\s"'%]+)%([^\s"'$]{3,})"#.into()),
        ("login", r#"\becho\s+(?:-\w+\s+)?["']?([^\s"':|]+):([^\s"'$]{3,})["']?\s*\|[^\n]*\bchpasswd\b"#.into()),
        ("ldap password", option("ldap(?:search|modify|add|delete|whoami|passwd)", r"-w\s*")),
        ("redis password", option("redis-cli", r"-a\s*")),
        ("mongo password", option(r"mongo(?:sh|dump|restore|export|import)?", r"-p\s*")),
        ("archive password", option("zip|unzip", r"-P\s*")),
        ("archive password", option("7z[arz]?", "-p")),
        ("openssl password", option("openssl", r"(?:-k\s+|-pass(?:in|out|word)?\s+pass:)")),
        ("login", r#"(?i)\bauth\s*=\s*\(\s*["']([^"'\n]+)["']\s*,\s*["']([^"'\n]{4,})["']\s*\)"#.into()),
        // Data source names of Go, and of .NET and ODBC.
        ("login", r#"["'`]([\w.-]+):([^\s@"'`/:]{3,})@(?:tcp|unix)\("#.into()),
        ("password", r#"(?i)\b(?:server|data source|host|address|user id|uid|user|database|initial catalog)\s*=[^"'\n]*;\s*(?:password|pwd)()\s*=\s*([^;"'\s]{4,})"#.into()),
        ("password", format!(r#"\bgetConnection\s*\([^,\n]+,\s*{arg}()\s*,\s*["']([^"'\n]{{4,}})["']"#)),
        ("SQL password", r#"(?i)(?:\bidentified\s+(?:with\s+\S+\s+)?by|\b(?:with|encrypted)\s+password|=\s*password\s*\()()\s*["']([^"'\n]{4,})["']"#.into()),
        ("pre-shared key", r#":\s*(?:PSK|XAUTH|EAP)()\s+["']([^"'\n]{4,})["']"#.into()),
        // ENV DB_PASSWORD x, as old Dockerfiles have it.
        ("", r#"^\s*(?:ENV|ARG)\s+(\w*(?:PASS|PASSWORD|PASSWD|SECRET|PWD))\s+["']?([^\s"'$]{4,})["']?\s*$"#.into()),
        ("password", r#"\s--?(?:password|passwd|pass)()\s+["']?([^\s"'$-][^\s"'$]{3,})"#.into()),
        ("sudo password", r#"\becho()\s+(?:-n\s+)?["']?([^\s"'$]{4,})["']?\s*\|\s*sudo\b"#.into()),
        ("password", r#"(?i)^\s*(?:requirepass|masterauth|bindpw|rootpw|r[ow]community)()\s+["']?([^\s"'$]{4,})"#.into()),
        ("password", format!(r#"(?i)\b(?:mysqli(?:_connect)?|mysql_p?connect|PDO)\s*\(\s*{arg}\s*,\s*{arg}()\s*,\s*["']([^"'\n]{{4,}})["']"#)),
        // remote_password x
        (TWO_WORDS, r#"(?i)^\s*[\w.-]*(?:password|passwd|secret)()\s+["']?([^\s"'$]{4,})["']?\s*$"#.into()),
        // "My password is X"
        (PROSE, r#"(?i)\bpass(?:word|wd|phrase)?(?:\s+(?:for|of|to)\s+\S+)?()\s+is:?\s+["']?([^\s"'$]{4,})"#.into()),
    ].into_iter().map(|(k, p)| (k, re(&p))).collect()
});

/// Values that are a word about passwords, not one.
const WORDS: &[&str] = &["password", "passwd", "passwort", "changeme", "change_me", "change-me", "example", "secret", "string", "none", "null", "nil", "true", "false", "prompt", "required", "optional", "sha256", "sha512", "bcrypt", "yescrypt", "argon2id",
    "scram-sha-256", "compat", "files", "systemd", "disabled", "enabled", "hashed", "default", "text", "varchar", "something", "undefined", "integer", "boolean", "bool", "object", "hidden", "plain", "auto", "never", "always", "pass", "needed", "user", "username",
    "empty", "invalid", "incorrect", "wrong", "missing", "unset", "type", "value", "expired", "locked", "protected", "stored", "encrypted", "keyring", "ask", "generated", "redacted", "removed", "without-password", "prohibit-password", "unchanged", "correct", "forgotten",
    "nullable", "sometimes", "confirmed", "bail",
    // An example that OpenSSL ships in openssl.cnf.
    "insta", "pass:insta"];
/// Endings of keys that hold something about a password.
const KEYS: &[&str] = &["file", "path", "dir", "min", "max", "length", "len", "age", "policy", "url", "uri", "command", "cmd", "name", "label", "algorithm", "encryption", "authentication", "confirm", "confirmation", "less", "type", "hash", "prompt", "hint", "field", "title",
    "message", "error", "placeholder", "reset", "changed", "attempts", "expires", "expiry", "digits", "store", "manager", "_id", "-id", "ref", "keyref", "mode", "format", "scheme", "provider", "strength", "regex", "pattern", "help", "text", "description", "count", "timeout", "lifetime", "enabled", "required", "ttl", "size", "limit", "interval", "seconds", "rounds", "bits", "encoder", "validator", "version", "endpoint", "scope", "class", "column", "rotation", "nopasswd", "nopass"];

/// The first believable secret in a line.
pub fn find(text: &str, kind: Text) -> Option<Hit> {
    if !hint(text) { return None; }
    let digit = |v: &str| v.bytes().any(|b| b.is_ascii_digit());
    let word = |v: &str| WORDS.contains(&v.to_lowercase().as_str());
    if let Some(m) = TOKEN.find(text).filter(|m| m.len() <= LONGEST) { return Some(Hit { key: "token".into(), value: m.as_str().into(), end: m.end() }); }
    if let Some(m) = HASH.find(text).filter(|m| m.len() <= LONGEST) { return Some(Hit { key: "password hash".into(), value: m.as_str().into(), end: m.end() }); }
    for (what, re) in LOOSE.iter() {
        for c in re.captures_iter(text) {
            let (Some(user), Some(v)) = (c.get(1), c.get(2)) else { continue };
            let s = v.as_str();
            let prose = *what == PROSE;
            if s.len() > LONGEST || s.starts_with(['%', '/']) || s.contains(['{', '<', '*', '[', ']']) || word(s) || (prose && !digit(s)) || (*what == TWO_WORDS && !(digit(s) && s.bytes().any(|b| b.is_ascii_alphabetic()) && !s.contains('('))) || s.starts_with("xxx") || (kind == Text::Code && s.contains(['$', '('])) { continue; }
            let key = format!("{what} {}", user.as_str()).trim().to_string();
            // The end of a sentence or of a command.
            return Some(Hit { key, value: s.trim_end_matches(|c| c == ';' || prose && (c == '.' || c == ',')).into(), end: v.end() });
        }
    }
    ASSIGN.iter().find_map(|re| {
        re.captures_iter(text).find_map(|c| {
            let quoted = c.get(2).or(c.get(3)).filter(|m| !m.is_empty());
            let m = quoted.or(c.get(4))?;
            let (v, key) = (m.as_str().trim(), c.get(1)?.as_str());
            if v.chars().count() < 4 || v.len() > LONGEST || word(v) || !believable(v, kind, quoted.is_some() || c.get(2).is_some_and(|m| m.is_empty()), text.get(m.end()..).unwrap_or("")) { return None; }
            let k = key.to_lowercase();
            // Parsers and web forms are full of tokens that are none.
            if k.ends_with("token") && (k.ends_with("keytoken") || v.len() < 10 || !digit(v) || !v.bytes().any(|b| b.is_ascii_alphabetic()) || v.contains(' ')) { return None; }
            (!KEYS.iter().any(|j| k.ends_with(j))).then(|| Hit { key: key.trim_start_matches('-').into(), value: v.into(), end: m.end() })
        })
    })
}

/// `rest` is what follows the value on the line.
fn believable(v: &str, kind: Text, quoted: bool, rest: &str) -> bool {
    let low = v.to_lowercase();
    let digit = v.bytes().any(|b| b.is_ascii_digit());
    let letters = v.chars().all(char::is_alphabetic);
    // In program source a bare word is a variable or a call.
    if kind == Text::Code && !quoted { return false; }
    // Placeholders and references to other places.
    if low.contains("****") || ["xxxx", "your", "!vault", "enc[", "env:", "vault:", "file:", "http://", "https://", "getenv", "process.env", "os.environ", "insert", "replace"].iter().any(|p| low.starts_with(p)) || low.ends_with("_here") || low.ends_with("-here") { return false; }
    if ["#{", "${", "{{", "<%"].iter().any(|p| v.contains(p)) { return false; }
    if v.starts_with(['%', '/', '*', '[', '\\', '`', '^', '(', '{', '<', '&', '|', '=']) { return false; }
    // $PASS, $pass, ${x} and $(cmd) are references, $uperS3cret in an ini file is not.
    if let Some(w) = v.strip_prefix('$') {
        let mixed = w.bytes().any(|b| b.is_ascii_uppercase()) && w.bytes().any(|b| b.is_ascii_lowercase());
        if kind != Text::Config || !mixed || w.starts_with(['{', '(', '_']) || w.contains(['/', ':', '[', '-']) { return false; }
    }
    // Rules for a form: 'password' => 'required|min:8'.
    if v.contains('|') && low.split(['|', ':']).next().is_some_and(|w| WORDS.contains(&w)) { return false; }
    // Labels and sentences, such as translations.
    if v.contains(' ') && (!digit || v.split(' ').count() > 4) { return false; }
    if !quoted && letters && rest.starts_with(' ') && rest.trim_start().starts_with(|c: char| c.is_alphabetic()) { return false; }
    // config.password, user.secret: a member of something.
    if !quoted && !digit && v.contains('.') && v.chars().all(|c| c.is_alphanumeric() || "._".contains(c)) && ["pass", "secret", "key", "token", "pwd"].iter().any(|k| low.contains(k)) { return false; }
    // Calls and expressions in shell and config text.
    !(!quoted && v.ends_with("()"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn found() {
        use Text::*;
        for (kind, line, want) in [
            (Config, "DB_PASSWORD=hunter2hunter2", "hunter2hunter2"), (Code, "'password' => 'S3cr3tPw!'", "S3cr3tPw!"), (Code, "define( 'DB_PASSWORD', 'W0rdPr3ssDB' );", "W0rdPr3ssDB"),
            (Code, "$dbpass='Sql2024Root';", "Sql2024Root"), (Shell, "  pass: Y4mlPassKey", "Y4mlPassKey"), (Config, "<password>Mav3nDeploy</password>", "Mav3nDeploy"), (Config, "<property name=\"password\" value=\"Spr1ngBean\"/>", "Spr1ngBean"),
            (Config, "<entry key=\"password\">Entry4Java</entry>", "Entry4Java"), (Config, "Server=db;User Id=sa;Pwd=S4Pwd2023;", "S4Pwd2023"), (Config, "DATABASE_URL=postgres://app:PgUrlPass1@localhost/db", "PgUrlPass1"),
            (Shell, "sshpass -p 'SshP4ssCli' ssh deploy@web", "SshP4ssCli"), (Shell, "mysqldump -u root -pDumpP4ss app", "DumpP4ss"), (Shell, "curl -u admin:CurlB4sic http://localhost/", "CurlB4sic"), (Shell, "smbclient //x/y -U 'bob%Smb4User'", "Smb4User"),
            (Config, "password=Password123!", "Password123!"), (Config, "password=changeme123", "changeme123"), (Config, "password=$uperS3cret", "$uperS3cret"), (Config, "password = @dmin4Ever", "@dmin4Ever"), (Config, "password = r00t!", "r00t!"),
            (Config, "password = \"Summer2024,prod;x\"", "Summer2024,prod;x"), (Code, "$password = 'a(b)c<d>e{f}';", "a(b)c<d>e{f}"), (Config, "requirepass R3disAuth1", "R3disAuth1"), (Config, " psk=\"W1fiPassphrase\"", "W1fiPassphrase"),
            (Shell, "echo 'H1stSudo' | sudo -S id", "H1stSudo"), (Config, "My password is N0tesPlain", "N0tesPlain"), (Config, "The password for bob is Welcome-1.", "Welcome-1"), (Config, "root:$6$abcdefgh$0123456789abcdefghijklmnop:19000:0", "$6$abcdefgh$0123456789abcdefghijklmnop"),
            (Code, "$c = new mysqli('localhost','admin','MyS3cretConn','site');", "MyS3cretConn"), (Code, "$pdo=new PDO('mysql:host=localhost',$user,'PdoPassw0rd');", "PdoPassw0rd"), (Code, "if ($_POST['password'] == \"L00seCompare\") {", "L00seCompare"),
            (Code, "password: str = \"Typed4Python\"", "Typed4Python"), (Shell, "mysql -u root --password Sp4cedPw -h x", "Sp4cedPw"), (Config, "key = AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"), (Code, "api_key = \"0123456789abcdef\"", "0123456789abcdef"),
            (Shell, "ldapsearch -x -D cn=admin,dc=x -w Ld4pBind77 -b dc=x", "Ld4pBind77"), (Shell, "redis-cli -h x -a R3disCli99 ping", "R3disCli99"), (Shell, "mongodump -u admin -p M0ngoShell1", "M0ngoShell1"), (Shell, "zip -P Z1pPassw0rd out.zip x", "Z1pPassw0rd"), (Shell, "7z a -p7zSecret x.7z y", "7zSecret"),
            (Shell, "openssl enc -d -in x -k 0pensslKey1", "0pensslKey1"), (Shell, "openssl enc -d -in x -pass pass:0pensslPass2", "0pensslPass2"), (Shell, "echo 'root:Chp4sswdNew' | sudo chpasswd", "Chp4sswdNew"), (Code, "r = requests.get(u, auth=('svc', 'Requ3stsAuth'))", "Requ3stsAuth"),
            (Code, "sql.Open(\"mysql\", \"root:G0langDsn@tcp(127.0.0.1:3306)/app\")", "G0langDsn"), (Code, "new SqlConnection(\"Server=x;User ID=sa;Password=CsSh4rpPw;\");", "CsSh4rpPw"), (Code, "DriverManager.getConnection(\"jdbc:mysql://x/y\", \"root\", \"JdbcC0nnPw\");", "JdbcC0nnPw"),
            (Config, "SET PASSWORD FOR 'root'@'localhost' = PASSWORD('Hist0rySet');", "Hist0rySet"), (Config, "ALTER USER postgres WITH PASSWORD 'PsqlAlt3r';", "PsqlAlt3r"), (Config, "CREATE USER a IDENTIFIED BY 'Cr34teUser';", "Cr34teUser"), (Config, "1.2.3.4 : PSK \"IpsecPsk99\"", "IpsecPsk99"),
            (Shell, "ENV MYSQL_ROOT_PASSWORD D0ckerEnv1", "D0ckerEnv1"), (Config, "remote_password M0squitto1", "M0squitto1"), (Config, "pw = FtpShort1", "FtpShort1"), (Shell, "/opt/x --token=T0kenOnTheLine", "T0kenOnTheLine"),
        ] {
            let got = find(line, kind).map(|h| h.value);
            assert_eq!(got.as_deref(), Some(want), "{line}");
        }
    }

    #[test]
    fn ignored() {
        use Text::*;
        for (kind, line) in [
            (Shell, "password = $PASS"), (Config, "password_file=/etc/x/secret"), (Config, "the password: required"), (Config, "passwd:         compat systemd"), (Code, "password = getpass.getpass()"), (Code, "password = request.form['password']"),
            (Code, "password = os.environ.get('DB_PASSWORD')"), (Code, "api_key: Optional[str] = None"), (Config, "{\"password\":\"Password\",\"forgot_password\":\"Forgot your password?\"}"), (Shell, "password: Mot de passe"), (Shell, "secretName: my-tls-cert"),
            (Shell, "mysql --password=$dbpass -u root"), (Shell, "PASSWORD=$password"), (Config, "color = deepskyblue"), (Config, "Passive: something4"), (Config, "password is required"), (Config, "password: Must be at least 8 characters long"), (Config, "password = config.password"),
            (Code, "protected $hidden = ['password', 'remember_token'];"), (Config, "password = ********"), (Config, "password = your_password_here"), (Shell, "pass: {{ vault_pass }}"), (Shell, "secret: !vault |"), (Config, "password_encryption = scram-sha-256"),
            (Code, "'password' => 'required|min:8',"), (Config, "token_ttl = 3600"), (Shell, "chrome --type=gpu --service-request-channel-token=1234567890123456"), (Config, "bob ALL=(root) NOPASSWD: sudoedit /etc/motd"), (Config, "password expires 90"), (Config, "password 300632"), (Config, "  password VARCHAR(32),"), (Config, "Password policy v2"), (Shell, "openssl req -passout env:X -passin file:/x"), (Shell, "openssl pkcs8 -passin pass:$PW"), (Shell, "zip -r out.zip x -P $P"), (Shell, "ldapsearch -x -W"), (Code, "auth = ('user', password)"),
            (Config, "CREATE USER app IDENTIFIED BY PASSWORD EXPIRE;"), (Code, "x = prompt.password('Enter it 1')"), (Config, "PasswordAuthentication yes"), (Config, "nothing at all"), (Shell, "PermitRootLogin without-password"), (Code, "if (password === confirm_password) {"), (Config, "url = https://git.local/x.git"), (Shell, "password=`cat x`"), (Code, "token = \"string\""), (Code, "password: \"#{pass}1\""), (Shell, "password: \"x${PASS1}\""), (Config, "next_token: identifier"), (Config, "\"csrf_token\": \"Invalid token 1\""),
        ] { assert!(find(line, kind).is_none(), "{line}: {:?}", find(line, kind).map(|h| h.value)); }
    }

    #[test]
    fn kinds() {
        for (name, text, want) in [("a.py", "", Text::Code), ("backup", "#!/bin/bash\nx", Text::Shell), ("backup", "#!/usr/bin/env python3\n", Text::Code), ("notes", "x", Text::Config), ("Dockerfile", "", Text::Shell)] { assert_eq!(Text::of(name, text), want, "{name}"); }
    }

    #[test]
    fn several_on_one_line() {
        let l = "{\"a_password\":\"First1111\",\"b_password\":\"Second2222\"}";
        let a = find(l, Text::Config).unwrap();
        assert_eq!((a.value.as_str(), find(&l[a.end..], Text::Config).unwrap().value.as_str()), ("First1111", "Second2222"));
    }

    #[test]
    fn damaged_lines() {
        for t in ["define( 'DB_PASSWORD', 'W0rdPr3ssDB' ); $x = new PDO('a', $u, 'PdoPassw0rd');", "mysql -u root -pDumpP4ss; curl -u a:CurlB4sic http://al:PgUrlPass1@h/", "<property name=\"password\" value=\"Spr1ng\"/> password: str = \"x\" $6$abcdefgh$0123456789abcdefghijklmnop"] {
            super::super::super::access::tests::mangle(t, |t| for k in [Text::Config, Text::Shell, Text::Code] { if let Some(h) = find(t, k) { assert!(h.end <= t.len() && t.is_char_boundary(h.end)); } });
        }
    }
}

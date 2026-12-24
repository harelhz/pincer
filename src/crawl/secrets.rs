//! Credentials in pages and scripts. Every rule needs a recognisable format;
//! the one generic rule filters out placeholders, words and code.
use crate::report::Severity::{self, *};
use regex::Regex;
use std::sync::LazyLock;

/// One credential. `value` is only for spotting repeats and must never be printed.
#[derive(Debug, PartialEq)]
pub struct Secret { pub title: String, pub severity: Severity, pub value: String, pub detail: String, pub fix: &'static str }

const ROTATE: &str = "Revoke this credential, issue a new one and keep it on the server.";
const CHECK: &str = "Find out what this value unlocks. If it is not meant to be public, revoke it and keep it on the server.";
const RESTRICT: &str = "Browser keys are visible by design, so restrict this one to your own sites and to the APIs it needs.";

/// (title, severity, pattern, advice). Capture group 1, if there is one, is the secret itself.
const RULES: &[(&str, Severity, &str, &str)] = &[
    ("AWS secret access key", Critical, r#"(?i)(?:aws.{0,20}?secret|secret_?access_?key).{0,30}?["'\s:=>]([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+=]|$)"#, ROTATE),
    ("AWS access key ID", Medium, r"\b((?:AKIA|ASIA)[A-Z2-7]{16})\b", "Remove it, and rotate the key pair if the secret part was ever published as well."),
    ("Google API key", Low, r"\b(AIza[0-9A-Za-z_-]{35})(?:[^0-9A-Za-z_-]|$)", RESTRICT),
    ("Google OAuth client secret", High, r"\b(GOCSPX-[0-9A-Za-z_-]{28})(?:[^0-9A-Za-z_-]|$)", ROTATE),
    ("GitHub token", Critical, r"\b(gh[pousr]_[0-9A-Za-z]{36,255}|github_pat_[0-9A-Za-z]{22}_[0-9A-Za-z]{59})\b", ROTATE),
    ("GitLab token", Critical, r"\b(gl(?:pat|dt|rt|ptt|cbt)-[0-9A-Za-z_-]{20,})", ROTATE),
    ("Slack token", High, r"\b(xox[abeoprs]-(?:\d+-){1,3}[0-9A-Za-z-]{10,}|xapp-\d-[A-Z0-9]+-\d+-[0-9a-f]{20,})", ROTATE),
    ("Slack webhook", Medium, r"(https://hooks\.slack\.com/services/T[0-9A-Z]{8,}/B[0-9A-Z]{8,}/[0-9A-Za-z]{24})", ROTATE),
    ("Discord webhook", Medium, r"(https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[0-9A-Za-z_-]{60,})", ROTATE),
    ("Stripe live secret key", Critical, r"\b([sr]k_live_[0-9A-Za-z]{24,})\b", ROTATE),
    ("Stripe test secret key", Low, r"\b([sr]k_test_[0-9A-Za-z]{24,})\b", "It reaches test data only, but secret keys do not belong in a page."),
    ("Twilio account SID with auth token", Critical, r#"\bAC[0-9a-f]{32}\b.{1,80}?["'=:\s]([0-9a-f]{32})\b"#, ROTATE),
    ("Twilio API key SID", Low, r"\b(SK[0-9a-f]{32})\b", "The SID is useless without its secret. Check that the secret is not published too."),
    ("SendGrid API key", Critical, r"\b(SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43})(?:[^0-9A-Za-z_-]|$)", ROTATE),
    ("Mailgun API key", High, r"\b(key-[0-9a-f]{32})\b", ROTATE),
    ("Mailchimp API key", High, r"\b([0-9a-f]{32}-us\d{1,2})\b", ROTATE),
    ("npm token", Critical, r"\b(npm_[0-9A-Za-z]{36})\b", ROTATE),
    ("PyPI token", Critical, r"\b(pypi-AgEIcHlwaS5vcmc[0-9A-Za-z_-]{50,})", ROTATE),
    ("OpenAI API key", High, r"\b(sk-(?:proj-|svcacct-|admin-)?[0-9A-Za-z_-]{20,}T3BlbkFJ[0-9A-Za-z_-]{20,})", ROTATE),
    ("Anthropic API key", High, r"\b(sk-ant-(?:api|admin)\d\d-[0-9A-Za-z_-]{80,})", ROTATE),
    ("DigitalOcean token", Critical, r"\b(do[opr]_v1_[0-9a-f]{64})\b", ROTATE),
    ("Shopify token", High, r"\b(shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32})\b", ROTATE),
    ("Telegram bot token", High, r"\b(\d{8,10}:AA[0-9A-Za-z_-]{33})(?:[^0-9A-Za-z_-]|$)", ROTATE),
    ("Azure storage account key", Critical, r"AccountKey=([0-9A-Za-z+/]{86}==)", ROTATE),
    // The body is required, because crypto libraries contain the bare header line.
    ("Private key", Critical, r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----(?:\s|\\n|\\r|[A-Za-z-]+: [^\n\\]+)*([A-Za-z0-9+/=]{40,})", "Treat the key as compromised: replace it everywhere it is used and remove it from the page."),
    ("Database URL with password", Critical, r#"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql)://[^\s:@/"'<>]*:([^\s@/"'<>]{3,})@[\w.-]+"#, ROTATE),
    ("Password in a URL", High, r#"\b(?:https?|ftp)://[^\s:@/"'<>?#(){}\[\]]{1,64}:([^\s@/"'<>?#(){}\[\]]{3,64})@[\w-]+(?:\.[\w-]+)+"#, ROTATE),
];
const JWT: &str = r"\b(eyJ[0-9A-Za-z_-]{10,}\.eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{16,})";
const BASIC: &str = r"(?i)\bbasic\s+([0-9A-Za-z+/]{6,200}={0,2})";
/// name = "value" for names that say the value is secret
const GENERIC: &str = r#"(?i)([\w.-]{0,40}?(?:api[_-]?key|api[_-]?secret|api[_-]?token|app[_-]?secret|client[_-]?secret|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer[_-]?token|private[_-]?key|access[_-]?key|encryption[_-]?key|jwt[_-]?secret|password|passwd|secret))["']?\]?\s*(?::|=>|=)\s*["'`]([^"'`\s<>]{6,200})["'`]"#;

static COMPILED: LazyLock<Vec<Regex>> = LazyLock::new(|| RULES.iter().filter_map(|r| Regex::new(r.2).ok()).collect());
static JWT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(JWT).ok());
static BASIC_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(BASIC).ok());
static GENERIC_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(GENERIC).ok());

/// Show enough to recognise a value, never enough to use it.
pub fn mask(s: &str) -> String {
    let n = s.chars().count();
    let keep = match n { 0..=7 => 1, 8..=15 => 2, 16..=23 => 4, _ => 6 };
    format!("{}**** ({n} characters)", s.chars().take(keep).collect::<String>())
}

/// Shannon entropy in bits per character.
fn entropy(s: &str) -> f64 {
    let mut count = [0u32; 256];
    for b in s.bytes() { count[usize::from(b)] += 1; }
    let n = s.len().max(1) as f64;
    count.iter().filter(|c| **c > 0).map(|c| { let p = f64::from(*c) / n; -p * p.log2() }).sum()
}

/// Values written for documentation and templates.
fn is_placeholder(v: &str) -> bool {
    let low = v.to_ascii_lowercase();
    let first = low.chars().next().unwrap_or(' ');
    ["example", "placeholder", "your", "changeme", "xxxx", "redacted", "1234567890", "abcdefgh", "${", "{{", "<%", "****", "...."].iter().any(|p| low.contains(p))
        || low.chars().all(|c| c == first)
}

/// Words that rule out a value without a fixed format. A real token may contain these letters by chance.
fn is_filler(v: &str) -> bool {
    let low = v.to_ascii_lowercase();
    is_placeholder(v) || ["change_me", "change-me", "dummy", "sample", "insert", "replace", "123456", "abcdef", "%s", "test", "fake", "undefined", "process.env", "lorem"].iter().any(|p| low.contains(p))
}

/// Whether an unlabelled value looks generated and not like a word, a selector or code.
fn is_random(v: &str) -> bool {
    let plain = v.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=_-.~".contains(&b));
    let digits = v.bytes().filter(u8::is_ascii_digit).count();
    let letters = v.bytes().filter(u8::is_ascii_alphabetic).count();
    // Words joined by separators are names: "api-key-header-v2", "auth.token.key1".
    let wordy = v.split(['-', '_', '.', '/']).filter(|p| p.len() > 1 && p.bytes().all(|b| b.is_ascii_alphabetic())).count();
    plain && v.len() >= 16 && digits >= 2 && letters >= 2 && wordy < 3 && entropy(v) >= 3.0 && !v.starts_with('/') && !v.starts_with("./")
}

fn is_password(v: &str) -> bool {
    let digit = v.bytes().any(|b| b.is_ascii_digit());
    let letter = v.bytes().any(|b| b.is_ascii_alphabetic());
    // Letters and digits together rule out labels, element names and message keys.
    digit && letter && (6..=64).contains(&v.len()) && !v.contains(['(', ')', '{', '}', '[', ']', ';', ',', '\\', '/', '|']) && !v.starts_with(['#', '.'])
        && v.split(['-', '_', '.', ':']).filter(|p| p.len() > 1 && p.bytes().all(|b| b.is_ascii_alphabetic())).count() < 2
}

fn b64url(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (Vec::with_capacity(s.len()), 0u32, 0);
    for b in s.trim_end_matches('=').bytes() {
        let v = match b { b'A'..=b'Z' => b - b'A', b'a'..=b'z' => b - b'a' + 26, b'0'..=b'9' => b - b'0' + 52, b'-' | b'+' => 62, b'_' | b'/' => 63, _ => return None };
        acc = (acc << 6 | u32::from(v)) & 0xfff_ffff;
        bits += 6;
        if bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); }
    }
    Some(out)
}

/// Mask words that could be a password, for text that is quoted in a finding.
pub fn mask_words(s: &str) -> String {
    s.split(' ').map(|w| {
        let odd = w.len() > 5 && w.bytes().any(|b| b.is_ascii_alphabetic()) && (w.bytes().any(|b| b.is_ascii_digit()) || w.trim_end_matches(['!', '.', '?', ':', ',']).contains(['!', '@', '#', '$', '%', '^', '&', '*']));
        if odd { format!("{}****", w.chars().take(1).collect::<String>()) } else { w.to_string() }
    }).collect::<Vec<_>>().join(" ")
}

/// Decode standard or URL-safe base64, for inline source maps.
pub fn base64(s: &str) -> Option<Vec<u8>> { b64url(s) }

/// A token is only worth reporting if it decodes, and its claims say how much it matters.
fn jwt(token: &str, now: u64) -> Option<Secret> {
    let part = |i: usize| -> Option<serde_json::Value> { serde_json::from_slice(&b64url(token.split('.').nth(i)?)?).ok() };
    let (head, body) = (part(0)?, part(1)?);
    let alg = head.get("alg")?.as_str()?.to_string();
    let claims = body.as_object()?;
    let role = claims.get("role").and_then(|r| r.as_str()).unwrap_or("");
    let expired = claims.get("exp").and_then(|e| e.as_u64()).is_some_and(|e| e < now);
    let (severity, note) = match role {
        "anon" => (Info, ", role anon (meant to be public)"),
        "service_role" => (Critical, ", role service_role (bypasses all access rules)"),
        _ if expired => (Info, ", expired"),
        _ if claims.contains_key("exp") => (Medium, ", still valid"),
        _ => (Medium, ", never expires"),
    };
    let names: Vec<&str> = claims.keys().map(String::as_str).take(12).collect();
    let alg_note = if alg.eq_ignore_ascii_case("none") { " (unsigned)" } else { "" };
    Some(Secret {
        title: "JSON Web Token".into(), severity, value: token.into(),
        detail: format!("{}, algorithm {alg}{alg_note}{note}, claims {}", mask(token), names.join(" ")),
        fix: "Tokens belong in the user's session, not in a shared page. Revoke this one if it is not meant to be public.",
    })
}

/// `Authorization: Basic ...` in a script. "Basic authentication" decodes to nothing sensible.
fn basic(token: &str) -> Option<Secret> {
    let plain = String::from_utf8(b64url(token)?).ok().filter(|p| p.bytes().all(|b| (0x20..0x7f).contains(&b)))?;
    let (user, pw) = plain.split_once(':').filter(|(u, p)| !u.is_empty() && !p.is_empty())?;
    if is_placeholder(pw) || user.to_ascii_lowercase().starts_with("user") && pw.to_ascii_lowercase().starts_with("pass") { return None; }
    Some(Secret { title: "Login for HTTP Basic authentication".into(), severity: High, value: token.into(), detail: format!("user {user}, password {}", mask(pw)), fix: ROTATE })
}

/// Find credentials in `text`. `now` is the Unix time used to judge token expiry.
pub fn scan(text: &str, now: u64) -> Vec<Secret> {
    let mut out: Vec<Secret> = Vec::new();
    let mut add = |s: Secret| {
        // A longer match of the same value was already reported by a more specific rule.
        if out.len() < 200 && !out.iter().any(|o| o.value.contains(&s.value) || s.value.contains(&o.value)) { out.push(s); }
    };
    for (rule, re) in RULES.iter().zip(COMPILED.iter()) {
        for c in re.captures_iter(text).take(50) {
            let Some(m) = c.get(1) else { continue };
            let v = m.as_str();
            let before = text.get(..m.start()).unwrap_or("");
            // Presigned S3 links carry the key ID on purpose.
            if rule.0.starts_with("AWS access") && ["Credential=", "AWSAccessKeyId="].iter().any(|p| before.ends_with(p)) { continue; }
            if v.contains("EXAMPLE") || is_placeholder(v) && !rule.0.starts_with("Private") { continue; }
            // Paths and hex digests can have 40 characters too. A key may well begin with a slash.
            if rule.0.starts_with("AWS secret") && (!is_random(v.trim_start_matches('/')) || v.bytes().all(|b| b.is_ascii_hexdigit())) { continue; }
            // Fixed formats have random bodies; "key-000..." and similar do not.
            if entropy(v) < 2.5 && v.len() > 20 { continue; }
            if (rule.0.ends_with("URL with password") || rule.0 == "Password in a URL") && (v.contains(['$', '{', '%', '*']) || matches!(v, "pass" | "password" | "pwd" | "secret")) { continue; }
            add(Secret { title: rule.0.into(), severity: rule.1, value: v.into(), detail: mask(v), fix: rule.3 });
        }
    }
    if let Some(re) = &*JWT_RE {
        for c in re.captures_iter(text).take(50) { if let Some(s) = c.get(1).and_then(|m| jwt(m.as_str(), now)) { add(s); } }
    }
    if let Some(re) = &*BASIC_RE {
        for c in re.captures_iter(text).take(200) { if let Some(s) = c.get(1).and_then(|m| basic(m.as_str())) { add(s); } }
    }
    if let Some(re) = &*GENERIC_RE {
        for c in re.captures_iter(text).take(500) {
            let (Some(name), Some(v)) = (c.get(1), c.get(2)) else { continue };
            let (name, v) = (name.as_str(), v.as_str());
            let low = name.to_ascii_lowercase();
            if is_filler(v) || low.contains("public") || low.contains("csrf") || low.contains("xsrf") { continue; }
            let pass = low.ends_with("password") || low.ends_with("passwd");
            if !(if pass { is_password(v) } else { is_random(v) }) { continue; }
            let (title, severity) = if pass { ("Possible password in the source", Medium) } else if low.contains("secret") || low.contains("private") { ("Possible secret in the source", Medium) } else { ("Possible API key or token in the source", Low) };
            add(Secret { title: title.into(), severity, value: v.into(), detail: format!("{name} = {}", mask(v)), fix: CHECK });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    const NOW: u64 = 1_800_000_000;
    fn titles(s: &str) -> Vec<String> { scan(s, NOW).into_iter().map(|s| s.title).collect() }
    /// Assembled at run time, so that no scanner mistakes this file for a leak.
    fn body(n: usize) -> String { "q7Zk2Xw9Lm4Tb8Vc3Rn6Yp1Hs5Jd0Gf7Au2Ei9Ow4Kx8Mz3Cv6Nb1Qr5Ty0Pl7Fh2Dg9Sj4Wa8Ue3Io6Bk1Xm5".chars().cycle().take(n).collect() }
    fn hex(n: usize) -> String { "9f3a7c1e5b8d2046fa91c3e7b5d8026f4a".chars().cycle().take(n).collect() }
    fn enc(s: &str) -> String {
        const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        s.as_bytes().chunks(3).map(|c| {
            let n = u32::from(c[0]) << 16 | u32::from(*c.get(1).unwrap_or(&0)) << 8 | u32::from(*c.get(2).unwrap_or(&0));
            (0..=c.len()).map(|i| char::from(A[(n >> (18 - 6 * i) & 63) as usize])).collect::<String>()
        }).collect()
    }

    #[test]
    fn rules_compile() {
        assert_eq!(COMPILED.len(), RULES.len());
        assert!(JWT_RE.is_some() && BASIC_RE.is_some() && GENERIC_RE.is_some());
    }

    #[test]
    fn known_formats() {
        let up = "QZ7K2XWLM4TBVC3R"; // base32 alphabet
        let cases = [
            (format!("AKIA{up}"), "AWS access key ID"),
            (format!("aws_secret_access_key = '{}'", body(40)), "AWS secret access key"),
            (format!("new S3({{secretAccessKey:\"/{}\"}})", body(39)), "AWS secret access key"),
            (format!("aws secret = '{}'", hex(40)), "Possible secret in the source"),
            (format!("key:\"AIza{}\"", body(35)), "Google API key"),
            (format!("ghp_{}", body(36)), "GitHub token"),
            (format!("glpat-{}", body(20)), "GitLab token"),
            (format!("xoxb-{}-{}-{}", "2".repeat(11) + "7", "3".repeat(11) + "9", body(24)), "Slack token"),
            (format!("https://hooks.slack.com/services/T0{0}/B0{0}/{1}", "2AB3CD4E", body(24)), "Slack webhook"),
            (format!("sk_live_{}", body(24)), "Stripe live secret key"),
            (format!("sk_test_{}", body(24)), "Stripe test secret key"),
            (format!("sid='AC{}',token='{}'", hex(32), hex(34).chars().rev().take(32).collect::<String>()), "Twilio account SID with auth token"),
            (format!("SK{}", hex(32)), "Twilio API key SID"),
            (format!("SG.{}.{}", body(22), body(43)), "SendGrid API key"),
            (format!("-----BEGIN RSA PRIVATE KEY-----\\n{}\\n", body(64)), "Private key"),
            (format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n", body(70)), "Private key"),
            ("postgres://app:hR7pQ2z@db.internal/x".into(), "Database URL with password"),
            (format!("clientSecret: \"{}\"", body(32)), "Possible secret in the source"),
            (format!("data-api-key=\"{}\"", body(32)), "Possible API key or token in the source"),
            ("db_password = 'Winter2024!'".into(), "Possible password in the source"),
            (format!("xhr.setRequestHeader('Authorization','Basic {}')", enc("alice:Winter24!")), "Login for HTTP Basic authentication"),
        ];
        for (text, title) in cases {
            assert_eq!(titles(&text), [title], "{text}");
            // The full value never leaves this module through the detail line.
            for s in scan(&text, NOW) { assert!(!s.detail.contains(&s.value), "{}", s.detail); }
        }
    }

    #[test]
    fn tokens_are_judged_by_their_claims() {
        let t = |claims: &str| format!("{}.{}.{}", enc(r#"{"alg":"HS256","typ":"JWT"}"#), enc(claims), body(43));
        let sev = |claims: &str| scan(&t(claims), NOW).first().map(|s| s.severity);
        assert_eq!(sev(r#"{"sub":"1","exp":1900000000}"#), Some(Medium));
        assert_eq!(sev(r#"{"sub":"1","exp":1500000000}"#), Some(Info));
        assert_eq!(sev(r#"{"role":"anon","iss":"supabase"}"#), Some(Info));
        assert_eq!(sev(r#"{"role":"service_role"}"#), Some(Critical));
        assert_eq!(scan(&format!("eyJ{}.eyJ{}.{}", body(20), body(20), body(20)), NOW), []);
    }

    #[test]
    fn quiet_on_harmless_text() {
        for s in [
            "AKIAIOSFODNN7EXAMPLE", "apiKey: 'YOUR_API_KEY_HERE_12345'", "password: 'password'", "type:\"password\"", "password:\"Enter your password\"",
            "password:'#password-field1'", "apiKey:\"api-key-header-name-2\"", "secret:\"{{ secrets.TOKEN_12345678 }}\"", "\"-----BEGIN RSA PRIVATE KEY-----\\n\"+x",
            "https://user:pass@example.com/", "https://user:${pass}@h.example/", "sk_live_xxxxxxxxxxxxxxxxxxxxxxxx", "accessToken:\"aaaaaaaaaaaaaaaaaaaaaaaa1\"",
            "Basic authentication is required", "Basic Understanding of", "Basic dXNlcjpwYXNz", "Basic dXNlcm5hbWU6cGFzc3dvcmQ=", "csrf_token = 'q7Zk2Xw9Lm4Tb8Vc3Rn6Yp1Hs5'", "X-Amz-Credential=AKIAQZ7K2XWLM4TBVC3R%2F2024", "passwordRules: 'minlength8'", "http://a:1234@", "secretKey:t.secretKey",
            "integrity=\"sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC\"",
        ] {
            assert!(titles(s).is_empty(), "{s}: {:?}", titles(s));
        }
    }

    #[test]
    fn masking() {
        assert_eq!(mask("abc"), "a**** (3 characters)");
        assert_eq!(mask_words("TODO: drop admin/Winter2024! and p@ssword, really!"), "TODO: drop a**** and p**** really!");
        assert!(!mask(&body(40)).contains(&body(12)));
        assert_eq!(base64("eyJhIjoxfQ==").as_deref(), Some(&b"{\"a\":1}"[..]));
    }
}

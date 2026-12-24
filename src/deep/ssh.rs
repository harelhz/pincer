//! SSH: algorithms on offer, host keys and login methods.
//!
//! The server sends its host key in clear during the key exchange, so any
//! valid public key gets it. The login methods need a finished exchange and
//! an encrypted channel, which ring's primitives make short enough to do here.
use super::Job;
use super::wire::{Conn, Rd, b64_raw, text};
use crate::report::Severity;
use ring::{aead, agreement, digest, rand::SystemRandom};

const HELLO: &str = "SSH-2.0-pincer";
/// Larger than any packet RFC 4253 obliges a server to send.
const MAX_PACKET: usize = 262_144;

const KEXINIT: u8 = 20;
const NEWKEYS: u8 = 21;
const KEX_INIT: u8 = 30;
const KEX_REPLY: u8 = 31;
// Group exchange (RFC 4419) has messages of its own.
const GEX_GROUP: u8 = 31;
const GEX_INIT: u8 = 32;
const GEX_REPLY: u8 = 33;
const GEX_REQUEST: u8 = 34;

/// Name-lists of a KEXINIT message, in the order of RFC 4253.
const LISTS: usize = 10;
const KEX: usize = 0;
const HOST_KEY: usize = 1;
const CIPHER: usize = 3; // server to client, the direction the server controls
const MAC: usize = 5;

pub async fn run(j: &mut Job<'_>) -> Option<()> {
    let mut s = Ssh::open(j).await?;
    j.confirm("ssh");
    let offer = s.offer.clone();
    for (key, i) in [("kex", KEX), ("host_key_algorithms", HOST_KEY), ("ciphers", CIPHER), ("macs", MAC)] {
        let names: Vec<String> = offer[i].iter().filter(|n| !n.starts_with("kex-strict") && !n.starts_with("ext-info")).cloned().collect();
        j.list(key, &names);
    }
    algorithms(j, &offer);

    // The first connection also asks for the login methods. Further ones only
    // fetch the remaining host keys: few enough not to trip rate limits.
    let kinds: [&[&str]; 4] = [
        &["ssh-ed25519"],
        &["ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521"],
        &["rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"],
        &["ssh-dss"],
    ];
    let mut keys = Vec::new();
    let mut methods = None;
    let wanted = kinds.iter().filter_map(|k| k.iter().find(|a| offer[HOST_KEY].iter().any(|o| o == *a)));
    for (i, alg) in wanted.enumerate() {
        if i > 0 {
            match Ssh::connect(j).await { Some(n) => s = n, None => break }
        }
        let Some(key) = s.exchange(alg).await else { continue };
        keys.push(describe(&key));
        if s.secure() && methods.is_none() {
            methods = s.methods().await;
            if let Some(b) = &s.banner { j.fact("banner", b); }
        }
    }
    j.list("host_keys", &keys);
    let short: Vec<String> = keys.iter().filter(|k| k.strip_prefix("ssh-rsa ").and_then(|k| k.split(' ').next()?.parse::<u32>().ok()).is_some_and(|n| n < 2048))
        .filter_map(|k| k.rsplit_once(' ').map(|(k, _)| format!("{k} bits"))).collect();
    if !short.is_empty() {
        j.add(Severity::Low, "SSH host key is too short", format!("{}. A key of this size can be factored with enough effort, and whoever does so can pose as this server.", short.join(", ")),
            "Create a new key with 'ssh-keygen -t ed25519' or '-t rsa -b 3072' and replace the old one.");
    }
    match methods? {
        Methods::Open => {
            j.fact("anonymous", "no password asked");
            j.add(Severity::High, "SSH accepts a login without any credentials", "A made-up user name was let in without password or key. Some appliances ask for the real login only after that, so check what the session offers.",
                "Set PermitEmptyPasswords no and require public keys.");
        }
        Methods::List(m) => {
            j.list("auth", &m);
            if m.iter().any(|m| m == "password" || m == "keyboard-interactive") {
                j.add(Severity::Info, "SSH accepts password logins", format!("Methods: {}. Weak passwords can be guessed.", m.join(", ")),
                    "Use keys only (PasswordAuthentication no, KbdInteractiveAuthentication no) or limit who can connect.");
            }
        }
    }
    None
}

fn weak(i: usize, name: &str) -> bool {
    match i {
        KEX => matches!(name, "diffie-hellman-group1-sha1" | "diffie-hellman-group-exchange-sha1" | "diffie-hellman-group14-sha1" | "rsa1024-sha1")
            || name.starts_with("gss-group1-sha1") || name.starts_with("gss-gex-sha1") || name.starts_with("gss-group14-sha1"),
        HOST_KEY => matches!(name, "ssh-rsa" | "ssh-dss" | "ssh-rsa-cert-v01@openssh.com" | "ssh-dss-cert-v01@openssh.com"),
        CIPHER => name.starts_with("arcfour") || name.contains("-cbc") || name == "none",
        MAC => name.contains("md5") || name.contains("-96") || name.contains("ripemd") || name == "none",
        _ => false,
    }
}

fn algorithms(j: &mut Job<'_>, offer: &Offer) {
    let bad: Vec<String> = [KEX, HOST_KEY, CIPHER, MAC].iter()
        .flat_map(|&i| offer[i].iter().filter(move |n| weak(i, n)).cloned()).collect();
    if !bad.is_empty() {
        j.add(Severity::Low, "SSH offers weak algorithms", format!("Outdated key exchange, cipher, MAC or host key algorithms: {}", super::join(&bad, 450)),
            "Remove them from KexAlgorithms, Ciphers, MACs and HostKeyAlgorithms in sshd_config.");
    }
    if offer[CIPHER].iter().any(|n| n == "none") {
        j.add(Severity::High, "SSH offers the \"none\" cipher", "Sessions can be negotiated without any encryption.", "Remove \"none\" from the Ciphers setting.");
    }
    // Terrapin needs a cipher mode that tolerates dropped packets and a server
    // without the countermeasure, both visible in the offer.
    let has = |i: usize, f: &dyn Fn(&str) -> bool| offer[i].iter().any(|n| f(n));
    let exposed = has(CIPHER, &|n| n == "chacha20-poly1305@openssh.com")
        || has(CIPHER, &|n| n.ends_with("-cbc")) && has(MAC, &|n| n.ends_with("-etm@openssh.com"));
    if exposed && !has(KEX, &|n| n == "kex-strict-s-v00@openssh.com") {
        j.add(Severity::Low, "SSH is exposed to the Terrapin attack",
            "The server offers an affected cipher mode without strict key exchange, so someone on the path can cut packets from the start of a session (CVE-2023-48795).",
            "Update the SSH server, or disable chacha20-poly1305@openssh.com and the *-etm MACs together with CBC ciphers.");
    }
}

/// "ssh-ed25519 256 SHA256:..." as ssh-keygen -l prints it.
fn describe(key: &[u8]) -> String {
    let mut r = Rd::new(key);
    let kind = text(r.string().unwrap_or_default());
    let bits = |b: &[u8]| {
        let mut b = b.iter().skip_while(|x| **x == 0);
        b.next().map_or(0, |top| 8 - top.leading_zeros() as usize + b.count() * 8)
    };
    let size = match kind.as_str() {
        "ssh-ed25519" => 256,
        "ssh-rsa" => { r.string(); r.string().map_or(0, bits) }
        "ssh-dss" => r.string().map_or(0, bits),
        k => k.rsplit("nistp").next().and_then(|n| n.parse().ok()).unwrap_or(0),
    };
    let print = b64_raw(digest::digest(&digest::SHA256, key).as_ref());
    if size > 0 { format!("{kind} {size} SHA256:{print}") } else { format!("{kind} SHA256:{print}") }
}

type Offer = [Vec<String>; LISTS];

fn parse_offer(msg: &[u8]) -> Option<(Offer, bool)> {
    let mut r = Rd::new(msg);
    if r.u8()? != KEXINIT { return None; }
    r.skip(16)?;
    let mut o = Offer::default();
    for l in &mut o {
        *l = text(r.string()?).split(',').filter(|s| !s.is_empty()).take(200).map(crate::ui::clean).collect();
    }
    Some((o, r.u8()? != 0))
}

fn string(b: &[u8]) -> Vec<u8> { [&(b.len() as u32).to_be_bytes()[..], b].concat() }

/// Big-endian positive integer in SSH form.
fn mpint(b: &[u8]) -> Vec<u8> {
    let b: Vec<u8> = b.iter().copied().skip_while(|x| *x == 0).collect();
    if b.first().is_some_and(|x| x & 0x80 != 0) { string(&[&[0], &b[..]].concat()) } else { string(&b) }
}

enum Methods { Open, List(Vec<String>) }

/// Keys for one direction. Both ciphers authenticate, so no MAC is needed.
enum Cipher {
    Gcm { key: Box<aead::LessSafeKey>, iv: [u8; 12] },
    ChaCha { seal: Box<aead::chacha20_poly1305_openssh::SealingKey>, open: Box<aead::chacha20_poly1305_openssh::OpeningKey> },
}

struct Ssh {
    c: Conn,
    offer: Offer,
    /// Server version line and first KEXINIT, both part of the exchange hash.
    version: String,
    init: Vec<u8>,
    guessed: bool,
    banner: Option<String>,
    /// (cipher, sequence number) per direction, once encrypted.
    tx: Option<Cipher>,
    rx: Option<Cipher>,
    tx_seq: u32,
    rx_seq: u32,
}

impl Ssh {
    /// The first connection, which also shows whether SSHv1 is still on.
    async fn open(j: &mut Job<'_>) -> Option<Self> {
        let mut c = j.conn().await?;
        let version = Self::hello(&mut c).await?;
        if version.starts_with("SSH-1.") {
            j.add(Severity::Medium, "SSH protocol 1 is enabled", "SSHv1 is broken: its integrity check can be forged and sessions can be hijacked.", "Set Protocol 2, or update the SSH server.");
            // 1.99 means that version 2 works too.
            if !version.starts_with("SSH-1.99") { return None; }
        }
        Self::start(c, version).await
    }

    async fn connect(j: &mut Job<'_>) -> Option<Self> {
        let mut c = j.conn().await?;
        let version = Self::hello(&mut c).await?;
        Self::start(c, version).await
    }

    /// Exchange version lines. The server may send other text before its own.
    async fn hello(c: &mut Conn) -> Option<String> {
        c.send(format!("{HELLO}\r\n").as_bytes()).await?;
        for _ in 0..50 {
            let l = c.line().await?;
            if l.starts_with("SSH-") { return Some(l); }
        }
        None
    }

    async fn start(c: Conn, version: String) -> Option<Self> {
        let mut s = Self { c, offer: Offer::default(), version, init: Vec::new(), guessed: false, banner: None, tx: None, rx: None, tx_seq: 0, rx_seq: 0 };
        for _ in 0..5 {
            let m = s.recv().await?;
            if let Some((o, guessed)) = parse_offer(&m) {
                (s.offer, s.guessed, s.init) = (o, guessed, m);
                return Some(s);
            }
        }
        None
    }

    fn secure(&self) -> bool { self.tx.is_some() }

    /// Key exchange that ends with the server's host key. When both sides
    /// share a modern exchange and cipher the channel is encrypted afterwards.
    async fn exchange(&mut self, host_key: &str) -> Option<Vec<u8>> {
        let has = |i: usize, n: &str| self.offer[i].iter().any(|o| o == n);
        let kex = ["curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256",
            "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1", "ecdh-sha2-nistp384",
            "diffie-hellman-group-exchange-sha256", "diffie-hellman-group-exchange-sha1", "mlkem768x25519-sha256", "sntrup761x25519-sha512",
            "sntrup761x25519-sha512@openssh.com"].into_iter().find(|k| has(KEX, k))?;
        let modern = ["aes256-gcm@openssh.com", "aes128-gcm@openssh.com", "chacha20-poly1305@openssh.com"].into_iter()
            .find(|c| has(CIPHER, c) && has(CIPHER - 1, c));
        // Name exactly one algorithm of each kind, always one the server has.
        let first = |i: usize| self.offer[i].first().map_or("", String::as_str);
        // Nothing here can unpack, so take compression only if there is no way around it.
        let plain = |i: usize| if has(i, "none") { "none" } else { first(i) };
        let pick = [kex, host_key, modern.unwrap_or(first(2)), modern.unwrap_or(first(3)), first(4), first(5), plain(6), plain(7), "", ""];
        // The server may have sent a key exchange message for its own favourites.
        let wrong_guess = self.guessed && (first(KEX) != kex || first(HOST_KEY) != host_key);
        let mut init = vec![KEXINIT];
        init.extend(fastrand::u128(..).to_be_bytes());
        for p in pick { init.extend(string(p.as_bytes())); }
        init.extend([0; 5]);
        self.send(&init).await?;
        if wrong_guess { self.recv().await?; }

        let rng = SystemRandom::new();
        let mut secret = None;
        let noise = |n: usize| (0..n).map(|_| fastrand::u8(..)).collect::<Vec<_>>();
        let curve = match kex {
            "ecdh-sha2-nistp256" => Some(&agreement::ECDH_P256),
            "ecdh-sha2-nistp384" => Some(&agreement::ECDH_P384),
            k if k.starts_with("curve") => Some(&agreement::X25519),
            _ => None,
        };
        // Without a curve the public value is made up. Nobody knows its secret,
        // but the host key arrives all the same.
        let (mut ask, mut answer) = (KEX_INIT, KEX_REPLY);
        let public = if let Some(alg) = curve {
            let k = agreement::EphemeralPrivateKey::generate(alg, &rng).ok()?;
            let p = k.compute_public_key().ok()?.as_ref().to_vec();
            // The keys of the encrypted channel are derived with SHA-256 here.
            if kex != "ecdh-sha2-nistp384" { secret = Some((k, alg)); }
            string(&p)
        } else if kex.contains("x25519") {
            // Post-quantum key, for which all zeros will do, then an X25519 one.
            string(&[vec![0; if kex.starts_with("mlkem") { 1184 } else { 1158 }], noise(32)].concat())
        } else if kex.contains("group-exchange") {
            self.send(&[&[GEX_REQUEST][..], &2048u32.to_be_bytes(), &3072u32.to_be_bytes(), &8192u32.to_be_bytes()].concat()).await?;
            let m = self.recv().await?;
            let mut r = Rd::new(&m);
            if r.u8()? != GEX_GROUP { return None; }
            (ask, answer) = (GEX_INIT, GEX_REPLY);
            // One byte shorter than the prime, and so below it.
            mpint(&noise(r.string()?.len().saturating_sub(2).clamp(1, 2048)))
        } else {
            let len = match kex { "diffie-hellman-group1-sha1" => 128, "diffie-hellman-group16-sha512" => 512, "diffie-hellman-group18-sha512" => 1024, _ => 256 };
            mpint(&[&[0x55], &noise(len - 1)[..]].concat())
        };
        self.send(&[&[ask], &public[..]].concat()).await?;
        let m = self.recv().await?;
        let mut r = Rd::new(&m);
        if r.u8()? != answer { return None; }
        let key = r.string()?.to_vec();
        let theirs = r.string()?;
        if let (Some((mine, alg)), Some(cipher)) = (secret, modern) {
            let shared = agreement::agree_ephemeral(mine, &agreement::UnparsedPublicKey::new(alg, theirs), mpint);
            // Without encryption the host key is still a result.
            if let Ok(k) = shared {
                let h = [string(HELLO.as_bytes()), string(self.version.as_bytes()), string(&init), string(&self.init), string(&key), public, string(theirs), k.clone()].concat();
                let h = digest::digest(&digest::SHA256, &h);
                let _ = self.switch(cipher, &k, h.as_ref()).await;
            }
        }
        Some(key)
    }

    /// Finish the exchange and turn encryption on in both directions.
    async fn switch(&mut self, cipher: &str, k: &[u8], h: &[u8]) -> Option<()> {
        let derive = |label: u8, n: usize| {
            let mut out = digest::digest(&digest::SHA256, &[k, h, &[label], h].concat()).as_ref().to_vec();
            while out.len() < n {
                let more = digest::digest(&digest::SHA256, &[k, h, &out[..]].concat());
                out.extend(more.as_ref());
            }
            out.truncate(n);
            out
        };
        let make = |iv: u8, key: u8| -> Option<Cipher> {
            if cipher.starts_with("chacha") {
                let k: [u8; 64] = derive(key, 64).try_into().ok()?;
                return Some(Cipher::ChaCha {
                    seal: Box::new(aead::chacha20_poly1305_openssh::SealingKey::new(&k)),
                    open: Box::new(aead::chacha20_poly1305_openssh::OpeningKey::new(&k)),
                });
            }
            let alg = if cipher.starts_with("aes256") { &aead::AES_256_GCM } else { &aead::AES_128_GCM };
            let key = aead::UnboundKey::new(alg, &derive(key, alg.key_len())).ok()?;
            Some(Cipher::Gcm { key: Box::new(aead::LessSafeKey::new(key)), iv: derive(iv, 12).try_into().ok()? })
        };
        self.send(&[NEWKEYS]).await?;
        if *self.recv().await?.first()? != NEWKEYS { return None; }
        self.rx = Some(make(b'B', b'D')?);
        self.tx = Some(make(b'A', b'C')?);
        Some(())
    }

    /// Ask with method "none", which exists to list the real methods. The user
    /// is made up, so no account collects a failed login.
    async fn methods(&mut self) -> Option<Methods> {
        self.send(&[&[5], &string(b"ssh-userauth")[..]].concat()).await?;
        let mut asked = false;
        for _ in 0..10 {
            let m = self.recv().await?;
            match *m.first()? {
                6 if !asked => {
                    asked = true;
                    self.send(&[&[50], &string(b"pincer")[..], &string(b"ssh-connection"), &string(b"none")].concat()).await?;
                }
                51 => {
                    let l = text(Rd::at(&m, 1).string()?);
                    return Some(Methods::List(l.split(',').filter(|s| !s.is_empty()).map(crate::ui::clean).collect()));
                }
                52 => return Some(Methods::Open),
                53 => self.banner = Some(text(Rd::at(&m, 1).string()?)),
                1 => return None,
                _ => {}
            }
        }
        None
    }

    async fn send(&mut self, payload: &[u8]) -> Option<()> {
        // Encrypted modes leave the length field out of the padding rule.
        let (block, head) = match self.tx { None => (8, 5), Some(Cipher::Gcm { .. }) => (16, 1), Some(_) => (8, 1) };
        let mut pad = block - (payload.len() + head) % block;
        if pad < 4 { pad += block; }
        let mut p = ((payload.len() + 1 + pad) as u32).to_be_bytes().to_vec();
        p.push(pad as u8);
        p.extend(payload);
        p.extend((0..pad).map(|_| fastrand::u8(..)));
        match &mut self.tx {
            None => {}
            Some(Cipher::Gcm { key, iv }) => {
                let (len, body) = p.split_at_mut(4);
                let tag = key.seal_in_place_separate_tag(aead::Nonce::assume_unique_for_key(*iv), aead::Aad::from(&*len), body).ok()?;
                count(iv);
                p.extend(tag.as_ref());
            }
            Some(Cipher::ChaCha { seal, .. }) => {
                let mut tag = [0; 16];
                seal.seal_in_place(self.tx_seq, &mut p, &mut tag);
                p.extend(tag);
            }
        }
        self.tx_seq = self.tx_seq.wrapping_add(1);
        self.c.send(&p).await
    }

    /// Next message, skipping the ones that carry no meaning.
    async fn recv(&mut self) -> Option<Vec<u8>> {
        for _ in 0..32 {
            let m = self.packet().await?;
            if !matches!(m.first()?, 2..=4) { return Some(m); }
        }
        None
    }

    async fn packet(&mut self) -> Option<Vec<u8>> {
        let mut p = self.c.exact(4).await?;
        let head: [u8; 4] = p.get(..4)?.try_into().ok()?;
        let len = u32::from_be_bytes(match &self.rx {
            Some(Cipher::ChaCha { open, .. }) => open.decrypt_packet_length(self.rx_seq, head),
            _ => head,
        }) as usize;
        if len > MAX_PACKET { return None; }
        p.extend(self.c.exact(len).await?);
        let body = match &mut self.rx {
            None => p.get(4..)?,
            Some(Cipher::Gcm { key, iv }) => {
                p.extend(self.c.exact(16).await?);
                let n = aead::Nonce::assume_unique_for_key(*iv);
                count(iv);
                let (len, data) = p.split_at_mut(4);
                &*key.open_in_place(n, aead::Aad::from(&*len), data).ok()?
            }
            Some(Cipher::ChaCha { open, .. }) => {
                let tag: [u8; 16] = self.c.exact(16).await?.try_into().ok()?;
                open.open_in_place(self.rx_seq, &mut p, &tag).ok()?
            }
        };
        self.rx_seq = self.rx_seq.wrapping_add(1);
        let (pad, rest) = body.split_first()?;
        Some(rest.get(..rest.len().checked_sub((*pad).into())?)?.to_vec())
    }
}

/// AES-GCM nonce: 4 fixed bytes and a 64-bit big-endian packet counter.
fn count(iv: &mut [u8; 12]) {
    for b in iv.iter_mut().skip(4).rev() {
        *b = b.wrapping_add(1);
        if *b != 0 { break; }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deep::wire::tests::torture;
    #[test]
    fn integers_and_counters() {
        assert_eq!(mpint(&[0, 0, 0x80]), [0, 0, 0, 2, 0, 0x80]);
        assert_eq!(mpint(&[0, 7]), [0, 0, 0, 1, 7]);
        assert_eq!(mpint(&[0]), [0, 0, 0, 0]);
        let mut iv = [0xff; 12];
        count(&mut iv);
        assert_eq!(iv, [0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
    #[test]
    fn modern_defaults_are_not_weak() {
        for (i, n) in [(KEX, "curve25519-sha256"), (KEX, "diffie-hellman-group14-sha256"), (HOST_KEY, "rsa-sha2-512"), (CIPHER, "aes128-ctr"), (MAC, "hmac-sha1"), (MAC, "umac-64@openssh.com")] {
            assert!(!weak(i, n), "{n}");
        }
        for (i, n) in [(KEX, "diffie-hellman-group1-sha1"), (HOST_KEY, "ssh-dss"), (CIPHER, "3des-cbc"), (CIPHER, "rijndael-cbc@lysator.liu.se"), (MAC, "hmac-sha1-96")] {
            assert!(weak(i, n), "{n}");
        }
    }
    #[test]
    fn offers() {
        let mut m = vec![KEXINIT];
        m.extend([0; 16]);
        for i in 0..LISTS { m.extend(string(if i == KEX { b"a,b" } else { b"" })); }
        m.extend([1, 0, 0, 0, 0]);
        let (o, guessed) = parse_offer(&m).unwrap();
        assert!(guessed && o[KEX] == ["a", "b"] && o[MAC].is_empty());
        torture(&m, |b| { parse_offer(b); describe(b); });
    }
}

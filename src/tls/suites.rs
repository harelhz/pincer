//! Protocol versions, cipher suites and key exchange groups, and how good each one is.

pub const SSL3: u16 = 0x0300;
pub const TLS10: u16 = 0x0301;
pub const TLS11: u16 = 0x0302;
pub const TLS12: u16 = 0x0303;
pub const TLS13: u16 = 0x0304;
pub const VERSIONS: [u16; 5] = [SSL3, TLS10, TLS11, TLS12, TLS13];

/// Signals secure renegotiation where extensions cannot be sent (RFC 5746).
pub const RENEGOTIATION_SCSV: u16 = 0x00FF;
/// Marks a hello as a retry with a lower version (RFC 7507).
pub const FALLBACK_SCSV: u16 = 0x5600;
/// A code point reserved so that nobody implements it (RFC 8701).
pub const UNASSIGNED: u16 = 0x0A0A;

pub fn version_name(v: u16) -> &'static str {
    match v { SSL3 => "SSLv3", TLS10 => "TLS 1.0", TLS11 => "TLS 1.1", TLS12 => "TLS 1.2", TLS13 => "TLS 1.3", _ => "unknown" }
}

/// Everything worth offering for a version, the most common suites first.
/// Old versions get the newer suites too, because some servers wrongly accept them.
pub fn offer(version: u16) -> Vec<u16> {
    if version == TLS13 { TLS13_SUITES } else { SUITES }.iter().map(|s| s.0).collect()
}

/// A dozen suites that nearly every server knew at some point, for servers
/// that choke on long lists or on suites with a high first byte.
pub const CLASSIC: [u16; 12] = [0x002F, 0x0035, 0x000A, 0x0005, 0x0004, 0x0033, 0x0039, 0x0016, 0x003C, 0x003D, 0x009C, 0x009D];

pub fn name(id: u16) -> String {
    let known = TLS13_SUITES.iter().chain(SUITES).find(|s| s.0 == id);
    known.map_or_else(|| format!("0x{id:04X}"), |s| s.1.to_string())
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Strength { Insecure, Weak, Strong }

impl Strength {
    pub fn name(self) -> &'static str {
        match self { Self::Insecure => "insecure", Self::Weak => "weak", Self::Strong => "strong" }
    }
}

/// Key exchange parameters, as far as the handshake shows them.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Kx {
    #[default]
    Unknown,
    /// Named group, from TLS 1.3 or an elliptic curve key exchange.
    Group(u16),
    /// Size of the Diffie-Hellman prime.
    Dh(usize),
    /// Size of the throwaway RSA key of an export suite.
    Rsa(usize),
}

impl Kx {
    pub fn show(self) -> String {
        match self {
            Self::Unknown => String::new(),
            Self::Group(g) => group(g).0.to_string(),
            Self::Dh(b) => format!("DH {b}"),
            Self::Rsa(b) => format!("RSA {b}"),
        }
    }
}

/// The key exchange and authentication part of a suite name: `ECDHE_RSA`.
fn exchange(name: &str) -> &str { name.split_once("_WITH_").map_or("", |(x, _)| x) }

/// Whether recorded traffic stays safe after the server's key leaks.
pub fn forward_secret(name: &str) -> bool {
    // TLS 1.3 suites have no key exchange in the name; it is always ephemeral.
    let x = exchange(name);
    x.is_empty() || x.contains("DHE") || x.contains("_anon") || x.contains("SRP")
}

/// Whether the server has to show a certificate for this suite.
pub fn needs_certificate(name: &str) -> bool {
    let x = exchange(name);
    !(x.contains("_anon") || x.contains("KRB5") || x == "TLS_SRP_SHA" || (x.contains("PSK") && !x.contains("RSA_PSK")))
}

/// Whether a suite uses finite field Diffie-Hellman with fresh keys.
pub fn ephemeral_dh(name: &str) -> bool { exchange(name).contains("_DHE") || exchange(name).contains("_DH_anon") }

/// The worst problem of a suite by name, or nothing for a good one.
pub fn flaw(name: &str) -> Option<(Strength, &'static str)> {
    use Strength::{Insecure, Weak};
    let has = |s: &str| name.contains(s);
    let bulk = name.split_once("_WITH_").map_or("", |(_, b)| b);
    let is = |s: &str| bulk.starts_with(s);
    [
        // The two TLS 1.3 suites named after hashes only protect integrity (RFC 9150).
        (is("NULL") || has("SHA256_SHA256") || has("SHA384_SHA384"), Insecure, "no encryption"),
        (has("_anon"), Insecure, "no authentication"),
        (has("EXPORT"), Insecure, "export-grade key"),
        (is("RC4"), Insecure, "RC4"),
        (is("DES_") || is("RC2") || is("FORTEZZA"), Insecure, "obsolete cipher"),
        (is("3DES") || is("IDEA") || is("28147") || has("MAGMA"), Weak, "64-bit blocks"),
        (!forward_secret(name), Weak, "no forward secrecy"),
        (has("_CBC_"), Weak, "CBC mode"),
        (has("CCM_8"), Weak, "short tag"),
        (has("_DSS_"), Weak, "DSA signatures"),
    ].into_iter().find(|f| f.0).map(|f| (f.1, f.2))
}

/// Like `flaw`, but also looks at the parameters the server really used.
pub fn weakness(name: &str, kx: Kx) -> Option<(Strength, &'static str)> {
    use Strength::{Insecure, Weak};
    let by_kx = match kx {
        Kx::Dh(b) if b < 1024 => Some((Insecure, "tiny DH group")),
        Kx::Dh(b) if b < 2048 => Some((Weak, "small DH group")),
        Kx::Group(g) if (1..224).contains(&group(g).1) => Some((Weak, "small curve")),
        _ => None,
    };
    match (flaw(name), by_kx) {
        (Some(a), Some(b)) => Some(if b.0 < a.0 { b } else { a }),
        (a, b) => a.or(b),
    }
}

/// Name and size in bits of a key exchange group; the size is 0 when it does not apply.
pub fn group(id: u16) -> (&'static str, u16) {
    match id {
        1 => ("sect163k1", 163), 2 => ("sect163r1", 163), 3 => ("sect163r2", 163), 4 => ("sect193r1", 193), 5 => ("sect193r2", 193),
        6 => ("sect233k1", 233), 7 => ("sect233r1", 233), 8 => ("sect239k1", 239), 9 => ("sect283k1", 283), 10 => ("sect283r1", 283),
        11 => ("sect409k1", 409), 12 => ("sect409r1", 409), 13 => ("sect571k1", 571), 14 => ("sect571r1", 571),
        15 => ("secp160k1", 160), 16 => ("secp160r1", 160), 17 => ("secp160r2", 160), 18 => ("secp192k1", 192), 19 => ("secp192r1", 192),
        20 => ("secp224k1", 224), 21 => ("secp224r1", 224), 22 => ("secp256k1", 256), 23 => ("secp256r1", 256), 24 => ("secp384r1", 384),
        25 => ("secp521r1", 521), 26 | 31 => ("brainpoolP256r1", 256), 27 | 32 => ("brainpoolP384r1", 384), 28 | 33 => ("brainpoolP512r1", 512),
        29 => ("x25519", 256), 30 => ("x448", 448), 34..=40 => ("GOST curve", 256), 41 => ("curveSM2", 256),
        256 => ("ffdhe2048", 2048), 257 => ("ffdhe3072", 3072), 258 => ("ffdhe4096", 4096), 259 => ("ffdhe6144", 6144), 260 => ("ffdhe8192", 8192),
        0x0200 => ("MLKEM512", 0), 0x0201 => ("MLKEM768", 0), 0x0202 => ("MLKEM1024", 0),
        0x11EB => ("SecP256r1MLKEM768", 0), 0x11EC => ("X25519MLKEM768", 0), 0x11ED => ("SecP384r1MLKEM1024", 0), 0x11EE => ("curveSM2MLKEM768", 0),
        0x6399 => ("X25519Kyber768Draft00", 0),
        _ => ("unnamed group", 0),
    }
}

/// Curves offered up to TLS 1.2, good ones first.
pub const CURVES: &[u16] = &[
    29, 23, 24, 25, 30, 26, 27, 28, 22, 21, 20, 14, 13, 12, 11, 10, 9, 8, 7, 6, 19, 18, 5, 4, 17, 16, 15, 3, 2, 1,
];
/// Hybrid and post-quantum groups, curves, and finite fields.
pub const TLS13_GROUPS: [&[u16]; 3] = [
    &[0x11EC, 0x11EB, 0x11ED, 0x11EE, 0x6399, 0x0201, 0x0202, 0x0200],
    &[29, 23, 24, 25, 30, 31, 32, 33, 41, 34, 35, 36, 37, 38, 39, 40],
    &[256, 257, 258, 259, 260],
];

pub const TLS13_SUITES: &[(u16, &str)] = &[
    (0x1301, "TLS_AES_128_GCM_SHA256"), (0x1302, "TLS_AES_256_GCM_SHA384"), (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
    (0x1304, "TLS_AES_128_CCM_SHA256"), (0x1305, "TLS_AES_128_CCM_8_SHA256"), (0x1306, "TLS_AEGIS_256_SHA512"), (0x1307, "TLS_AEGIS_128L_SHA256"),
    (0x00C6, "TLS_SM4_GCM_SM3"), (0x00C7, "TLS_SM4_CCM_SM3"), (0xC0B4, "TLS_SHA256_SHA256"), (0xC0B5, "TLS_SHA384_SHA384"),
];

/// Names from the IANA registry, plus the few unregistered suites that real servers used.
/// The first 64 are the common ones, so that they travel in one hello and come back in server order.
/// ChaCha20 is last there, because some servers honour a client that puts it first.
pub const SUITES: &[(u16, &str)] = &[
    (0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"), (0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"), (0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"), (0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"), (0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"), (0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
    (0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"), (0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"), (0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"), (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"), (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"), (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"), (0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384"), (0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256"), (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"), (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0x0041, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA"), (0x0084, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA"), (0x0045, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA"),
    (0x0088, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA"), (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"), (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC008, "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"), (0x0016, "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA"), (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
    (0x0004, "TLS_RSA_WITH_RC4_128_MD5"), (0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"), (0xC007, "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"),
    (0x0032, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA"), (0x0038, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA"), (0x0013, "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA"),
    (0x0040, "TLS_DHE_DSS_WITH_AES_128_CBC_SHA256"), (0x006A, "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256"), (0x00A2, "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256"),
    (0x00A3, "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384"), (0x0096, "TLS_RSA_WITH_SEED_CBC_SHA"), (0x009A, "TLS_DHE_RSA_WITH_SEED_CBC_SHA"),
    (0x0007, "TLS_RSA_WITH_IDEA_CBC_SHA"), (0x0009, "TLS_RSA_WITH_DES_CBC_SHA"), (0x0015, "TLS_DHE_RSA_WITH_DES_CBC_SHA"),
    (0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"), (0x0006, "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5"), (0x0008, "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA"),
    (0x0014, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"), (0x0034, "TLS_DH_anon_WITH_AES_128_CBC_SHA"), (0x003A, "TLS_DH_anon_WITH_AES_256_CBC_SHA"),
    (0xC018, "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"), (0xC019, "TLS_ECDH_anon_WITH_AES_256_CBC_SHA"), (0x0018, "TLS_DH_anon_WITH_RC4_128_MD5"),
    (0x0001, "TLS_RSA_WITH_NULL_MD5"), (0x0002, "TLS_RSA_WITH_NULL_SHA"), (0x003B, "TLS_RSA_WITH_NULL_SHA256"),
    (0xC010, "TLS_ECDHE_RSA_WITH_NULL_SHA"), (0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"), (0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0x000B, "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA"), (0x000C, "TLS_DH_DSS_WITH_DES_CBC_SHA"), (0x000D, "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA"),
    (0x000E, "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA"), (0x000F, "TLS_DH_RSA_WITH_DES_CBC_SHA"), (0x0010, "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0011, "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA"), (0x0012, "TLS_DHE_DSS_WITH_DES_CBC_SHA"), (0x0017, "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5"),
    (0x0019, "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA"), (0x001A, "TLS_DH_anon_WITH_DES_CBC_SHA"), (0x001B, "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA"),
    (0x001C, "SSL_FORTEZZA_KEA_WITH_NULL_SHA"), (0x001D, "SSL_FORTEZZA_KEA_WITH_FORTEZZA_CBC_SHA"), (0x001E, "TLS_KRB5_WITH_DES_CBC_SHA"),
    (0x001F, "TLS_KRB5_WITH_3DES_EDE_CBC_SHA"), (0x0020, "TLS_KRB5_WITH_RC4_128_SHA"), (0x0021, "TLS_KRB5_WITH_IDEA_CBC_SHA"),
    (0x0022, "TLS_KRB5_WITH_DES_CBC_MD5"), (0x0023, "TLS_KRB5_WITH_3DES_EDE_CBC_MD5"), (0x0024, "TLS_KRB5_WITH_RC4_128_MD5"),
    (0x0025, "TLS_KRB5_WITH_IDEA_CBC_MD5"), (0x0026, "TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA"), (0x0027, "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA"),
    (0x0028, "TLS_KRB5_EXPORT_WITH_RC4_40_SHA"), (0x0029, "TLS_KRB5_EXPORT_WITH_DES_CBC_40_MD5"), (0x002A, "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5"),
    (0x002B, "TLS_KRB5_EXPORT_WITH_RC4_40_MD5"), (0x002C, "TLS_PSK_WITH_NULL_SHA"), (0x002D, "TLS_DHE_PSK_WITH_NULL_SHA"),
    (0x002E, "TLS_RSA_PSK_WITH_NULL_SHA"), (0x0030, "TLS_DH_DSS_WITH_AES_128_CBC_SHA"), (0x0031, "TLS_DH_RSA_WITH_AES_128_CBC_SHA"),
    (0x0036, "TLS_DH_DSS_WITH_AES_256_CBC_SHA"), (0x0037, "TLS_DH_RSA_WITH_AES_256_CBC_SHA"), (0x003E, "TLS_DH_DSS_WITH_AES_128_CBC_SHA256"),
    (0x003F, "TLS_DH_RSA_WITH_AES_128_CBC_SHA256"), (0x0042, "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA"),
    (0x0043, "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA"), (0x0044, "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA"),
    (0x0046, "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA"), (0x0060, "TLS_RSA_EXPORT1024_WITH_RC4_56_MD5"),
    (0x0061, "TLS_RSA_EXPORT1024_WITH_RC2_CBC_56_MD5"), (0x0062, "TLS_RSA_EXPORT1024_WITH_DES_CBC_SHA"),
    (0x0063, "TLS_DHE_DSS_EXPORT1024_WITH_DES_CBC_SHA"), (0x0064, "TLS_RSA_EXPORT1024_WITH_RC4_56_SHA"),
    (0x0065, "TLS_DHE_DSS_EXPORT1024_WITH_RC4_56_SHA"), (0x0066, "TLS_DHE_DSS_WITH_RC4_128_SHA"), (0x0068, "TLS_DH_DSS_WITH_AES_256_CBC_SHA256"),
    (0x0069, "TLS_DH_RSA_WITH_AES_256_CBC_SHA256"), (0x006C, "TLS_DH_anon_WITH_AES_128_CBC_SHA256"), (0x006D, "TLS_DH_anon_WITH_AES_256_CBC_SHA256"),
    (0x0080, "TLS_GOSTR341094_WITH_28147_CNT_IMIT"), (0x0081, "TLS_GOSTR341001_WITH_28147_CNT_IMIT"), (0x0082, "TLS_GOSTR341094_WITH_NULL_GOSTR3411"),
    (0x0083, "TLS_GOSTR341001_WITH_NULL_GOSTR3411"), (0x0085, "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA"),
    (0x0086, "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA"), (0x0087, "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA"),
    (0x0089, "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA"), (0x008A, "TLS_PSK_WITH_RC4_128_SHA"), (0x008B, "TLS_PSK_WITH_3DES_EDE_CBC_SHA"),
    (0x008C, "TLS_PSK_WITH_AES_128_CBC_SHA"), (0x008D, "TLS_PSK_WITH_AES_256_CBC_SHA"), (0x008E, "TLS_DHE_PSK_WITH_RC4_128_SHA"),
    (0x008F, "TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA"), (0x0090, "TLS_DHE_PSK_WITH_AES_128_CBC_SHA"), (0x0091, "TLS_DHE_PSK_WITH_AES_256_CBC_SHA"),
    (0x0092, "TLS_RSA_PSK_WITH_RC4_128_SHA"), (0x0093, "TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA"), (0x0094, "TLS_RSA_PSK_WITH_AES_128_CBC_SHA"),
    (0x0095, "TLS_RSA_PSK_WITH_AES_256_CBC_SHA"), (0x0097, "TLS_DH_DSS_WITH_SEED_CBC_SHA"), (0x0098, "TLS_DH_RSA_WITH_SEED_CBC_SHA"),
    (0x0099, "TLS_DHE_DSS_WITH_SEED_CBC_SHA"), (0x009B, "TLS_DH_anon_WITH_SEED_CBC_SHA"), (0x00A0, "TLS_DH_RSA_WITH_AES_128_GCM_SHA256"),
    (0x00A1, "TLS_DH_RSA_WITH_AES_256_GCM_SHA384"), (0x00A4, "TLS_DH_DSS_WITH_AES_128_GCM_SHA256"), (0x00A5, "TLS_DH_DSS_WITH_AES_256_GCM_SHA384"),
    (0x00A6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256"), (0x00A7, "TLS_DH_anon_WITH_AES_256_GCM_SHA384"), (0x00A8, "TLS_PSK_WITH_AES_128_GCM_SHA256"),
    (0x00A9, "TLS_PSK_WITH_AES_256_GCM_SHA384"), (0x00AA, "TLS_DHE_PSK_WITH_AES_128_GCM_SHA256"), (0x00AB, "TLS_DHE_PSK_WITH_AES_256_GCM_SHA384"),
    (0x00AC, "TLS_RSA_PSK_WITH_AES_128_GCM_SHA256"), (0x00AD, "TLS_RSA_PSK_WITH_AES_256_GCM_SHA384"), (0x00AE, "TLS_PSK_WITH_AES_128_CBC_SHA256"),
    (0x00AF, "TLS_PSK_WITH_AES_256_CBC_SHA384"), (0x00B0, "TLS_PSK_WITH_NULL_SHA256"), (0x00B1, "TLS_PSK_WITH_NULL_SHA384"),
    (0x00B2, "TLS_DHE_PSK_WITH_AES_128_CBC_SHA256"), (0x00B3, "TLS_DHE_PSK_WITH_AES_256_CBC_SHA384"), (0x00B4, "TLS_DHE_PSK_WITH_NULL_SHA256"),
    (0x00B5, "TLS_DHE_PSK_WITH_NULL_SHA384"), (0x00B6, "TLS_RSA_PSK_WITH_AES_128_CBC_SHA256"), (0x00B7, "TLS_RSA_PSK_WITH_AES_256_CBC_SHA384"),
    (0x00B8, "TLS_RSA_PSK_WITH_NULL_SHA256"), (0x00B9, "TLS_RSA_PSK_WITH_NULL_SHA384"), (0x00BA, "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256"),
    (0x00BB, "TLS_DH_DSS_WITH_CAMELLIA_128_CBC_SHA256"), (0x00BC, "TLS_DH_RSA_WITH_CAMELLIA_128_CBC_SHA256"),
    (0x00BD, "TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256"), (0x00BE, "TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256"),
    (0x00BF, "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256"), (0x00C0, "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256"),
    (0x00C1, "TLS_DH_DSS_WITH_CAMELLIA_256_CBC_SHA256"), (0x00C2, "TLS_DH_RSA_WITH_CAMELLIA_256_CBC_SHA256"),
    (0x00C3, "TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256"), (0x00C4, "TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256"),
    (0x00C5, "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256"), (0xC001, "TLS_ECDH_ECDSA_WITH_NULL_SHA"), (0xC002, "TLS_ECDH_ECDSA_WITH_RC4_128_SHA"),
    (0xC003, "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA"), (0xC004, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xC005, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA"), (0xC006, "TLS_ECDHE_ECDSA_WITH_NULL_SHA"), (0xC00B, "TLS_ECDH_RSA_WITH_NULL_SHA"),
    (0xC00C, "TLS_ECDH_RSA_WITH_RC4_128_SHA"), (0xC00D, "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA"), (0xC00E, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA"),
    (0xC00F, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA"), (0xC015, "TLS_ECDH_anon_WITH_NULL_SHA"), (0xC016, "TLS_ECDH_anon_WITH_RC4_128_SHA"),
    (0xC017, "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA"), (0xC025, "TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xC026, "TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA384"), (0xC029, "TLS_ECDH_RSA_WITH_AES_128_CBC_SHA256"),
    (0xC02A, "TLS_ECDH_RSA_WITH_AES_256_CBC_SHA384"), (0xC02D, "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xC02E, "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384"), (0xC031, "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256"),
    (0xC032, "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384"), (0xC033, "TLS_ECDHE_PSK_WITH_RC4_128_SHA"), (0xC034, "TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA"),
    (0xC035, "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA"), (0xC036, "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA"), (0xC037, "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256"),
    (0xC038, "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384"), (0xC039, "TLS_ECDHE_PSK_WITH_NULL_SHA"), (0xC03A, "TLS_ECDHE_PSK_WITH_NULL_SHA256"),
    (0xC03B, "TLS_ECDHE_PSK_WITH_NULL_SHA384"), (0xC03C, "TLS_RSA_WITH_ARIA_128_CBC_SHA256"), (0xC03D, "TLS_RSA_WITH_ARIA_256_CBC_SHA384"),
    (0xC03E, "TLS_DH_DSS_WITH_ARIA_128_CBC_SHA256"), (0xC03F, "TLS_DH_DSS_WITH_ARIA_256_CBC_SHA384"), (0xC040, "TLS_DH_RSA_WITH_ARIA_128_CBC_SHA256"),
    (0xC041, "TLS_DH_RSA_WITH_ARIA_256_CBC_SHA384"), (0xC042, "TLS_DHE_DSS_WITH_ARIA_128_CBC_SHA256"),
    (0xC043, "TLS_DHE_DSS_WITH_ARIA_256_CBC_SHA384"), (0xC044, "TLS_DHE_RSA_WITH_ARIA_128_CBC_SHA256"),
    (0xC045, "TLS_DHE_RSA_WITH_ARIA_256_CBC_SHA384"), (0xC046, "TLS_DH_anon_WITH_ARIA_128_CBC_SHA256"),
    (0xC047, "TLS_DH_anon_WITH_ARIA_256_CBC_SHA384"), (0xC048, "TLS_ECDHE_ECDSA_WITH_ARIA_128_CBC_SHA256"),
    (0xC049, "TLS_ECDHE_ECDSA_WITH_ARIA_256_CBC_SHA384"), (0xC04A, "TLS_ECDH_ECDSA_WITH_ARIA_128_CBC_SHA256"),
    (0xC04B, "TLS_ECDH_ECDSA_WITH_ARIA_256_CBC_SHA384"), (0xC04C, "TLS_ECDHE_RSA_WITH_ARIA_128_CBC_SHA256"),
    (0xC04D, "TLS_ECDHE_RSA_WITH_ARIA_256_CBC_SHA384"), (0xC04E, "TLS_ECDH_RSA_WITH_ARIA_128_CBC_SHA256"),
    (0xC04F, "TLS_ECDH_RSA_WITH_ARIA_256_CBC_SHA384"), (0xC050, "TLS_RSA_WITH_ARIA_128_GCM_SHA256"), (0xC051, "TLS_RSA_WITH_ARIA_256_GCM_SHA384"),
    (0xC052, "TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256"), (0xC053, "TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384"),
    (0xC054, "TLS_DH_RSA_WITH_ARIA_128_GCM_SHA256"), (0xC055, "TLS_DH_RSA_WITH_ARIA_256_GCM_SHA384"),
    (0xC056, "TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256"), (0xC057, "TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384"),
    (0xC058, "TLS_DH_DSS_WITH_ARIA_128_GCM_SHA256"), (0xC059, "TLS_DH_DSS_WITH_ARIA_256_GCM_SHA384"),
    (0xC05A, "TLS_DH_anon_WITH_ARIA_128_GCM_SHA256"), (0xC05B, "TLS_DH_anon_WITH_ARIA_256_GCM_SHA384"),
    (0xC05C, "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256"), (0xC05D, "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384"),
    (0xC05E, "TLS_ECDH_ECDSA_WITH_ARIA_128_GCM_SHA256"), (0xC05F, "TLS_ECDH_ECDSA_WITH_ARIA_256_GCM_SHA384"),
    (0xC060, "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256"), (0xC061, "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384"),
    (0xC062, "TLS_ECDH_RSA_WITH_ARIA_128_GCM_SHA256"), (0xC063, "TLS_ECDH_RSA_WITH_ARIA_256_GCM_SHA384"),
    (0xC064, "TLS_PSK_WITH_ARIA_128_CBC_SHA256"), (0xC065, "TLS_PSK_WITH_ARIA_256_CBC_SHA384"), (0xC066, "TLS_DHE_PSK_WITH_ARIA_128_CBC_SHA256"),
    (0xC067, "TLS_DHE_PSK_WITH_ARIA_256_CBC_SHA384"), (0xC068, "TLS_RSA_PSK_WITH_ARIA_128_CBC_SHA256"),
    (0xC069, "TLS_RSA_PSK_WITH_ARIA_256_CBC_SHA384"), (0xC06A, "TLS_PSK_WITH_ARIA_128_GCM_SHA256"), (0xC06B, "TLS_PSK_WITH_ARIA_256_GCM_SHA384"),
    (0xC06C, "TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256"), (0xC06D, "TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384"),
    (0xC06E, "TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256"), (0xC06F, "TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384"),
    (0xC070, "TLS_ECDHE_PSK_WITH_ARIA_128_CBC_SHA256"), (0xC071, "TLS_ECDHE_PSK_WITH_ARIA_256_CBC_SHA384"),
    (0xC072, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256"), (0xC073, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC074, "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_CBC_SHA256"), (0xC075, "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC076, "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256"), (0xC077, "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC078, "TLS_ECDH_RSA_WITH_CAMELLIA_128_CBC_SHA256"), (0xC079, "TLS_ECDH_RSA_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC07A, "TLS_RSA_WITH_CAMELLIA_128_GCM_SHA256"), (0xC07B, "TLS_RSA_WITH_CAMELLIA_256_GCM_SHA384"),
    (0xC07C, "TLS_DHE_RSA_WITH_CAMELLIA_128_GCM_SHA256"), (0xC07D, "TLS_DHE_RSA_WITH_CAMELLIA_256_GCM_SHA384"),
    (0xC07E, "TLS_DH_RSA_WITH_CAMELLIA_128_GCM_SHA256"), (0xC07F, "TLS_DH_RSA_WITH_CAMELLIA_256_GCM_SHA384"),
    (0xC080, "TLS_DHE_DSS_WITH_CAMELLIA_128_GCM_SHA256"), (0xC081, "TLS_DHE_DSS_WITH_CAMELLIA_256_GCM_SHA384"),
    (0xC082, "TLS_DH_DSS_WITH_CAMELLIA_128_GCM_SHA256"), (0xC083, "TLS_DH_DSS_WITH_CAMELLIA_256_GCM_SHA384"),
    (0xC084, "TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256"), (0xC085, "TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384"),
    (0xC086, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256"), (0xC087, "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384"),
    (0xC088, "TLS_ECDH_ECDSA_WITH_CAMELLIA_128_GCM_SHA256"), (0xC089, "TLS_ECDH_ECDSA_WITH_CAMELLIA_256_GCM_SHA384"),
    (0xC08A, "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256"), (0xC08B, "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384"),
    (0xC08C, "TLS_ECDH_RSA_WITH_CAMELLIA_128_GCM_SHA256"), (0xC08D, "TLS_ECDH_RSA_WITH_CAMELLIA_256_GCM_SHA384"),
    (0xC08E, "TLS_PSK_WITH_CAMELLIA_128_GCM_SHA256"), (0xC08F, "TLS_PSK_WITH_CAMELLIA_256_GCM_SHA384"),
    (0xC090, "TLS_DHE_PSK_WITH_CAMELLIA_128_GCM_SHA256"), (0xC091, "TLS_DHE_PSK_WITH_CAMELLIA_256_GCM_SHA384"),
    (0xC092, "TLS_RSA_PSK_WITH_CAMELLIA_128_GCM_SHA256"), (0xC093, "TLS_RSA_PSK_WITH_CAMELLIA_256_GCM_SHA384"),
    (0xC094, "TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256"), (0xC095, "TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC096, "TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256"), (0xC097, "TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC098, "TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256"), (0xC099, "TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC09A, "TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256"), (0xC09B, "TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384"),
    (0xC09C, "TLS_RSA_WITH_AES_128_CCM"), (0xC09D, "TLS_RSA_WITH_AES_256_CCM"), (0xC09E, "TLS_DHE_RSA_WITH_AES_128_CCM"),
    (0xC09F, "TLS_DHE_RSA_WITH_AES_256_CCM"), (0xC0A0, "TLS_RSA_WITH_AES_128_CCM_8"), (0xC0A1, "TLS_RSA_WITH_AES_256_CCM_8"),
    (0xC0A2, "TLS_DHE_RSA_WITH_AES_128_CCM_8"), (0xC0A3, "TLS_DHE_RSA_WITH_AES_256_CCM_8"), (0xC0A4, "TLS_PSK_WITH_AES_128_CCM"),
    (0xC0A5, "TLS_PSK_WITH_AES_256_CCM"), (0xC0A6, "TLS_DHE_PSK_WITH_AES_128_CCM"), (0xC0A7, "TLS_DHE_PSK_WITH_AES_256_CCM"),
    (0xC0A8, "TLS_PSK_WITH_AES_128_CCM_8"), (0xC0A9, "TLS_PSK_WITH_AES_256_CCM_8"), (0xC0AA, "TLS_PSK_DHE_WITH_AES_128_CCM_8"),
    (0xC0AB, "TLS_PSK_DHE_WITH_AES_256_CCM_8"), (0xC0AC, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM"), (0xC0AD, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM"),
    (0xC0AE, "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8"), (0xC0AF, "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8"),
    (0xC100, "TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC"), (0xC101, "TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC"),
    (0xC102, "TLS_GOSTR341112_256_WITH_28147_CNT_IMIT"), (0xC103, "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L"),
    (0xC104, "TLS_GOSTR341112_256_WITH_MAGMA_MGM_L"), (0xC105, "TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S"),
    (0xC106, "TLS_GOSTR341112_256_WITH_MAGMA_MGM_S"), (0xCC13, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD"),
    (0xCC14, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256_OLD"), (0xCC15, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256_OLD"),
    (0xCCAB, "TLS_PSK_WITH_CHACHA20_POLY1305_SHA256"), (0xCCAC, "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256"),
    (0xCCAD, "TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256"), (0xCCAE, "TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256"),
    (0xD001, "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256"), (0xD002, "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384"),
    (0xD003, "TLS_ECDHE_PSK_WITH_AES_128_CCM_8_SHA256"), (0xD005, "TLS_ECDHE_PSK_WITH_AES_128_CCM_SHA256"), (0xFEFE, "SSL_RSA_FIPS_WITH_DES_CBC_SHA"),
    (0xFEFF, "SSL_RSA_FIPS_WITH_3DES_EDE_CBC_SHA"), (0xFF85, "TLS_GOSTR341112_256_WITH_28147_CNT_IMIT_OLD"),
    (0xC01A, "TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA"), (0xC01B, "TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC01C, "TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA"), (0xC01D, "TLS_SRP_SHA_WITH_AES_128_CBC_SHA"), (0xC01E, "TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA"),
    (0xC01F, "TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA"), (0xC020, "TLS_SRP_SHA_WITH_AES_256_CBC_SHA"), (0xC021, "TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA"),
    (0xC022, "TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA"),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn table_has_no_repeats_and_no_signals() {
        let all: Vec<_> = TLS13_SUITES.iter().chain(SUITES).collect();
        assert_eq!(all.iter().map(|s| s.0).collect::<HashSet<_>>().len(), all.len());
        assert_eq!(all.iter().map(|s| s.1).collect::<HashSet<_>>().len(), all.len());
        assert!(!all.iter().any(|s| [0, RENEGOTIATION_SCSV, FALLBACK_SCSV, UNASSIGNED].contains(&s.0)));
        assert!(CLASSIC.iter().all(|c| SUITES.iter().any(|s| s.0 == *c)));
    }

    #[test]
    fn strengths() {
        let of = |n: &str| flaw(n).map_or(Strength::Strong, |f| f.0).name();
        for (n, want) in [
            ("TLS_AES_128_GCM_SHA256", "strong"), ("TLS_CHACHA20_POLY1305_SHA256", "strong"), ("TLS_SHA256_SHA256", "insecure"),
            ("TLS_AES_128_CCM_8_SHA256", "weak"), ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "strong"), ("TLS_DHE_RSA_WITH_AES_256_CCM", "strong"),
            ("TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "strong"), ("TLS_PSK_WITH_AES_128_GCM_SHA256", "weak"),
            ("TLS_RSA_WITH_AES_128_GCM_SHA256", "weak"), ("TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256", "weak"), ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "weak"),
            ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "weak"), ("TLS_RSA_WITH_RC4_128_SHA", "insecure"), ("TLS_RSA_WITH_DES_CBC_SHA", "insecure"),
            ("TLS_RSA_WITH_NULL_SHA256", "insecure"), ("TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA", "insecure"), ("TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA", "insecure"),
            ("TLS_DH_anon_WITH_AES_256_GCM_SHA384", "insecure"), ("TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", "weak"),
        ] {
            assert_eq!(of(n), want, "{n}");
        }
        let gcm = "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256";
        assert_eq!(weakness(gcm, Kx::Dh(2048)), None);
        assert_eq!(weakness(gcm, Kx::Dh(1024)).unwrap().0, Strength::Weak);
        assert_eq!(weakness(gcm, Kx::Dh(768)).unwrap().0, Strength::Insecure);
        assert_eq!(weakness("TLS_DHE_RSA_WITH_AES_128_CBC_SHA", Kx::Dh(512)).unwrap().1, "tiny DH group");
        assert!(forward_secret(gcm) && forward_secret("TLS_AES_128_GCM_SHA256") && !forward_secret("TLS_RSA_WITH_AES_128_GCM_SHA256"));
        for (n, want) in [("TLS_AES_128_GCM_SHA256", true), (gcm, true), ("TLS_RSA_PSK_WITH_NULL_SHA", true), ("TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA", true),
            ("TLS_DHE_PSK_WITH_NULL_SHA", false), ("TLS_SRP_SHA_WITH_AES_128_CBC_SHA", false), ("TLS_ECDH_anon_WITH_NULL_SHA", false)] { assert_eq!(needs_certificate(n), want, "{n}"); }
        assert!(!forward_secret("TLS_ECDH_ECDSA_WITH_AES_128_CBC_SHA") && !forward_secret("TLS_DH_RSA_WITH_AES_128_CBC_SHA"));
    }
}

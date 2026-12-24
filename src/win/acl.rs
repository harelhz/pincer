//! Access control lists as `icacls` prints them and as SDDL, and what they
//! allow the current user. Both forms end up in the same rule list, so there
//! is a single place that decides who may do what.
use super::parse;

// Rights that let somebody change an object of any type.
pub(super) const DELETE: u32 = 0x1_0000;
pub(super) const WRITE_DAC: u32 = 0x4_0000;
pub(super) const WRITE_OWNER: u32 = 0x8_0000;
pub(super) const TAKE: u32 = WRITE_DAC | WRITE_OWNER;
// Files; the same bits mean something else for a directory.
pub(super) const READ_DATA: u32 = 0x1;
pub(super) const WRITE_DATA: u32 = 0x2;
pub(super) const APPEND: u32 = 0x4;
pub(super) const ADD_FILE: u32 = 0x2;
pub(super) const ADD_DIR: u32 = 0x4;
pub(super) const DELETE_CHILD: u32 = 0x40;
// Registry keys.
pub(super) const SET_VALUE: u32 = 0x2;
pub(super) const CREATE_SUB_KEY: u32 = 0x4;
// Services and the service manager.
pub(super) const CHANGE_CONFIG: u32 = 0x2;
pub(super) const CREATE_SERVICE: u32 = 0x2;
pub(super) const START: u32 = 0x10;

const FILE_ALL: u32 = 0x1f_01ff;

/// What generic rights stand for depends on the type of object.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Kind { File, Key, Service }

impl Kind {
    fn expand(self, mask: u32) -> u32 {
        let (read, write, execute, all) = match self {
            Self::File => (0x12_0089, 0x12_0116, 0x12_00a0, FILE_ALL),
            Self::Key => (0x2_0019, 0x2_0006, 0x2_0019, 0xf_003f),
            Self::Service => (0x2_008d, 0x2_0002, 0x2_0170, 0xf_01ff),
        };
        [(0x8000_0000, read), (0x4000_0000, write), (0x2000_0000, execute), (0x1000_0000, all)].iter()
            .filter(|g| mask & g.0 != 0).fold(mask & 0x0fff_ffff, |m, g| m | g.1)
    }
}

/// One rule of an access list.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Ace {
    /// SID, or the name if that is all we have, in lower case.
    pub who: String,
    pub deny: bool,
    /// Only meant for new files and folders below, not for the object itself.
    pub inherit_only: bool,
    pub mask: u32,
    /// The rule as printed, for the report.
    pub text: String,
}

/// Rules in the output of `icacls <path>`.
pub(super) fn icacls(text: &str, path: &str) -> Vec<Ace> {
    text.lines().filter_map(|l| {
        // The first rule is on the same line as the path.
        let l = parse::strip_prefix(l, path).unwrap_or(l).trim();
        let (who, perms) = l.split_once(":(")?;
        let has = |x: &str| perms.split(['(', ')', ',']).any(|t| t == x);
        let mask = [
            ("F", FILE_ALL), ("M", 0x13_01bf), ("RX", 0x12_00a9), ("R", 0x12_0089), ("W", 0x12_0116), ("D", DELETE), ("DE", DELETE),
            ("RC", 0x2_0000), ("WDAC", WRITE_DAC), ("WO", WRITE_OWNER), ("S", 0x10_0000), ("RD", READ_DATA), ("WD", WRITE_DATA), ("AD", APPEND),
            ("REA", 0x8), ("WEA", 0x10), ("X", 0x20), ("DC", DELETE_CHILD), ("RA", 0x80), ("WA", 0x100),
            ("GR", 0x8000_0000), ("GW", 0x4000_0000), ("GE", 0x2000_0000), ("GA", 0x1000_0000),
        ].iter().filter(|r| has(r.0)).fold(0, |m, r| m | r.1);
        // (N) is short for "everything denied".
        let none = has("N");
        Some(Ace { who: who.trim().to_lowercase(), deny: has("DENY") || none, inherit_only: has("IO"), mask: if none { FILE_ALL } else { Kind::File.expand(mask) }, text: l.to_string() })
    }).collect()
}

/// A security descriptor in SDDL, as printed by `sc sdshow` and `Get-Acl`.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Sddl {
    pub owner: String,
    pub aces: Vec<Ace>,
}

/// None if the text holds no access list. An object without one is open to everybody, which is spelled NO_ACCESS_CONTROL.
pub(super) fn sddl(text: &str, kind: Kind) -> Option<Sddl> {
    // Tools add blank lines around it, and none of its parts contains spaces before the first rule.
    let text = text.lines().map(str::trim).find(|l| l.starts_with("O:") || l.starts_with("G:") || l.starts_with("D:"))?;
    let (mut out, mut found) = (Sddl::default(), false);
    for (part, body) in parts(text) {
        match part {
            'O' => out.owner = sid(body),
            'D' => {
                found = true;
                if body.contains("NO_ACCESS_CONTROL") {
                    out.aces.push(Ace { who: "s-1-1-0".into(), deny: false, inherit_only: false, mask: Kind::expand(kind, 0x1000_0000), text: "no access list".into() });
                }
                out.aces.extend(groups(body).filter_map(|g| ace(g, kind)));
            }
            _ => {}
        }
    }
    found.then_some(out)
}

/// The `O:`, `G:`, `D:` and `S:` parts. A colon inside a rule belongs to that rule.
fn parts(s: &str) -> Vec<(char, &str)> {
    let (mut depth, mut starts) = (0usize, Vec::new());
    let mut last = ' ';
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ':' if depth == 0 && matches!(last, 'O' | 'G' | 'D' | 'S') => starts.push((i - 1, last)),
            _ => {}
        }
        last = c;
    }
    starts.iter().enumerate().filter_map(|(n, (at, c))| Some((*c, s.get(at + 2..starts.get(n + 1).map_or(s.len(), |x| x.0))?))).collect()
}

/// The text inside each outermost pair of parentheses. Conditional rules have more of them inside.
fn groups(s: &str) -> impl Iterator<Item = &str> {
    let (mut depth, mut start) = (0usize, 0);
    s.char_indices().filter_map(move |(i, c)| {
        match c {
            '(' => { depth += 1; if depth == 1 { start = i + 1; } }
            ')' if depth > 0 => { depth -= 1; if depth == 0 { return s.get(start..i); } }
            _ => {}
        }
        None
    })
}

/// `type;flags;rights;object;inherited object;sid`, and a condition in some types.
fn ace(s: &str, kind: Kind) -> Option<Ace> {
    let f: Vec<&str> = s.splitn(7, ';').map(str::trim).collect();
    let &[typ, flags, rights, object, _, who, ref rest @ ..] = f.as_slice() else { return None };
    let deny = match typ { "A" | "OA" => false, "D" | "OD" | "XD" | "ZD" => true, _ => return None };
    // A denial with a condition may not apply, and one for a property concerns nothing we look at.
    if !object.is_empty() || (deny && !rest.is_empty()) { return None; }
    Some(Ace { who: sid(who), deny, inherit_only: codes(flags).any(|c| c == "IO"), mask: kind.expand(rights_mask(rights)?), text: format!("({s})") })
}

fn codes(s: &str) -> impl Iterator<Item = &str> { s.as_bytes().chunks(2).map(|c| std::str::from_utf8(c).unwrap_or("")) }

fn rights_mask(s: &str) -> Option<u32> {
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) { return u32::from_str_radix(h, 16).ok(); }
    if s.starts_with(|c: char| c.is_ascii_digit()) { return s.parse().ok(); }
    codes(s).try_fold(0, |m, c| Some(m | match c {
        "GA" => 0x1000_0000, "GX" => 0x2000_0000, "GW" => 0x4000_0000, "GR" => 0x8000_0000,
        "SD" => DELETE, "RC" => 0x2_0000, "WD" => WRITE_DAC, "WO" => WRITE_OWNER,
        "CC" => 0x1, "DC" => 0x2, "LC" => 0x4, "SW" => 0x8, "RP" => 0x10, "WP" => 0x20, "DT" => 0x40, "LO" => 0x80, "CR" => 0x100,
        "FA" => FILE_ALL, "FR" => 0x12_0089, "FW" => 0x12_0116, "FX" => 0x12_00a0,
        "KA" => 0xf_003f, "KR" | "KX" => 0x2_0019, "KW" => 0x2_0006,
        _ => return None,
    }))
}

/// Two-letter names of SDDL. The domain part of the SIDs with a `*` differs from place to place.
const ALIASES: &[(&str, &str)] = &[
    ("AA", "s-1-5-32-579"), ("AC", "s-1-15-2-1"), ("AN", "s-1-5-7"), ("AO", "s-1-5-32-548"), ("AP", "s-1-5-21-*-525"), ("AS", "s-1-18-1"),
    ("AU", "s-1-5-11"), ("BA", "s-1-5-32-544"), ("BG", "s-1-5-32-546"), ("BO", "s-1-5-32-551"), ("BU", "s-1-5-32-545"), ("CA", "s-1-5-21-*-517"),
    ("CD", "s-1-5-32-574"), ("CG", "s-1-3-1"), ("CN", "s-1-5-21-*-522"), ("CO", "s-1-3-0"), ("CY", "s-1-5-32-569"), ("DA", "s-1-5-21-*-512"),
    ("DC", "s-1-5-21-*-515"), ("DD", "s-1-5-21-*-516"), ("DG", "s-1-5-21-*-514"), ("DU", "s-1-5-21-*-513"), ("EA", "s-1-5-21-*-519"),
    ("ED", "s-1-5-9"), ("EK", "s-1-5-21-*-527"), ("ER", "s-1-5-32-573"), ("ES", "s-1-5-32-576"), ("HA", "s-1-5-32-578"), ("HI", "s-1-16-12288"),
    ("IS", "s-1-5-32-568"), ("IU", "s-1-5-4"), ("KA", "s-1-5-21-*-526"), ("LA", "s-1-5-21-*-500"), ("LG", "s-1-5-21-*-501"), ("LS", "s-1-5-19"),
    ("LU", "s-1-5-32-559"), ("LW", "s-1-16-4096"), ("ME", "s-1-16-8192"), ("MP", "s-1-16-8448"), ("MS", "s-1-5-32-577"), ("MU", "s-1-5-32-558"),
    ("NO", "s-1-5-32-556"), ("NS", "s-1-5-20"), ("NU", "s-1-5-2"), ("OW", "s-1-3-4"), ("PA", "s-1-5-21-*-520"), ("PO", "s-1-5-32-550"),
    ("PS", "s-1-5-10"), ("PU", "s-1-5-32-547"), ("RA", "s-1-5-32-575"), ("RC", "s-1-5-12"), ("RD", "s-1-5-32-555"), ("RE", "s-1-5-32-552"),
    ("RM", "s-1-5-32-580"), ("RO", "s-1-5-21-*-498"), ("RS", "s-1-5-21-*-553"), ("RU", "s-1-5-32-554"), ("SA", "s-1-5-21-*-518"),
    ("SI", "s-1-16-16384"), ("SO", "s-1-5-32-549"), ("SS", "s-1-18-2"), ("SU", "s-1-5-6"), ("SY", "s-1-5-18"), ("UD", "s-1-5-84-0-0-0-0-0"),
    ("WD", "s-1-1-0"), ("WR", "s-1-5-33"),
];

fn sid(s: &str) -> String {
    let s = s.trim();
    ALIASES.iter().find(|a| a.0.eq_ignore_ascii_case(s)).map_or_else(|| s.to_lowercase(), |a| a.1.to_string())
}

/// Groups that every user is in. They are only needed when `whoami` does not tell the real ones.
const ANYBODY: &[(&str, &[&str])] = &[
    ("s-1-1-0", &["everyone", "jeder", "tout le monde", "todos", "iedereen", "wszyscy", "все"]),
    ("s-1-5-32-545", &[r"builtin\users", r"vordefiniert\benutzer", r"builtin\utilisateurs", r"builtin\usuarios", r"builtin\usuários", r"builtin\gebruikers", r"builtin\użytkownicy", r"builtin\пользователи"]),
    ("s-1-5-11", &[r"nt authority\authenticated users", r"nt-autorität\authentifizierte benutzer", r"autorite nt\utilisateurs authentifiés", r"nt authority\usuarios autentificados"]),
    ("s-1-5-4", &[r"nt authority\interactive", r"nt-autorität\interaktiv", r"autorite nt\interactif"]),
];

struct Member { name: String, sid: String, admin: bool }

/// Who the current user is, as far as access lists care.
pub(super) struct Token { pub name: String, pub sid: String, groups: Vec<Member> }

impl Token {
    /// From `whoami /user` and `whoami /groups`, both as CSV without headers. The columns
    /// are the same in every language; `fallback` is the user name if whoami is blocked.
    pub(super) fn new(user: &str, groups: &str, fallback: &str) -> Self {
        let row = parse::csv(user).into_iter().find(|r| r.len() >= 2).unwrap_or_default();
        let name = row.first().map_or(fallback, String::as_str).to_lowercase();
        let sid = row.get(1).map(|s| s.to_lowercase()).unwrap_or_default();
        let member = |name: &str, sid: &str| Member { name: name.to_lowercase(), admin: trusted(&sid.to_lowercase()), sid: sid.to_lowercase() };
        let mut all = vec![member(&name, &sid)];
        all.extend(parse::csv(groups).iter().filter_map(|r| Some(member(r.first()?, r.get(2)?))));
        let known = all.len() > 1;
        let mut token = Self { name, sid, groups: all };
        // A web application is not logged on interactively, so it must not get the rights of those who are.
        // An administrator asks on behalf of everybody else.
        if !known || token.elevated() { token.groups.extend(ANYBODY.iter().flat_map(|(sid, names)| names.iter().map(|n| member(n, sid)))); }
        token
    }

    /// Whether some names came out as question marks, because the console has no such letters. No account name may contain one.
    pub(super) fn garbled(&self) -> bool { self.groups.iter().any(|g| g.name.contains('?')) }

    /// Whether the token has a group. A filtered administrator has the group too, but for denials only.
    pub(super) fn has(&self, sid: &str) -> bool { self.groups.iter().any(|g| g.sid.eq_ignore_ascii_case(sid)) }
    /// Names and SIDs of the groups, without the user.
    pub(super) fn groups(&self) -> impl Iterator<Item = (&str, &str)> { self.groups.iter().skip(1).map(|g| (g.name.as_str(), g.sid.as_str())) }
    /// Running with full administrator rights. A high integrity level alone is not enough, since every service has that.
    pub(super) fn elevated(&self) -> bool { self.sid == SYSTEM || (self.has(ADMINS) && (self.has("s-1-16-12288") || self.has("s-1-16-16384"))) }

    fn holds(&self, who: &str) -> Option<&Member> {
        let same = |g: &&Member| {
            // icacls may print the path differently from how we asked, so the first rule can have some of it in front.
            // Two names of question marks may look the same and be different groups.
            let named = |n: &str| !n.is_empty() && !n.contains('?') && who.strip_suffix(n).is_some_and(|r| r.is_empty() || (r.ends_with(' ') && parse::absolute(r)));
            (!g.sid.is_empty() && g.sid == who) || named(&g.name) || who.split_once('*').is_some_and(|(a, b)| g.sid.starts_with(a) && g.sid.ends_with(b))
        };
        self.groups.iter().find(same)
    }

    /// The rights that somebody without administrator groups gets from a list, and the rules
    /// that grant them. Like Windows, the first rule about a right decides.
    pub(super) fn granted<'a>(&self, aces: &'a [Ace]) -> (u32, Vec<&'a Ace>) { self.evaluate(aces, false) }

    fn evaluate<'a>(&self, aces: &'a [Ace], owner: bool) -> (u32, Vec<&'a Ace>) {
        let (mut yes, mut no, mut by) = (0, 0, Vec::new());
        for a in aces.iter().filter(|a| !a.inherit_only) {
            // Some(true) if the rule is for us, and Some(false) if only because we are an administrator.
            let mine = if a.who == OWNER_RIGHTS { owner.then_some(true) } else { self.holds(&a.who).map(|g| !g.admin) };
            match mine {
                Some(_) if a.deny => no |= a.mask & !yes,
                Some(true) if a.mask & !no != 0 => { yes |= a.mask & !no; by.push(a); }
                _ => {}
            }
        }
        (yes, by)
    }

    /// The same for a full descriptor. The owner of an object may always change its access list,
    /// unless there is a rule for "owner rights", which then decides.
    pub(super) fn granted_sddl<'a>(&self, sd: &'a Sddl) -> (u32, Vec<&'a Ace>) {
        let owner = self.holds(&sd.owner).is_some_and(|g| !g.admin);
        let (mut yes, by) = self.evaluate(&sd.aces, owner);
        if owner && !sd.aces.iter().any(|a| a.who == OWNER_RIGHTS && !a.inherit_only) { yes |= WRITE_DAC; }
        (yes, by)
    }
}

const OWNER_RIGHTS: &str = "s-1-3-4";

pub(super) const SYSTEM: &str = "s-1-5-18";
pub(super) const ADMINS: &str = "s-1-5-32-544";

/// Accounts that own the machine anyway, so their access is no weakness. An integrity label is no account at all.
fn trusted(sid: &str) -> bool {
    [ADMINS, SYSTEM, "s-1-5-114", "s-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"].contains(&sid)
        || sid.starts_with("s-1-16-")
        || (sid.starts_with("s-1-5-21-") && ["500", "512", "518", "519"].contains(&sid.rsplit('-').next().unwrap_or("")))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WRITE: u32 = WRITE_DATA | TAKE;
    const GROUPS: &str = "\"Everyone\",\"Well-known group\",\"S-1-1-0\",\"Mandatory group, Enabled by default, Enabled group\"\r\n\
        \"BUILTIN\\Users\",\"Alias\",\"S-1-5-32-545\",\"x\"\r\n\"NT AUTHORITY\\INTERACTIVE\",\"Well-known group\",\"S-1-5-4\",\"x\"\r\n\"NT AUTHORITY\\Authenticated Users\",\"Well-known group\",\"S-1-5-11\",\"x\"\r\n\
        \"BUILTIN\\Administrators\",\"Alias\",\"S-1-5-32-544\",\"Group used for deny only\"\r\n\
        \"CORP\\Developers\",\"Group\",\"S-1-5-21-1-2-3-1120\",\"x\"\r\n\"CORP\\Domain Admins\",\"Group\",\"S-1-5-21-1-2-3-512\",\"x\"\r\n\
        \"CORP\\Domain Users\",\"Group\",\"S-1-5-21-1-2-3-513\",\"x\"\r\n\"Mandatory Label\\Medium Mandatory Level\",\"Label\",\"S-1-16-8192\",\"\"\r\n";
    fn bob() -> Token { Token::new("\"pc\\bob\",\"S-1-5-21-1-2-3-1001\"\r\n", GROUPS, "") }
    fn can(t: &Token, rule: &str) -> bool { t.granted(&icacls(&format!("C:\\a b\\x.exe {rule}\r\n"), r"C:\a b\x.exe")).0 & WRITE != 0 }

    #[test]
    fn combined_and_single_rights() {
        let t = bob();
        for yes in ["(F)", "(I)(F)", "(M,DC)", "(I)(OI)(CI)(M,DC)", "(RX,W)", "(R,W)", "(I)(RX,W)", "(OI)(CI)(RX,W,DC)", "(I)(CI)(WD,AD,WEA,WA)", "(GR,GW)", "(RX,WDAC)", "(RX,WO)", "(GA)"] {
            assert!(can(&t, &format!(r"BUILTIN\Users:{yes}")), "{yes}");
        }
        for no in ["(RX)", "(I)(RX)", "(OI)(CI)(IO)(F)", "(I)(OI)(CI)(IO)(M)", "(AD)", "(CI)(AD)", "(R)", "(GR,GE)", "(DENY)(W)", "(N)", "(S,RD)", "(NP)(IO)(NW)"] {
            assert!(!can(&t, &format!(r"BUILTIN\Users:{no}")), "{no}");
        }
    }
    #[test]
    fn only_the_right_people_count() {
        let t = bob();
        for yes in ["Everyone", r"PC\bob", r"CORP\Developers", r"CORP\Domain Users", "S-1-5-21-1-2-3-1120", r"NT AUTHORITY\Authenticated Users"] { assert!(can(&t, &format!("{yes}:(F)")), "{yes}"); }
        for no in [r"HPC\bob", r"PC\bobby", r"BUILTIN\Administrators", r"CORP\Domain Admins", r"NT AUTHORITY\SYSTEM", r"CORP\Testers", r"OTHER\Developers", r"Mandatory Label\Medium Mandatory Level", "S-1-5-21-1-2-3-11"] {
            assert!(!can(&t, &format!("{no}:(F)")), "{no}");
        }
        // icacls printed the path in another way than we asked for it.
        assert_ne!(t.granted(&icacls("C:\\M?ller\\x.exe Everyone:(F)\r\n", r"C:\Müller\x.exe")).0 & WRITE, 0);
    }
    #[test]
    fn the_first_rule_about_a_right_wins() {
        let t = bob();
        let two = |a: &str, b: &str| t.granted(&icacls(&format!("C:\\x {a}\r\n     {b}\r\n\r\nSuccessfully processed 1 files; Failed processing 0 files\r\n"), r"C:\x")).0 & WRITE_DATA != 0;
        assert!(!two(r"BUILTIN\Users:(DENY)(W)", "Everyone:(F)"));
        assert!(two("Everyone:(F)", r"BUILTIN\Users:(DENY)(W)"));
        // Denials for a group used "for deny only" still count.
        assert!(!two(r"BUILTIN\Administrators:(DENY)(F)", "Everyone:(F)"));
    }
    #[test]
    fn languages() {
        for (groups, rule) in [
            ("\"VORDEFINIERT\\Benutzer\",\"Alias\",\"S-1-5-32-545\",\"Verbindliche Gruppe\"", r"VORDEFINIERT\Benutzer"),
            ("\"Tout le monde\",\"Groupe bien connu\",\"S-1-1-0\",\"Groupe obligatoire\"", "Tout le monde"),
            ("\"NT AUTHORITY\\Usuarios autentificados\",\"Grupo conocido\",\"S-1-5-11\",\"\"", r"NT AUTHORITY\Usuarios autentificados"),
            ("\"BUILTIN\\Käyttäjät\",\"Alias\",\"S-1-5-32-545\",\"\"", r"BUILTIN\Käyttäjät"),
            ("", r"VORDEFINIERT\Benutzer"), ("", "Jeder"), ("", r"AUTORITE NT\Utilisateurs authentifiés"),
        ] {
            let t = Token::new("\"pc\\josé\",\"S-1-5-21-1-2-3-1001\"", groups, "");
            assert!(can(&t, &format!("{rule}:(I)(M)")) && can(&t, r"PC\José:(F)"), "{rule}");
            assert!(!can(&t, r"VORDEFINIERT\Administratoren:(F)"));
        }
    }
    #[test]
    fn whoami_missing() {
        let t = Token::new("", "", r"PC\bob");
        assert!(can(&t, r"PC\bob:(F)") && can(&t, "Everyone:(F)") && !can(&t, r"BUILTIN\Administrators:(F)"));
        assert!(!can(&Token::new("", "", ""), "Nobody:(F)"));
    }

    const DEFAULT: &str = "\r\nD:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)\r\n";
    fn service(t: &Token, s: &str) -> u32 { sddl(s, Kind::Service).map_or(0, |d| t.granted_sddl(&d).0) }

    #[test]
    fn service_descriptors() {
        let t = bob();
        // The audit rule for Everyone in the default descriptor grants nothing.
        assert_eq!(service(&t, DEFAULT) & (CHANGE_CONFIG | TAKE | START), 0);
        assert_eq!(service(&t, "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)") & (CHANGE_CONFIG | TAKE | START), CHANGE_CONFIG | TAKE | START);
        assert_eq!(service(&t, "D:(A;;DCRP;;;AU)") & (CHANGE_CONFIG | START), CHANGE_CONFIG | START);
        assert_ne!(service(&t, "D:(A;;GA;;;BU)") & CHANGE_CONFIG, 0);
        assert_ne!(service(&t, "D:(A;;GW;;;BU)") & CHANGE_CONFIG, 0);
        assert_ne!(service(&t, "D:(A;;0xf01ff;;;S-1-5-21-1-2-3-1120)") & CHANGE_CONFIG, 0);
        assert_ne!(service(&t, "D:(A;;DC;;;DU)") & CHANGE_CONFIG, 0);
        assert_eq!(service(&t, "D:(A;;GA;;;BA)(A;;GA;;;DA)(A;;GA;;;SY)(A;;GA;;;SO)"), 0);
        assert_eq!(service(&t, "D:(D;;DC;;;WD)(A;;DC;;;BU)") & CHANGE_CONFIG, 0);
        assert_ne!(service(&t, "D:NO_ACCESS_CONTROL") & CHANGE_CONFIG, 0);
        assert_eq!(service(&t, "D:"), 0);
        assert_eq!(service(&t, "[SC] OpenService FAILED 5:\r\n\r\nAccess is denied.\r\n"), 0);
    }
    #[test]
    fn owners_and_keys() {
        let t = bob();
        let key = |s: &str| t.granted_sddl(&sddl(s, Kind::Key).unwrap()).0;
        assert_eq!(key("O:SYG:SYD:AI(A;CIID;KR;;;BU)(A;CIID;KA;;;BA)(A;CIID;KA;;;SY)(A;CIIOID;KA;;;CO)(A;CIID;KR;;;AC)") & (SET_VALUE | TAKE | CREATE_SUB_KEY), 0);
        assert_eq!(key("O:SYG:SYD:(A;CI;KW;;;BU)") & (SET_VALUE | CREATE_SUB_KEY), SET_VALUE | CREATE_SUB_KEY);
        assert_eq!(key("O:SYG:SYD:(A;CI;CCDCLCSWRPSDRC;;;S-1-5-4)") & (SET_VALUE | CREATE_SUB_KEY), SET_VALUE | CREATE_SUB_KEY);
        let mine = "O:S-1-5-21-1-2-3-1001G:DUD:(A;CI;KR;;;BU)";
        assert_ne!(key(mine) & WRITE_DAC, 0);
        assert_eq!(key(&format!("{mine}(A;;KR;;;OW)")) & WRITE_DAC, 0);
        assert_eq!(key("O:BAG:DUD:(A;CI;KR;;;BU)") & WRITE_DAC, 0);
        // Rights for the owner count for the owner only, and a rule for new subkeys changes nothing here.
        assert_ne!(key(&format!("{mine}(A;;KA;;;OW)")) & SET_VALUE, 0);
        assert_eq!(key("O:BAG:DUD:(A;CI;KR;;;BU)(A;;KA;;;OW)") & SET_VALUE, 0);
        assert_ne!(key(&format!("{mine}(A;CIIO;KR;;;OW)")) & WRITE_DAC, 0);
    }
    #[test]
    fn odd_descriptors() {
        // Conditions hold parentheses, semicolons and the names of other parts.
        let d = sddl(r#"O:BAD:PAI(XA;;FX;;;S-1-1-0;(@User.Title=="PM" && (@User.D:S any_of {1;2})))(A;OICI;FA;;;BA)S:(ML;;NW;;;HI)"#, Kind::File).unwrap();
        assert_eq!((d.owner.as_str(), d.aces.len(), d.aces[0].who.as_str()), (ADMINS, 1, ADMINS));
        // A conditional denial may not apply, so it must not hide what follows.
        assert_ne!(service(&bob(), "D:(XD;;DC;;;WD;(1==1))(A;;DC;;;WD)") & CHANGE_CONFIG, 0);
        for junk in ["", "D", "hello", "\u{fc}:(", "Datei nicht gefunden"] { assert!(sddl(junk, Kind::File).is_none(), "{junk}"); }
        for junk in ["D:(", "D:)(", "D:(A)", "D:(A;;;;;)", "D:(A;;QQ;;;WD)", "D:(A;;0xzz;;;WD)", "D:(A;;ü;;;WD)", "D:(;;;;;;;;;)", "D:((((A;;GA;;;WD"] {
            assert_eq!(service(&bob(), junk), 0, "{junk}");
        }
        assert!(ALIASES.is_sorted() && ALIASES.iter().all(|a| a.1.starts_with("s-1-")));
    }
}

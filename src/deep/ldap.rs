//! LDAP: the root entry, anonymous search and, on Active Directory, NTLM facts.
use super::ber::{self, Ber, ENUM, INT, OCTETS, SEQ, SET, int, tlv};
use super::wire::{Conn, text};
use super::{Job, ntlm};
use crate::report::Severity;

const ROOT: &[&str] = &[
    "defaultNamingContext", "namingContexts", "rootDomainNamingContext", "dnsHostName", "domainFunctionality",
    "domainControllerFunctionality", "supportedSASLMechanisms", "supportedExtension", "supportedCapabilities",
    "vendorName", "vendorVersion", "objectClass", "isGlobalCatalogReady",
];
const START_TLS: &str = "1.3.6.1.4.1.1466.20037";
const ACTIVE_DIRECTORY: &str = "1.2.840.113556.1.4.800";
/// Entries to ask for when testing anonymous search. A few prove the point.
const LIMIT: u32 = 10;
/// Naming contexts to test that way.
const SUFFIXES: usize = 8;

pub async fn run(j: &mut Job<'_>) -> Option<()> {
    let mut c = j.conn().await?;
    let root = search(&mut c, 1, "", 0, ROOT).await?;
    j.confirm(if j.tls { "ldaps" } else { "ldap" });
    if root.denied() { j.fact("auth", "required, even for the root entry"); return None; }
    let entry = root.entries.first();
    let get = |k: &str| -> Vec<String> {
        entry.iter().flat_map(|e| &e.attrs).filter(|(n, _)| n.eq_ignore_ascii_case(k)).flat_map(|(_, v)| v.clone()).collect()
    };
    let one = |k: &str| get(k).into_iter().next().unwrap_or_default();

    let mut bases = get("namingContexts");
    let main = Some(one("defaultNamingContext")).filter(|b| !b.is_empty()).or_else(|| bases.iter().find(|b| !b.is_empty()).cloned());
    if let Some(b) = &main {
        j.fact("base_dn", b);
        j.fact("dns_domain", dns_name(b));
    }
    j.fact("dns_hostname", one("dnsHostName"));
    bases.retain(|b| !b.is_empty() && Some(b) != main.as_ref());
    j.list("naming_contexts", &bases);
    let root_domain = one("rootDomainNamingContext");
    if Some(&root_domain) != main.as_ref() { j.fact("forest", dns_name(&root_domain)); }
    if let Some(l) = level(&one("domainFunctionality")) { j.fact("domain_level", l); }
    if let Some(l) = level(&one("domainControllerFunctionality")) { j.fact("dc_level", l); }
    let sasl = get("supportedSASLMechanisms");
    j.list("auth", &sasl);
    if !j.tls && get("supportedExtension").iter().any(|o| o == START_TLS) { j.fact("starttls", "supported"); }
    let ad = get("supportedCapabilities").iter().any(|o| o == ACTIVE_DIRECTORY);
    if ad {
        j.product("Microsoft Active Directory LDAP", "");
        if one("isGlobalCatalogReady").eq_ignore_ascii_case("true") { j.fact("global_catalog", "yes"); }
    } else if get("objectClass").iter().any(|o| o == "OpenLDAProotDSE") {
        j.product("OpenLDAP", "");
    } else {
        j.product(&one("vendorName"), &one("vendorVersion"));
    }

    // Each suffix can be a database with rules of its own, so the first one
    // being closed says nothing about the others.
    let mut readable = Vec::new();
    let mut id = 1;
    for base in main.iter().chain(&bases).take(if ad { 1 } else { SUFFIXES }) {
        id += 1;
        // "1.1" means no attributes: names alone show whether reading works.
        let Some(r) = search(&mut c, id, base, 2, &["1.1"]).await else { break };
        let (own, below): (Vec<String>, Vec<String>) = r.entries.into_iter().map(|e| e.dn).filter(|d| !d.is_empty()).partition(|d| d.eq_ignore_ascii_case(base));
        if below.is_empty() && !own.is_empty() { j.fact("base_entry", "readable without a login"); }
        readable.extend(below);
    }
    if !readable.is_empty() {
        j.fact("anonymous", "search allowed");
        j.add(Severity::Medium, "LDAP allows anonymous search",
            format!("Entries readable without a login include: {}", super::join(&readable, 400)),
            "Restrict anonymous access: 'access to * by anonymous auth' or 'require authc' in OpenLDAP, dSHeuristics in Active Directory.");
    }
    if sasl.iter().any(|m| m == "GSS-SPNEGO") {
        let r = bind_ntlm(&mut c, id + 1).await?;
        j.ntlm(&ntlm::challenge(&r)?);
    }
    None
}

/// "DC=corp,DC=local" to "corp.local". Other naming styles give nothing.
fn dns_name(dn: &str) -> String {
    let parts: Option<Vec<&str>> = dn.split(',').map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        k.eq_ignore_ascii_case("dc").then_some(v)
    }).collect();
    parts.unwrap_or_default().join(".")
}

fn level(v: &str) -> Option<&'static str> {
    Some(match v {
        "0" => "Windows 2000", "1" => "Windows Server 2003 interim", "2" => "Windows Server 2003", "3" => "Windows Server 2008",
        "4" => "Windows Server 2008 R2", "5" => "Windows Server 2012", "6" => "Windows Server 2012 R2",
        "7" => "Windows Server 2016", "10" => "Windows Server 2025", _ => return None,
    })
}

#[derive(Debug, Default)]
struct Entry { dn: String, attrs: Vec<(String, Vec<String>)> }
#[derive(Debug, Default)]
struct Found { entries: Vec<Entry>, code: i64 }
impl Found {
    /// The server wants a login first: strongerAuthRequired,
    /// inappropriateAuthentication, insufficientAccessRights or, from
    /// OpenLDAP with "require authc", unwillingToPerform.
    fn denied(&self) -> bool { self.entries.is_empty() && matches!(self.code, 8 | 48 | 50 | 53) }
}

/// Search request with filter (objectClass=*), a size limit and 5 s time limit.
fn search_request(id: u32, base: &str, scope: u32, attrs: &[&str]) -> Vec<u8> {
    let names: Vec<Vec<u8>> = attrs.iter().map(|a| tlv(OCTETS, &[a.as_bytes()])).collect();
    let names: Vec<&[u8]> = names.iter().map(Vec::as_slice).collect();
    tlv(SEQ, &[&int(INT, id), &tlv(0x63, &[
        &tlv(OCTETS, &[base.as_bytes()]), &int(ENUM, scope), &int(ENUM, 0), &int(INT, LIMIT), &int(INT, 5),
        &tlv(1, &[&[0]]), &tlv(0x87, &[b"objectClass"]), &tlv(SEQ, &names),
    ])])
}

async fn search(c: &mut Conn, id: u32, base: &str, scope: u32, attrs: &[&str]) -> Option<Found> {
    c.send(&search_request(id, base, scope, attrs)).await?;
    let mut f = Found::default();
    // Entries, perhaps a few referrals, then the result message.
    for _ in 0..64 {
        let Some(m) = ber::read(c).await else { break };
        match message(&m) {
            Some(Msg::Entry(e)) => f.entries.push(e),
            Some(Msg::Other) => {}
            Some(Msg::Done(code)) => { f.code = code; return Some(f); }
            None => break,
        }
    }
    // A reply that breaks off is still worth what it said.
    (!f.entries.is_empty()).then_some(f)
}

enum Msg { Entry(Entry), Done(i64), Other }

fn message(m: &[u8]) -> Option<Msg> {
    let mut b = Ber(m).sub(SEQ)?;
    b.int(INT)?;
    Some(match b.next()? {
        (0x64, e) => {
            let mut e = Ber(e);
            let dn = text(e.want(OCTETS)?);
            let mut attrs = Vec::new();
            for (_, a) in e.sub(SEQ)?.take(200) {
                let mut a = Ber(a);
                let (Some(name), Some(vals)) = (a.want(OCTETS), a.sub(SET)) else { continue };
                attrs.push((text(name), vals.take(200).map(|(_, v)| text(v)).collect()));
            }
            Msg::Entry(Entry { dn, attrs })
        }
        (0x65, r) => Msg::Done(Ber(r).int(ENUM)?),
        _ => Msg::Other,
    })
}

/// First step of an NTLM login. The answer describes the domain controller.
async fn bind_ntlm(c: &mut Conn, id: u32) -> Option<Vec<u8>> {
    let sasl = tlv(0xa3, &[&tlv(OCTETS, &[b"GSS-SPNEGO"]), &tlv(OCTETS, &[&ntlm::negotiate()])]);
    c.send(&tlv(SEQ, &[&int(INT, id), &tlv(0x60, &[&int(INT, 3), &tlv(OCTETS, &[]), &sasl])])).await?;
    ber::read(c).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deep::wire::tests::torture;
    #[test]
    fn reads_entries() {
        let attr = |k: &str, v: &[&str]| {
            let vals: Vec<Vec<u8>> = v.iter().map(|v| tlv(OCTETS, &[v.as_bytes()])).collect();
            tlv(SEQ, &[&tlv(OCTETS, &[k.as_bytes()]), &tlv(SET, &vals.iter().map(Vec::as_slice).collect::<Vec<_>>())])
        };
        let m = tlv(SEQ, &[&int(INT, 1), &tlv(0x64, &[&tlv(OCTETS, &[b"cn=x"]), &tlv(SEQ, &[&attr("a", &["1", "2"]), &attr("b", &[])])])]);
        let Some(Msg::Entry(e)) = message(&m) else { panic!() };
        assert_eq!((e.dn.as_str(), e.attrs.len(), e.attrs[0].1.len()), ("cn=x", 2, 2));
        torture(&m, |b| { message(b); });
    }
    #[test]
    fn domain_names() {
        assert_eq!(dns_name("DC=corp,DC=local"), "corp.local");
        assert_eq!(dns_name("dc=a, dc=b"), "a.b");
        assert_eq!(dns_name("o=example"), "");
        assert_eq!(dns_name(""), "");
    }
}

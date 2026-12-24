//! Remote Desktop: which security layers are accepted, and the NTLM facts
//! that Network Level Authentication gives away.
use super::ber::{self, OCTETS, SEQ, INT, int, tlv};
use super::wire::{Conn, Rd};
use super::{Job, ntlm};
use crate::report::Severity;

const TLS: u32 = 1;
const NLA: u32 = 2;
const NLA_REQUIRED: u32 = 5;

#[derive(Debug, PartialEq, Clone, Copy)]
enum Answer { Selected(u32), Refused(u32) }

pub async fn run(j: &mut Job<'_>) -> Option<()> {
    // The server picks one protocol per connection, so offer each alone.
    let plain = ask(j, 0).await.map(|(a, _)| a);
    let tls = ask(j, TLS).await.map(|(a, _)| a);
    let nla = ask(j, TLS | NLA).await;
    if plain.is_none() && tls.is_none() && nla.is_none() { return None; }
    j.confirm("ms-wbt-server");
    let mut layers = Vec::new();
    if plain == Some(Answer::Selected(0)) { layers.push("standard RDP".to_string()); }
    if tls == Some(Answer::Selected(TLS)) { layers.push("TLS".into()); }
    let has_nla = matches!(nla, Some((Answer::Selected(p), _)) if p & NLA != 0);
    if has_nla { layers.push("NLA (CredSSP)".into()); }
    j.list("security", &layers);
    // Only claim that it is optional when a connection without it was accepted.
    let optional = layers.len() > usize::from(has_nla);
    let required = tls == Some(Answer::Refused(NLA_REQUIRED));
    j.fact("nla", match (has_nla, required) { (_, true) => "required", (true, _) if optional => "supported, not required", (true, _) => "supported", _ => "not supported" });
    if optional {
        j.add(Severity::Low, "RDP does not require Network Level Authentication",
            format!("Accepted without a prior login: {}. Anyone can reach the logon screen, and pre-login bugs such as BlueKeep (CVE-2019-0708) stay reachable.",
                layers.iter().filter(|l| !l.starts_with("NLA")).cloned().collect::<Vec<_>>().join(", ")),
            "Require Network Level Authentication in the Remote Desktop settings or by group policy.");
    }
    if plain == Some(Answer::Selected(0)) {
        j.add(Severity::Low, "RDP accepts its old built-in encryption", "Standard RDP security does not authenticate the server, so sessions can be intercepted.",
            "Set the security layer to TLS (SecurityLayer=2).");
    }
    let (Answer::Selected(p), c) = nla? else { return None };
    if p & (TLS | NLA) == 0 { return None; }
    let mut c = j.upgrade(c).await?;
    if !has_nla { return None; }
    c.send(&ts_request(&ntlm::negotiate())).await?;
    let reply = ber::read(&mut c).await?;
    j.ntlm(&ntlm::challenge(&reply)?);
    Some(())
}

/// X.224 connection request offering `protocols`; keeps the connection open.
async fn ask(j: &Job<'_>, protocols: u32) -> Option<(Answer, Conn)> {
    let mut c = Conn::open(j.addr, j.cx.wait).await?;
    c.send(&connection_request(protocols)).await?;
    let h = c.exact(4).await?;
    let mut r = Rd::new(&h);
    if r.be16()? != 0x300 { return None; }
    let body = c.exact(usize::from(r.be16()?).checked_sub(4)?).await?;
    Some((answer(&body)?, c))
}

fn connection_request(protocols: u32) -> Vec<u8> {
    let mut m = vec![3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0];
    m.extend(protocols.to_le_bytes());
    m
}

fn answer(b: &[u8]) -> Option<Answer> {
    let mut r = Rd::new(b);
    r.skip(1)?;
    if r.u8()? != 0xd0 { return None; }
    r.skip(5)?;
    // Servers from before 2003 do not know the negotiation at all.
    let Some(kind) = r.u8() else { return Some(Answer::Selected(0)) };
    r.skip(3)?;
    let v = r.le32()?;
    match kind {
        2 => Some(Answer::Selected(v)),
        3 => Some(Answer::Refused(v)),
        _ => None,
    }
}

/// CredSSP message carrying one NTLM token.
fn ts_request(token: &[u8]) -> Vec<u8> {
    let token = tlv(SEQ, &[&tlv(SEQ, &[&tlv(0xa0, &[&tlv(OCTETS, &[token])])])]);
    tlv(SEQ, &[&tlv(0xa0, &[&int(INT, 6)]), &tlv(0xa1, &[&token])])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deep::wire::tests::torture;
    #[test]
    fn answers() {
        let b = |k: u8, v: u8| [14, 0xd0, 0, 0, 0x12, 0x34, 0, k, 0, 8, 0, v, 0, 0, 0];
        assert_eq!(answer(&b(2, 1)), Some(Answer::Selected(1)));
        assert_eq!(answer(&b(3, 5)), Some(Answer::Refused(NLA_REQUIRED)));
        assert_eq!(answer(&b(2, 1)[..7]), Some(Answer::Selected(0)));
        assert_eq!(answer(&b(2, 1)[..9]), None);
        torture(&b(2, 1), |b| { answer(b); });
        let r = connection_request(TLS);
        assert_eq!((r.len(), r[3], r[4] as usize), (19, 19, r.len() - 5));
    }
}

//! What to try first: the best leads in the order of what they are worth to this user.
use super::{Lead, When};
use crate::report::Severity::*;
use crate::ui;
use std::cmp::Reverse;
use std::collections::HashMap;

/// Most entries to show, and how many are filled up with medium ones when there are few strong leads.
const MOST: usize = 15;
const FEW: usize = 5;

/// An entry of the list: a lead, and the titles of others about the same thing.
struct Entry { lead: Lead, also: Vec<String> }
/// The best leads, and how many more strong ones there are.
pub struct Top { list: Vec<Entry>, more: usize }

fn score(l: &Lead) -> u32 {
    let base = match l.f.severity { Critical => 40, High => 30, Medium => 10, Low | Info => 0 };
    base + match l.when { When::Now => 15, When::Soon => 8, When::Later => 4, When::Maybe => 0 }
}

/// Order all leads by severity and then by how soon they pay off, and pick the best.
pub fn sort(leads: &mut [Lead]) -> Top {
    leads.sort_by(|a, b| b.f.severity.cmp(&a.f.severity).then(a.when.cmp(&b.when)));
    // A sure High is better than a Critical that needs a reboot.
    let mut best: Vec<&Lead> = leads.iter().filter(|l| l.f.severity >= Medium).collect();
    best.sort_by_key(|l| Reverse(score(l)));
    let mut top: Vec<Entry> = Vec::new();
    let mut more = 0;
    let mut place: HashMap<&str, usize> = HashMap::new();
    let mut per_kind: HashMap<(&str, &str), usize> = HashMap::new();
    for l in best {
        if !l.about.is_empty() && let Some(t) = place.get(l.about.as_str()).and_then(|i| top.get_mut(*i)) {
            if !t.also.contains(&l.f.title) && t.lead.f.title != l.f.title { t.also.push(l.f.title.clone()); }
            continue;
        }
        if l.f.severity == Medium && top.len() >= FEW { continue; }
        if top.len() >= MOST { more += 1; continue; }
        // Twenty files of one directory are one lead.
        if matches!(l.f.category.as_str(), "files" | "credentials") && let Some((dir, _)) = l.f.target.rsplit_once('/') {
            let n = per_kind.entry((&l.f.title, dir)).or_default();
            *n += 1;
            if *n > 2 { more += usize::from(l.f.severity > Medium); continue; }
        }
        place.insert(&l.about, top.len());
        top.push(Entry { lead: l.clone(), also: Vec::new() });
    }
    Top { list: top, more }
}

pub fn show(top: &Top) {
    if top.list.is_empty() { return; }
    ui::section("Look at these first");
    for (i, t) in top.list.iter().enumerate() {
        let f = &t.lead.f;
        let target = if f.target.is_empty() { String::new() } else { format!(" {}", ui::dim(&f.target)) };
        println!("{:>2}. {} {}{target}", i + 1, f.severity.tag(), ui::bold(&f.title));
        for (what, text) in [("", f.detail.as_str()), ("also: ", &t.also.iter().take(4).cloned().collect::<Vec<_>>().join("; ")), ("fix: ", f.fix.as_str())] {
            if !text.is_empty() { println!("             {}{text}", ui::dim(what)); }
        }
    }
    if top.more > 0 { println!("    {}", ui::dim(&format!("{} more of high or critical severity are in the sections above", top.more))); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Severity;
    fn lead(sev: Severity, title: &str, target: &str, when: When) -> Lead { Lead::new(sev, "files", title, "", target).when(when) }

    #[test]
    fn order_and_merging() {
        let mut l = vec![
            lead(Medium, "m", "/a/1", When::Maybe), lead(High, "sure", "/b/1", When::Now), lead(Critical, "at boot", "/c/1", When::Later), lead(Critical, "now", "/d/1", When::Now),
            lead(High, "cron", "/etc/crontab", When::Soon).about("/d/1"), lead(Info, "i", "/e/1", When::Now), lead(Low, "l", "/e/2", When::Now),
        ];
        let top = sort(&mut l).list;
        assert_eq!(top.iter().map(|t| t.lead.f.title.as_str()).collect::<Vec<_>>(), ["now", "sure", "at boot", "m"]);
        assert_eq!(top[0].also, ["cron"]);
        // The report is sorted by severity again; the order within one severity has to survive that.
        assert_eq!(l.iter().map(|l| l.f.title.as_str()).collect::<Vec<_>>(), ["now", "at boot", "sure", "cron", "m", "l", "i"]);
    }

    #[test]
    fn a_long_list_stays_short() {
        let mut l: Vec<_> = (0..500).map(|i| lead(High, "Writable program", &format!("/opt/x/{i}"), When::Maybe)).collect();
        l.push(lead(High, "other", "/opt/y/1", When::Maybe));
        l.extend((0..50).map(|i| lead(Medium, "m", &format!("/z{i}/f"), When::Maybe)));
        let top = sort(&mut l);
        assert_eq!((top.list.len(), top.more), (FEW, 498));
        assert!(top.list.iter().any(|t| t.lead.f.title == "other"));
        let mut many: Vec<_> = (0..500).map(|i| lead(Critical, "c", &format!("/x{i}/f"), When::Now)).collect();
        assert_eq!((sort(&mut many).list.len(), sort(&mut many).more), (MOST, 500 - MOST));
        assert!(sort(&mut []).list.is_empty());
    }
}

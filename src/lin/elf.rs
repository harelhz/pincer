//! What SUID programs and file capabilities tell without running anything:
//! library search paths, strings, and the capability attribute.
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// Reads a little-endian number of `len` bytes.
fn number(b: &[u8], at: usize, len: usize) -> Option<usize> { b.get(at..at.checked_add(len)?).map(|x| x.iter().rev().fold(0u64, |a, c| a << 8 | u64::from(*c)) as usize) }

/// The constant texts of a program: what lies between two zero bytes in .rodata and .data.
/// Unlike `strings` this has no names of functions, and no code that looks like text.
pub fn constants(b: &[u8]) -> Vec<&str> {
    if !b.starts_with(b"\x7fELF") || b.get(5) != Some(&1) { return vec![]; }
    let wide = b.get(4) == Some(&2);
    let n = |at: usize, len: usize| number(b, at, len);
    // Offsets of the fields: table, size of an entry, number, names; then name, offset and size within an entry.
    let (table, size, count, names, [at_offset, at_size], w) = if wide { (n(40, 8), n(58, 2), n(60, 2), n(62, 2), [24, 32], 8) } else { (n(32, 4), n(46, 2), n(48, 2), n(50, 2), [16, 20], 4) };
    let (Some(table), Some(size), Some(count), Some(names)) = (table, size, count, names) else { return vec![] };
    let section = |i: usize| {
        let h = table.checked_add(i.checked_mul(size)?)?;
        let from = n(h.checked_add(at_offset)?, w)?;
        Some((n(h, 4)?, b.get(from..from.checked_add(n(h.checked_add(at_size)?, w)?)?)?))
    };
    let Some((_, names)) = section(names) else { return vec![] };
    (0..count.min(256)).filter_map(section).filter(|(name, _)| names.get(*name..).is_some_and(|n| n.starts_with(b".rodata") || n.starts_with(b".data\0")))
        .flat_map(|(_, text)| text.split(|c| *c == 0)).filter(|t| (2..=300).contains(&t.len()) && t.iter().all(|c| (b' '..=b'~').contains(c) || *c == b'\n' || *c == b'\t'))
        .filter_map(|t| std::str::from_utf8(t).ok()).take(50_000).collect()
}

/// DT_RPATH and DT_RUNPATH of a little-endian ELF file.
pub fn runpath(b: &[u8]) -> Option<Vec<String>> {
    if !b.starts_with(b"\x7fELF") || b.get(5) != Some(&1) { return None; }
    let wide = b.get(4) == Some(&2);
    let n = |at: usize, len: usize| number(b, at, len);
    let add = |a: usize, b: usize| a.checked_add(b);
    let w = if wide { 8 } else { 4 };
    let (phoff, size, count) = if wide { (n(32, 8)?, n(54, 2)?, n(56, 2)?) } else { (n(28, 4)?, n(42, 2)?, n(44, 2)?) };
    // (type, file offset, address, size in the file)
    let seg: Vec<_> = (0..count.min(64)).filter_map(|i| {
        let h = add(phoff, i * size)?;
        if wide { Some((n(h, 4)?, n(add(h, 8)?, 8)?, n(add(h, 16)?, 8)?, n(add(h, 32)?, 8)?)) } else { Some((n(h, 4)?, n(add(h, 4)?, 4)?, n(add(h, 8)?, 4)?, n(add(h, 16)?, 4)?)) }
    }).collect();
    let dynamic = seg.iter().find(|s| s.0 == 2)?;
    let entries: Vec<_> = (0..(dynamic.3 / (2 * w)).min(4096)).map_while(|i| { let at = add(dynamic.1, i * 2 * w)?; Some((n(at, w)?, n(add(at, w)?, w)?)) }).take_while(|e| e.0 != 0).collect();
    let table = entries.iter().find(|e| e.0 == 5)?.1;
    let load = seg.iter().find(|s| s.0 == 1 && s.2 <= table && table - s.2 < s.3)?;
    let names = entries.iter().filter(|e| e.0 == 15 || e.0 == 29).filter_map(|e| {
        let at = b.get(add(add(table - load.2, load.1)?, e.1)?..)?;
        Some(String::from_utf8_lossy(&at[..at.iter().take(8192).position(|c| *c == 0)?]).into_owned())
    });
    Some(names.flat_map(|s| s.split(':').take(100).map(String::from).collect::<Vec<_>>()).collect())
}

/// Printable strings of at least four characters.
pub fn strings(b: &[u8]) -> impl Iterator<Item = &str> {
    b.split(|c| !(b' '..=b'~').contains(c)).filter(|s| (4..=300).contains(&s.len())).filter_map(|s| std::str::from_utf8(s).ok())
}

const CAPS: &[&str] = &["chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap", "linux_immutable",
    "net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace",
    "sys_pacct", "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time", "sys_tty_config", "mknod", "lease", "audit_write", "audit_control",
    "setfcap", "mac_override", "mac_admin", "syslog", "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore"];

/// Those that lead to root by themselves.
pub const STRONG: &[&str] = &["setuid", "setgid", "dac_override", "dac_read_search", "sys_admin", "sys_ptrace", "sys_module", "sys_rawio", "chown", "fowner", "setfcap"];

/// Names of the capabilities in a bit set.
pub fn cap_names(bits: u64) -> Vec<&'static str> { CAPS.iter().enumerate().filter(|(i, _)| bits >> i & 1 == 1).map(|(_, c)| *c).collect() }

/// For people: a set with everything in it is not worth a list of 41 names.
pub fn cap_list(caps: &[&str]) -> String {
    if caps.len() >= 36 { "all capabilities".into() } else { caps.iter().map(|c| format!("cap_{c}")).collect::<Vec<_>>().join(", ") }
}

/// Permitted capabilities of a file.
pub fn file_caps(p: &Path) -> Option<Vec<&'static str>> {
    let c = CString::new(p.as_os_str().as_bytes()).ok()?;
    let mut b = [0u8; 32];
    // SAFETY: valid C strings and a buffer of the stated size.
    #[cfg(target_os = "linux")]
    let n = unsafe { libc::lgetxattr(c.as_ptr(), c"security.capability".as_ptr(), b.as_mut_ptr().cast(), b.len()) };
    #[cfg(not(target_os = "linux"))]
    let n = { let _ = (&c, &mut b); -1isize };
    decode_caps(b.get(..usize::try_from(n).ok()?)?)
}

/// vfs_cap_data: a little-endian header, then permitted/inheritable pairs.
fn decode_caps(b: &[u8]) -> Option<Vec<&'static str>> {
    let w = |i: usize| Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?));
    let v = cap_names(u64::from(w(4)?) | u64::from(w(12).unwrap_or(0)) << 32);
    (!v.is_empty()).then_some(v)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    #[test]
    fn capabilities() {
        assert_eq!(decode_caps(b"\x01\0\0\x02\x80\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0").unwrap(), ["setuid"]);
        assert_eq!(decode_caps(b"\x01\0\0\x02\0\0\0\0\0\0\0\0\x80\0\0\0\0\0\0\0").unwrap(), ["bpf"]);
        assert!(decode_caps(b"\x01").is_none() && decode_caps(b"").is_none());
        assert_eq!((cap_list(&cap_names(0x1ff_ffff_ffff)).as_str(), cap_list(&cap_names(0x82)).as_str()), ("all capabilities", "cap_dac_override, cap_setuid"));
    }

    #[test]
    fn search_path_of_a_small_program() {
        // A header, a segment to load, a dynamic segment, its entries, and the names.
        let words = |w: &[u64]| w.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<u8>>();
        let mut b = b"\x7fELF\x02\x01".to_vec();
        b.resize(32, 0);
        b.extend(words(&[64]));
        b.resize(54, 0);
        b.extend([56, 0, 2, 0]);
        b.resize(64, 0);
        b.extend(words(&[1, 0, 0x1000, 0, 400, 400, 0]));
        b.extend(words(&[2, 176, 0x1000 + 176, 0, 48, 48, 0]));
        b.extend(words(&[29, 1, 5, 0x1000 + 224, 0, 0]));
        b.extend(b"\0/opt/lib:$ORIGIN/../x\0");
        assert_eq!(runpath(&b).unwrap(), ["/opt/lib", "$ORIGIN/../x"]);
        for i in 0..b.len() { for x in [0, 1, 0x7f, 0xff] { let old = std::mem::replace(&mut b[i], x); runpath(&b); b[i] = old; } }
    }

    /// A file with these texts in .rodata and .dynstr, and nothing else.
    pub fn small(wide: bool, rodata: &[u8], dynstr: &[u8]) -> Vec<u8> {
        let (head, entry, w) = if wide { (64, 64, 8) } else { (52, 40, 4) };
        let text = [&b"\0.rodata.str1.1\0.dynstr\0"[..], rodata, dynstr];
        let mut b = [&b"\x7fELF"[..], &[if wide { 2 } else { 1 }, 1]].concat();
        b.resize(head, 0);
        b.extend(text.concat());
        let put = |b: &mut Vec<u8>, at: usize, v: usize, len: usize| b[at..at + len].copy_from_slice(&v.to_le_bytes()[..len]);
        let fields = if wide { [40, 58, 60, 62] } else { [32, 46, 48, 50] };
        let table = b.len();
        put(&mut b, fields[0], table, w);
        for (f, v) in fields[1..].iter().zip([entry, 3, 0]) { put(&mut b, *f, v, 2); }
        for (i, name) in [0, 1, 16].into_iter().enumerate() {
            let h = b.len();
            b.resize(h + entry, 0);
            put(&mut b, h, name, 4);
            put(&mut b, h + if wide { 24 } else { 16 }, head + text[..i].concat().len(), w);
            put(&mut b, h + if wide { 32 } else { 20 }, text[i].len(), w);
        }
        b
    }

    #[test]
    fn constants_of_a_small_program() {
        for wide in [true, false] {
            let mut b = small(wide, b"ps\0service x start\0\x01\x02ls\0", b"system\0whoami\0");
            assert_eq!(constants(&b), ["ps", "service x start"]);
            for i in 0..b.len() { for x in [0, 1, 0x7f, 0xff] { let old = std::mem::replace(&mut b[i], x); constants(&b); b[i] = old; } }
        }
    }

    #[test]
    fn library_paths() {
        let own = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        assert!(runpath(&own).is_some_and(|r| r.iter().all(|p| !p.is_empty())), "a normal program can be read");
        // Damaged files give nothing, and nothing worse.
        for n in 0..200 { runpath(&own[..n]); constants(&own[..n]); }
        let mut bad = own[..4096.min(own.len())].to_vec();
        for i in 0..bad.len() { let old = bad[i]; bad[i] = 0xff; runpath(&bad); constants(&bad); bad[i] = old; }
        assert_eq!(strings(b"\0abc\0hello world\x01\xff/usr/bin/x\n").collect::<Vec<_>>(), ["hello world", "/usr/bin/x"]);
    }
}

//! The resolvers that Windows uses right now.
use std::ffi::{CStr, c_char};
use std::net::IpAddr;

/// IP_ADDR_STRING, a linked list.
#[repr(C)]
struct AddrString { next: *const AddrString, ip: [c_char; 16], mask: [c_char; 16], context: u32 }

/// The start of FIXED_INFO.
#[repr(C)]
struct FixedInfo { host: [c_char; 132], domain: [c_char; 132], current: *const AddrString, servers: AddrString }

#[link(name = "iphlpapi")]
unsafe extern "system" {
    fn GetNetworkParams(info: *mut FixedInfo, size: *mut u32) -> u32;
}

pub fn resolvers() -> Vec<IpAddr> {
    let mut out = Vec::new();
    let mut size = 0u32;
    unsafe {
        // The first call only tells how much room it needs. Eight-byte units keep the pointers aligned.
        GetNetworkParams(std::ptr::null_mut(), &mut size);
        if (size as usize) < size_of::<FixedInfo>() { return out; }
        let mut buf = vec![0u64; (size as usize).div_ceil(8)];
        let info = buf.as_mut_ptr().cast::<FixedInfo>();
        if GetNetworkParams(info, &mut size) != 0 { return out; }
        let mut at: *const AddrString = &raw const (*info).servers;
        while !at.is_null() && out.len() < 16 {
            if let Ok(ip) = CStr::from_ptr((*at).ip.as_ptr()).to_string_lossy().parse() { out.push(ip); }
            at = (*at).next;
        }
    }
    out
}

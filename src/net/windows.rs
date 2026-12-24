//! Windows sends a refused SYN twice more and reports the refusal only after
//! about two seconds. A scanner that waits that long, or does not, gets the
//! closed ports wrong, so each socket is told to take the first answer.
use std::os::windows::io::AsRawSocket;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use tokio::net::TcpSocket;

/// `_WSAIOW(IOC_VENDOR, 17)`
const SIO_TCP_INITIAL_RTO: u32 = 0x9800_0011;

/// TCP_INITIAL_RTO_PARAMETERS
#[repr(C)]
struct InitialRto { rtt: u16, retransmissions: u8 }

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAIoctl(s: usize, code: u32, input: *const InitialRto, input_len: u32, output: *mut u8, output_len: u32, returned: *mut u32, overlapped: *mut u8, done: *const u8) -> i32;
}

static WORKS: AtomicBool = AtomicBool::new(true);

pub fn fails_fast() -> bool { WORKS.load(Relaxed) }

pub fn fail_fast(s: &TcpSocket) {
    // The system's round-trip time, and no second SYN (understood since Windows 10 1709).
    let p = InitialRto { rtt: 0xffff, retransmissions: 0xfe };
    let mut n = 0;
    let r = unsafe {
        WSAIoctl(s.as_raw_socket() as usize, SIO_TCP_INITIAL_RTO, &p, size_of::<InitialRto>() as u32, std::ptr::null_mut(), 0, &mut n, std::ptr::null_mut(), std::ptr::null())
    };
    if r != 0 { WORKS.store(false, Relaxed); }
}

//! In-process lab servers for end-to-end tests. Everything binds to a free
//! loopback port and lives as long as the test process.
#![allow(dead_code)]
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

/// Run `handler` in its own thread for every connection.
pub fn tcp(handler: impl Fn(TcpStream) + Send + Sync + 'static) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = Arc::new(handler);
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let h = h.clone();
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            std::thread::spawn(move || h(s));
        }
    });
    addr
}

/// Send a greeting, then answer whatever arrives through `reply` until it returns nothing.
pub fn banner(greeting: &'static [u8], reply: impl Fn(&[u8]) -> Vec<u8> + Send + Sync + 'static) -> SocketAddr {
    tcp(move |mut s| {
        if s.write_all(greeting).is_err() { return; }
        let mut b = [0; 4096];
        while let Ok(n @ 1..) = s.read(&mut b) {
            let r = reply(&b[..n]);
            if r.is_empty() || s.write_all(&r).is_err() { return; }
        }
    })
}

pub fn udp(reply: impl Fn(&[u8]) -> Option<Vec<u8>> + Send + 'static) -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = s.local_addr().unwrap();
    std::thread::spawn(move || {
        let mut b = [0; 4096];
        while let Ok((n, a)) = s.recv_from(&mut b) {
            if let Some(r) = reply(&b[..n]) { let _ = s.send_to(&r, a); }
        }
    });
    addr
}

pub struct Req { pub method: String, pub path: String, pub headers: HashMap<String, String>, pub body: Vec<u8> }
#[derive(Default)]
pub struct Resp { pub status: u16, pub headers: Vec<(String, String)>, pub body: Vec<u8> }

pub fn resp(status: u16, body: impl Into<Vec<u8>>) -> Resp { Resp { status, headers: vec![], body: body.into() } }
impl Resp {
    pub fn with(mut self, k: &str, v: &str) -> Self { self.headers.push((k.into(), v.into())); self }
}

/// Keep-alive HTTP/1.1 server. `path` is the raw request target. Returns `http://127.0.0.1:port`.
pub fn http(route: impl Fn(&Req) -> Resp + Send + Sync + 'static) -> String {
    let addr = tcp(move |s| {
        let _ = s.set_nodelay(true);
        let mut out = s.try_clone().unwrap();
        let mut r = BufReader::new(s);
        loop {
            let mut line = String::new();
            if r.read_line(&mut line).unwrap_or(0) == 0 { return; }
            let mut p = line.split_whitespace();
            let (Some(method), Some(path)) = (p.next(), p.next()) else { return };
            let mut headers = HashMap::new();
            loop {
                let mut l = String::new();
                if r.read_line(&mut l).unwrap_or(0) == 0 { return; }
                let l = l.trim_end();
                if l.is_empty() { break; }
                if let Some((k, v)) = l.split_once(':') { headers.insert(k.to_lowercase(), v.trim().to_string()); }
            }
            let mut body = vec![0; headers.get("content-length").and_then(|n| n.parse().ok()).unwrap_or(0)];
            if r.read_exact(&mut body).is_err() { return; }
            let req = Req { method: method.into(), path: path.into(), headers, body };
            let a = route(&req);
            let mut h = format!("HTTP/1.1 {} X\r\nContent-Length: {}\r\n", a.status, a.body.len());
            for (k, v) in &a.headers { h += &format!("{k}: {v}\r\n"); }
            h += "\r\n";
            let mut bytes = h.into_bytes();
            if req.method != "HEAD" { bytes.extend(&a.body); }
            if out.write_all(&bytes).is_err() { return; }
        }
    });
    format!("http://{addr}")
}

pub struct Run { pub code: i32, pub out: String, pub err: String, pub json: serde_json::Value }

/// Run the real binary with `-o <temp>.json` and return output plus parsed report.
pub fn pincer(args: &[&str]) -> Run {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let f = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("r{}-{}.json", std::process::id(), N.fetch_add(1, Ordering::Relaxed)));
    let o = Command::new(env!("CARGO_BIN_EXE_pincer")).args(args).arg("-o").arg(&f).output().unwrap();
    let json = std::fs::read(&f).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let _ = std::fs::remove_file(&f);
    Run { code: o.status.code().unwrap_or(-1), out: String::from_utf8_lossy(&o.stdout).into(), err: String::from_utf8_lossy(&o.stderr).into(), json }
}

/// Titles of all findings in a report.
pub fn titles(r: &Run) -> Vec<String> {
    r.json["findings"].as_array().into_iter().flatten().map(|f| f["title"].as_str().unwrap_or("").to_string()).collect()
}

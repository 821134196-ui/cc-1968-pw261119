//! Service-level regression test for `marketd`: rejected uploads never enter
//! the catalogue and cannot slow down a listing.
//!
//! The test starts the real binary on an ephemeral port and drives it over
//! plain HTTP, so it exercises the same path operators use.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server {
    child: Child,
    addr: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().expect("local addr").port()
}

fn start() -> Server {
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let exe = env!("CARGO_BIN_EXE_marketd");
    let child = Command::new(exe)
        .arg(&addr)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn marketd");
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if TcpStream::connect(&addr).is_ok() {
            return Server { child, addr };
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("marketd did not start on {addr}");
}

fn request(addr: &str, method: &str, path: &str, body: &[u8]) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).expect("write head");
    stream.write_all(body).expect("write body");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read response");
    let text = String::from_utf8_lossy(&response).to_string();
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    (status, body)
}

fn module(locals: &[u8], results: &[u8], code: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"SVM1");
    out.extend_from_slice(&(locals.len() as u32).to_le_bytes());
    out.extend_from_slice(locals);
    out.extend_from_slice(&(results.len() as u32).to_le_bytes());
    out.extend_from_slice(results);
    out.extend_from_slice(&(code.len() as u32).to_le_bytes());
    out.extend_from_slice(code);
    out
}

fn good_module() -> Vec<u8> {
    // const 6; const 7; add_i32; ret  -> leaves i32(13)
    let code = vec![0x04, 6, 0, 0, 0, 0x04, 7, 0, 0, 0, 0x06, 0x0C];
    module(&[], &[0], &code)
}

fn bad_module() -> Vec<u8> {
    // drop on an empty stack, then ret
    module(&[], &[], &[0x01, 0x0C])
}

#[test]
fn rejected_uploads_never_publish_and_listing_stays_fast() {
    let server = start();
    let addr = server.addr.clone();

    let (status, body) = request(&addr, "POST", "/plugins/good", &good_module());
    assert_eq!(status, 201, "valid plugin publishes: {body}");
    assert!(body.contains("\"name\":\"good\""));

    let (status, body) = request(&addr, "POST", "/plugins/evil", &bad_module());
    assert_eq!(status, 422, "invalid plugin is refused: {body}");
    assert!(body.contains("underflow"), "reason is reported: {body}");

    let (status, listing) = request(&addr, "GET", "/plugins", &[]);
    assert_eq!(status, 200);
    assert!(listing.contains("good"));
    assert!(!listing.contains("evil"), "rejected plugin must not be listed");

    // Flood the server with rejected uploads, then measure a listing.
    for i in 0..500 {
        let _ = request(&addr, "POST", &format!("/plugins/junk{i}"), &bad_module());
    }
    let t0 = Instant::now();
    let (status, listing) = request(&addr, "GET", "/plugins", &[]);
    let elapsed = t0.elapsed();
    assert_eq!(status, 200);
    assert!(elapsed < Duration::from_millis(50), "listing took {elapsed:?}");
    assert!(!listing.contains("junk"), "rejected plugins must not be listed");
    assert_eq!(listing.matches("\"name\"").count(), 1, "only `good` is published");

    // Accepted plugins still execute.
    let (status, out) = request(&addr, "GET", "/plugins/good/run", &[]);
    assert_eq!(status, 200);
    assert!(out.contains("13"), "run result: {out}");

    let (status, _) = request(&addr, "GET", "/plugins/evil/run", &[]);
    assert_eq!(status, 404, "rejected plugin is not executable");
}

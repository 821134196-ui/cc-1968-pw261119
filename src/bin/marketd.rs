//! `marketd` — a minimal marketplace service over std TCP.
//!
//! Routes:
//!
//! ```text
//! GET  /plugins             list published plugins (JSON)
//! POST /plugins/<name>      body = module bytes; 201 on admission, 422 on reject
//! GET  /plugins/<name>/run  execute with the default fuel budget
//! ```
//!
//! Only accepted modules are published; rejected uploads return a reason and
//! never enter the catalogue. The listing is produced from published entries
//! only, so a flood of rejected uploads cannot slow it down.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::sync::atomic::Ordering;
use std::thread;

use stack_market::catalog::Catalog;
use stack_market::interp;
use stack_market::{admit_module, AdmissionError};

const MAX_HEADER_BYTES: usize = 8 * 1024;
const DEFAULT_FUEL: u64 = 1_000_000;
/// Bound on concurrently served uploads. Verification is CPU-bound, so this
/// keeps a flood of invalid uploads from pinning every core.
const MAX_INFLIGHT: usize = 8;

struct Request {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn read_request(stream: &mut BufReader<TcpStream>) -> std::io::Result<Request> {
    let mut line = String::new();
    stream.read_line(&mut line)?;
    let mut parts = line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_string();
    let path = parts.next().unwrap_or_default().to_string();
    if method.is_empty() || path.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "malformed request line",
        ));
    }

    let mut content_length = 0usize;
    let mut header_bytes = 0usize;
    loop {
        let mut header = String::new();
        let n = stream.read_line(&mut header)?;
        if n == 0 || header == "\r\n" || header == "\n" {
            break;
        }
        header_bytes += n;
        if header_bytes > MAX_HEADER_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "headers too large",
            ));
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad content-length")
                })?;
            }
        }
    }
    if content_length > stack_market::bytecode::MAX_FILE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "request body exceeds module size limit",
        ));
    }
    let mut body = vec![0u8; content_length];
    stream.read_exact(&mut body)?;
    Ok(Request { method, path, body })
}

fn write_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Read and discard a request head and its body, up to the size caps. Used
/// when refusing a request so the client can still read the response.
fn drain_request(stream: &mut TcpStream) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let mut content_length = 0usize;
    loop {
        let mut header = String::new();
        let n = reader.read_line(&mut header)?;
        if n == 0 || header == "\r\n" || header == "\n" {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    let to_read = content_length.min(stack_market::bytecode::MAX_FILE_BYTES);
    let mut body = vec![0u8; to_read];
    let _ = reader.read_exact(&mut body);
    Ok(())
}

fn handle(mut stream: TcpStream, catalog: Arc<Mutex<Catalog>>) {
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let request = match read_request(&mut reader) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_response(
                &mut stream,
                "400 Bad Request",
                "text/plain",
                format!("{e}\n").as_bytes(),
            );
            return;
        }
    };

    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/plugins") => {
            let cat = catalog.lock().expect("catalog mutex poisoned");
            let entries = cat.listing();
            let mut body = String::from("[");
            for (i, e) in entries.iter().enumerate() {
                if i > 0 {
                    body.push(',');
                }
                body.push_str(&format!(
                    "{{\"name\":\"{}\",\"size\":{},\"stack_slots\":{},\"instructions\":{}}}",
                    json_escape(e.name),
                    e.size,
                    e.stack_slots,
                    e.instructions
                ));
            }
            body.push(']');
            let _ = write_response(&mut stream, "200 OK", "application/json", body.as_bytes());
        }
        (method, path) if path.starts_with("/plugins/") && method == "POST" => {
            let name = &path["/plugins/".len()..];
            if name.is_empty() || name.contains('/') {
                let _ = write_response(
                    &mut stream,
                    "400 Bad Request",
                    "text/plain",
                    b"missing or invalid plugin name\n",
                );
                return;
            }
            // Verify without holding the catalogue lock: a hostile upload
            // must not block listings or other requests while it is checked.
            let bytes = request.body;
            let verdict = admit_module(&bytes);
            let mut cat = catalog.lock().expect("catalog mutex poisoned");
            match verdict {
                Ok((_module, verification)) => {
                    let p = cat
                        .publish_verified(name.to_string(), bytes, verification)
                        .expect("just published");
                    let body = format!(
                        "{{\"name\":\"{}\",\"stack_slots\":{},\"instructions\":{}}}\n",
                        json_escape(name),
                        p.stack_slots,
                        p.stats.instructions
                    );
                    let _ = write_response(&mut stream, "201 Created", "application/json", body.as_bytes());
                }
                Err(AdmissionError::Structural(e)) => {
                    cat.note_downstream_rejection("structure");
                    let body = format!("rejected: {e}\n");
                    let _ = write_response(&mut stream, "422 Unprocessable Entity", "text/plain", body.as_bytes());
                }
                Err(AdmissionError::Stack(e)) => {
                    cat.note_downstream_rejection(e.code.as_str());
                    let body = format!("rejected: {e}\n");
                    let _ = write_response(&mut stream, "422 Unprocessable Entity", "text/plain", body.as_bytes());
                }
            }
            return;
        }
        ("GET", path) if path.starts_with("/plugins/") && path.ends_with("/run") => {
            let name = &path["/plugins/".len()..path.len() - "/run".len()];
            // Copy the accepted module out of the catalogue, then run it
            // without holding the lock.
            let module = {
                let cat = catalog.lock().expect("catalog mutex poisoned");
                cat.module(name)
            };
            match module {
                Some(module) => match interp::run(&module, DEFAULT_FUEL) {
                    Ok(values) => {
                        let body = format!("{values:?}\n");
                        let _ = write_response(&mut stream, "200 OK", "text/plain", body.as_bytes());
                    }
                    Err(trap) => {
                        let body = format!("trap: {trap}\n");
                        let _ = write_response(
                            &mut stream,
                            "500 Internal Server Error",
                            "text/plain",
                            body.as_bytes(),
                        );
                    }
                },
                None => {
                    let _ = write_response(
                        &mut stream,
                        "404 Not Found",
                        "text/plain",
                        b"no such plugin\n",
                    );
                }
            }
        }
        _ => {
            let _ = write_response(&mut stream, "404 Not Found", "text/plain", b"not found\n");
        }
    }
}

fn main() {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:8765".to_string());
    let catalog = Arc::new(Mutex::new(Catalog::new()));
    let inflight = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let listener = match TcpListener::bind(&addr) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("bind {addr}: {e}");
            std::process::exit(2);
        }
    };
    println!("marketd listening on {addr}");
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let cat = Arc::clone(&catalog);
                let inflight = Arc::clone(&inflight);
                thread::spawn(move || {
                    let current = inflight
                        .fetch_add(1, Ordering::SeqCst)
                        .saturating_add(1);
                    if current > MAX_INFLIGHT {
                        // Drain the request before refusing it. Answering and
                        // closing without reading the body makes the client
                        // see a broken pipe instead of the 503.
                        let mut s = stream;
                        let _ = drain_request(&mut s);
                        let _ = write_response(
                            &mut s,
                            "503 Service Unavailable",
                            "text/plain",
                            b"too many concurrent uploads\n",
                        );
                        inflight.fetch_sub(1, Ordering::SeqCst);
                        return;
                    }
                    handle(stream, cat);
                    inflight.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) => eprintln!("accept: {e}"),
        }
    }
}

//! Phase 4 — a local **enforcing egress proxy** for `keylo shell`.
//!
//! The command and egress allowlists bound what a *keyed* broker call may do, but a sandboxed agent
//! still has a general network stack: a value it was legitimately handed (or extracted) can be POSTed
//! anywhere. This proxy turns the sandbox's egress allowlist — the union of its in-scope secrets'
//! effective rules — into a boundary the child's HTTP(S) traffic must pass: `keylo shell` points the
//! child at it via `HTTP_PROXY`/`HTTPS_PROXY`, and it allows a connection only to an allowlisted host.
//!
//! Honest scope: this is **cooperative** by default — it binds the proxy environment variables, which
//! well-behaved HTTP clients (curl, most SDKs, agents) honor, but a program can open a raw socket and
//! ignore the proxy. Making egress a *kernel* boundary (so nothing can route around the proxy) is
//! per-OS and pairs with filesystem isolation (`--isolate-fs`): Linux network namespaces, platform
//! firewall rules. The proxy is the cross-platform, testable layer under that; see
//! `docs/design/sandboxed-shell.md`.
//!
//! No new dependencies: a small blocking `CONNECT`/HTTP proxy on the standard library. It serves only
//! loopback and lives for the shell's lifetime.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

/// A running loopback egress proxy. Dropping it (or calling [`stop`](EgressProxy::stop)) tells the
/// accept loop to exit; in-flight tunnels end when their peers close.
pub struct EgressProxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    denied: Arc<AtomicU64>,
    handle: Option<JoinHandle<()>>,
}

impl EgressProxy {
    /// Binds a loopback port and starts serving. `rules` is the sandbox's egress allowlist (empty
    /// means unrestricted — but the caller should simply not start a proxy in that case). Allowed
    /// hosts are matched by [`keylo_core::egress::host_allowed`].
    pub fn start(rules: Vec<String>) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let denied = Arc::new(AtomicU64::new(0));
        let rules = Arc::new(rules);
        let (s2, d2) = (stop.clone(), denied.clone());
        let handle = std::thread::spawn(move || {
            while !s2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let (rules, denied) = (rules.clone(), d2.clone());
                        std::thread::spawn(move || {
                            let _ = handle_client(client, &rules, &denied);
                        });
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(40));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(EgressProxy { addr, stop, denied, handle: Some(handle) })
    }

    /// The `host:port` to hand clients as their proxy (always loopback).
    pub fn endpoint(&self) -> String {
        self.addr.to_string()
    }

    /// How many connections the proxy refused for being off the allowlist.
    pub fn denied_count(&self) -> u64 {
        self.denied.load(Ordering::Relaxed)
    }

    /// Stops the accept loop (idempotent).
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Reads the request head (up to the blank line) from `client`, keeping any bytes already past it.
fn read_head(client: &mut TcpStream) -> std::io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        let n = client.read(&mut byte)?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if buf.len() > 64 * 1024 {
            break; // a runaway head is not a real client
        }
    }
    let head = String::from_utf8_lossy(&buf).into_owned();
    Ok((head, Vec::new()))
}

/// The CONNECT/absolute-URI target host (lowercased, no port) and the `host:port` to dial.
fn parse_target(head: &str) -> Option<(String, String)> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    if method.eq_ignore_ascii_case("CONNECT") {
        // authority-form: host:port
        let host = target.split(':').next()?.to_ascii_lowercase();
        let dial = if target.contains(':') { target.to_string() } else { format!("{target}:443") };
        return Some((host, dial));
    }
    // Plain HTTP: absolute-form URI, else the Host header.
    if let Some(rest) = target.split("://").nth(1) {
        let authority = rest.split('/').next().unwrap_or("");
        if !authority.is_empty() {
            let host = authority.split(':').next()?.to_ascii_lowercase();
            let dial = if authority.contains(':') { authority.to_string() } else { format!("{authority}:80") };
            return Some((host, dial));
        }
    }
    let host_line = head.lines().find(|l| l.to_ascii_lowercase().starts_with("host:"))?;
    let authority = host_line[5..].trim();
    let host = authority.split(':').next()?.to_ascii_lowercase();
    let dial = if authority.contains(':') { authority.to_string() } else { format!("{authority}:80") };
    Some((host, dial))
}

fn handle_client(mut client: TcpStream, rules: &[String], denied: &AtomicU64) -> std::io::Result<()> {
    let (head, _) = read_head(&mut client)?;
    let is_connect = head.split_whitespace().next().is_some_and(|m| m.eq_ignore_ascii_case("CONNECT"));
    let Some((host, dial)) = parse_target(&head) else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return Ok(());
    };
    if !keylo_core::egress::host_allowed(rules, &host) {
        denied.fetch_add(1, Ordering::Relaxed);
        let body = format!(
            "This sandbox may only reach: {}. '{}' is off the egress allowlist.",
            keylo_core::egress::describe(rules),
            host
        );
        let _ = client.write_all(
            format!("HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).as_bytes(),
        );
        return Ok(());
    }
    let upstream = match TcpStream::connect(&dial) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return Ok(());
        }
    };
    if is_connect {
        // Tunnel: acknowledge, then relay raw bytes both ways (TLS rides over this untouched).
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    } else {
        // Plain HTTP: replay the request head we already consumed, then relay.
        let mut up = upstream.try_clone()?;
        up.write_all(head.as_bytes())?;
    }
    pump(client, upstream);
    Ok(())
}

/// Relays bytes between the two sockets until either side closes: one thread copies client→upstream,
/// this thread copies upstream→client.
fn pump(client: TcpStream, upstream: TcpStream) {
    let mut client_r = client;
    let mut upstream_r = upstream;
    let (Ok(mut client_w), Ok(mut upstream_w)) = (client_r.try_clone(), upstream_r.try_clone()) else { return };
    let t = std::thread::spawn(move || {
        let _ = copy(&mut client_r, &mut upstream_w); // client → upstream
        let _ = upstream_w.shutdown(Shutdown::Write);
    });
    let _ = copy(&mut upstream_r, &mut client_w); // upstream → client
    let _ = client_w.shutdown(Shutdown::Write);
    let _ = t.join();
}

fn copy(from: &mut TcpStream, to: &mut TcpStream) -> std::io::Result<()> {
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        to.write_all(&buf[..n])?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_until_blank(s: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        let mut b = [0u8; 1];
        while s.read(&mut b).unwrap_or(0) == 1 {
            buf.push(b[0]);
            if buf.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[test]
    fn parse_connect_and_http_targets() {
        let (h, d) = parse_target("CONNECT api.github.com:443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(h, "api.github.com");
        assert_eq!(d, "api.github.com:443");
        let (h, d) = parse_target("GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap();
        assert_eq!(h, "example.com");
        assert_eq!(d, "example.com:80");
        let (h, _) = parse_target("GET /x HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\n").unwrap();
        assert_eq!(h, "example.com");
    }

    #[test]
    fn allowlisted_host_connects_and_offlist_is_refused() {
        // A stand-in upstream the allowlist will name by its loopback host.
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = upstream.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let mut b = [0u8; 16];
                let _ = s.read(&mut b);
                let _ = s.write_all(b"pong");
                let _ = s.flush();
                // Keep the connection open until the client closes, so the reply isn't lost to an
                // early FIN racing the proxy's relay.
                let mut sink = [0u8; 64];
                let _ = s.read(&mut sink);
            }
        });
        // Allow only 127.0.0.1; the proxy should tunnel a CONNECT to it and 403 anything else.
        let proxy = EgressProxy::start(vec!["127.0.0.1".into()]).unwrap();

        let mut c = TcpStream::connect(proxy.endpoint()).unwrap();
        c.write_all(format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n", up_addr.port()).as_bytes()).unwrap();
        // Drain the full "HTTP/1.1 200 …\r\n\r\n" ack before using the tunnel.
        let ack = read_until_blank(&mut c);
        assert!(ack.starts_with("HTTP/1.1 200"), "ack was: {ack:?}");
        c.write_all(b"ping").unwrap();
        let mut pong = [0u8; 4];
        c.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"pong");

        let mut c2 = TcpStream::connect(proxy.endpoint()).unwrap();
        c2.write_all(b"CONNECT evil.example:443 HTTP/1.1\r\n\r\n").unwrap();
        let resp = read_until_blank(&mut c2);
        assert!(resp.starts_with("HTTP/1.1 403"), "resp was: {resp:?}");
        assert_eq!(proxy.denied_count(), 1);
    }
}

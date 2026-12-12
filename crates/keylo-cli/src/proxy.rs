//! Phase 4 — the **enforcing egress proxy** for `keylo shell`, plus the pieces that make it a *kernel*
//! boundary on Linux.
//!
//! The command and egress allowlists bound what a *keyed* broker call may do, but a sandboxed agent
//! still has a general network stack: a value it was legitimately handed (or extracted) can be POSTed
//! anywhere. This proxy turns the sandbox's egress allowlist — the union of its in-scope secrets'
//! effective rules — into a boundary the child's HTTP(S) traffic must pass: it allows a connection
//! only to an allowlisted host.
//!
//! Two enforcement strengths:
//!
//! - **Cooperative (every platform).** `keylo shell … --isolate-net` binds `HTTP_PROXY`/`HTTPS_PROXY`,
//!   which well-behaved HTTP clients honor — but a program can open a raw socket and ignore them.
//! - **Kernel-enforced (Linux, with `bwrap`).** The child runs under `bwrap --unshare-net`, so the
//!   kernel gives it *no network except loopback*. The proxy listens on a UNIX socket bind-mounted
//!   into the sandbox; an in-netns forwarder ([`run_bridge`]) presents it as `127.0.0.1:PORT`. Any
//!   socket the child opens to anywhere else has no route — the allowlist is enforced by the kernel,
//!   not by the child's cooperation. See `ARCHITECTURE.md, "The sandbox"`.
//!
//! No new dependencies: a small blocking `CONNECT`/HTTP proxy on the standard library, serving only
//! loopback / a private UNIX socket for the shell's lifetime.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

/// A read+write stream the proxy can relay (a TCP socket, or a UNIX socket on Linux). The relay needs
/// to split a stream across two threads and half-close each direction, so the trait adds a clone and a
/// write-shutdown over the std streams.
pub trait Duplex: Read + Write + Send + 'static {
    fn clone_box(&self) -> std::io::Result<Box<dyn Duplex>>;
    fn shutdown_write(&self);
}

impl Duplex for TcpStream {
    fn clone_box(&self) -> std::io::Result<Box<dyn Duplex>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

#[cfg(unix)]
impl Duplex for std::os::unix::net::UnixStream {
    fn clone_box(&self) -> std::io::Result<Box<dyn Duplex>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

#[cfg(windows)]
impl Duplex for keylo_platform::afunix::UnixStream {
    fn clone_box(&self) -> std::io::Result<Box<dyn Duplex>> {
        Ok(Box::new(self.clone()))
    }
    fn shutdown_write(&self) {
        keylo_platform::afunix::UnixStream::shutdown_write(self);
    }
}

/// Connections the proxy refused: a count, and an optional hook told each refused host (the shell's
/// `--events` log, so the app can show blocked attempts live).
#[derive(Default)]
pub struct Denials {
    count: AtomicU64,
    hook: std::sync::Mutex<Option<Box<dyn Fn(&str) + Send>>>,
}

impl Denials {
    fn record(&self, host: &str) {
        self.count.fetch_add(1, Ordering::Relaxed);
        if let Ok(hook) = self.hook.lock() {
            if let Some(f) = hook.as_ref() {
                f(host);
            }
        }
    }
}

/// A running egress proxy. Dropping it (or calling [`stop`](EgressProxy::stop)) tells the accept loop
/// to exit; in-flight tunnels end when their peers close.
pub struct EgressProxy {
    endpoint: String,
    unix_path: Option<std::path::PathBuf>,
    /// Windows: ends the UNIX listener's blocking accept when the proxy stops.
    #[cfg(windows)]
    closer: Option<keylo_platform::afunix::ListenerCloser>,
    stop: Arc<AtomicBool>,
    denied: Arc<Denials>,
    handle: Option<JoinHandle<()>>,
}

impl EgressProxy {
    /// Binds a loopback TCP port and starts serving. `rules` is the sandbox's egress allowlist (empty
    /// means nothing may pass).
    pub fn start(rules: Vec<String>) -> std::io::Result<Self> {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let addr: SocketAddr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let (stop, denied) = (Arc::new(AtomicBool::new(false)), Arc::new(Denials::default()));
        let rules = Arc::new(rules);
        let (s2, d2, r2) = (stop.clone(), denied.clone(), rules.clone());
        let handle = std::thread::spawn(move || loop_accept_tcp(listener, s2, d2, r2));
        Ok(EgressProxy {
            endpoint: addr.to_string(),
            unix_path: None,
            #[cfg(windows)]
            closer: None,
            stop,
            denied,
            handle: Some(handle),
        })
    }

    /// Binds a private UNIX socket at `path` and starts serving (Linux kernel-enforced mode). The
    /// socket is bind-mounted into the sandbox; the in-netns [`run_bridge`] forwards loopback TCP to it.
    #[cfg(unix)]
    pub fn start_unix(rules: Vec<String>, path: std::path::PathBuf) -> std::io::Result<Self> {
        use std::os::unix::net::UnixListener;
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path)?;
        listener.set_nonblocking(true)?;
        let (stop, denied) = (Arc::new(AtomicBool::new(false)), Arc::new(Denials::default()));
        let rules = Arc::new(rules);
        let (s2, d2, r2) = (stop.clone(), denied.clone(), rules.clone());
        let handle = std::thread::spawn(move || loop_accept_unix(listener, s2, d2, r2));
        Ok(EgressProxy {
            endpoint: path.to_string_lossy().into_owned(),
            unix_path: Some(path),
            #[cfg(windows)]
            closer: None,
            stop,
            denied,
            handle: Some(handle),
        })
    }

    /// Binds a private UNIX socket at `path` and starts serving (Windows AppContainer mode). The
    /// sandbox has no network, but may connect to a UNIX socket in a folder it's granted; the
    /// in-container `keylo __net-bridge` forwards loopback TCP to it.
    #[cfg(windows)]
    pub fn start_unix(rules: Vec<String>, path: std::path::PathBuf) -> std::io::Result<Self> {
        let listener = keylo_platform::afunix::UnixListener::bind(&path)?;
        let closer = listener.closer();
        let (stop, denied) = (Arc::new(AtomicBool::new(false)), Arc::new(Denials::default()));
        let rules = Arc::new(rules);
        let (s2, d2, r2) = (stop.clone(), denied.clone(), rules.clone());
        let handle = std::thread::spawn(move || {
            while !s2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok(client) => {
                        let (rules, denied) = (r2.clone(), d2.clone());
                        std::thread::spawn(move || handle_client(Box::new(client), &rules, &denied));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(EgressProxy { endpoint: path.to_string_lossy().into_owned(), unix_path: Some(path), closer: Some(closer), stop, denied, handle: Some(handle) })
    }

    /// The `host:port` (TCP mode) or socket path (UNIX mode) clients reach the proxy at.
    pub fn endpoint(&self) -> String {
        self.endpoint.clone()
    }

    /// How many connections the proxy refused for being off the allowlist.
    pub fn denied_count(&self) -> u64 {
        self.denied.count.load(Ordering::Relaxed)
    }

    /// Calls `hook` with the host of each connection refused from now on.
    pub fn on_deny(&self, hook: Box<dyn Fn(&str) + Send>) {
        if let Ok(mut h) = self.denied.hook.lock() {
            *h = Some(hook);
        }
    }

    /// Stops the accept loop (idempotent).
    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        #[cfg(windows)]
        if let Some(c) = self.closer.take() {
            c.close();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        if let Some(p) = &self.unix_path {
            let _ = std::fs::remove_file(p);
        }
    }
}

impl Drop for EgressProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

fn loop_accept_tcp(listener: TcpListener, stop: Arc<AtomicBool>, denied: Arc<Denials>, rules: Arc<Vec<String>>) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((client, _)) => {
                // The listener is non-blocking (so `stop` is polled); on macOS/BSD and Windows an
                // accepted socket INHERITS that, and the relay would then fail on its first empty read
                // (WouldBlock) and reset the tunnel. Each connection is served blocking on its own thread.
                if client.set_nonblocking(false).is_err() {
                    continue;
                }
                let (rules, denied) = (rules.clone(), denied.clone());
                std::thread::spawn(move || handle_client(Box::new(client), &rules, &denied));
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(40)),
            Err(_) => break,
        }
    }
}

#[cfg(unix)]
fn loop_accept_unix(
    listener: std::os::unix::net::UnixListener,
    stop: Arc<AtomicBool>,
    denied: Arc<Denials>,
    rules: Arc<Vec<String>>,
) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((client, _)) => {
                // The listener is non-blocking (so `stop` is polled); on macOS/BSD and Windows an
                // accepted socket INHERITS that, and the relay would then fail on its first empty read
                // (WouldBlock) and reset the tunnel. Each connection is served blocking on its own thread.
                if client.set_nonblocking(false).is_err() {
                    continue;
                }
                let (rules, denied) = (rules.clone(), denied.clone());
                std::thread::spawn(move || handle_client(Box::new(client), &rules, &denied));
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(40)),
            Err(_) => break,
        }
    }
}

/// Reads the request head (up to the blank line) from `client`.
fn read_head(client: &mut dyn Read) -> std::io::Result<String> {
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    loop {
        if client.read(&mut byte)? == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") || buf.len() > 64 * 1024 {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// The CONNECT/absolute-URI target host (lowercased, no port) and the `host:port` to dial.
fn parse_target(head: &str) -> Option<(String, String)> {
    let line = head.lines().next()?;
    let mut parts = line.split_whitespace();
    let method = parts.next()?;
    let target = parts.next()?;
    if method.eq_ignore_ascii_case("CONNECT") {
        let host = target.split(':').next()?.to_ascii_lowercase();
        let dial = if target.contains(':') { target.to_string() } else { format!("{target}:443") };
        return Some((host, dial));
    }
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

fn handle_client(mut client: Box<dyn Duplex>, rules: &[String], denied: &Denials) -> std::io::Result<()> {
    let head = read_head(&mut client)?;
    let is_connect = head.split_whitespace().next().is_some_and(|m| m.eq_ignore_ascii_case("CONNECT"));
    let Some((host, dial)) = parse_target(&head) else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
        return Ok(());
    };
    let port: u16 = dial.rsplit_once(':').and_then(|(_, p)| p.parse().ok()).unwrap_or(0);
    // The sandbox fails closed: an empty allowlist lets nothing out (unlike an empty *secret* policy).
    if rules.is_empty() || !keylo_core::egress::host_allowed(rules, &host, port) {
        denied.record(&host);
        let body = if rules.is_empty() {
            format!("This sandbox may not reach any host. '{host}' was blocked.")
        } else {
            format!("This sandbox may only reach: {}. '{}' is off the egress allowlist.", keylo_core::egress::describe(rules), host)
        };
        let _ = client.write_all(
            format!("HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).as_bytes(),
        );
        return Ok(());
    }
    // Resolve here and connect only to addresses the rule reaches: a name whose DNS points at this
    // machine, a private network or a metadata service isn't a way in (egress::usable_addrs).
    let resolved: Vec<std::net::SocketAddr> = match std::net::ToSocketAddrs::to_socket_addrs(dial.as_str()) {
        Ok(a) => a.collect(),
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return Ok(());
        }
    };
    let addrs = match keylo_core::egress::usable_addrs(rules, &host, resolved) {
        Ok(a) => a,
        Err(why) => {
            denied.record(&host);
            let body = format!("This sandbox may not reach that address. {why}");
            let _ = client.write_all(
                format!("HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body).as_bytes(),
            );
            return Ok(());
        }
    };
    let upstream = match TcpStream::connect(&addrs[..]) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return Ok(());
        }
    };
    if is_connect {
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    } else {
        let mut up = upstream.try_clone()?;
        up.write_all(head.as_bytes())?;
    }
    pump(client, Box::new(upstream));
    Ok(())
}

/// Relays bytes between two duplex streams until either side closes: one thread each direction. `a`
/// and `b` each keep a read handle (the original) and a write clone, so the two directions are
/// independent and each half-closes when its source ends.
fn pump(a: Box<dyn Duplex>, b: Box<dyn Duplex>) {
    let (Ok(a_w), Ok(b_w)) = (a.clone_box(), b.clone_box()) else { return };
    let (mut a_r, mut b_w) = (a, b_w); // a_r reads a; b_w writes b
    let (mut b_r, mut a_w) = (b, a_w); // b_r reads b; a_w writes a
    let t = std::thread::spawn(move || {
        let _ = copy(&mut *a_r, &mut *b_w); // a → b
        b_w.shutdown_write();
    });
    let _ = copy(&mut *b_r, &mut *a_w); // b → a
    a_w.shutdown_write();
    let _ = t.join();
}

/// Copies `from` → `to` until EOF.
fn copy<R: Read + ?Sized, W: Write + ?Sized>(from: &mut R, to: &mut W) -> std::io::Result<()> {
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

/// The in-netns forwarder (Linux kernel-enforced mode): serves `listener` (loopback TCP inside the
/// sandbox's network namespace) and forwards each connection to the proxy's UNIX socket at `unix_path`
/// (bind-mounted in). This is the *only* path out of the child's otherwise network-less namespace. The
/// caller binds the listener first so a bind failure (e.g. loopback down) surfaces clearly.
#[cfg(unix)]
pub fn serve_bridge(listener: TcpListener, unix_path: &str) -> std::io::Result<()> {
    use std::os::unix::net::UnixStream;
    let unix_path = unix_path.to_string();
    for client in listener.incoming() {
        let Ok(client) = client else { continue };
        let unix_path = unix_path.clone();
        std::thread::spawn(move || {
            if let Ok(up) = UnixStream::connect(&unix_path) {
                pump(Box::new(client), Box::new(up));
            }
        });
    }
    Ok(())
}

/// The in-container forwarder (Windows AppContainer mode): serves `listener` (loopback TCP inside the
/// container) and forwards each connection to the proxy's UNIX socket at `unix_path`, in a folder the
/// container was granted. The container has no network capability, so this is its only way out.
#[cfg(windows)]
pub fn serve_bridge(listener: TcpListener, unix_path: &str) -> std::io::Result<()> {
    let unix_path = std::path::PathBuf::from(unix_path);
    for client in listener.incoming() {
        let Ok(client) = client else { continue };
        let unix_path = unix_path.clone();
        std::thread::spawn(move || {
            if let Ok(up) = keylo_platform::afunix::UnixStream::connect(&unix_path) {
                pump(Box::new(client), Box::new(up));
            }
        });
    }
    Ok(())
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
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = upstream.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let mut b = [0u8; 16];
                let _ = s.read(&mut b);
                let _ = s.write_all(b"pong");
                let _ = s.flush();
                let mut sink = [0u8; 64];
                let _ = s.read(&mut sink);
            }
        });
        let proxy = EgressProxy::start(vec!["127.0.0.1".into()]).unwrap();

        let mut c = TcpStream::connect(proxy.endpoint()).unwrap();
        c.write_all(format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n", up_addr.port()).as_bytes()).unwrap();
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

    /// An allowed name that resolves to this machine is refused, and so is an allowed host on a port
    /// its rule doesn't name.
    #[test]
    fn a_name_pointing_at_this_machine_or_another_port_is_refused() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = upstream.local_addr().unwrap().port();
        let proxy = EgressProxy::start(vec![format!("*.localhost:{port}"), "api.github.com".into()]).unwrap();
        let ask = |line: String| {
            let mut c = TcpStream::connect(proxy.endpoint()).unwrap();
            c.write_all(line.as_bytes()).unwrap();
            let mut all = String::new();
            let _ = c.read_to_string(&mut all);
            all
        };
        let resp = ask(format!("CONNECT localhost:{port} HTTP/1.1\r\n\r\n"));
        assert!(resp.starts_with("HTTP/1.1 403") && resp.contains("points to"), "resp was: {resp:?}");
        let resp = ask("CONNECT api.github.com:22 HTTP/1.1\r\n\r\n".into());
        assert!(resp.starts_with("HTTP/1.1 403"), "resp was: {resp:?}");
        assert_eq!(proxy.denied_count(), 2);
    }

    #[test]
    fn an_empty_allowlist_lets_nothing_out() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = upstream.local_addr().unwrap().port();
        let proxy = EgressProxy::start(Vec::new()).unwrap();
        let mut c = TcpStream::connect(proxy.endpoint()).unwrap();
        c.write_all(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").as_bytes()).unwrap();
        let resp = read_until_blank(&mut c);
        assert!(resp.starts_with("HTTP/1.1 403"), "resp was: {resp:?}");
        assert_eq!(proxy.denied_count(), 1);
    }

    // A real client pauses: between connecting and sending CONNECT, and between the 200 and its first
    // TLS bytes. On macOS/Windows the accepted socket inherits the listener's non-blocking mode, so
    // without forcing it blocking the relay's first empty read (WouldBlock) tore the tunnel down.
    #[test]
    fn tunnel_survives_a_slow_client() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = upstream.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let mut b = [0u8; 4];
                if s.read_exact(&mut b).is_ok() {
                    let _ = s.write_all(b"pong");
                }
                let mut sink = [0u8; 64];
                let _ = s.read(&mut sink);
            }
        });
        let proxy = EgressProxy::start(vec!["127.0.0.1".into()]).unwrap();

        let mut c = TcpStream::connect(proxy.endpoint()).unwrap();
        std::thread::sleep(Duration::from_millis(150)); // slow to send the request
        c.write_all(format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n", up_addr.port()).as_bytes()).unwrap();
        let ack = read_until_blank(&mut c);
        assert!(ack.starts_with("HTTP/1.1 200"), "ack was: {ack:?}");
        std::thread::sleep(Duration::from_millis(150)); // slow to start the tunneled protocol
        c.write_all(b"ping").unwrap();
        c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut pong = [0u8; 4];
        c.read_exact(&mut pong).expect("the tunnel must still be up");
        assert_eq!(&pong, b"pong");
    }

    // The UNIX-socket proxy + the in-sandbox forwarder, end to end.
    #[test]
    fn unix_proxy_through_the_loopback_bridge() {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = upstream.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = upstream.accept() {
                let mut b = [0u8; 16];
                let _ = s.read(&mut b);
                let _ = s.write_all(b"pong");
                let _ = s.flush();
                let mut sink = [0u8; 64];
                let _ = s.read(&mut sink);
            }
        });
        let sock = std::env::temp_dir().join(format!("keylo-proxy-test-{}.sock", std::process::id()));
        let _proxy = EgressProxy::start_unix(vec!["127.0.0.1".into()], sock.clone()).unwrap();
        // The forwarder the sandbox would run: loopback TCP → the proxy's UNIX socket.
        let bridge = TcpListener::bind("127.0.0.1:0").unwrap();
        let bridge_addr = bridge.local_addr().unwrap();
        drop(bridge); // hand the port to run_bridge
        let sock_s = sock.to_string_lossy().into_owned();
        let bl = TcpListener::bind(bridge_addr).unwrap();
        std::thread::spawn(move || {
            let _ = serve_bridge(bl, &sock_s);
        });
        std::thread::sleep(Duration::from_millis(100));

        let mut c = TcpStream::connect(bridge_addr).unwrap();
        c.write_all(format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n\r\n", up_addr.port()).as_bytes()).unwrap();
        let ack = read_until_blank(&mut c);
        assert!(ack.starts_with("HTTP/1.1 200"), "ack was: {ack:?}");
        c.write_all(b"ping").unwrap();
        let mut pong = [0u8; 4];
        c.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"pong");
    }
}

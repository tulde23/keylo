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
//! Only the sandbox may use it: each run has its own token, given to the sandbox in the proxy's
//! address (`http://keylo:TOKEN@127.0.0.1:PORT`, which HTTP clients send as a
//! `Proxy-Authorization: Basic` header), and a request without it gets `407` — so another program on
//! this computer can't borrow the proxy (or the sandbox's allowlist) by finding its port. The UNIX
//! socket (Linux) is also made private to you; on Windows it sits in the sandbox's own temp folder.
//!
//! No new dependencies: a small blocking `CONNECT`/HTTP proxy on the standard library, serving only
//! loopback / a private UNIX socket for the shell's lifetime.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

/// The variable that hands the run's token to the in-sandbox forwarder (`keylo __net-bridge`),
/// which puts it in the proxy address it gives the agent.
pub const TOKEN_VAR: &str = "KEYLO_PROXY_TOKEN";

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
    token: String,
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
        let token = keylo_core::egress::new_proxy_token();
        let serve = Arc::new(Serve { rules, token: token.clone(), denied: denied.clone() });
        let s2 = stop.clone();
        let handle = std::thread::spawn(move || loop_accept_tcp(listener, s2, serve));
        Ok(EgressProxy {
            endpoint: addr.to_string(),
            token,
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
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        let _ = std::fs::remove_file(&path);
        // Only you may reach the socket: its folder and the socket itself are private.
        if let Some(dir) = path.parent() {
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let (stop, denied) = (Arc::new(AtomicBool::new(false)), Arc::new(Denials::default()));
        let token = keylo_core::egress::new_proxy_token();
        let serve = Arc::new(Serve { rules, token: token.clone(), denied: denied.clone() });
        let s2 = stop.clone();
        let handle = std::thread::spawn(move || loop_accept_unix(listener, s2, serve));
        Ok(EgressProxy {
            endpoint: path.to_string_lossy().into_owned(),
            token,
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
        let token = keylo_core::egress::new_proxy_token();
        let serve = Arc::new(Serve { rules, token: token.clone(), denied: denied.clone() });
        let s2 = stop.clone();
        let handle = std::thread::spawn(move || {
            while !s2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok(client) => {
                        let serve = serve.clone();
                        std::thread::spawn(move || handle_client(Box::new(client), &serve));
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(EgressProxy {
            endpoint: path.to_string_lossy().into_owned(),
            token,
            unix_path: Some(path),
            closer: Some(closer),
            stop,
            denied,
            handle: Some(handle),
        })
    }

    /// The `host:port` (TCP mode) or socket path (UNIX mode) clients reach the proxy at.
    pub fn endpoint(&self) -> String {
        self.endpoint.clone()
    }

    /// The run's token: a request must carry it (as the proxy password) to be served.
    pub fn token(&self) -> &str {
        &self.token
    }

    /// The address to give the sandbox (TCP mode): `http://keylo:TOKEN@127.0.0.1:PORT`.
    pub fn proxy_url(&self) -> String {
        keylo_core::egress::proxy_url(&self.endpoint, &self.token)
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

/// What each connection is served with: the allowlist, the run's token, and the denial count.
struct Serve {
    rules: Vec<String>,
    token: String,
    denied: Arc<Denials>,
}

fn loop_accept_tcp(listener: TcpListener, stop: Arc<AtomicBool>, serve: Arc<Serve>) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((client, _)) => {
                // The listener is non-blocking (so `stop` is polled); on macOS/BSD and Windows an
                // accepted socket INHERITS that, and the relay would then fail on its first empty read
                // (WouldBlock) and reset the tunnel. Each connection is served blocking on its own thread.
                if client.set_nonblocking(false).is_err() {
                    continue;
                }
                let serve = serve.clone();
                std::thread::spawn(move || handle_client(Box::new(client), &serve));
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
    serve: Arc<Serve>,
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
                let serve = serve.clone();
                std::thread::spawn(move || handle_client(Box::new(client), &serve));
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

/// The request head without its `Proxy-Authorization` header (it's for this proxy, not the server).
fn without_proxy_auth(head: &str) -> String {
    head.split_inclusive("\r\n")
        .filter(|l| !l.split_once(':').is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("proxy-authorization")))
        .collect()
}

fn handle_client(mut client: Box<dyn Duplex>, serve: &Serve) -> std::io::Result<()> {
    let (rules, denied) = (&serve.rules[..], &*serve.denied);
    let head = read_head(&mut client)?;
    // Only the sandbox this proxy was started for has the token.
    if !keylo_core::egress::proxy_auth_ok(&head, &serve.token) {
        let body = "This proxy serves only the Keylo sandbox that started it.";
        let _ = client.write_all(
            format!(
                "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"keylo\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        return Ok(());
    }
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
        up.write_all(without_proxy_auth(&head).as_bytes())?;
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

    /// The `Proxy-Authorization` header line for `proxy`'s token.
    fn auth(proxy: &EgressProxy) -> String {
        format!("Proxy-Authorization: Basic {}\r\n", base64(&format!("keylo:{}", proxy.token())))
    }

    fn base64(s: &str) -> String {
        use std::fmt::Write;
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in s.as_bytes().chunks(3) {
            let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
            let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
            let _ = write!(out, "{}{}", A[(n >> 18 & 63) as usize] as char, A[(n >> 12 & 63) as usize] as char);
            out.push(if c.len() > 1 { A[(n >> 6 & 63) as usize] as char } else { '=' });
            out.push(if c.len() > 2 { A[(n & 63) as usize] as char } else { '=' });
        }
        out
    }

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
        c.write_all(format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n{}\r\n", up_addr.port(), auth(&proxy)).as_bytes()).unwrap();
        let ack = read_until_blank(&mut c);
        assert!(ack.starts_with("HTTP/1.1 200"), "ack was: {ack:?}");
        c.write_all(b"ping").unwrap();
        let mut pong = [0u8; 4];
        c.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"pong");

        let mut c2 = TcpStream::connect(proxy.endpoint()).unwrap();
        c2.write_all(format!("CONNECT evil.example:443 HTTP/1.1\r\n{}\r\n", auth(&proxy)).as_bytes()).unwrap();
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
            c.write_all(line.replace("\r\n\r\n", &format!("\r\n{}\r\n", auth(&proxy))).as_bytes()).unwrap();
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
        c.write_all(format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n{}\r\n", auth(&proxy)).as_bytes()).unwrap();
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
        c.write_all(format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n{}\r\n", up_addr.port(), auth(&proxy)).as_bytes()).unwrap();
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
        let proxy = EgressProxy::start_unix(vec!["127.0.0.1".into()], sock.clone()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777, 0o600, "the socket is private");
        }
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
        c.write_all(format!("CONNECT 127.0.0.1:{} HTTP/1.1\r\n{}\r\n", up_addr.port(), auth(&proxy)).as_bytes()).unwrap();
        let ack = read_until_blank(&mut c);
        assert!(ack.starts_with("HTTP/1.1 200"), "ack was: {ack:?}");
        c.write_all(b"ping").unwrap();
        let mut pong = [0u8; 4];
        c.read_exact(&mut pong).unwrap();
        assert_eq!(&pong, b"pong");
    }
}

/// Bad-actor tests: another program on this computer borrowing the sandbox's egress proxy.
#[cfg(test)]
mod bad_actor {
    use super::*;

    fn upstream_http() -> (SocketAddr, std::sync::mpsc::Receiver<String>) {
        let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = upstream.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for s in upstream.incoming() {
                let Ok(mut s) = s else { continue };
                let head = read_head(&mut s).unwrap_or_default();
                let _ = tx.send(head);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            }
        });
        (addr, rx)
    }

    fn ask(proxy: &EgressProxy, request: &str) -> String {
        let mut c = TcpStream::connect(proxy.endpoint()).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        c.write_all(request.as_bytes()).unwrap();
        let mut all = String::new();
        let _ = c.read_to_string(&mut all);
        all
    }

    fn basic(user_pass: &str) -> String {
        use std::fmt::Write;
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in user_pass.as_bytes().chunks(3) {
            let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
            let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
            let _ = write!(out, "{}{}", A[(n >> 18 & 63) as usize] as char, A[(n >> 12 & 63) as usize] as char);
            out.push(if c.len() > 1 { A[(n >> 6 & 63) as usize] as char } else { '=' });
            out.push(if c.len() > 2 { A[(n & 63) as usize] as char } else { '=' });
        }
        out
    }

    // Attack: another program on this computer finds the proxy's port and sends its own requests
    // through it (to reach a host on the sandbox's allowlist as if it were the sandbox). Defense: a
    // request without the run's token, or with another, gets 407 and goes nowhere.
    #[test]
    fn a_request_without_the_runs_token_is_refused() {
        let (up, rx) = upstream_http();
        let proxy = EgressProxy::start(vec!["127.0.0.1".into()]).unwrap();
        let target = format!("127.0.0.1:{}", up.port());
        for header in [
            String::new(),
            format!("Proxy-Authorization: Basic {}\r\n", basic("keylo:wrong")),
            format!("Proxy-Authorization: Basic {}\r\n", basic(&format!("{}:", proxy.token()))),
            format!("Proxy-Authorization: Bearer {}\r\n", proxy.token()),
            format!("Authorization: Basic {}\r\n", basic(&format!("keylo:{}", proxy.token()))),
        ] {
            for req in [format!("CONNECT {target} HTTP/1.1\r\n{header}\r\n"), format!("GET http://{target}/ HTTP/1.1\r\nHost: {target}\r\n{header}\r\n")] {
                let resp = ask(&proxy, &req);
                assert!(resp.starts_with("HTTP/1.1 407") && resp.contains("Proxy-Authenticate: Basic"), "{req:?}: {resp:?}");
            }
        }
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err(), "nothing reached the server");
        assert_eq!(proxy.denied_count(), 0, "these aren't the sandbox's own attempts");
    }

    // Attack: the token reaching the server (a plain HTTP request forwarded with its proxy header).
    // Defense: Proxy-Authorization is removed before the request goes on.
    #[test]
    fn the_token_is_not_forwarded() {
        let (up, rx) = upstream_http();
        let proxy = EgressProxy::start(vec!["127.0.0.1".into()]).unwrap();
        let target = format!("127.0.0.1:{}", up.port());
        let resp = ask(&proxy, &format!("GET http://{target}/x HTTP/1.1\r\nHost: {target}\r\nProxy-Authorization: Basic {}\r\nAccept: */*\r\n\r\n", basic(&format!("keylo:{}", proxy.token()))));
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp:?}");
        let seen = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(!seen.to_ascii_lowercase().contains("proxy-authorization") && !seen.contains(proxy.token()), "{seen:?}");
        assert!(seen.contains("Accept: */*"), "{seen:?}");
    }

    // curl takes the proxy's user and password from its address, for plain HTTP and for a tunnel
    // (CONNECT); without them it gets 407. Skipped where curl isn't installed.
    #[test]
    fn curl_sends_the_token_from_the_proxy_address() {
        let Some(curl) = keylo_core::links::process::which("curl") else { return };
        let (up, _rx) = upstream_http();
        let proxy = EgressProxy::start(vec!["127.0.0.1".into()]).unwrap();
        let url = format!("http://127.0.0.1:{}/", up.port());
        let run = |proxy_url: &str, tunnel: bool| {
            let mut cmd = std::process::Command::new(&curl);
            cmd.args(["-s", "-o", "-", "-w", "|%{http_code}", "--max-time", "10", "--noproxy", "", "-x", proxy_url]);
            if tunnel {
                cmd.arg("--proxytunnel");
            }
            for v in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy", "no_proxy"] {
                cmd.env_remove(v);
            }
            String::from_utf8_lossy(&cmd.arg(&url).output().unwrap().stdout).into_owned()
        };
        assert!(run(&proxy.proxy_url(), false).ends_with("ok|200"), "{}", run(&proxy.proxy_url(), false));
        assert!(run(&proxy.proxy_url(), true).ends_with("ok|200"), "{}", run(&proxy.proxy_url(), true));
        let bare = format!("http://{}", proxy.endpoint());
        assert!(run(&bare, false).ends_with("|407"), "{}", run(&bare, false));
    }

    /// Which installed HTTP clients send the token from the proxy address (each must reach the
    /// server through the proxy). Node's fetch tunnels even plain HTTP, so it can't be told apart
    /// here; Node 24 with NODE_USE_ENV_PROXY=1 (which `keylo shell` sets) was checked by hand. Run by hand: `cargo test -p keylo-cli clients_send -- --ignored
    /// --nocapture`.
    #[test]
    #[ignore]
    fn clients_send_the_token_from_the_proxy_address() {
        let clients: &[(&str, &[&str])] = &[
            ("curl", &["-s", "-o", "/dev/null", "{url}"]),
            ("python3", &["-c", "import urllib.request,sys; urllib.request.urlopen(sys.argv[1]).read()", "{url}"]),
            ("python3", &["-c", "import requests,sys; requests.get(sys.argv[1])", "{url}"]),
            ("git", &["ls-remote", "{url}repo.git"]),
            ("npm", &["view", "left-pad", "--registry", "{url}"]),
            ("aws", &["s3", "ls", "--endpoint-url", "{url}", "--no-sign-request"]),
        ];
        for (program, args) in clients {
            let Some(exe) = keylo_core::links::process::which(program) else {
                println!("{program:8} not installed");
                continue;
            };
            let (up, rx) = upstream_http();
            let proxy = EgressProxy::start(vec!["127.0.0.1".into()]).unwrap();
            let url = format!("http://127.0.0.1:{}/", up.port());
            let mut cmd = std::process::Command::new(exe);
            cmd.args(args.iter().map(|a| a.replace("{url}", &url)));
            for v in ["NO_PROXY", "no_proxy"] {
                cmd.env(v, "");
            }
            for v in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
                cmd.env(v, proxy.proxy_url());
            }
            cmd.env("NODE_USE_ENV_PROXY", "1").env("GIT_TERMINAL_PROMPT", "0").current_dir(std::env::temp_dir());
            cmd.stdout(std::process::Stdio::null()).stderr(std::process::Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            // Through the proxy, a plain-HTTP request arrives in absolute form ("GET http://…");
            // a client that skipped the proxy would send "GET / HTTP/1.1".
            let head = rx.recv_timeout(Duration::from_secs(20)).unwrap_or_default();
            let reached = head.split_whitespace().nth(1).is_some_and(|t| t.starts_with("http://"));
            let _ = child.kill();
            let out = child.wait_with_output().map(|o| String::from_utf8_lossy(&o.stderr).into_owned()).unwrap_or_default();
            if !reached {
                println!("    {}", out.lines().rev().take(3).collect::<Vec<_>>().join(" / "));
            }
            println!("{program:8} {:?}: {}", args.first().unwrap_or(&""), if reached { "sent the token (reached the server through the proxy)" } else { "did NOT go through the proxy" });
        }
    }
}


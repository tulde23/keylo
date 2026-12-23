//! A local channel between the `keylo` command and the Keylo app (keylow), for runs of apps the app
//! started: a named pipe on Windows, a Unix socket in Keylo's data folder elsewhere.
//!
//! The app is the server. It holds each run's token in memory only, so nothing on disk can grant a
//! run: a program that writes files can't make one up. The command is the client. Before it sends a
//! token it checks that the process answering is the Keylo app installed beside it (`keylow`, in the
//! same folder as this `keylo`), so a program that took the pipe's name first can't collect tokens or
//! vouch for made-up ones. Same-user programs that can open Keylo's own process are out of scope, as
//! everywhere else (see the threat model).
//!
//! The app checks the other way too where it matters: a browser request (see
//! keylo_core::browser) is answered only for the `keylo` installed beside the app
//! ([`client_is_keylo`]).
//!
//! One request per connection: a line of JSON in, a line of JSON out. Each connection is answered on
//! a thread of its own, so a request that waits for you (an identity prompt) doesn't hold up others.

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};

/// The longest line either side reads.
const MAX_LINE: u64 = 64 * 1024;

/// The Keylo app expected to answer: `keylow` beside this program.
fn expected_server() -> Option<PathBuf> {
    let me = std::env::current_exe().ok()?;
    let dir = me.parent()?;
    Some(dir.join(if cfg!(windows) { "keylow.exe" } else { "keylow" }))
}

/// Whether process `pid` is the `keylo` command installed beside this program (the Keylo app).
pub fn client_is_keylo(pid: u32) -> bool {
    let Some(dir) = std::env::current_exe().ok().and_then(|me| me.parent().map(Path::to_path_buf)) else { return false };
    let keylo = dir.join(if cfg!(windows) { "keylo.exe" } else { "keylo" });
    pid != 0 && imp::image_of(pid).is_some_and(|image| same_file(&image, &keylo))
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => {
            if cfg!(windows) {
                a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy())
            } else {
                a == b
            }
        }
        _ => false,
    }
}

/// A name for this data folder's channel, so two data folders (KEYLO_HOME) never share one.
#[cfg_attr(not(windows), allow(dead_code))]
fn channel_id(data_dir: &Path) -> String {
    let text = data_dir.to_string_lossy().to_lowercase();
    hex16(&Sha256::digest(text.as_bytes()))
}

#[cfg_attr(not(windows), allow(dead_code))]
fn hex16(bytes: &[u8]) -> String {
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// Reads one request or answer line: at most `MAX_LINE` bytes, trimmed; None when empty or not
/// UTF-8. Public for the fuzz targets in fuzz/.
#[doc(hidden)]
pub fn read_line(r: impl std::io::Read) -> Option<String> {
    let mut line = String::new();
    BufReader::new(r.take(MAX_LINE)).read_line(&mut line).ok()?;
    let line = line.trim().to_string();
    (!line.is_empty()).then_some(line)
}

/// Sends one request line to the Keylo app and returns its answer. None when the app isn't running,
/// or the process answering isn't the Keylo app beside this program.
pub fn request(line: &str) -> Option<String> {
    let expected = expected_server()?;
    if !expected.is_file() {
        return None;
    }
    imp::request(&keylo_core::paths::data_dir(), &expected, line)
}

/// Serves requests until the process ends (the Keylo app calls this on a thread of its own).
/// `handle` gets each request line and the id of the process that sent it, and returns the answer.
/// Fails if another Keylo app already serves this data folder.
pub fn serve(handle: impl Fn(&str, u32) -> String + Send + Sync + 'static) -> std::io::Result<()> {
    imp::serve(&keylo_core::paths::data_dir(), Arc::new(handle))
}

type Handler = Arc<dyn Fn(&str, u32) -> String + Send + Sync>;

/// Safari's Keylo extension (macOS). Safari doesn't start programs for extensions: it hands each
/// message to the app extension inside Keylo.app (Contents/PlugIns/KeyloSafari.appex), which runs
/// sandboxed. The sandbox lets it reach only its app group's container, so the Keylo app serves a
/// second socket there. The app extension checks that the app answering is the one it's inside (its
/// code signature); the app answers only the app extension inside its own bundle.
#[cfg(target_os = "macos")]
pub mod safari {
    use super::*;

    /// Keylo's app group: the team id, then the app's bundle id. Both Keylo.app and the app
    /// extension are signed with it (packaging/macos/*.entitlements).
    pub const APP_GROUP: &str = "8R4JRSZ8KB.io.github.tulde23.keylo";

    /// The socket, in the app group's container (the app extension finds it the same way).
    pub fn socket_path() -> Option<PathBuf> {
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join("Library/Group Containers").join(APP_GROUP).join("keylo.sock"))
    }

    /// An app extension inside this app's bundle (this program is Keylo.app/Contents/MacOS/keylow).
    fn extension_program(name: &str) -> Option<PathBuf> {
        let me = std::env::current_exe().ok()?;
        let contents = me.parent()?.parent()?;
        Some(contents.join(format!("PlugIns/{name}.appex/Contents/MacOS/{name}")))
    }

    fn client_is(pid: u32, name: &str) -> bool {
        let Some(expected) = extension_program(name) else { return false };
        pid != 0 && imp::image_of(pid).is_some_and(|image| same_file(&image, &expected))
    }

    /// Whether process `pid` is Safari's app extension inside this app's bundle.
    pub fn client_is_extension(pid: u32) -> bool {
        client_is(pid, "KeyloSafari")
    }

    /// Whether process `pid` is the AutoFill app extension inside this app's bundle (the Mac's
    /// password AutoFill: packaging/macos/autofill). It shares Safari's socket.
    pub fn client_is_autofill(pid: u32) -> bool {
        client_is(pid, "KeyloAutoFill")
    }

    /// Serves Safari's requests until the process ends. Only for Keylo's usual data folder: the app
    /// extension can't know about another (KEYLO_HOME), so a second Keylo app leaves it alone.
    pub fn serve(handle: impl Fn(&str, u32) -> String + Send + Sync + 'static) -> std::io::Result<()> {
        if std::env::var_os("KEYLO_HOME").is_some() {
            return Ok(());
        }
        let path = socket_path().ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no home folder"))?;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        imp::serve_at(&path, Arc::new(handle))
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows::core::{HSTRING, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE};
    use windows::Win32::Storage::FileSystem::{FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, GetNamedPipeServerProcessId, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION};

    fn pipe_name(data_dir: &Path) -> String {
        format!(r"\\.\pipe\keylo-desktop-{}", channel_id(data_dir))
    }

    pub fn image_of(pid: u32) -> Option<PathBuf> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
            let mut buf = vec![0u16; 32_768];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len).is_ok();
            let _ = CloseHandle(h);
            ok.then(|| PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
        }
    }

    pub fn request(data_dir: &Path, expected: &Path, line: &str) -> Option<String> {
        // Every instance can be briefly taken (the server makes the next one just after a client
        // connects, and other clients may be holding theirs open): on "pipe busy", try again for a
        // moment instead of reporting that Keylo isn't open.
        let name = pipe_name(data_dir);
        let mut tries = 0;
        let mut pipe = loop {
            match OpenOptions::new().read(true).write(true).open(&name) {
                Ok(p) => break p,
                Err(e) if e.raw_os_error() == Some(231) && tries < 40 => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                Err(_) => return None,
            }
        };
        let mut pid = 0u32;
        unsafe { GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle()), &mut pid) }.ok()?;
        if !same_file(&image_of(pid)?, expected) {
            return None; // not the Keylo app: send it nothing
        }
        // The request may need a Windows Hello prompt, which only opens in front when the app may
        // take the foreground. Windows gives that right to the app you're using and to programs it
        // just started, like this one (the browser's helper, or `keylo` from your terminal), but
        // not to the Keylo app in the background: there the prompt waited, hidden, until you clicked
        // Keylo's window. Pass ours on to the app just checked, and to no other process. Without the
        // right this does nothing.
        let _ = unsafe { windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(pid) };
        pipe.write_all(format!("{line}\n").as_bytes()).ok()?;
        pipe.flush().ok()?;
        read_line(&pipe)
    }

    fn create(name: &HSTRING, first: bool) -> std::io::Result<HANDLE> {
        // The first instance claims the name, so a second Keylo app (or a program that got there
        // first) makes this fail instead of sharing the pipe.
        let flags = if first { PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE } else { PIPE_ACCESS_DUPLEX };
        let h = unsafe {
            CreateNamedPipeW(
                name,
                FILE_FLAGS_AND_ATTRIBUTES(flags.0),
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                4096,
                4096,
                0,
                None,
            )
        };
        if h == INVALID_HANDLE_VALUE { Err(std::io::Error::last_os_error()) } else { Ok(h) }
    }

    pub fn serve(data_dir: &Path, handle: Handler) -> std::io::Result<()> {
        let name = HSTRING::from(pipe_name(data_dir));
        let mut h = create(&name, true)?;
        loop {
            if let Err(e) = unsafe { ConnectNamedPipe(h, None) } {
                if e.code() != ERROR_PIPE_CONNECTED.to_hresult() {
                    let _ = unsafe { DisconnectNamedPipe(h) };
                    continue;
                }
            }
            // The next instance exists before this one closes, so the name is never free for
            // another program to take between requests.
            let next = create(&name, false)?;
            let mut client = 0u32;
            let _ = unsafe { GetNamedPipeClientProcessId(h, &mut client) };
            // Owned by the File from here: it closes the handle.
            let mut pipe = unsafe { File::from_raw_handle(h.0) };
            let handle = handle.clone();
            std::thread::spawn(move || {
                if let Some(request) = read_line(&pipe) {
                    let answer = handle(&request, client);
                    let _ = pipe.write_all(format!("{answer}\n").as_bytes());
                    let _ = pipe.flush();
                }
                let _ = unsafe { DisconnectNamedPipe(HANDLE(pipe.as_raw_handle())) };
                drop(pipe);
            });
            h = next;
        }
    }
}

#[cfg(unix)]
mod imp {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};

    fn socket_path(data_dir: &Path) -> PathBuf {
        data_dir.join("desktop.sock")
    }

    /// The other end's process id and user id.
    #[cfg(target_os = "linux")]
    fn peer(s: &UnixStream) -> Option<(u32, u32)> {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len) };
        (r == 0).then_some((cred.pid as u32, cred.uid))
    }

    #[cfg(target_os = "macos")]
    fn peer(s: &UnixStream) -> Option<(u32, u32)> {
        const SOL_LOCAL: libc::c_int = 0;
        const LOCAL_PEERPID: libc::c_int = 2;
        let mut pid: libc::pid_t = 0;
        let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let r = unsafe { libc::getsockopt(s.as_raw_fd(), SOL_LOCAL, LOCAL_PEERPID, &mut pid as *mut _ as *mut libc::c_void, &mut len) };
        let (mut uid, mut gid) = (0, 0);
        let r2 = unsafe { libc::getpeereid(s.as_raw_fd(), &mut uid, &mut gid) };
        (r == 0 && r2 == 0).then_some((pid as u32, uid))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn peer(_s: &UnixStream) -> Option<(u32, u32)> {
        None
    }

    #[cfg(target_os = "linux")]
    pub fn image_of(pid: u32) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()
    }

    #[cfg(target_os = "macos")]
    pub fn image_of(pid: u32) -> Option<PathBuf> {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let n = unsafe { libc::proc_pidpath(pid as libc::c_int, buf.as_mut_ptr() as *mut libc::c_void, buf.len() as u32) };
        (n > 0).then(|| PathBuf::from(String::from_utf8_lossy(&buf[..n as usize]).into_owned()))
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    pub fn image_of(_pid: u32) -> Option<PathBuf> {
        None
    }

    fn my_uid() -> u32 {
        unsafe { libc::geteuid() }
    }

    pub fn request(data_dir: &Path, expected: &Path, line: &str) -> Option<String> {
        let mut s = UnixStream::connect(socket_path(data_dir)).ok()?;
        let (pid, uid) = peer(&s)?;
        if uid != my_uid() || !same_file(&image_of(pid)?, expected) {
            return None; // not the Keylo app: send it nothing
        }
        s.write_all(format!("{line}\n").as_bytes()).ok()?;
        s.flush().ok()?;
        read_line(&s)
    }

    pub fn serve(data_dir: &Path, handle: Handler) -> std::io::Result<()> {
        serve_at(&socket_path(data_dir), handle)
    }

    pub fn serve_at(path: &Path, handle: Handler) -> std::io::Result<()> {
        let path = path.to_path_buf();
        // A socket left by a Keylo app that crashed. A live one answers, and then this one steps back.
        if UnixStream::connect(&path).is_ok() {
            return Err(std::io::Error::new(std::io::ErrorKind::AddrInUse, "another Keylo app is serving this data folder"));
        }
        // Can't remove it (macOS refusing the folder): say so, rather than "address in use".
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let listener = UnixListener::bind(&path)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { continue };
            let Some((pid, uid)) = peer(&s) else { continue };
            if uid != my_uid() {
                continue;
            }
            let handle = handle.clone();
            std::thread::spawn(move || {
                if let Some(request) = read_line(&s) {
                    let answer = handle(&request, pid);
                    let _ = s.write_all(format!("{answer}\n").as_bytes());
                    let _ = s.flush();
                }
            });
        }
        Ok(())
    }
}

#[cfg(not(any(windows, unix)))]
mod imp {
    use super::*;
    pub fn request(_: &Path, _: &Path, _: &str) -> Option<String> {
        None
    }
    pub fn image_of(_: u32) -> Option<PathBuf> {
        None
    }
    pub fn serve(_: &Path, _: Handler) -> std::io::Result<()> {
        Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "no desktop channel here"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_data_folder_has_its_own_channel() {
        let a = channel_id(Path::new("C:/Users/a/AppData/Roaming/Keylo"));
        let b = channel_id(Path::new("C:/Users/b/AppData/Roaming/Keylo"));
        assert_ne!(a, b);
        assert_eq!(a.len(), 16);
        // Case doesn't make a second channel for the same folder on Windows.
        assert_eq!(a, channel_id(Path::new("c:/users/a/appdata/roaming/keylo")));
    }

    #[cfg(any(windows, target_os = "linux", target_os = "macos"))]
    #[test]
    fn answers_only_reach_a_client_that_checked_the_server() {
        let dir = std::env::temp_dir().join(format!("keylo-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let served = dir.clone();
        std::thread::spawn(move || imp::serve(&served, Arc::new(|line, client| format!("{line} from {client}"))));
        let me = std::env::current_exe().unwrap();
        // The server here is this test program: a client expecting it gets an answer...
        let mut answer = None;
        for _ in 0..50 {
            answer = imp::request(&dir, &me, "hello");
            if answer.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert_eq!(answer, Some(format!("hello from {}", std::process::id())));
        // ...and a client expecting another program (the Keylo app) sends nothing and gets nothing.
        let other = dir.join(if cfg!(windows) { "keylow.exe" } else { "keylow" });
        std::fs::write(&other, b"x").unwrap();
        assert_eq!(imp::request(&dir, &other, "hello"), None);
        // A second server for the same folder is refused.
        assert!(imp::serve(&dir, Arc::new(|_, _| String::new())).is_err());
        // This test program isn't `keylo`, and no process 0 is.
        assert!(!client_is_keylo(std::process::id()));
        assert!(!client_is_keylo(0));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Adversarial tests for the local channel: an impostor answering the client, and junk, oversized
/// or idle connections at the server (see the threat model's "A compromised browser extension" and
/// the agent-access page's "a run of an app Keylo starts").
#[cfg(all(test, any(windows, target_os = "linux", target_os = "macos")))]
mod bad_actor {
    use super::*;
    use std::io::Read;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    #[cfg(windows)]
    type Conn = std::fs::File;
    #[cfg(unix)]
    type Conn = std::os::unix::net::UnixStream;

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kl-ba-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Serves `dir` with a handler that records every request line and answers `answer`; returns the
    /// record once a request from this test program gets through (then clears it).
    fn serve_recording(dir: &Path, answer: String) -> Arc<Mutex<Vec<String>>> {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = seen.clone();
        let served = dir.to_path_buf();
        std::thread::spawn(move || {
            imp::serve(
                &served,
                Arc::new(move |line: &str, _| {
                    record.lock().unwrap().push(line.to_string());
                    answer.clone()
                }),
            )
        });
        let me = std::env::current_exe().unwrap();
        let started = Instant::now();
        while imp::request(dir, &me, "ready").is_none() {
            assert!(started.elapsed() < Duration::from_secs(10), "the server didn't start");
            std::thread::sleep(Duration::from_millis(20));
        }
        seen.lock().unwrap().clear();
        seen
    }

    /// A raw connection to the server, with no identity check: what any program could open.
    fn connect(dir: &Path) -> Conn {
        let started = Instant::now();
        loop {
            #[cfg(windows)]
            let c = std::fs::OpenOptions::new().read(true).write(true).open(format!(r"\\.\pipe\keylo-desktop-{}", channel_id(dir)));
            #[cfg(unix)]
            let c = std::os::unix::net::UnixStream::connect(dir.join("desktop.sock"));
            match c {
                Ok(c) => return c,
                Err(e) => {
                    assert!(started.elapsed() < Duration::from_secs(10), "{e}");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    fn settle(seen: &Mutex<Vec<String>>, want: usize) -> Vec<String> {
        let started = Instant::now();
        while seen.lock().unwrap().len() < want && started.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        // A moment more, for anything that shouldn't have come.
        std::thread::sleep(Duration::from_millis(200));
        seen.lock().unwrap().clone()
    }

    // Attack: a program answering on the channel that isn't the Keylo app beside `keylo` (it took
    // the name first, or added an instance of its own). Defense: the client checks who answers before
    // writing, so the impostor receives not one byte of the request (or its token).
    #[test]
    fn an_impostor_server_receives_nothing() {
        let dir = folder("impostor");
        let seen = serve_recording(&dir, "ok".into());
        let keylow = dir.join(if cfg!(windows) { "keylow.exe" } else { "keylow" });
        std::fs::write(&keylow, b"not this program").unwrap();
        let token = r#"{"token":"kyb_secret-token"}"#;
        assert_eq!(imp::request(&dir, &keylow, token), None);
        // An expected program that isn't there at all: nothing either.
        assert_eq!(imp::request(&dir, &dir.join("missing"), token), None);
        assert!(settle(&seen, 1).is_empty(), "the impostor got a request");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Attack: empty, blank and non-UTF-8 lines. Defense: dropped before the handler sees them; the
    // connection just closes.
    #[test]
    fn empty_and_non_utf8_lines_never_reach_the_handler() {
        let dir = folder("junk");
        let seen = serve_recording(&dir, "answered".into());
        for junk in [&b"\n"[..], b"   \r\n", b"\xff\xfe\xfd\n", b"\xc0\x80\n", b""] {
            let mut c = connect(&dir);
            c.write_all(junk).unwrap();
            c.flush().unwrap();
            #[cfg(unix)]
            c.shutdown(std::net::Shutdown::Write).unwrap();
            #[cfg(windows)]
            if junk.is_empty() {
                drop(c);
                continue;
            }
            let mut reply = Vec::new();
            let _ = c.read_to_end(&mut reply);
            assert!(reply.is_empty(), "{junk:?} got {reply:?}");
        }
        assert!(settle(&seen, 1).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Attack: a request line far over the limit (megabytes, no newline). Defense: the server reads
    // at most 64 KiB of it, so memory stays bounded; a cut line is only ever a cut line.
    #[test]
    fn an_oversized_request_is_read_only_up_to_the_limit() {
        let dir = folder("huge");
        let seen = serve_recording(&dir, "answered".into());
        let mut c = connect(&dir);
        let writer = std::thread::spawn(move || {
            let chunk = vec![b'a'; 64 * 1024];
            for _ in 0..64 {
                if c.write_all(&chunk).is_err() {
                    break;
                }
            }
        });
        let got = settle(&seen, 1);
        assert!(got.iter().all(|l| l.len() as u64 <= MAX_LINE), "{:?}", got.iter().map(String::len).collect::<Vec<_>>());
        drop(writer);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Attack: a connection that opens and never sends (a slow-loris). Defense: each connection has a
    // thread of its own, so the next request is still answered.
    #[test]
    fn an_idle_connection_does_not_block_others() {
        let dir = folder("idle");
        let seen = serve_recording(&dir, "answered".into());
        let idle: Vec<Conn> = (0..4).map(|_| connect(&dir)).collect();
        let me = std::env::current_exe().unwrap();
        assert_eq!(imp::request(&dir, &me, "next").as_deref(), Some("answered"));
        assert_eq!(settle(&seen, 1), vec!["next".to_string()]);
        drop(idle);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Attack: an answer far over the limit. Defense: the client reads at most 64 KiB of it and
    // returns; it doesn't buffer the rest or wait for it.
    #[test]
    fn an_oversized_answer_is_read_only_up_to_the_limit() {
        let dir = folder("bigreply");
        let _seen = serve_recording(&dir, "b".repeat(4 * 1024 * 1024));
        let me = std::env::current_exe().unwrap();
        let answer = imp::request(&dir, &me, "x").unwrap();
        assert!(answer.len() as u64 <= MAX_LINE, "{}", answer.len());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Attack: another user on the machine opening the socket. Defense: the socket is the owner's
    // only (0600), and the server answers only its own user.
    #[cfg(unix)]
    #[test]
    fn the_socket_is_private_to_its_owner() {
        use std::os::unix::fs::PermissionsExt;
        let dir = folder("perm");
        let _seen = serve_recording(&dir, "ok".into());
        let mode = std::fs::metadata(dir.join("desktop.sock")).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "{mode:o}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

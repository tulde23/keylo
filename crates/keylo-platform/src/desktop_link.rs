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

fn read_line(r: impl std::io::Read) -> Option<String> {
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

    /// The app extension inside this app's bundle (this program is Keylo.app/Contents/MacOS/keylow).
    fn extension_program() -> Option<PathBuf> {
        let me = std::env::current_exe().ok()?;
        let contents = me.parent()?.parent()?;
        Some(contents.join("PlugIns/KeyloSafari.appex/Contents/MacOS/KeyloSafari"))
    }

    /// Whether process `pid` is the app extension inside this app's bundle.
    pub fn client_is_extension(pid: u32) -> bool {
        let Some(expected) = extension_program() else { return false };
        pid != 0 && imp::image_of(pid).is_some_and(|image| same_file(&image, &expected))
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
        let mut pipe = OpenOptions::new().read(true).write(true).open(pipe_name(data_dir)).ok()?;
        let mut pid = 0u32;
        unsafe { GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle()), &mut pid) }.ok()?;
        if !same_file(&image_of(pid)?, expected) {
            return None; // not the Keylo app: send it nothing
        }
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
        let _ = std::fs::remove_file(&path);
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

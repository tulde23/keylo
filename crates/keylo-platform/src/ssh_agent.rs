//! Where Keylo's SSH agent listens (keylo_core::ssh_agent speaks the protocol; the Keylo app runs
//! it):
//! - **Windows**: a named pipe. `\\.\pipe\openssh-ssh-agent` is the one Windows' OpenSSH always
//!   uses, so it's free only when the built-in "OpenSSH Authentication Agent" service is stopped
//!   ([`openssh_service`]). The first instance claims the name (`FILE_FLAG_FIRST_PIPE_INSTANCE`), so
//!   a program that took it first makes this fail instead of sharing it, and its DACL lets only you
//!   (and SYSTEM) open it. Remote clients are refused.
//! - **macOS and Linux**: a Unix socket, 0600 in a 0700 folder, and each connection's user is
//!   checked again (`SO_PEERCRED` / `getpeereid`).
//!
//! Each connection is served on a thread of its own, with the process id of the program on the other
//! end, so a request waiting for your approval doesn't hold up others.

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// A connection: read requests, write answers.
pub trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

/// Serves one connection; gets the process id of the program that opened it (0 when unknown).
pub type Handler = Arc<dyn Fn(Box<dyn Stream>, u32) + Send + Sync>;

/// A running listener. [`Listener::stop`] (or dropping it) closes it; connections already open
/// finish.
pub struct Listener {
    stop: Arc<AtomicBool>,
    wake: Box<dyn Fn() + Send + Sync>,
    /// Where it listens, for Settings ("\\.\pipe\openssh-ssh-agent", or the socket's path).
    pub address: String,
}

impl Listener {
    pub fn stop(&self) {
        if !self.stop.swap(true, Ordering::SeqCst) {
            (self.wake)();
        }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(unix)]
pub use unix_imp::listen_socket;
#[cfg(windows)]
pub use win_imp::{listen_pipe, listen_pipe_for, openssh_service, ServiceState, OPENSSH_PIPE};

#[cfg(unix)]
mod unix_imp {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::Path;

    /// The other end's process id and user id.
    #[cfg(target_os = "linux")]
    fn peer(s: &UnixStream) -> Option<(u32, u32)> {
        use std::os::unix::io::AsRawFd;
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let r = unsafe { libc::getsockopt(s.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len) };
        (r == 0).then_some((cred.pid as u32, cred.uid))
    }

    #[cfg(target_os = "macos")]
    fn peer(s: &UnixStream) -> Option<(u32, u32)> {
        use std::os::unix::io::AsRawFd;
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

    /// Listens on the socket at `path`. Its folder is made private (0700); a socket left by a Keylo
    /// that crashed is replaced, but a live one (something answers) is left alone and this fails.
    pub fn listen_socket(path: &Path, handle: Handler) -> std::io::Result<Listener> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
        }
        if UnixStream::connect(path).is_ok() {
            return Err(std::io::Error::new(std::io::ErrorKind::AddrInUse, "another SSH agent is listening there"));
        }
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
        let stop = Arc::new(AtomicBool::new(false));
        let me = unsafe { libc::geteuid() };
        let (flag, at) = (stop.clone(), path.to_path_buf());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if flag.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(s) = stream else { continue };
                let Some((pid, uid)) = peer(&s) else { continue };
                if uid != me {
                    continue;
                }
                let handle = handle.clone();
                std::thread::spawn(move || handle(Box::new(s), pid));
            }
            let _ = std::fs::remove_file(&at);
        });
        let wake_at = path.to_path_buf();
        Ok(Listener {
            stop,
            wake: Box::new(move || {
                let _ = UnixStream::connect(&wake_at);
            }),
            address: path.display().to_string(),
        })
    }
}

#[cfg(windows)]
mod win_imp {
    use super::*;
    use std::fs::{File, OpenOptions};
    use std::os::windows::io::FromRawHandle;
    use windows::core::{HSTRING, PWSTR};
    use windows::Win32::Foundation::{CloseHandle, LocalFree, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, INVALID_HANDLE_VALUE};
    use windows::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Security::{GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER};
    use windows::Win32::Storage::FileSystem::{FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
        PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// The pipe Windows' OpenSSH (ssh.exe, git's `core.sshCommand` pointed at it) uses.
    pub const OPENSSH_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

    /// This user's SID ("S-1-5-21-…").
    fn user_sid() -> std::io::Result<String> {
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
            let mut needed = 0u32;
            let _ = GetTokenInformation(token, TokenUser, None, 0, &mut needed);
            let mut buf = vec![0u64; (needed as usize).div_ceil(8).max(1)];
            let ok = GetTokenInformation(token, TokenUser, Some(buf.as_mut_ptr().cast()), (buf.len() * 8) as u32, &mut needed);
            let _ = CloseHandle(token);
            ok?;
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut s = PWSTR::null();
            ConvertSidToStringSidW(user.User.Sid, &mut s)?;
            let text = s.to_string().unwrap_or_default();
            let _ = LocalFree(Some(HLOCAL(s.0.cast())));
            Ok(text)
        }
    }

    /// Only you and SYSTEM may open it: a protected DACL, no inherited entries.
    struct Security {
        sd: PSECURITY_DESCRIPTOR,
    }

    impl Security {
        fn owner_only() -> std::io::Result<Self> {
            Self::with(None)
        }

        /// Owner only, plus one AppContainer (`container`: its SID, "S-1-15-2-…"), which may read
        /// and write it. An AppContainer runs at low integrity, so the pipe gets a low label too
        /// (writes from below are refused otherwise).
        fn with(container: Option<&str>) -> std::io::Result<Self> {
            let mut sddl = format!("D:P(A;;GA;;;{})(A;;GA;;;SY)", user_sid()?);
            if let Some(sid) = container {
                if !sid.starts_with("S-1-15-2-") || !sid.chars().all(|c| c.is_ascii_digit() || c == '-' || c == 'S') {
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "not an AppContainer SID"));
                }
                sddl.push_str(&format!("(A;;GRGW;;;{sid})S:(ML;;NW;;;LW)"));
            }
            let mut sd = PSECURITY_DESCRIPTOR::default();
            unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&HSTRING::from(sddl), SDDL_REVISION_1, &mut sd, None)? };
            Ok(Self { sd })
        }

        fn attributes(&self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: self.sd.0, bInheritHandle: false.into() }
        }
    }

    impl Drop for Security {
        fn drop(&mut self) {
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.sd.0)));
            }
        }
    }

    // The descriptor is only read after it's made.
    unsafe impl Send for Security {}

    fn create(name: &HSTRING, security: &Security, first: bool) -> std::io::Result<HANDLE> {
        let flags = if first { PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE } else { PIPE_ACCESS_DUPLEX };
        let sa = security.attributes();
        let h = unsafe {
            CreateNamedPipeW(
                name,
                FILE_FLAGS_AND_ATTRIBUTES(flags.0),
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                64 * 1024,
                64 * 1024,
                0,
                Some(&sa),
            )
        };
        if h == INVALID_HANDLE_VALUE { Err(std::io::Error::last_os_error()) } else { Ok(h) }
    }

    /// Listens on the pipe `name` ([`OPENSSH_PIPE`] for ssh.exe). Fails when another program has the
    /// name, such as Windows' OpenSSH agent service.
    pub fn listen_pipe(name: &str, handle: Handler) -> std::io::Result<Listener> {
        serve_pipe(name, Security::owner_only()?, handle)
    }

    /// [`listen_pipe`], also open to one AppContainer (a `keylo shell` sandbox's), by its SID.
    pub fn listen_pipe_for(name: &str, container_sid: &str, handle: Handler) -> std::io::Result<Listener> {
        serve_pipe(name, Security::with(Some(container_sid))?, handle)
    }

    fn serve_pipe(name: &str, security: Security, handle: Handler) -> std::io::Result<Listener> {
        let wide = HSTRING::from(name);
        let first = create(&wide, &security, true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        // Raw handles aren't Send; the thread takes the value and makes its own HANDLE.
        let first_raw = first.0 as isize;
        std::thread::spawn(move || {
            let mut h = HANDLE(first_raw as *mut _);
            loop {
                if let Err(e) = unsafe { ConnectNamedPipe(h, None) } {
                    if e.code() != ERROR_PIPE_CONNECTED.to_hresult() {
                        let _ = unsafe { DisconnectNamedPipe(h) };
                        if flag.load(Ordering::SeqCst) {
                            break;
                        }
                        continue;
                    }
                }
                if flag.load(Ordering::SeqCst) {
                    let _ = unsafe { DisconnectNamedPipe(h) };
                    let _ = unsafe { CloseHandle(h) };
                    return;
                }
                // The next instance exists before this one is handed off, so the name is never
                // free for another program to take between connections.
                let next = match create(&wide, &security, false) {
                    Ok(n) => n,
                    Err(_) => {
                        let _ = unsafe { DisconnectNamedPipe(h) };
                        continue;
                    }
                };
                let mut client = 0u32;
                let _ = unsafe { GetNamedPipeClientProcessId(h, &mut client) };
                let pipe = unsafe { File::from_raw_handle(h.0) };
                let handle = handle.clone();
                std::thread::spawn(move || {
                    handle(Box::new(PipeStream(pipe)), client);
                });
                h = next;
            }
            let _ = unsafe { CloseHandle(h) };
        });
        let wake_name = name.to_string();
        Ok(Listener {
            stop,
            wake: Box::new(move || {
                let _ = OpenOptions::new().read(true).write(true).open(&wake_name);
            }),
            address: name.to_string(),
        })
    }

    /// A served pipe: disconnected when the conversation ends, so the client sees it close.
    struct PipeStream(File);

    impl Read for PipeStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.0.read(buf) {
                // ERROR_BROKEN_PIPE: the client closed it.
                Err(e) if e.raw_os_error() == Some(109) => Ok(0),
                other => other,
            }
        }
    }

    impl Write for PipeStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.0.flush()
        }
    }

    impl Drop for PipeStream {
        fn drop(&mut self) {
            use std::os::windows::io::AsRawHandle;
            let _ = unsafe { DisconnectNamedPipe(HANDLE(self.0.as_raw_handle())) };
        }
    }

    /// Windows' own "OpenSSH Authentication Agent" service (`ssh-agent`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    pub enum ServiceState {
        /// Not installed (the OpenSSH client feature is off): nothing to do.
        Missing,
        /// Stopped and disabled: the pipe is Keylo's.
        Disabled,
        /// Stopped, but set to start (manual or automatic): something could start it and take the pipe.
        Stopped,
        /// Running: it has the pipe.
        Running,
    }

    /// The state of the `ssh-agent` service, read with `sc.exe` (no rights needed to read).
    pub fn openssh_service() -> ServiceState {
        let run = |args: &[&str]| {
            let mut c = std::process::Command::new("sc.exe");
            c.args(args);
            // CREATE_NO_WINDOW: no console flashes up.
            std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000);
            c.output().ok().map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        };
        let Some(query) = run(&["query", "ssh-agent"]) else { return ServiceState::Missing };
        if !query.contains("SERVICE_NAME") {
            return ServiceState::Missing;
        }
        if query.contains("RUNNING") || query.contains("START_PENDING") {
            return ServiceState::Running;
        }
        match run(&["qc", "ssh-agent"]) {
            Some(config) if config.contains("DISABLED") => ServiceState::Disabled,
            _ => ServiceState::Stopped,
        }
    }
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn echo() -> (Handler, mpsc::Receiver<u32>) {
        let (tx, rx) = mpsc::channel();
        let tx = std::sync::Mutex::new(tx);
        let handler: Handler = Arc::new(move |mut s: Box<dyn Stream>, pid: u32| {
            let _ = tx.lock().unwrap().send(pid);
            let mut buf = [0u8; 5];
            if s.read_exact(&mut buf).is_ok() {
                let _ = s.write_all(&buf);
                let _ = s.flush();
            }
        });
        (handler, rx)
    }

    #[cfg(windows)]
    #[test]
    fn a_pipe_serves_this_user_and_names_the_client() {
        let name = format!(r"\\.\pipe\keylo-ssh-agent-test-{}", std::process::id());
        let (handler, rx) = echo();
        let listener = listen_pipe(&name, handler.clone()).unwrap();
        // A second listener on the same name fails: the first instance claimed it.
        assert!(listen_pipe(&name, handler).is_err());
        let mut c = std::fs::OpenOptions::new().read(true).write(true).open(&name).unwrap();
        c.write_all(b"hello").unwrap();
        let mut back = [0u8; 5];
        c.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"hello");
        assert_eq!(rx.recv().unwrap(), std::process::id());
        listener.stop();
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_is_private_and_names_the_client() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("keylo-agent-test-{}", std::process::id()));
        let path = dir.join("agent.sock");
        let (handler, rx) = echo();
        let listener = listen_socket(&path, handler.clone()).unwrap();
        assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(listen_socket(&path, handler).is_err(), "a live socket is left alone");
        let mut c = std::os::unix::net::UnixStream::connect(&path).unwrap();
        c.write_all(b"hello").unwrap();
        let mut back = [0u8; 5];
        c.read_exact(&mut back).unwrap();
        assert_eq!(&back, b"hello");
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert_eq!(rx.recv().unwrap(), std::process::id());
        listener.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A `keylo shell` sandbox's pipe: Windows' ssh-add, run inside the sandbox's AppContainer,
    /// reaches it; the same program in another AppContainer can't. Ignored by default (it makes two
    /// AppContainer profiles, and removes them): `cargo test -p keylo-platform -- --ignored container`.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn only_the_sandboxs_container_opens_its_pipe() {
        use crate::appcontainer as ac;
        let ours = format!("Keylo.Test.AgentPipe.{}", std::process::id());
        let other = format!("Keylo.Test.AgentPipe.Other.{}", std::process::id());
        let a = ac::create_profile(&ours, "Keylo test").unwrap();
        let b = ac::create_profile(&other, "Keylo test").unwrap();
        let name = format!(r"\\.\pipe\keylo-test-container-{}", std::process::id());
        // An agent with no keys: every request gets "0 identities".
        let handler: Handler = Arc::new(|mut s: Box<dyn Stream>, _pid| {
            let mut len = [0u8; 4];
            while s.read_exact(&mut len).is_ok() {
                let mut req = vec![0u8; u32::from_be_bytes(len) as usize];
                if s.read_exact(&mut req).is_err() {
                    return;
                }
                let _ = s.write_all(&[0, 0, 0, 5, 12, 0, 0, 0, 0]);
            }
        });
        let listener = listen_pipe_for(&name, &a.sid.to_string_sid(), handler).unwrap();
        let dir = std::env::temp_dir().join(format!("keylo-container-pipe-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |sid: &ac::Sid, tag: &str| -> (u32, String) {
            let out_path = dir.join(format!("{tag}.txt"));
            let out = std::fs::File::create(&out_path).unwrap();
            use std::os::windows::io::AsRawHandle;
            let program = std::path::Path::new(r"C:\Windows\System32\OpenSSH\ssh-add.exe");
            let mut env: Vec<(String, String)> = std::env::vars().filter(|(k, _)| !k.eq_ignore_ascii_case("SSH_AUTH_SOCK")).collect();
            env.push(("SSH_AUTH_SOCK".to_string(), name.clone()));
            let child = ac::spawn(
                sid,
                &ac::Launch {
                    program,
                    command_line: format!("{} -l", ac::quote_arg(&program.display().to_string())),
                    cwd: std::path::Path::new(r"C:\Windows\System32"),
                    env: &env,
                    capabilities: &[],
                    stdio: ac::StdHandles { stdin: out.as_raw_handle(), stdout: out.as_raw_handle(), stderr: out.as_raw_handle() },
                },
            )
            .unwrap();
            let code = child.wait_timeout(20_000).expect("ssh-add didn't finish");
            drop(out);
            (code, std::fs::read_to_string(&out_path).unwrap_or_default())
        };
        let (code_a, text_a) = run(&a.sid, "ours");
        let (code_b, text_b) = run(&b.sid, "other");
        listener.stop();
        let _ = std::fs::remove_dir_all(&dir);
        let _ = ac::delete_profile(&ours);
        let _ = ac::delete_profile(&other);
        assert!(text_a.contains("no identities"), "the sandbox's container: exit {code_a}: {text_a}");
        assert!(!text_b.contains("no identities") && code_b != 1, "another container got in: exit {code_b}: {text_b}");
    }
}

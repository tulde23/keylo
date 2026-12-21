//! Running the vault CLIs (`op`, `aws`, `bw`, `az`, `gcloud`, `vault`, `doppler`). Values only
//! ever travel on stdin and stdout, never on a command line (every process can read those). A CLI
//! that can't read a value from stdin gets it in a [`TempValue`] file instead.

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::{Error, Result};

/// What a CLI printed. `code` is None when the program couldn't be started (not installed).
#[derive(Debug, Default, Clone)]
pub struct Output {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }

    /// The first non-empty line of stderr.
    pub fn first_error_line(&self) -> Option<String> {
        self.stderr.lines().map(str::trim).find(|l| !l.is_empty()).map(str::to_string)
    }
}

/// Runs a program; tests stand in for `op` and `aws` with their own.
pub trait Runner: Send + Sync {
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<Output>;
}

/// The real thing, with a time limit (the CLIs may wait for the user to unlock a vault).
pub struct SystemRunner {
    pub timeout: Duration,
}

impl Default for SystemRunner {
    fn default() -> Self {
        SystemRunner { timeout: Duration::from_secs(90) }
    }
}

impl Runner for SystemRunner {
    fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<Output> {
        // Found on the full search path: Windows only finds .exe programs by bare name (`az`, `gcloud`
        // and npm's `bw` are .cmd files), and an app opened from the Dock or a desktop menu has a
        // PATH without Homebrew's or npm's folders.
        let path: PathBuf = which(program).unwrap_or_else(|| program.into());
        let mut command = Command::new(&path);
        if let Some(search) = search_path() {
            // So a CLI that's a script (Homebrew's `bw` runs on `#!/usr/bin/env node`) finds what it runs on.
            command.env("PATH", search);
        }
        command
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // No pager or prompts from the aws CLI, and no colour codes in what we parse.
            .env("AWS_PAGER", "")
            .env("NO_COLOR", "1");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = match command.spawn() {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Output::default()),
            Err(e) => return Err(Error::msg(format!("Couldn't start {program}: {e}"))),
        };

        let mut out = child.stdout.take().unwrap();
        let mut err = child.stderr.take().unwrap();
        let out_thread = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = out.read_to_end(&mut b);
            b
        });
        let err_thread = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = err.read_to_end(&mut b);
            b
        });
        if let Some(mut input) = child.stdin.take() {
            if let Some(text) = stdin {
                let _ = input.write_all(text.as_bytes());
            }
            // Dropping closes stdin.
        }

        let deadline = Instant::now() + self.timeout;
        let status = loop {
            if let Some(s) = child.try_wait()? {
                break s;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::msg(format!("{program} didn't answer within {} seconds.", self.timeout.as_secs())));
            }
            std::thread::sleep(Duration::from_millis(25));
        };

        let stdout = String::from_utf8_lossy(&out_thread.join().unwrap_or_default()).into_owned();
        let stderr = String::from_utf8_lossy(&err_thread.join().unwrap_or_default()).into_owned();
        Ok(Output { code: Some(status.code().unwrap_or(-1)), stdout, stderr })
    }
}

/// Where to look for programs beyond this process's own PATH: the desktop app sets it to your login
/// shell's PATH (asked once, when first needed), since an app opened from the Dock, Finder or a
/// desktop menu doesn't get it. Unset in the CLI, which runs in your shell.
static LOGIN_PATH: OnceLock<fn() -> Option<String>> = OnceLock::new();

/// Sets where the login shell's PATH comes from (the desktop app, at startup). Called at most once.
pub fn set_login_path(source: fn() -> Option<String>) {
    let _ = LOGIN_PATH.set(source);
}

/// Common install folders on macOS and Linux, after everything else, for when the login shell
/// didn't answer.
#[cfg(unix)]
fn usual_dirs() -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = ["/opt/homebrew/bin", "/opt/homebrew/sbin", "/usr/local/bin", "/home/linuxbrew/.linuxbrew/bin"].iter().map(PathBuf::from).collect();
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        dirs.extend([".local/bin", ".npm-global/bin", ".volta/bin", "bin"].iter().map(|d| home.join(d)));
    }
    dirs
}

/// This process's PATH, then the login shell's, then (on macOS and Linux) the usual install
/// folders, without repeats. None when that adds nothing to PATH.
pub fn search_path() -> Option<std::ffi::OsString> {
    let own = std::env::var_os("PATH").unwrap_or_default();
    let mut dirs: Vec<PathBuf> = std::env::split_paths(&own).collect();
    let before = dirs.len();
    let mut add = |d: PathBuf| {
        if !d.as_os_str().is_empty() && !dirs.contains(&d) {
            dirs.push(d);
        }
    };
    if let Some(login) = LOGIN_PATH.get().and_then(|f| f()) {
        for d in std::env::split_paths(&login) {
            add(d);
        }
    }
    #[cfg(unix)]
    for d in usual_dirs() {
        if d.is_dir() {
            add(d);
        }
    }
    if dirs.len() == before {
        return None;
    }
    std::env::join_paths(dirs).ok()
}

/// Finds a program on the search path (to say whether a CLI is installed without running it).
pub fn which(program: &str) -> Option<std::path::PathBuf> {
    let exts: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".EXE;.CMD;.BAT".into())
            .split(';')
            .map(|e| e.to_lowercase())
            .collect()
    } else {
        vec![String::new()]
    };
    let path = search_path().or_else(|| std::env::var_os("PATH"))?;
    std::env::split_paths(&path).find_map(|dir| {
        exts.iter().map(|e| dir.join(format!("{program}{e}"))).find(|p| p.is_file())
    })
}

/// A value in a private temporary file, for a CLI that only reads values from a file; zeroed and
/// deleted when dropped.
pub struct TempValue {
    pub path: PathBuf,
    len: usize,
}

impl TempValue {
    pub fn new(bytes: &[u8]) -> Result<Self> {
        let path = std::env::temp_dir().join(format!("keylo-{}.tmp", uuid::Uuid::new_v4().simple()));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&path)?;
        file.write_all(bytes)?;
        Ok(TempValue { path, len: bytes.len() })
    }
}

impl Drop for TempValue {
    fn drop(&mut self) {
        if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&self.path) {
            let _ = f.write_all(&vec![0u8; self.len]);
            let _ = f.sync_all();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod search_path_tests {
    use super::*;

    static DIR: OnceLock<String> = OnceLock::new();

    // An app opened from the Dock has a PATH without Homebrew: a CLI on the login shell's PATH
    // (here a made-up folder) is still found, and handed to the CLI it runs.
    #[test]
    fn a_program_on_the_login_path_is_found() {
        let dir = std::env::temp_dir().join(format!("keylo-login-path-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let name = format!("keylo-fake-cli-{}", uuid::Uuid::new_v4().simple());
        let file = dir.join(if cfg!(windows) { format!("{name}.cmd") } else { name.clone() });
        std::fs::write(&file, "").unwrap();
        assert!(which(&name).is_none());
        DIR.set(dir.display().to_string()).unwrap();
        set_login_path(|| DIR.get().cloned());
        assert_eq!(which(&name), Some(file));
        let search = search_path().expect("the login folder is added");
        assert!(std::env::split_paths(&search).any(|d| d == dir));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
/// A stand-in for a vault CLI in tests: answers from a function and records every call.
#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::sync::Mutex;

    /// One recorded call: its arguments and what it was given on stdin.
    pub type Call = (Vec<String>, Option<String>);

    /// Answers a call from its arguments and stdin.
    pub type Answer = Box<dyn Fn(&[String], Option<&str>) -> Output + Send + Sync>;

    pub struct Fake {
        pub program: &'static str,
        pub calls: Mutex<Vec<Call>>,
        pub answer: Answer,
    }

    impl Fake {
        pub fn new(program: &'static str, answer: impl Fn(&[String], Option<&str>) -> Output + Send + Sync + 'static) -> std::sync::Arc<Fake> {
            std::sync::Arc::new(Fake { program, calls: Mutex::new(vec![]), answer: Box::new(answer) })
        }

        pub fn calls(&self) -> Vec<Call> {
            self.calls.lock().unwrap().clone()
        }

        /// The first call whose arguments contain all of `words`, in any order.
        pub fn find(&self, words: &[&str]) -> Option<Call> {
            self.calls().into_iter().find(|(args, _)| words.iter().all(|w| args.iter().any(|a| a == w)))
        }
    }

    impl Runner for Fake {
        fn run(&self, program: &str, args: &[String], stdin: Option<&str>) -> Result<Output> {
            assert_eq!(program, self.program);
            self.calls.lock().unwrap().push((args.to_vec(), stdin.map(str::to_string)));
            Ok((self.answer)(args, stdin))
        }
    }

    pub fn ok(stdout: &str) -> Output {
        Output { code: Some(0), stdout: stdout.into(), stderr: String::new() }
    }

    pub fn fail(code: i32, stderr: &str) -> Output {
        Output { code: Some(code), stdout: String::new(), stderr: stderr.into() }
    }

    /// Whether any argument of any call contains `text` (to prove values stay off command lines).
    pub fn on_a_command_line(fake: &Fake, text: &str) -> bool {
        fake.calls().iter().any(|(args, _)| args.iter().any(|a| a.contains(text)))
    }
}

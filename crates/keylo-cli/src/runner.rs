//! Starts a program the way a shell would, with extra environment variables.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::args::CliResult;
use crate::usage;

/// Secret values written to short-lived files for one command run. Each value lives in its own file
/// inside a private per-run directory; the directory's files are overwritten with zeros and removed
/// when this value is dropped — i.e. once the command has finished. Only the file *paths* are ever
/// exposed (through environment variables the child reads); the value itself is never returned to
/// the caller or an agent. This is how a secret that a program expects as a file on disk
/// (a service-account JSON, a kubeconfig, a PEM key) is used without it ever leaving Keylo as text.
pub struct SecretFiles {
    dir: PathBuf,
    files: Vec<PathBuf>,
}

static RUN_COUNTER: AtomicU64 = AtomicU64::new(0);

impl SecretFiles {
    /// Creates the private per-run directory (user-only). Empty until `add` is called.
    pub fn new() -> std::io::Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        loop {
            let n = RUN_COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos =
                std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
            let dir = base.join(format!("keylo-run-{pid}-{nanos}-{n}"));
            match create_private_dir(&dir) {
                Ok(()) => return Ok(SecretFiles { dir, files: Vec::new() }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Writes `value` to a user-only file named after `name` (sanitized) and returns its path, which
    /// the caller maps into the child's environment.
    pub fn add(&mut self, name: &str, value: &[u8]) -> std::io::Result<PathBuf> {
        let path = self.dir.join(format!("{}-{}", self.files.len(), sanitize(name)));
        write_private_file(&path, value)?;
        self.files.push(path.clone());
        Ok(path)
    }
}

impl Drop for SecretFiles {
    fn drop(&mut self) {
        for f in &self.files {
            if let Ok(meta) = std::fs::metadata(f) {
                let _ = std::fs::write(f, vec![0u8; meta.len() as usize]);
            }
            let _ = std::fs::remove_file(f);
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A safe, non-hidden file name: ASCII letters/digits and `.`/`-`/`_`, never empty.
fn sanitize(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') { c } else { '_' })
        .collect();
    s.truncate(64);
    let s = s.trim_matches(|c| c == '.' || c == '_');
    if s.is_empty() { "secret".into() } else { s.to_string() }
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    // %TEMP% lives under the user's profile and isn't readable by other users; the directory
    // inherits those permissions.
    std::fs::create_dir(dir)
}

#[cfg(unix)]
fn write_private_file(path: &Path, value: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    f.write_all(value)?;
    f.flush()
}

#[cfg(not(unix))]
fn write_private_file(path: &Path, value: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(value)?;
    f.flush()
}

/// Runs `command` with `env` added. When this process's output is an interactive terminal, the child
/// inherits it directly (live, for a human watching their own screen). When it is captured — a pipe,
/// a file, an agent harness — the child's stdout/stderr are instead buffered and run through a
/// redactor that replaces each `secrets` value with `[keylo:name]` before relaying them, so a
/// captured value can't echo straight back to whatever is reading this process. `secrets` is
/// `(name, value)` pairs for the actual secret values in play (never the paths of file-delivered
/// secrets, which aren't themselves sensitive).
pub fn run(command: &[String], env: &BTreeMap<String, String>, secrets: &[(String, String)]) -> CliResult<i32> {
    use std::io::IsTerminal;
    let Some(first) = command.first() else {
        usage!("Nothing to run. Usage: keylo run --env VAR=secret -- <command> [args]");
    };
    let Some(exe) = resolve(first) else { usage!("'{first}' wasn't found on PATH.") };
    ignore_ctrl_c();

    // A human at a real terminal sees live, unmodified output (they already have their own secrets).
    if secrets.is_empty() || (std::io::stdout().is_terminal() && std::io::stderr().is_terminal()) {
        let mut cmd = build(&exe, &command[1..]);
        cmd.envs(env);
        let status = cmd.status()?;
        return Ok(status.code().unwrap_or(1));
    }

    // Captured output: buffer both streams (concurrently, so a full pipe can't deadlock), redact, relay.
    use std::io::{Read, Write};
    use std::process::Stdio;
    let mut redactor = keylo_core::redactor::OutputRedactor::new();
    for (name, value) in secrets {
        redactor.add(name, value);
    }
    let mut cmd = build(&exe, &command[1..]);
    cmd.envs(env).stdin(Stdio::inherit()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let mut out = child.stdout.take().expect("piped stdout");
    let mut err = child.stderr.take().expect("piped stderr");
    let out_h = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = out.read_to_end(&mut b);
        b
    });
    let err_h = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = err.read_to_end(&mut b);
        b
    });
    let status = child.wait()?;
    let out_b = out_h.join().unwrap_or_default();
    let err_b = err_h.join().unwrap_or_default();
    // Non-UTF-8 output can't be string-matched, so it passes through unchanged (a secret value is text).
    let scrub = |b: Vec<u8>| -> Vec<u8> {
        match String::from_utf8(b) {
            Ok(s) => redactor.redact(&s).into_bytes(),
            Err(e) => e.into_bytes(),
        }
    };
    let _ = std::io::stdout().write_all(&scrub(out_b));
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().write_all(&scrub(err_b));
    let _ = std::io::stderr().flush();
    Ok(status.code().unwrap_or(1))
}

/// Launches `command` with extra environment variables added and `scrub` variables removed, inheriting
/// this process's stdio (the human started it). Used by `keylo shell` to run a child carrying
/// `KEYLO_ACCESS_KEY` + `KEYLO_NO_AMBIENT`, with ambient credential variables stripped. Output is not
/// redacted here: inside the shell the child uses secrets through the broker (which redacts), and its
/// own output goes to the terminal the human is watching.
pub fn run_with_env(command: &[String], extra_env: &[(&str, &str)], scrub: &[String]) -> CliResult<i32> {
    let Some(first) = command.first() else {
        usage!("Nothing to run. Put the command after '--': keylo shell --secret NAME -- <command>");
    };
    let Some(exe) = resolve(first) else { usage!("'{first}' wasn't found on PATH.") };
    let mut cmd = build(&exe, &command[1..]);
    for name in scrub {
        cmd.env_remove(name);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    ignore_ctrl_c();
    let status = cmd.status()?;
    Ok(status.code().unwrap_or(1))
}

/// The command for `exe` with `args`; batch files (npm.cmd…) run through cmd.exe on Windows.
pub fn build(exe: &Path, args: &[String]) -> Command {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let ext = exe.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
        if ext == "cmd" || ext == "bat" {
            // /s /c "..." keeps the inner quoting intact.
            let line: Vec<String> = std::iter::once(quote(&exe.to_string_lossy())).chain(args.iter().map(|a| quote(a))).collect();
            let comspec = std::env::var("ComSpec").unwrap_or_else(|_| "cmd.exe".into());
            let mut cmd = Command::new(comspec);
            cmd.raw_arg(format!("/d /s /c \"{}\"", line.join(" ")));
            return cmd;
        }
    }
    let mut cmd = Command::new(exe);
    cmd.args(args);
    cmd
}

#[cfg(windows)]
fn quote(arg: &str) -> String {
    // cmd.exe splits commands on & | < > (and ^ escapes) outside quotes, so any argument carrying one
    // is quoted, not just ones with spaces: `npm.cmd x&calc` must not run calc.
    let special = |c: char| c.is_whitespace() || matches!(c, '"' | '&' | '|' | '<' | '>' | '^' | '(' | ')' | ',' | ';' | '=');
    if !arg.is_empty() && !arg.chars().any(special) {
        arg.to_string()
    } else {
        format!("\"{}\"", arg.replace('"', "\\\""))
    }
}

/// Extra checks before handing a **command-locked** secret to `argv` (run directly, never via a
/// shell). The program must be a bare name found on `PATH` — the allowlist matches base names, so a
/// path (`./aws`, a script the agent wrote) could otherwise pass a rule for `aws`. And on Windows a
/// batch file (`npm.cmd`, `az.cmd`) is run by cmd.exe, which expands `%VAR%` and `!VAR!` even inside
/// quotes and can't safely carry a `"`, so such arguments are refused for it. Returns why not, if not.
pub fn locked_command_check(argv: &[String]) -> Result<(), String> {
    let Some(program) = argv.first() else { return Err("Nothing to run.".into()) };
    if !keylo_core::command::is_bare_program(program) {
        return Err(format!(
            "'{program}' is a path. A secret limited to specific commands is only run by a program name looked up on PATH (e.g. 'aws', not './aws')."
        ));
    }
    let Some(exe) = resolve(program) else { return Err(format!("'{program}' wasn't found on PATH.")) };
    let ext = exe.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    if ext == "cmd" || ext == "bat" {
        if let Some(a) = argv[1..].iter().find(|a| a.contains(['"', '%', '!', '\n', '\r'])) {
            return Err(format!(
                "'{program}' is a batch file, which cmd.exe runs; its argument '{a}' contains a character cmd.exe would interpret (\", %, ! or a newline), so it can't be passed safely with a command-limited secret."
            ));
        }
    }
    Ok(())
}

/// Let Ctrl+C reach the child (which shares the console) without ending keylo first.
fn ignore_ctrl_c() {
    #[cfg(windows)]
    unsafe {
        let _ = windows::Win32::System::Console::SetConsoleCtrlHandler(None, true);
    }
}

/// Resolves like the shell, except the current directory isn't searched implicitly (a planted
/// "git.exe" in a project folder shouldn't receive your secrets).
pub fn resolve(command: &str) -> Option<PathBuf> {
    #[cfg(windows)]
    {
        let exts: Vec<String> = std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into())
            .split(';')
            .filter(|e| !e.is_empty())
            .map(str::to_string)
            .collect();
        let candidates = |base: PathBuf| -> Vec<PathBuf> {
            let mut c = Vec::new();
            if base.extension().is_some() {
                c.push(base.clone());
            }
            c.extend(exts.iter().map(|e| PathBuf::from(format!("{}{e}", base.display()))));
            c
        };
        let p = Path::new(command);
        if command.contains('\\') || command.contains('/') || p.is_absolute() {
            let full = std::path::absolute(p).ok()?;
            return candidates(full).into_iter().find(|c| c.is_file());
        }
        let path = std::env::var("PATH").unwrap_or_default();
        path.split(';')
            .map(|d| d.trim().trim_matches('"'))
            .filter(|d| !d.is_empty())
            .flat_map(|d| candidates(Path::new(d).join(command)))
            .find(|c| c.is_file())
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let runnable = |p: &Path| p.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
        if command.contains('/') {
            let full = std::path::absolute(command).ok()?;
            return runnable(&full).then_some(full);
        }
        std::env::var("PATH")
            .unwrap_or_else(|_| "/usr/bin:/bin".into())
            .split(':')
            .filter(|d| !d.is_empty())
            .map(|d| Path::new(d).join(command))
            .find(|p| runnable(p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_file_holds_the_value_then_is_wiped_on_drop() {
        let path;
        let dir;
        {
            let mut files = SecretFiles::new().unwrap();
            let p = files.add("GOOGLE_APPLICATION_CREDENTIALS", br#"{"client_secret":"abc"}"#).unwrap();
            assert_eq!(std::fs::read(&p).unwrap(), br#"{"client_secret":"abc"}"#);
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o600);
            }
            path = p;
            dir = files.dir.clone();
        }
        // The file and its private directory are gone once SecretFiles drops.
        assert!(!path.exists(), "the temp file should be removed after the run");
        assert!(!dir.exists(), "the per-run directory should be removed after the run");
    }

    #[test]
    fn two_files_do_not_collide_and_names_are_safe() {
        let mut files = SecretFiles::new().unwrap();
        let a = files.add("VAR", b"one").unwrap();
        let b = files.add("VAR", b"two").unwrap();
        assert_ne!(a, b);
        assert_eq!(std::fs::read(&a).unwrap(), b"one");
        assert_eq!(std::fs::read(&b).unwrap(), b"two");

        // A hostile "name" can't escape the private directory or hide the file.
        let c = files.add("../../etc/passwd", b"x").unwrap();
        assert_eq!(c.parent().unwrap(), files.dir);
        let fname = c.file_name().unwrap().to_string_lossy();
        assert!(!fname.contains('/') && !fname.contains('\\') && !fname.starts_with('.'), "unsafe name: {fname}");
    }

    #[test]
    fn sanitize_is_never_empty_or_hidden() {
        assert_eq!(sanitize(""), "secret");
        assert_eq!(sanitize("..."), "secret");
        assert_eq!(sanitize("my.key_1-a"), "my.key_1-a");
        assert_eq!(sanitize("a/b\\c:d"), "a_b_c_d");
    }
}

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

/// Runs `command` with `env` added. Output is redacted by default: when `secrets` is non-empty, the
/// child's stdout/stderr are piped through a [`StreamRedactor`] that replaces each secret value with
/// `[keylo:name]` and relays the rest **as it arrives** (partial lines included — progress bars and
/// prompts aren't held for a newline), holding back only a tail that could be the start of a secret.
/// stdin stays inherited, so interactive input still works. Because stdout/stderr are pipes, the child
/// no longer sees a terminal there (some programs then drop colour or line-buffering). `secrets` is
/// `(name, value)` pairs for the actual values in play (never the paths of file-delivered secrets). An
/// empty `secrets` (`keylo run --reveal`) runs the child on this process's own stdio, unmodified.
pub fn run(command: &[String], env: &BTreeMap<String, String>, secrets: &[(String, String)]) -> CliResult<i32> {
    let Some(first) = command.first() else {
        usage!("Nothing to run. Usage: keylo run --env VAR=secret -- <command> [args]");
    };
    let Some(exe) = resolve(first) else { usage!("'{first}' wasn't found on PATH.") };
    ignore_ctrl_c();

    let redactor = StreamRedactor::new(secrets);
    if redactor.is_empty() {
        let mut cmd = build(&exe, &command[1..]);
        cmd.envs(env);
        let status = cmd.status()?;
        return Ok(status.code().unwrap_or(1));
    }

    // Both streams are pumped concurrently (so a full pipe can't deadlock), each through its own
    // redactor, and written out chunk by chunk.
    use std::process::Stdio;
    let mut cmd = build(&exe, &command[1..]);
    cmd.envs(env).stdin(Stdio::inherit()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn()?;
    let out = child.stdout.take().expect("piped stdout");
    let err = child.stderr.take().expect("piped stderr");
    let err_redactor = redactor.clone();
    let out_h = std::thread::spawn(move || pump(out, std::io::stdout(), redactor));
    let err_h = std::thread::spawn(move || pump(err, std::io::stderr(), err_redactor));
    let status = child.wait()?;
    let _ = out_h.join();
    let _ = err_h.join();
    Ok(status.code().unwrap_or(1))
}

/// Copies `from` to `to` through `r`, flushing after every chunk so output streams live.
fn pump(mut from: impl std::io::Read, to: impl std::io::Write, mut r: StreamRedactor) {
    use std::io::ErrorKind;
    let mut to = to;
    let mut buf = zeroize::Zeroizing::new(vec![0u8; 8192]);
    loop {
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let chunk = r.feed(&buf[..n]);
                if !chunk.is_empty() {
                    let _ = to.write_all(&chunk);
                    let _ = to.flush();
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let rest = r.finish();
    let _ = to.write_all(&rest);
    let _ = to.flush();
}

/// A byte-level streaming redactor: replaces each secret value with `[keylo:name]` in a stream that
/// arrives in arbitrary chunks. A value split across chunks is still caught — the redactor holds back
/// only the tail that is a prefix of some secret (so at most `longest - 1` bytes), and releases
/// everything else immediately. Overlapping matches are merged and replaced as one span, so no
/// fragment of either value survives. Same matching rules as `keylo_core::redactor::OutputRedactor`:
/// each value and its trimmed form, longest first, values under `MIN_LENGTH` characters ignored. It
/// works on raw bytes, so non-UTF-8 output is redacted too.
#[derive(Clone)]
pub struct StreamRedactor {
    /// (value bytes, label), longest value first.
    patterns: Vec<(Vec<u8>, Vec<u8>)>,
    /// Bytes received but not yet released (a possible secret prefix).
    pending: Vec<u8>,
}

enum At {
    /// A secret of this length starts here.
    Match(usize, usize),
    /// No secret starts here.
    No,
    /// Can't tell until more bytes arrive.
    Wait,
}

impl StreamRedactor {
    pub fn new(secrets: &[(String, String)]) -> Self {
        let mut patterns: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for (name, value) in secrets {
            for variant in [value.as_str(), value.trim()] {
                if variant.chars().count() < keylo_core::redactor::MIN_LENGTH || patterns.iter().any(|(v, _)| v == variant.as_bytes()) {
                    continue;
                }
                patterns.push((variant.as_bytes().to_vec(), format!("[keylo:{name}]").into_bytes()));
            }
        }
        patterns.sort_by(|a, b| b.0.len().cmp(&a.0.len()));
        StreamRedactor { patterns, pending: Vec::new() }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Adds `chunk` and returns what can safely be released now.
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(chunk);
        self.drain(false)
    }

    /// End of stream: releases everything still held, redacted.
    pub fn finish(&mut self) -> Vec<u8> {
        self.drain(true)
    }

    fn at(&self, i: usize, eof: bool) -> At {
        let rest = &self.pending[i..];
        for (idx, (p, _)) in self.patterns.iter().enumerate() {
            if rest.starts_with(p) {
                return At::Match(idx, p.len());
            }
            // Longest first: a longer value that might still complete here takes precedence.
            if !eof && rest.len() < p.len() && p.starts_with(rest) {
                return At::Wait;
            }
        }
        At::No
    }

    fn drain(&mut self, eof: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.pending.len());
        let mut i = 0;
        'scan: while i < self.pending.len() {
            match self.at(i, eof) {
                At::No => {
                    out.push(self.pending[i]);
                    i += 1;
                }
                At::Wait => break,
                At::Match(idx, len) => {
                    // Extend through any value overlapping this one, so the merged span goes whole.
                    let mut end = i + len;
                    let mut j = i + 1;
                    while j < end {
                        match self.at(j, eof) {
                            At::Match(_, l) => end = end.max(j + l),
                            At::Wait => break 'scan,
                            At::No => {}
                        }
                        j += 1;
                    }
                    out.extend_from_slice(&self.patterns[idx].1);
                    i = end;
                }
            }
        }
        // Wipe the released bytes as they leave the buffer.
        drop(zeroize::Zeroizing::new(self.pending.drain(..i).collect::<Vec<u8>>()));
        out
    }
}

impl Drop for StreamRedactor {
    fn drop(&mut self) {
        for (v, _) in self.patterns.iter_mut() {
            zeroize::Zeroize::zeroize(v);
        }
        zeroize::Zeroize::zeroize(&mut self.pending);
    }
}

/// Code run in the child between `fork` and `exec` (Unix): it must be async-signal-safe.
pub type PreExec = Box<dyn FnMut() -> std::io::Result<()> + Send + Sync>;

/// Launches `command` with extra environment variables added and `scrub` variables removed, inheriting
/// this process's stdio (the human started it). Used by `keylo shell` to run a child carrying
/// `KEYLO_ACCESS_KEY` + `KEYLO_NO_AMBIENT`, with ambient credential variables stripped. Output is not
/// redacted here: inside the shell the child uses secrets through the broker (which redacts), and its
/// own output goes to the terminal the human is watching.
///
/// `pre_exec` runs in the child just before it execs the command (Unix; `keylo shell` enforces its
/// Landlock sandbox there). Never set on Windows.
pub fn run_with_env_pre(command: &[String], extra_env: &[(&str, &str)], scrub: &[String], pre_exec: Option<PreExec>) -> CliResult<i32> {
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
    #[cfg(unix)]
    if let Some(hook) = pre_exec {
        use std::os::unix::process::CommandExt;
        // SAFETY: the hook only makes async-signal-safe syscalls (see sandbox_landlock::sys).
        unsafe {
            cmd.pre_exec(hook);
        }
    }
    #[cfg(not(unix))]
    let _ = pre_exec;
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

    fn redactor(secrets: &[(&str, &str)]) -> StreamRedactor {
        StreamRedactor::new(&secrets.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect::<Vec<_>>())
    }

    /// Feeds `input` split at every `step` bytes and returns everything released.
    fn stream(r: &mut StreamRedactor, input: &[u8], step: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for c in input.chunks(step) {
            out.extend(r.feed(c));
        }
        out.extend(r.finish());
        out
    }

    #[test]
    fn stream_redacts_a_secret_split_across_chunks() {
        let input = b"token=SUPERSECRET123 done\n";
        for step in 1..input.len() {
            let mut r = redactor(&[("api", "SUPERSECRET123")]);
            assert_eq!(stream(&mut r, input, step), b"token=[keylo:api] done\n", "step {step}");
        }
    }

    #[test]
    fn stream_releases_text_that_cannot_be_a_secret_immediately() {
        let mut r = redactor(&[("api", "SUPERSECRET123")]);
        // A prompt with no newline goes out at once.
        assert_eq!(r.feed(b"Password: "), b"Password: ");
        // A tail that might start the secret is held, then released once it diverges.
        assert_eq!(r.feed(b"x SUP"), b"x ");
        assert_eq!(r.feed(b"ERS"), b"");
        assert_eq!(r.feed(b"!"), b"SUPERS!");
        // Text that diverges from every secret isn't held at all.
        assert_eq!(r.feed(b"SUPPER"), b"SUPPER");
        // A held tail is released at end of stream.
        assert_eq!(r.feed(b"SUPER"), b"");
        assert_eq!(r.finish(), b"SUPER");
    }

    #[test]
    fn stream_redacts_multiple_secrets_and_repeats() {
        let mut r = redactor(&[("a", "alpha-value"), ("b", "bravo-value")]);
        let out = stream(&mut r, b"alpha-value,bravo-value;alpha-value", 3);
        assert_eq!(out, b"[keylo:a],[keylo:b];[keylo:a]");
    }

    #[test]
    fn stream_merges_overlapping_secrets() {
        // "xabc" overlaps the start of "abcdef": no fragment of either may survive.
        let mut r = redactor(&[("short", "xabc"), ("long", "abcdef")]);
        assert_eq!(stream(&mut r, b"<xabcdef>", 2), b"<[keylo:short]>");
        // One value inside another: the longer one wins.
        let mut r = redactor(&[("inner", "cret"), ("outer", "secret-key")]);
        assert_eq!(stream(&mut r, b"secret-key cret", 4), b"[keylo:outer] [keylo:inner]");
    }

    #[test]
    fn stream_without_secrets_is_a_passthrough() {
        let mut r = redactor(&[("tiny", "abc")]); // under MIN_LENGTH: not redacted
        assert!(r.is_empty());
        let input = b"\x1b[32mgreen\x1b[0m abc\r50%\r100%\n";
        assert_eq!(stream(&mut r, input, 5), input);
    }

    #[test]
    fn stream_handles_binary_bytes_and_trimmed_values() {
        let mut r = redactor(&[("k", "s3cr3t-v4lue\n")]);
        let mut input = vec![0xff, 0x00, 0xfe];
        input.extend_from_slice(b"s3cr3t-v4lue");
        input.extend_from_slice(&[0x80, 0x1b]);
        let mut want = vec![0xff, 0x00, 0xfe];
        want.extend_from_slice(b"[keylo:k]");
        want.extend_from_slice(&[0x80, 0x1b]);
        assert_eq!(stream(&mut r, &input, 1), want);
        let mut r = redactor(&[("k", "s3cr3t-v4lue\n")]);
        assert_eq!(stream(&mut r, &input, 7), want);
    }
}

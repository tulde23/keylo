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
    run_command(build(&exe, &command[1..]), env, secrets)
}

/// [`run`] for a command-locked secret's program, started as [`locked_launch`] prepared it.
pub fn run_locked(launch: &LockedLaunch, env: &BTreeMap<String, String>, secrets: &[(String, String)]) -> CliResult<i32> {
    run_command(launch.command(), env, secrets)
}

fn run_command(mut cmd: Command, env: &BTreeMap<String, String>, secrets: &[(String, String)]) -> CliResult<i32> {
    ignore_ctrl_c();
    let redactor = StreamRedactor::new(secrets);
    if redactor.is_empty() {
        cmd.envs(env);
        let status = cmd.status()?;
        return Ok(status.code().unwrap_or(1));
    }

    // Both streams are pumped concurrently (so a full pipe can't deadlock), each through its own
    // redactor, and written out chunk by chunk.
    use std::process::Stdio;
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
///
/// Also refused: an option that makes a known program run another one with the secret
/// ([`keylo_core::command::option_refusal`]); a program found in a folder you can write that comes
/// before the same program in a system folder on PATH (a planted `aws` ahead of the real one); a
/// program that now resolves somewhere other than where Keylo first ran it ([`moved_program`]); and
/// for git, a repository whose own `.git/config` makes git run a program. `cwd` is the folder the
/// command runs in (None: this process's).
pub fn locked_command_check(argv: &[String], cwd: Option<&Path>) -> Result<(), String> {
    let Some(program) = argv.first() else { return Err("Nothing to run.".into()) };
    if !keylo_core::command::is_bare_program(program) {
        return Err(format!(
            "'{program}' is a path. A secret limited to specific commands is only run by a program name looked up on PATH (e.g. 'aws', not './aws')."
        ));
    }
    if let Some(why) = keylo_core::command::option_refusal(argv) {
        return Err(why);
    }
    let exe = resolve_locked(program)?;
    let ext = exe.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    if ext == "cmd" || ext == "bat" {
        if let Some(a) = argv[1..].iter().find(|a| a.contains(['"', '%', '!', '\n', '\r'])) {
            return Err(format!(
                "'{program}' is a batch file, which cmd.exe runs; its argument '{a}' contains a character cmd.exe would interpret (\", %, ! or a newline), so it can't be passed safely with a command-limited secret."
            ));
        }
    }
    let key = keylo_core::command::program_of(argv);
    if let Some(was) = pinned(&key).filter(|was| !same_path(was, &exe)) {
        return Err(format!(
            "'{program}' now runs from {}, but Keylo ran it from {} before. If you moved or reinstalled it, run the command yourself with 'keylo run' once to approve the new place.",
            exe.display(),
            was.display()
        ));
    }
    if key == "git" {
        if let Some(name) = keylo_core::command::risky_git_config(&git_local_config(&exe, cwd)) {
            return Err(format!(
                "This repository's own .git/config sets '{name}', which makes git run a program, so a command-limited secret isn't handed to git here. Remove it with 'git config --local --unset {name}' if you didn't add it."
            ));
        }
    }
    Ok(())
}

/// How a command-locked secret's program is started: from the path checked and pinned by
/// [`locked_command_check`], with code-loading variables removed and, for known programs, the
/// settings that keep them from running other programs (git's hooks, npm's lifecycle scripts).
pub struct LockedLaunch {
    exe: PathBuf,
    args: Vec<String>,
    remove_env: Vec<String>,
    set_env: Vec<(String, String)>,
}

impl LockedLaunch {
    /// The command, ready for the secrets' variables.
    pub fn command(&self) -> Command {
        let mut cmd = build(&self.exe, &self.args);
        for n in &self.remove_env {
            cmd.env_remove(n);
        }
        cmd.envs(self.set_env.iter().map(|(k, v)| (k, v)));
        cmd
    }
}

/// Checks `argv` ([`locked_command_check`]) and prepares its launch. Pins the program on its first run.
pub fn locked_launch(argv: &[String], cwd: Option<&Path>) -> Result<LockedLaunch, String> {
    locked_command_check(argv, cwd)?;
    let exe = resolve_locked(&argv[0])?;
    let key = keylo_core::command::program_of(argv);
    if pinned(&key).is_none() {
        pin_program(&key, &exe);
    }
    let mut args = Vec::new();
    if key == "git" {
        // A folder that doesn't exist: no hook runs.
        let none = std::env::temp_dir().join(format!("keylo-no-hooks-{}", uuid_like()));
        args.extend(keylo_core::command::git_overrides(&none.to_string_lossy()));
    }
    args.extend(argv[1..].iter().cloned());
    let names: Vec<String> = std::env::vars_os().map(|(k, _)| k.to_string_lossy().into_owned()).collect();
    Ok(LockedLaunch {
        exe,
        args,
        remove_env: keylo_core::command::env_to_strip(&key, names.iter().map(String::as_str)),
        set_env: keylo_core::command::env_to_set(&key),
    })
}

fn uuid_like() -> String {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("{}-{nanos}-{}", std::process::id(), RUN_COUNTER.fetch_add(1, Ordering::Relaxed))
}

/// The configuration names the repository in `cwd` sets in its own `.git/config` (empty outside one).
/// Read with `git config --local`, which never runs a configured program.
fn git_local_config(git: &Path, cwd: Option<&Path>) -> Vec<String> {
    let mut cmd = Command::new(git);
    cmd.args(["config", "--local", "--name-only", "--list"]).stdin(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().to_ascii_uppercase().starts_with("GIT_") {
            cmd.env_remove(k);
        }
    }
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // no console window
    }
    match cmd.output() {
        Ok(o) => String::from_utf8_lossy(&o.stdout).lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect(),
        Err(_) => Vec::new(),
    }
}

// ---------------------------------------------------------------------------- resolution and pins

/// Every match for `command` on PATH, in the order a command-locked run considers them: only
/// absolute PATH entries (a relative one, like the current folder, is where a planted copy would sit),
/// and on Windows real programs (`.exe`, `.com`) ahead of script shims (`.cmd`, `.bat`) unless the
/// name gives its extension.
fn candidates(command: &str, path: &str) -> Vec<PathBuf> {
    let dirs: Vec<PathBuf> = std::env::split_paths(path).filter(|d| d.is_absolute()).collect();
    #[cfg(windows)]
    {
        let named_ext = Path::new(command).extension().is_some();
        let passes: Vec<Vec<String>> = if named_ext {
            vec![vec![String::new()]]
        } else {
            vec![vec![".exe".into(), ".com".into()], vec![".cmd".into(), ".bat".into()]]
        };
        let mut out = Vec::new();
        for exts in passes {
            for d in &dirs {
                for e in &exts {
                    let p = d.join(format!("{command}{e}"));
                    if p.is_file() {
                        out.push(p);
                    }
                }
            }
        }
        out
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let runnable = |p: &Path| p.metadata().is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0);
        dirs.iter().map(|d| d.join(command)).filter(|p| runnable(p)).collect()
    }
}

/// Whether `dir` is a system folder an ordinary user can't write: under Windows' own folder or
/// Program Files (found from the OS, not from variables a caller could set), or on Unix owned by root
/// and writable only by it.
fn is_system_dir(dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let Some(windows) = windows_dir() else { return false };
        let drive = windows.chars().take(2).collect::<String>();
        let d = dir.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
        let roots = [windows.to_ascii_lowercase(), format!("{drive}\\program files").to_ascii_lowercase(), format!("{drive}\\program files (x86)").to_ascii_lowercase()];
        roots.iter().any(|r| d == *r || d.starts_with(&format!("{r}\\")))
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::MetadataExt;
        // Every folder from the root down must be root-owned and not group/world-writable.
        let mut p = Some(dir);
        while let Some(d) = p {
            match std::fs::metadata(d) {
                Ok(m) if m.uid() == 0 && m.mode() & 0o022 == 0 => {}
                _ => return false,
            }
            p = d.parent();
        }
        true
    }
}

#[cfg(windows)]
fn windows_dir() -> Option<String> {
    use windows::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut buf = [0u16; 260];
    let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    (n > 0 && n < buf.len()).then(|| String::from_utf16_lossy(&buf[..n]).trim_end_matches('\\').to_string())
}

/// Resolves a command-locked secret's program: the first of [`candidates`], unless it sits in a
/// folder you can write and the same program is also in a system folder further down PATH. That is
/// the shape of a planted copy (a folder put ahead of the real one), so it's refused rather than run.
fn resolve_locked(command: &str) -> Result<PathBuf, String> {
    let path = std::env::var("PATH").unwrap_or_default();
    choose(command, &considered(command, &path), &is_system_dir)
}

/// [`candidates`] for `command`, then (on Windows, when the name gives an executable extension, as in
/// `aws.cmd`) the same program under its other extensions: the first is what runs, and the rest show
/// whether it shadows a system copy. Without them, naming the extension would hide a planted
/// `aws.cmd` ahead of the real `aws.exe` from [`choose`].
fn considered(command: &str, path: &str) -> Vec<PathBuf> {
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut found = candidates(command, path);
    #[cfg(windows)]
    {
        let p = Path::new(command);
        let ext = p.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
        if !found.is_empty() && matches!(ext.as_str(), "exe" | "com" | "cmd" | "bat") {
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                for other in candidates(stem, path) {
                    if !found.iter().any(|f| same_path(f, &other)) {
                        found.push(other);
                    }
                }
            }
        }
    }
    found
}

fn choose(command: &str, found: &[PathBuf], system: &dyn Fn(&Path) -> bool) -> Result<PathBuf, String> {
    let Some(first) = found.first() else { return Err(format!("'{command}' wasn't found on PATH.")) };
    let dir_of = |p: &Path| p.parent().map(Path::to_path_buf).unwrap_or_default();
    if !system(&dir_of(first)) {
        if let Some(real) = found.iter().skip(1).find(|p| system(&dir_of(p))) {
            return Err(format!(
                "'{command}' would run {}, which comes before {} on PATH from a folder you can write. That's how a planted copy takes over, so a command-limited secret isn't handed to it. Fix PATH, or remove the copy you didn't put there.",
                first.display(),
                real.display()
            ));
        }
    }
    Ok(first.clone())
}

fn same_path(a: &Path, b: &Path) -> bool {
    let norm = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    if cfg!(windows) {
        norm(a).to_string_lossy().eq_ignore_ascii_case(&norm(b).to_string_lossy())
    } else {
        norm(a) == norm(b)
    }
}

const PIN_ENTROPY: &[u8] = b"keylo:command-pins:v1";

fn pins_path() -> PathBuf {
    keylo_core::paths::data_dir().join("command-pins.bin")
}

/// Where each command-locked program ran from the first time (program name → absolute path), sealed
/// by the OS data protector so it isn't edited by accident.
fn load_pins() -> BTreeMap<String, String> {
    let Ok(sealed) = std::fs::read(pins_path()) else { return BTreeMap::new() };
    let Ok(plain) = keylo_core::platform::current().data_protector().unprotect(&sealed, PIN_ENTROPY) else { return BTreeMap::new() };
    serde_json::from_slice(&plain).unwrap_or_default()
}

fn pinned(program: &str) -> Option<PathBuf> {
    load_pins().get(program).map(PathBuf::from)
}

/// Records where `program` runs from (on its first command-locked run, when you set a rule for it,
/// or when you approve a new place). Best-effort.
pub fn pin_program(program: &str, exe: &Path) {
    let mut pins = load_pins();
    pins.insert(program.to_string(), exe.to_string_lossy().into_owned());
    let Ok(json) = serde_json::to_vec(&pins) else { return };
    if let Ok(sealed) = keylo_core::platform::current().data_protector().protect(&json, PIN_ENTROPY) {
        let _ = std::fs::write(pins_path(), sealed);
    }
}

/// Pins the programs `rules` name, as they resolve now (when you set a command rule).
pub fn pin_rules(rules: &[String]) {
    for r in rules {
        let Some(program) = r.split_whitespace().next() else { continue };
        if !keylo_core::command::is_bare_program(program) {
            continue;
        }
        if let Ok(exe) = resolve_locked(program) {
            pin_program(&keylo_core::command::program_of(&[program.to_string()]), &exe);
        }
    }
}

/// If `argv`'s program now resolves somewhere other than where it was pinned: (program, now, before).
pub fn moved_program(argv: &[String]) -> Option<(String, PathBuf, PathBuf)> {
    let program = argv.first()?;
    if !keylo_core::command::is_bare_program(program) {
        return None;
    }
    let now = resolve_locked(program).ok()?;
    let key = keylo_core::command::program_of(argv);
    let was = pinned(&key)?;
    (!same_path(&was, &now)).then_some((key, now, was))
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

    // The finding: `runner::resolve` took the first PATH match, so a folder put ahead of the real one
    // (an agent's `export PATH=/tmp/x:$PATH` with its own `aws` there) received the secret.
    #[test]
    fn a_planted_copy_ahead_of_the_system_one_is_refused() {
        let system = |d: &Path| d.starts_with("/usr");
        let planted = [PathBuf::from("/tmp/x/aws"), PathBuf::from("/usr/bin/aws")];
        let e = choose("aws", &planted, &system).unwrap_err();
        assert!(e.contains("/tmp/x/aws") && e.contains("planted"), "{e}");
        // The system copy first, or only a user copy (a tool installed in your home): fine.
        assert_eq!(choose("aws", &[PathBuf::from("/usr/bin/aws"), PathBuf::from("/tmp/x/aws")], &system).unwrap(), PathBuf::from("/usr/bin/aws"));
        assert_eq!(choose("gh", &[PathBuf::from("/home/me/.local/bin/gh")], &system).unwrap(), PathBuf::from("/home/me/.local/bin/gh"));
        assert!(choose("nope", &[], &system).is_err());
    }

    #[test]
    fn relative_path_entries_are_never_searched() {
        let dir = std::env::temp_dir().join(format!("keylo-path-test-{}", uuid_like()));
        std::fs::create_dir_all(&dir).unwrap();
        let name = if cfg!(windows) { "keylotool.exe" } else { "keylotool" };
        std::fs::write(dir.join(name), b"").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let sep = if cfg!(windows) { ";" } else { ":" };
        let rel = dir.file_name().unwrap().to_string_lossy().into_owned();
        // From the temp folder, a relative entry would find it; it's skipped.
        let found = candidates("keylotool", &format!("{rel}{sep}."));
        assert!(found.is_empty(), "{found:?}");
        assert_eq!(candidates("keylotool", &dir.to_string_lossy()).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_real_program_beats_a_script_shim_on_windows() {
        let base = std::env::temp_dir().join(format!("keylo-shim-test-{}", uuid_like()));
        let (a, b) = (base.join("a"), base.join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("tool.cmd"), b"@echo off").unwrap();
        std::fs::write(b.join("tool.exe"), b"").unwrap();
        let path = format!("{};{}", a.display(), b.display());
        assert_eq!(candidates("tool", &path).first().unwrap(), &b.join("tool.exe"));
        // Named with its extension, the shim is what's asked for.
        assert_eq!(candidates("tool.cmd", &path), vec![a.join("tool.cmd")]);
        assert!(is_system_dir(Path::new(&windows_dir().unwrap()).join("System32").as_path()));
        assert!(!is_system_dir(&base));
        let _ = std::fs::remove_dir_all(&base);
    }
}

/// Bad-actor tests: a planted program taking over a command-limited secret's program.
#[cfg(all(test, windows))]
mod bad_actor {
    use super::*;

    // Attack: plant `aws.cmd` in a folder you can write that comes first on PATH, and name it with its
    // extension (`aws.cmd s3 ls`), so only that exact name is looked up and the real `aws.exe` in a
    // system folder further down isn't seen. Defense: the other extensions are considered too, and
    // the planted copy is refused.
    #[test]
    fn naming_the_extension_does_not_hide_a_planted_copy() {
        let root = std::env::temp_dir().join(format!("keylo-bad-actor-path-{}", uuid_like()));
        let user = root.join("user-bin");
        let system = root.join("system-bin");
        std::fs::create_dir_all(&user).unwrap();
        std::fs::create_dir_all(&system).unwrap();
        std::fs::write(user.join("aws.cmd"), "@echo planted").unwrap();
        std::fs::write(system.join("aws.exe"), "MZ").unwrap();
        let path = std::env::join_paths([&user, &system]).unwrap().to_string_lossy().into_owned();
        let is_system = |d: &Path| same_path(d, &system);
        for name in ["aws", "aws.cmd", "AWS.CMD"] {
            let found = considered(name, &path);
            let chosen = choose(name, &found, &is_system);
            // Plain `aws` picks the real program first; any name that would run the planted one is refused.
            match chosen {
                Ok(p) => assert!(same_path(&p, &system.join("aws.exe")), "{name}: ran {}", p.display()),
                Err(why) => assert!(why.contains("planted"), "{name}: {why}"),
            }
        }
        assert!(choose("aws.cmd", &considered("aws.cmd", &path), &is_system).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }
}

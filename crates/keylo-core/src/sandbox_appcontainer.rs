//! **AppContainer policy** for `keylo shell` on Windows (opt-in: `--isolate-fs`).
//!
//! An AppContainer is Windows' own app sandbox: a process in one can open a file only where the
//! container's SID (or "ALL APPLICATION PACKAGES", which covers Windows and Program Files) is granted
//! access in the file's permissions, and it has no network unless it's given a network capability. So,
//! like the Landlock fallback on Linux ([`crate::sandbox_landlock`]), it's an **allowlist**: the agent
//! gets the working folder, a private temp folder, its own state, `--share` paths and what it needs to
//! run, and nothing else in your home folder (`.ssh`, `.aws`, browser profiles…) can be opened.
//!
//! Unlike Landlock it can carve read-only holes out of a writable grant. Windows weighs only *allow*
//! entries for an AppContainer's own SID (a deny entry naming it is ignored), so a protected path
//! inside a writable grant (the repository's `.git/hooks` and `.git/config`, `.vscode/tasks.json`, the
//! agent's own settings and hooks) stops inheriting the grant and gets a read-only entry of its own,
//! and the folders between the grant and it are **pinned**: the container may write into them but not
//! rename, remove or replace them. The original permissions are saved first and put back afterwards. A
//! protected path that doesn't exist yet can't carry an entry; it's checked and undone after the run
//! ([`crate::sandbox_sweep`]), and so are the held ones, as a backstop.
//!
//! The grants are real entries in your files' permissions, so the shell records each one in a ledger
//! before adding it and removes them all when the sandbox ends; a ledger left by a shell that crashed
//! is swept by the next one.
//!
//! This module is pure (paths in, a [`Policy`] out) and compiles everywhere, so it's unit-tested on
//! every platform; `keylo_platform::appcontainer` applies the policy.

use crate::sandbox::{AGENT_HOME_CONFIG, PERSISTENCE_HOME_PATHS, PROJECT_AGENT_CONFIG, SECRET_HOME_DIRS};
use crate::sandbox_landlock::{agent_state, WRITABLE_DATA_DIRS, WRITABLE_DATA_FILES};

/// What a grant allows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// List this folder only (walk through it), no file in it.
    List,
    /// Read and run, the folder and everything below it.
    Read,
    /// Read and run the folder's own files (a `PATH` folder), not its subfolders.
    ReadFiles,
    /// Read, write, create and delete, the folder and everything below it.
    ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub path: String,
    pub access: Access,
}

/// The AppContainer policy for one sandbox.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Policy {
    pub grants: Vec<Grant>,
    /// Protected paths inside a writable grant: held read-only for the container.
    pub read_only: Vec<String>,
    /// Folders inside a writable grant above a protected path: can't be renamed or removed.
    pub pins: Vec<String>,
    /// Protected paths inside a writable grant that don't exist yet: checked and undone afterwards.
    pub sweep: Vec<String>,
    /// Grants left out because they would have opened too much, with why.
    pub skipped: Vec<String>,
}

impl Policy {
    /// The folders granted read-write (for the integrity sweep and the summary).
    pub fn writable(&self) -> Vec<String> {
        self.grants.iter().filter(|g| g.access == Access::ReadWrite).map(|g| g.path.clone()).collect()
    }
}

/// What [`policy`] needs to know about this sandbox. Paths are absolute Windows paths.
pub struct Inputs<'a> {
    pub home: &'a str,
    pub data_dir: &'a str,
    pub cwd: &'a str,
    /// The sandbox's private temp folder (the child's `TEMP`/`TMP`).
    pub tmp_dir: &'a str,
    /// The agent's command, to pick its state folders.
    pub program: &'a str,
    /// Programs the sandbox runs (the agent, `keylo` itself): each one's folder is readable.
    pub exec_paths: &'a [String],
    /// `PATH` entries: their own files are readable.
    pub path_dirs: &'a [String],
    pub read_files: &'a [String],
    pub rw_dirs: &'a [String],
    /// `--share` paths: absolute, `~\`/`~/`-prefixed or relative to the home folder.
    pub shares: &'a [String],
    pub lock_dir: &'a str,
    pub own_probe: &'a str,
    /// Folders every app package can already read (Windows, Program Files): not granted again.
    pub system_readable: &'a [String],
    /// The paths write protection covers ([`crate::sandbox::protected_paths`]), as Windows paths.
    pub protect: &'a [String],
}

/// `path` with `/` as `\`, no `\\?\` prefix, `.` and `..` resolved, an upper-case drive letter and no
/// trailing `\` (but `C:\`).
pub fn normalize(path: &str) -> String {
    let p = path.replace('/', "\\");
    let p = p.strip_prefix("\\\\?\\UNC\\").map(|r| format!("\\\\{r}")).unwrap_or_else(|| p.strip_prefix("\\\\?\\").unwrap_or(&p).to_string());
    let (prefix, rest) = if p.len() >= 2 && p.as_bytes()[1] == b':' {
        (format!("{}:", p[..1].to_ascii_uppercase()), &p[2..])
    } else if let Some(r) = p.strip_prefix("\\\\") {
        // \\server\share\…: keep the server and share as the prefix.
        let mut it = r.splitn(3, '\\');
        let (server, share) = (it.next().unwrap_or(""), it.next().unwrap_or(""));
        let rest = it.next().unwrap_or("");
        return format!("\\\\{server}\\{share}{}", tail(rest).map(|t| format!("\\{t}")).unwrap_or_default());
    } else {
        (String::new(), p.as_str())
    };
    match tail(rest) {
        Some(t) => format!("{prefix}\\{t}"),
        None => format!("{prefix}\\"),
    }
}

fn tail(rest: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('\\') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    (!parts.is_empty()).then(|| parts.join("\\"))
}

/// Whether `outer` is `inner` or one of its ancestors (Windows paths compare without case).
pub fn covers(outer: &str, inner: &str) -> bool {
    let (o, i) = (normalize(outer).to_lowercase(), normalize(inner).to_lowercase());
    i == o || i.starts_with(&format!("{}\\", o.trim_end_matches('\\')))
}

/// `rel` (with `/` separators) under `base`.
pub fn join(base: &str, rel: &str) -> String {
    normalize(&format!("{}\\{}", base.trim_end_matches(['\\', '/']), rel))
}

/// A `--share` value as an absolute path: absolute as is, `~\x` / `~/x` / `x` under `home`.
pub fn share_path(home: &str, share: &str) -> String {
    let s = share.trim();
    let absolute = (s.len() >= 2 && s.as_bytes()[1] == b':') || s.starts_with("\\\\");
    if absolute {
        normalize(s)
    } else {
        let rel = s.strip_prefix("~\\").or_else(|| s.strip_prefix("~/")).unwrap_or(s);
        join(home, rel)
    }
}

/// Places under the home folder where, on Windows, a program can plant code **you** run later,
/// besides the ones every platform has ([`PERSISTENCE_HOME_PATHS`]: `.gitconfig`, Git Bash's
/// `.bashrc`…): PowerShell profiles, the Startup folder, Windows Terminal's settings (a profile's
/// command line), and the editors' user settings, which live under `AppData\Roaming` here. (The
/// registry's Run keys and cmd's AutoRun aren't files: a process in an AppContainer can't write your
/// registry at all, it gets a private hive of its own.)
pub const WINDOWS_PERSISTENCE: &[&str] = &[
    "Documents/PowerShell",
    "Documents/WindowsPowerShell",
    "OneDrive/Documents/PowerShell",
    "OneDrive/Documents/WindowsPowerShell",
    "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup",
    "AppData/Local/Packages/Microsoft.WindowsTerminal_8wekyb3d8bbwe/LocalState/settings.json",
    "AppData/Local/Packages/Microsoft.WindowsTerminalPreview_8wekyb3d8bbwe/LocalState/settings.json",
    "AppData/Local/Microsoft/Windows Terminal/settings.json",
];

/// The editors' user settings on Windows (`%APPDATA%\<editor>\User\…`).
pub fn editor_settings(home: &str) -> Vec<String> {
    crate::sandbox::EDITOR_PRODUCTS
        .iter()
        .flat_map(|p| ["settings.json", "tasks.json", "mcp.json", "keybindings.json"].into_iter().map(move |f| join(home, &format!("AppData/Roaming/{p}/User/{f}"))))
        .collect()
}

/// Every path under `home` write protection names on Windows, on top of what
/// [`crate::sandbox::protected_paths`] gives for any platform.
pub fn windows_protected(home: &str) -> Vec<String> {
    let mut out: Vec<String> = WINDOWS_PERSISTENCE.iter().map(|rel| join(home, rel)).collect();
    out.extend(editor_settings(home));
    out
}

/// Whether a program can run inside an AppContainer today, as far as Keylo knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Compat {
    Works,
    /// It runs, with a caveat to tell the user.
    Caveat(&'static str),
    /// It can't do its job inside: refuse and say why.
    Refuse(&'static str),
}

/// Why the common agents and shells don't run in an AppContainer (re-tested on Windows 11, December
/// 2026): Node.js and Bun hang starting a program with pipes (fixed in libuv 1.53, which no release
/// bundles yet), Git Bash and every MSYS2 program fail to start (0xC0000142), and PowerShell can't start
/// its file system provider without access to the drive's root folder.
pub fn compatibility(program: &str) -> Compat {
    let file = program.rsplit(['/', '\\']).next().unwrap_or(program).to_ascii_lowercase();
    let stem = [".exe", ".cmd", ".bat", ".ps1"].iter().find_map(|e| file.strip_suffix(e)).unwrap_or(&file);
    const AGENT: &str = "it runs its tools through Node.js, Bun, Git Bash or PowerShell, which can't start programs inside a Windows AppContainer yet";
    match stem {
        "claude" | "codex" | "gemini" | "cursor-agent" | "copilot" | "opencode" | "qwen" | "amp" | "crush" | "kiro" => Compat::Refuse(AGENT),
        "bash" | "sh" | "zsh" | "git-bash" => Compat::Refuse("Git Bash and other MSYS2 programs fail to start inside a Windows AppContainer (error 0xC0000142)"),
        "pwsh" | "powershell" | "powershell_ise" => Compat::Refuse("PowerShell can't start its file system provider inside a Windows AppContainer"),
        "node" | "bun" | "npx" | "npm" | "pnpm" | "pnpx" | "yarn" | "deno" | "tsx" | "ts-node" => {
            Compat::Caveat("Node.js and Bun run inside, but hang when a script starts another program with pipes (child_process.exec, spawn with stdio 'pipe')")
        }
        _ => Compat::Works,
    }
}

/// Builds the sandbox's AppContainer policy. `probe` resolves a path to `Some((real, is_dir))` (`None`
/// if nothing is there); `list` names a folder's entries.
pub fn policy(inp: &Inputs, probe: &dyn Fn(&str) -> Option<(String, bool)>, list: &dyn Fn(&str) -> Vec<String>) -> Policy {
    let real = |p: &str| probe(p).map(|(r, _)| normalize(&r)).unwrap_or_else(|| normalize(p));
    let home = real(inp.home);
    let data = real(inp.data_dir);
    let lock = real(inp.lock_dir);
    let own_probe = real(inp.own_probe);
    let shared: Vec<String> = inp.shares.iter().map(|s| real(&share_path(inp.home, s))).collect();
    let secrets: Vec<String> = SECRET_HOME_DIRS.iter().map(|rel| real(&join(inp.home, rel))).filter(|s| !shared.iter().any(|x| x.eq_ignore_ascii_case(s))).collect();
    let system: Vec<String> = inp.system_readable.iter().map(|s| normalize(s)).collect();
    let mut pol = Policy::default();
    let add = |pol: &mut Policy, path: &str, access: Access, label: &str| {
        let Some((r, is_dir)) = probe(path) else { return };
        let r = normalize(&r);
        if matches!(access, Access::Read | Access::ReadFiles) && system.iter().any(|s| covers(s, &r)) {
            return; // every app package can read it already
        }
        if r.eq_ignore_ascii_case(&data) {
            return; // Keylo installed in its data folder: granted entry by entry below
        }
        let why = if covers(&r, &home) {
            Some("it contains your home folder")
        } else if covers(&r, &data) {
            Some("it contains Keylo's data folder")
        } else if secrets.iter().any(|s| covers(&r, s)) {
            Some("it contains a credential folder")
        } else if r.len() <= 3 {
            Some("it's a whole drive")
        } else {
            None
        };
        if let Some(why) = why {
            pol.skipped.push(format!("{label} {path} isn't opened in the sandbox: {why}"));
            return;
        }
        let access = match access {
            Access::ReadFiles if !is_dir => Access::Read,
            a => a,
        };
        if !pol.grants.iter().any(|g| g.path.eq_ignore_ascii_case(&r) && g.access == access) {
            pol.grants.push(Grant { path: r, access });
        }
    };

    // The workspace.
    add(&mut pol, inp.cwd, Access::ReadWrite, "The working folder");
    add(&mut pol, inp.tmp_dir, Access::ReadWrite, "The sandbox's temp folder");
    for d in inp.rw_dirs {
        add(&mut pol, d, Access::ReadWrite, "folder");
    }
    for f in inp.read_files {
        add(&mut pol, f, Access::Read, "file");
    }
    for s in inp.shares {
        add(&mut pol, &share_path(inp.home, s), Access::ReadWrite, "--share");
    }
    // The enclosing repository's .git, when the working folder is below its root (git needs it).
    let cwd = real(inp.cwd);
    let mut dir = cwd.clone();
    loop {
        let git = join(&dir, ".git");
        if probe(&git).is_some() {
            if !dir.eq_ignore_ascii_case(&cwd) {
                add(&mut pol, &git, Access::ReadWrite, "The repository's");
            }
            break;
        }
        match dir.rfind('\\') {
            Some(i) if i > 2 => dir.truncate(i),
            _ => break,
        }
    }

    // The agent's state and caches, read-write; shell and git startup files, read-only.
    for rel in agent_state(inp.program).iter().chain(&[".cache"]) {
        add(&mut pol, &join(inp.home, rel), Access::ReadWrite, "Agent state");
    }
    for rel in PERSISTENCE_HOME_PATHS {
        let path = join(inp.home, rel);
        if !shared.contains(&real(&path)) {
            add(&mut pol, &path, Access::Read, "startup file");
        }
    }

    // Programs: the folders of the executables the sandbox starts, and PATH folders' own files.
    for exe in inp.exec_paths {
        if let Some((r, false)) = probe(exe) {
            let r = normalize(&r);
            if let Some(i) = r.rfind('\\') {
                let folder = &r[..i.max(3)];
                // A folder holding your home or Keylo's data folder (Keylo installs into its data
                // folder): just the program then.
                if covers(folder, &home) || covers(folder, &data) {
                    add(&mut pol, &r, Access::Read, "program");
                } else {
                    add(&mut pol, folder, Access::Read, "program folder");
                }
            }
        }
    }
    for d in inp.path_dirs {
        let d = d.trim().trim_matches('"');
        if d.len() > 2 && d.as_bytes()[1] == b':' {
            add(&mut pol, d, Access::ReadFiles, "PATH entry");
        }
    }

    // Keylo's data folder, entry by entry: policy files read-only, the vault and audit log writable.
    if matches!(probe(&data), Some((_, true))) {
        pol.grants.push(Grant { path: data.clone(), access: Access::List });
        for name in list(&data) {
            let path = join(&data, &name);
            let Some((r, is_dir)) = probe(&path) else { continue };
            let r = normalize(&r);
            if covers(&r, &lock) || covers(&r, &own_probe) || covers(&lock, &r) {
                continue; // the lock folder, below
            }
            let lower = name.to_ascii_lowercase();
            let access = match is_dir {
                true if WRITABLE_DATA_DIRS.contains(&lower.as_str()) => Access::ReadWrite,
                false if WRITABLE_DATA_FILES.contains(&lower.as_str()) => Access::ReadWrite,
                _ => Access::Read,
            };
            pol.grants.push(Grant { path: r, access });
        }
    }
    // The sandbox key lock: list the folder, read every record and probe but this sandbox's own.
    if matches!(probe(&lock), Some((_, true))) {
        pol.grants.push(Grant { path: lock.clone(), access: Access::List });
        for name in list(&lock) {
            match probe(&join(&lock, &name)) {
                Some((r, false)) if !normalize(&r).eq_ignore_ascii_case(&own_probe) => pol.grants.push(Grant { path: normalize(&r), access: Access::Read }),
                _ => {}
            }
        }
    }
    // Last line of defence: nothing but a listing may reach the probe.
    pol.grants.retain(|g| g.access == Access::List || !covers(&g.path, &own_probe));

    // Write protection: what's protected and inside a writable grant is held read-only (or, missing,
    // swept), and the folders between the grant and it are pinned. What's outside every writable
    // grant is read-only (or unreadable) already.
    let writable: Vec<String> = pol.writable();
    // The data folder's writable files are Keylo's own (the vault, the audit log): never denied.
    let data_writable = |p: &str| covers(&data, p);
    for p in inp.protect {
        let p = normalize(p);
        let target = probe(&p).map(|(r, _)| normalize(&r));
        let at = target.clone().unwrap_or_else(|| p.clone());
        let Some(root) = writable.iter().filter(|w| covers(w, &at)).max_by_key(|w| w.len()) else { continue };
        if data_writable(&at) || shared.iter().any(|s| covers(s, &at)) {
            continue;
        }
        if root.eq_ignore_ascii_case(&at) {
            // The whole grant is protected (a PATH folder you chose as the working folder): it stays
            // writable, as on the other platforms, where such a folder isn't protected either.
            continue;
        }
        match target {
            Some(t) => {
                if !pol.read_only.iter().any(|x| x.eq_ignore_ascii_case(&t)) {
                    pol.read_only.push(t.clone());
                }
                // Also checked afterwards: a rename of a folder above a pin's reach, or a link
                // swapped in, still shows up there.
                if !pol.sweep.iter().any(|x| x.eq_ignore_ascii_case(&t)) {
                    pol.sweep.push(t);
                }
            }
            None => {
                if !pol.sweep.iter().any(|x| x.eq_ignore_ascii_case(&p)) {
                    pol.sweep.push(p.clone());
                }
            }
        }
        // Pin the existing folders strictly between the grant and the protected path.
        let mut d = at.clone();
        while let Some(i) = d.rfind('\\') {
            d.truncate(i);
            if d.len() <= root.len() || !covers(root, &d) {
                break;
            }
            if matches!(probe(&d), Some((_, true))) && !pol.pins.iter().any(|x| x.eq_ignore_ascii_case(&d)) {
                pol.pins.push(d.clone());
            }
        }
    }
    pol.pins.sort_by_key(|p| (p.matches('\\').count(), p.to_lowercase()));
    pol
}

/// The agent's project-level settings under `dir` (for a caller that protects a folder it wasn't
/// given through [`crate::sandbox::protected_paths`]).
pub fn project_config(dir: &str) -> Vec<String> {
    PROJECT_AGENT_CONFIG.iter().map(|rel| join(dir, rel)).collect()
}

/// The agent settings under `home` that are protected, as Windows paths.
pub fn home_agent_config(home: &str) -> Vec<String> {
    AGENT_HOME_CONFIG.iter().map(|rel| join(home, rel)).collect()
}

/// Converts between Windows paths and the `/`-rooted form [`crate::sandbox::protected_paths`] works
/// in (`C:\Users\me` ⇄ `/C:/Users/me`), so the planner every platform shares runs on Windows too.
pub fn to_slash(p: &str) -> String {
    format!("/{}", normalize(p).replace('\\', "/").trim_end_matches('/'))
}

/// The inverse of [`to_slash`].
pub fn from_slash(p: &str) -> String {
    normalize(p.strip_prefix('/').unwrap_or(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn normalizes_windows_paths() {
        assert_eq!(normalize(r"c:\Users\me\"), r"C:\Users\me");
        assert_eq!(normalize(r"\\?\C:\Users\me\.\x\..\y"), r"C:\Users\me\y");
        assert_eq!(normalize("C:/Users/me"), r"C:\Users\me");
        assert_eq!(normalize(r"C:\"), r"C:\");
        assert_eq!(normalize(r"\\?\UNC\srv\share\a\"), r"\\srv\share\a");
        assert!(covers(r"C:\Users\Me", r"c:\users\me\.ssh"));
        assert!(!covers(r"C:\Users\Me", r"C:\Users\Melissa"));
        assert_eq!(share_path(r"C:\Users\me", "~/.aws"), r"C:\Users\me\.aws");
        assert_eq!(share_path(r"C:\Users\me", r"D:\data"), r"D:\data");
        assert_eq!(to_slash(r"C:\Users\me"), "/C:/Users/me");
        assert_eq!(from_slash("/C:/Users/me/.git/hooks"), r"C:\Users\me\.git\hooks");
    }

    #[test]
    fn agents_and_shells_that_cant_run_are_refused() {
        assert!(matches!(compatibility(r"C:\Users\me\.local\bin\claude.exe"), Compat::Refuse(_)));
        assert!(matches!(compatibility("codex"), Compat::Refuse(_)));
        assert!(matches!(compatibility("gemini.cmd"), Compat::Refuse(_)));
        assert!(matches!(compatibility("pwsh"), Compat::Refuse(_)));
        assert!(matches!(compatibility(r"C:\Program Files\Git\bin\bash.exe"), Compat::Refuse(_)));
        assert!(matches!(compatibility("node"), Compat::Caveat(_)));
        assert_eq!(compatibility("python"), Compat::Works);
        assert_eq!(compatibility("cmd.exe"), Compat::Works);
        assert_eq!(compatibility("git"), Compat::Works);
    }

    struct Fs(BTreeMap<String, bool>);
    impl Fs {
        fn new(entries: &[(&str, bool)]) -> Fs {
            Fs(entries.iter().map(|(p, d)| (p.to_lowercase(), *d)).collect())
        }
        fn probe(&self, p: &str) -> Option<(String, bool)> {
            let n = normalize(p);
            self.0.get(&n.to_lowercase()).map(|d| (n, *d))
        }
        fn list(&self, d: &str) -> Vec<String> {
            let prefix = format!("{}\\", normalize(d).to_lowercase());
            self.0.keys().filter_map(|k| k.strip_prefix(&prefix)).filter(|r| !r.contains('\\')).map(str::to_string).collect()
        }
    }

    fn fs() -> Fs {
        Fs::new(&[
            (r"C:\Users\me", true),
            (r"C:\Users\me\.ssh", true),
            (r"C:\Users\me\.gitconfig", false),
            (r"C:\Users\me\.claude", true),
            (r"C:\Users\me\.claude\settings.json", false),
            (r"C:\Users\me\.claude\hooks", true),
            (r"C:\Users\me\.cargo\bin", true),
            (r"C:\Users\me\.cargo\bin\cargo.exe", false),
            (r"C:\Users\me\AppData\Local\Keylo", true),
            (r"C:\Users\me\AppData\Local\Keylo\keylo.exe", false),
            (r"C:\Users\me\AppData\Local\Keylo\data", true),
            (r"C:\Users\me\AppData\Local\Keylo\data\config.json", false),
            (r"C:\Users\me\AppData\Local\Keylo\data\keylo.db", false),
            (r"C:\Users\me\AppData\Local\Keylo\data\audit.log", false),
            (r"C:\Users\me\AppData\Local\Keylo\data\logs", true),
            (r"C:\Users\me\AppData\Local\Keylo\data\sandbox-locks", true),
            (r"C:\Users\me\AppData\Local\Keylo\data\sandbox-locks\a.json", false),
            (r"C:\Users\me\AppData\Local\Keylo\data\sandbox-locks\a.probe", false),
            (r"C:\Users\me\AppData\Local\Keylo\data\sandbox-locks\b.json", false),
            (r"C:\Users\me\AppData\Local\Keylo\data\sandbox-locks\b.probe", false),
            (r"D:\src\app", true),
            (r"D:\src\app\.git", true),
            (r"D:\src\app\.git\hooks", true),
            (r"D:\src\app\.git\config", false),
            (r"D:\src\app\.vscode", true),
            (r"D:\src\app\.vscode\tasks.json", false),
            (r"C:\Temp\keylo-shell-tmp-1", true),
            (r"C:\Program Files\Git\cmd", true),
            (r"C:\Program Files\Git\cmd\git.exe", false),
        ])
    }

    fn plan(fs: &Fs, cwd: &str, program: &str, shares: &[String], protect: &[String]) -> Policy {
        let exec = vec![r"C:\Users\me\AppData\Local\Keylo\keylo.exe".to_string(), r"C:\Program Files\Git\cmd\git.exe".to_string()];
        let path_dirs = vec![r"C:\Users\me\.cargo\bin".to_string(), r"C:\Program Files\Git\cmd".to_string(), "relative".to_string()];
        let system = vec![r"C:\Windows".to_string(), r"C:\Program Files".to_string()];
        policy(
            &Inputs {
                home: r"C:\Users\me",
                data_dir: r"C:\Users\me\AppData\Local\Keylo\data",
                cwd,
                tmp_dir: r"C:\Temp\keylo-shell-tmp-1",
                program,
                exec_paths: &exec,
                path_dirs: &path_dirs,
                read_files: &[],
                rw_dirs: &[],
                shares,
                lock_dir: r"C:\Users\me\AppData\Local\Keylo\data\sandbox-locks",
                own_probe: r"C:\Users\me\AppData\Local\Keylo\data\sandbox-locks\a.probe",
                system_readable: &system,
                protect,
            },
            &|p| fs.probe(p),
            &|d| fs.list(d),
        )
    }

    fn has(pol: &Policy, path: &str, access: Access) -> bool {
        pol.grants.iter().any(|g| g.path.eq_ignore_ascii_case(path) && g.access == access)
    }

    #[test]
    fn grants_the_workspace_tools_and_data_files_but_not_the_home_folder() {
        let fs = fs();
        let pol = plan(&fs, r"D:\src\app", "claude", &[], &[]);
        assert!(has(&pol, r"D:\src\app", Access::ReadWrite));
        assert!(has(&pol, r"C:\Temp\keylo-shell-tmp-1", Access::ReadWrite));
        assert!(has(&pol, r"C:\Users\me\.claude", Access::ReadWrite), "the agent's state");
        assert!(has(&pol, r"C:\Users\me\.gitconfig", Access::Read), "git's startup file, read-only");
        assert!(has(&pol, r"C:\Users\me\.cargo\bin", Access::ReadFiles), "a PATH folder's own files");
        assert!(has(&pol, r"C:\Users\me\AppData\Local\Keylo\keylo.exe", Access::Read), "keylo itself (its folder holds the data folder)");
        assert!(!pol.grants.iter().any(|g| g.path.starts_with(r"C:\Program Files")), "Program Files is readable already");
        assert!(!pol.grants.iter().any(|g| g.path.eq_ignore_ascii_case(r"C:\Users\me") || g.path.contains(".ssh")));
        // The data folder: listed, policy read-only, vault/audit/logs writable.
        let data = r"C:\Users\me\AppData\Local\Keylo\data";
        assert!(has(&pol, data, Access::List));
        assert!(has(&pol, &format!(r"{data}\config.json"), Access::Read));
        assert!(has(&pol, &format!(r"{data}\keylo.db"), Access::ReadWrite));
        assert!(has(&pol, &format!(r"{data}\audit.log"), Access::ReadWrite));
        assert!(has(&pol, &format!(r"{data}\logs"), Access::ReadWrite));
        // The lock folder: every record and probe readable but this sandbox's own probe.
        assert!(has(&pol, &format!(r"{data}\sandbox-locks"), Access::List));
        assert!(has(&pol, &format!(r"{data}\sandbox-locks\b.probe"), Access::Read));
        assert!(has(&pol, &format!(r"{data}\sandbox-locks\a.json"), Access::Read));
        assert!(!pol.grants.iter().any(|g| g.path.ends_with("a.probe")));
    }

    #[test]
    fn a_working_folder_of_home_or_a_drive_is_refused() {
        let fs = fs();
        let pol = plan(&fs, r"C:\Users\me", "python", &[], &[]);
        assert!(!has(&pol, r"C:\Users\me", Access::ReadWrite));
        assert!(pol.skipped.iter().any(|s| s.contains("home folder")));
    }

    #[test]
    fn protected_paths_inside_writable_grants_are_denied_pinned_or_swept() {
        let fs = fs();
        let protect: Vec<String> = [
            r"D:\src\app\.git\hooks",
            r"D:\src\app\.git\config",
            r"D:\src\app\.vscode\tasks.json",
            r"D:\src\app\.claude\settings.json", // missing: swept
            r"C:\Users\me\.claude\settings.json",
            r"C:\Users\me\.claude\hooks",
            r"C:\Users\me\.bashrc", // outside every writable grant: nothing to do
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let pol = plan(&fs, r"D:\src\app", "claude", &[], &protect);
        for p in [r"D:\src\app\.git\hooks", r"D:\src\app\.git\config", r"D:\src\app\.vscode\tasks.json", r"C:\Users\me\.claude\settings.json", r"C:\Users\me\.claude\hooks"] {
            assert!(pol.read_only.iter().any(|d| d.eq_ignore_ascii_case(p)), "{p} held: {:?}", pol.read_only);
        }
        assert!(pol.sweep.contains(&r"D:\src\app\.claude\settings.json".to_string()), "a missing one is swept");
        assert!(pol.sweep.contains(&r"D:\src\app\.git\hooks".to_string()), "a held one is swept too");
        assert!(pol.pins.contains(&r"D:\src\app\.git".to_string()));
        assert!(pol.pins.contains(&r"D:\src\app\.vscode".to_string()));
        assert!(!pol.pins.iter().any(|p| p.eq_ignore_ascii_case(r"D:\src\app")), "the grant itself isn't pinned");
        assert!(!pol.read_only.iter().any(|d| d.contains(".bashrc")));
    }

    #[test]
    fn a_share_lifts_protection() {
        let fs = fs();
        let protect = vec![r"D:\src\app\.git\hooks".to_string()];
        let pol = plan(&fs, r"D:\src\app", "python", &[r"D:\src\app\.git\hooks".to_string()], &protect);
        assert!(pol.read_only.is_empty());
    }
}

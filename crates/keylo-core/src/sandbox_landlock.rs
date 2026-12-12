//! **Landlock fallback** for `keylo shell` on Linux machines without bubblewrap.
//!
//! Landlock (Linux 5.13+) lets an unprivileged process restrict itself, irreversibly, and the
//! restriction is inherited by every descendant (a `setsid`/double-forked daemon included). `keylo
//! shell` prefers bubblewrap; when `bwrap` isn't installed but the kernel has Landlock enabled, the
//! agent is restricted with Landlock instead, applied in the child between `fork` and `exec`.
//!
//! Design, and how it differs from the bubblewrap sandbox ([`crate::sandbox::bwrap_command`]):
//!
//! - **Allowlist, not a denylist.** Landlock can only *grant* access to file hierarchies; it can't
//!   mask or remap a path (no tmpfs over `~/.ssh`, no `/dev/null` over a probe) and can't carve a
//!   read-only hole out of a writable grant. So instead of bubblewrap's "`$HOME` read-write minus the
//!   credential folders", the agent gets: the system read/execute, the working folder, a private temp
//!   folder (`TMPDIR`), its own state (`~/.claude`, `~/.codex`…), caches, `--share` paths, and
//!   read-only shell/git startup files. The rest of `$HOME` (`~/.ssh`, `~/.aws`, every other dotfile)
//!   simply isn't granted: opening it fails with `EACCES` (under bubblewrap it would look empty).
//! - **No grant may contain `$HOME`, Keylo's data folder or a credential folder.** A working folder of
//!   `~` (or `/`) would otherwise open everything, so such a grant is dropped and reported.
//! - **Keylo's data folder is enumerated.** Policy files and the vault are granted read-only one by one;
//!   only the audit log, its lock, the SQLite vault files and `logs/` are writable. Creating, renaming
//!   or deleting files in the folder is refused, which also pins the folder against replacement.
//! - **The sandbox key lock** ([`crate::sandbox_lock`]): the lock folder may be listed, and every file
//!   in it is granted read-only *except this sandbox's own probe*, which is therefore unreadable
//!   inside: exactly the "can't read my probe → I'm inside" signal bubblewrap gives by masking it.
//!   Records registered after the sandbox started aren't readable inside either, so they're not seen.
//! - **Residual, compared with bubblewrap:** the repository's `.git/hooks` stay writable when they lie
//!   inside the working folder (no read-only hole in a writable grant); agents that write new files
//!   directly in `$HOME` (an atomic rewrite of `~/.claude.json`) can't; and the system is visible as is
//!   (no private `/proc` or `/dev`, other processes' `/tmp` files are not granted at all).
//! - **Network (ABI 4, Linux 6.7+):** TCP `connect` is allowed only to the egress proxy's port and TCP
//!   `bind` to none, so TCP traffic must go through Keylo's proxy. Landlock matches the *port* only
//!   (not the address), and doesn't cover UDP, so this is weaker than bubblewrap's empty network
//!   namespace. With ABI 6 connecting to abstract UNIX sockets outside the sandbox is refused too.
//!   Below ABI 4 the network isn't kernel-bounded and the shell says so.

use crate::sandbox::{PERSISTENCE_HOME_PATHS, SECRET_HOME_DIRS};

/// The first Landlock ABI that can restrict TCP (Linux 6.7).
pub const NET_ABI: i32 = 4;

/// What a grant allows, mapped onto Landlock access rights by [`sys::prepare`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// List a directory (and its subdirectories), but read no file in it.
    List,
    /// Read files and list directories.
    Read,
    /// Read, list, and execute.
    ReadExec,
    /// Everything: create, delete, rename, write, execute.
    ReadWrite,
    /// Read and write an existing file in place (no create, delete or rename).
    FileReadWrite,
    /// A device node: read, write, ioctl.
    Device,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The resolved path the rule is placed on.
    pub path: String,
    pub access: Access,
}

/// The Landlock ruleset for one sandbox, before it is turned into kernel rules.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Whether file access is restricted at all (false: network only, and `grants` is unused).
    pub restrict_fs: bool,
    pub grants: Vec<Grant>,
    /// Grants left out because they would have opened too much, with why (for the user).
    pub skipped: Vec<String>,
    /// With kernel network isolation: the only TCP port the sandbox may connect to.
    pub connect_port: Option<u16>,
}

/// What [`policy`] needs to know about this sandbox. Paths are absolute.
pub struct Inputs<'a> {
    pub home: &'a str,
    pub data_dir: &'a str,
    pub cwd: &'a str,
    /// The sandbox's private temp folder (the child's `TMPDIR`).
    pub tmp_dir: &'a str,
    /// The agent's command (`claude`, `/usr/bin/codex`…), to pick its state folders.
    pub program: &'a str,
    /// Executables the sandbox runs (the agent, `keylo` itself): each one's folder is read/execute.
    pub exec_paths: &'a [String],
    /// `PATH` entries: read/execute.
    pub path_dirs: &'a [String],
    /// Extra files to read (the sandbox's MCP registration).
    pub read_files: &'a [String],
    /// Extra folders to write (the credential-store shield folder).
    pub rw_dirs: &'a [String],
    /// `--share` paths: absolute, `~/`-prefixed or relative to `$HOME`.
    pub shares: &'a [String],
    pub lock_dir: &'a str,
    pub own_probe: &'a str,
}

/// Read/execute system folders (bubblewrap binds the same read-only, plus `/var`).
const SYSTEM_RX: &[&str] = &["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/etc", "/opt", "/nix/store"];
/// Read-only system folders.
const SYSTEM_R: &[&str] = &["/var", "/proc", "/sys"];
/// Device nodes a terminal program needs.
const DEVICES: &[&str] = &["/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty", "/dev/ptmx", "/dev/pts"];
/// Writable everywhere: caches build tools expect (no credentials live there).
const GENERIC_STATE: &[&str] = &[".cache", ".npm"];
/// Files in Keylo's data folder the sandboxed `keylo` writes in place.
pub const WRITABLE_DATA_FILES: &[&str] = &["audit.log", "audit.lock", "keylo.db", "keylo.db-wal", "keylo.db-shm"];
/// Folders in Keylo's data folder the sandboxed `keylo` writes (the diagnostic log, which rotates).
pub const WRITABLE_DATA_DIRS: &[&str] = &["logs"];

/// The agent's own state under `$HOME`, which it rewrites as it runs.
pub fn agent_state(program: &str) -> &'static [&'static str] {
    let file = program.rsplit(['/', '\\']).next().unwrap_or(program).to_ascii_lowercase();
    match file.as_str() {
        "claude" => &[".claude", ".claude.json", ".claude.json.backup", ".config/claude", ".local/share/claude", ".local/state/claude"],
        "codex" => &[".codex"],
        "gemini" => &[".gemini"],
        _ => &[],
    }
}

/// Whether `outer` is `inner` or one of its ancestors.
fn covers(outer: &str, inner: &str) -> bool {
    outer == "/" || inner == outer || inner.starts_with(&format!("{outer}/"))
}

fn trim(p: &str) -> &str {
    let t = p.trim_end_matches('/');
    if t.is_empty() { "/" } else { t }
}

/// Builds the sandbox's Landlock policy. `probe` resolves a path (symlinks followed) to
/// `Some((real, is_dir))`, `None` if nothing is there; `list` names the entries of a folder. Pure and
/// unit-testable: [`crate::sandbox::probe_path`] and a `read_dir` are the real ones.
pub fn policy(inp: &Inputs, probe: &dyn Fn(&str) -> Option<(String, bool)>, list: &dyn Fn(&str) -> Vec<String>) -> Policy {
    let real = |p: &str| probe(p).map(|(r, _)| r).unwrap_or_else(|| trim(p).to_string());
    let home = real(trim(inp.home));
    let data = real(trim(inp.data_dir));
    let lock = real(trim(inp.lock_dir));
    let own_probe = real(inp.own_probe);
    let home_t = trim(inp.home);
    let in_home = |rel: &str| format!("{home_t}/{rel}");
    let share_path = |s: &str| -> String {
        if s.starts_with('/') {
            s.to_string()
        } else {
            in_home(s.strip_prefix("~/").unwrap_or(s))
        }
    };
    let shared: Vec<String> = inp.shares.iter().map(|s| real(&share_path(s))).collect();
    // Credential folders that aren't shared, resolved: nothing broader may be granted over them.
    let secrets: Vec<String> = SECRET_HOME_DIRS
        .iter()
        .map(|rel| real(&in_home(rel)))
        .filter(|s| !shared.iter().any(|x| x == s))
        .collect();
    let mut pol = Policy { restrict_fs: true, ..Policy::default() };
    let add = |pol: &mut Policy, path: &str, access: Access, label: &str| {
        let Some((r, is_dir)) = probe(path) else { return };
        let why = if covers(&r, &home) {
            Some("it contains your home folder")
        } else if covers(&r, &data) {
            Some("it contains Keylo's data folder")
        } else if secrets.iter().any(|s| covers(&r, s)) {
            Some("it contains a credential folder")
        } else {
            None
        };
        if let Some(why) = why {
            pol.skipped.push(format!("{label} {path} isn't opened in the sandbox: {why}"));
            return;
        }
        let access = match access {
            Access::ReadWrite if !is_dir => Access::FileReadWrite,
            a => a,
        };
        if !pol.grants.iter().any(|g| g.path == r && g.access == access) {
            pol.grants.push(Grant { path: r, access });
        }
    };

    for d in SYSTEM_RX {
        add(&mut pol, d, Access::ReadExec, "system folder");
    }
    for d in SYSTEM_R {
        add(&mut pol, d, Access::Read, "system folder");
    }
    // DNS: /etc/resolv.conf is often a link into /run (systemd-resolved).
    if let Some((r, false)) = probe("/etc/resolv.conf") {
        if !covers("/etc", &r) {
            add(&mut pol, &r, Access::Read, "resolver config");
        }
    }
    for d in DEVICES {
        add(&mut pol, d, Access::Device, "device");
    }
    add(&mut pol, "/dev/shm", Access::ReadWrite, "shared memory");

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
        add(&mut pol, &share_path(s), Access::ReadWrite, "--share");
    }
    // The enclosing repository's .git, when the working folder is below its root (git needs it).
    let cwd = trim(inp.cwd).to_string();
    let mut dir = cwd.clone();
    while dir.len() > 1 {
        let git = format!("{dir}/.git");
        if matches!(probe(&git), Some((_, true))) {
            if dir != cwd {
                add(&mut pol, &git, Access::ReadWrite, "The repository's");
            }
            break;
        }
        match dir.rfind('/') {
            Some(i) => dir.truncate(i),
            None => break,
        }
    }

    // The agent's state and caches, read-write; shell and git startup files, read-only.
    for rel in agent_state(inp.program).iter().chain(GENERIC_STATE) {
        add(&mut pol, &in_home(rel), Access::ReadWrite, "Agent state");
    }
    for rel in PERSISTENCE_HOME_PATHS {
        let path = in_home(rel);
        if !shared.contains(&real(&path)) {
            add(&mut pol, &path, Access::Read, "startup file");
        }
    }

    // Programs: PATH, and the folders of the executables the sandbox starts.
    for d in inp.path_dirs {
        if d.starts_with('/') {
            add(&mut pol, d, Access::ReadExec, "PATH entry");
        }
    }
    for exe in inp.exec_paths {
        if let Some((r, false)) = probe(exe) {
            if let Some(parent) = std::path::Path::new(&r).parent() {
                add(&mut pol, &parent.to_string_lossy(), Access::ReadExec, "program folder");
            }
        }
    }

    // Keylo's data folder, entry by entry (see the module docs).
    if matches!(probe(&data), Some((_, true))) {
        pol.grants.push(Grant { path: data.clone(), access: Access::List });
        for name in list(&data) {
            let path = format!("{data}/{name}");
            let Some((r, is_dir)) = probe(&path) else { continue };
            if covers(&r, &lock) || covers(&r, &own_probe) {
                continue; // the lock folder, below
            }
            let access = match (is_dir, name.as_str()) {
                (true, n) if WRITABLE_DATA_DIRS.contains(&n) => Access::ReadWrite,
                (false, n) if WRITABLE_DATA_FILES.contains(&n) => Access::FileReadWrite,
                _ => Access::Read,
            };
            pol.grants.push(Grant { path: r, access });
        }
    }
    // The sandbox key lock: list the folder, read every record and probe but this sandbox's own.
    if matches!(probe(&lock), Some((_, true))) {
        pol.grants.push(Grant { path: lock.clone(), access: Access::List });
        for name in list(&lock) {
            let path = format!("{lock}/{name}");
            match probe(&path) {
                Some((r, false)) if r != own_probe => pol.grants.push(Grant { path: r, access: Access::Read }),
                _ => {}
            }
        }
    }
    // Last line of defence: nothing but a listing may reach the probe.
    pol.grants.retain(|g| g.access == Access::List || !covers(&g.path, &own_probe));
    pol
}

/// The Linux sandbox engine `keylo shell` uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    Bubblewrap,
    Landlock { abi: i32 },
    None,
}

/// Bubblewrap when it's installed, else Landlock when the kernel has it (`abi` ≥ 1), else nothing.
pub fn choose_engine(has_bwrap: bool, landlock_abi: i32) -> Engine {
    if has_bwrap {
        Engine::Bubblewrap
    } else if landlock_abi >= 1 {
        Engine::Landlock { abi: landlock_abi }
    } else {
        Engine::None
    }
}

/// Whether Landlock on a kernel with `abi` can bound the network (TCP connect/bind).
pub fn can_limit_network(abi: i32) -> bool {
    abi >= NET_ABI
}

/// The TCP port rule for the policy: only the egress proxy's port, when the network is isolated and
/// the kernel can enforce it; `None` leaves the network to the (cooperative) proxy alone.
pub fn connect_port(abi: i32, isolate_net: bool, proxy_port: Option<u16>) -> Option<u16> {
    if isolate_net && can_limit_network(abi) {
        proxy_port
    } else {
        None
    }
}

/// Makes sure the files the sandboxed `keylo` writes in place exist before the sandbox starts (it can't
/// create files in the data folder): the audit log and its lock and, for the SQLite vault, its WAL
/// files. Existing files are left as they are.
pub fn prepare_data_dir(data_dir: &std::path::Path) {
    let touch = |name: &str| {
        let _ = std::fs::OpenOptions::new().create(true).append(true).open(data_dir.join(name));
    };
    touch("audit.log");
    touch("audit.lock");
    if data_dir.join("keylo.db").is_file() {
        touch("keylo.db-wal");
        touch("keylo.db-shm");
    }
    let _ = std::fs::create_dir_all(data_dir.join("logs"));
}

/// The kernel side: the running kernel's ABI, and the ruleset made from a [`Policy`].
#[cfg(target_os = "linux")]
pub mod sys {
    use super::{Access, Policy};
    use landlock::{
        Access as _, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath, PathFd, Ruleset, RulesetAttr,
        RulesetCreatedAttr, Scope, ABI,
    };
    use std::os::fd::{AsRawFd, OwnedFd};

    /// The highest ABI this policy was written and tested against: newer kernels may add access rights
    /// (and handling a right nobody is granted would refuse it everywhere), so we stop here.
    const VETTED: i32 = 6;

    /// The running kernel's Landlock ABI version; 0 if Landlock isn't built in or isn't enabled.
    pub fn abi() -> i32 {
        // LANDLOCK_CREATE_RULESET_VERSION
        let v = unsafe { libc::syscall(libc::SYS_landlock_create_ruleset, std::ptr::null::<libc::c_void>(), 0usize, 1u32) };
        if v < 0 {
            0
        } else {
            v as i32
        }
    }

    /// A ruleset ready to enforce. Built in the parent; [`Prepared::restrict_self`] runs in the child.
    pub struct Prepared {
        fd: OwnedFd,
    }

    /// Builds the kernel ruleset for `policy` on a kernel with `abi` (from [`abi`]).
    pub fn prepare(policy: &Policy, abi: i32) -> Result<Prepared, String> {
        let err = |e: landlock::RulesetError| format!("Landlock: {e}");
        let v = ABI::from(abi.min(VETTED));
        let fs_all = AccessFs::from_all(v);
        let mut rs = Ruleset::default().set_compatibility(CompatLevel::HardRequirement);
        if policy.restrict_fs {
            rs = rs.handle_access(fs_all).map_err(err)?;
        }
        if policy.connect_port.is_some() {
            rs = rs.handle_access(AccessNet::from_all(v)).map_err(err)?;
            if abi >= 6 {
                rs = rs.scope(Scope::AbstractUnixSocket).map_err(err)?;
            }
        }
        let mut created = rs.create().map_err(err)?;
        let read: BitFlags<AccessFs> = AccessFs::ReadFile | AccessFs::ReadDir;
        for g in policy.grants.iter().filter(|_| policy.restrict_fs) {
            // A path that vanished since the policy was built is simply not granted.
            let Ok(fd) = PathFd::new(&g.path) else { continue };
            let is_dir = std::fs::metadata(&g.path).map(|m| m.is_dir()).unwrap_or(false);
            let mut access: BitFlags<AccessFs> = match g.access {
                Access::List => AccessFs::ReadDir.into(),
                Access::Read => read,
                Access::ReadExec => read | AccessFs::Execute,
                Access::ReadWrite => fs_all,
                Access::FileReadWrite => AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Truncate,
                Access::Device => AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::IoctlDev,
            };
            access &= fs_all;
            if !is_dir {
                access &= AccessFs::from_file(v);
            }
            if access.is_empty() {
                continue;
            }
            created = created.add_rule(PathBeneath::new(fd, access)).map_err(err)?;
        }
        if let Some(port) = policy.connect_port {
            // Connect only to the proxy's port; no bind rule at all.
            created = created.add_rule(NetPort::new(port, AccessNet::ConnectTcp)).map_err(err)?;
        }
        let fd: Option<OwnedFd> = created.into();
        fd.map(|fd| Prepared { fd }).ok_or_else(|| "Landlock isn't enabled on this kernel.".to_string())
    }

    impl Prepared {
        /// Enforces the ruleset on the calling process (and all it later starts). Async-signal-safe —
        /// one `prctl` and one syscall, no allocation — so it can run in `pre_exec` after `fork`.
        pub fn restrict_self(&self) -> std::io::Result<()> {
            unsafe {
                if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::syscall(libc::SYS_landlock_restrict_self, self.fd.as_raw_fd(), 0u32) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOME: &str = "/home/me";
    const DATA: &str = "/home/me/.local/share/Keylo";
    const LOCK: &str = "/home/me/.local/share/Keylo/sandbox-locks";
    const PROBE: &str = "/home/me/.local/share/Keylo/sandbox-locks/mine.probe";

    /// A fake filesystem: `dirs` and `files` exist (as themselves), everything else doesn't.
    fn fs<'a>(dirs: &'a [&'a str], files: &'a [&'a str]) -> impl Fn(&str) -> Option<(String, bool)> + 'a {
        move |p: &str| {
            let p = p.trim_end_matches('/');
            if dirs.contains(&p) || SYSTEM_RX.contains(&p) || SYSTEM_R.contains(&p) || p == "/dev/shm" {
                Some((p.to_string(), true))
            } else if files.contains(&p) || DEVICES.contains(&p) {
                Some((p.to_string(), false))
            } else {
                None
            }
        }
    }

    fn list(p: &str) -> Vec<String> {
        match p {
            DATA => ["config.json", "vault.json", "audit.log", "audit.lock", "logs", "blobs", "sandbox-locks"].map(String::from).to_vec(),
            LOCK => ["mine.json", "mine.probe", "other.json", "other.probe"].map(String::from).to_vec(),
            _ => vec![],
        }
    }

    fn inputs<'a>(cwd: &'a str, program: &'a str, shares: &'a [String]) -> Inputs<'a> {
        Inputs {
            home: HOME,
            data_dir: DATA,
            cwd,
            tmp_dir: "/tmp/keylo-shell-tmp-1",
            program,
            exec_paths: &[],
            path_dirs: &[],
            read_files: &[],
            rw_dirs: &[],
            shares,
            lock_dir: LOCK,
            own_probe: PROBE,
        }
    }

    const DIRS: &[&str] = &[HOME, DATA, LOCK, "/home/me/src/app", "/home/me/.ssh", "/home/me/.claude", "/home/me/.cache", "/home/me/.local/share/Keylo/logs", "/home/me/.local/share/Keylo/blobs", "/tmp/keylo-shell-tmp-1", "/home/me/.aws"];
    const FILES: &[&str] = &[
        "/home/me/.claude.json",
        "/home/me/.bashrc",
        "/home/me/.gitconfig",
        "/home/me/.local/share/Keylo/config.json",
        "/home/me/.local/share/Keylo/vault.json",
        "/home/me/.local/share/Keylo/audit.log",
        "/home/me/.local/share/Keylo/audit.lock",
        "/home/me/.local/share/Keylo/sandbox-locks/mine.json",
        "/home/me/.local/share/Keylo/sandbox-locks/mine.probe",
        "/home/me/.local/share/Keylo/sandbox-locks/other.json",
        "/home/me/.local/share/Keylo/sandbox-locks/other.probe",
    ];

    fn access_of(p: &Policy, path: &str) -> Vec<Access> {
        p.grants.iter().filter(|g| g.path == path).map(|g| g.access).collect()
    }

    /// Whether `path` is readable under `p` (a Read/ReadExec/ReadWrite/FileReadWrite grant covers it).
    fn readable(p: &Policy, path: &str) -> bool {
        p.grants.iter().any(|g| g.access != Access::List && covers(&g.path, path))
    }

    #[test]
    fn workspace_and_agent_state_are_writable_but_home_and_credentials_are_not_granted() {
        let probe = fs(DIRS, FILES);
        let p = policy(&inputs("/home/me/src/app", "claude", &[]), &probe, &list);
        assert_eq!(access_of(&p, "/home/me/src/app"), vec![Access::ReadWrite]);
        assert_eq!(access_of(&p, "/tmp/keylo-shell-tmp-1"), vec![Access::ReadWrite]);
        assert_eq!(access_of(&p, "/home/me/.claude"), vec![Access::ReadWrite]);
        assert_eq!(access_of(&p, "/home/me/.claude.json"), vec![Access::FileReadWrite]);
        assert_eq!(access_of(&p, "/home/me/.cache"), vec![Access::ReadWrite]);
        // Startup files: readable, not writable.
        assert_eq!(access_of(&p, "/home/me/.bashrc"), vec![Access::Read]);
        assert_eq!(access_of(&p, "/home/me/.gitconfig"), vec![Access::Read]);
        // $HOME itself and the credential folders: no grant at all.
        assert!(access_of(&p, HOME).is_empty());
        assert!(!readable(&p, "/home/me/.ssh/id_ed25519"));
        assert!(!readable(&p, "/home/me/.aws/credentials"));
        assert!(!readable(&p, "/home/me/notes.txt"));
        // The system is readable and executable; /tmp in general is not granted.
        assert_eq!(access_of(&p, "/usr"), vec![Access::ReadExec]);
        assert_eq!(access_of(&p, "/proc"), vec![Access::Read]);
        assert_eq!(access_of(&p, "/dev/null"), vec![Access::Device]);
        assert!(!readable(&p, "/tmp/other-user-file"));
        assert!(p.skipped.is_empty(), "{:?}", p.skipped);
    }

    #[test]
    fn another_agent_gets_its_own_state_not_claudes() {
        let probe = fs(&["/home/me/.codex", "/home/me/.claude", "/home/me/src"], &[]);
        let p = policy(&inputs("/home/me/src", "/usr/local/bin/codex", &[]), &probe, &list);
        assert_eq!(access_of(&p, "/home/me/.codex"), vec![Access::ReadWrite]);
        assert!(access_of(&p, "/home/me/.claude").is_empty());
    }

    #[test]
    fn the_own_probe_is_unreadable_but_the_rest_of_the_lock_folder_is_readable() {
        let probe = fs(DIRS, FILES);
        let p = policy(&inputs("/home/me/src/app", "claude", &[]), &probe, &list);
        assert_eq!(access_of(&p, LOCK), vec![Access::List]);
        assert!(!readable(&p, PROBE));
        assert!(readable(&p, "/home/me/.local/share/Keylo/sandbox-locks/mine.json"));
        assert!(readable(&p, "/home/me/.local/share/Keylo/sandbox-locks/other.probe"));
        // Nothing in the lock folder is writable.
        assert!(!p.grants.iter().any(|g| g.path.starts_with(LOCK) && matches!(g.access, Access::ReadWrite | Access::FileReadWrite)));
    }

    #[test]
    fn the_data_folder_is_granted_file_by_file() {
        let probe = fs(DIRS, FILES);
        let p = policy(&inputs("/home/me/src/app", "claude", &[]), &probe, &list);
        assert_eq!(access_of(&p, DATA), vec![Access::List]); // no create/delete/rename in it
        assert_eq!(access_of(&p, "/home/me/.local/share/Keylo/config.json"), vec![Access::Read]);
        assert_eq!(access_of(&p, "/home/me/.local/share/Keylo/vault.json"), vec![Access::Read]);
        assert_eq!(access_of(&p, "/home/me/.local/share/Keylo/audit.log"), vec![Access::FileReadWrite]);
        assert_eq!(access_of(&p, "/home/me/.local/share/Keylo/audit.lock"), vec![Access::FileReadWrite]);
        assert_eq!(access_of(&p, "/home/me/.local/share/Keylo/logs"), vec![Access::ReadWrite]);
        assert_eq!(access_of(&p, "/home/me/.local/share/Keylo/blobs"), vec![Access::Read]);
    }

    #[test]
    fn a_grant_that_would_contain_home_data_or_credentials_is_dropped_and_reported() {
        let probe = fs(DIRS, FILES);
        // Started from $HOME: the working folder would open everything.
        let p = policy(&inputs(HOME, "claude", &[]), &probe, &list);
        assert!(access_of(&p, HOME).is_empty());
        assert!(p.skipped.iter().any(|s| s.contains("working folder") && s.contains("home folder")));
        // Sharing ~/.local would expose Keylo's data folder (and the probe).
        let probe2 = fs(&[HOME, DATA, LOCK, "/home/me/.local", "/home/me/src"], FILES);
        let shares = vec![".local".to_string()];
        let p = policy(&inputs("/home/me/src", "claude", &shares), &probe2, &list);
        assert!(access_of(&p, "/home/me/.local").is_empty());
        assert!(!readable(&p, PROBE));
        assert!(p.skipped.iter().any(|s| s.contains("data folder")));
        // A PATH entry of $HOME, or a share that contains ~/.ssh.
        let probe3 = fs(&[HOME, "/home/me/dotfiles", "/home/me/src"], &[]);
        let ssh_parent = |p: &str| match p {
            "/home/me/.ssh" => Some(("/home/me/dotfiles/ssh".to_string(), true)),
            _ => probe3(p),
        };
        let path_dirs = vec![HOME.to_string()];
        let shares = vec!["dotfiles".to_string()];
        let mut inp = inputs("/home/me/src", "sh", &shares);
        inp.path_dirs = &path_dirs;
        let p = policy(&inp, &ssh_parent, &list);
        assert!(access_of(&p, HOME).is_empty());
        assert!(access_of(&p, "/home/me/dotfiles").is_empty());
        assert!(p.skipped.iter().any(|s| s.contains("credential folder")));
    }

    #[test]
    fn a_shared_credential_folder_is_granted() {
        let probe = fs(DIRS, FILES);
        let shares = vec![".aws".to_string()];
        let p = policy(&inputs("/home/me/src/app", "claude", &shares), &probe, &list);
        assert_eq!(access_of(&p, "/home/me/.aws"), vec![Access::ReadWrite]);
        assert!(access_of(&p, "/home/me/.ssh").is_empty());
    }

    #[test]
    fn programs_and_the_repository_above_the_working_folder_are_granted() {
        let probe = |p: &str| match p {
            "/home/me/.local/bin/claude" => Some(("/home/me/.local/share/claude/versions/2.1".to_string(), false)),
            "/home/me/.local/bin" | "/home/me/.local/share/claude/versions" | "/home/me/repo" | "/home/me/repo/.git" | "/home/me/repo/sub" => Some((p.to_string(), true)),
            _ => None,
        };
        let exec = vec!["/home/me/.local/bin/claude".to_string()];
        let path_dirs = vec!["/home/me/.local/bin".to_string(), "relative/bin".to_string()];
        let mut inp = inputs("/home/me/repo/sub", "claude", &[]);
        inp.exec_paths = &exec;
        inp.path_dirs = &path_dirs;
        let p = policy(&inp, &probe, &list);
        assert_eq!(access_of(&p, "/home/me/.local/share/claude/versions"), vec![Access::ReadExec]);
        assert_eq!(access_of(&p, "/home/me/.local/bin"), vec![Access::ReadExec]);
        assert_eq!(access_of(&p, "/home/me/repo/.git"), vec![Access::ReadWrite]);
        assert!(!p.grants.iter().any(|g| g.path.contains("relative")));
    }

    #[test]
    fn engine_prefers_bubblewrap_then_landlock() {
        assert_eq!(choose_engine(true, 6), Engine::Bubblewrap);
        assert_eq!(choose_engine(false, 3), Engine::Landlock { abi: 3 });
        assert_eq!(choose_engine(false, 0), Engine::None);
    }

    #[test]
    fn network_is_kernel_limited_only_from_abi_4() {
        assert_eq!(connect_port(3, true, Some(41000)), None);
        assert_eq!(connect_port(4, true, Some(41000)), Some(41000));
        assert_eq!(connect_port(6, false, Some(41000)), None); // --no-isolate-net
        assert_eq!(connect_port(6, true, None), None); // no proxy
        assert!(!can_limit_network(1) && can_limit_network(4));
    }

    #[test]
    fn prepare_data_dir_creates_the_files_written_in_place() {
        let dir = std::env::temp_dir().join(format!("keylo-ll-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("audit.log"), "keep\n").unwrap();
        prepare_data_dir(&dir);
        assert_eq!(std::fs::read_to_string(dir.join("audit.log")).unwrap(), "keep\n");
        assert!(dir.join("audit.lock").is_file() && dir.join("logs").is_dir());
        assert!(!dir.join("keylo.db-wal").exists()); // no SQLite vault here
        let _ = std::fs::remove_dir_all(&dir);
    }
}

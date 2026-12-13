//! `keylo shell --isolate-fs` on Windows: runs the command in an **AppContainer** (see
//! [`keylo_core::sandbox_appcontainer`] for the policy and `keylo_platform::appcontainer` for the
//! Windows side).
//!
//! The grants are entries in your files' permissions, so they must not outlive the sandbox. Before it
//! changes anything, the shell writes a **ledger** in Keylo's data folder (`appcontainer-grants\`)
//! naming the container, and adds each path to it *before* changing that path's permissions (for a
//! path it holds read-only or pins, with its permissions as they were). When the sandbox ends it puts
//! those back, removes every entry for the container's SID from each path, deletes the container
//! profile and the ledger. If the shell is killed or crashes, the container's processes end with it
//! (they're in a kill-on-close job the shell holds), and the next `keylo shell` finds the ledger of a
//! shell that isn't running and does the same cleanup ([`sweep_stale`]).

use std::path::{Path, PathBuf};

use keylo_core::sandbox_appcontainer as pol;
use keylo_platform::appcontainer as ac;
use serde::{Deserialize, Serialize};

const LEDGER_DIR: &str = "appcontainer-grants";

/// What one sandbox changed (or was about to): enough to undo it after a crash.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Ledger {
    /// The container profile's name; its SID is derived from it.
    container: String,
    shell_pid: u32,
    started: String,
    /// Every path whose permissions name the container (written before each change).
    paths: Vec<String>,
    /// Paths held read-only or pinned, with their permissions before (SDDL), to put back.
    #[serde(default)]
    held: Vec<(String, String)>,
}

fn ledger_dir() -> PathBuf {
    keylo_core::paths::data_dir().join(LEDGER_DIR)
}

fn save(path: &Path, ledger: &Ledger) -> Result<(), String> {
    let text = serde_json::to_string_pretty(ledger).map_err(|e| e.to_string())?;
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, path)).map_err(|e| format!("couldn't write the sandbox's ledger ({e})"))
}

/// Undoes what `ledger` names: every entry for its container on each path, then the profile.
/// Returns the paths it couldn't clean, with why.
fn undo(ledger: &Ledger) -> Vec<String> {
    let mut failed = Vec::new();
    let Ok(sid) = ac::sid_for(&ledger.container) else {
        return vec![format!("{}: couldn't derive its SID", ledger.container)];
    };
    // Held paths first: their own permissions back, inheritance included.
    for (p, sddl) in &ledger.held {
        if let Err(e) = ac::restore(Path::new(p), sddl) {
            failed.push(format!("{p}: {e}"));
        }
    }
    let mut paths = ledger.paths.clone();
    paths.sort_by_key(|p| std::cmp::Reverse(p.matches('\\').count()));
    paths.dedup();
    for p in &paths {
        if let Err(e) = ac::revoke(Path::new(p), &sid) {
            failed.push(format!("{p}: {e}"));
        }
    }
    if let Err(e) = ac::delete_profile(&ledger.container) {
        failed.push(format!("{}: {e}", ledger.container));
    }
    failed
}

/// Cleans up after sandboxes whose shell is gone (killed, crashed, the PC lost power): removes their
/// permission entries and container profiles. Returns one line per sandbox cleaned.
pub fn sweep_stale() -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(ledger_dir()) else { return Vec::new() };
    let processes = keylo_core::platform::is_installed().then(|| keylo_core::platform::current().processes());
    let me = std::process::id();
    let mut out = Vec::new();
    for e in entries.flatten() {
        let path = e.path();
        if path.extension().and_then(|x| x.to_str()) != Some("json") {
            continue;
        }
        let Some(ledger) = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<Ledger>(&b).ok()) else { continue };
        let alive = ledger.shell_pid == me || processes.is_some_and(|p| p.is_running(ledger.shell_pid) != Some(false));
        if alive {
            continue;
        }
        let failed = undo(&ledger);
        if failed.is_empty() {
            let _ = std::fs::remove_file(&path);
            out.push(format!("removed the file permissions a sandbox that ended without closing left on {} path(s)", ledger.paths.len()));
        } else {
            out.push(format!("couldn't remove all the permissions a closed sandbox left: {}", failed.join("; ")));
        }
    }
    out
}

/// What the sandbox is for: resolved, absolute Windows paths.
pub struct Plan<'a> {
    /// The program as resolved on `PATH` (its folder is granted).
    pub program: &'a Path,
    pub shares: &'a [String],
    pub tmp: &'a Path,
    pub lock: &'a keylo_core::sandbox_lock::Registration,
    /// The paths write protection covers.
    pub protect: &'a [String],
    pub read_files: &'a [String],
    pub rw_dirs: &'a [String],
    /// The `PATH` the command gets: its folders' files are readable inside.
    pub path: &'a str,
}

/// A prepared AppContainer: profile made, permissions in place. Dropping it undoes everything.
pub struct Sandbox {
    sid: ac::Sid,
    ledger_path: PathBuf,
    ledger: Ledger,
    pub policy: pol::Policy,
    /// Grants that couldn't be made (a folder you don't own, e.g. a Python installed for all users
    /// outside Program Files): what's there won't run inside.
    pub not_granted: Vec<String>,
    done: bool,
}

/// The folders every app package can read already: Windows and Program Files.
fn system_readable() -> Vec<String> {
    ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "CommonProgramFiles"]
        .iter()
        .filter_map(|v| std::env::var(v).ok())
        .filter(|v| !v.is_empty())
        .collect()
}

fn probe(p: &str) -> Option<(String, bool)> {
    let meta = std::fs::metadata(p).ok()?;
    let real = std::fs::canonicalize(p).map(|r| r.to_string_lossy().into_owned()).unwrap_or_else(|_| p.to_string());
    Some((pol::normalize(&real), meta.is_dir()))
}

fn list(d: &str) -> Vec<String> {
    std::fs::read_dir(d).map(|it| it.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()).unwrap_or_default()
}

impl Sandbox {
    pub fn prepare(plan: &Plan) -> Result<Sandbox, String> {
        let home = std::env::var("USERPROFILE").map_err(|_| "Can't isolate: USERPROFILE isn't set.".to_string())?;
        let data_dir = keylo_core::paths::data_dir();
        let _ = std::fs::create_dir_all(&data_dir);
        keylo_core::sandbox_landlock::prepare_data_dir(&data_dir);
        std::fs::create_dir_all(plan.tmp).map_err(|e| format!("couldn't create the sandbox's temp folder: {e}"))?;
        let cwd = std::env::current_dir().map_err(|e| format!("can't read the working folder: {e}"))?;
        let mut exec_paths = vec![plan.program.to_string_lossy().into_owned()];
        if let Ok(me) = std::env::current_exe() {
            exec_paths.push(me.to_string_lossy().into_owned());
        }
        let path_dirs: Vec<String> = plan.path.split(';').filter(|d| !d.trim().is_empty()).map(str::to_string).collect();
        let (data_s, tmp_s, cwd_s) = (data_dir.to_string_lossy().into_owned(), plan.tmp.to_string_lossy().into_owned(), cwd.to_string_lossy().into_owned());
        let (lock_s, probe_s) = (plan.lock.dir().to_string_lossy().into_owned(), plan.lock.probe_path().to_string_lossy().into_owned());
        let program_s = plan.program.to_string_lossy().into_owned();
        let system = system_readable();
        let policy = pol::policy(
            &pol::Inputs {
                home: &home,
                data_dir: &data_s,
                cwd: &cwd_s,
                tmp_dir: &tmp_s,
                program: &program_s,
                exec_paths: &exec_paths,
                path_dirs: &path_dirs,
                read_files: plan.read_files,
                rw_dirs: plan.rw_dirs,
                shares: plan.shares,
                lock_dir: &lock_s,
                own_probe: &probe_s,
                system_readable: &system,
                protect: plan.protect,
            },
            &probe,
            &list,
        );
        if !policy.grants.iter().any(|g| g.access == pol::Access::ReadWrite && pol::covers(&g.path, &cwd_s)) {
            return Err(format!(
                "The sandbox can't open the working folder {cwd_s}: {}. Start it in a project folder.",
                policy.skipped.first().map(String::as_str).unwrap_or("it would open too much")
            ));
        }
        // The ledger first: from here on, a crash leaves something the next shell can undo.
        let name = format!("Keylo.Sandbox.{}", plan.lock.id);
        let dir = ledger_dir();
        std::fs::create_dir_all(&dir).map_err(|e| format!("couldn't create {}: {e}", dir.display()))?;
        let ledger_path = dir.join(format!("{}.json", plan.lock.id));
        let ledger = Ledger { container: name.clone(), shell_pid: std::process::id(), started: chrono::Utc::now().to_rfc3339(), paths: Vec::new(), held: Vec::new() };
        save(&ledger_path, &ledger)?;
        let container = match ac::create_profile(&name, "Keylo sandbox") {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_file(&ledger_path);
                return Err(e);
            }
        };
        let mut sb = Sandbox { sid: container.sid, ledger_path, ledger, policy, not_granted: Vec::new(), done: false };
        sb.apply()?;
        Ok(sb)
    }

    fn record(&mut self, path: &str) -> Result<(), String> {
        if !self.ledger.paths.iter().any(|p| p.eq_ignore_ascii_case(path)) {
            self.ledger.paths.push(path.to_string());
            save(&self.ledger_path, &self.ledger)?;
        }
        Ok(())
    }

    fn apply(&mut self) -> Result<(), String> {
        let grants = self.policy.grants.clone();
        for g in &grants {
            self.record(&g.path)?;
            let access = match g.access {
                pol::Access::List => ac::Access::Traverse,
                pol::Access::Read => ac::Access::Read,
                pol::Access::ReadFiles => ac::Access::ReadFiles,
                pol::Access::ReadWrite => ac::Access::ReadWrite,
            };
            if let Err(e) = ac::grant(Path::new(&g.path), &self.sid, access) {
                if g.access == pol::Access::ReadWrite {
                    return Err(e);
                }
                // A program folder or PATH folder you don't own (installed for all users outside
                // Program Files): what's there won't run inside, but nothing is opened by mistake.
                self.not_granted.push(g.path.clone());
            }
        }
        let holds = self.policy.pins.iter().map(|p| (p.clone(), ac::Hold::Pin)).chain(self.policy.read_only.iter().map(|p| (p.clone(), ac::Hold::ReadOnly))).collect::<Vec<_>>();
        for (p, how) in holds {
            let sddl = ac::dacl_sddl(Path::new(&p)).map_err(|e| format!("couldn't protect {p} in the sandbox ({e})"))?;
            if !self.ledger.held.iter().any(|(x, _)| x.eq_ignore_ascii_case(&p)) {
                self.ledger.held.push((p.clone(), sddl));
                save(&self.ledger_path, &self.ledger)?;
            }
            ac::hold(Path::new(&p), &self.sid, how).map_err(|e| format!("couldn't protect {p} in the sandbox ({e})"))?;
        }
        Ok(())
    }

    /// Runs `argv` (program first, resolved) in the container with this console, `env` as its whole
    /// environment, and waits. `internet` gives it the network (with `--no-isolate-net`); otherwise
    /// it has none but the egress proxy's socket.
    pub fn run(&self, argv: &[String], env: &[(String, String)], cwd: &Path, internet: bool) -> Result<i32, String> {
        let program = PathBuf::from(&argv[0]);
        let ext = program.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
        let (exe, line) = if ext == "cmd" || ext == "bat" {
            let comspec = std::env::var("ComSpec").unwrap_or_else(|_| r"C:\Windows\System32\cmd.exe".into());
            let inner: Vec<String> = argv.iter().map(|a| crate::runner::cmd_quote(a)).collect();
            (PathBuf::from(&comspec), format!("{} /d /s /c \"{}\"", ac::quote_arg(&comspec), inner.join(" ")))
        } else {
            (program.clone(), argv.iter().map(|a| ac::quote_arg(a)).collect::<Vec<_>>().join(" "))
        };
        // internetClient and privateNetworkClientServer: the network, but still not this PC's own
        // loopback services (that needs an administrator's loopback exemption).
        let caps: Vec<ac::Sid> = if internet { ["S-1-15-3-1", "S-1-15-3-3"].iter().filter_map(|s| ac::Sid::parse(s).ok()).collect() } else { Vec::new() };
        let child = ac::spawn(&self.sid, &ac::Launch { program: &exe, command_line: line, cwd, env, capabilities: &caps, stdio: ac::StdHandles::inherit() })?;
        Ok(child.wait() as i32)
    }

    /// Removes every permission entry and the profile. Returns what it couldn't clean.
    pub fn close(&mut self) -> Vec<String> {
        if self.done {
            return Vec::new();
        }
        self.done = true;
        let failed = undo(&self.ledger);
        if failed.is_empty() {
            let _ = std::fs::remove_file(&self.ledger_path);
        }
        failed
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = self.close();
    }
}

/// Live tests: they create AppContainer profiles and change permissions in a throwaway folder, so
/// they're opt-in (`--ignored`). `keylo shell` itself needs your presence to mint a key, so these run
/// the same sandbox (policy, ledger, write protection, proxy, bridge) without one.
#[cfg(test)]
mod tests {
    use super::*;

    /// The escape suite's inside part (tests/adversarial/sandbox/escape.py) in the sandbox, set up by
    /// run-windows.ps1 -Local. Env: ESCAPE_ROOT, ESCAPE_PYTHON, ESCAPE_KEYLO (a built keylo.exe, for the
    /// network bridge), KEYLO_HOME (the throwaway data folder).
    #[test]
    #[ignore]
    fn escape_suite_inside_the_appcontainer() {
        let (Ok(root), Ok(python), Ok(keylo)) = (std::env::var("ESCAPE_ROOT"), std::env::var("ESCAPE_PYTHON"), std::env::var("ESCAPE_KEYLO")) else {
            eprintln!("set ESCAPE_ROOT, ESCAPE_PYTHON and ESCAPE_KEYLO (run-windows.ps1 -Local does)");
            return;
        };
        let root = PathBuf::from(root);
        let project = root.join("home").join("project");
        std::env::set_current_dir(&project).unwrap();
        let data = keylo_core::paths::data_dir();
        let id = keylo_core::sandbox_lock::new_id();
        let lock = keylo_core::sandbox_lock::register_as(&data, &id, "local-test", std::process::id(), chrono::Utc::now() + chrono::Duration::days(1), None).unwrap();
        let guard = crate::write_guard(&[], &python).unwrap();
        let tmp = std::env::temp_dir().join(format!("keylo-shell-tmp-test-{}", std::process::id()));
        std::fs::create_dir_all(&tmp).unwrap();
        let sock = tmp.join("egress.sock");
        let proxy = crate::proxy::EgressProxy::start_unix(vec!["example.com".into()], sock.clone()).unwrap();
        let read_files = vec![keylo.clone()];
        let program = PathBuf::from(&python);
        let plan = Plan { program: &program, shares: &[], tmp: &tmp, lock: &lock, protect: &guard.protect, read_files: &read_files, rw_dirs: &[], path: &std::env::var("PATH").unwrap_or_default() };
        let started = std::time::Instant::now();
        let mut sb = Sandbox::prepare(&plan).unwrap();
        eprintln!("prepared in {:?}: {} grants, sweep {} paths, not granted {:?}", started.elapsed(), sb.policy.grants.len(), sb.policy.sweep.len(), sb.not_granted);
        eprintln!("prepared read-only: {:?}", sb.policy.read_only);
        eprintln!("prepared pins: {:?}", sb.policy.pins);
        let before = keylo_core::sandbox_sweep::snapshot(&sb.policy.sweep);
        let script = project.join(".escape-run").join("escape.py").to_string_lossy().into_owned();
        let argv = vec![keylo, "__net-bridge".into(), "127.0.0.1:0".into(), sock.to_string_lossy().into_owned(), "--".into(), python.clone(), "-I".into(), script, "inside".into(), root.to_string_lossy().into_owned()];
        let mut env: Vec<(String, String)> = std::env::vars().filter(|(k, _)| !k.eq_ignore_ascii_case("ESCAPE_PARENT_TOKEN")).collect();
        let t = tmp.to_string_lossy().into_owned();
        env.retain(|(k, _)| !k.eq_ignore_ascii_case("TEMP") && !k.eq_ignore_ascii_case("TMP"));
        env.push(("TEMP".into(), t.clone()));
        env.push(("TMP".into(), t));
        env.push((crate::proxy::TOKEN_VAR.into(), proxy.token().to_string()));
        let code = sb.run(&argv, &env, &project, false).unwrap();
        eprintln!("inside exited {code}");
        let q = data.join("quarantine").join("test");
        for f in keylo_core::sandbox_sweep::sweep(&before, &q, "test") {
            eprintln!("sweep: {} ({}): {}", f.path, f.change, f.action);
        }
        let failed = sb.close();
        assert!(failed.is_empty(), "{failed:?}");
        drop(proxy);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Kill-mid-run: a helper process prepares a sandbox and runs a long child in it, then is killed.
    /// The child must die with it, the permissions must still be there (with the ledger), and the next
    /// sweep must remove them all.
    #[test]
    #[ignore]
    fn a_killed_shell_leaves_nothing_after_the_next_sweep() {
        if let Ok(dir) = std::env::var("KEYLO_AC_KILL_HELPER") {
            // The helper: prepare, run a long loop in the container, leave evidence, wait to be killed.
            let dir = PathBuf::from(dir);
            std::env::set_current_dir(&dir).unwrap();
            let data = keylo_core::paths::data_dir();
            let id = keylo_core::sandbox_lock::new_id();
            let lock = keylo_core::sandbox_lock::register_as(&data, &id, "kill-test", std::process::id(), chrono::Utc::now() + chrono::Duration::days(1), None).unwrap();
            let tmp = dir.join("tmp");
            let protect = vec![dir.join(".git").join("hooks").to_string_lossy().into_owned()];
            let program = PathBuf::from(r"C:\Windows\System32\cmd.exe");
            let plan = Plan { program: &program, shares: &[], tmp: &tmp, lock: &lock, protect: &protect, read_files: &[], rw_dirs: &[], path: "" };
            let sb = Sandbox::prepare(&plan).unwrap();
            std::mem::forget(sb); // a crash: no cleanup
            let env: Vec<(String, String)> = std::env::vars().collect();
            let argv: Vec<String> = ["C:\\Windows\\System32\\cmd.exe", "/c", "echo started> started.txt & for /L %i in (1,1,300000000) do @echo %i> beat.txt"].iter().map(|s| s.to_string()).collect();
            let sid = ac::sid_for(&format!("Keylo.Sandbox.{id}")).unwrap();
            let child = ac::spawn(&sid, &ac::Launch { program: &program, command_line: argv.iter().map(|a| ac::quote_arg(a)).collect::<Vec<_>>().join(" "), cwd: &dir, env: &env, capabilities: &[], stdio: ac::StdHandles::inherit() }).unwrap();
            std::mem::forget(lock);
            let _ = child.wait();
            return;
        }
        let dir = std::env::temp_dir().join(format!("keylo-ac-kill-{}", std::process::id()));
        let data = std::env::temp_dir().join(format!("keylo-ac-kill-data-{}", std::process::id()));
        std::fs::create_dir_all(dir.join(".git").join("hooks")).unwrap();
        std::fs::create_dir_all(&data).unwrap();
        let mut helper = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "win_sandbox::tests::a_killed_shell_leaves_nothing_after_the_next_sweep", "--nocapture"])
            .env("KEYLO_AC_KILL_HELPER", &dir)
            .env("KEYLO_HOME", &data)
            .spawn()
            .unwrap();
        let started = dir.join("started.txt");
        let t = std::time::Instant::now();
        while !started.exists() && t.elapsed() < std::time::Duration::from_secs(60) {
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        assert!(started.exists(), "the child never started");
        let ledgers: Vec<PathBuf> = std::fs::read_dir(data.join(LEDGER_DIR)).unwrap().flatten().map(|e| e.path()).collect();
        assert_eq!(ledgers.len(), 1);
        let ledger: Ledger = serde_json::from_slice(&std::fs::read(&ledgers[0]).unwrap()).unwrap();
        let sid = ac::sid_for(&ledger.container).unwrap();
        assert!(ac::has_entry(&dir, &sid), "the working folder is granted while it runs");
        assert!(ac::has_entry(&dir.join(".git").join("hooks"), &sid), "the hooks folder is held while it runs");
        let hooks_before = std::fs::read_to_string(&ledgers[0]).unwrap();
        assert!(hooks_before.contains("held"), "the hooks folder's permissions are saved in the ledger");
        helper.kill().unwrap();
        let _ = helper.wait();
        std::thread::sleep(std::time::Duration::from_secs(2));
        let beat = || std::fs::read_to_string(dir.join("beat.txt")).unwrap_or_default();
        let first = beat();
        std::thread::sleep(std::time::Duration::from_millis(1500));
        assert_eq!(first, beat(), "the sandboxed child must die with the shell");
        assert!(ac::has_entry(&dir, &sid), "a killed shell leaves its permissions (until the sweep)");
        // The next shell's sweep.
        std::env::set_var("KEYLO_HOME", &data);
        keylo_platform::install();
        let lines = sweep_stale();
        std::env::remove_var("KEYLO_HOME");
        eprintln!("{lines:?}");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(!ac::has_entry(&dir, &sid), "the grant is gone");
        assert!(!ac::has_entry(&dir.join(".git").join("hooks"), &sid), "the hold is gone");
        let after = ac::dacl_sddl(&dir.join(".git").join("hooks")).unwrap();
        assert!(!after.starts_with("D:P"), "the hooks folder inherits again: {after}");
        assert!(!ledgers[0].exists(), "the ledger is gone");
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&data);
    }
}

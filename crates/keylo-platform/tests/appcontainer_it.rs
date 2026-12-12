//! A real AppContainer: a process inside can write the folder it was granted, can't read a folder it
//! wasn't, and can't open a network connection. Creates and deletes a throwaway container profile and
//! revokes every grant it adds. Opt-in, since it changes ACLs and creates a profile:
//!
//!     KEYLO_APPCONTAINER_IT=1 cargo test -p keylo-platform --test appcontainer_it -- --ignored

#![cfg(windows)]

use std::fs::File;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use keylo_platform::appcontainer as ac;

struct Cleanup {
    name: String,
    sid: ac::Sid,
    granted: Vec<PathBuf>,
    root: PathBuf,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        for p in &self.granted {
            let _ = ac::revoke(p, &self.sid);
        }
        let _ = ac::delete_profile(&self.name);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn run(c: &ac::Container, root: &Path, program: &Path, args: &[&str], cwd: &Path) -> (u32, String) {
    let out_path = root.join(format!("out-{}.txt", std::process::id()));
    let out = File::create(&out_path).unwrap();
    let null = File::open("NUL").unwrap();
    let mut line = ac::quote_arg(&program.to_string_lossy());
    for a in args {
        line.push(' ');
        line.push_str(&ac::quote_arg(a));
    }
    let env: Vec<(String, String)> = std::env::vars().collect();
    let child = ac::spawn(
        &c.sid,
        &ac::Launch {
            program,
            command_line: line,
            cwd,
            env: &env,
            capabilities: &[],
            stdio: ac::StdHandles { stdin: null.as_raw_handle(), stdout: out.as_raw_handle(), stderr: out.as_raw_handle() },
        },
    )
    .unwrap();
    let code = child.wait_timeout(60_000).unwrap_or_else(|| {
        child.kill();
        panic!("the contained process didn't finish");
    });
    drop(out);
    (code, std::fs::read_to_string(&out_path).unwrap_or_default())
}

#[test]
#[ignore = "creates an AppContainer profile and changes ACLs; set KEYLO_APPCONTAINER_IT=1 and pass --ignored"]
fn a_contained_process_is_limited_to_its_grants_and_has_no_network() {
    if std::env::var_os("KEYLO_APPCONTAINER_IT").is_none() {
        eprintln!("skipped: KEYLO_APPCONTAINER_IT isn't set");
        return;
    }
    let sys = PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join("System32");
    let root = std::env::temp_dir().join(format!("keylo-ac-it-{}", std::process::id()));
    let work = root.join("work");
    let secret = root.join("secret");
    std::fs::create_dir_all(&work).unwrap();
    std::fs::create_dir_all(&secret).unwrap();
    std::fs::write(secret.join("key.txt"), "do not read").unwrap();

    let name = format!("Keylo.Test.{}", std::process::id());
    let c = ac::create_profile(&name, "Keylo test").unwrap();
    let mut guard = Cleanup { name: name.clone(), sid: c.sid.clone(), granted: Vec::new(), root: root.clone() };
    ac::grant(&work, &c.sid, ac::Access::ReadWrite).unwrap();
    guard.granted.push(work.clone());

    // The granted folder is writable.
    let (code, out) = run(&c, &root, &sys.join("cmd.exe"), &["/d", "/c", "echo inside> made.txt && type made.txt"], &work);
    assert_eq!(code, 0, "{out}");
    assert_eq!(std::fs::read_to_string(work.join("made.txt")).unwrap().trim(), "inside");

    // A folder it wasn't granted is refused (it's readable to this user, just not to the container).
    let target = secret.join("key.txt");
    let (code, out) = run(&c, &root, &sys.join("cmd.exe"), &["/d", "/c", &format!("type {}", target.display())], &work);
    assert_ne!(code, 0, "read a folder it wasn't granted: {out}");
    assert!(!out.contains("do not read"));

    // No network capability: a direct TCP connection is refused by the kernel.
    let ps = sys.join(r"WindowsPowerShell\v1.0\powershell.exe");
    let probe = "$c = New-Object Net.Sockets.TcpClient; try { if ($c.ConnectAsync('1.1.1.1', 443).Wait(5000)) { 'CONNECTED'; exit 0 } else { 'timeout'; exit 2 } } catch { 'refused'; exit 3 }";
    let (code, out) = run(&c, &root, &ps, &["-NoProfile", "-NonInteractive", "-Command", probe], &work);
    assert!(!out.contains("CONNECTED"), "connected out of the container: {out}");
    assert!(code == 2 || code == 3, "PowerShell didn't run the probe (exit {code}): {out}");

    // Cleanup leaves no entry for the container behind.
    drop(guard);
    assert!(!root.exists());
}

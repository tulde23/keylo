//! Manual probe for the AppContainer engine: `ac_probe [--rw DIR]... [--ro DIR]... [--cap SID]... [--cwd DIR] -- PROGRAM ARGS...`
//! Creates a throwaway container, grants the listed folders, runs PROGRAM inside it with this
//! console, then revokes every grant and deletes the container.

#[cfg(windows)]
fn main() {
    use keylo_platform::appcontainer as ac;
    let args: Vec<String> = std::env::args().skip(1).collect();
    // `ac_probe --cleanup NAME [PATH...]`: revoke NAME's grants on PATHs and delete its profile.
    if args.first().map(String::as_str) == Some("--cleanup") {
        let sid = ac::sid_for(&args[1]).unwrap();
        for p in &args[2..] {
            eprintln!("[probe] revoke {p}: {:?}", ac::revoke(std::path::Path::new(p), &sid));
        }
        eprintln!("[probe] delete {}: {:?}", args[1], ac::delete_profile(&args[1]));
        return;
    }
    let split = args.iter().position(|a| a == "--").expect("need -- PROGRAM");
    let (opts, cmd) = (&args[..split], &args[split + 1..]);
    let mut grants: Vec<(std::path::PathBuf, ac::Access)> = Vec::new();
    let mut caps = Vec::new();
    let mut denies: Vec<std::path::PathBuf> = Vec::new();
    let mut restores: Vec<(std::path::PathBuf, String)> = Vec::new();
    let mut cwd = std::env::current_dir().unwrap();
    let mut i = 0;
    while i < opts.len() {
        match opts[i].as_str() {
            "--rw" => grants.push((opts[i + 1].clone().into(), ac::Access::ReadWrite)),
            "--ro" => grants.push((opts[i + 1].clone().into(), ac::Access::Read)),
            "--tr" => grants.push((opts[i + 1].clone().into(), ac::Access::Traverse)),
            "--deny" => denies.push(std::path::PathBuf::from(&opts[i + 1])),
            "--cap" => caps.push(ac::Sid::parse(&opts[i + 1]).unwrap()),
            "--cwd" => cwd = opts[i + 1].clone().into(),
            o => panic!("unknown {o}"),
        }
        i += 2;
    }
    let name = format!("Keylo.Probe.{}", std::process::id());
    let c = ac::create_profile(&name, "Keylo probe").unwrap();
    eprintln!("[probe] container {} sid {} folder {}", c.name, c.sid.to_string_sid(), c.folder.display());
    for (i, (p, a)) in grants.iter().enumerate() {
        let t = std::time::Instant::now();
        if let Err(e) = ac::grant(p, &c.sid, *a) {
            eprintln!("[probe] grant failed: {e}");
            for (q, _) in &grants[..i] {
                let _ = ac::revoke(q, &c.sid);
            }
            let _ = ac::delete_profile(&name);
            std::process::exit(126);
        }
        eprintln!("[probe] granted {:?} on {} in {:?}", a, p.display(), t.elapsed());
    }
    for d in &denies {
        let before = ac::dacl_sddl(d).unwrap();
        eprintln!("[probe] hold read-only {}: {:?}", d.display(), ac::hold(d, &c.sid, ac::Hold::ReadOnly));
        restores.push((d.clone(), before));
    }
    let program = std::path::PathBuf::from(&cmd[0]);
    let line = cmd.iter().map(|a| ac::quote_arg(a)).collect::<Vec<_>>().join(" ");
    let mut env: Vec<(String, String)> = std::env::vars().collect();
    let tmp = c.folder.join("AC").join("Temp");
    env.retain(|(k, _)| !k.eq_ignore_ascii_case("TEMP") && !k.eq_ignore_ascii_case("TMP"));
    env.push(("TEMP".into(), tmp.to_string_lossy().into_owned()));
    env.push(("TMP".into(), tmp.to_string_lossy().into_owned()));
    let child = ac::spawn(&c.sid, &ac::Launch { program: &program, command_line: line, cwd: &cwd, env: &env, capabilities: &caps, stdio: ac::StdHandles::inherit() });
    let code = match child {
        Ok(ch) => {
            let timeout: u32 = std::env::var("PROBE_TIMEOUT_MS").ok().and_then(|s| s.parse().ok()).unwrap_or(60_000);
            match ch.wait_timeout(timeout) {
                Some(c) => c as i32,
                None => {
                    eprintln!("[probe] TIMEOUT after {timeout} ms: killing");
                    ch.kill();
                    124
                }
            }
        }
        Err(e) => {
            eprintln!("[probe] spawn failed: {e}");
            125
        }
    };
    for (p, sddl) in &restores {
        eprintln!("[probe] restore {}: {:?}", p.display(), ac::restore(p, sddl));
    }
    for (p, _) in &grants {
        let t = std::time::Instant::now();
        ac::revoke(p, &c.sid).unwrap();
        eprintln!("[probe] revoked {} in {:?}", p.display(), t.elapsed());
    }
    ac::delete_profile(&name).unwrap();
    eprintln!("[probe] exit {code:#x}");
    std::process::exit(code);
}

#[cfg(not(windows))]
fn main() {}

//! keylo headless: choose a subset of secrets to publish into the headless vault file
//! (`headless-vault.db`) for use over SSH, and publish/update them. See
//! keylo_core::headless and keylo_platform::publish_headless.
//!
//! The chosen set lives in `headless.json` (intent only, no values). A publish reads the chosen
//! secrets from the main vault and writes them into the separate headless vault, encrypted under a
//! passphrase the SSH session supplies — least privilege: the headless box only ever holds the
//! secrets you pick.

use keylo_core::headless::{classify, content_hash, is_folder, HeadlessPlan, HeadlessState, VaultScope, HEADLESS_VAULT_FILE};
use std::path::{Path, PathBuf};

use keylo_core::{paths, platform::RawCredential};
use zeroize::Zeroizing;

use crate::args::{Args, CliResult};
use crate::terminal::{self, info, print_table, read_secret};
use crate::{usage, Context};

pub fn headless_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    let action = args.optional_positional(0).map(|a| a.to_lowercase()).unwrap_or_else(|| "status".into());
    match action.as_str() {
        "status" | "list" => status(c, args),
        "add" => add(c, args),
        "remove" | "rm" => remove(c, args),
        "sync" => keep_in_sync(c, args),
        "publish" => publish(c, args),
        other => usage!("Unknown 'keylo headless' action '{other}'. Try: status, add, remove, sync, publish."),
    }
}

fn add(c: &mut Context, args: &Args) -> CliResult<i32> {
    let names = args.positionals_from(1);
    if names.is_empty() {
        usage!("Give one or more secret or folder names to add. Example: keylo headless add github-token work/dev/");
    }
    let keep = args.flag("sync");
    args.throw_on_unknown(None)?;
    c.mutate_guard("change the headless set")?;
    let mut plan = HeadlessPlan::default();
    let scope = scope(c)?;
    let vault = &scope.names;
    let mut added = 0;
    for name in &names {
        let resolved = c.store.resolve(name.trim()).ok().flatten().map(|s| s.name);
        if scope.is_app_only(resolved.as_deref().unwrap_or(name)) {
            crate::fail!("{}", keylo_core::visibility::refusal(resolved.as_deref().unwrap_or(name)));
        }
        if is_folder(name) {
            let prefix = name.trim().to_lowercase();
            if !vault.iter().any(|n| n.to_lowercase().starts_with(&prefix)) {
                info(&format!("No secrets are in '{name}' yet; they'll be published once there are."));
            }
        }
        if plan.add(name, keep)? {
            added += 1;
        }
    }
    info(&format!(
        "Added {added} to the headless set{}. A folder (ending in '/') includes every secret in it when you publish. Run 'keylo headless publish' to write them.",
        if keep { ", kept in sync" } else { "" }
    ));
    Ok(0)
}

fn remove(c: &mut Context, args: &Args) -> CliResult<i32> {
    let names = args.positionals_from(1);
    if names.is_empty() {
        usage!("Give one or more secret names to remove.");
    }
    args.throw_on_unknown(None)?;
    c.mutate_guard("change the headless set")?;
    let mut plan = HeadlessPlan::default();
    let mut removed = 0;
    for name in &names {
        if plan.remove(name)? {
            removed += 1;
        }
    }
    info(&format!("Removed {removed} secret(s) from the headless set. Run 'keylo headless publish' to update the headless vault."));
    Ok(0)
}

fn keep_in_sync(c: &mut Context, args: &Args) -> CliResult<i32> {
    let name = args.positional(1, "secret name")?;
    let off = args.flag("off");
    args.throw_on_unknown(Some(2))?;
    c.mutate_guard("change the headless set")?;
    let mut plan = HeadlessPlan::default();
    if !plan.set_keep_in_sync(&name, !off)? {
        usage!("'{name}' isn't in the headless set. Add it first with 'keylo headless add {name}'.");
    }
    info(&format!("'{name}' will {}be kept in sync.", if off { "no longer " } else { "" }));
    Ok(0)
}

fn status(c: &mut Context, args: &Args) -> CliResult<i32> {
    args.throw_on_unknown(Some(1))?;
    let plan = HeadlessPlan::default();
    if plan.entries().is_empty() {
        info("No secrets are chosen for headless access. Add some with 'keylo headless add NAME'.");
        return Ok(0);
    }
    // Checking drift reads the current values, so it's only done when the vault is already open (a
    // session). Locked, we show what the plan records without prompting for the identity check.
    let unlocked = c.gate.is_unlocked();
    let mut rows = Vec::new();
    for f in plan.entries().iter().filter(|e| is_folder(&e.name)) {
        rows.push(vec![f.name.clone(), "folder: every secret in it".into(), if f.keep_in_sync { "yes".into() } else { "no".into() }]);
    }
    let scope = scope(c)?;
    for e in plan.entries().iter().filter(|e| !is_folder(&e.name) && scope.is_app_only(&e.name)) {
        rows.push(vec![e.name.clone(), "set to Keylo app only: never published".into(), "-".into()]);
    }
    for m in plan.publishable(&scope) {
        let e = &m.entry;
        let state = if unlocked {
            match c.store.raw_for_publish(&e.name)? {
                Some(cred) => describe(classify(e, Some(&cred))),
                None => describe(HeadlessState::Missing),
            }
        } else if e.published_hash.is_empty() {
            "not published yet".to_string()
        } else {
            "published (unlock to check for changes)".to_string()
        };
        let state = match &m.folder {
            Some(f) => format!("{state} (in {f})"),
            None => state,
        };
        rows.push(vec![e.name.clone(), state, if e.keep_in_sync { "yes".into() } else { "no".into() }]);
    }
    print_table(&["Secret", "Headless status", "Keep in sync"], &rows);
    match (plan.ssh(), plan.target()) {
        (Some(s), _) => info(&format!("Publishes over SSH to {}/{HEADLESS_VAULT_FILE}", s.display())),
        (None, Some(t)) => info(&format!("Publishes to {}", t.join(HEADLESS_VAULT_FILE).display())),
        (None, None) => info("Publishes to this machine's headless vault"),
    }
    Ok(0)
}

/// Every secret the headless vault may hold (no values), to expand folder entries: app-only secrets
/// never leave the Keylo app.
fn scope(c: &Context) -> CliResult<VaultScope> {
    Ok(VaultScope::load(&c.store, &c.config)?)
}

fn describe(state: HeadlessState) -> String {
    match state {
        HeadlessState::Pending => "not published yet",
        HeadlessState::InSync => "published",
        HeadlessState::Drifted => "changed — re-publish due",
        HeadlessState::Missing => "deleted from main vault",
    }
    .to_string()
}

fn publish(c: &mut Context, args: &Args) -> CliResult<i32> {
    let to = args.option("to");
    let local = args.flag("local");
    let ssh_host = args.option("ssh");
    let port = args.option("port");
    let ssh_dir = args.option("dir");
    let new_passphrase = args.flag("new-passphrase");
    let passphrase_file = args.option("passphrase-file");
    args.throw_on_unknown(Some(1))?;
    if [to.is_some(), local, ssh_host.is_some()].iter().filter(|x| **x).count() > 1 {
        usage!("Use one of --to FOLDER, --ssh HOST or --local.");
    }
    if ssh_host.is_none() && (port.is_some() || ssh_dir.is_some()) {
        usage!("--port and --dir go with --ssh HOST.");
    }
    let ssh = match &ssh_host {
        Some(host) => {
            let port = match port.as_deref().map(str::parse::<u16>) {
                None => None,
                Some(Ok(p)) => Some(p),
                Some(Err(_)) => usage!("--port takes a number from 1 to 65535."),
            };
            Some(keylo_core::headless_ssh::SshTarget::new(host, port, ssh_dir.as_deref().unwrap_or(""))?)
        }
        None => None,
    };
    let mut plan = HeadlessPlan::default();
    if plan.entries().is_empty() {
        usage!("No secrets are chosen for headless access. Add some with 'keylo headless add NAME' first.");
    }
    let target = match (&to, local) {
        (Some(dir), _) => Some(target_folder(dir)?),
        (None, true) => None,
        (None, false) => plan.target().map(Path::to_path_buf),
    };
    // Windows never opens a headless vault itself: it publishes for WSL, a container or a server.
    if cfg!(windows) && target.is_none() && ssh.is_none() && plan.ssh().is_none() {
        usage!(
            r"On Windows, publish to the folder the other machine reads, for example WSL's:
  keylo headless publish --to \\wsl$\Ubuntu\home\you\.local\share\Keylo
or a folder you mount into a container (it reads it with KEYLO_HOME set to that folder),
or a server: keylo headless publish --ssh you@server"
        );
    }
    // Read first, so a missing file or an empty one is reported before anything is asked or sent.
    let given = match &passphrase_file {
        Some(file) => Some(passphrase_from(file)?),
        None if terminal::input_redirected() => {
            let given = Zeroizing::new(String::from_utf8_lossy(&read_secret("", false)?).into_owned());
            if given.is_empty() {
                usage!("No passphrase: there's no terminal to ask in, and nothing on stdin. Use --passphrase-file FILE, or pipe it in.");
            }
            Some(given)
        }
        None => None,
    };
    // Publishing reads the chosen values and writes them to the headless vault, so it's held to a
    // fresh presence check — never a standing session unlock.
    c.mutate_guard("publish secrets to the headless vault")?;

    // Gather the secrets to publish (files and large values included); note what's gone.
    let mut creds: Vec<RawCredential> = Vec::new();
    let mut hashes: Vec<(String, String)> = Vec::new();
    let mut missing = Vec::new();
    let scope = scope(c)?;
    for e in plan.entries().iter().filter(|e| !is_folder(&e.name) && scope.is_app_only(&e.name)) {
        info(&format!("Skipped '{}': it's set to Keylo app only.", e.name));
    }
    for m in plan.publishable(&scope) {
        let e = &m.entry;
        match c.store.raw_for_publish(&e.name)? {
            None => missing.push(e.name.clone()),
            Some(cred) => {
                hashes.push((e.name.clone(), content_hash(&cred)));
                creds.push(cred);
            }
        }
    }

    for n in &missing {
        info(&format!("Skipped '{n}': no longer in the main vault."));
    }
    if creds.is_empty() {
        usage!("Nothing to publish: none of the chosen secrets are publishable.");
    }

    if let Some(s) = &ssh {
        s.test()?;
        plan.set_ssh(Some(s.clone()))?;
    } else if to.is_some() || local {
        plan.set_target(target.clone())?;
    }
    let dir = plan.destination();
    // A server's copy comes down first: its passphrase is the one to match.
    if let Some(s) = plan.ssh() {
        s.fetch(&dir)?;
    }
    let creating = !keylo_core::headless::headless_vault_exists(&dir);
    let prompt = if creating || new_passphrase {
        "Set a passphrase for the headless vault (whoever uses it will enter it): "
    } else {
        "Headless vault passphrase: "
    };
    let pass = match given {
        Some(p) => p,
        None => Zeroizing::new(String::from_utf8_lossy(&read_secret(prompt, creating || new_passphrase)?).into_owned()),
    };

    let result = keylo_platform::publish_headless(&dir, &pass, &paths::credential_prefix(), &creds, new_passphrase)?;
    if let Some(s) = plan.ssh() {
        s.upload(&dir)?;
    }
    plan.record_publish(&hashes)?;
    if let Some(weak) = &result.weak {
        info(&format!("This headless vault's passphrase is weak. {weak} To change it: keylo headless publish --new-passphrase"));
    }
    if new_passphrase && !creating {
        info("New passphrase set. Give it to whatever reads this vault. Old copies of the file still open with the old one, so if someone else may have a copy, change the secrets in it too.");
    }
    let stale = if result.removed > 0 { format!(", removed {} stale", result.removed) } else { String::new() };
    if let Some(s) = plan.ssh() {
        let home = if s.dir == keylo_core::headless_ssh::DEFAULT_DIR { String::new() } else { format!(" with KEYLO_HOME={}", s.dir) };
        info(&format!(
            "Published {} secret(s) to {}/{HEADLESS_VAULT_FILE}{stale}.
On that server, run keylo{home} and give the passphrase in KEYLO_PASSPHRASE_FILE, KEYLO_PASSPHRASE or at the prompt.",
            result.written,
            s.display()
        ));
        return Ok(0);
    }
    match plan.target() {
        None => info(&format!(
            "Published {} secret(s) to the headless vault{stale}. Use them over SSH here with KEYLO_STORE=file (the passphrase in KEYLO_PASSPHRASE or at the prompt).",
            result.written
        )),
        Some(t) => info(&format!(
            "Published {} secret(s) to {}{stale}.\nOn the machine that reads it, point KEYLO_HOME at that folder (or put the file in ~/.local/share/Keylo) and give the passphrase in KEYLO_PASSPHRASE_FILE, KEYLO_PASSPHRASE or at the prompt.",
            result.written,
            t.join(HEADLESS_VAULT_FILE).display()
        )),
    }
    Ok(0)
}

/// The passphrase in a file (its last newline dropped), as KEYLO_PASSPHRASE_FILE reads it.
fn passphrase_from(file: &str) -> CliResult<Zeroizing<String>> {
    let text = Zeroizing::new(std::fs::read_to_string(file).map_err(|e| keylo_core::Error::msg(format!("Couldn't read the passphrase file '{file}': {e}")))?);
    let pass = Zeroizing::new(text.trim_end_matches(['\r', '\n']).to_string());
    if pass.is_empty() {
        usage!("The passphrase file '{file}' is empty.");
    }
    Ok(pass)
}

/// The folder `--to` names, created if it's missing (WSL's ~/.local/share/Keylo often is).
fn target_folder(dir: &str) -> CliResult<PathBuf> {
    let path = PathBuf::from(dir);
    if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("json") || e.eq_ignore_ascii_case("db")) {
        usage!("--to takes a folder, not a file: Keylo writes {HEADLESS_VAULT_FILE} inside it.");
    }
    if path.is_file() {
        usage!("--to takes a folder; '{dir}' is a file.");
    }
    std::fs::create_dir_all(&path).map_err(|e| keylo_core::Error::msg(format!("Couldn't create '{dir}': {e}")))?;
    Ok(std::path::absolute(&path).unwrap_or(path))
}

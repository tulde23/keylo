//! keylo sync: keeping secrets in step across your own devices through a shared folder (see
//! keylo_core::sync).

use std::path::PathBuf;

use keylo_core::sync::{self, Device};

use crate::args::{Args, CliResult};
use crate::terminal::{self, info, print_table};
use crate::{fail, usage, Context};

/// How many names `keylo sync --delete-missing` lists before asking.
const PREVIEW_NAMES: usize = 20;

pub fn sync_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    if args.flag("delete-missing") {
        return delete_missing(c, args);
    }
    if args.flag("restore-missing") {
        return restore_missing(c, args);
    }
    let action = args.optional_positional(0).map(|a| a.to_lowercase()).unwrap_or_else(|| "now".into());
    let dev = Device::local();
    match action.as_str() {
        "now" => {
            args.throw_on_unknown(Some(1))?;
            // A sync reads every value and copies it to the shared folder, so it's held to a fresh
            // presence check — never a standing session unlock.
            c.mutate_guard("sync now")?;
            report(&sync::sync(&dev)?)
        }
        "status" => {
            args.throw_on_unknown(Some(1))?;
            print_status(&dev)
        }
        "create" => {
            let folder = PathBuf::from(args.positional(1, "folder")?);
            let name = args.option("name").unwrap_or_else(sync::default_device_name);
            args.throw_on_unknown(Some(2))?;
            c.mutate_guard("start syncing this vault to a shared folder")?;
            let r = sync::create(&dev, &folder, &name)?;
            info(&format!("Syncing {} as '{name}'.", folder.display()));
            info("To add another device, run 'keylo sync code' here, then 'keylo sync join FOLDER' there.");
            report(&r)
        }
        "join" => {
            let folder = PathBuf::from(args.positional(1, "folder")?);
            let name = args.option("name").unwrap_or_else(sync::default_device_name);
            args.throw_on_unknown(Some(2))?;
            c.mutate_guard("join a sync set")?;
            let code = terminal::read_secret("Join code (from 'keylo sync code' or Settings → Sync on a device that syncs): ", false)?;
            let code = String::from_utf8_lossy(&code).into_owned();
            let r = sync::join(&dev, &folder, &name, &code)?;
            info(&format!("Joined {} as '{name}'.", folder.display()));
            report(&r)
        }
        "code" => {
            args.throw_on_unknown(Some(1))?;
            // The code is the vault key: always ask, even during a session.
            c.gate.confirm(0, "Keylo: show the sync join code")?;
            let code = sync::join_code(&dev)?;
            info("Enter this on the device that's joining. Anyone with it and the folder can read every synced secret.");
            println!("{code}");
            Ok(0)
        }
        "rename" => {
            let name = args.positional(1, "device name")?;
            args.throw_on_unknown(Some(2))?;
            c.mutate_guard("rename this device in the sync set")?;
            sync::rename_device(&dev, &name)?;
            info(&format!("This device is now '{name}'; the others see it after the next sync."));
            Ok(0)
        }
        "forget" => {
            let which = args.positional(1, "device id or name")?;
            args.throw_on_unknown(Some(2))?;
            c.mutate_guard("remove a device from the sync set")?;
            let status = sync::status(&dev)?.ok_or_else(|| keylo_core::Error::msg("This device doesn't sync."))?;
            let matches: Vec<_> = status.devices.iter().filter(|d| !d.this_device && (d.id == which || keylo_core::eq_ic(&d.name, &which))).collect();
            let device = match matches.as_slice() {
                [d] => *d,
                [] => usage!("No other device '{which}'. 'keylo sync status' lists them."),
                _ => usage!("More than one device is called '{which}'; use its id from 'keylo sync status'."),
            };
            sync::forget(&dev, &device.id)?;
            info(&format!(
                "Removed '{}' from the sync folder. It still knows the vault's code and secrets; if it still syncs, its file comes back.",
                device.name
            ));
            Ok(0)
        }
        "leave" => {
            let yes = args.flag("yes");
            args.throw_on_unknown(Some(1))?;
            if sync::status(&dev)?.is_none() {
                info("This device doesn't sync.");
                return Ok(0);
            }
            if !yes && !terminal::confirm("Stop syncing on this device? Its secrets stay here and on the other devices.") {
                info("Still syncing.");
                return Ok(1);
            }
            c.mutate_guard("stop syncing on this device")?;
            sync::leave(&dev)?;
            info("Stopped syncing on this device.");
            Ok(0)
        }
        _ => usage!("keylo sync [now | status | create FOLDER | join FOLDER | code | rename NAME | forget DEVICE | leave | --delete-missing [--yes N] | --restore-missing]"),
    }
}

/// Deleting or restoring secrets for every device is yours to do, never an agent's or a sandbox's.
fn refuse_agents() -> CliResult<()> {
    if keylo_core::gate::is_sealed_context() || keylo_core::access::is_present_in_environment() {
        fail!("Only you can do this, not an agent or a sandbox: run it in your own terminal, without {}.", keylo_core::access::ENVIRONMENT_VARIABLE);
    }
    Ok(())
}

/// keylo sync --delete-missing [--yes N]: review the secrets deleted here that the mass-deletion
/// guard holds back, and publish their deletion to every device once you confirm their count.
fn delete_missing(c: &mut Context, args: &Args) -> CliResult<i32> {
    let yes = args.flag("yes");
    let rest: Vec<String> = args.positionals_from(0).into_iter().filter(|p| !p.eq_ignore_ascii_case("now")).collect();
    args.throw_on_unknown(None)?;
    let given = match (yes, rest.as_slice()) {
        (false, []) => None,
        (true, [n]) => match n.trim().parse::<usize>() {
            Ok(n) => Some(n),
            Err(_) => usage!("--yes takes the number of secrets you're confirming, e.g. --yes 12."),
        },
        (true, []) => usage!("--yes takes the number of secrets you're confirming, e.g. --yes 12 (see the count without --yes)."),
        _ => usage!("Unexpected argument '{}'.", rest[0]),
    };
    refuse_agents()?;
    let dev = Device::local();
    // The names (never values) are what you're asked to review: an unlock to browse is enough.
    c.browse()?;
    let p = sync::pending_deletions(&dev)?;
    if p.count == 0 {
        info("No secrets deleted on this device are waiting to sync.");
        return Ok(if given.is_some_and(|n| n != 0) { 1 } else { 0 });
    }
    print_pending(&p);
    let n = match given {
        Some(n) => n,
        None => {
            if terminal::input_redirected() {
                usage!("To confirm without a prompt, pass the count: keylo sync --delete-missing --yes {}", p.count);
            }
            eprint!("Type {} to delete them on every device (anything else cancels): ", p.count);
            let mut answer = String::new();
            let _ = std::io::stdin().read_line(&mut answer);
            match answer.trim().parse::<usize>() {
                Ok(n) if n == p.count => n,
                _ => {
                    info("Nothing deleted; nothing synced.");
                    return Ok(1);
                }
            }
        }
    };
    if n != p.count {
        fail!("{} secrets are deleted on this device, not the {n} you confirmed, so nothing was synced. Review them again.", p.count);
    }
    c.mutate_guard(&format!("delete {n} secrets on every device"))?;
    let r = sync::sync_with(&dev, &sync::SyncOptions { allow_deletions: Some(n), via: Some("you (cli)".into()) })?;
    if let Some(path) = &r.backup {
        info(&format!("Backed up their last synced copies to {} (restore with 'keylo restore FILE'; the password is the sync join code from 'keylo sync code').", path.display()));
    }
    report(&r)
}

fn print_pending(p: &sync::PendingDeletions) {
    info(&format!(
        "{} of the {} synced secrets are deleted on this device and not synced yet. Syncing them deletes them on every device:",
        p.count, p.synced
    ));
    for f in &p.folders {
        let folder = if f.folder.is_empty() { "(no folder)" } else { &f.folder };
        info(&format!("  {folder:<28} {}", f.count));
    }
    let names: Vec<&String> = p.folders.iter().flat_map(|f| &f.names).collect();
    info("");
    for name in names.iter().take(PREVIEW_NAMES) {
        info(&format!("  {name}"));
    }
    if names.len() > PREVIEW_NAMES {
        info(&format!("  … and {} more", names.len() - PREVIEW_NAMES));
    }
    info("");
    if p.recoverable > 0 {
        info(&format!(
            "First, Keylo backs up the last synced copies of {} of them to the sync-backups folder in its data folder.",
            p.recoverable
        ));
    }
    if p.recoverable < p.count {
        info(&format!("{} have no synced copy left, so they can't be backed up.", p.count - p.recoverable));
    }
    info("The other devices delete them too; this can't be undone except from a backup.");
    info("To bring them back here instead: keylo sync --restore-missing");
}

/// keylo sync --restore-missing: bring back the secrets deleted here that aren't synced yet, from
/// their last synced copies in the sync folder, then sync.
fn restore_missing(c: &mut Context, args: &Args) -> CliResult<i32> {
    let _ = args.positionals_from(0);
    args.throw_on_unknown(Some(1))?;
    refuse_agents()?;
    let dev = Device::local();
    c.mutate_guard("restore the secrets deleted on this device from the sync folder")?;
    let n = sync::restore_missing(&dev)?;
    info(&match n {
        0 => "Nothing to restore.".to_string(),
        1 => "Restored 1 secret from the sync folder.".to_string(),
        n => format!("Restored {n} secrets from the sync folder."),
    });
    report(&sync::sync(&dev)?)
}

fn report(r: &sync::Report) -> CliResult<i32> {
    info(&r.summary());
    for name in &r.conflicts {
        info(&format!("  Kept a conflicting version as '{name}'."));
    }
    for e in &r.errors {
        info(&format!("  Not applied: {e}"));
    }
    Ok(if r.errors.is_empty() { 0 } else { 1 })
}

fn print_status(dev: &Device) -> CliResult<i32> {
    let Some(s) = sync::status(dev)? else {
        info("This device doesn't sync. Start with 'keylo sync create FOLDER', or 'keylo sync join FOLDER' to join another device.");
        return Ok(0);
    };
    println!("folder     {}", s.folder.display());
    println!("this       {} ({})", s.device_name, s.device_id);
    match &s.last {
        Some(l) => println!("last sync  {} · {}", l.at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M"), l.summary),
        None => println!("last sync  never"),
    }
    if let Some(p) = &s.problem {
        println!("problem    {p}");
    }
    let rows: Vec<Vec<String>> = s
        .devices
        .iter()
        .map(|d| {
            vec![
                if d.this_device { format!("{} (this)", d.name) } else { d.name.clone() },
                d.platform.clone(),
                d.synced_at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string(),
                d.id.clone(),
            ]
        })
        .collect();
    println!();
    print_table(&["DEVICE", "OS", "LAST SYNC", "ID"], &rows);
    Ok(0)
}

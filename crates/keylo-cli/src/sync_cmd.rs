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
            info(&format!("Asked to join {} as '{name}'.", folder.display()));
            if r.waiting {
                info("Now approve this device on the one that showed the code: 'keylo sync approve' there, or Settings → Sync. Then run 'keylo sync' here.");
                return Ok(0);
            }
            report(&r)
        }
        "code" => {
            args.throw_on_unknown(Some(1))?;
            // A code lets a device ask to join: always ask, even during a session.
            c.gate.confirm(0, "Keylo: show a sync join code")?;
            let code = sync::join_code(&dev)?;
            info("Enter this on the device that's joining, then approve it here with 'keylo sync approve'. The code works once, for 24 hours.");
            println!("{code}");
            Ok(0)
        }
        "approve" => {
            let which = args.optional_positional(1);
            args.throw_on_unknown(Some(2))?;
            refuse_agents()?;
            let status = sync::status(&dev)?.ok_or_else(|| keylo_core::Error::msg("This device doesn't sync."))?;
            let waiting: Vec<_> = status.devices.iter().filter(|d| !d.this_device && d.standing == sync::Standing::Waiting).collect();
            let device = match which {
                Some(w) => pick(&waiting, &w, "waiting to join")?,
                None => match waiting.as_slice() {
                    [d] => *d,
                    [] => {
                        info("No device is waiting to join.");
                        return Ok(1);
                    }
                    _ => usage!("More than one device is waiting; name one: keylo sync approve DEVICE ('keylo sync status' lists them)."),
                },
            };
            if !device.can_approve {
                fail!("'{}' joined with a code from another device. Approve it there.", device.name);
            }
            info(&format!("'{}' ({}) asks to join. Approve it only if it's your device and you just set it up.", device.name, device.id));
            c.gate.confirm(0, &format!("Keylo: approve {} for sync", device.name))?;
            let r = sync::approve(&dev, &device.id)?;
            info(&format!("Approved '{}'. It gets everything at its next sync.", device.name));
            report(&r)
        }
        "backup-password" => {
            args.throw_on_unknown(Some(1))?;
            refuse_agents()?;
            c.gate.confirm(0, "Keylo: show the sync backup password")?;
            println!("{}", sync::backup_password(&dev)?);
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
        "remove" | "forget" => {
            let which = args.positional(1, "device id or name")?;
            args.throw_on_unknown(Some(2))?;
            refuse_agents()?;
            let status = sync::status(&dev)?.ok_or_else(|| keylo_core::Error::msg("This device doesn't sync."))?;
            let others: Vec<_> = status.devices.iter().filter(|d| !d.this_device).collect();
            let device = pick(&others, &which, "other")?;
            c.gate.confirm(0, &format!("Keylo: remove {} from sync", device.name))?;
            sync::forget(&dev, &device.id)?;
            info(&if device.standing == sync::Standing::Waiting {
                format!("Turned down '{}'.", device.name)
            } else {
                format!(
                    "Removed '{}'. The other devices switch to a new vault key, so it can't read anything synced from now on. It keeps what it already had.",
                    device.name
                )
            });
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
        _ => usage!("keylo sync [now | status | create FOLDER | join FOLDER | code | approve [DEVICE] | remove DEVICE | rename NAME | leave | backup-password | --delete-missing [--yes N] | --restore-missing]"),
    }
}

/// The one device in `list` with this id or name.
fn pick<'a>(list: &[&'a sync::DeviceSummary], which: &str, what: &str) -> CliResult<&'a sync::DeviceSummary> {
    let matches: Vec<&sync::DeviceSummary> = list.iter().copied().filter(|d| d.id == which || keylo_core::eq_ic(&d.name, which)).collect();
    match matches.as_slice() {
        [d] => Ok(*d),
        [] => usage!("No {what} device '{which}'. 'keylo sync status' lists them."),
        _ => usage!("More than one device is called '{which}'; use its id from 'keylo sync status'."),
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
        info(&format!("Backed up their last synced copies to {} (restore with 'keylo restore FILE'; the password is from 'keylo sync backup-password').", path.display()));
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
    for name in &r.held {
        info(&format!("  {name} loosens the rules here, so it waits for your review: keylo policy review"));
    }
    if r.requests > 0 {
        info("  Approve the devices asking to join with 'keylo sync approve', or turn them down with 'keylo sync remove DEVICE'.");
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
    match s.standing {
        sync::Standing::Waiting => println!("standing   waiting for approval on a device that already syncs"),
        sync::Standing::Removed => println!("standing   removed from sync on another device"),
        sync::Standing::Trusted if s.waiting_for_key => println!("standing   waiting for the new vault key (another device sends it when it syncs)"),
        sync::Standing::Trusted => {}
    }
    let rows: Vec<Vec<String>> = s
        .devices
        .iter()
        .map(|d| {
            let mut notes = Vec::new();
            match d.standing {
                sync::Standing::Waiting if d.this_device => notes.push("waiting for approval".to_string()),
                sync::Standing::Waiting if d.can_approve => notes.push("asks to join: keylo sync approve".to_string()),
                sync::Standing::Waiting => notes.push("asks to join (approve it on the device that showed its code)".to_string()),
                _ => {}
            }
            if d.stale {
                notes.push("hasn't synced in 2 weeks".into());
            }
            if d.rolled_back {
                notes.push("its file is older than one already seen".into());
            }
            vec![
                if d.this_device { format!("{} (this)", d.name) } else { d.name.clone() },
                d.platform.clone(),
                d.synced_at.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M").to_string(),
                d.id.clone(),
                notes.join("; "),
            ]
        })
        .collect();
    println!();
    print_table(&["DEVICE", "OS", "LAST SYNC", "ID", "NOTE"], &rows);
    Ok(0)
}

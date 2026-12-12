//! `keylo tag`: list tags with counts, add or remove them on one secret or many, and rename or
//! delete a tag everywhere. See keylo_core::tags.
//!
//! Changing tags changes a secret, so it goes through the same check as `keylo edit` (a fresh
//! presence check that opens the change window; never an access key), and leaves secrets set to
//! Keylo app only alone. Listing tags is read-only, like `keylo categories`.

use keylo_core::secrets::SecretInfo;
use keylo_core::tags::{self, Outcome};

use crate::args::{Args, CliResult};
use crate::terminal::{self, info, print_table};
use crate::{fail, usage, Context};

pub fn tag_cmd(c: &mut Context, args: &Args, plural: bool) -> CliResult<i32> {
    // `keylo tags` lists them.
    let action = if plural { "list".to_string() } else { args.optional_positional(0).map(|a| a.to_lowercase()).unwrap_or_else(|| "list".into()) };
    let from = usize::from(!plural);
    match action.as_str() {
        "list" | "ls" => list(c, args, from),
        "show" => show(c, args),
        "add" => add_or_remove(c, args, true),
        "rm" | "remove" => add_or_remove(c, args, false),
        "set" => set(c, args),
        "rename" | "mv" => rename(c, args),
        "delete" | "del" => delete(c, args),
        other => usage!("Unknown 'keylo tag' action '{other}'. Try: list, show, add, rm, set, rename, delete."),
    }
}

/// `keylo tag list [--json]`: every tag on the secrets you can see, with how many have it.
fn list(c: &mut Context, args: &Args, from: usize) -> CliResult<i32> {
    let json = args.flag("json");
    args.throw_on_unknown(Some(from))?;
    let counts = tags::counts(&c.visible_secrets()?);
    if json {
        println!("{}", serde_json::to_string_pretty(&counts).unwrap());
        return Ok(0);
    }
    if counts.is_empty() {
        info("No tags yet. Add one with: keylo tag add NAME TAG");
        return Ok(0);
    }
    let rows: Vec<Vec<String>> = counts.into_iter().map(|t| vec![t.tag, t.count.to_string()]).collect();
    print_table(&["TAG", "SECRETS"], &rows);
    println!();
    println!("Secrets with a tag: keylo list tag:NAME");
    Ok(0)
}

/// `keylo tag show NAME`: one secret's tags, one per line.
fn show(c: &mut Context, args: &Args) -> CliResult<i32> {
    let name = args.positional(1, "secret name")?;
    args.throw_on_unknown(Some(2))?;
    c.browse()?;
    let s = resolve(c, &name)?;
    if s.tags.is_empty() {
        info(&format!("'{}' has no tags.", s.name));
    }
    for t in &s.tags {
        println!("{t}");
    }
    Ok(0)
}

fn resolve(c: &mut Context, name: &str) -> CliResult<SecretInfo> {
    match c.store.resolve(name)? {
        Some(s) => {
            c.refuse_app_only(&s)?;
            Ok(s)
        }
        None => Err(keylo_core::Error::NotFound(name.to_string()).into()),
    }
}

/// `keylo tag add NAME TAG...`, or for many secrets `keylo tag add TAG... --secret NAME...
/// --category C...` (and the same for `rm`).
fn add_or_remove(c: &mut Context, args: &Args, add: bool) -> CliResult<i32> {
    let picked = args.options("secret");
    let folders = args.options("category");
    args.throw_on_unknown(None)?;
    let verb = if add { "add" } else { "rm" };
    let bulk = !picked.is_empty() || !folders.is_empty();
    let (names, tag_args) = if bulk {
        (Vec::new(), args.positionals_from(1))
    } else {
        let Some(name) = args.optional_positional(1) else { usage!("Use: keylo tag {verb} NAME TAG..., or keylo tag {verb} TAG... --secret NAME... --category C...") };
        (vec![name], args.positionals_from(2))
    };
    if tag_args.is_empty() {
        usage!("Name at least one tag: keylo tag {verb} NAME TAG...");
    }
    // A tag that's too long fails before any approval.
    for t in &tag_args {
        tags::clean(t)?;
    }

    let mut targets: Vec<SecretInfo> = Vec::new();
    if bulk {
        c.browse()?;
        for n in &picked {
            targets.push(resolve(c, n)?);
        }
        let all = c.store.list()?;
        for f in &folders {
            let f = f.trim().trim_end_matches('/');
            let inside: Vec<SecretInfo> = all.iter().filter(|s| keylo_core::category::is_under(&s.name, f)).cloned().collect();
            if inside.is_empty() {
                fail!("No secrets in the folder '{f}'.");
            }
            c.refuse_any_app_only(&inside)?;
            targets.extend(inside);
        }
    } else {
        c.browse()?;
        targets.push(resolve(c, &names[0])?);
    }
    targets.dedup_by(|a, b| keylo_core::eq_ic(&a.name, &b.name));
    let names: Vec<String> = targets.iter().map(|s| s.name.clone()).collect();

    let what = match names.as_slice() {
        [one] => format!("'{one}'"),
        many => format!("{} secrets", many.len()),
    };
    c.mutate_data(&format!("{} tags on {what}", if add { "add" } else { "remove" }))?;
    let (plus, minus) = if add { (tag_args, Vec::new()) } else { (Vec::new(), tag_args) };
    let outcome = tags::add_and_remove(&c.store, &names, &plus, &minus)?;
    report(c, &outcome, &names)
}

/// `keylo tag set NAME [TAG...]`: replaces a secret's tags (none: clears them).
fn set(c: &mut Context, args: &Args) -> CliResult<i32> {
    let name = args.positional(1, "secret name")?;
    let wanted = args.positionals_from(2);
    args.throw_on_unknown(None)?;
    let checked = tags::check(&wanted)?;
    c.browse()?;
    let s = resolve(c, &name)?;
    c.mutate_data(&format!("set the tags on '{}'", s.name))?;
    let saved = c.store.set_tags(&s.name, &checked)?;
    if saved.tags.is_empty() {
        info(&format!("'{}' has no tags now.", saved.name));
    } else {
        info(&format!("'{}' is tagged {}.", saved.name, saved.tags.join(", ")));
    }
    Ok(0)
}

/// `keylo tag rename OLD NEW`: on every secret that has it.
fn rename(c: &mut Context, args: &Args) -> CliResult<i32> {
    let from = args.positional(1, "tag to rename")?;
    let to = args.positional(2, "new tag name")?;
    args.throw_on_unknown(Some(3))?;
    if tags::clean(&to)?.is_none() {
        usage!("The new tag name is blank.");
    }
    let (visible, hidden) = with_tag(c, &from)?;
    c.mutate_data(&format!("rename the tag '{from}' to '{to}' on {} secret(s)", tags::having(&visible, &from).len()))?;
    let outcome = tags::rename(&c.store, &visible, &from, &to)?;
    let code = report(c, &outcome, &[])?;
    note_hidden(hidden);
    Ok(code)
}

/// `keylo tag delete TAG [--yes]`: removes it from every secret that has it.
fn delete(c: &mut Context, args: &Args) -> CliResult<i32> {
    let tag = args.positional(1, "tag to delete")?;
    let yes = args.flag("yes");
    args.throw_on_unknown(Some(2))?;
    let (visible, hidden) = with_tag(c, &tag)?;
    let n = tags::having(&visible, &tag).len();
    if !yes && !terminal::confirm(&format!("Remove the tag '{tag}' from {n} secret(s)? The secrets stay.")) {
        info("Nothing changed.");
        return Ok(1);
    }
    c.mutate_data(&format!("remove the tag '{tag}' from {n} secret(s)"))?;
    let outcome = tags::delete(&c.store, &visible, &tag)?;
    let code = report(c, &outcome, &[])?;
    note_hidden(hidden);
    Ok(code)
}

/// The secrets the command line may change that have `tag`, and how many others (set to Keylo app
/// only) have it too. An error when none of them has it.
fn with_tag(c: &mut Context, tag: &str) -> CliResult<(Vec<SecretInfo>, usize)> {
    let visible = c.visible_secrets()?;
    let all = c.store.list()?;
    let hidden = tags::having(&all, tag).len().saturating_sub(tags::having(&visible, tag).len());
    if tags::having(&visible, tag).is_empty() {
        if hidden > 0 {
            fail!("Only secrets set to Keylo app only have the tag '{tag}'. Change it in the Keylo app.");
        }
        fail!("No secret has the tag '{tag}'. See them all with: keylo tag list");
    }
    Ok((visible, hidden))
}

fn note_hidden(hidden: usize) {
    if hidden > 0 {
        info(&format!("{hidden} secret(s) set to Keylo app only have it too and weren't changed. Change those in the Keylo app."));
    }
}

/// Prints what changed (for one secret: its tags now). Exit code 1 when a secret was skipped.
fn report(c: &Context, outcome: &Outcome, names: &[String]) -> CliResult<i32> {
    match names {
        [one] if outcome.skipped.is_empty() => {
            let tags = c.store.find(one)?.map(|s| s.tags).unwrap_or_default();
            if tags.is_empty() {
                info(&format!("'{one}' has no tags now."));
            } else {
                info(&format!("'{one}' is tagged {}.", tags.join(", ")));
            }
        }
        _ => info(&outcome.summary()),
    }
    Ok(if outcome.skipped.is_empty() { 0 } else { 1 })
}

//! keylo policy: review Keylo's signed policy (ARCHITECTURE.md, "Signed policy"). Shows what protects it,
//! which documents or secrets were changed outside Keylo, a diff of each outside change, and lets you
//! accept or discard it with one approval. Also the one-line warning other commands print when the
//! policy was tampered with.

use keylo_core::policy::{self, Status, Strength};
use keylo_core::{gate, paths, Error};

use crate::args::{Args, CliResult};
use crate::color;
use crate::terminal::info;
use crate::{fail, usage, Context};

pub fn policy_cmd(c: &mut Context, args: &Args) -> CliResult<i32> {
    let action = args.optional_positional(0).map(|a| a.to_lowercase()).unwrap_or_else(|| "status".into());
    match action.as_str() {
        "status" => status(c, args),
        "review" | "diff" => review(c, args),
        "accept" => accept(c, args),
        "discard" => discard(c, args),
        "protect" => protect(c, args),
        "off" => off(c, args),
        other => usage!("Unknown 'keylo policy' action '{other}'. Try: status, review NAME, accept NAME, discard NAME, protect, or off."),
    }
}

/// Ends the signing session an approval opened, however the change went.
struct SessionGuard;
impl Drop for SessionGuard {
    fn drop(&mut self) {
        policy::end_session();
    }
}

/// Asks for the approval that signs a change (one prompt covers everything signed in the session).
fn approve(c: &mut Context, what: &str) -> CliResult<SessionGuard> {
    c.mutate_guard(what)?;
    Ok(SessionGuard)
}

/// A document's name as given ("categories", "Categories.json") → its canonical name.
fn document_name(text: &str) -> Option<&'static str> {
    let t = text.trim().to_lowercase();
    policy::DOCUMENTS.iter().copied().find(|d| *d == t || d.strip_suffix(".json") == Some(t.as_str()))
}

fn is_tampered(s: Status) -> bool {
    matches!(s, Status::Restored | Status::Untrusted)
}

fn document_status(name: &str) -> Status {
    policy::status().into_iter().find(|d| d.name == name).map(|d| d.status).unwrap_or(Status::Untrusted)
}

/// The protection line: ("Windows Hello (presence)", Some(Presence)), or None when it's off.
fn protection_line() -> (String, Option<Strength>) {
    if !policy::enabled_in(&paths::data_dir()) {
        return (format!("off — run {} to sign Keylo's settings", color::bold("keylo policy protect")), None);
    }
    let (desc, strength) = policy::protection();
    match strength {
        Strength::Presence => (format!("{desc} (presence)"), Some(strength)),
        Strength::Basic if desc == "basic" => (
            format!("basic — stops scripts, agents and hand edits, not malware aimed at Keylo (set up {} to require you)", gate::verifier_name()),
            Some(strength),
        ),
        Strength::Basic => (desc, Some(strength)),
    }
}

/// Secrets whose rules were changed outside Keylo. Names only once the vault is unlocked for browsing
/// (as `keylo list` needs); before that, only how many. `None` when the store can't be read.
fn tampered_secrets(c: &Context) -> Option<(usize, Option<Vec<String>>)> {
    let list = c.store.list().ok()?;
    let names: Vec<String> = list.into_iter().filter(|s| s.policy_tampered).map(|s| s.name).collect();
    let count = names.len();
    Some((count, c.gate.is_unlocked().then_some(names)))
}

fn status(c: &mut Context, args: &Args) -> CliResult<i32> {
    let json = args.flag("json");
    args.throw_on_unknown(Some(2))?;
    if args.optional_positional(1).is_some() {
        usage!("'keylo policy status' takes no name. To see one change: keylo policy review NAME.");
    }
    let dir = paths::data_dir();
    let docs = policy::status();
    let secrets = tampered_secrets(c);
    let (line, strength) = protection_line();

    if json {
        let (desc, _) = policy::protection();
        let out = serde_json::json!({
            "protection": {
                "enabled": strength.is_some(),
                "strength": strength,
                "description": if strength.is_some() { desc } else { "off".to_string() },
            },
            "documents": docs.iter().map(|d| serde_json::json!({
                "name": d.name,
                "status": d.status,
                "exists": dir.join(&d.name).exists(),
            })).collect::<Vec<_>>(),
            "tamperedSecrets": secrets.as_ref().map(|(n, names)| serde_json::json!({ "count": n, "names": names })),
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
        return Ok(0);
    }

    let line = match strength {
        Some(Strength::Presence) => color::green(&line),
        Some(Strength::Basic) => line,
        None => color::yellow(&line),
    };
    println!("{} {line}", color::bold("Protection:"));
    println!();
    println!("{}", color::bold("Documents"));
    let width = docs.iter().map(|d| d.name.len()).max().unwrap_or(0);
    for d in &docs {
        let exists = dir.join(&d.name).exists();
        let (mark, text) = match d.status {
            Status::Verified if exists => (color::green("✓"), "approved".to_string()),
            Status::Verified => (color::dim("·"), color::dim("none yet (default)")),
            Status::Unprotected if exists => (color::dim("-"), "not protected".to_string()),
            Status::Unprotected => (color::dim("·"), color::dim("none yet (default)")),
            Status::Restored => (color::yellow("!"), color::yellow("changed outside Keylo — the last approved version is in effect")),
            Status::Untrusted => (color::red("✗"), color::red("changed outside Keylo — no approved copy, so the most restrictive default is in effect")),
        };
        let text = match (&d.from_sync, is_tampered(d.status)) {
            (Some(from), true) => format!("{text} (looser rules synced from {from})"),
            _ => text,
        };
        println!("  {mark} {:<width$}  {text}", d.name);
    }

    let tampered_docs: Vec<&str> = docs.iter().filter(|d| is_tampered(d.status)).map(|d| d.name.as_str()).collect();
    let mut any = !tampered_docs.is_empty();
    match &secrets {
        Some((0, _)) => {}
        Some((n, Some(names))) => {
            any = true;
            println!();
            println!("{}", color::bold(&format!("Secrets whose rules were changed outside Keylo ({n}, denied until reviewed)")));
            let held = policy::held_by_sync(&dir).secrets;
            for name in names {
                match held.get(&name.to_lowercase()) {
                    Some(from) => println!("  {} {name}  {}", color::red("✗"), color::dim(&format!("(looser rules synced from {from})"))),
                    None => println!("  {} {name}", color::red("✗")),
                }
            }
        }
        Some((n, None)) => {
            any = true;
            println!();
            println!(
                "{} {n} secret{} had {} rules changed outside Keylo (denied until reviewed). Run {} to see which.",
                color::red("✗"),
                if *n == 1 { "" } else { "s" },
                if *n == 1 { "its" } else { "their" },
                color::bold("keylo unlock")
            );
        }
        None => {
            println!();
            println!("{}", color::dim("Secrets: couldn't read the store to check their rules (is the vault locked?)."));
        }
    }

    if any {
        let example = tampered_docs.first().map(|s| s.to_string()).unwrap_or_else(|| "NAME".into());
        println!();
        println!("Review a change:   keylo policy review {example}");
        println!("Accept it:         keylo policy accept {example}");
        if !tampered_docs.is_empty() {
            println!("Discard it:        keylo policy discard {example}");
        }
    }
    Ok(0)
}

/// The NAME argument: a document, or a secret.
enum Target {
    Document(&'static str),
    Secret(String),
}

fn target(c: &mut Context, args: &Args, what: &str) -> CliResult<Target> {
    let name = args.positional(1, what)?;
    if let Some(doc) = document_name(&name) {
        return Ok(Target::Document(doc));
    }
    match c.store.resolve(&name)? {
        Some(info) => Ok(Target::Secret(info.name)),
        None => fail!("'{name}' is neither one of Keylo's settings documents ({}) nor a secret.", policy::DOCUMENTS.join(", ")),
    }
}

fn review(c: &mut Context, args: &Args) -> CliResult<i32> {
    args.throw_on_unknown(Some(2))?;
    match target(c, args, "document or secret")? {
        Target::Document(doc) => {
            print_document_review(doc)?;
            Ok(0)
        }
        Target::Secret(name) => {
            c.browse()?;
            print_secret_review(c, &name)?;
            Ok(0)
        }
    }
}

/// Pretty-prints JSON (keys sorted) so a re-serialized copy diffs cleanly against a hand edit.
fn normalize(text: &str) -> String {
    match serde_json::from_str::<serde_json::Value>(text.trim_start_matches('\u{feff}')) {
        Ok(v) => serde_json::to_string_pretty(&v).unwrap_or_else(|_| text.to_string()),
        Err(_) => text.to_string(),
    }
}

fn print_document_review(doc: &str) -> CliResult<()> {
    let status = document_status(doc);
    if !is_tampered(status) {
        info(&format!("{doc} has no outside change: what's on disk is what's in effect."));
        return Ok(());
    }
    let (on_disk, good) = policy::review(doc)?;
    println!("{}", color::bold(&format!("{doc} was changed outside Keylo.")));
    match &good {
        Some(_) => println!("{}", color::dim("In effect: the last approved version.")),
        None => println!("{}", color::dim("In effect: nothing — there's no approved copy, so Keylo applies its most restrictive default.")),
    }
    println!();
    let old = good.as_deref().map(normalize).unwrap_or_default();
    let new = on_disk.as_deref().map(normalize).unwrap_or_default();
    println!("{}", color::red(if good.is_some() { "--- in effect (last approved)" } else { "--- in effect (none: the most restrictive default)" }));
    println!("{}", color::green(if on_disk.is_some() { "+++ on disk (changed outside Keylo)" } else { "+++ on disk (deleted outside Keylo)" }));
    for line in unified(&diff_lines(&old, &new), 3) {
        println!("{}", paint(&line));
    }
    println!();
    println!("Accept the change:  keylo policy accept {doc}");
    println!("Discard it:         keylo policy discard {doc}");
    Ok(())
}

fn rules(list: &[String]) -> String {
    if list.is_empty() {
        color::dim("(none)")
    } else {
        list.join(", ")
    }
}

fn print_secret_review(c: &Context, name: &str) -> CliResult<bool> {
    let secret = c.store.find(name)?.ok_or_else(|| Error::NotFound(name.to_string()))?;
    if !secret.policy_tampered {
        info(&format!("'{name}' has no outside change: its egress and command rules are approved."));
        return Ok(false);
    }
    let stored = c.store.stored_policy(name)?;
    let (egress, commands) = stored.map(|p| (p.egress, p.commands)).unwrap_or_default();
    println!("{}", color::bold(&format!("The rules of '{name}' were changed outside Keylo.")));
    println!("{} {}", color::bold("In effect:"), color::red("denied — Keylo won't send or hand this secret to anything until you review it."));
    println!();
    println!("{}", color::bold("Stored (not approved):"));
    println!("  egress:   {}", rules(&egress));
    println!("  commands: {}", rules(&commands));
    Ok(true)
}

fn accept(c: &mut Context, args: &Args) -> CliResult<i32> {
    args.throw_on_unknown(Some(2))?;
    match target(c, args, "document or secret")? {
        Target::Document(doc) => {
            if !is_tampered(document_status(doc)) {
                info(&format!("{doc} has no outside change to accept."));
                return Ok(0);
            }
            print_document_review(doc)?;
            println!();
            let _session = approve(c, &format!("accept the outside change to {doc}"))?;
            policy::accept(doc)?;
            info(&color::green(&format!("Accepted: the change to {doc} is now in effect.")));
            Ok(0)
        }
        Target::Secret(name) => {
            refuse_opening_from_cli(c, &name)?;
            if !print_secret_review(c, &name)? {
                return Ok(0);
            }
            println!();
            let _session = approve(c, &format!("accept the outside change to the rules of '{name}'"))?;
            c.store.accept_policy(&name)?;
            info(&color::green(&format!("Accepted: the stored rules of '{name}' are now in effect.")));
            Ok(0)
        }
    }
}

/// Accepting an outside change from the command line can't leave a secret app-only (only the app may
/// review those), nor make reachable one whose type is app-only by default: an outside "agents" on a
/// passport is exactly the change this guards against. Review such changes in the Keylo app.
fn refuse_opening_from_cli(c: &Context, name: &str) -> CliResult<()> {
    let Some(mut info) = c.store.find(name)? else { return Ok(()) };
    let Some(stored) = c.store.stored_policy(&info.name)? else { return Ok(()) };
    let opens_type = stored.visibility.as_deref() == Some(keylo_core::visibility::AGENTS)
        && info.type_id.as_deref().is_some_and(|t| c.visibility().type_is_app_only(t));
    info.policy_tampered = false;
    info.visibility = stored.visibility;
    if opens_type || c.visibility().is_app_only(&info) {
        crate::fail!("{}", keylo_core::visibility::refusal(&info.name));
    }
    Ok(())
}

fn discard(c: &mut Context, args: &Args) -> CliResult<i32> {
    args.throw_on_unknown(Some(2))?;
    match target(c, args, "document")? {
        Target::Document(doc) => {
            let status = document_status(doc);
            if !is_tampered(status) {
                info(&format!("{doc} has no outside change to discard."));
                return Ok(0);
            }
            let _session = approve(c, &format!("discard the outside change to {doc}"))?;
            policy::discard(doc)?;
            if status == Status::Restored {
                info(&color::green(&format!("Discarded: {doc} is back to its last approved version.")));
            } else {
                info(&color::green(&format!("Discarded: {doc} had no approved copy, so it was removed and Keylo's default applies.")));
            }
            Ok(0)
        }
        Target::Secret(name) => fail!(
            "A secret's rules have no earlier approved copy to go back to, so they can't be discarded. Replace them instead \
             (one approval): keylo edit {name} --allow RULE... / --allow-clear, and --allow-command RULE... / --allow-command-clear, \
             or edit the secret in the Keylo app. To keep what's stored: keylo policy accept {name}"
        ),
    }
}

/// keylo policy off [--yes]: turns protection off on purpose. Deleting the signatures or the presence
/// key doesn't (protection stays on and fails closed), so this is the only way, and it's yours alone.
fn off(c: &mut Context, args: &Args) -> CliResult<i32> {
    let yes = args.flag("yes");
    args.throw_on_unknown(Some(1))?;
    if keylo_core::gate::is_sealed_context() || keylo_core::access::is_present_in_environment() {
        fail!("Only you can turn protection off, not an agent or a sandbox: run it in your own terminal, without {}.", keylo_core::access::ENVIRONMENT_VARIABLE);
    }
    if !policy::enabled_in(&paths::data_dir()) {
        info("Settings protection is already off.");
        return Ok(0);
    }
    if !yes && !crate::terminal::confirm("Turn settings protection off? Keylo's settings and secret rules then apply as they are, even if something else changed them.") {
        info("Protection stays on.");
        return Ok(1);
    }
    c.gate.confirm(0, "Keylo: turn settings protection off")?;
    let _session = SessionGuard;
    policy::turn_off()?;
    info(&format!("Settings protection is off. Turn it back on with {}.", color::bold("keylo policy protect")));
    Ok(0)
}

fn protect(c: &mut Context, args: &Args) -> CliResult<i32> {
    let force = args.flag("force");
    args.throw_on_unknown(Some(1))?;
    // Signing everything as it is would quietly accept an outside change; review those first.
    let docs = policy::tampered();
    let secrets = tampered_secrets(c).map(|(n, _)| n).unwrap_or(0);
    if (!docs.is_empty() || secrets > 0) && !force {
        let mut what: Vec<String> = docs.clone();
        if secrets > 0 {
            what.push(format!("{secrets} secret{}' rules", if secrets == 1 { "" } else { "s" }));
        }
        fail!(
            "Some settings were changed outside Keylo ({}). Protecting now would approve those changes. Review them with \
             `keylo policy status` and accept or discard each, or run `keylo policy protect --force` to approve everything as it is.",
            what.join(", ")
        );
    }
    let _session = approve(c, "protect Keylo's settings with your approval")?;
    // One approval covers both: each secret's rules, then the documents (with the secret-policy
    // document they produce).
    c.store.sign_all_policies()?;
    policy::protect_all()?;
    drop(_session);
    info(&color::green("Keylo's settings are signed: a change made outside Keylo now has no effect until you approve it."));
    println!();
    status(c, &Args::parse(&[], &[])?)
}

/// The one-line warning other commands print (stderr) when Keylo's settings were tampered with.
/// Documents only: checking each secret's rules would read the whole store on every command.
pub fn warn_if_tampered(command: &str, args: &Args) {
    if command == "policy" || command == "mcp" || command.starts_with("__") || args.flag("json") {
        return;
    }
    let docs: Vec<_> = policy::status().into_iter().filter(|d| is_tampered(d.status)).collect();
    let Some(first) = docs.first() else { return };
    let names: Vec<&str> = docs.iter().map(|d| d.name.as_str()).collect();
    let effect = if docs.iter().all(|d| d.status == Status::Restored) {
        "The last approved version is in effect."
    } else if docs.iter().all(|d| d.status == Status::Untrusted) {
        "There's no approved version, so Keylo's most restrictive default is in effect."
    } else {
        "Keylo uses the last approved version, or its most restrictive default where there's none."
    };
    info(&color::yellow(&format!(
        "Keylo's settings were changed outside Keylo ({}). {effect} Review: keylo policy review {}",
        names.join(", "),
        first.name
    )));
}

// ---- line diff ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Diff<'a> {
    Same(&'a str),
    Removed(&'a str),
    Added(&'a str),
}

/// A line diff of `old` → `new` by longest common subsequence.
pub fn diff_lines<'a>(old: &'a str, new: &'a str) -> Vec<Diff<'a>> {
    let a: Vec<&str> = old.lines().collect();
    let b: Vec<&str> = new.lines().collect();
    let (n, m) = (a.len(), b.len());
    // Policy documents are small; past this, show it as replaced wholesale rather than use the memory.
    if n.saturating_mul(m) > 16_000_000 {
        return a.into_iter().map(Diff::Removed).chain(b.into_iter().map(Diff::Added)).collect();
    }
    // lcs[i][j]: the LCS length of a[i..] and b[j..].
    let mut lcs = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            lcs[i][j] = if a[i] == b[j] { lcs[i + 1][j + 1] + 1 } else { lcs[i + 1][j].max(lcs[i][j + 1]) };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = Vec::with_capacity(n.max(m));
    while i < n && j < m {
        if a[i] == b[j] {
            out.push(Diff::Same(a[i]));
            i += 1;
            j += 1;
        } else if lcs[i + 1][j] >= lcs[i][j + 1] {
            out.push(Diff::Removed(a[i]));
            i += 1;
        } else {
            out.push(Diff::Added(b[j]));
            j += 1;
        }
    }
    out.extend(a[i..].iter().map(|l| Diff::Removed(l)));
    out.extend(b[j..].iter().map(|l| Diff::Added(l)));
    out
}

/// Renders a diff as unified-diff lines (" ", "-", "+" prefixes), keeping `context` unchanged lines
/// around each change and "@@ … @@" between distant ones. Plain text; [`paint`] colors it.
pub fn unified(diff: &[Diff], context: usize) -> Vec<String> {
    let changed: Vec<usize> = diff.iter().enumerate().filter(|(_, d)| !matches!(d, Diff::Same(_))).map(|(i, _)| i).collect();
    if changed.is_empty() {
        return vec!["  (no line differences)".to_string()];
    }
    let keep = |i: usize| changed.iter().any(|&c| i + context >= c && i <= c + context);
    let mut out = Vec::new();
    let mut skipped = false;
    for (i, d) in diff.iter().enumerate() {
        if !keep(i) {
            skipped = true;
            continue;
        }
        if skipped {
            out.push("@@ … @@".to_string());
        }
        skipped = false;
        out.push(match d {
            Diff::Same(l) => format!(" {l}"),
            Diff::Removed(l) => format!("-{l}"),
            Diff::Added(l) => format!("+{l}"),
        });
    }
    out
}

fn paint(line: &str) -> String {
    match line.chars().next() {
        Some('-') => color::red(line),
        Some('+') => color::green(line),
        Some('@') => color::cyan(line),
        _ => line.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_of_equal_texts_is_all_same() {
        let d = diff_lines("a\nb\nc", "a\nb\nc");
        assert_eq!(d, vec![Diff::Same("a"), Diff::Same("b"), Diff::Same("c")]);
        assert_eq!(unified(&d, 3), vec!["  (no line differences)".to_string()]);
    }

    #[test]
    fn diff_finds_a_changed_line() {
        let d = diff_lines("a\nb\nc", "a\nx\nc");
        assert_eq!(d, vec![Diff::Same("a"), Diff::Removed("b"), Diff::Added("x"), Diff::Same("c")]);
    }

    #[test]
    fn diff_handles_insertions_deletions_and_empty_sides() {
        assert_eq!(diff_lines("a\nc", "a\nb\nc"), vec![Diff::Same("a"), Diff::Added("b"), Diff::Same("c")]);
        assert_eq!(diff_lines("a\nb\nc", "a\nc"), vec![Diff::Same("a"), Diff::Removed("b"), Diff::Same("c")]);
        assert_eq!(diff_lines("", "a\nb"), vec![Diff::Added("a"), Diff::Added("b")]);
        assert_eq!(diff_lines("a\nb", ""), vec![Diff::Removed("a"), Diff::Removed("b")]);
    }

    #[test]
    fn diff_keeps_the_longest_common_subsequence() {
        let d = diff_lines("a\nb\nc\nd\ne", "b\nc\nx\ne\nf");
        let same: Vec<&str> = d.iter().filter_map(|x| if let Diff::Same(l) = x { Some(*l) } else { None }).collect();
        assert_eq!(same, vec!["b", "c", "e"]);
        // Replaying the diff rebuilds both sides.
        let old: Vec<&str> = d.iter().filter_map(|x| match x { Diff::Same(l) | Diff::Removed(l) => Some(*l), _ => None }).collect();
        let new: Vec<&str> = d.iter().filter_map(|x| match x { Diff::Same(l) | Diff::Added(l) => Some(*l), _ => None }).collect();
        assert_eq!(old, vec!["a", "b", "c", "d", "e"]);
        assert_eq!(new, vec!["b", "c", "x", "e", "f"]);
    }

    #[test]
    fn unified_trims_context_between_distant_changes() {
        let old: String = (1..=20).map(|i| format!("{i}\n")).collect();
        let new: String = (1..=20).map(|i| match i { 2 => "two\n".to_string(), 18 => "eighteen\n".to_string(), _ => format!("{i}\n") }).collect();
        let out = unified(&diff_lines(&old, &new), 1);
        assert_eq!(out, vec![" 1", "-2", "+two", " 3", "@@ … @@", " 17", "-18", "+eighteen", " 19"]);
    }

    #[test]
    fn unified_marks_a_hunk_that_starts_later() {
        let out = unified(&diff_lines("a\nb\nc\nd\ne", "a\nb\nc\nd\nE"), 1);
        assert_eq!(out, vec!["@@ … @@", " d", "-e", "+E"]);
    }

    #[test]
    fn document_names_are_matched_loosely() {
        assert_eq!(document_name("Categories.JSON"), Some("categories.json"));
        assert_eq!(document_name("sandboxes"), Some("sandboxes.json"));
        assert_eq!(document_name("aws/api-key"), None);
    }
}

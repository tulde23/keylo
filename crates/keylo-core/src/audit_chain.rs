//! Tamper evidence for the audit log (audit.log). Each entry Keylo writes carries a sequence number
//! and a MAC (HMAC-SHA256) over the entry and the previous entry's MAC, so changing, removing,
//! reordering or inserting an entry breaks the chain from that point on. The key lives beside the
//! log, sealed with the OS's data protection (DPAPI, a Keychain-held key…), like Keylo's other local
//! keys: a program that only edits the file can't recompute the MACs.
//!
//! The chain's state (audit-chain.json, MACed with the same key) records where it starts and its
//! last entry: pruning old entries moves the start forward (a checkpoint: the sequence number and
//! MAC of the last entry dropped, how many were dropped, and the newest time among them), and a log
//! cut short at the end no longer reaches the recorded last entry.
//!
//! Entries written before the chain existed are kept and reported as older, unchained entries; the
//! chain starts at the first entry written after it (sequence 1). An entry written where Keylo can't
//! read its key (an OS sandbox that hides it) goes in unsealed, and verification lists it.
//!
//! What it isn't: proof against a program running as you that can also unseal the key (the same
//! access that can read your vault), or one that puts back an older copy of both the log and its
//! state. It makes quiet edits by anything else show.

use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::platform;

const KEY_FILE: &str = "audit-chain.key";
const STATE_FILE: &str = "audit-chain.json";
const ENTROPY: &[u8] = b"keylo-audit-chain:v1";
/// What an entry's MAC field looks like at the end of its line: `,"mac":"<44 base64 chars>"}`.
const MAC_PREFIX: &str = ",\"mac\":\"";
const MAC_B64_LEN: usize = 44;

/// A point in the chain: an entry's sequence number and MAC (sequence 0 and zeros before the first).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Link {
    pub seq: u64,
    pub mac: String,
}

impl Link {
    fn genesis() -> Self {
        Link { seq: 0, mac: B64.encode([0u8; 32]) }
    }
}

/// Where the chain starts: genesis, or a checkpoint left by pruning.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Start {
    #[serde(flatten)]
    pub link: Link,
    /// Entries pruned so far.
    #[serde(default)]
    pub dropped: u64,
    /// The newest time among them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub through: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct State {
    v: u32,
    start: Start,
    head: Link,
    mac: String,
}

impl State {
    fn body(start: &Start, head: &Link) -> Vec<u8> {
        format!(
            "keylo-audit-chain-state:v1\n{}\n{}\n{}\n{}\n{}\n{}",
            start.link.seq,
            start.link.mac,
            start.dropped,
            start.through.as_deref().unwrap_or(""),
            head.seq,
            head.mac
        )
        .into_bytes()
    }
}

pub fn key_path_in(dir: &Path) -> PathBuf {
    dir.join(KEY_FILE)
}

pub fn state_path_in(dir: &Path) -> PathBuf {
    dir.join(STATE_FILE)
}

fn mac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// The chain key, made the first time (`create`). None when it can't be read or made here.
fn key_in(dir: &Path, create: bool) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    if !platform::is_installed() {
        return None;
    }
    let path = key_path_in(dir);
    let dp = platform::current().data_protector();
    if let Ok(stored) = fs::read(&path) {
        return dp.unprotect(&stored, ENTROPY).ok();
    }
    if !create {
        return None;
    }
    let key = zeroize::Zeroizing::new(rand::random::<[u8; 32]>().to_vec());
    let protected = dp.protect(&key, ENTROPY).ok()?;
    // Created exclusively: two processes making it at once must end up with one key.
    match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
        Ok(mut f) => {
            use std::io::Write;
            f.write_all(&protected).ok()?;
            Some(key)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let stored = fs::read(&path).ok()?;
            dp.unprotect(&stored, ENTROPY).ok()
        }
        Err(_) => None,
    }
}

fn load_state(dir: &Path, key: &[u8]) -> Option<std::result::Result<State, ()>> {
    let text = fs::read_to_string(state_path_in(dir)).ok()?;
    let Ok(s) = serde_json::from_str::<State>(&text) else { return Some(Err(())) };
    let expected = B64.encode(mac(key, &[&State::body(&s.start, &s.head)]));
    Some(if crate::access::constant_time_eq(expected.as_bytes(), s.mac.as_bytes()) { Ok(s) } else { Err(()) })
}

fn save_state(dir: &Path, key: &[u8], start: Start, head: Link) {
    let m = B64.encode(mac(key, &[&State::body(&start, &head)]));
    let state = State { v: 1, start, head, mac: m };
    let path = state_path_in(dir);
    let tmp = path.with_extension("json.tmp");
    // Best effort: where the data folder is read-only (a sandbox) the log still gets its entry.
    if fs::write(&tmp, serde_json::to_vec_pretty(&state).unwrap()).is_ok() && fs::rename(&tmp, &path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

/// A sealed line split into the text its MAC covers and the MAC, or None for an unsealed line.
fn split_sealed(line: &str) -> Option<(String, &str)> {
    let at = line.rfind(MAC_PREFIX)?;
    let rest = &line[at + MAC_PREFIX.len()..];
    if rest.len() != MAC_B64_LEN + 2 || !rest.ends_with("\"}") {
        return None;
    }
    Some((format!("{}}}", &line[..at]), &rest[..MAC_B64_LEN]))
}

fn seq_of(line: &str) -> Option<u64> {
    serde_json::from_str::<serde_json::Value>(line).ok()?.get("seq")?.as_u64()
}

/// The last sealed entry in the log at `path` (read from its end).
fn last_link(path: &Path) -> Option<Link> {
    let mut f = fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let mut from = len;
    let mut tail: Vec<u8> = Vec::new();
    loop {
        let step = 64 * 1024u64;
        let start = from.saturating_sub(step);
        let mut chunk = vec![0u8; (from - start) as usize];
        f.seek(SeekFrom::Start(start)).ok()?;
        f.read_exact(&mut chunk).ok()?;
        chunk.extend_from_slice(&tail);
        tail = chunk;
        let text = String::from_utf8_lossy(&tail);
        // Complete lines only (the first may be cut, unless this is the start of the file).
        let lines: Vec<&str> = text.split('\n').collect();
        let complete = if start == 0 { &lines[..] } else { &lines[1..] };
        for l in complete.iter().rev() {
            if let Some((_, m)) = split_sealed(l.trim_end_matches('\r')) {
                if let Some(seq) = seq_of(l) {
                    return Some(Link { seq, mac: m.to_string() });
                }
            }
        }
        if start == 0 {
            return None;
        }
        from = start;
    }
}

/// Seals `lines` (JSON objects, one per line) to go at the end of the log in `dir`, continuing the
/// chain. Called with the log's lock held. Lines go in unsealed when the key can't be read here.
pub(crate) fn seal(dir: &Path, lines: &[String]) -> Vec<String> {
    let Some(key) = key_in(dir, true) else { return lines.to_vec() };
    let state = load_state(dir, &key).and_then(Result::ok);
    // Continue from the later of the log's last entry and the recorded head: a log cut short at the
    // end leaves a gap the next check finds, rather than a chain that silently fits again.
    let in_log = last_link(&crate::access::audit_path_in(dir));
    let mut prev = match (in_log, state.as_ref().map(|s| s.head.clone())) {
        (Some(a), Some(b)) => if b.seq > a.seq { b } else { a },
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => Link::genesis(),
    };
    let start = state.map(|s| s.start).unwrap_or_else(|| Start { link: Link::genesis(), ..Default::default() });
    let mut out = Vec::with_capacity(lines.len());
    for line in lines {
        let Some(body) = line.trim_end().strip_suffix('}') else {
            out.push(line.clone());
            continue;
        };
        let seq = prev.seq + 1;
        let open = format!("{body}{}\"seq\":{seq}", if body.trim_end().ends_with('{') { "" } else { "," });
        let covered = format!("{open}}}");
        let prev_mac = B64.decode(&prev.mac).unwrap_or_default();
        let m = B64.encode(mac(&key, &[&prev_mac, covered.as_bytes()]));
        out.push(format!("{open}{MAC_PREFIX}{m}\"}}"));
        prev = Link { seq, mac: m };
    }
    save_state(dir, &key, start, prev);
    out
}

/// After pruning dropped `dropped` lines from the start of the log in `dir`: moves the chain's start
/// to the last sealed entry among them (a checkpoint), so the entries kept still verify.
pub(crate) fn pruned(dir: &Path, dropped: &[&str]) {
    let Some(last) = dropped.iter().rev().find_map(|l| split_sealed(l).and_then(|(_, m)| Some(Link { seq: seq_of(l)?, mac: m.to_string() }))) else {
        return;
    };
    let Some(key) = key_in(dir, false) else { return };
    let Some(Ok(state)) = load_state(dir, &key) else { return };
    let through = dropped.iter().filter_map(|l| crate::access::time_of(l)).max().map(|t| t.to_rfc3339());
    let count = dropped.iter().filter(|l| split_sealed(l).is_some()).count() as u64;
    let start = Start { link: last, dropped: state.start.dropped + count, through: through.or(state.start.through) };
    save_state(dir, &key, start, state.head);
}

/// One thing wrong with the log.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Problem {
    /// Line number in audit.log (1-based), when it's about a line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    pub message: String,
}

/// What `keylo log verify` reports.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Verification {
    /// No problems found.
    pub ok: bool,
    /// Entries checked in the chain.
    pub sealed: usize,
    /// Entries from before the chain started (not covered).
    pub before_chain: usize,
    /// Entries pruned so far (by the retention setting), and the newest time among them.
    pub pruned: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pruned_through: Option<String>,
    /// The first and last checked entries' sequence numbers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_seq: Option<u64>,
    pub problems: Vec<Problem>,
}

/// Checks the audit log in `dir` against its chain.
pub fn verify_in(dir: &Path) -> Verification {
    let mut v = Verification::default();
    let text = fs::read_to_string(crate::access::audit_path_in(dir)).unwrap_or_default();
    let key = key_in(dir, false);
    let problem = |v: &mut Verification, line: Option<usize>, message: String| v.problems.push(Problem { line, message });
    let Some(key) = key else {
        if text.lines().any(|l| split_sealed(l).is_some()) || state_path_in(dir).exists() {
            problem(&mut v, None, format!("The log's key ({}) is missing or can't be read here, so its entries can't be checked.", key_path_in(dir).display()));
        } else {
            v.before_chain = text.lines().filter(|l| !l.trim().is_empty()).count();
            v.ok = true;
        }
        return v;
    };
    let state = match load_state(dir, &key) {
        Some(Ok(s)) => Some(s),
        Some(Err(())) => {
            problem(&mut v, None, "The chain's record (audit-chain.json) was changed outside Keylo.".into());
            None
        }
        None => None,
    };
    if let Some(s) = &state {
        v.pruned = s.start.dropped;
        v.pruned_through = s.start.through.clone();
    }
    let mut prev: Option<Link> = None;
    for (i, raw) in text.split('\n').enumerate() {
        let n = i + 1;
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let Some((covered, m)) = split_sealed(line) else {
            if prev.is_none() {
                v.before_chain += 1;
            } else {
                problem(&mut v, Some(n), "An entry without a seal after the chain started: added by another program, or written where Keylo couldn't read its key.".into());
            }
            continue;
        };
        let Some(seq) = seq_of(line) else {
            problem(&mut v, Some(n), "A damaged entry.".into());
            continue;
        };
        let expected_prev = match &prev {
            Some(p) => p.clone(),
            None => {
                match &state {
                    Some(s) if s.start.link.seq + 1 == seq => s.start.link.clone(),
                    _ if seq == 1 => Link::genesis(),
                    Some(s) => {
                        problem(&mut v, Some(n), format!("Entries {}–{} are missing from the start of the log.", s.start.link.seq + 1, seq - 1));
                        Link { seq: seq - 1, mac: String::new() }
                    }
                    None => {
                        problem(&mut v, Some(n), format!("The log starts at entry {seq}, and the chain's record of its start is missing."));
                        Link { seq: seq - 1, mac: String::new() }
                    }
                }
            }
        };
        if v.first_seq.is_none() {
            v.first_seq = Some(seq);
        }
        if seq != expected_prev.seq + 1 {
            if seq > expected_prev.seq + 1 {
                problem(&mut v, Some(n), format!("Entries {}–{} are missing.", expected_prev.seq + 1, seq - 1));
            } else {
                problem(&mut v, Some(n), format!("Entry {seq} is out of order or repeated."));
            }
        } else if !expected_prev.mac.is_empty() {
            let prev_mac = B64.decode(&expected_prev.mac).unwrap_or_default();
            let want = B64.encode(mac(&key, &[&prev_mac, covered.as_bytes()]));
            if !crate::access::constant_time_eq(want.as_bytes(), m.as_bytes()) {
                problem(&mut v, Some(n), format!("Entry {seq} was changed, or put in from elsewhere."));
            }
        }
        v.sealed += 1;
        v.last_seq = Some(seq);
        prev = Some(Link { seq, mac: m.to_string() });
    }
    if let Some(s) = &state {
        let last = v.last_seq.unwrap_or(s.start.link.seq);
        if s.head.seq > last {
            problem(&mut v, None, format!("The last {} entries (after entry {last}) were removed.", s.head.seq - last));
        }
    }
    v.ok = v.problems.is_empty();
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::{audit_in, audit_path_in};
    use crate::testing;

    fn log(dir: &Path) -> String {
        fs::read_to_string(audit_path_in(dir)).unwrap()
    }

    fn write(dir: &Path, text: &str) {
        fs::write(audit_path_in(dir), text).unwrap();
    }

    fn uses(dir: &Path, n: usize) {
        for i in 0..n {
            audit_in(dir, "run", &[format!("dev/s{i}")], None, "you (cli)").unwrap();
        }
    }

    #[test]
    fn entries_are_sealed_and_verify() {
        let dir = testing::setup();
        uses(&dir, 3);
        let text = log(&dir);
        assert!(text.lines().all(|l| split_sealed(l).is_some()), "{text}");
        let v = verify_in(&dir);
        assert!(v.ok, "{v:?}");
        assert_eq!((v.sealed, v.first_seq, v.last_seq), (3, Some(1), Some(3)));
        // Each line still reads as the same JSON entry.
        let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(first["secrets"][0], "dev/s0");
        assert_eq!(first["seq"], 1);
    }

    #[test]
    fn an_old_unchained_log_starts_a_chain_after_it() {
        let dir = testing::setup();
        write(&dir, "{\"time\":\"2026-12-01T10:00:00+00:00\",\"operation\":\"get\",\"secrets\":[\"a\"],\"via\":\"you (cli)\"}\n");
        uses(&dir, 2);
        let v = verify_in(&dir);
        assert!(v.ok, "{v:?}");
        assert_eq!((v.before_chain, v.sealed), (1, 2));
    }

    #[test]
    fn a_changed_entry_is_found() {
        let dir = testing::setup();
        uses(&dir, 3);
        write(&dir, &log(&dir).replace("dev/s1", "dev/zz"));
        let v = verify_in(&dir);
        assert!(!v.ok);
        assert_eq!(v.problems.len(), 1, "{v:?}");
        assert_eq!(v.problems[0].line, Some(2));
    }

    #[test]
    fn a_removed_entry_is_found_in_the_middle_and_at_the_end() {
        let dir = testing::setup();
        uses(&dir, 4);
        let text = log(&dir);
        let lines: Vec<&str> = text.lines().collect();
        write(&dir, &format!("{}\n{}\n{}\n", lines[0], lines[2], lines[3]));
        let v = verify_in(&dir);
        assert!(v.problems.iter().any(|p| p.message.contains("Entries 2–2 are missing")), "{v:?}");
        // Cut from the end: the recorded head is past the log.
        write(&dir, &format!("{}\n{}\n", lines[0], lines[1]));
        let v = verify_in(&dir);
        assert!(v.problems.iter().any(|p| p.message.contains("last 2 entries")), "{v:?}");
        // And the next entry doesn't paper over the gap.
        uses(&dir, 1);
        let v = verify_in(&dir);
        assert!(v.problems.iter().any(|p| p.message.contains("Entries 3–4 are missing")), "{v:?}");
    }

    #[test]
    fn an_inserted_or_reordered_entry_is_found() {
        let dir = testing::setup();
        uses(&dir, 3);
        let text = log(&dir);
        let lines: Vec<&str> = text.lines().collect();
        write(&dir, &format!("{}\n{}\n{}\n", lines[0], lines[2], lines[1]));
        assert!(!verify_in(&dir).ok);
        // A forged entry without a seal, or with a copied seal.
        let forged = "{\"time\":\"2026-12-12T10:00:00+00:00\",\"operation\":\"get\",\"secrets\":[\"x\"],\"via\":\"you (cli)\"}";
        write(&dir, &format!("{}\n{forged}\n{}\n{}\n", lines[0], lines[1], lines[2]));
        assert!(!verify_in(&dir).ok);
        let (_, m) = split_sealed(lines[1]).unwrap();
        let copied = format!("{{\"time\":\"2026-12-12T10:00:00+00:00\",\"operation\":\"get\",\"secrets\":[\"x\"],\"via\":\"you (cli)\",\"seq\":2,\"mac\":\"{m}\"}}");
        write(&dir, &format!("{}\n{copied}\n{}\n", lines[0], lines[2]));
        let v = verify_in(&dir);
        assert!(v.problems.iter().any(|p| p.message.contains("Entry 2 was changed")), "{v:?}");
    }

    #[test]
    fn pruning_leaves_a_checkpoint_the_rest_verifies_from() {
        let dir = testing::setup();
        let old = |t: &str, s: &str| format!("{{\"time\":\"{t}\",\"operation\":\"get\",\"secrets\":[\"{s}\"],\"via\":\"you (cli)\"}}");
        // Seal two old entries and one new one, as if written over time.
        let lines = seal(&dir, &[old("2020-01-01T00:00:00+00:00", "a"), old("2020-01-02T00:00:00+00:00", "b"), old("2099-01-01T00:00:00+00:00", "c")]);
        write(&dir, &format!("{}\n", lines.join("\n")));
        assert!(verify_in(&dir).ok);
        let removed = crate::access::prune(&audit_path_in(&dir), 30, chrono::Utc::now().fixed_offset()).unwrap();
        assert_eq!(removed, 2);
        let v = verify_in(&dir);
        assert!(v.ok, "{v:?}");
        assert_eq!((v.pruned, v.first_seq), (2, Some(3)));
        assert_eq!(v.pruned_through.as_deref(), Some("2020-01-02T00:00:00+00:00"));
        // Removing the kept start by hand isn't a prune.
        write(&dir, "");
        assert!(!verify_in(&dir).ok);
    }

    #[test]
    fn a_changed_chain_record_is_found() {
        let dir = testing::setup();
        uses(&dir, 2);
        let path = state_path_in(&dir);
        let text = fs::read_to_string(&path).unwrap().replace("\"seq\": 2", "\"seq\": 1");
        fs::write(&path, text).unwrap();
        assert!(verify_in(&dir).problems.iter().any(|p| p.message.contains("audit-chain.json")));
    }

    #[test]
    fn a_log_without_a_key_has_nothing_to_check() {
        let dir = testing::setup();
        write(&dir, "{\"time\":\"2026-12-01T10:00:00+00:00\",\"operation\":\"get\",\"secrets\":[\"a\"],\"via\":\"you (cli)\"}\n");
        let v = verify_in(&dir);
        assert!(v.ok && v.before_chain == 1 && v.sealed == 0, "{v:?}");
        // With sealed entries but the key gone, it says so.
        uses(&dir, 1);
        fs::remove_file(key_path_in(&dir)).unwrap();
        assert!(!verify_in(&dir).ok);
    }
}

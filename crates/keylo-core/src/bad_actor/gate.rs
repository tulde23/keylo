//! The identity gate: an agent riding your unlocked session, a reveal without you present, a denied
//! or failed check, forged or stretched session files, and a sandboxed process trying to prompt.

use std::fs;

use chrono::{Duration, Utc};

use crate::config::{HelloMode, KeyloConfig};
use crate::gate::{agent_reason, AccessGate};
use crate::platform::{self, VerificationResult};
use crate::testing;
use crate::Error;

fn config(mode: HelloMode) -> KeyloConfig {
    KeyloConfig { hello: mode, session_minutes: 15, ..KeyloConfig::default() }
}

fn denied<T: std::fmt::Debug>(r: crate::Result<T>) -> bool {
    matches!(r, Err(Error::AccessDenied(_)))
}

// Attack: an agent's shell runs `keylo run` while you're unlocked, hoping to ride your session.
// Defense: an agent's value use needs a fresh check; if you say no, it's refused even though your
// session is live.
#[test]
fn an_agent_cannot_ride_your_unlock_session() {
    let dir = testing::setup();
    let mut you = AccessGate::in_dir(&config(HelloMode::Session), &dir, false);
    you.ensure(0, "unlock", false).unwrap();
    assert!(!you.needs_verification(true), "you ride your own session");
    let mut agent = AccessGate::in_dir(&config(HelloMode::Session), &dir, false);
    agent.set_agent_context(Some("an agent's shell (CLAUDECODE is set)".into()));
    assert!(agent.needs_verification(true));
    testing::answer(VerificationResult::Failed);
    let before = testing::prompts();
    assert!(denied(agent.ensure(0, "Keylo: run with prod-db", true)));
    assert_eq!(testing::prompts(), before + 1, "it asked you");
}

// Attack: hide the agent markers by setting them to empty strings, or rename the agent program.
// Defense: markers and agent programs are exact names; an empty variable isn't a marker (the
// caller's `env` treats empty as unset). Pinned as documented: these are signals, not a boundary.
#[test]
fn agent_signals_are_exact_and_documented_as_signals() {
    let none = |_: &str| false;
    // An agent program anywhere up the chain, by any path or case.
    for a in ["/usr/local/bin/claude", r"C:\Tools\CLAUDE.EXE", "codex", "cursor-agent.exe"] {
        assert!(agent_reason(&none, &["bash".into(), a.into()], true).is_some(), "{a}");
    }
    // A renamed copy is not recognized: the documented limit ("a program that hides them looks like you").
    assert!(agent_reason(&none, &["bash".into(), "my-claude-copy".into()], true).is_none());
    // No terminal at all is treated as an agent.
    assert!(agent_reason(&none, &[], false).is_some());
}

// Attack: a verifier that errors, is canceled or isn't available. Defense: every result but
// Verified fails closed, and no session is started.
#[test]
fn every_failed_check_fails_closed() {
    for result in [VerificationResult::Failed, VerificationResult::Canceled, VerificationResult::Unavailable] {
        let dir = testing::setup();
        testing::answer(result);
        let mut g = AccessGate::in_dir(&config(HelloMode::Session), &dir, false);
        assert!(denied(g.ensure(0, "unlock", false)), "{result:?}");
        assert!(denied(g.ensure(0, "use", true)), "{result:?}");
        assert!(g.confirm(0, "reveal").is_err(), "{result:?}");
        assert!(!g.is_unlocked(), "{result:?}");
        assert!(!dir.join("session.bin").exists(), "{result:?}: no session after a failed check");
    }
    testing::answer(VerificationResult::Verified);
}

// Attack: retry after you said no, hoping the second try goes through silently. Defense: a denial
// leaves nothing behind; each try asks again.
#[test]
fn a_denial_is_not_remembered_as_an_approval() {
    let dir = testing::setup();
    testing::answer(VerificationResult::Canceled);
    let mut g = AccessGate::in_dir(&config(HelloMode::Session), &dir, false);
    let before = testing::prompts();
    assert!(denied(g.ensure(0, "use", true)));
    assert!(denied(g.ensure(0, "use", true)));
    assert_eq!(testing::prompts(), before + 2);
    testing::answer(VerificationResult::Verified);
}

// Attack: reveal (print, copy, export) a value on the strength of an open session. Defense: a
// reveal always asks, whatever the session.
#[test]
fn a_reveal_always_needs_a_fresh_check() {
    let dir = testing::setup();
    let mut g = AccessGate::in_dir(&config(HelloMode::Session), &dir, false);
    g.ensure(0, "unlock", false).unwrap();
    let before = testing::prompts();
    g.confirm(0, "Keylo: show prod-db").unwrap();
    g.confirm(0, "Keylo: show prod-db").unwrap();
    assert_eq!(testing::prompts(), before + 2);
    testing::answer(VerificationResult::Failed);
    assert!(g.confirm(0, "Keylo: show prod-db").is_err(), "a live session doesn't stand in for the check");
    testing::answer(VerificationResult::Verified);
}

// Attack: with the check set to always, use values on the strength of an earlier check. Defense:
// every value use asks.
#[test]
fn always_mode_asks_for_every_use() {
    let dir = testing::setup();
    let mut g = AccessGate::in_dir(&config(HelloMode::Always), &dir, false);
    let before = testing::prompts();
    for _ in 0..3 {
        g.ensure(0, "use", true).unwrap();
    }
    assert_eq!(testing::prompts(), before + 3);
}

fn ticks(t: chrono::DateTime<Utc>) -> i64 {
    t.timestamp_nanos_opt().unwrap() / 100 + 621_355_968_000_000_000
}

// Attack: write session.bin by hand: the expiry in plain bytes, under another file's protection, or
// far in the future. Defense: only a session sealed for session.bin, ending within the session
// length, counts.
#[test]
fn a_forged_or_stretched_session_file_does_not_unlock() {
    let dir = testing::setup();
    let g = AccessGate::in_dir(&config(HelloMode::Session), &dir, false);
    let path = dir.join("session.bin");
    let dp = platform::current().data_protector();
    // Plain bytes, no protection.
    fs::write(&path, ticks(Utc::now() + Duration::minutes(5)).to_le_bytes()).unwrap();
    assert!(!g.is_unlocked());
    // Sealed under the change window's protection instead.
    fs::write(&path, dp.protect(&ticks(Utc::now() + Duration::minutes(5)).to_le_bytes(), b"keylo:change-window:v1").unwrap()).unwrap();
    assert!(!g.is_unlocked());
    // Properly sealed, but a year long.
    fs::write(&path, dp.protect(&ticks(Utc::now() + Duration::days(365)).to_le_bytes(), b"keylo:session:v1").unwrap()).unwrap();
    assert!(!g.is_unlocked());
    // Expired.
    fs::write(&path, dp.protect(&ticks(Utc::now() - Duration::seconds(1)).to_le_bytes(), b"keylo:session:v1").unwrap()).unwrap();
    assert!(!g.is_unlocked());
    assert!(g.needs_verification(true));
    // Garbage of the wrong length.
    fs::write(&path, dp.protect(b"\xff\xff", b"keylo:session:v1").unwrap()).unwrap();
    assert!(!g.is_unlocked());
}

// Attack: keep using values after the session ends or after you lock. Defense: the next use asks.
#[test]
fn locking_ends_the_session_for_every_process() {
    let dir = testing::setup();
    let mut g = AccessGate::in_dir(&config(HelloMode::Session), &dir, false);
    g.ensure(0, "unlock", false).unwrap();
    let other = AccessGate::in_dir(&config(HelloMode::Session), &dir, false);
    assert!(other.is_unlocked());
    g.lock();
    assert!(!other.is_unlocked());
    assert!(other.needs_verification(true));
    testing::answer(VerificationResult::Failed);
    let mut other = other;
    assert!(denied(other.ensure(0, "use", true)));
    testing::answer(VerificationResult::Verified);
}

// Attack: a sandboxed process (keylo shell) asks for a check to reveal or change something, or
// rides your session. Defense: a sealed gate never prompts and never unlocks.
#[test]
fn a_sealed_gate_never_prompts_or_rides_the_session() {
    let dir = testing::setup();
    let mut you = AccessGate::in_dir(&config(HelloMode::Session), &dir, false);
    you.ensure(0, "unlock", false).unwrap();
    let mut sealed = AccessGate::in_dir(&config(HelloMode::Session), &dir, true);
    let before = testing::prompts();
    assert!(!sealed.is_unlocked());
    assert!(denied(sealed.ensure(0, "use", true)));
    assert!(denied(sealed.ensure(0, "browse", false)));
    assert!(denied(sealed.confirm(0, "reveal")));
    assert!(denied(sealed.confirm_change(0, "add", crate::gate::ChangeKind::Data)));
    assert_eq!(testing::prompts(), before, "nothing was shown");
}

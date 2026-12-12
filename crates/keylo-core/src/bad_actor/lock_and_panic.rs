//! Lock and the panic button: after either, every agent path fails closed, and a program running as
//! you can't quietly undo the cutoff.

use std::fs;

use crate::access::{self, SecretOperation};
use crate::config::{HelloMode, KeyloConfig};
use crate::gate::AccessGate;
use crate::platform::VerificationResult;
use crate::{panic, policy, testing};

fn config_with_keys(dir: &std::path::Path) -> (KeyloConfig, Vec<String>) {
    let mut c = KeyloConfig::default();
    let mut tokens = Vec::new();
    for (name, sandboxed) in [("Claude Code", false), ("keylo shell 42", true)] {
        let (mut k, t) = access::create(name, None);
        k.scope = access::KeyScope::All;
        k.sandboxed = sandboxed;
        access::store_reference_in(dir, &t).unwrap();
        c.access_keys.push(k);
        tokens.push(t);
    }
    c.save_to(dir).unwrap();
    (KeyloConfig::load_from(dir).unwrap(), tokens)
}

// Attack: keep using an agent's or a sandbox's key after the panic button. Defense: every key is
// revoked at once, its sealed reference too.
#[test]
fn the_panic_cutoff_revokes_every_key() {
    let dir = testing::setup();
    let (mut c, tokens) = config_with_keys(&dir);
    let s = panic::cut_off_in(&dir, &mut c, serde_json::Value::Null).unwrap();
    assert_eq!(s.keys_revoked, 2);
    assert!(s.rekey_pending);
    let reloaded = KeyloConfig::load_from(&dir).unwrap();
    for t in &tokens {
        assert!(access::find(&reloaded, Some(t)).is_none());
    }
    assert_eq!(fs::read_dir(dir.join(access::REF_DIR)).map(|d| d.count()).unwrap_or(0), 0, "no sealed key is left");
}

// Attack: after the panic button, a program running as you deletes revocations.json (or puts back
// the config.json from before) to bring the agents' keys back. Defense: the vault keeps the
// revocations, and an older config is caught by its counter.
#[test]
fn a_program_cannot_undo_the_panic_cutoff() {
    let dir = testing::setup();
    let (mut c, tokens) = config_with_keys(&dir);
    panic::cut_off_in(&dir, &mut c, serde_json::Value::Null).unwrap();
    fs::remove_file(dir.join(policy::REVOCATIONS_FILE)).unwrap();
    let reloaded = KeyloConfig::load_from(&dir).unwrap();
    for t in &tokens {
        assert!(access::find(&reloaded, Some(t)).is_none(), "revocations.json deleted, the key stays revoked");
    }
}

// Attack: after you lock (or the panic button locks), an agent's command uses a value on the
// strength of the old session or change window. Defense: nothing is left to ride: each use asks,
// and if nobody's there to approve, it's refused.
#[test]
fn after_lock_every_use_asks_and_fails_without_you() {
    let dir = testing::setup();
    let c = KeyloConfig { hello: HelloMode::Session, ..KeyloConfig::default() };
    let mut g = AccessGate::in_dir(&c, &dir, false);
    g.confirm_change(0, "add a", crate::gate::ChangeKind::Data).unwrap();
    g.lock();
    assert!(!dir.join("session.bin").exists() && !dir.join("change-window.bin").exists());
    testing::answer(VerificationResult::Canceled);
    let mut agent = AccessGate::in_dir(&c, &dir, false);
    agent.set_agent_context(Some("a command with no terminal".into()));
    assert!(agent.ensure(0, "run", true).is_err());
    assert!(agent.confirm_change(0, "add b", crate::gate::ChangeKind::Data).is_err());
    testing::answer(VerificationResult::Verified);
}

// Attack: a launched app's key (the only kind that may read values) used after the panic. Defense:
// it's revoked like the rest; a standing key never could read.
#[test]
fn no_key_can_read_after_the_cutoff() {
    let dir = testing::setup();
    let mut c = KeyloConfig::default();
    let (mut app_key, token) = access::create("app run", None);
    app_key.scope = access::KeyScope::All;
    app_key.app = Some(access::AppLaunch { id: "app1".into(), pid: std::process::id() });
    c.access_keys.push(app_key);
    c.save_to(&dir).unwrap();
    let mut c = KeyloConfig::load_from(&dir).unwrap();
    let s = super::info("dev/a", Some("dev"));
    assert!(access::find(&c, Some(&token)).unwrap().allows(SecretOperation::Get, std::slice::from_ref(&s)));
    panic::cut_off_in(&dir, &mut c, serde_json::Value::Null).unwrap();
    assert!(access::find(&KeyloConfig::load_from(&dir).unwrap(), Some(&token)).is_none());
}

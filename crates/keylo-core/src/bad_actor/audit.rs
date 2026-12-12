//! The audit log: forging or hiding entries with names that carry line breaks or terminal escapes,
//! and editing the file to hide a use.

use std::fs;

use crate::access::{self, audit_path_in};
use crate::testing;

// Attack: a name with a line break, a carriage return, a NUL or a terminal escape, hoping to start a
// forged line in audit.log. Defense: each entry is one JSON object on one line, escaped; it reads
// back exactly.
#[test]
fn a_name_cannot_forge_a_second_log_line() {
    let dir = testing::setup();
    let forged = "x\n{\"time\":\"2026-01-01T00:00:00+00:00\",\"operation\":\"get\",\"secrets\":[\"y\"],\"via\":\"you (cli)\"}";
    let names = vec![forged.to_string(), "a\rb".into(), "c\u{0}d".into(), "e\u{1b}[2Jf".into(), "g\u{2028}h".into()];
    let (mut key, _) = access::create("agent\nvia: you (cli)", None);
    key.name = "agent\nvia: you (cli)".into();
    access::audit_in(&dir, "run", &names, Some(&key), "access key").unwrap();
    let text = fs::read_to_string(audit_path_in(&dir)).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    let v: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    let back: Vec<String> = serde_json::from_value(v["secrets"].clone()).unwrap();
    assert_eq!(back, names);
    assert_eq!(v["key"], "agent\nvia: you (cli)");
}

// Attack: the same names shown by `keylo audit --log`, where a line break or an escape sequence
// would forge a line or restyle the terminal. Defense: the description is one line with control
// characters replaced.
#[test]
fn the_printed_log_line_has_no_control_characters() {
    let entry = serde_json::json!({
        "time": "2026-12-12T10:00:00+00:00",
        "operation": "run",
        "secrets": ["x\n2026-12-12 10:00:00  use get: prod/db — you (cli)", "e\u{1b}[2Jf"],
        "key": "agent\r",
        "via": "access key\u{7}",
    });
    let line = crate::changes::describe(&entry);
    assert!(!line.chars().any(char::is_control), "{line:?}");
    assert!(line.contains("prod/db"), "the text is kept, only control characters go");
}

// Attack: leave audit.log ending in half a line, so the next entry is glued to it and can't be read.
// Defense: an append starts on a line of its own.
#[test]
fn a_damaged_log_still_records_the_next_use() {
    let dir = testing::setup();
    fs::write(audit_path_in(&dir), b"{\"time\":\"not a time\",\"opera").unwrap();
    access::audit_in(&dir, "run", &["dev/db".into()], None, "you (cli)").unwrap();
    let text = fs::read_to_string(audit_path_in(&dir)).unwrap();
    // The truncated line stays as it was (unreadable lines are kept); the new entry is its own line.
    let last: serde_json::Value = serde_json::from_str(text.lines().last().unwrap()).expect("the new entry reads on its own");
    assert_eq!(last["secrets"][0], "dev/db");
    assert_eq!(text.lines().count(), 2);
}

// Attack: edit audit.log to hide what an agent did: delete its entry, change the secret's name in
// it, or cut the last entries off. Defense: `keylo log verify` finds each (the chain of MACs breaks,
// or the log ends before the chain's recorded last entry).
#[test]
fn hiding_a_use_breaks_the_chain() {
    let dir = testing::setup();
    for name in ["dev/a", "prod/db", "dev/b"] {
        access::audit_in(&dir, "run", &[name.into()], None, "access key").unwrap();
    }
    let text = fs::read_to_string(audit_path_in(&dir)).unwrap();
    assert!(crate::audit_chain::verify_in(&dir).ok);
    let lines: Vec<&str> = text.lines().collect();
    for edited in [
        format!("{}\n{}\n", lines[0], lines[2]),
        text.replace("prod/db", "dev/db"),
        format!("{}\n{}\n", lines[0], lines[1]),
    ] {
        fs::write(audit_path_in(&dir), &edited).unwrap();
        assert!(!crate::audit_chain::verify_in(&dir).ok, "{edited}");
    }
}

// Pinned (documented): putting back an older copy of both the log and the chain's record, or editing
// with the key itself (a program running as you that can unseal it, as it could read your vault),
// isn't detected. The chain catches edits by anything that can only write the file.
#[test]
fn rolling_back_the_log_and_its_record_together_is_not_detected() {
    let dir = testing::setup();
    access::audit_in(&dir, "run", &["dev/a".into()], None, "you (cli)").unwrap();
    let log = fs::read(audit_path_in(&dir)).unwrap();
    let state = fs::read(crate::audit_chain::state_path_in(&dir)).unwrap();
    access::audit_in(&dir, "run", &["prod/db".into()], None, "access key").unwrap();
    fs::write(audit_path_in(&dir), log).unwrap();
    fs::write(crate::audit_chain::state_path_in(&dir), state).unwrap();
    assert!(crate::audit_chain::verify_in(&dir).ok, "documented limit");
}

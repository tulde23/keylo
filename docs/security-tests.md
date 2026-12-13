# Bad-actor tests

Tests that attack Keylo the way an agent, a program running as you, a hostile network or a crafted
file would, and check that the documented defense holds. Each test's name says the attack and the
expected defense, and a one-line comment above it says the same in words. A test that pins a
documented limit (something Keylo deliberately doesn't stop) says so.

They run with the ordinary tests, on Windows, macOS and Linux, with no network (only local
listeners) and no real vault: each test uses a throwaway folder and the in-memory test platform,
whose identity check answers without prompting (`testing::answer` makes it refuse or cancel).

```sh
cargo test --workspace bad_actor     # just these
cargo test --workspace               # everything
```

## What's covered

| Attack path | Where |
|---|---|
| Access keys and signed policy: scope edges, expired and forged keys, edited or rolled-back `config.json`, revocations undone, loosened folder rules in `categories.json`, edited secret rules | `crates/keylo-core/src/bad_actor/keys_and_policy.rs` |
| Approval gate: an agent riding your session, failed or canceled checks, denials, reveals, a forged session file, lock, sealed agents | `crates/keylo-core/src/bad_actor/gate.rs` |
| Command allowlists: shell operators, substitution, quoting, expanded values, paths and look-alike names, required arguments, options that run another program (abbreviated or bundled too), variables that name a program | `crates/keylo-core/src/bad_actor/commands.rs` |
| Windows: a planted copy ahead of the real program on PATH | `crates/keylo-cli/src/runner.rs` (`mod bad_actor`) |
| Output redaction: repeats, overlapping values, trimmed values, encoded forms (base64 in both alphabets, padded or not, wrapped, or inside a longer base64 text at every offset; hex; percent-encoding; JSON escapes), short values and other transformations (pinned as documented limits) | `crates/keylo-core/src/bad_actor/redaction.rs`, `redactor.rs` |
| Agent responses: approvals stretched to another command or address, values echoed back encoded, a value at the cut where output is shortened, headers, partial captures | `crates/keylo-cli/src/mcp.rs` (`mod bad_actor`) |
| Egress allowlists: userinfo, plain HTTP, other spellings of a host, wildcards, path traversal (encoded, `..;`, double-encoded), query and fragment, methods, ports, placeholders in the host, DNS pointing at this machine | `crates/keylo-core/src/bad_actor/egress.rs` |
| Untrusted input: a download hidden after a separator still taints the session | `crates/keylo-cli/src/taint.rs` |
| Audit log: names that try to forge a line or restyle the terminal, a log cut mid-line, entries changed, removed, reordered, inserted or cut off the end (the seal chain), pruning, a rollback of the log and its record together (pinned as a documented limit) | `crates/keylo-core/src/bad_actor/audit.rs`, `audit_chain.rs` |
| Lock and panic: every key revoked and staying revoked, nothing left to ride after lock | `crates/keylo-core/src/bad_actor/lock_and_panic.rs` |
| Browser autofill: public-suffix tenants, look-alike and disguised addresses, plain HTTP, non-web pages, form actions, passkey origins | `crates/keylo-core/src/sites.rs`, `browser.rs` (`mod bad_actor`) |
| Local connections: the browser extension's native host (framing, forged origins, malformed requests) and the desktop link (impostors, oversized or slow requests, socket permissions) | `crates/keylo-cli/src/browser_host.rs`, `crates/keylo-platform/src/desktop_link.rs` |
| The sandbox's egress proxy: another local program borrowing it without the run's token, the token forwarded to a server, curl sending it from the proxy address | `crates/keylo-cli/src/proxy.rs` (`mod bad_actor`) |
| Sync: tampered, swapped, replayed or rolled-back device files, a removed device writing again, forged mass deletions, looser rules arriving, hostile record keys | `crates/keylo-core/src/sync.rs` (`mod bad_actor`) |
| Shared activity: blocks reordered, removed, moved or replayed | `crates/keylo-core/src/sync/activity.rs` |
| Backups and imports: tampered or truncated backups, KDF settings, hostile names, `..` folders, titles that try to leave the chosen folder, links to files outside an imported folder, zip bombs and traversal in 1PUX, deep nesting, oversized fields, CSV structure and formula injection on export | `backup.rs`, `import.rs`, `pm_import.rs`, `onepux.rs`, `pm_export.rs` |

Escaping the OS sandbox (`keylo shell`) isn't covered here; it gets its own tests.

## Fuzzing

`fuzz/` holds [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for the parsers that
read untrusted bytes. It's its own workspace (its `Cargo.lock` isn't tracked), so it never changes
the desktop lockfile. The entry points are in `crates/keylo-core/src/fuzzing.rs`; a cheap random-input
version of each runs with the ordinary tests.

| Target | Input |
|---|---|
| `native_messaging` | The browser extension's length-prefixed messages to `keylo` |
| `desktop_link` | A line on the local channel to the Keylo app, then the forwarded browser request |
| `mcp_jsonrpc` | Lines to the MCP server |
| `import_csv`, `import_bitwarden_json`, `import_1pux`, `import_1pux_data`, `import_cxf` | Password-manager exports |
| `redactor` | Secrets and output: streamed redaction must equal whole-text redaction, with no value left |

It needs nightly Rust and Linux or macOS (on Windows, use WSL):

```sh
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run import_csv -- -max_total_time=60
```

## Adding one

Put it next to the code it attacks (`#[cfg(test)] mod bad_actor`), or in
`crates/keylo-core/src/bad_actor/` for the policy and agent paths. Name it for the defense
(`a_forged_session_file_does_not_unlock`), and start it with a comment: `// Attack: … Defense: …`.
If the attack works and the fix is small, fix it with the test. Report anything bigger privately
first; don't commit a test that shows an open hole.

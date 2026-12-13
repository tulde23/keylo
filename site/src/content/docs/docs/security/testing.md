---
title: Security testing
description: How Keylo is attacked in its own tests, what the latest results are, and how to run every test yourself.
---

Keylo's security claims are backed by tests that attack it. They're public, in the
[repository](https://github.com/tulde23/keylo), and you can run every one yourself. This page sums
up what they cover and what they found. Results are from December 2026.

| Kind | What it does | Latest result |
|---|---|---|
| [Attack tests](#attack-tests) | 181 tests that attack Keylo the way an agent, another program, a network or a crafted file would | All pass on Windows and Linux |
| [Sandbox escape tests](#sandbox-escape-tests) | A hostile program inside `keylo shell` tries 45 ways out (57 on Windows) | 0 escapes on Linux, macOS and Windows |
| [Fuzzing](#fuzzing) | Random and mutated input to 9 parsers that read untrusted bytes | About 21 million runs, 0 crashes |
| [Dependency and code checks](#dependency-and-code-checks) | Known vulnerabilities, licenses, committed secrets, practices | [Security checks](https://github.com/tulde23/keylo/actions/workflows/security.yml) page |

Tests show that the attacks someone thought of are stopped. They can't show that nothing else
works. What Keylo doesn't stop is listed in [Known limits](/docs/security/attack-vectors/#known-limits).

## Attack tests

Each attack test names the attack and the defense it expects, for example
`a_forged_session_file_does_not_unlock`. A comment above it says the same in words. A test that
checks a documented limit (something Keylo deliberately doesn't stop) says so, so the limit can't
grow without someone noticing.

They run with the ordinary tests on Windows, macOS and Linux. They use no network (only local
listeners) and no real vault: each test gets a throwaway folder and a test platform whose
identity check answers without a prompt.

| Area | Tests | What they try |
|---|---:|---|
| Access keys and signed policy | 20 | Keys used past their scope, expired or forged keys, an edited or rolled-back `config.json`, revocations undone, loosened folder rules |
| Approval gate | 9 | An agent riding your session, failed or canceled checks, a forged session file, use after lock |
| Command allowlists | 15 | Shell operators, substitution, quoting, look-alike program names, options that start another program, a planted copy ahead of the real program on `PATH` |
| Egress allowlists | 11 | Other spellings of a host, path traversal (encoded, `..;`, double-encoded), ports, methods, DNS that points at this computer |
| Output redaction | 11 | Repeated, overlapping and encoded values (base64, hex, URL encoding, JSON escapes) |
| Agent responses | 7 | An approval stretched to another command or address, a value echoed back encoded or cut in half |
| Activity log | 5 | Lines that try to forge an entry or restyle the terminal, entries changed, removed, reordered or cut off |
| Lock and panic button | 4 | Keys that stay revoked, nothing left to ride after lock |
| Browser autofill | 29 | Look-alike and disguised addresses, shared hosting domains, plain HTTP, form actions, passkey origins |
| Local connections | 13 | Forged and malformed messages to the browser extension's helper and to the desktop app's local channel |
| Sandbox network proxy | 4 | Another program borrowing the sandbox's proxy, the proxy's password leaking to a server |
| Sync and shared activity | 24 | Tampered, swapped, replayed or rolled-back device files, a removed device writing again, forged mass deletions, looser rules arriving by sync |
| Backups, imports and exports | 28 | Tampered or cut-off backups, hostile names, `..` folders, links out of an imported folder, zip bombs, spreadsheet formulas in a CSV export |
| Untrusted input | 1 | A download hidden after a shell separator |

When they were first written, these tests found 14 problems. All were fixed in the same change:
stricter checks on command options, web addresses and autofill addresses, revocations kept in the
signed policy, redaction of overlapping values, and a cleaner activity log.
[Pull request #237](https://github.com/tulde23/keylo/pull/237) lists them. Later work added tests
for sync trust (removed devices stay removed), backup settings and the encoded forms redaction now
catches.

Run them:

```sh
cargo test --workspace bad_actor     # just the attack tests
cargo test --workspace               # everything
```

The full list, file by file, is in
[`docs/security-tests.md`](https://github.com/tulde23/keylo/blob/main/docs/security-tests.md).

## Sandbox escape tests

`tests/adversarial/sandbox/` starts a hostile program inside [`keylo shell`](/docs/keylo-shell/),
with a throwaway home folder, a throwaway vault and a fake secret. It tries to read your other
logins, change agent settings and startup files, plant git hooks, shadow programs on `PATH`, reach
the network directly, and print the secret. On Windows it also tries the Startup folder, PowerShell
profiles, registry Run entries, junctions and the desktop app's local channel.

| System | Blocked | Undone after the run | Known limits | Escaped |
|---|---:|---:|---:|---:|
| Linux, bubblewrap | 35 | 5 | 3 | 0 |
| Linux, Landlock only | 31 | 7 | 5 | 0 |
| macOS, `sandbox-exec` | 38 | 0 | 3 | 0 |
| Windows, `--isolate-fs` (preview) | 47 | 2 | 3 | 0 |

The known limits are a secret the program changes itself before printing it. On Linux without
bubblewrap they also include UDP and DNS. [Command isolation](/docs/security/command-isolation/#escape-tests)
has every run, including runs as Claude Code, and what each test tries.

The [sandbox-escape](https://github.com/tulde23/keylo/actions/workflows/sandbox-escape.yml) workflow
runs the Linux and Windows suites on every pull request that changes the sandbox. The macOS suite
runs by hand on the project's Mac. To run one yourself:

```sh
tests/adversarial/sandbox/run-linux.sh     # or run-macos.sh, or run-windows.ps1 on Windows
```

## Fuzzing

`fuzz/` has [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) targets for every parser that
reads bytes Keylo doesn't control. A fuzzer feeds each one millions of random and mutated inputs,
looking for a crash, a hang or a wrong answer. Each target ran for 60 seconds:

| Target | Input | Runs |
|---|---|---:|
| `native_messaging` | Messages from the browser extension | 1.9 million |
| `desktop_link` | Requests on the desktop app's local channel | 3.7 million |
| `mcp_jsonrpc` | Requests to the MCP server | 2.6 million |
| `import_csv` | CSV exports | 668,000 |
| `import_bitwarden_json` | Bitwarden exports | 666,000 |
| `import_1pux`, `import_1pux_data` | 1Password exports | 5.9 million |
| `import_cxf` | Credential Exchange files | 5.5 million |
| `redactor` | Secrets and output: streamed redaction must match whole-text redaction, with no secret left | 93,000 |

None crashed. A quick random-input version of each also runs with the ordinary tests. Fuzzing
needs nightly Rust on Linux or macOS (on Windows, use WSL):

```sh
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run import_csv -- -max_total_time=60
```

## Dependency and code checks

[cargo-deny](https://github.com/EmbarkStudios/cargo-deny) and
[OSV-Scanner](https://google.github.io/osv-scanner/) check every library against known
vulnerabilities, [gitleaks](https://github.com/gitleaks/gitleaks) scans the history for committed
keys, [zizmor](https://docs.zizmor.sh) checks the release workflows, [CodeQL](https://codeql.github.com)
scans the code, and [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/tulde23/keylo) rates the
project's practices. See [How the code is checked](/docs/security/#how-the-code-is-checked).

## Found a problem?

Please report it privately first. See [Reporting a problem](/docs/security/#reporting-a-problem).

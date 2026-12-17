# Keylo architecture

For contributors. How Keylo is put together and why. User docs are at
[keylo.dev/docs](https://keylo.dev/docs/); the security model, in more depth, is at
[keylo.dev/docs/security](https://keylo.dev/docs/security/). Older design notes are in git history
(`docs/design/`, removed in the site move).

## Layout

| Path | What's there |
|---|---|
| `crates/keylo-core` | Everything OS-neutral: the store, secret types, references (`name:field@env`), access keys, the identity gate, the audit log, redaction, search, import/export, backups, sync, linked vaults (`links/`), MFA providers, signed policy, the sandbox's policy side, posture (the security score) and its help topics (`src/help/*.md`) |
| `crates/keylo-platform` | The OS layer behind `keylo_core::platform`: the SQLite vault (`sqlite_vault.rs`) and its key protection per OS (DPAPI, the macOS Keychain, Secret Service), the passphrase vault file (`file_vault.rs`), Windows Hello keys (`hello_key.rs`), macOS (`macos/`), Linux (`linux/`), and the phone's hardware-key vault (`mobile.rs`) |
| `crates/keylo-cli` | `keylo` and the MCP server (`mcp.rs`), the shell sandbox's launcher and egress proxy (`proxy.rs`), sync, policy, headless and MFA commands. `help.rs` is the usage text (it also generates the site's CLI reference) |
| `crates/keylo-ffi` | The phone app's Rust API over UniFFI |
| `app/` | The desktop app, `keylow`: Tauri 2, Rust commands in `app/src-tauri`, React + TypeScript in `app/src` |
| `mobile/` | The phone app (Expo / React Native). `keylo-rn/` is the generated UniFFI binding; `modules/keylo-keys` (hardware keys, clipboard) and `modules/keylo-sync` (Google Drive, Files) are native modules |
| `browser/` | The browser extension (Manifest V3, plain JavaScript) and `package.sh`, which zips it per browser. It talks to `keylo` (native messaging, `crates/keylo-cli/src/browser_host.rs`), which forwards to the app (`app/src-tauri/src/browser.rs`) over the desktop link; registration, links and matching are in `keylo_core::browser` and `keylo_core::sites` |
| `packaging/` | Install scripts, `keylo-mac` (the Swift helper for Touch ID, the pasteboard, alerts and Secure Enclave signing), the polkit policy, package-manager manifests |
| `site/` | keylo.dev: Astro + Starlight. Marketing pages in `src/pages`, docs in `src/content/docs` |
| `tests/` | Integration scripts, with fake `op`, `aws` and `claude` |

Every process (app, CLI, MCP server, phone) goes through the same `keylo-core` store and gate, so a
rule enforced in core holds on every surface.

## The vault and its keys

**Store.** `SecretStore` (core) sits on a `CredentialStore` (platform). On Windows, macOS, Linux with
a keyring, Android and iOS it's the SQLite vault, `keylo.db`:

- One row per secret, keyed by its full path (`folder/sub/leaf`). The **path is the identity**;
  renaming is a move.
- The value (all secret fields, serialized together) is AES-256-GCM sealed, bound to its row, under
  an HKDF-SHA256 sub-key of a random 256-bit **vault key**. Values over the row limit go to sealed
  files in `blobs/`.
- Details (type, username, non-secret fields, notes, icon) are stored readable, so listing and search
  never decrypt. Each row carries an HMAC over details and ciphertext, and the vault keeps an HMAC
  over the row set; a mismatch is refused on read and write.

**Who wraps the vault key:**

| Platform | Wrap | Unwrap needs |
|---|---|---|
| Windows | DPAPI (current user) | the user's session |
| macOS | AES-256-GCM under a master key in the login Keychain (`Keylo.Internal`, on Keylo's ACL) | the Keychain (asks for other programs) |
| Linux desktop | Secret Service item | an unlocked keyring |
| Linux headless, macOS over SSH | `vault.json`: AES-256-GCM, key from the passphrase via PBKDF2-HMAC-SHA256, 600,000 iterations; cached in the kernel keyring | the passphrase |
| Android | Android Keystore AES-GCM key (StrongBox where present), auth-bound (strong biometric or device credential, 15 s validity) | presence |
| iOS | Secure Enclave P-256 (ECIES), `.userPresence`, `WhenPasscodeSetThisDeviceOnly`; Keychain AES fallback without an SE | presence |

`store.txt` remembers which store a machine uses, so secrets never split between two.

**Master passphrase** (Windows, macOS): the vault key is additionally wrapped by an Argon2id key from
the passphrase. With it on, **Windows Hello / Touch ID unlock** adds a third wrap under a hardware key
(Windows: `KeyCredentialManager`, an RSA signature over a fixed challenge, TPM-bound; macOS: a Secure
Enclave ECDH key). The passphrase stays the recovery path. Don't use WebAuthn PRF for this: the local
authenticator isn't offered to unpackaged apps.

**The gate** (`gate.rs`) decides when to ask: `session` (default 15 min, in `session.bin`), `always`,
`never`. Reveal (`get`, `otp`) and every mutation use `confirm`, which always asks (except `never`)
and, with signed policy on, signs. A **sealed** gate (inside `keylo shell`, or a process authorized by
a sandboxed key) never prompts and denies everything outside the key.

**Audit log** (`audit.log`, JSON lines): every use (who, key, secrets with environments, how it was
allowed, process ancestry) and every change (`changes.rs`: names only, never values; bulk operations
are one entry). Per device, never synced, pruned to `audit-days`.

## Sync

One person's devices, no server, through a folder something else syncs.

```
<folder>/keylo-sync.json            vault id + an HMAC check value for the key
<folder>/devices/<device>.keylo-sync one file per device, written only by that device
```

- **Key:** a random 256-bit sync key. The join/linking code is that key in base32 (52 characters);
  the QR code is `keylo://sync/join?code=…`. Each device stores it in `sync.key`, protected like the
  vault key.
- **Device file:** gzipped JSON, AES-256-GCM under the sync key, with the device id as associated
  data, so files can't be swapped. A torn or tampered file fails to decrypt and is skipped until the
  next pass. One writer per file means sync services never make "conflicted copies".
- **Records:** secrets (value and details, including their egress/command rules), custom types,
  folder styles, descriptions and rules, uploaded icons, plus tombstones. Not synced: access keys and
  grants, the audit log, settings, pins, recents, the session.
- **Merge:** per record, newest wins by a hybrid logical clock (wall-clock milliseconds, bumped past
  any version already seen), so a skewed clock doesn't win unfairly. A concurrent loser is kept as `NAME (conflict DEVICE DATE)`; the app's
  Resolve dialog lets the user pick or keep both. Tombstones are kept indefinitely.
- **Moves:** records are keyed by path, so a move is delete + add. Moves made through `relocate` are
  journaled (`sync-moves.json`) and the deletion carries `moved_to`, so other devices make their pins,
  grants and rules follow, and the mass-deletion guard ignores it.
- **Mass-deletion guard:** a sync that would delete more than half the records (and more than five)
  is held. The user chooses "Review and delete everywhere" (`--delete-missing`, which first writes a
  backup to `sync-backups/`, password = the linking code) or "Restore them" (`--restore-missing`).
- **Policy on arrival:** synced rules take effect only if this device already signed them; otherwise
  they're stored unsigned and the secret fails closed until reviewed here.
- **Cadence:** desktop every 30 s while unlocked, plus a file watcher; phone on unlock/foreground and a
  30 s re-list while on screen. Never while locked (a sync reads every value).
- **Phone transport:** Android talks to the Drive REST API v3 directly (Google Identity
  AuthorizationClient, full `drive` scope, because `drive.file` can't see files the desktop created);
  iOS uses a security-scoped bookmark from the Files picker and `NSFileCoordinator`.

## Signed policy

Values are sealed; policy is plain data any same-user process could rewrite. So policy is signed with
a key that needs the user present (`policy.rs`).

- **Signed documents:** `config.json` (keys, scopes, gate mode, providers), `categories.json` (folder
  rules only), `sandboxes.json`, `secret-policy.json` (per-secret egress, commands, environment
  flags). Detached `<file>.sig` over exact bytes with a per-file domain tag; last good copy in
  `<file>.good`. Unsigned by design: `revocations.json` (subtract-only, folded in at the next signed
  write) and `state.json` (housekeeping).
- **Presence keys:** Windows Hello `KeyCredentialManager` key (RSA, TPM, separate from the unlock
  key); macOS Secure Enclave P-256 with `.userPresence` (signed via `keylo-mac`). Each approval
  certifies an ephemeral Ed25519 key valid for 120 s, which signs the writes made under that
  approval. Verification reads the public key from the platform, never from a file.
- **Basic** (Linux, macOS file vault, no presence key): an HMAC under an OS-protected key. Stops
  scripts and hand edits, not malware targeting Keylo. Once a presence key exists, Basic signatures no
  longer count.
- **Load:** verify; on failure use `.good`; with none, the most restrictive default (no keys honored,
  deny-all folder rules, full sandbox protections). Audit it, show a banner / CLI warning, and offer
  review → accept (sign) or discard (restore `.good`).

## The agent broker

The MCP server (`keylo mcp`, stdio) and `keylo run` are the broker: **brokered execution** with
**privilege separation**. The agent holds no credentials; Keylo performs the privileged action and
asks the user out of band. Invariants:

1. **No read primitive.** No tool returns a value; `search_secrets` returns field schemas.
2. **Use, then redact.** `run_with_secrets` spawns a child with values in env vars or private temp
   files (wiped and deleted after); `call_with_secrets` makes the HTTP request itself (ureq + rustls,
   X25519MLKEM768 preferred). Output and responses pass through the redactor (`[keylo:name]`), which
   remembers values from earlier calls. Env buffers are zeroized.
3. **Scoped delegation.** Access keys (`kyl_…`, stored as SHA-256) cover folders/secrets or all, with
   optional expiry. Out-of-scope use opens an approval (Deny / Allow once / Always allow); "always
   ask" environments ignore the key. Children don't get `KEYLO_ACCESS_KEY`.
4. **Changes per key.** `AccessKey.changes` (`allow` | `ask` | `block`) gates `call_with_secrets`
   with any method but GET/HEAD. `ask` sends an `ApprovalRequest { change: true }` with the request as
   written (placeholders, not values); the answer covers that request only (no session cache, no
   grant). `block` refuses. Egress is checked first. Sealed contexts can't ask, so `ask` refuses there.
5. **Everything audited.**
6. **Launched apps are the one read path.** `keylo launch` (after a fresh presence check, and never
   with a key in its environment) mints an `AccessKey { app: Some(AppLaunch { id, pid }) }` for one
   run of a `config.apps` entry, whose program is pinned by path and SHA-256. Only such a key passes
   `allows(Get)`, for what it covers, and each read is also checked against the secret's command
   allowlist with the app's program as argv. The key is revoked when the program exits; stale ones
   (launcher pid gone) are revoked on the next launch, and all expire within 30 days. A run started
   from the Keylo app lives in its memory (`desktop_run`); on quit it's kept as a hash in
   `desktop-runs.bin` (data-protected, grants nothing) and, after a restart, comes back only for
   the same launcher (pid + start time) and after a fresh check in the app. Without a live run, an
   app's approved read is remembered for `appReadMinutes` (`app_reads`), bound to the run token's
   hash, the app id and its fingerprint, signed like the change window and capped by the session.
   A program with no run at all asks for each use. With `programReadMinutes` on (`program_reads`, off
   by default, at most 15), an approval is remembered for that process (pid, start time, path, file
   hash) and those secrets, signed and capped the same way. It trusts the OS's parent process, so a
   same-user program can fake it: keep it opt-in, and never extend it to agents, shells or codes.

**Not covered: prompt injection.** A fooled agent within its key and allowlists is a confused deputy:
Keylo can't tell intent. It bounds the blast radius (no value exfiltration to the agent, destination
gates, change approvals, audit); isolating untrusted input from tool use (dual-LLM designs) is the
agent's job.

**Destination gates**, both checked before the value is read: the **egress allowlist** (host, path
prefix, methods; placeholders in the host fail closed) for `call_with_secrets`, and the **command
allowlist** for the run path. A command-limited secret runs only as a single invocation, parsed by
Keylo and exec'd directly (never via a shell), program must be a bare PATH name, Windows batch files
get extra quoting rules. Both can be set on a folder as a floor its secrets inherit.

## The sandbox

`keylo shell` runs a command as a lesser principal:

- **Phase 1 – key and seal.** Mints an ephemeral key (presence-gated, auto-revoked, short expiry),
  marked `sandboxed`; any process authorized by it is sealed regardless of `KEYLO_NO_AMBIENT`. For
  Claude Code it writes an ephemeral MCP config and passes `--strict-mcp-config`. The **sandbox key
  lock** (`sandbox_lock.rs`, `<data>/sandbox-locks/`) stops other agents' standing keys working
  inside: under a kernel sandbox a masked probe file proves you're inside; otherwise process ancestry.
- **Phase 2 – environment.** Credential-looking variables are scrubbed (`sandbox.rs`), Keylo's own and
  the agent's model auth kept.
- **Phase 3 – files.** Credential-store env vars point at an empty dir; then a kernel sandbox hides
  credential dirs and makes policy files, shell rc files and git hooks read-only: bubblewrap on Linux
  (Landlock fallback, `sandbox_landlock.rs`), `sandbox-exec` on macOS. Not on Windows yet: AppContainer is
  deny-by-default (it breaks general agents and can't reach a loopback proxy without an admin
  exemption), and a restricted token can't name paths.
- **Phase 4 – network.** An egress proxy (`proxy.rs`) allows only the secrets' egress hosts,
  `--allow-host` and the agent's API; kernel-enforced on Linux (`--unshare-net` with a bound-in proxy
  socket) and macOS (`sandbox-exec` denies all but the proxy port), cooperative on Windows.

All on by default; turning one off is loud and audited.

## The phone

- `keylo-ffi` exposes a `Vault` object over UniFFI; `mobile/keylo-rn` is generated from it with
  uniffi-bindgen-react-native and built per ABI by `mobile/scripts/build-rust.mjs` (release builds are
  optimized).
- `keylo-platform::mobile` implements the platform with a `HardwareKeys` trait the app supplies
  (Android Keystore / Secure Enclave / Keychain, in `modules/keylo-keys`). The vault records which kind
  wrapped it and refuses others. A second random key seals files; both are in memory only while
  unlocked.
- There's no prompt from Rust: the app authenticates, then unlocks. The phone's verifier reports it
  can't prompt, so desktop-only flows fail closed. No clipboard in Rust: the app copies with expiry
  (Android `IS_SENSITIVE`, iOS `.localOnly` + expiration).
- Values leave Rust only through `field_value` (explicit reveal/copy) or `totp`.
- Sync on the phone reuses core's sync engine; the native `keylo-sync` module moves the bytes
  (Drive REST on Android, Files on iOS). No update check, no diagnostics log, no network beyond sync.

## Releases

`.github/workflows/release.yml` builds and publishes on every merge to `main` that touches shipped
code (see its `paths`; `crates/keylo-ffi/**`, the site and docs are excluded). Updates are signed
with minisign (`TAURI_SIGNING_PRIVATE_KEY`) and listed in `latest.json`; the app verifies against the
public key in `tauri.conf.json`. Details are in CONTRIBUTING.md.

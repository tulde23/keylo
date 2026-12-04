# Design: presence-signed policy

**Status:** proposed. **Goal:** a change to Keylo's policy that wasn't made through Keylo, with you
present, has no effect.

## The gap

Keylo's secret *values* are in the encrypted vault, but its *policy* is plain data that any program
running as you can rewrite:

| Where | Policy in it | Today |
|---|---|---|
| `config.json` | access keys (hashes), their scopes, `hello` mode, session length, providers | plain JSON |
| `categories.json` | folder egress and command allowlists (a floor for every secret below) | plain JSON, synced between devices |
| `sandboxes.json` | sandbox profiles, including any protection turned off | plain JSON |
| each secret's attributes in the store | its egress allowlist, command allowlist, "always ask" environments | Windows Credential Manager / keychain / file-vault attributes |

Changing any of these through Keylo needs a fresh presence check. Changing them *directly* needs only
your user account: malware, a script, or an agent outside a sandbox could add its own access key
(it only has to write the hash of a token it made up), widen a folder's egress, or turn off a
profile's isolation. Inside a kernel sandbox these files are read-only, but on Windows nothing
stops it, and `sandboxed-shell.md` lists direct file tampering as the remaining escape.

## Why a signature, and why one that needs you present

Encrypting the files would hide names (not the risk) and wouldn't stop edits by anything that can
decrypt them. A MAC with a key Keylo can use silently doesn't help either: on Windows Keylo's at-rest
key is protected by DPAPI, which any process running as you can also unwrap, so malware aimed at
Keylo could forge the MAC.

What a same-user attacker **can't** do is make your platform's presence-gated key sign something:

| Platform | Signing key | Needs | Verify with |
|---|---|---|---|
| Windows | Windows Hello credential (KeyCredentialManager, TPM-backed; already used for unlock) | PIN / fingerprint / face per signature | its public key, read from KeyCredentialManager (no prompt) |
| macOS | Secure Enclave P-256 key with `.userPresence` access control | Touch ID / password per signature | its public key (no prompt) |
| Linux (desktop) | Ed25519 key derived from your passphrase (separate salt, never cached) | your passphrase | stored public key, pinned (below) |
| Headless / CI | same, from `KEYLO_PASSPHRASE` | the passphrase in the environment | same |

The public key used to verify is read from the platform key store, not from a file, so an attacker
can't swap in their own. Creating a new Hello / Secure Enclave key needs your gesture. On Linux the
public key is pinned inside the vault (encrypted under the vault key), so replacing it means unlocking
the vault, which also needs the passphrase.

## What gets signed

**Policy documents** (`config.json`, `categories.json`, `sandboxes.json`) each get a detached
signature, `<file>.sig`: `{ "alg", "keyId", "signedAt", "sig" }` over the file's exact bytes, with a
domain tag so a signature for one file can't be replayed on another. Housekeeping that changes without
you (`pathsMigrated`, provider caches) moves out of `config.json` into an unsigned `state.json`, so a
background write never needs a prompt.

**Per-secret policy** (egress, commands, environment "always ask") gets one signature attribute per
secret over `(full path, egress, commands, environment flags, version)`. The value itself isn't
covered: it's already protected by the vault, and changing it doesn't widen what an agent may do.

## Writes: the presence prompt becomes the signature

Every policy change already asks for Hello / Touch ID / the passphrase (`Context::mutate`, the app's
`fresh_presence`). The signing call replaces that prompt, so in normal use **nothing asks twice and
nothing new is asked**. One difference on Windows: the signing prompt is Hello's own "Making sure it's
you" dialog, whose text can't be set (the consent prompt it replaces can). Keylo therefore shows what
you're approving ("allow `api.github.com` for folder `dev`") in its own window or terminal line,
right before the Hello dialog. macOS's Touch ID prompt takes Keylo's text as today.
The write is: prepare the new bytes, sign them (the prompt), write file + `.sig` atomically.

Two kinds of write happen without you, and both are designed to be safe unsigned:

- **Revoking.** `keylo shell` revokes its ephemeral key when it exits, and a revoked or expired key is
  dropped on cleanup. These go to `revocations.json`, which is unsigned and can only *subtract*: Keylo
  applies it on load (any key id listed is dead) and folds it into `config.json` at the next signed
  write. The worst an attacker can do with it is revoke your keys: a denial of service, which is audited.
- **Minting a sandbox key.** That's preceded by a presence check today; it becomes a signed write.

## Reads: tampered policy is ignored, and you're told

On every load Keylo verifies the signature. If it's missing or invalid, Keylo falls back to the last
good copy (`<file>.good`, written beside each signed write and itself signed). If there's no good
copy either, Keylo **fails closed**: no access keys are honored, folder allowlists are treated as
empty (deny), every profile is fully protected, and every use needs presence.

In each case Keylo:

- records `policy tampered: <file>` in the audit log,
- shows a banner in the app and a red line in the CLI,
- offers **Review changes**: a diff of the on-disk file against the last good copy. **Accept** (one
  presence gesture) signs the on-disk version; **Discard** restores the good copy.

The same flow covers legitimate cases where the signature can't verify: a reset Windows Hello PIN, a
new Mac, or restoring a backup. You review and re-approve once with the new key.

## Sync

`categories.json` syncs between devices, but each device signs with its own key. A synced copy that
arrives with another device's signature is **pending**: Keylo keeps using its own signed copy and
shows "Folder policy changed on *MacBook*: review". Accepting (one gesture) signs it locally. A later
version can add device enrollment (trusting another device's public key, approved on both), so
changes apply without review.

## Without a presence-capable key

If Windows Hello isn't set up (or `hello` is `never`), there's no key that needs you. Keylo then signs
with a DPAPI-protected key and says so: posture shows **"Policy protection: basic (set up Windows Hello
to stop edits by malware running as you)"**. That still stops scripts, agents and hand edits that
don't target Keylo.

## Migration

On first run with this version, Keylo shows the current policy once ("Keylo will now protect these
settings…") and signs it with one gesture. Until then, it behaves as today and posture shows the
policy as unprotected.

## Rollout (separate PRs)

1. **Core:** the `PolicySigner` trait (`sign(bytes, prompt) / verify(bytes, sig) / key_id`), the
   envelope format, `.sig` / `.good` files, `state.json` and `revocations.json`, and fail-closed
   loading, with the platform signers behind it (Windows Hello, Secure Enclave, passphrase, DPAPI
   basic). Every write to the three files goes through it.
2. **Per-secret policy:** the signature attribute, verified wherever egress, commands or environments
   are enforced.
3. **App:** tamper banner, **Review changes** diff, posture row, first-run migration prompt.
4. **Sync:** pending-review flow for synced folder policy.

## Not covered

- An attacker who can get you to approve a prompt. The prompt names the change; read it.
- Malware that injects into the running Keylo app while you're using it. Signing narrows this to
  "while a prompt is up", but no file format fixes a compromised process.
- Deleting files or the Hello credential: that's a denial of service (fail closed), not a widening.

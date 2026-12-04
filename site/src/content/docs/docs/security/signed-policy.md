---
title: Signed policy
description: Why a change to Keylo's rules that wasn't made through Keylo, with you present, has no effect.
---

Secret **values** are in the encrypted vault, but Keylo's **policy** (access keys, folder and secret
rules, sandbox setups) is data that any program running as you could rewrite. Malware or a script
could add its own access key (it only has to write the hash of a token it made up), widen a folder's
egress, or turn off a sandbox protection.

Keylo signs its policy with a key that needs **you**, so an edit made behind its back has no effect.

## What's signed

| File | Holds |
|---|---|
| `config.json` | access keys (hashes) and their scopes, the identity-check mode, session length, providers |
| `categories.json` | folders' egress and command rules (restyling a folder needs no approval) |
| `sandboxes.json` | saved sandbox setups, including any protection turned off |
| `secret-policy.json` | each secret's egress rules, command rules and environment flags |

Each gets a detached signature in `<file>.sig`, over the file's exact bytes with a domain tag (so a
signature for one file can't be replayed on another), and a last approved copy in `<file>.good`.
Two files are unsigned by design: `revocations.json`, which can only **remove** access (the worst an
attacker can do with it is revoke your keys, which is audited), and `state.json`, for housekeeping
that changes without you.

## The signing key

| System | Key | Needs |
|---|---|---|
| Windows | a TPM-backed Windows Hello key (`KeyCredentialManager`), RSA, separate from the unlock key | your PIN, fingerprint or face |
| macOS | a Secure Enclave P-256 key with user presence | Touch ID or your password |
| Linux, macOS file vault | an HMAC key protected by the system ("basic") | nothing extra |

The public key used to verify comes from the platform's key store, not a file, so an attacker can't
swap in their own. Each approval certifies a short-lived Ed25519 key (120 seconds), which signs the
change; the presence prompt you already see for a policy change **is** the signature, so nothing
asks twice.

**Basic** protection stops scripts, agents and hand edits that don't target Keylo, but not malware
aimed at Keylo, which could use the same system-protected key. The security score shows which level
you have.

## When a file was changed outside Keylo

On every load Keylo verifies the signature. If it's missing or wrong, Keylo uses the last approved
copy. If there's none, it uses its **most restrictive default**: no access keys honored, folder rules
treated as deny-all, every sandbox protection on. Then:

- the change is recorded in the activity log;
- the app shows a banner ("Keylo's settings were changed outside Keylo") with **Review**, and the
  command line prints a warning;
- **Review** shows what changed. **Accept** (one approval) signs it; **Discard** goes back to the last
  approved version.

```bash
keylo policy                    # what protects Keylo's settings, and any outside changes
keylo policy review config      # see a change
keylo policy accept config      # approve it
keylo policy discard config     # drop it
keylo policy protect            # turn signing on
```

The same flow covers honest cases where a signature can't verify: a reset Windows Hello PIN, a new
Mac, or a restored backup.

## Sync

Folder rules and secret rules sync between devices, but each device signs with its own key. A rule
that arrives from another device stays unsigned on this one, so the affected secret **fails closed**
(agents can't use it) until you review and accept it here. A policy change made on another device
never takes effect here without you.

## Turning it on

Signing turns on with the first signed change, with `keylo policy protect`, or with **Protect** on the
app's banner. Until then, the score shows your policy as unprotected.

## Not covered

- Getting you to approve a prompt. The prompt names the change: read it.
- Malware injected into the running Keylo app while you use it.
- Deleting files or the Hello credential: that's a denial of service (Keylo fails closed), not a
  widening.

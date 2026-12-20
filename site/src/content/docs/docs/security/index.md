---
title: Security overview
description: How Keylo protects your secrets, in layers, and what it can't protect against.
---

Keylo's protection comes from a few independent layers. No single layer is "the" protection. The
Security page in the app (and `keylo audit`) scores how each is set on your machine.

| Layer | What it stops | Details |
|---|---|---|
| **Encryption at rest** | A stolen or copied disk, other users on the computer, the sync service | [Encryption at rest](/docs/security/encryption/) |
| **The identity check** | Someone at your unlocked computer, a background program quietly reading values | [Unlocking and approvals](/docs/security/unlocking/) |
| **Use-only agent access** | Values reaching an AI agent's context, agents using secrets they shouldn't | [Agent access](/docs/security/agent-access/) |
| **Site and command rules** | A used secret being sent to the wrong site or program | [Site and command rules](/docs/egress-and-command-rules/) |
| **Signed policy** | Rules and keys changed behind Keylo's back | [Signed policy](/docs/security/signed-policy/) |
| **The sandbox** | An agent reading your other credentials, or reaching the network freely | [Command isolation](/docs/security/command-isolation/#the-sandbox) |
| **The activity log** | Uses and changes going unnoticed | [The activity log](/docs/concepts/#the-activity-log) |

<figure class="diagram" data-diagram="layers">
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 820 410" role="img" aria-label="Nested layers around your secret values: encryption at rest, the identity check, use-only access keys, egress and command rules, and the sandbox. Signed policy protects the keys and rules, and the activity log records every use and change.">
<defs><marker id="layers-a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#C4B5FD"/></marker><marker id="layers-r" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#F87171"/></marker><marker id="layers-m" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#8C869B"/></marker></defs>
<rect x="20" y="20" width="540" height="370" rx="16" fill="#16141E" stroke="#3B2A63"/>
<text x="34" y="44" font-size="12.5" fill="#C4B5FD" text-anchor="start" font-weight="600">The sandbox: what an agent can reach</text>
<rect x="48" y="62" width="484" height="300" rx="16" fill="#19162A" stroke="#3B2A63"/>
<text x="62" y="86" font-size="12.5" fill="#C4B5FD" text-anchor="start" font-weight="600">Egress and command rules: where a used secret may go</text>
<rect x="76" y="104" width="428" height="230" rx="16" fill="#1C1830" stroke="#3B2A63"/>
<text x="90" y="128" font-size="12.5" fill="#C4B5FD" text-anchor="start" font-weight="600">Use-only access keys: which secrets, never the value</text>
<rect x="104" y="146" width="372" height="160" rx="16" fill="#201A37" stroke="#3B2A63"/>
<text x="118" y="170" font-size="12.5" fill="#C4B5FD" text-anchor="start" font-weight="600">The identity check: you, in person</text>
<rect x="132" y="188" width="316" height="90" rx="16" fill="#241B3E" stroke="#3B2A63"/>
<text x="146" y="212" font-size="12.5" fill="#C4B5FD" text-anchor="start" font-weight="600">Encryption at rest</text>
<rect x="160" y="222" width="260" height="42" rx="10" fill="#241B3A" stroke="#6D28D9" stroke-width="1.5"/>
<text x="290" y="248" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Your secret values</text>
<rect x="590" y="40" width="210" height="150" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="695" y="85" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Signed policy</text>
<text x="695" y="103" font-size="12" fill="#B8B2C8" text-anchor="middle">Keys and rules are signed</text>
<text x="695" y="120" font-size="12" fill="#B8B2C8" text-anchor="middle">with your presence, so an</text>
<text x="695" y="138" font-size="12" fill="#B8B2C8" text-anchor="middle">edit made behind Keylo&#x27;s</text>
<text x="695" y="155" font-size="12" fill="#B8B2C8" text-anchor="middle">back has no effect.</text>
<rect x="590" y="216" width="210" height="150" rx="10" fill="#1A1527" stroke="#3B2A63" stroke-width="1"/>
<text x="695" y="261" font-size="13.5" fill="#F4F2FA" text-anchor="middle" font-weight="600">Activity log</text>
<text x="695" y="279" font-size="12" fill="#B8B2C8" text-anchor="middle">Every use and change,</text>
<text x="695" y="296" font-size="12" fill="#B8B2C8" text-anchor="middle">by you, the command line</text>
<text x="695" y="314" font-size="12" fill="#B8B2C8" text-anchor="middle">or an agent key, allowed</text>
<text x="695" y="331" font-size="12" fill="#B8B2C8" text-anchor="middle">or denied.</text>
<path d="M588,115 L536,115" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#layers-m)"/>
<path d="M588,291 L564,291" fill="none" stroke="#8C869B" stroke-width="1.6" marker-end="url(#layers-m)"/>
</svg>
<figcaption>Each boundary holds even if one outside it fails. Signed policy keeps the rules themselves from being quietly loosened.</figcaption>
</figure>

For every attacker, one at a time (a stolen device, a misbehaving agent, a phishing site, your
cloud account, a lost paired device and more), what stops them and what's left, see the
[Threat model](/docs/security/attack-vectors/). It also lists Keylo's known limits in one place.

## What Keylo protects against

- **Values reaching an agent.** No MCP tool returns a value. Access keys are use-only: the value goes
  to the command (as an environment variable or a temp file) or the web request, not to the agent.
  Values that show up in output or a response are replaced with `[keylo:name]`. This matches exact
  values and the encodings Keylo writes, so a program that changes a value can get it past (see
  [known limits](/docs/security/attack-vectors/#known-limits)).
- **Agents using secrets they shouldn't.** Access keys cover chosen secrets; anything else needs your
  approval. "Always ask" environments need it every time.
- **Secrets going to the wrong place.** Egress and command rules are checked before the value is read.
- **Secrets in plain-text files** being read, committed, synced or shared.
- **Values in shell history or the process list.** Values are never taken as arguments.
- **Other users on the computer, and a stolen disk or backup.** Values are encrypted under a key your
  operating system protects for your account.
- **The sync folder and the service that stores it.** Synced data is encrypted with a key that
  service never sees.
- **Clipboard leaks.** Copied values skip clipboard history and cloud clipboards, and clear themselves.

## What it doesn't protect against

- **A command you approve.** It gets the real value and can do anything with it. Redaction catches
  accidents, not a program trying to leak.
- **Malware running as you while Keylo is unlocked.** It shares your identity. Keylo narrows what it
  can do (see [Threat model](/docs/security/attack-vectors/)), and a master passphrase keeps the
  vault closed while locked, but no app can fully defend against your own account.
- **The other vault's security** for linked secrets. Keylo is only as strong as your setup there (1Password, AWS and so on).
- **A synced device you approved and no longer control.** It can read and change your synced
  secrets until you [remove it](/docs/sync/#removing-a-device), and it keeps what it already had.
  Looser rules it sends still wait for your review.

## What Keylo connects to

Keylo has no server and no account. It goes online only to check for updates (from GitHub), to
download an icon you ask for (from an address you paste, or a website's own icon), to look for [leaked passwords](/docs/desktop-app/#leaked-passwords) if you turn that on, for sync on Android (Google Drive), through the `op` and
`aws` tools for linked vaults, and for the requests you or your agents ask it to make. See
[Privacy](/privacy/).

## How the code is checked

These checks run in public on GitHub, on every pull request, every change to `main` and once a
week, so a newly published advisory shows up even when nothing here changes. Each results page shows
when it last ran.

- **Dependencies:** [cargo-deny](https://github.com/EmbarkStudios/cargo-deny) checks every Rust
  library against the [RustSec](https://rustsec.org) advisory database, and only allows known open
  source licenses and libraries from crates.io.
  [OSV-Scanner](https://google.github.io/osv-scanner/) checks the Rust and JavaScript libraries of
  the desktop and phone apps against [OSV](https://osv.dev).
- **Secrets:** [gitleaks](https://github.com/gitleaks/gitleaks) scans the whole git history for
  committed keys and passwords.
- **Build workflows:** [zizmor](https://docs.zizmor.sh) checks the GitHub workflows that build and
  sign releases for script injection, leaked tokens and risky settings.
- **Code:** [CodeQL](https://codeql.github.com) scans the Rust, TypeScript and other code for common
  security bugs.
- **Website:** keylo.dev sends strict security headers, including a Content Security Policy that
  only runs the site's own scripts. Check its grade on
  [Mozilla Observatory](https://developer.mozilla.org/en-US/observatory/analyze?host=keylo.dev).
- **Practices:** [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/tulde23/keylo)
  rates the project's security practices and publishes the score.

A known issue that can't be fixed yet, usually one waiting on an upstream library, is listed with the
reason it doesn't affect Keylo, in
[`deny.toml`](https://github.com/tulde23/keylo/blob/main/deny.toml) and
[`osv-scanner.toml`](https://github.com/tulde23/keylo/blob/main/osv-scanner.toml). The results are
on the [security checks](https://github.com/tulde23/keylo/actions/workflows/security.yml) page.

Keylo is also attacked in its own tests: 181 attack tests, sandbox escape tests on every system, and
fuzzing of every parser that reads untrusted input. [Security testing](/docs/security/testing/) has
what they cover, the latest results, and how to run them yourself.

## How releases are built

Releases are built and published by a public GitHub workflow, from a commit on `main`:

- **Pinned tools.** Every GitHub Action the workflows use is pinned to an exact commit.
- **Locked dependencies.** Builds use exactly the library versions in the committed lockfiles, and
  JavaScript packages install without running their install scripts.
- **Provenance and SBOMs.** Every release file gets a signed build provenance attestation, and each
  release lists its dependencies as CycloneDX SBOMs.
- **Signing.** The macOS app is signed and notarized, and updates are signed with Keylo's update key.
  The Windows installer isn't code-signed yet.

To check a file you downloaded, see [Verify a download](/docs/install/#verify-a-download).

## Reporting a problem

Please report security problems privately. See
[SECURITY.md](https://github.com/tulde23/keylo/blob/main/SECURITY.md).

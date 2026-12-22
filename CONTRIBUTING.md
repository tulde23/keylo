# Contributing to Keylo

Thanks for helping. Bug reports, fixes, docs and ideas are all welcome.

## Security problems

Don't open a public issue. Report them privately: see [SECURITY.md](SECURITY.md).

## Issues

- **Bugs:** what you did, what happened, what you expected, `keylo version` and your OS. For the
  app, a screenshot helps. Never paste a secret's value, an access key (`kyl_…`) or a backup's
  password.
- **Features:** describe the problem first, then the change you'd like. For anything large, open an
  issue before writing code, so we can agree on the approach.

## Building from source

**Requirements**
- **Rust:** stable.
- **Node.js:** 22 or later.
- **Tauri's prerequisites** for your OS:
  - **Windows:** the Microsoft C++ Build Tools (with the x64 libraries).
  - **macOS:** the Xcode command-line tools.
  - **Linux:** `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `librsvg2-dev` and `patchelf`.

```bash
cargo build --release -p keylo-cli          # target/release/keylo
cd app && npm ci && npx tauri build         # the app, and an installer for your OS
```

`npx tauri dev` (in `app/`) runs the app with live reload. On macOS, build `keylo-mac` too:

```sh
swiftc -O packaging/macos/keylo-mac.swift -o target/release/keylo-mac \
  -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __info_plist -Xlinker packaging/macos/keylo-mac-Info.plist
```

The embedded Info.plist makes Touch ID prompts say "Keylo" rather than "keylo-mac".

The phone app is in `mobile/` (Expo). Its Rust core is built by `mobile/scripts/build-rust.mjs`.

How the pieces fit together is in [ARCHITECTURE.md](ARCHITECTURE.md).

### Tests

```bash
cargo test -p keylo-core -p keylo-platform -p keylo-cli
cd app && npx tsc --noEmit -p .
```

| Script | Checks |
|---|---|
| `tests/links.sh` | Linked secrets, push, environments and `--add-to-claude`, against fake `op`, `aws` and `claude` (build `tests/fakevault`) |
| `tests/linux-compat.sh` | The Linux vault file and desktop keyring (in a container, or in CI) |
| `tests/macos-ci.sh` | The macOS Keychain store, against a throwaway keychain |

**Test against a throwaway store, never your real secrets.** Set `KEYLO_HOME` to an empty folder and
`KEYLO_PREFIX` to something like `KeyloDev:`, so the CLI and the app (`npx tauri dev`) use their own
data folder and OS-store entries:

```bash
KEYLO_HOME=/tmp/keylo-dev KEYLO_PREFIX=KeyloDev: cargo run -p keylo-cli -- list
```

### The website and docs

keylo.dev, including all user documentation, is in `site/` (Astro + Starlight):

```bash
cd site && npm ci && npm run dev        # http://localhost:4321
npm run build && npm run check:links    # build, then check every internal link
```

The command-line reference page is generated from `crates/keylo-cli/src/help.rs` on every build.
Every docs page has an **Edit page** link.

## Pull requests

Before you open a pull request, and before each push to one, run the checks CI runs:

```bash
scripts/precheck.sh              # security scans, Rust tests, the app's type check, docs if changed
scripts/precheck.sh --security   # the security scans only
```

The security scans are gitleaks (no keys or passwords committed) and OSV-Scanner (known
vulnerabilities in the lockfiles). It downloads both at the versions CI uses and checks their
SHA-256 sums. It also runs cargo-deny and zizmor when you have them installed. To run the security
scans on every push, turn on the repo's hook once per clone:

```bash
git config core.hooksPath .githooks
```

CI runs the same checks on every pull request, and a pull request can't merge into `main` until the security checks pass.

1. Keep each PR to one change, with a description of what it does and how you tested it.
2. Update the docs in `site/` when behavior changes.
3. Changes that touch how values are stored, shown, redacted or handed to agents get extra review.
   Say what the change means for the [security model](https://keylo.dev/docs/security/).

## Releases

Every merge to `main` that changes shipped code (the crates, the app, packaging) builds, tests and
publishes a release through `.github/workflows/release.yml`, so `main` should always be releasable:
- **Platforms:** Windows, Linux (x64 and ARM64) and macOS (Apple silicon, Developer ID signed and notarized).
- **Version and tag:** `<major>.<minor>.<build>`, with major and minor taken from `Cargo.toml` and the
  build number from the workflow run.
- **Updates:** the Windows zip and the macOS `.app.tar.gz` are signed with the
  `TAURI_SIGNING_PRIVATE_KEY` secret (and `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`), and `latest.json`
  lists them. The matching public key is `plugins.updater.pubkey` in `app/src-tauri/tauri.conf.json`.
  Losing the private key means installed copies can't update themselves any more.
- **Package managers:** after each release, `.github/workflows/packages.yml` publishes to Chocolatey
  (`CHOCO_API_KEY`) and submits to winget (`WINGET_TOKEN`). A missing secret skips that step.
- **Not released:** changes to the site, docs, tests, the phone's Rust API (`crates/keylo-ffi`) or the
  package manifests alone.

## License

Keylo is open source under the [MIT License](LICENSE), and Admonis LLC holds its copyright. By
contributing, you agree that your contributions are licensed under the MIT License, and you confirm
that you have the right to contribute them.

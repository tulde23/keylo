---
title: Verify a release
description: Check that a Keylo release was built from its public source code, and which files you can rebuild to the exact same bytes.
---

Every Keylo release is built by a public GitHub workflow,
[`release.yml`](https://github.com/tulde23/keylo/blob/main/.github/workflows/release.yml), from a
commit on `main`. Nobody builds a release on their own computer. This page shows how to check that
the files you download came from that workflow and that commit, and how to rebuild them yourself.

To check a single download quickly, see [Verify a download](/docs/install/#verify-a-download).

## Check a whole release

The repository has a script that runs every check below for one release. You need `git`, `unzip`,
`bash`, and the [GitHub CLI](https://cli.github.com) (`gh`), signed in to any GitHub account:

```bash
git clone https://github.com/tulde23/keylo
cd keylo
scripts/verify-release.sh 2.5.157                 # every file in the release
scripts/verify-release.sh 2.5.157 '*browser*'     # only the files that match
```

It downloads the release and checks each file in four ways. It ends with **Everything checked
matches**, or lists what didn't.

1. **Checksum.** The file's SHA-256 matches the release's `SHA256SUMS.txt`.
2. **Where it was built.** The file has a signed
   [build provenance attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations)
   that names Keylo's release workflow and the exact commit the release's tag points to. The
   script uses the attestations saved in the release itself, `keylo-<version>.intoto.jsonl`. A file
   that was changed after the build, or built anywhere else, fails this check.
3. **The backup reader**, `keylo_recover.py`, is byte for byte the same as the file in the source
   code at that commit.
4. **The browser extension.** The script rebuilds the three extension zips from the source at that
   commit and compares every file inside them. They match exactly. (The zip files themselves
   differ slightly, because a zip stores the time it was made.)

## What can match byte for byte

| Release file | Rebuild matches exactly? | Why |
|---|---|---|
| `keylo_recover.py` | Yes | It's copied from the source, unchanged. |
| Browser extension zips | Yes, file for file | Plain JavaScript, HTML and CSS. Only the version number in `manifest.json` is filled in. |
| SBOMs (`*.cdx.json`) | Same contents | Made from the committed lockfiles. Times and IDs inside them differ. |
| Windows, Linux and macOS apps, and the `keylo` command | Not yet | See below. |

The apps and the `keylo` command are compiled from Rust and TypeScript. Today, a rebuild of the same
commit gives the same program, but not the same bytes:

- **The compiler.** Releases use the newest stable Rust on the day they're built. Each newer release
  lists the exact versions it used in `keylo-<version>-build-<platform>.txt`: the
  build machine's image, Rust, Node.js, and on macOS the Xcode version. (Releases from before late
  December 2026 don't have this file.) Install those versions to
  come as close as you can.
- **Build folders and times.** The compiler records the folder it built in, and the packages
  (`.zip`, `.deb`, `.rpm`, the Windows installer) record when each file was made.
- **Signatures.** The macOS app is signed with Keylo's Developer ID and notarized by Apple. A copy
  you build yourself can't carry that signature. In-app updates also carry a signature made with
  Keylo's update key, which only the release workflow holds.

So for the apps, the guarantee comes from steps 1 and 2: the file is the one GitHub's workflow built
from that public commit. The workflow's log is public on GitHub for 90 days after each release. Making the
compiled files rebuild to the same bytes is future work.

## Rebuild it yourself

You can build any release from its source, the same way the workflow does. Each job in
[`release.yml`](https://github.com/tulde23/keylo/blob/main/.github/workflows/release.yml) (`windows`,
`linux` and `macos`) lists every step, and the
[contributing guide](https://github.com/tulde23/keylo/blob/main/CONTRIBUTING.md) covers what to install.
In short, for version `2.5.157`:

```bash
git clone https://github.com/tulde23/keylo
cd keylo
git checkout v2.5.157
# Every release stamps its version: <major>.<minor> from Cargo.toml, then the workflow's run number,
# which is the last part of the version.
GITHUB_RUN_NUMBER=157 bash .github/stamp-version.sh
cargo build --release --locked -p keylo-cli
target/release/keylo version      # shows 2.5.157
```

`--locked` builds with exactly the library versions in the committed `Cargo.lock`, as every release
does. The desktop app is then built with `npm ci --ignore-scripts` and `npx tauri build` in `app/`,
with the platform's settings from `app/src-tauri/release/`, exactly as the workflow's "Build the
app" step shows.

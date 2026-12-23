---
title: Install
description: Install the Keylo desktop app and command line on Windows, macOS or Linux, or the mobile app.
---

These links always get the newest version:

| Platform | Download |
|---|---|
| Windows 10 or 11 (x64) | [Installer](/download/windows) (recommended) · [Zip](/download/windows-zip) |
| macOS (Apple silicon) | [Keylo for Mac](/download/macos) |
| Linux x64 | [Debian/Ubuntu package](/download/linux) · [Fedora/openSUSE package](/download/linux-rpm) · [Tarball](/download/linux-tar) |
| Linux ARM64 | [Debian/Ubuntu package](/download/linux-arm64) · [Fedora/openSUSE package](/download/linux-arm64-rpm) · [Tarball](/download/linux-arm64-tar) |
| Browser extension | [Firefox](https://addons.mozilla.org/firefox/addon/keylo/) · [Chrome and Brave](https://chromewebstore.google.com/detail/keylo/fnfmechocffgfcokphippppedfeajcfa) · [Edge](https://microsoftedge.microsoft.com/addons/detail/keylo/knkphfnnkjpmhlhbhnbdafmlhhfjgdjd) · Safari: [comes with the Mac app](/docs/browser-extension/#add-the-extension) |

The files come from Keylo's [latest release on GitHub](/download). There, each file is also listed with
its version in the name, like `Keylo_2.4.130_x64-setup.exe` for `Keylo-windows-x64-setup.exe`. Either
copy is the same file.

## Windows

You need Windows 10 or 11 on an x64 PC. There's no build for Windows on ARM yet.

**The installer (recommended).** Run `Keylo-windows-x64-setup.exe`. It installs the app and the
`keylo` command for your account, adds `keylo` to your PATH and adds Keylo to the Start menu. You
don't need admin rights. Open a new terminal to use `keylo`.

Windows may warn that the publisher is unknown, because the installer isn't code-signed yet. Choose
**More info**, then **Run anyway**. To check the file first, see [Verify a download](#verify-a-download).

**With a package manager:**

```powershell
winget install tulde23.Keylo
choco install keylo
```

Both install the same setup program. New versions can take a few days to appear there.

**The zip.** Unzip `Keylo-windows-x64.zip` and run its install script:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The app uses Microsoft Edge WebView2, which Windows 11 includes. On Windows 10, if the app doesn't
open, install the [WebView2 runtime](https://developer.microsoft.com/microsoft-edge/webview2/). The
setup program installs it for you.

To uninstall, use **Settings → Apps** (or `install.ps1 -Uninstall` for the zip). Your secrets stay
in `%LOCALAPPDATA%\Keylo` until you delete that folder.

## macOS

You need a Mac with Apple silicon (M1 or later). Keylo doesn't run on Intel Macs. To check, open the
Apple menu → **About This Mac**: it lists a **Chip** such as Apple M1 on Apple silicon, and a
**Processor** on an Intel Mac.

**With Homebrew (recommended):**

```bash
brew install --cask tulde23/keylo/keylo
```

This installs Keylo.app in Applications and puts the `keylo` command on your PATH. Keylo updates
itself from the app, or you can run `brew upgrade`.

**The zip:**

1. Unzip `Keylo-macos-arm64.zip` and move **Keylo.app** to Applications.
2. Open it. The app is signed and notarized by Apple, so it opens like any other app.
3. Put the `keylo` command on your PATH. In Keylo, choose **Install the keylo command** (on the
   Secrets page, or in **Settings → Command line**). macOS asks for your password, then links
   `/usr/local/bin/keylo` to the app. Or run this yourself:

   ```bash
   mkdir -p ~/.local/bin && ln -sf /Applications/Keylo.app/Contents/MacOS/keylo ~/.local/bin/keylo
   ```

   Open a new Terminal window to use `keylo`.

If macOS asks whether Keylo may use an item in your keychain, choose **Always Allow**.

## Linux

Keylo runs on x64 and ARM64, with a desktop or without one (servers, containers, WSL).
It needs one of these, or newer:

| System | Oldest version |
|---|---|
| Ubuntu | 22.04 |
| Debian | 12 |
| Fedora | 44 |
| Other Linux | glibc 2.35 (`ldd --version` shows yours) |

**Debian and Ubuntu:**

```bash
sudo apt install ./Keylo-linux-amd64.deb      # or Keylo-linux-arm64.deb
```

**Fedora and openSUSE:**

```bash
sudo dnf install ./Keylo-linux-x86_64.rpm      # or Keylo-linux-aarch64.rpm
sudo zypper install --allow-unsigned-rpm ./Keylo-linux-x86_64.rpm      # openSUSE
```

The `.deb` and `.rpm` install the app and put the `keylo` command on your PATH.

**Other distributions:** unpack the tarball and run its install script:

```bash
tar -xzf Keylo-linux-x64.tar.gz && ./keylo-*-linux-x64/install.sh
```

The script lists anything your system is missing:

| Needed for | Package (Debian and Ubuntu name) |
|---|---|
| The app | `libwebkit2gtk-4.1-0` |
| The identity check | polkit (usually installed) |
| Copying values | `wl-clipboard` (Wayland) or `xclip` / `xsel` (X11) |
| Approval windows without the app | `zenity` or `kdialog` |

The `keylo` command works on its own on a server, without any of these. `install.sh --uninstall`
removes Keylo and leaves your secrets.

## Servers and CI

On a server, a CI runner or in a container, you usually want the `keylo` command and not the app.
The command-only downloads have no app inside, so they don't need WebKit or a desktop.

| System | Download | Install |
|---|---|---|
| Debian, Ubuntu | [`keylo-cli-linux-amd64.deb`](/download/cli-linux) ([ARM64](/download/cli-linux-arm64)) | `sudo apt install ./keylo-cli-linux-amd64.deb` |
| Fedora, openSUSE | [`keylo-cli-linux-x86_64.rpm`](/download/cli-linux-rpm) ([ARM64](/download/cli-linux-arm64-rpm)) | `sudo dnf install ./keylo-cli-linux-x86_64.rpm` |
| Other Linux | [`keylo-cli-linux-x64.tar.gz`](/download/cli-linux-tar) ([ARM64](/download/cli-linux-arm64-tar)) | unpack it and run `./install.sh` |
| Windows | [`keylo-cli-windows-x64.zip`](/download/cli-windows) | unzip it and put `keylo.exe` on your PATH |
| macOS | Homebrew | `brew install tulde23/keylo/keylo-cli` |

The full Keylo download already includes the command, so install one or the other, not both. To
give a server only the secrets it needs, see [Servers and containers](/docs/servers-and-containers/).

## Mobile

- **Android:** [get Keylo on Google Play](https://play.google.com/store/apps/details?id=dev.keylo.app).
- **iPhone and iPad:** in beta. See [Get the app](/docs/mobile-app/#get-the-app).

## Verify a download

Every release is built and published by a public GitHub workflow
([`release.yml`](https://github.com/tulde23/keylo/blob/main/.github/workflows/release.yml)) from a
commit on `main`. You can check a file in three ways.

**Checksums.** Each release includes [`SHA256SUMS.txt`](/download/checksums), which lists every
file under both names. Compare your file's SHA-256 with it:

```powershell
# Windows (PowerShell)
(Get-FileHash .\Keylo-windows-x64-setup.exe -Algorithm SHA256).Hash
```

```bash
# macOS and Linux
shasum -a 256 Keylo-linux-amd64.deb
```

**Where it was built.** Every release file has a signed
[build provenance attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations).
It proves the file came from Keylo's release workflow, and names the commit it was built from. This
meets [SLSA Build Level 2](https://slsa.dev/spec/v1.0/levels#build-l2). With
the [GitHub CLI](https://cli.github.com):

```bash
gh attestation verify Keylo-windows-x64-setup.exe --repo tulde23/keylo
```

A file that was changed after the build, or built anywhere else, fails this check. Each release also
includes its attestations as a file, `keylo-<version>.intoto.jsonl`. Add
`--bundle keylo-<version>.intoto.jsonl` to check a download without asking GitHub. Older releases,
from before attestations were added, don't have one; use the checksums for those.

**What's inside.** Each release lists its dependencies as
[CycloneDX](https://cyclonedx.org) SBOMs (software bills of materials):
`keylo-<version>-sbom-app.cdx.json` and `keylo-<version>-sbom-cli.cdx.json` for the Rust libraries
in the app and the `keylo` command, and `keylo-<version>-sbom-app-npm.cdx.json` for the app's
JavaScript packages. Every release is built with the exact versions in the project's lockfiles.

**Code signing.** The macOS app is signed with a Developer ID and notarized by Apple. In-app updates
on Windows and macOS are signed with Keylo's own update key, and the app checks that signature
before it installs anything (see [Updates](#updates)). The Windows installer and zip aren't
code-signed yet, so Windows may warn that the publisher is unknown. Use the checks above to confirm
the file is genuine.

To check a whole release at once, or to rebuild it from source and compare, see
[Verify a release](/docs/security/verify-a-release/).

## Updates

The desktop app checks for a new version when it starts and every 6 hours. When there is one, a card
says so, with what's new in it. Nothing is installed until you choose to. Every version's notes are
on the [releases page](https://github.com/tulde23/keylo/releases).

- **Windows and macOS:** choose **Install and restart**. Keylo downloads the update, checks its
  signature and restarts. The `keylo` command is updated too. On macOS, Keylo must run from
  Applications.
- **Linux:** the card links to the release. Install the new `.deb`, `.rpm` or tarball the same way.
- **Phones and tablets:** the store installs updates. Keylo checks once a day and shows a note when
  there's a newer version. You can also tap **Check for updates** in **Settings → Feedback & about** (see [Mobile app](/docs/mobile-app/)).
- **From a terminal:** `keylo update --check` says whether there's a new version. On Windows,
  `keylo update` installs it.

Every update is signed with Keylo's own update key, and the app installs only an update whose
signature matches. You can turn off automatic checks in **Settings → About**.

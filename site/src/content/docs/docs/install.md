---
title: Install
description: Install the Keylo desktop app and command line on Windows, macOS or Linux, or the mobile app.
---

Download Keylo from the [latest release on GitHub](https://github.com/tulde23/keylo/releases/latest).
Release numbers look like `2.4.130`. Below, `VERSION` stands for the one you downloaded.

## Windows

You need Windows 10 or 11 on an x64 PC.

**The installer (recommended).** Run `Keylo_VERSION_x64-setup.exe`. It installs the app and the
`keylo` command for your account, adds `keylo` to your PATH and adds Keylo to the Start menu. You
don't need admin rights. Open a new terminal to use `keylo`.

**With a package manager:**

```powershell
winget install tulde23.Keylo
choco install keylo
```

Both install the same setup program. New versions can take a few days to appear there.

**The zip.** Unzip `keylo-VERSION-windows-x64.zip` and run its install script:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1
```

The app uses Microsoft Edge WebView2, which Windows 11 includes. On Windows 10, if the app doesn't
open, install the [WebView2 runtime](https://developer.microsoft.com/microsoft-edge/webview2/). The
setup program installs it for you.

To uninstall, use **Settings → Apps** (or `install.ps1 -Uninstall` for the zip). Your secrets stay
in `%LOCALAPPDATA%\Keylo` until you delete that folder.

## macOS

You need a Mac with Apple silicon (M1 or later).

1. Unzip `keylo-VERSION-macos-arm64.zip` and move **Keylo.app** to Applications.
2. Open it. The app is signed and notarized by Apple, so it opens like any other app.
3. Put the `keylo` command on your PATH:

   ```bash
   mkdir -p ~/.local/bin && ln -sf /Applications/Keylo.app/Contents/MacOS/keylo ~/.local/bin/keylo
   ```

If macOS asks whether Keylo may use an item in your keychain, choose **Always Allow**.

## Linux

Keylo runs on x64 and ARM64, with a desktop or without one (servers, containers, WSL).

**Debian and Ubuntu:**

```bash
sudo apt install ./Keylo_VERSION_amd64.deb      # or _arm64.deb
```

**Other distributions:** unpack the tarball and run its install script:

```bash
tar -xzf keylo-VERSION-linux-x64.tar.gz && ./keylo-VERSION-linux-x64/install.sh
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

## Mobile

The Android app is in testing, and the iPhone app is coming soon. See [The mobile app](/docs/mobile-app/).

## Check your download

Each release includes `SHA256SUMS.txt`. To check a file against it:

```powershell
# Windows (PowerShell)
(Get-FileHash .\keylo-VERSION-windows-x64.zip -Algorithm SHA256).Hash
```

```bash
# macOS and Linux
shasum -a 256 keylo-VERSION-linux-x64.tar.gz
```

## Updates

The desktop app checks for a new version when it starts and every 6 hours. When there is one, a card
says so. Nothing is installed until you choose to.

- **Windows and macOS:** choose **Install and restart**. Keylo downloads the update, checks its
  signature and restarts. The `keylo` command is updated too. On macOS, Keylo must run from
  Applications.
- **Linux:** the card links to the release. Install the new `.deb` or tarball the same way.
- **From a terminal:** `keylo update --check` says whether there's a new version. On Windows,
  `keylo update` installs it.

Every update is signed with Keylo's own update key, and the app installs only an update whose
signature matches. You can turn off automatic checks in **Settings → About**.

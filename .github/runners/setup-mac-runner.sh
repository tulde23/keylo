#!/bin/bash
# Sets up a self-hosted GitHub Actions runner for tulde23/keylo on this Mac (Apple silicon).
#
# - Runs as its own hidden, non-admin user "ghrunner": the jobs can't see your account, keychain,
#   signing certificates or Keylo vault.
# - Runs as a system LaunchDaemon, so it starts at boot without anyone logged in.
# - The runner download is checked against the SHA-256 GitHub publishes for it.
# - Labels: self-hosted, macOS, ARM64, keylo-mac (the workflow targets "keylo-mac").
#
# Run from an admin account:   bash setup-mac-runner.sh
# Registration token: uses `gh` if it's installed and signed in to an account that admins the
# repo; otherwise set RUNNER_TOKEN from Settings -> Actions -> Runners -> New self-hosted runner.
#
# Remove later:
#   sudo launchctl bootout system /Library/LaunchDaemons/dev.keylo.actions-runner.plist
#   sudo rm /Library/LaunchDaemons/dev.keylo.actions-runner.plist
#   cd /Users/ghrunner/actions-runner && sudo -u ghrunner ./config.sh remove --token <removal token>
#   sudo sysadminctl -deleteUser ghrunner
set -euo pipefail

REPO="tulde23/keylo"
RUNNER_USER="ghrunner"
RUNNER_VERSION="2.338.2"
RUNNER_SHA256="25a065af409ffa317ab4d5a3b614dd15fc9c40f2172bc1b35a1b1258e919a388"
LABEL="keylo-mac"
HOME_DIR="/Users/$RUNNER_USER"
DIR="$HOME_DIR/actions-runner"
PLIST="/Library/LaunchDaemons/dev.keylo.actions-runner.plist"

say() { printf '\n==> %s\n' "$*"; }

[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] || { echo "This script is for Apple silicon Macs."; exit 1; }

say "Xcode command line tools"
if ! xcode-select -p >/dev/null 2>&1; then
  xcode-select --install || true
  echo "Finish the Xcode command line tools install, then run this script again."
  exit 1
fi

say "Registration token"
TOKEN="${RUNNER_TOKEN:-}"
if [ -z "$TOKEN" ] && command -v gh >/dev/null 2>&1; then
  TOKEN="$(gh api -X POST "repos/$REPO/actions/runners/registration-token" -q .token 2>/dev/null || true)"
fi
[ -n "$TOKEN" ] || { echo "No token. Set RUNNER_TOKEN (Settings -> Actions -> Runners -> New self-hosted runner) and run again."; exit 1; }

say "User $RUNNER_USER (hidden, not an admin)"
if ! id "$RUNNER_USER" >/dev/null 2>&1; then
  PW="$(openssl rand -base64 30)"
  sudo sysadminctl -addUser "$RUNNER_USER" -fullName "GitHub Actions runner" -password "$PW" -home "$HOME_DIR"
  unset PW
  sudo createhomedir -c -u "$RUNNER_USER" >/dev/null
  sudo dscl . create "/Users/$RUNNER_USER" IsHidden 1
fi
as_runner() { sudo -u "$RUNNER_USER" -H bash -c "$1"; }

say "Rust (rustup, for $RUNNER_USER)"
if ! sudo -u "$RUNNER_USER" -H test -x "$HOME_DIR/.cargo/bin/rustup"; then
  as_runner 'curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --no-modify-path'
fi

say "Runner $RUNNER_VERSION"
as_runner "mkdir -p '$DIR'"
TARBALL="actions-runner-osx-arm64-$RUNNER_VERSION.tar.gz"
if ! sudo -u "$RUNNER_USER" test -x "$DIR/run.sh"; then
  as_runner "cd '$DIR' && curl -fsSLo '$TARBALL' 'https://github.com/actions/runner/releases/download/v$RUNNER_VERSION/$TARBALL'"
  GOT="$(shasum -a 256 "$DIR/$TARBALL" | cut -d' ' -f1)"
  [ "$GOT" = "$RUNNER_SHA256" ] || { echo "Checksum mismatch: got $GOT, expected $RUNNER_SHA256. Stopping."; exit 1; }
  as_runner "cd '$DIR' && tar xzf '$TARBALL' && rm '$TARBALL'"
fi

say "Register with github.com/$REPO"
as_runner "cd '$DIR' && ./config.sh --unattended --replace --url 'https://github.com/$REPO' --token '$TOKEN' --name 'keylo-mac-$(hostname -s)' --labels '$LABEL' --work _work"

say "Service (starts at boot)"
sudo tee "$PLIST" >/dev/null <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.keylo.actions-runner</string>
  <key>UserName</key><string>$RUNNER_USER</string>
  <key>WorkingDirectory</key><string>$DIR</string>
  <key>ProgramArguments</key><array><string>$DIR/run.sh</string></array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key><string>$HOME_DIR</string>
    <key>PATH</key><string>$HOME_DIR/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardOutPath</key><string>$HOME_DIR/runner.log</string>
  <key>StandardErrorPath</key><string>$HOME_DIR/runner.log</string>
</dict>
</plist>
EOF
sudo chown root:wheel "$PLIST"
sudo chmod 644 "$PLIST"
sudo launchctl bootout system "$PLIST" 2>/dev/null || true
sudo launchctl bootstrap system "$PLIST"

say "Done"
echo "The runner should show as Idle at https://github.com/$REPO/settings/actions/runners within a minute."
echo "Log: sudo tail -f $HOME_DIR/runner.log"

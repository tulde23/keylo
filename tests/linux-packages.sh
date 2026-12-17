#!/usr/bin/env bash
# Installs the built Linux packages in clean containers of the oldest and newest systems Keylo
# supports, and starts them. A binary built against a newer glibc than a system has installs fine
# and then doesn't start, which only this shows.
#   tests/linux-packages.sh <folder with the .deb, .rpm and .tar.gz files>
# Needs Docker. Runs the packages for this machine's architecture.
set -euo pipefail
# KEYLO_MOUNT: the folder as Docker sees it, when that differs (Docker Desktop on Windows).
out=$(cd "$1" && pwd)

# In the container: $1 is the package family, /out the packages. Root, no keyring, no desktop.
inside='
set -euo pipefail
fail() { echo "  FAIL $1"; exit 1; }
use() { # the command runs, and keeps a secret in a passphrase vault
  export KEYLO_HOME=$(mktemp -d) KEYLO_PASSPHRASE=only-a-test-passphrase
  echo "{\"hello\":\"never\"}" > "$KEYLO_HOME/config.json"
  # With no passphrase, as on a new computer: the version needs no vault.
  env -u KEYLO_PASSPHRASE timeout 10 "$1" version </dev/null >/dev/null || fail "$2: keylo version"
  printf packaged | "$1" set smoke >/dev/null || fail "$2: keylo set"
  [ "$("$1" get smoke)" = packaged ] || fail "$2: keylo get"
  echo "  ok   $2: the command"
}
case $1 in
  deb)
    export DEBIAN_FRONTEND=noninteractive; arch=$(dpkg --print-architecture)
    apt-get update -qq
    install() { apt-get install -y -qq --no-install-recommends "$@" >/dev/null 2>/tmp/log || { cat /tmp/log; fail "install $*"; }; }
    cli=$(echo /out/keylo-cli_*_"$arch".deb) app=$(echo /out/Keylo_*_"$arch".deb) remove="apt-get remove -y -qq keylo-cli" screen="xvfb xauth dbus" ;;
  rpm)
    arch=$(uname -m)
    install() { dnf install -y -q --nogpgcheck --setopt=install_weak_deps=False "$@" >/dev/null 2>/tmp/log || { cat /tmp/log; fail "install $*"; }; }
    cli=$(echo /out/keylo-cli-*-1."$arch".rpm) app=$(echo /out/Keylo-*-1."$arch".rpm) remove="dnf remove -y -q keylo-cli" screen="xorg-x11-server-Xvfb xauth dbus-daemon" ;;
esac
install "$cli"; use keylo "command-only package"
$remove >/dev/null 2>&1
install "$app" $screen; use keylo "app package"
# The app stays up on a virtual screen: 124 is timeout ending it, anything else is the app ending.
code=0; KEYLO_HOME=$(mktemp -d) timeout 10 dbus-run-session -- xvfb-run -a keylow >/tmp/app.log 2>&1 || code=$?
[ $code = 124 ] || { cat /tmp/app.log; fail "app package: keylow ended with $code"; }
echo "  ok   app package: the app"
'

for system in "deb ubuntu:22.04" "deb debian:12" "deb ubuntu:26.04" "rpm fedora:44"; do
  set -- $system
  echo "== $2"
  docker run --rm -v "${KEYLO_MOUNT:-$out}:/out:ro" "$2" bash -c "$inside" keylo-packages "$1"
done

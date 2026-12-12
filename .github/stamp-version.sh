#!/usr/bin/env bash
# Stamps this build's version into Cargo.toml (the app, the keylo command and the installers read it
# from there): <major>.<minor> from Cargo.toml, then the workflow's run number, e.g. 1.2.0 -> 1.2.14.
# Each release is newer than the last, which the in-app updater relies on. Sets VERSION (and
# KEYLO_COMMIT, for `keylo version`) for later steps.
set -euo pipefail
old=$(sed -n 's/^version = "\([^"]*\)".*/\1/p' Cargo.toml | head -1)
base=$(sed -n 's/^version = "\([0-9]*\.[0-9]*\)\..*"/\1/p' Cargo.toml | head -1)
version="$base.${GITHUB_RUN_NUMBER:?}"
sed -i.bak "s/^version = \".*\"/version = \"$version\"/" Cargo.toml && rm Cargo.toml.bak
grep -q "^version = \"$version\"" Cargo.toml
# The same version for the workspace's own crates in Cargo.lock (the packages with no "source"), so
# release builds can run with --locked: any other difference from the committed lockfile fails them.
awk -v old="$old" -v new="$version" '
  function flush(   i, mine, re) {
    mine = 1
    for (i = 0; i < n; i++) if (buf[i] ~ /^source = /) mine = 0
    re = old; gsub(/\./, "\\.", re); re = "^version = \"" re "\"\r?$"
    for (i = 0; i < n; i++) {
      if (mine && buf[i] ~ re) sub(/"[^"]*"/, "\"" new "\"", buf[i])
      print buf[i]
    }
    n = 0
  }
  /^\[\[package\]\]/ { flush() }
  { buf[n++] = $0 }
  END { flush() }
' Cargo.lock > Cargo.lock.stamped && mv Cargo.lock.stamped Cargo.lock
grep -q "^version = \"$version\"" Cargo.lock
echo "VERSION=$version" >> "${GITHUB_ENV:-/dev/null}"
# Stamping edits Cargo.toml, so git would call the checkout "-dirty"; name the commit being built instead.
if [ -n "${GITHUB_SHA:-}" ]; then echo "KEYLO_COMMIT=${GITHUB_SHA:0:7}" >> "${GITHUB_ENV:-/dev/null}"; fi
echo "Version $version"

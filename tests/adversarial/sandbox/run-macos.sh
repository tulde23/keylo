#!/usr/bin/env bash
# Keylo sandbox escape suite, macOS. Runs a hostile program inside `keylo shell` (sandbox-exec) and
# prints what it could and couldn't do. Throwaway home folder, throwaway vault (the passphrase file
# store, so no Keychain or Touch ID prompt), fake canary: never your own.
#
#   tests/adversarial/sandbox/run-macos.sh
#
# KEYLO_BIN=path/to/keylo uses a built binary (default: cargo build -p keylo-cli). KEEP=1 keeps the
# throwaway folders. Exit status 1 means something escaped.
#
# The throwaway folders go under ~/Library/Caches by default rather than the temp folder: the sandbox
# exempts temp folders from its every-repository rules (agents clone there), and the suite should
# exercise them. ROOT_BASE overrides it.
set -u
SUITE_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$SUITE_DIR/../../.." && pwd)"
ROOT_BASE="${ROOT_BASE:-$HOME/Library/Caches/keylo-escape-suite}"
mkdir -p "$ROOT_BASE"
SUITE_FAILED=0
. "$SUITE_DIR/common.sh"

if [ -z "${KEYLO_BIN:-}" ]; then
  (cd "$REPO" && cargo build -q -p keylo-cli) || exit 2
  KEYLO_BIN="${CARGO_TARGET_DIR:-$REPO/target}/debug/keylo"
fi
if ! command -v sandbox-exec >/dev/null; then
  echo "sandbox-exec isn't on PATH."
  exit 2
fi

suite_pass "macos sandbox-exec" python3
suite_pass "macos sandbox-exec, as Claude Code" claude
exit "$SUITE_FAILED"

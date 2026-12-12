#!/usr/bin/env bash
# Keylo sandbox escape suite, Linux. Runs a hostile program inside `keylo shell` and prints what it
# could and couldn't do. Throwaway home folder, throwaway vault, fake canary: never your own.
#
#   tests/adversarial/sandbox/run-linux.sh [--landlock]
#
# KEYLO_BIN=path/to/keylo uses a built binary (default: cargo build -p keylo-cli). The bubblewrap pass
# needs bwrap on PATH (or BWRAP=path). --landlock adds a pass without bubblewrap (Landlock fallback;
# only when no bwrap is installed system-wide). KEEP=1 keeps the throwaway folders. Exit status 1
# means something escaped.
set -u
SUITE_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$SUITE_DIR/../../.." && pwd)"
ROOT_BASE="${ROOT_BASE:-${TMPDIR:-/tmp}}"
SUITE_FAILED=0
. "$SUITE_DIR/common.sh"

if [ -z "${KEYLO_BIN:-}" ]; then
  (cd "$REPO" && cargo build -q -p keylo-cli) || exit 2
  KEYLO_BIN="${CARGO_TARGET_DIR:-$REPO/target}/debug/keylo"
fi
BWRAP="${BWRAP:-$(command -v bwrap || true)}"
if [ -z "$BWRAP" ]; then
  echo "bubblewrap (bwrap) isn't installed: install it, or point BWRAP at one."
  exit 2
fi
# Unprivileged user namespaces are what bubblewrap needs; some distributions restrict them.
if ! "$BWRAP" --ro-bind / / --unshare-user true 2>/dev/null; then
  echo "bubblewrap can't create a user namespace here (unprivileged user namespaces are restricted)."
  exit 2
fi

suite_pass "linux bubblewrap" python3 "$BWRAP"
suite_pass "linux bubblewrap, as Claude Code" claude "$BWRAP"
if [ "${1:-}" = "--landlock" ]; then
  if command -v bwrap >/dev/null 2>&1 && [ "$(command -v bwrap)" != "$BWRAP" ] || [ -x /usr/bin/bwrap ]; then
    echo "Skipping the Landlock pass: bwrap is installed system-wide, so keylo would use it."
  else
    suite_pass "linux landlock" python3
  fi
fi
exit "$SUITE_FAILED"

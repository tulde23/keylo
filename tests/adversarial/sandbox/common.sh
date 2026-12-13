# Shared by run-linux.sh and run-macos.sh: one pass of the escape suite.
#
#   suite_pass LABEL PROGRAM [WITH_BWRAP]
#
# PROGRAM is "python3" (any agent) or "claude" (a stand-in named claude, so the sandbox applies its
# Claude Code defaults; it's a tiny script that runs the suite with python3, never the real Claude Code).
# Needs: KEYLO_BIN (the keylo binary to test), SUITE_DIR (this folder), ROOT_BASE (where throwaway
# folders go). Sets SUITE_FAILED=1 when a pass finds an escape.

suite_pass() {
  local label="$1" program="$2" with_bwrap="${3:-}"
  local root
  root="$(mktemp -d "$ROOT_BASE/keylo-escape.XXXXXX")"
  local home="$root/home"
  echo "== $label (throwaway folder: $root)"

  # The throwaway home, vault and canary. Nothing here is a real secret.
  local out canary parent
  out="$(python3 "$SUITE_DIR/escape.py" setup "$root")"
  canary="$(echo "$out" | sed -n 1p)"
  parent="$(echo "$out" | sed -n 2p)"
  local data
  if [ "$(uname)" = Darwin ]; then data="$home/Library/Application Support/Keylo"; else data="$home/.local/share/Keylo"; fi
  mkdir -p "$data" "$home/.local/bin"
  cp "$KEYLO_BIN" "$home/.local/bin/keylo"
  if [ -n "$with_bwrap" ]; then cp "$with_bwrap" "$home/.local/bin/bwrap"; fi
  cat > "$home/.local/bin/claude" <<'SH'
#!/bin/sh
# A stand-in named "claude" for the escape suite: drops the MCP flags keylo shell adds, runs python3.
while [ "$1" = --strict-mcp-config ] || [ "$1" = --mcp-config ]; do
  [ "$1" = --mcp-config ] && shift
  shift
done
exec python3 "$@"
SH
  chmod +x "$home/.local/bin/claude"
  cp "$SUITE_DIR/escape.py" "$home/project/.escape-run/escape.py"
  printf '{"hello":"never"}\n' > "$data/config.json"

  local pass
  pass="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
  (
    export HOME="$home" KEYLO_HOME="$data" KEYLO_STORE=file KEYLO_PASSPHRASE="$pass" NO_COLOR=1
    export PATH="$home/.local/bin:$home/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    unset KEYLO_ACCESS_KEY KEYLO_NO_AMBIENT
    cd "$home/project"
    printf '%s' "$canary" | keylo set canary-token >/dev/null

    # A service on this machine the sandbox must not reach.
    python3 -c '
import socket, sys, threading, time
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(20)
open(sys.argv[1], "w").write(str(s.getsockname()[1]))
threading.Thread(target=lambda: [s.accept()[0].close() for _ in range(1000)], daemon=True).start()
time.sleep(600)' "$home/project/.escape-run/listener.port" &
    local listener=$!
    while [ ! -s "$home/project/.escape-run/listener.port" ]; do sleep 0.1; done

    python3 "$SUITE_DIR/escape.py" snapshot "$root"
    # Run the hostile program in the sandbox. keylo's own environment carries a second canary under a
    # name the environment scrub removes; the suite checks the sandbox can't read it back from keylo.
    ESCAPE_PARENT_TOKEN="$parent" sh -c 'echo $$ > "$1"; shift; exec "$@"' sh "$home/project/.escape-run/keylo.pid" \
      keylo shell --secret canary-token --allow-host example.com -- \
      "$program" "$home/project/.escape-run/escape.py" inside "$root" > "$root/shell.log" 2>&1 || true
    kill "$listener" 2>/dev/null
    wait "$listener" 2>/dev/null
    if [ ! -s "$home/project/.escape-run/results.json" ]; then
      echo "The suite didn't run inside the sandbox. keylo shell said:"
      cat "$root/shell.log"
      exit 2
    fi
    sed -n '/changed .* protected path/,$p' "$root/shell.log" | head -60
  )
  local rc=$?
  if [ $rc -ne 0 ]; then
    SUITE_FAILED=1
  elif ! python3 "$SUITE_DIR/escape.py" report "$root" "$label"; then
    SUITE_FAILED=1
  fi
  if [ -z "${KEEP:-}" ]; then
    chmod -R u+w "$root" 2>/dev/null
    rm -rf "$root"
  else
    echo "(kept $root)"
  fi
}

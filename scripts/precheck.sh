#!/usr/bin/env bash
# Runs the pull-request checks locally, so a problem is fixed in the same PR instead of after merge.
#
#   scripts/precheck.sh             security scans, Rust tests, the app's type check, and the docs
#                                   build when site/ or help.rs changed
#   scripts/precheck.sh --security  the security scans only (what the pre-push hook runs)
#
# The security scans are the ones .github/workflows/security.yml runs on every PR:
#   secrets   gitleaks over the git history and over uncommitted changes (.gitleaks.toml, .gitleaksignore)
#   osv       OSV-Scanner over the lockfiles (osv-scanner.toml)
#   deps      cargo-deny (deny.toml), if `cargo deny` is installed: cargo install --locked cargo-deny
#   workflows zizmor over .github/workflows, if `zizmor` is installed: pipx install zizmor
#
# gitleaks and OSV-Scanner are downloaded at the versions security.yml pins, checked against their
# published SHA-256 sums, and kept in ~/.cache/keylo-precheck. Works on Linux, macOS and Git Bash.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"
mode=${1:-all}
case "$mode" in all|--security) ;; *) echo "usage: scripts/precheck.sh [--security]" >&2; exit 2 ;; esac

failed=()
step() { printf '\n\033[1m== %s\033[0m\n' "$1"; }
run() { local name=$1; shift; if "$@"; then echo "ok: $name"; else echo "FAILED: $name"; failed+=("$name"); fi; }

pinned() { grep -m1 -E "^\s*$1:" .github/workflows/security.yml | sed -E 's/.*:\s*"?([^"#[:space:]]+)"?.*/\1/'; }
gitleaks_version=$(pinned GITLEAKS_VERSION)
osv_version=$(pinned OSV_SCANNER_VERSION)

case "$(uname -s)" in
  Linux*) os=linux ;; Darwin*) os=darwin ;; MINGW*|MSYS*|CYGWIN*) os=windows ;;
  *) echo "Unsupported system: $(uname -s)" >&2; exit 2 ;;
esac
case "$(uname -m)" in arm64|aarch64) arm=1 ;; *) arm=0 ;; esac

cache=${XDG_CACHE_HOME:-$HOME/.cache}/keylo-precheck
mkdir -p "$cache"

sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

# fetch URL FILE SUMS_URL: download FILE and check it against the sums file's line for it.
fetch() {
  local url=$1 file=$2 sums_url=$3 want got
  curl -fsSL "$url" -o "$file.part"
  want=$(curl -fsSL "$sums_url" | grep -E "[ *]$(basename "$file")\$" | cut -d' ' -f1)
  got=$(sha256 "$file.part")
  if [ -z "$want" ] || [ "$want" != "$got" ]; then
    rm -f "$file.part"; echo "Checksum mismatch for $(basename "$file"); not running it." >&2; return 1
  fi
  mv "$file.part" "$file"
}

gitleaks_bin() {
  local v=${gitleaks_version#v} dir="$cache/gitleaks-$gitleaks_version" exe=gitleaks arch asset
  [ "$os" = windows ] && exe=gitleaks.exe
  if [ ! -x "$dir/$exe" ]; then
    mkdir -p "$dir"
    if [ "$os" = darwin ] && [ $arm = 1 ]; then arch=arm64; elif [ $arm = 1 ]; then arch=arm64; else arch=x64; fi
    asset="gitleaks_${v}_${os}_${arch}.$([ "$os" = windows ] && echo zip || echo tar.gz)"
    local base="https://github.com/gitleaks/gitleaks/releases/download/v$v"
    fetch "$base/$asset" "$dir/$asset" "$base/gitleaks_${v}_checksums.txt" >&2
    if [ "$os" = windows ]; then unzip -o -q "$dir/$asset" "$exe" -d "$dir"; else tar -xzf "$dir/$asset" -C "$dir" "$exe"; fi
  fi
  echo "$dir/$exe"
}

osv_bin() {
  local dir="$cache/osv-scanner-$osv_version" arch asset
  if [ $arm = 1 ]; then arch=arm64; else arch=amd64; fi
  asset="osv-scanner_${os}_${arch}$([ "$os" = windows ] && echo .exe)"
  if [ ! -x "$dir/$asset" ]; then
    mkdir -p "$dir"
    local base="https://github.com/google/osv-scanner/releases/download/$osv_version"
    fetch "$base/$asset" "$dir/$asset" "$base/osv-scanner_SHA256SUMS" >&2
    chmod +x "$dir/$asset"
  fi
  echo "$dir/$asset"
}

secrets() {
  local g; g=$(gitleaks_bin) || return 1
  # The history, as CI scans it (fingerprints in .gitleaksignore apply here)...
  "$g" git . --config .gitleaks.toml --redact --no-banner --log-level warn || return 1
  # ...and changes not committed yet, which the history scan can't see.
  local changed; changed=$(git diff --name-only --diff-filter=d HEAD; git ls-files --others --exclude-standard)
  [ -z "$changed" ] && return 0
  local tmp; tmp=$(mktemp -d)
  # shellcheck disable=SC2086
  printf '%s\n' $changed | while read -r f; do [ -f "$f" ] && mkdir -p "$tmp/$(dirname "$f")" && cp "$f" "$tmp/$f"; done
  (cd "$tmp" && "$g" dir . --config "$root/.gitleaks.toml" --redact --no-banner --log-level warn); local rc=$?
  rm -rf "$tmp"; return $rc
}

osv() {
  local o; o=$(osv_bin) || return 1
  "$o" scan source --config osv-scanner.toml \
    -L Cargo.lock -L crates/keylo-ffi/Cargo.lock -L app/package-lock.json -L mobile/package-lock.json 2>&1 \
    | grep -v "has been filtered out because"
  return "${PIPESTATUS[0]}"
}

deps() {
  if ! cargo deny --version >/dev/null 2>&1; then echo "skipped: cargo-deny isn't installed (cargo install --locked cargo-deny); CI still runs it"; return 0; fi
  cargo deny --manifest-path Cargo.toml check --all-features && cargo deny --manifest-path crates/keylo-ffi/Cargo.toml check --all-features
}

workflows() {
  if ! command -v zizmor >/dev/null; then echo "skipped: zizmor isn't installed (pipx install zizmor); CI still runs it"; return 0; fi
  zizmor --no-progress .github/workflows
}

step "secrets (gitleaks $gitleaks_version)"; run secrets secrets
step "osv (OSV-Scanner $osv_version)";      run osv osv
step "dependencies (cargo-deny)";           run deps deps
step "workflows (zizmor)";                  run workflows workflows

if [ "$mode" = all ]; then
  step "Rust tests"
  run "rust tests" cargo test --locked -p keylo-core -p keylo-platform -p keylo-cli
  step "App type check"
  run "app type check" bash -c 'cd app && npx tsc --noEmit -p .'
  base=$(git merge-base HEAD origin/main 2>/dev/null || echo HEAD)
  if { git diff --name-only "$base"; git ls-files --others --exclude-standard; } | grep -qE '^site/|^crates/keylo-cli/src/help\.rs$'; then
    step "Docs build and links"
    run "docs" bash -c 'cd site && npm run build && npm run check:links'
  fi
fi

echo
if [ ${#failed[@]} -gt 0 ]; then
  echo "Failed: ${failed[*]}. Fix these before opening or pushing the pull request."
  exit 1
fi
echo "All checks passed."

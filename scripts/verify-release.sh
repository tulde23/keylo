#!/usr/bin/env bash
# Checks a published Keylo release against this repository's source. Run it from a clone of
# github.com/tulde23/keylo, with the GitHub CLI (gh) signed in:
#
#   scripts/verify-release.sh 2.5.157            # every file in the release
#   scripts/verify-release.sh 2.5.157 '*browser*' # only the files matching a pattern
#
# It downloads the release into a temporary folder (or KEYLO_VERIFY_DIR) and checks, for each file:
#   1. its SHA-256 against the release's SHA256SUMS.txt;
#   2. its build provenance: built by this repository's release workflow, from the release's commit
#      (gh attestation verify, with the release's own keylo-<v>.intoto.jsonl);
# and then rebuilds what can be rebuilt byte for byte from the release's commit and compares:
#   3. keylo_recover.py, the backup reader: the file in the repository, unchanged;
#   4. the browser extension zips: every file inside, rebuilt with browser/package.sh.
# The apps and the keylo command can't be rebuilt byte for byte yet: see
# https://keylo.dev/docs/security/verify-a-release/ for why, and for rebuilding them yourself.
# Exits non-zero when anything doesn't match.
set -euo pipefail

version="${1:?usage: scripts/verify-release.sh VERSION [PATTERN]}"
version="${version#v}"
pattern="${2:-*}"
tag="v$version"
repo=tulde23/keylo
root="$(cd "$(dirname "$0")/.." && pwd)"
work="${KEYLO_VERIFY_DIR:-$(mktemp -d)}"
mkdir -p "$work/release"
failed=0
ok() { printf '  ok    %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; failed=1; }
sha256() { if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1; }

command -v gh >/dev/null || { echo "verify-release: needs the GitHub CLI (gh)" >&2; exit 2; }
command -v unzip >/dev/null || { echo "verify-release: needs unzip" >&2; exit 2; }

echo "Keylo $version: downloading into $work/release"
gh release download "$tag" --repo "$repo" --dir "$work/release" --clobber \
  --pattern "$pattern" --pattern SHA256SUMS.txt --pattern "keylo-$version.intoto.jsonl"
commit=$(gh api "repos/$repo/commits/$tag" --jq .sha)
echo "Built from commit $commit"

echo
echo "1. Checksums (SHA256SUMS.txt)"
sums="$work/release/SHA256SUMS.txt"
for f in "$work/release"/*; do
  name=$(basename "$f")
  [ "$name" = SHA256SUMS.txt ] && continue
  want=$(awk -v f="$name" '$2 == f || $2 == "*" f { print $1 }' "$sums")
  if [ -z "$want" ]; then
    # The attestation file is made after the checksums, so it isn't listed.
    [ "$name" = "keylo-$version.intoto.jsonl" ] && continue
    bad "$name: not in SHA256SUMS.txt"
  elif [ "$(sha256 "$f")" = "$want" ]; then ok "$name"; else bad "$name: SHA-256 differs"; fi
done

echo
echo "2. Build provenance (gh attestation verify)"
bundle="$work/release/keylo-$version.intoto.jsonl"
for f in "$work/release"/*; do
  name=$(basename "$f")
  [ "$name" = "keylo-$version.intoto.jsonl" ] && continue
  args=(attestation verify "$f" --repo "$repo" --signer-workflow "$repo/.github/workflows/release.yml" --source-digest "$commit")
  [ -f "$bundle" ] && args+=(--bundle "$bundle")
  if gh "${args[@]}" >/dev/null 2>&1; then ok "$name"; else bad "$name: no matching attestation from release.yml at $commit"; fi
done

echo
echo "3 and 4. Rebuilt from the source at $tag"
src="$work/source"
rm -rf "$src"
mkdir -p "$src"
if git -C "$root" cat-file -e "$commit^{commit}" 2>/dev/null || git -C "$root" fetch --quiet origin "refs/tags/$tag:refs/tags/$tag"; then
  # The commit's exact bytes: no line-ending conversion (core.autocrlf on Windows would add CRs).
  git -C "$root" -c core.autocrlf=false -c core.eol=lf archive "$commit" | tar -x -C "$src"
else
  bad "couldn't get commit $commit into this clone"
fi

recover="$work/release/keylo_recover.py"
if [ -f "$recover" ] && [ -f "$src/tools/keylo-recover/keylo_recover.py" ]; then
  if cmp -s "$recover" "$src/tools/keylo-recover/keylo_recover.py"; then ok "keylo_recover.py: identical to the source"
  else bad "keylo_recover.py: differs from the source"; fi
fi

if compgen -G "$work/release/keylo-$version-browser-*.zip" >/dev/null && [ -f "$src/browser/package.sh" ]; then
  mkdir -p "$work/rebuilt"
  bash "$src/browser/package.sh" "$version" "$work/rebuilt" >/dev/null
  for z in "$work/release"/keylo-"$version"-browser-*.zip; do
    name=$(basename "$z")
    a="$work/unzip/published/$name" b="$work/unzip/rebuilt/$name"
    rm -rf "$a" "$b"
    mkdir -p "$a" "$b"
    unzip -q "$z" -d "$a"
    unzip -q "$work/rebuilt/$name" -d "$b"
    # A zip stores times and the order of its files, so compare what's inside, file by file.
    if diff -r "$a" "$b" >/dev/null; then ok "$name: every file identical to a rebuild"
    else bad "$name: differs from a rebuild ($(diff -rq "$a" "$b" | head -3 | tr '\n' ' '))"; fi
  done
fi

echo
if [ "$failed" = 0 ]; then echo "Everything checked matches."; else echo "Some checks failed (see FAIL above)."; fi
echo "Files are in $work"
exit "$failed"

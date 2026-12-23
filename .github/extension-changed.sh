#!/usr/bin/env bash
# Prints "true" when the browser extension changed since it was last sent to the stores, else
# "false". It goes out with an app release (tag v<version>, release.yml) or on its own (tag
# extension-v<version>, browser-extension.yml); whichever came last is what the stores have.
#
# Usage: .github/extension-changed.sh COMMIT [EXTRA_PATH]
#   EXTRA_PATH  one more file that counts as the extension (Firefox's manifest, for Firefox)
# Needs GH_TOKEN and GITHUB_REPOSITORY.
set -euo pipefail
sha="${1:?commit}"
extra="${2:-}"

# Whether files under browser/extension/ (or EXTRA_PATH) changed between REF and the commit.
# GitHub lists at most 300 files: more counts as changed.
changed_since() {
  local files
  files=$(gh api "repos/$GITHUB_REPOSITORY/compare/$1...$sha" --jq 'if (.files | length) >= 300 then "browser/extension/(many)" else .files[].filename end')
  printf '%s\n' "$files" | grep -q -e '^browser/extension/' ${extra:+-e "^${extra//./\\.}\$"}
}

release=$(gh release view --repo "$GITHUB_REPOSITORY" --json tagName --jq .tagName 2>/dev/null || true)
own=$(gh api "repos/$GITHUB_REPOSITORY/git/matching-refs/tags/extension-v" --jq '.[].ref | sub("^refs/tags/"; "")' 2>/dev/null \
  | sort -V | tail -1 || true)

# Changed since both: since the newer of the two, whichever that is.
for ref in $release $own; do
  if ! changed_since "$ref"; then
    echo false
    exit 0
  fi
done
echo true

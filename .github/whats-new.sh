#!/usr/bin/env bash
# Prints what a release brings, for its GitHub release notes and the app's update prompt.
#
# A release can carry more than one pull request: a release run that failed, a merge that only
# touched paths that don't start a release, or a run started by hand all leave their pull requests
# to the next release. So this covers every commit since the latest published release, up to <sha>.
# For each pull request among them, oldest first:
#   - its "## What's new" section;
#   - nothing, if that section is there but empty (a docs-only or CI-only change);
#   - its title, if it has no such section.
# Commits that aren't from a pull request (version bumps) are left out. If that leaves nothing,
# it prints <sha>'s first line.
#
# Usage: whats-new.sh <sha> [<previous tag>]   (needs GH_TOKEN and GITHUB_REPOSITORY)
set -euo pipefail
sha="$1"
repo="repos/$GITHUB_REPOSITORY"
prev="${2:-$(gh release view -R "$GITHUB_REPOSITORY" --json tagName --jq .tagName 2>/dev/null || true)}"

commits=""
if [ -n "$prev" ]; then
  # gh prints an error's body on stdout, so a failed call must count as no answer.
  commits=$(gh api "$repo/compare/$prev...$sha" --jq '.commits[].sha' 2>/dev/null) || commits=""
fi
[ -n "$commits" ] || commits="$sha"

# The lines under "## What's new" (any capitalization, straight or curly apostrophe) up to the next
# "## " heading, without the template's <!-- comments -->, its placeholder "-" lines, or blank lines
# at either end. Prints "absent" if the body has no such heading.
section() {
  tr -d '\r' | sed "s/’/'/g" | perl -0pe 's/<!--.*?-->//gs' | awk '
    /^## / { if (inside) { inside = 0; done = 1 } else if (!done && tolower($0) ~ /^## what.s new[ \t]*$/) { inside = 1; found = 1; next } }
    inside && $0 !~ /^[ \t]*-[ \t]*$/ { print }
    END { if (!found) print "absent" }
  ' | sed -e '/./,$!d' | tac | sed -e '/./,$!d' | tac
}

out=""
seen=" "
for c in $commits; do
  pr=$(gh api "$repo/commits/$c/pulls" --jq '.[0].number // empty' 2>/dev/null) || pr=""
  [ -n "$pr" ] || continue
  case "$seen" in *" $pr "*) continue ;; esac
  seen="$seen$pr "
  text=$(gh api "$repo/pulls/$pr" --jq '.body // ""' | section)
  if [ "$text" = "absent" ]; then
    text="- $(gh api "$repo/pulls/$pr" --jq .title) (#$pr)"
  fi
  [ -n "$text" ] || continue
  out="$out$text"$'\n'
done

if [ -n "$out" ]; then
  printf '%s' "$out"
else
  printf -- '- %s\n' "$(gh api "$repo/commits/$sha" --jq '.commit.message | split("\n")[0]')"
fi

#!/usr/bin/env bash
# Prints what a release brings, for its GitHub release notes and the app's update prompt: the
# "## What's new" section of the pull request merged as <sha>, or that pull request's title, or the
# commit's first line. Usage: whats-new.sh <sha>   (needs GH_TOKEN and GITHUB_REPOSITORY)
set -euo pipefail
sha="$1"
api="repos/$GITHUB_REPOSITORY/commits/$sha/pulls"
number=$(gh api "$api" --jq '.[0].number // empty' 2>/dev/null || true)
if [ -n "$number" ]; then
  # The lines under "## What's new" (any capitalization, straight or curly apostrophe) up to the
  # next "## " heading, without blank lines at either end.
  section=$(gh api "$api" --jq '.[0].body // ""' | tr -d '\r' | sed "s/’/'/g" | awk '
    /^## / { if (inside) exit; if (tolower($0) ~ /^## what.s new[ \t]*$/) { inside = 1; next } }
    inside { print }
  ' | sed -e '/./,$!d' | tac | sed -e '/./,$!d' | tac)
  if [ -n "$section" ]; then
    printf '%s\n' "$section"
    exit 0
  fi
  printf -- '- %s (#%s)\n' "$(gh api "$api" --jq '.[0].title')" "$number"
  exit 0
fi
printf -- '- %s\n' "$(git log -1 --format=%s "$sha")"

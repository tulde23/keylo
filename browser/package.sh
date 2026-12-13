#!/usr/bin/env bash
# Packages the browser extension for a release, each with the release's version in its manifest:
#   keylo-<v>-browser-chrome.zip        Chrome, Edge, Brave and other Chromium browsers: load unpacked.
#                                       Its manifest keeps the "key" that fixes the extension's id.
#   keylo-<v>-browser-chrome-store.zip  the upload for the Chrome Web Store and Microsoft Edge
#                                       Add-ons: the same without "key" (the stores refuse it).
#   keylo-<v>-browser-firefox.zip       Firefox's manifest: the upload for Firefox Add-ons (AMO).
# Every zip has manifest.json at its root. See browser/store/README.md for the uploads.
# Usage: browser/package.sh VERSION OUT_DIR
set -euo pipefail
version="${1:?version}"
out="$(cd "${2:?out dir}" && pwd)"
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Chrome takes one to four dot-separated numbers, each up to 65535; Firefox the same here.
if ! [[ "$version" =~ ^[0-9]{1,5}(\.[0-9]{1,5}){0,3}$ ]]; then
  echo "package.sh: '$version' isn't a version the browsers take (like 2.5.140)" >&2
  exit 1
fi
py=python3; command -v python3 >/dev/null || py=python

for target in chrome chrome-store firefox; do
  dir="$work/$target"
  mkdir -p "$dir"
  cp -r "$here/extension/." "$dir/"
  if [ "$target" = firefox ]; then cp "$here/manifest.firefox.json" "$dir/manifest.json"; fi
  "$py" - "$dir/manifest.json" "$version" "$target" <<'PY'
import json, sys
path, version, target = sys.argv[1:4]
with open(path, encoding="utf-8") as f:
    m = json.load(f)
m["version"] = version
if target != "chrome":
    # The stores give the extension its id; a manifest "key" is only for loading it unpacked.
    m.pop("key", None)
with open(path, "w", encoding="utf-8", newline="\n") as f:
    json.dump(m, f, indent=2, ensure_ascii=False)
    f.write("\n")
PY
  zipfile="$out/keylo-$version-browser-$target.zip"
  rm -f "$zipfile"
  if command -v zip >/dev/null; then
    (cd "$dir" && zip -qrX "$zipfile" .)
  else
    "$py" -c "import shutil, sys; shutil.make_archive(sys.argv[1], 'zip', sys.argv[2])" "${zipfile%.zip}" "$dir"
  fi
done
echo "Packaged keylo-$version-browser-{chrome,chrome-store,firefox}.zip"

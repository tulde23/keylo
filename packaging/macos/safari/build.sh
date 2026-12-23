#!/usr/bin/env bash
# Builds KeyloSafari.appex: the app extension that carries Keylo's web extension into Safari, for
# Keylo.app/Contents/PlugIns. Its Resources hold the web extension (browser/extension), with Safari's
# manifest made from Chrome's here, so the two can't drift apart.
#
# Usage: packaging/macos/safari/build.sh OUT_DIR [VERSION] [SIGN_IDENTITY]
#   With SIGN_IDENTITY ("-" for a build signed on this Mac only), it's signed with its entitlements.
#   The release workflow signs it itself, before Keylo.app.
set -euo pipefail
out="$(mkdir -p "${1:?out dir}" && cd "$1" && pwd)"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
version="${2:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)}"
identity="${3:-}"

appex="$out/KeyloSafari.appex"
rm -rf "$appex"
mkdir -p "$appex/Contents/MacOS" "$appex/Contents/Resources"
sed "s/__VERSION__/$version/g" "$here/Info.plist" > "$appex/Contents/Info.plist"

# An app extension's entry point is NSExtensionMain, which loads the principal class (Info.plist).
# For macOS 14 and later, whatever macOS builds it (swiftc's default is the building Mac's version).
swiftc -O -target "$(uname -m)-apple-macos14.0" -module-name KeyloSafari -parse-as-library -application-extension \
  "$here/SafariWebExtensionHandler.swift" "$here/../KeyloLink.swift" -o "$appex/Contents/MacOS/KeyloSafari" \
  -framework SafariServices -framework AppKit -framework Security \
  -Xlinker -e -Xlinker _NSExtensionMain

cp -R "$root/browser/extension/." "$appex/Contents/Resources/"
python3 - "$appex/Contents/Resources/manifest.json" "$version" <<'PY'
import json, sys
path, version = sys.argv[1], sys.argv[2]
m = json.load(open(path))
# Chrome-only: the key fixing Chrome's extension id, and Chrome's minimum version.
for k in ("key", "minimum_chrome_version"):
    m.pop(k, None)
for w in m.get("web_accessible_resources", []):
    w.pop("use_dynamic_url", None)
m["version"] = version
m["browser_specific_settings"] = {"safari": {"strict_min_version": "18.4"}}
json.dump(m, open(path, "w"), indent=2)
PY

if [ -n "$identity" ]; then
  stamp=--timestamp; [ "$identity" = "-" ] && stamp=--timestamp=none
  codesign --force "$stamp" --options runtime --sign "$identity" \
    --identifier io.github.tulde23.keylo.safari --entitlements "$here/KeyloSafari.entitlements" "$appex"
fi
echo "Built $appex"

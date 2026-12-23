#!/usr/bin/env bash
# Builds KeyloAutoFill.appex: the app extension that makes Keylo one of the Mac's password AutoFill
# providers, for Keylo.app/Contents/PlugIns.
#
# Usage: packaging/macos/autofill/build.sh OUT_DIR [VERSION] [SIGN_IDENTITY] [PROFILE]
#   With SIGN_IDENTITY ("-" for a build signed on this Mac only), it's signed with its entitlements.
#   PROFILE: the app extension's Developer ID provisioning profile (.provisionprofile), embedded
#   before signing. The AutoFill entitlement is restricted: without a profile that grants it,
#   macOS won't run the extension, so the release adds it to Keylo.app only when it has the profiles
#   (see .github/workflows/release.yml). A build signed with "-" gets no AutoFill entitlement.
set -euo pipefail
out="$(mkdir -p "${1:?out dir}" && cd "$1" && pwd)"
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../../.." && pwd)"
version="${2:-$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)}"
identity="${3:-}"
profile="${4:-}"

appex="$out/KeyloAutoFill.appex"
rm -rf "$appex"
mkdir -p "$appex/Contents/MacOS" "$appex/Contents/Resources"
sed "s/__VERSION__/$version/g" "$here/Info.plist" > "$appex/Contents/Info.plist"

# For macOS 14 and later, whatever macOS builds it (swiftc's default is the building Mac's version).
swiftc -O -target "$(uname -m)-apple-macos14.0" -module-name KeyloAutoFill -parse-as-library -application-extension \
  "$here/CredentialProviderViewController.swift" "$here/../KeyloLink.swift" -o "$appex/Contents/MacOS/KeyloAutoFill" \
  -framework AuthenticationServices -framework AppKit -framework Security \
  -Xlinker -e -Xlinker _NSExtensionMain

if [ -n "$profile" ]; then
  cp "$profile" "$appex/Contents/embedded.provisionprofile"
fi
if [ -n "$identity" ]; then
  entitlements="$here/KeyloAutoFill.entitlements"
  stamp=--timestamp
  if [ "$identity" = "-" ]; then
    # Signed on this Mac: only the sandbox and the app group (the restricted entitlements need a profile).
    stamp=--timestamp=none
    entitlements="$out/KeyloAutoFill-local.entitlements"
    /usr/libexec/PlistBuddy -x -c "Print" "$here/KeyloAutoFill.entitlements" > "$entitlements"
    for key in com.apple.developer.authentication-services.autofill-credential-provider com.apple.application-identifier com.apple.developer.team-identifier; do
      /usr/libexec/PlistBuddy -c "Delete :$key" "$entitlements"
    done
  fi
  codesign --force "$stamp" --options runtime --sign "$identity" \
    --identifier io.github.tulde23.keylo.autofill --entitlements "$entitlements" "$appex"
fi
echo "Built $appex"

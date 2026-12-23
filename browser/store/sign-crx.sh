#!/usr/bin/env bash
# Signs the Chrome Web Store upload for "Verified CRX uploads": the store then takes only uploads
# signed with this key, so a stolen Google account alone can't publish a version of Keylo.
#
# The private key lives only in Keylo (keylo/chrome-web-store-signing-key, with an offline backup).
# `keylo run --file` writes it to a private temporary file for Chrome's packer and deletes it when
# the packer exits; it's never printed and never in this repo. Its public half is
# chrome-store-public-key.pem beside this script, and the signed file is checked against it.
#
# Usage: browser/store/sign-crx.sh [STORE_ZIP] [OUT_DIR]
#   STORE_ZIP  keylo-<v>-browser-chrome-store.zip from a release. Without it, the extension in this
#              checkout is packaged first (browser/package.sh, with the latest release's version).
#   OUT_DIR    where keylo-<v>-browser-chrome-store.crx goes (default: the zip's folder).
# Settings: CHROME (the browser to pack with: Chrome, Edge, Brave or Chromium; found if unset),
#           KEYLO_CRX_KEY (the secret's name, default keylo/chrome-web-store-signing-key),
#           CRX_KEY_FILE (for CI: sign with this key file instead, with OpenSSL; no Keylo, no browser.
#           browser-stores.yml uses it, from the CWS_CRX_PRIVATE_KEY secret).
set -euo pipefail
key_name="${KEYLO_CRX_KEY:-keylo/chrome-web-store-signing-key}"
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
public="$here/chrome-store-public-key.pem"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
py=python3; command -v python3 >/dev/null && python3 -c '' 2>/dev/null || py=python
# Windows programs (Chrome, keylo) need Windows paths; Git Bash has cygpath, macOS and Linux don't.
native() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else printf '%s' "$1"; fi; }

zip="${1:-}"
if [ -z "$zip" ]; then
  version="$(git -C "$repo" describe --tags --abbrev=0 | sed 's/^v//')"
  mkdir "$work/pkg"
  bash "$repo/browser/package.sh" "$version" "$work/pkg"
  zip="$work/pkg/keylo-$version-browser-chrome-store.zip"
  out="${2:-.}"
else
  out="${2:-$(dirname "$zip")}"
fi
[ -f "$zip" ] || { echo "sign-crx.sh: no file '$zip'" >&2; exit 1; }
out="$(cd "$out" && pwd)"

ext="$work/keylo-extension"
mkdir "$ext"
"$py" - "$zip" "$ext" <<'PY'
import json, sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
z.extractall(sys.argv[2])
m = json.loads(z.read("manifest.json"))
if "key" in m:
    sys.exit("sign-crx.sh: this zip's manifest has a \"key\": use the -chrome-store.zip, not the load-unpacked one")
PY
version="$("$py" -c 'import json,sys; print(json.load(open(sys.argv[1]))["version"])' "$ext/manifest.json")"

crx="$work/keylo-extension.crx"
if [ -n "${CRX_KEY_FILE:-}" ]; then
  # CI: build the CRX3 ourselves. The header holds the public key, the extension id derived from it,
  # and an RSA SHA-256 signature over the signed data and the zip, which is the archive unchanged.
  [ -f "$CRX_KEY_FILE" ] || { echo "sign-crx.sh: no key file '$CRX_KEY_FILE'" >&2; exit 1; }
  echo "Signing keylo $version with the key in CRX_KEY_FILE..."
  "$py" - "$zip" "$CRX_KEY_FILE" "$crx" "$work" <<'PY2'
import hashlib, struct, subprocess, sys
zip_path, key, out, work = sys.argv[1:5]
archive = open(zip_path, "rb").read()
spki = subprocess.run(["openssl", "pkey", "-in", key, "-pubout", "-outform", "DER"],
                      check=True, capture_output=True).stdout

def varint(n):
    b = bytearray()
    while True:
        if n < 0x80:
            b.append(n); return bytes(b)
        b.append((n & 0x7F) | 0x80); n >>= 7

def field(num, value):
    return varint(num << 3 | 2) + varint(len(value)) + value

signed = field(1, hashlib.sha256(spki).digest()[:16])  # SignedData.crx_id
blob = b"CRX3 SignedData\x00" + struct.pack("<I", len(signed)) + signed + archive
open(f"{work}/to-sign.bin", "wb").write(blob)
signature = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key, f"{work}/to-sign.bin"],
                           check=True, capture_output=True).stdout
header = field(2, field(1, spki) + field(2, signature)) + field(10000, signed)
with open(out, "wb") as f:
    f.write(b"Cr24" + struct.pack("<II", 3, len(header)) + header + archive)
PY2
else
browser="${CHROME:-}"
if [ -z "$browser" ]; then
  for b in \
    "/c/Program Files/Google/Chrome/Application/chrome.exe" \
    "/c/Program Files (x86)/Google/Chrome/Application/chrome.exe" \
    "/c/Program Files (x86)/Microsoft/Edge/Application/msedge.exe" \
    "/c/Program Files/Microsoft/Edge/Application/msedge.exe" \
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge" \
    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser" \
    "$(command -v google-chrome || true)" "$(command -v chromium || true)" "$(command -v chromium-browser || true)" \
    "$(command -v microsoft-edge || true)"; do
    if [ -n "$b" ] && [ -x "$b" ]; then browser="$b"; break; fi
  done
fi
[ -n "$browser" ] || { echo "sign-crx.sh: no Chrome, Edge, Brave or Chromium found; set CHROME to one" >&2; exit 1; }

# Chrome's own packer makes the CRX. A fresh profile folder keeps it from handing the job to a
# browser that's already open. The inner shell reads the key's path from CRX_KEY, set by keylo.
mkdir "$work/profile"
echo "Signing keylo $version with $key_name (Keylo asks you to approve)..."
keylo run --file CRX_KEY="$key_name" -- "$BASH" -c \
  'exec "$0" --user-data-dir="$1" --no-first-run --no-default-browser-check --pack-extension="$2" --pack-extension-key="$CRX_KEY"' \
  "$browser" "$(native "$work/profile")" "$(native "$ext")" 2>/dev/null || true
[ -f "$crx" ] || { echo "sign-crx.sh: Chrome didn't make the CRX (was the approval denied?)" >&2; exit 1; }
if [ -f "$work/keylo-extension.pem" ]; then
  echo "sign-crx.sh: Chrome made a new key instead of using Keylo's; not using this file" >&2
  exit 1
fi
fi

# Check the file: a CRX3, signed by exactly the key whose public half is in this repo, with a
# signature that verifies, over the same files as the zip.
"$py" - "$crx" "$public" "$work" <<'PY'
import base64, hashlib, struct, subprocess, sys, zipfile, io
crx, public, work = sys.argv[1:4]
data = open(crx, "rb").read()
if data[:4] != b"Cr24" or struct.unpack("<I", data[4:8])[0] != 3:
    sys.exit("sign-crx.sh: not a CRX3 file")
hlen = struct.unpack("<I", data[8:12])[0]
header, archive = data[12:12 + hlen], data[12 + hlen:]

def fields(buf):
    i = 0
    while i < len(buf):
        def varint():
            nonlocal i
            shift = value = 0
            while True:
                b = buf[i]; i += 1
                value |= (b & 0x7F) << shift; shift += 7
                if b < 0x80: return value
        tag = varint(); num, kind = tag >> 3, tag & 7
        if kind != 2: sys.exit("sign-crx.sh: unexpected CRX header")
        n = varint(); yield num, buf[i:i + n]; i += n

proofs, signed = [], None
for num, value in fields(header):
    if num == 2:  # sha256_with_rsa
        p = dict(fields(value)); proofs.append((p.get(1), p.get(2)))
    elif num == 3:
        sys.exit("sign-crx.sh: unexpected ECDSA proof")
    elif num == 10000:
        signed = value
pem = open(public).read()
want = base64.b64decode("".join(l for l in pem.splitlines() if "-----" not in l))
if len(proofs) != 1 or proofs[0][0] != want or signed is None:
    sys.exit("sign-crx.sh: the CRX isn't signed by Keylo's Chrome Web Store key alone")
blob = b"CRX3 SignedData\x00" + struct.pack("<I", len(signed)) + signed + archive
open(f"{work}/signed.bin", "wb").write(blob)
open(f"{work}/signature.bin", "wb").write(proofs[0][1])
r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", public, "-signature",
                    f"{work}/signature.bin", f"{work}/signed.bin"], capture_output=True, text=True)
if r.returncode != 0:
    sys.exit("sign-crx.sh: the signature doesn't verify: " + r.stdout + r.stderr)
names = sorted(n for n in zipfile.ZipFile(io.BytesIO(archive)).namelist() if not n.endswith("/"))
print(f"Checked: CRX3, signed by the key in chrome-store-public-key.pem, signature verifies, {len(names)} files.")
PY

dest="$out/keylo-$version-browser-chrome-store.crx"
mv "$crx" "$dest"
echo "Upload this to the Chrome Web Store: $dest"

#!/usr/bin/env bash
# Builds the command-only Linux packages: the keylo command without the desktop app, so no WebKit or
# GTK. For servers, CI runners and containers.
#   packaging/linux/cli-packages.sh <version> <x64|arm64> <keylo binary> <out dir>
# Writes to <out dir>:
#   keylo-cli-<v>-linux-<x64|arm64>.tar.gz     keylo, install.sh, the polkit policy
#   keylo-cli_<v>_<amd64|arm64>.deb            /usr/bin/keylo and the polkit policy
#   keylo-cli-<v>-1.<x86_64|aarch64>.rpm       the same
# The full Keylo package already has the command, so each conflicts with it: install one or the other.
# Needs dpkg-deb and dpkg-shlibdeps (dpkg-dev), and rpmbuild (the rpm package on Ubuntu).
set -euo pipefail
version=$1 arch=$2 bin=$3 out=$4
here=$(cd "$(dirname "$0")" && pwd)
policy=$here/io.github.tulde23.keylo.policy
case $arch in
  x64) deb_arch=amd64 rpm_arch=x86_64 ;;
  arm64) deb_arch=arm64 rpm_arch=aarch64 ;;
  *) echo "unknown arch: $arch" >&2; exit 1 ;;
esac
summary="Keylo's command line: your secrets for scripts, servers and CI, without the desktop app"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$out"

# The tarball: install.sh installs just the command when there's no app beside it.
name=keylo-cli-$version-linux-$arch
mkdir -p "$work/$name"
cp "$bin" "$work/$name/keylo"
cp "$here/install.sh" "$policy" "$work/$name/"
chmod +x "$work/$name/keylo" "$work/$name/install.sh"
tar -czf "$out/$name.tar.gz" -C "$work" "$name"

# The .deb, its library dependencies worked out from the binary.
root=$work/deb
install -Dm755 "$bin" "$root/usr/bin/keylo"
install -Dm644 "$policy" "$root/usr/share/polkit-1/actions/io.github.tulde23.keylo.policy"
mkdir -p "$work/shlibs/debian" "$root/DEBIAN"
printf 'Source: keylo-cli\n\nPackage: keylo-cli\nArchitecture: any\n' > "$work/shlibs/debian/control"
depends=$(cd "$work/shlibs" && dpkg-shlibdeps -O "$root/usr/bin/keylo" 2>/dev/null | sed -n 's/^shlibs:Depends=//p')
cat > "$root/DEBIAN/control" <<EOF
Package: keylo-cli
Version: $version
Architecture: $deb_arch
Maintainer: Admonis LLC
Depends: ${depends:-libc6}
Conflicts: keylo
Section: utils
Priority: optional
Homepage: https://keylo.dev
Description: $summary
 The keylo command alone. Use it on a server or in CI with a headless vault
 (keylo headless), or anywhere you don't need the Keylo app.
EOF
dpkg-deb --root-owner-group --build "$root" "$out/keylo-cli_${version}_${deb_arch}.deb"

# The .rpm. rpmbuild works out the library dependencies itself.
top=$work/rpm
mkdir -p "$top/SOURCES" "$top/SPECS"
cp "$bin" "$top/SOURCES/keylo"
cp "$policy" "$top/SOURCES/"
cat > "$top/SPECS/keylo-cli.spec" <<EOF
%global debug_package %{nil}
%global _build_id_links none
Name: keylo-cli
Version: $version
Release: 1
Summary: $summary
License: BUSL-1.1
URL: https://keylo.dev
Conflicts: Keylo
Source0: keylo
Source1: io.github.tulde23.keylo.policy

%description
The keylo command alone. Use it on a server or in CI with a headless vault
(keylo headless), or anywhere you don't need the Keylo app.

%install
install -Dm755 %{SOURCE0} %{buildroot}/usr/bin/keylo
install -Dm644 %{SOURCE1} %{buildroot}/usr/share/polkit-1/actions/io.github.tulde23.keylo.policy

%files
/usr/bin/keylo
/usr/share/polkit-1/actions/io.github.tulde23.keylo.policy
EOF
rpmbuild --quiet -bb --target "$rpm_arch" --define "_topdir $top" "$top/SPECS/keylo-cli.spec"
cp "$top/RPMS/$rpm_arch/keylo-cli-$version-1.$rpm_arch.rpm" "$out/"
ls -l "$out"/keylo-cli*

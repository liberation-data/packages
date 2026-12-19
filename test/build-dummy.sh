#!/usr/bin/env bash
# Builds the dummy product's packages for test/e2e.sh, the way the real ones are laid out: the app under a folder of
# /opt whose name has a space, and the installed-by-package marker in /usr/share/<package>/.
#
#   [PKG=name] [ASSET=name] [PREFIX=/opt/...] [DEPENDS=deb-relation REQUIRES=rpm-relation] [FORMER=name] \
#     build-dummy.sh <release folder> <version> [--no-marker | --obsoletes | --latin1]
# (--obsoletes: the .rpm obsoletes another package, which publish.py must refuse; --latin1: the .deb's description has
# a byte that isn't UTF-8, which publish.py must skip) writes <release folder>/<PKG>-linux-amd64.deb and
# <PKG>-linux-x86_64.rpm (PKG: ld-selftest; ASSET names the files instead of PKG). Each provides its line,
# <PKG>-<major>.<minor>, at its version, as a product others depend on does, unless PKG is a line's own name
# (ld-line-1.0); DEPENDS and REQUIRES make it depend on another (e.g. 'ld-selftest-1.0 (>= 1.0.1)' and
# 'ld-selftest-1.0 >= 1.0.1'). FORMER names a former name of the package, as a rename does: the .deb Conflicts, Breaks and
# Replaces it, the .rpm Obsoletes and Conflicts with it. Needs dpkg-deb and rpmbuild.
set -euo pipefail
out=${1:?usage: build-dummy.sh <release folder> <version> [--no-marker | --obsoletes | --latin1]}
version=${2:?version}
marker=yes
[ "${3:-}" = --no-marker ] && marker=no
obsoletes=no
[ "${3:-}" = --obsoletes ] && obsoletes=yes
latin1=no
[ "${3:-}" = --latin1 ] && latin1=yes
pkg=${PKG:-ld-selftest}
asset=${ASSET:-$pkg}
prefix=${PREFIX:-/opt/LD Selftest}
line=$pkg-$(cut -d. -f1-2 <<<"$version")
[[ ! "$pkg" =~ -[0-9]+\.[0-9]+$ ]] || line=
mkdir -p "$out"
scratch=$(mktemp -d)

# .deb
root=$scratch/deb
mkdir -p "$root/DEBIAN" "$root$prefix"
printf '%s\n' "$version" > "$root$prefix/VERSION"
if [ $marker = yes ]; then
  mkdir -p "$root/usr/share/$pkg"
  printf 'manager=apt\npackage=%s\nprefix=%s\nsetup=https://packages.liberation-data.com\n' "$pkg" "$prefix" \
    > "$root/usr/share/$pkg/installed-by-package"
fi
provides=
[ -z "$line" ] || provides="Provides: $line (= $version)
"
cat > "$root/DEBIAN/control" <<CONTROL
Package: $pkg
Version: $version
Architecture: amd64
${provides}Maintainer: Package repository self-test <packages@liberation-data.com>
Description: Package repository self-test
 A dummy package for the package repository's end-to-end test.
CONTROL
[ -z "${DEPENDS:-}" ] || printf 'Depends: %s\n' "$DEPENDS" >> "$root/DEBIAN/control"
[ -z "${FORMER:-}" ] || printf 'Conflicts: %s\nBreaks: %s\nReplaces: %s\n' "$FORMER" "$FORMER" "$FORMER" >> "$root/DEBIAN/control"
[ $latin1 = no ] || printf ' Caf\xe9.\n' >> "$root/DEBIAN/control"
dpkg-deb --root-owner-group --build "$root" "$out/$asset-linux-amd64.deb" >/dev/null

# .rpm
top=$scratch/rpm
mkdir -p "$top/SPECS"
{
  echo "%global debug_package %{nil}"
  echo "%global __os_install_post %{nil}"
  echo "Name: $pkg"
  echo "Version: $version"
  echo "Release: 1"
  echo "Summary: Package repository self-test"
  echo "License: Apache-2.0"
  echo "BuildArch: x86_64"
  [ -z "$line" ] || echo "Provides: $line = %{version}-%{release}"
  [ -z "${REQUIRES:-}" ] || echo "Requires: $REQUIRES"
  [ $obsoletes = no ] || echo "Obsoletes: other-product"
  [ -z "${FORMER:-}" ] || printf 'Obsoletes: %s\nConflicts: %s\n' "$FORMER" "$FORMER"
  echo "%description"
  echo "A dummy package for the package repository's end-to-end test."
  echo "%install"
  echo "mkdir -p \"%{buildroot}$prefix\""
  echo "echo $version > \"%{buildroot}$prefix/VERSION\""
  if [ $marker = yes ]; then
    echo "mkdir -p %{buildroot}/usr/share/$pkg"
    # shellcheck disable=SC2028  # the \n are for the spec's printf
    echo "printf 'manager=dnf\\npackage=$pkg\\nprefix=$prefix\\nsetup=https://packages.liberation-data.com\\n' > %{buildroot}/usr/share/$pkg/installed-by-package"
  fi
  echo "%files"
  echo "\"$prefix\""
  [ $marker = yes ] && echo "/usr/share/$pkg"
  true
} > "$top/SPECS/$pkg.spec"
rpmbuild --quiet -bb --define "_topdir $top" "$top/SPECS/$pkg.spec"
cp "$top/RPMS/x86_64/$pkg-$version-1.x86_64.rpm" "$out/$asset-linux-x86_64.rpm"
echo "Built $pkg $version in $out"

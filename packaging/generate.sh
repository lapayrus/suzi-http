#!/bin/sh
# Write the Homebrew formula (suzi.rb) and the AUR files (PKGBUILD, SRCINFO) for a release, with
# the checksums from its SHA256SUMS. The release workflow attaches them to the GitHub Release.
# Usage: packaging/generate.sh <version> <SHA256SUMS> <output directory>
set -eu

[ "$#" -eq 3 ] || { echo "usage: $0 <version> <SHA256SUMS> <output directory>" >&2; exit 2; }
version=$1 sums=$2 out=$3
repo=https://github.com/lapayrus/suzi-http
description='HTTP client for .http files that keeps secrets out of its output'

# Homebrew and the AUR have no pre-releases, and a pkgver cannot contain a hyphen.
printf '%s\n' "$version" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' || {
  echo "expected a version like 2.3.0, got '$version'" >&2
  exit 1
}

# sum <target>: print the checksum of that archive; fail unless there is exactly one.
sum() {
  awk -v name="suzi-$version-$1.tar.gz" '
    $2 == name && length($1) == 64 && $1 !~ /[^0-9a-f]/ { n++; sum = $1 }
    END { if (n != 1) { print "SHA256SUMS needs one valid entry for " name > "/dev/stderr"; exit 1 } print sum }
  ' "$sums"
}

mac_arm=$(sum aarch64-apple-darwin)
mac_intel=$(sum x86_64-apple-darwin)
musl_arm=$(sum aarch64-unknown-linux-musl)
musl_intel=$(sum x86_64-unknown-linux-musl)
gnu_arm=$(sum aarch64-unknown-linux-gnu)
gnu_intel=$(sum x86_64-unknown-linux-gnu)
base=$repo/releases/download/v$version

# Linux uses the static builds: Homebrew supports systems with an older glibc than -gnu needs.
cat >"$out/suzi.rb" <<RUBY
class Suzi < Formula
  desc "$description"
  homepage "$repo"
  version "$version"
  license "MIT"

  on_macos do
    on_arm do
      url "$base/suzi-$version-aarch64-apple-darwin.tar.gz"
      sha256 "$mac_arm"
    end
    on_intel do
      url "$base/suzi-$version-x86_64-apple-darwin.tar.gz"
      sha256 "$mac_intel"
    end
  end

  on_linux do
    on_arm do
      url "$base/suzi-$version-aarch64-unknown-linux-musl.tar.gz"
      sha256 "$musl_arm"
    end
    on_intel do
      url "$base/suzi-$version-x86_64-unknown-linux-musl.tar.gz"
      sha256 "$musl_intel"
    end
  end

  def install
    bin.install "suzi"
    generate_completions_from_executable(bin/"suzi", "completions")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/suzi --version")
  end
end
RUBY

cat >"$out/PKGBUILD" <<PKGBUILD
# Generated for each release by packaging/generate.sh in $repo

pkgname=suzi-http-bin
pkgver=$version
pkgrel=1
pkgdesc='$description'
arch=('x86_64' 'aarch64')
url='$repo'
license=('MIT')
depends=('glibc' 'libgcc')
provides=('suzi-http')
conflicts=('suzi-http')
options=('!strip' '!debug')
source_x86_64=("\$url/releases/download/v\$pkgver/suzi-\$pkgver-x86_64-unknown-linux-gnu.tar.gz")
source_aarch64=("\$url/releases/download/v\$pkgver/suzi-\$pkgver-aarch64-unknown-linux-gnu.tar.gz")
sha256sums_x86_64=('$gnu_intel')
sha256sums_aarch64=('$gnu_arm')

package() {
  cd "suzi-\$pkgver-\$CARCH-unknown-linux-gnu"
  install -Dm755 suzi "\$pkgdir/usr/bin/suzi"
  install -Dm644 LICENSE "\$pkgdir/usr/share/licenses/\$pkgname/LICENSE"
  ./suzi completions bash | install -Dm644 /dev/stdin "\$pkgdir/usr/share/bash-completion/completions/suzi"
  ./suzi completions zsh | install -Dm644 /dev/stdin "\$pkgdir/usr/share/zsh/site-functions/_suzi"
  ./suzi completions fish | install -Dm644 /dev/stdin "\$pkgdir/usr/share/fish/vendor_completions.d/suzi.fish"
}
PKGBUILD

# What \`makepkg --printsrcinfo\` prints for that PKGBUILD. The AUR needs it as .SRCINFO, a name
# GitHub does not keep for release files.
tab=$(printf '\t')
cat >"$out/SRCINFO" <<SRCINFO
pkgbase = suzi-http-bin
${tab}pkgdesc = $description
${tab}pkgver = $version
${tab}pkgrel = 1
${tab}url = $repo
${tab}arch = x86_64
${tab}arch = aarch64
${tab}license = MIT
${tab}depends = glibc
${tab}depends = libgcc
${tab}provides = suzi-http
${tab}conflicts = suzi-http
${tab}options = !strip
${tab}options = !debug
${tab}source_x86_64 = $base/suzi-$version-x86_64-unknown-linux-gnu.tar.gz
${tab}sha256sums_x86_64 = $gnu_intel
${tab}source_aarch64 = $base/suzi-$version-aarch64-unknown-linux-gnu.tar.gz
${tab}sha256sums_aarch64 = $gnu_arm

pkgname = suzi-http-bin
SRCINFO

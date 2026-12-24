#!/bin/sh
# Install suzi from its GitHub Releases on Linux or macOS.
#
#   curl --proto '=https' -fsSL https://lapayrus.github.io/suzi-http/install.sh | sh
#
# Environment:
#   SUZI_VERSION      version to install, for example 2.2.0 (default: the latest release)
#   SUZI_INSTALL_DIR  directory for the binary (default: ~/.local/bin)
#
# The archive must match the release's SHA256SUMS or nothing is installed. No sudo, no shell
# profile changes. Everything runs from main, called on the last line, so a partly downloaded
# script does nothing.

set -eu

repo=https://github.com/lapayrus/suzi-http
tmp=
staged=

say() {
  printf '%s\n' "$*"
}

fail() {
  printf 'suzi install: %s\n' "$*" >&2
  exit 1
}

cleanup() {
  if [ -n "$staged" ]; then rm -f -- "$staged"; fi
  if [ -n "$tmp" ]; then rm -rf -- "$tmp"; fi
}

# HTTPS only, redirects included.
fetch() {
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 "$@"
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum <"$1" | cut -d ' ' -f 1
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 <"$1" | cut -d ' ' -f 1
  else
    fail 'sha256sum or shasum is required to verify the download'
  fi
}

# Succeeds when this system has glibc 2.39 or newer, which the -gnu builds need.
has_new_glibc() {
  glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null) || return 1
  glibc=${glibc#glibc }
  major=${glibc%%.*}
  minor=${glibc#*.}
  minor=${minor%%[!0-9]*}
  case "$major:$minor" in
    *[!0-9:]* | :* | *:) return 1 ;;
  esac
  [ "$major" -gt 2 ] || { [ "$major" -eq 2 ] && [ "$minor" -ge 39 ]; }
}

detect_target() {
  os=$(uname -s)
  arch=$(uname -m)
  case "$arch" in
    x86_64 | amd64) arch=x86_64 ;;
    aarch64 | arm64) arch=aarch64 ;;
    *) fail "no prebuilt binary for $os $arch; build from source: $repo#install" ;;
  esac
  case "$os" in
    Linux)
      if has_new_glibc; then target=$arch-unknown-linux-gnu; else target=$arch-unknown-linux-musl; fi
      ;;
    Darwin)
      # A shell running under Rosetta reports x86_64 on Apple Silicon.
      if [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || :)" = 1 ]; then arch=aarch64; fi
      target=$arch-apple-darwin
      ;;
    MINGW* | MSYS* | CYGWIN*)
      fail 'on Windows, use install.ps1 from PowerShell: https://lapayrus.github.io/suzi-http/install.html'
      ;;
    *) fail "no prebuilt binary for $os $arch; build from source: $repo#install" ;;
  esac
}

resolve_version() {
  version=${SUZI_VERSION:-}
  if [ -z "$version" ]; then
    url=$(fetch -I -o /dev/null -w '%{url_effective}' "$repo/releases/latest") ||
      fail 'could not find the latest release; check your connection or set SUZI_VERSION'
    case "$url" in
      */releases/tag/v*) version=${url##*/tag/} ;;
      *) fail 'could not find the latest release; set SUZI_VERSION' ;;
    esac
  fi
  version=${version#v}
  case "$version" in
    *[!0-9A-Za-z.+-]* | [!0-9]* | '') fail "invalid version '$version'; expected something like 2.2.0" ;;
  esac
}

download() {
  status=0
  fetch -o "$2" "$1" || status=$?
  case "$status" in
    0) ;;
    22) fail "not found: $1" ;;
    *) fail "could not download $1 (curl exit $status)" ;;
  esac
}

main() {
  command -v curl >/dev/null 2>&1 || fail 'curl is required'
  command -v tar >/dev/null 2>&1 || fail 'tar is required'

  dir=${SUZI_INSTALL_DIR:-}
  if [ -z "$dir" ]; then
    [ -n "${HOME:-}" ] || fail 'HOME is not set; set SUZI_INSTALL_DIR'
    dir=$HOME/.local/bin
  fi

  detect_target
  resolve_version
  name=suzi-$version-$target
  archive=$name.tar.gz

  trap cleanup EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 143' TERM
  tmp=$(mktemp -d)

  say "Installing suzi $version ($target)"
  download "$repo/releases/download/v$version/SHA256SUMS" "$tmp/SHA256SUMS"

  expected=$(awk -v name="$archive" '$2 == name || $2 == "*" name { print $1 }' "$tmp/SHA256SUMS")
  if [ -z "$expected" ]; then
    case "$target" in
      aarch64-unknown-linux-* | *-musl)
        fail "suzi $version has no $target archive (Linux ARM64 and static musl builds start with v2.3.0). Choose v2.3.0 or later, or build from source: $repo#install" ;;
      *)
        fail "suzi $version has no $target archive in its SHA256SUMS; see $repo/releases/tag/v$version" ;;
    esac
  fi
  # Also rejects duplicate entries, which would span two lines.
  case "$expected" in
    *[!0-9a-f]*) fail "SHA256SUMS has a malformed entry for $archive; nothing was installed" ;;
  esac
  [ "${#expected}" -eq 64 ] || fail "SHA256SUMS has a malformed entry for $archive; nothing was installed"

  download "$repo/releases/download/v$version/$archive" "$tmp/$archive"
  actual=$(sha256 "$tmp/$archive")
  [ "$actual" = "$expected" ] ||
    fail "checksum mismatch for $archive (expected $expected, got $actual); nothing was installed"

  tar -xzf "$tmp/$archive" -C "$tmp" "$name/suzi" || fail "could not unpack $archive"

  mkdir -p -- "$dir" || fail "could not create $dir; set SUZI_INSTALL_DIR to a directory you can write to"
  dir=$(CDPATH='' cd -- "$dir" && pwd) || fail "could not open $dir"
  [ ! -d "$dir/suzi" ] || fail "$dir/suzi is a directory"

  # Stage next to the destination, check that it runs, then rename over any existing binary.
  staged=$(mktemp "$dir/.suzi-install.XXXXXX") ||
    fail "could not write to $dir; set SUZI_INSTALL_DIR to a directory you can write to"
  cp -- "$tmp/$name/suzi" "$staged"
  chmod 755 "$staged"
  reported=$("$staged" --version </dev/null) || fail "the $target binary does not run on this system; nothing was installed"
  [ "$reported" = "suzi $version" ] ||
    fail "the archive reports '$reported' instead of 'suzi $version'; nothing was installed"
  mv -f -- "$staged" "$dir/suzi"
  staged=

  say "Installed $dir/suzi"
  case ":${PATH:-}:" in
    *":$dir:"*)
      found=$(command -v suzi || :)
      if [ -n "$found" ] && [ "$found" != "$dir/suzi" ]; then
        say "Note: another suzi comes first on your PATH: $found"
      fi
      ;;
    *)
      say "$dir is not on your PATH. Add this line to your shell profile:"
      say "  export PATH=\"$dir:\$PATH\""
      ;;
  esac
}

main "$@"

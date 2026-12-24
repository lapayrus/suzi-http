#!/bin/sh
# Test generate.sh. Checks the files with ruby, bash and makepkg where those are installed.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
fail() {
  echo "FAIL $*" >&2
  exit 1
}

i=0
for t in aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-musl x86_64-unknown-linux-musl \
  aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu; do
  i=$((i + 1))
  printf '%064d  suzi-9.9.9-%s.tar.gz\n' "$i" "$t"
done >"$root/SHA256SUMS"
mkdir "$root/out"
"$here/generate.sh" 9.9.9 "$root/SHA256SUMS" "$root/out"

# Each URL in the formula must be followed by the checksum of that archive.
sed -n 's/^ *url ".*\/\(.*\)"/\1/p; s/^ *sha256 "\(.*\)"/\1/p' "$root/out/suzi.rb" |
  paste - - | awk '{ print $2 "  " $1 }' | sort >"$root/formula"
grep -v -- -gnu "$root/SHA256SUMS" | sort | cmp - "$root/formula" || fail 'formula checksums'
sed -n 's/.*source_.* = .*\/\(.*\)/\1/p; s/.*sha256sums_.* = //p' "$root/out/SRCINFO" |
  paste - - | awk '{ print $2 "  " $1 }' | sort >"$root/aur"
grep -- -gnu "$root/SHA256SUMS" | sort | cmp - "$root/aur" || fail 'SRCINFO checksums'

if command -v ruby >/dev/null 2>&1; then ruby -c "$root/out/suzi.rb" >/dev/null || fail 'formula syntax'; fi
if command -v bash >/dev/null 2>&1; then bash -n "$root/out/PKGBUILD" || fail 'PKGBUILD syntax'; fi
if command -v makepkg >/dev/null 2>&1; then
  (cd "$root/out" && makepkg --printsrcinfo) | cmp - "$root/out/SRCINFO" || fail 'SRCINFO differs from makepkg'
else
  echo 'skipped the makepkg check (not installed)'
fi

if "$here/generate.sh" 9.9.9-rc.1 "$root/SHA256SUMS" "$root/out" 2>/dev/null; then fail 'accepted a pre-release'; fi
sed 1d "$root/SHA256SUMS" >"$root/short"
if "$here/generate.sh" 9.9.9 "$root/short" "$root/out" 2>/dev/null; then fail 'accepted a missing checksum'; fi
sed 's/^0/x/' "$root/SHA256SUMS" >"$root/bad"
if "$here/generate.sh" 9.9.9 "$root/bad" "$root/out" 2>/dev/null; then fail 'accepted a malformed checksum'; fi
echo 'all passed'

#!/bin/sh
# Test docs/install.sh against fake releases on a loopback server. Needs curl and python3.
# Usage: packaging/test-install.sh [shell to run install.sh with, default sh]
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
script=$here/../docs/install.sh
shell=$(command -v "${1:-sh}")
root=$(mktemp -d)
server=
trap 'if [ -n "$server" ]; then kill "$server"; fi; rm -rf -- "$root"' EXIT
trap 'exit 1' HUP INT TERM

sums() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

# v9.9.9 is the latest and good. The others are each broken in one way, see the end of the loop.
releases=$root/www/lapayrus/suzi-http/releases
for v in 9.9.4 9.9.5 9.9.6 9.9.7 9.9.8 9.9.9; do
  out=$releases/download/v$v
  mkdir -p "$out"
  for t in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-unknown-linux-musl \
    aarch64-unknown-linux-musl x86_64-apple-darwin aarch64-apple-darwin; do
    stage=$root/stage/suzi-$v-$t
    mkdir -p "$stage"
    code=0
    if [ "$v" = 9.9.4 ]; then code=1; fi
    printf '#!/bin/sh\n# %s\necho "suzi %s"\nexit %s\n' "$t" "$v" "$code" >"$stage/suzi"
    chmod 755 "$stage/suzi"
    tar -czf "$out/suzi-$v-$t.tar.gz" -C "$root/stage" "suzi-$v-$t"
  done
  (cd "$out" && sums suzi-*) >"$root/sums"
  case $v in
    9.9.8) sed 's/^......../00000000/' "$root/sums" >"$out/SHA256SUMS" ;; # wrong checksums
    9.9.7) echo "$(printf '%064d' 0)  README.md" >"$out/SHA256SUMS" ;;    # archives not listed
    9.9.6) cp "$root/sums" "$out/SHA256SUMS" && rm "$out"/suzi-* ;;       # archives listed, missing
    9.9.5) cat "$root/sums" "$root/sums" >"$out/SHA256SUMS" ;;            # archives listed twice
    *) cp "$root/sums" "$out/SHA256SUMS" ;;                               # 9.9.4: binary exits 1
  esac
done

cat >"$root/server.py" <<'PY'
import functools, http.server, os, socketserver, sys

class Handler(http.server.SimpleHTTPRequestHandler):
    def do_HEAD(self):
        if self.path == "/lapayrus/suzi-http/releases/latest":
            self.send_response(302)
            self.send_header("Location", "/lapayrus/suzi-http/releases/tag/v9.9.9")
            self.end_headers()
        elif self.path == "/lapayrus/suzi-http/releases/tag/v9.9.9":
            self.send_response(200)
            self.end_headers()
        else:
            super().do_HEAD()

    def log_message(self, *args):
        pass

class Server(http.server.ThreadingHTTPServer):
    def server_bind(self):
        # HTTPServer looks up the host name here, which can take many seconds on macOS.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

www, port_file = sys.argv[1:]
server = Server(("127.0.0.1", 0), functools.partial(Handler, directory=www))
with open(port_file + ".tmp", "w") as f:
    f.write(str(server.server_port))
os.rename(port_file + ".tmp", port_file)
server.serve_forever()
PY
python3 -I "$root/server.py" "$root/www" "$root/port" &
server=$!
tries=0
while [ ! -f "$root/port" ]; do
  tries=$((tries + 1))
  [ "$tries" -lt 100 ] || { echo 'the test server did not start' >&2; exit 1; }
  sleep 0.1
done

# install.sh has no test hooks. This curl refuses a call without the HTTPS-only flags, then sends
# the request to the loopback server. uname, getconf and sysctl pretend to be other systems.
bin=$root/bin
mkdir "$bin" "$root/home" "$root/tmp"
cat >"$bin/curl" <<EOF2
#!/bin/sh
[ "\$1 \$2" = '--proto =https' ] || { echo 'curl called without --proto =https' >&2; exit 99; }
shift 2
for arg; do
  shift
  case \$arg in
    https://github.com/*) arg=http://127.0.0.1:$(cat "$root/port")/\${arg#https://github.com/} ;;
    http*) echo "unexpected URL \$arg" >&2; exit 99 ;;
  esac
  set -- "\$@" "\$arg"
done
exec '$(command -v curl)' "\$@"
EOF2
cat >"$bin/uname" <<'EOF2'
#!/bin/sh
case $1 in -s) echo "$FAKE_OS" ;; -m) echo "$FAKE_ARCH" ;; esac
EOF2
cat >"$bin/getconf" <<'EOF2'
#!/bin/sh
[ -n "$FAKE_GLIBC" ] && echo "$FAKE_GLIBC"
EOF2
cat >"$bin/sysctl" <<'EOF2'
#!/bin/sh
echo "${FAKE_ROSETTA:-0}"
EOF2
chmod 755 "$bin"/*

fails=0
# run [NAME=value]...: pipe install.sh to the shell, leaving its output in $output and its exit status in $status.
run() {
  status=0
  output=$(cd "$root" && env -u SUZI_VERSION -u SUZI_INSTALL_DIR HOME="$root/home" TMPDIR="$root/tmp" \
    PATH="$bin:$PATH" FAKE_OS=Linux FAKE_ARCH=x86_64 FAKE_GLIBC='glibc 2.39' "$@" \
    "$shell" <"${under_test:-$script}" 2>&1) || status=$?
}
# check <description> <command>...
check() {
  what=$1
  shift
  if "$@"; then
    echo "ok   $what"
  else
    fails=$((fails + 1))
    printf 'FAIL %s\nexit %s, output:\n%s\n' "$what" "$status" "$output"
  fi
}
says() { case $output in *"$1"*) ;; *) return 1 ;; esac; }
installed() { [ "$status" -eq 0 ] && [ -x "$1" ] && grep -q "^# $2\$" "$1"; }
# The run failed with this message, left the old binary alone, and left no files behind.
refused() {
  [ "$status" -ne 0 ] && says "$1" && [ "$(cat "$old/suzi")" = old ] &&
    [ "$(ls -A "$old")" = suzi ] && clean
}
clean() { [ -z "$(ls -A "$root/tmp")" ]; }

run
check 'installs the latest release into ~/.local/bin' installed "$root/home/.local/bin/suzi" x86_64-unknown-linux-gnu
check 'explains how to add the directory to PATH' says "export PATH=\"$root/home/.local/bin:\$PATH\""
check 'leaves only the binary' [ "$(ls -A "$root/home/.local/bin")" = suzi ]
check 'removes its temporary files' clean
check 'does not touch shell profiles' [ "$(ls -A "$root/home")" = .local ]
run PATH="$root/home/.local/bin:$bin:$PATH"
check 'says nothing about PATH when it is set' [ "$status:$(printf '%s\n' "$output" | wc -l | tr -d ' ')" = 0:2 ]

dir="$root/a dir/with  spaces"
run SUZI_INSTALL_DIR="$dir" SUZI_VERSION=v9.9.9 TMPDIR="$root/tmp"
check 'installs into a path with spaces' installed "$dir/suzi" x86_64-unknown-linux-gnu
run SUZI_INSTALL_DIR='relative dir'
check 'accepts a relative directory' says "Installed $root/relative dir/suzi"

target() {
  want=$1
  shift
  run SUZI_INSTALL_DIR="$root/targets" "$@"
  check "selects $want for $*" installed "$root/targets/suzi" "$want"
}
target x86_64-unknown-linux-gnu FAKE_GLIBC='glibc 2.41'
target x86_64-unknown-linux-gnu FAKE_GLIBC='glibc 3.0'
target x86_64-unknown-linux-musl FAKE_GLIBC='glibc 2.38'
target x86_64-unknown-linux-musl FAKE_GLIBC='glibc 2.4'
target x86_64-unknown-linux-musl FAKE_GLIBC=
target x86_64-unknown-linux-musl FAKE_GLIBC=undefined
target aarch64-unknown-linux-gnu FAKE_ARCH=aarch64
target aarch64-unknown-linux-musl FAKE_ARCH=arm64 FAKE_GLIBC=
target x86_64-apple-darwin FAKE_OS=Darwin
target aarch64-apple-darwin FAKE_OS=Darwin FAKE_ARCH=arm64
target aarch64-apple-darwin FAKE_OS=Darwin FAKE_ROSETTA=1

old=$root/old
mkdir "$old"
echo old >"$old/suzi"
refuse() {
  what=$1 message=$2
  shift 2
  run SUZI_INSTALL_DIR="$old" "$@"
  check "refuses $what" refused "$message"
}
refuse 'a bad checksum' 'checksum mismatch' SUZI_VERSION=9.9.8
refuse 'an archive without a checksum' 'has no x86_64-unknown-linux-gnu archive' SUZI_VERSION=9.9.7
refuse 'a missing musl archive' 'static musl builds start with v2.3.0' SUZI_VERSION=9.9.7 FAKE_GLIBC=
refuse 'an archive that is listed but missing' 'not found: https://github.com/' SUZI_VERSION=9.9.6
refuse 'duplicate checksums' 'malformed entry' SUZI_VERSION=9.9.5
refuse 'a binary that does not run' 'does not run on this system' SUZI_VERSION=9.9.4
refuse 'an unknown version' 'not found: https://github.com/' SUZI_VERSION=1.0.0
refuse 'an invalid version' 'invalid version' SUZI_VERSION=../9.9.9
refuse 'an unsupported architecture' 'no prebuilt binary for Linux riscv64' FAKE_ARCH=riscv64
refuse 'an unsupported system' 'no prebuilt binary for FreeBSD x86_64' FAKE_OS=FreeBSD
refuse 'Git Bash on Windows' 'install.ps1' FAKE_OS=MINGW64_NT-10.0

run SUZI_INSTALL_DIR="$old"
check 'replaces an existing binary' installed "$old/suzi" x86_64-unknown-linux-gnu
mkdir -p "$root/directory/suzi"
run SUZI_INSTALL_DIR="$root/directory"
check 'refuses to install over a directory' [ "$status:$(find "$root/directory" -type f)" = 1: ]

# Cut the script off after every line, and at every byte of the last two lines except the ones
# that leave a complete call to main.
size=$(wc -c <"$script")
cuts=$(LC_ALL=C awk '{ n += length($0) + 1; print n }' "$script" | sed '$d')
at=$((size - 13))
while [ "$at" -lt $((size - 1)) ]; do
  cuts="$cuts $at"
  at=$((at + 1))
done
under_test=$root/partial.sh
ran=
for cut in $cuts; do
  head -c "$cut" "$script" >"$under_test"
  case $(tail -n 1 "$under_test") in main | 'main ') continue ;; esac
  run SUZI_INSTALL_DIR="$root/partial"
  if [ -e "$root/partial" ] || ! clean; then ran="$ran $cut"; fi
done
check "does nothing when cut off (at bytes:$ran)" [ -z "$ran" ]

echo
[ "$fails" -eq 0 ] || { echo "$fails failed"; exit 1; }
echo "all passed"

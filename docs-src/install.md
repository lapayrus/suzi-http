# Install suzi

`suzi` ships as a single self-contained binary for Linux, macOS, and Windows. Prebuilt archives are attached to every [GitHub Release](https://github.com/lapayrus/suzi-http/releases/latest) together with a `SHA256SUMS` file. The binary uses `rustls`, so OpenSSL is not required.

## Install script

Linux and macOS (needs `curl`):

```bash
curl --proto '=https' -fsSL https://lapayrus.github.io/suzi-http/install.sh | sh
```

Windows 10 1803 or later (PowerShell):

```powershell
irm https://lapayrus.github.io/suzi-http/install.ps1 | iex
```

The script picks the archive for your system, downloads it from the GitHub Release over HTTPS, and installs nothing unless it matches the release's `SHA256SUMS`. It needs no `sudo` or administrator rights. If the install directory is not on your `PATH`, it tells you what to add; it never edits your shell profile. To read it first, open [install.sh](https://lapayrus.github.io/suzi-http/install.sh) or [install.ps1](https://lapayrus.github.io/suzi-http/install.ps1).

| Variable | Meaning | Default |
| --- | --- | --- |
| `SUZI_VERSION` | Version to install, for example `2.4.0` | The latest release |
| `SUZI_INSTALL_DIR` | Directory for the binary | `~/.local/bin`, or `%LOCALAPPDATA%\Programs\suzi` on Windows |

```bash
curl --proto '=https' -fsSL https://lapayrus.github.io/suzi-http/install.sh | SUZI_VERSION=2.4.0 SUZI_INSTALL_DIR="$HOME/bin" sh
```

On Linux the script uses the static `-musl` build when glibc is older than 2.39 or absent. Linux ARM64 and static builds start with v2.3.0; for earlier releases the script stops and says that the archive does not exist.

The checksum catches a damaged or incomplete download. It comes from the same release as the archive, so it does not prove who built it; for that, download the archive yourself and [verify its attestation](#verify-who-built-it).

## Package managers

Homebrew, on macOS and Linux:

```bash
brew install lapayrus/tap/suzi
```

[crates.io](https://crates.io/crates/suzi-http), which builds from source and needs a current stable Rust and a C compiler:

```bash
cargo install suzi-http --locked
```

Both start with v2.4.0. Update with `brew upgrade suzi`, or run the `cargo install` command again, then refresh the agent skills with `suzi update --skills`.

## Prebuilt binaries

| Platform | Rust target | Archive (v2.4.0) |
| --- | --- | --- |
| Linux x86_64 | `x86_64-unknown-linux-gnu` | `suzi-2.4.0-x86_64-unknown-linux-gnu.tar.gz` |
| Linux ARM64 | `aarch64-unknown-linux-gnu` | `suzi-2.4.0-aarch64-unknown-linux-gnu.tar.gz` |
| Linux x86_64, static (Alpine) | `x86_64-unknown-linux-musl` | `suzi-2.4.0-x86_64-unknown-linux-musl.tar.gz` |
| Linux ARM64, static (Alpine) | `aarch64-unknown-linux-musl` | `suzi-2.4.0-aarch64-unknown-linux-musl.tar.gz` |
| macOS Intel | `x86_64-apple-darwin` | `suzi-2.4.0-x86_64-apple-darwin.tar.gz` |
| macOS Apple Silicon | `aarch64-apple-darwin` | `suzi-2.4.0-aarch64-apple-darwin.tar.gz` |
| Windows x86_64 | `x86_64-pc-windows-msvc` | `suzi-2.4.0-x86_64-pc-windows-msvc.zip` |

Every archive contains the `suzi` binary (or `suzi.exe`), `README.md`, and `LICENSE`. Download the archive and `SHA256SUMS` from the same release, verify the checksum, then put the binary on your `PATH`.

### Verify who built it

`SHA256SUMS` shows that a download matches the release, not who built it. From v2.3.0, every archive and `SHA256SUMS` also has a [GitHub build attestation](https://docs.github.com/en/actions/concepts/security/artifact-attestations). With the [GitHub CLI](https://cli.github.com/) signed in (`gh auth login`), check any downloaded file:

```bash
gh attestation verify <file> --repo lapayrus/suzi-http
```

A non-zero exit means the file could not be verified; do not install it. To also require that the release workflow built it, add `--signer-workflow lapayrus/suzi-http/.github/workflows/release.yml`. Releases before v2.3.0 have no attestations.

### No Apple or Windows code signing

The macOS binaries are not signed with an Apple Developer ID or notarized, and the Windows binary has no Authenticode signature. An attestation does not change what the operating system shows:

- **macOS:** a binary from an archive downloaded with a browser may be blocked because Apple cannot check it or verify the developer. After verifying the file, try to run it once, then choose **Open Anyway** under System Settings > Privacy & Security ([Apple's instructions](https://support.apple.com/en-us/102445)). The `curl` commands below normally do not trigger this.
- **Windows:** SmartScreen may show "Windows protected your PC" or an unknown publisher warning (**More info** > **Run anyway**). Smart App Control, antivirus software, or an organization policy may block the binary with no override.

### Linux

The `-gnu` builds need glibc 2.39 or newer (for example Ubuntu 24.04 or Debian 13). The `-musl` builds are static and run on any distribution, including Alpine and older glibc systems. ARM64 and static archives start with v2.3.0.

```bash
version=2.4.0
# v2.3.0 and later also have aarch64-unknown-linux-gnu, x86_64-unknown-linux-musl, aarch64-unknown-linux-musl.
target=x86_64-unknown-linux-gnu
curl -fLO "https://github.com/lapayrus/suzi-http/releases/download/v${version}/suzi-${version}-${target}.tar.gz"
curl -fLO "https://github.com/lapayrus/suzi-http/releases/download/v${version}/SHA256SUMS"
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf "suzi-${version}-${target}.tar.gz"
install -m 755 "suzi-${version}-${target}/suzi" ~/.local/bin/suzi
suzi --version
```

`sha256sum -c --ignore-missing` reports `OK` for the archive you downloaded and ignores the other platform entries in `SHA256SUMS`. Make sure `~/.local/bin` is on your `PATH`.

### macOS

```bash
version=2.4.0
# Use x86_64-apple-darwin on Intel Macs.
target=aarch64-apple-darwin
curl -fLO "https://github.com/lapayrus/suzi-http/releases/download/v${version}/suzi-${version}-${target}.tar.gz"
curl -fLO "https://github.com/lapayrus/suzi-http/releases/download/v${version}/SHA256SUMS"
grep "suzi-${version}-${target}.tar.gz" SHA256SUMS | shasum -a 256 -c -
tar -xzf "suzi-${version}-${target}.tar.gz"
install -m 755 "suzi-${version}-${target}/suzi" ~/.local/bin/suzi
suzi --version
```

On macOS, verify with `shasum -a 256` against the matching line in `SHA256SUMS` rather than `sha256sum`.

### Windows (PowerShell)

```powershell
$version = "2.4.0"
$target = "x86_64-pc-windows-msvc"
$zip = "suzi-$version-$target.zip"
Invoke-WebRequest "https://github.com/lapayrus/suzi-http/releases/download/v$version/$zip" -OutFile $zip
Invoke-WebRequest "https://github.com/lapayrus/suzi-http/releases/download/v$version/SHA256SUMS" -OutFile SHA256SUMS
$expected = ((Get-Content SHA256SUMS | Where-Object { $_ -like "*$zip" }) -split '\s+')[0]
$actual = (Get-FileHash $zip -Algorithm SHA256).Hash
if ($actual -ne $expected) { throw "SHA-256 mismatch" }
Expand-Archive $zip -DestinationPath .
# Move suzi-$version-$target\suzi.exe into a directory on PATH.
suzi --version
```

## Build from source

You need a stable Rust toolchain with edition 2024 support and `git`:

```bash
git clone https://github.com/lapayrus/suzi-http.git
cd suzi-http
cargo build --release --locked
# binary: target/release/suzi (target\release\suzi.exe on Windows)
```

Copy `target/release/suzi` to a directory on your `PATH`, or run it directly with `cargo run -- --help`. The test suite and release build work offline against loopback servers; see [Contributing](contributing.html) for the full check list.

## Shell completions

`suzi completions <SHELL>` prints a completion script to stdout and exits. Supported shells are `bash`, `zsh`, `fish`, `powershell`, and `elvish` (exact lowercase):

```bash
# bash: install for future shells
mkdir -p ~/.local/share/bash-completion/completions
suzi completions bash > ~/.local/share/bash-completion/completions/suzi
# or enable in the current shell only
source <(suzi completions bash)

# zsh (ensure ~/.zfunc is in your fpath)
mkdir -p ~/.zfunc
suzi completions zsh > ~/.zfunc/_suzi

# fish
mkdir -p ~/.config/fish/completions
suzi completions fish > ~/.config/fish/completions/suzi.fish
```

PowerShell and Elvish users can write the output of `suzi completions powershell` or `suzi completions elvish` to their shell's completion location.

## Update or remove

- **Update:** run `suzi update`. It installs the latest release after checking its checksum, and refreshes the agent skills suzi installed. suzi v2.3.0 and earlier do not have this command: run the [install script](#install-script) again, or download the newer archive and `SHA256SUMS`, verify, and replace the binary on your `PATH`. Project data (`.suzi/` secret stores and sessions) stays in your projects; check [Versions](versions.html) and `CHANGELOG.md` for user-visible changes.
- **Update notice:** `suzi run` on a terminal checks for a newer release at most once a day and prints one line. Set `SUZI_NO_UPDATE_CHECK=1` to turn it off; it never runs in CI. [Details](reference.html#updating).
- **Uninstall:** remove the `suzi` binary and any completion script you installed. Remove `.suzi/` directories and harness-installed skill/MCP entries separately if you no longer want them. Installed artifacts such as fixtures, downloads, and session directories may contain sensitive data.

## Next steps

- [Coding agents](agents.html): run `suzi install` to add the skill and MCP server to your harness.
- [.http files](http-files.html): write requests, assertions, captures, and auth flows.
- [CLI](cli.html): run, select, list, record, and report results.
- [Reference](reference.html): the complete command, format, and redaction contract.

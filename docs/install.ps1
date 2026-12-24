# Install suzi from its GitHub Releases on Windows.
#
#   irm https://lapayrus.github.io/suzi-http/install.ps1 | iex
#
# Environment:
#   SUZI_VERSION      version to install, for example 2.2.0 (default: the latest release)
#   SUZI_INSTALL_DIR  directory for the binary (default: %LOCALAPPDATA%\Programs\suzi)
#
# The archive must match the release's SHA256SUMS or nothing is installed. No administrator rights,
# no PATH changes. Everything runs from Install-Suzi, called on the last line, so a partly
# downloaded script does nothing.

function Install-Suzi {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $repo = 'https://github.com/lapayrus/suzi-http'

    if ($env:OS -ne 'Windows_NT') {
        throw 'suzi install: this script is for Windows; use install.sh on Linux and macOS'
    }
    # Set only for a 32-bit PowerShell on 64-bit Windows, where it holds the real architecture.
    $arch = $env:PROCESSOR_ARCHITEW6432
    if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
    # There is no ARM64 build; Windows 11 on ARM runs the x86_64 one.
    if ($arch -notin 'AMD64', 'ARM64') {
        throw "suzi install: no prebuilt binary for Windows $arch; build from source: $repo#install"
    }
    $target = 'x86_64-pc-windows-msvc'

    # curl.exe ships with Windows 10 1803 and later. Unlike Invoke-WebRequest in Windows PowerShell,
    # it can refuse a redirect away from HTTPS.
    if (-not (Get-Command curl.exe -ErrorAction SilentlyContinue)) {
        throw 'suzi install: curl.exe is required (included in Windows 10 1803 and later)'
    }
    $https = '--proto', '=https', '--tlsv1.2', '-fsSL', '--retry', '3'

    $version = $env:SUZI_VERSION
    if (-not $version) {
        $url = curl.exe @https -I -o NUL -w '%{url_effective}' "$repo/releases/latest"
        if ($LASTEXITCODE -ne 0 -or "$url" -notmatch '/releases/tag/(v[^/]+)$') {
            throw 'suzi install: could not find the latest release; check your connection or set SUZI_VERSION'
        }
        $version = $Matches[1]
    }
    $version = $version -creplace '^v', ''
    if ($version -notmatch '\A[0-9][0-9A-Za-z.+-]*\z') {
        throw "suzi install: invalid version '$version'; expected something like 2.2.0"
    }

    $dir = $env:SUZI_INSTALL_DIR
    if (-not $dir) {
        if (-not $env:LOCALAPPDATA) { throw 'suzi install: LOCALAPPDATA is not set; set SUZI_INSTALL_DIR' }
        $dir = Join-Path $env:LOCALAPPDATA 'Programs\suzi'
    }
    $dir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($dir)

    $name = "suzi-$version-$target"
    $archive = "$name.zip"
    $tmp = Join-Path ([IO.Path]::GetTempPath()) "suzi-install-$([Guid]::NewGuid())"
    $staged = $null
    $null = New-Item -ItemType Directory -Path $tmp
    try {
        Write-Host "Installing suzi $version ($target)"
        $sums = Join-Path $tmp 'SHA256SUMS'
        $zip = Join-Path $tmp $archive

        $url = "$repo/releases/download/v$version/SHA256SUMS"
        curl.exe @https -o $sums $url
        if ($LASTEXITCODE -ne 0) { throw "suzi install: could not download $url (curl exit $LASTEXITCODE)" }

        $entries = @(Get-Content -LiteralPath $sums | ForEach-Object {
            $hash, $file = $_ -split '\s+', 2
            if ($file -and $file.TrimStart('*') -ceq $archive) { $hash }
        })
        if ($entries.Count -eq 0) {
            throw "suzi install: suzi $version has no $target archive in its SHA256SUMS; see $repo/releases/tag/v$version"
        }
        if ($entries.Count -ne 1 -or $entries[0] -notmatch '\A[0-9a-f]{64}\z') {
            throw "suzi install: SHA256SUMS has a malformed entry for $archive; nothing was installed"
        }

        $url = "$repo/releases/download/v$version/$archive"
        curl.exe @https -o $zip $url
        if ($LASTEXITCODE -ne 0) { throw "suzi install: could not download $url (curl exit $LASTEXITCODE)" }
        $actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
        if ($actual -ne $entries[0]) {
            throw "suzi install: checksum mismatch for $archive (expected $($entries[0]), got $actual); nothing was installed"
        }

        Expand-Archive -LiteralPath $zip -DestinationPath $tmp
        $null = New-Item -ItemType Directory -Force -Path $dir
        $exe = Join-Path $dir 'suzi.exe'

        # Stage next to the destination, check that it runs, then swap it in.
        $staged = Join-Path $dir ".suzi-install-$PID.exe"
        Copy-Item -LiteralPath (Join-Path (Join-Path $tmp $name) 'suzi.exe') -Destination $staged
        $reported = & $staged --version
        if ($LASTEXITCODE -ne 0 -or "$reported" -cne "suzi $version") {
            throw "suzi install: the binary did not report 'suzi $version'; nothing was installed"
        }
        if (Test-Path -LiteralPath $exe) {
            try {
                [IO.File]::Replace($staged, $exe, [NullString]::Value)
            } catch {
                throw "suzi install: could not replace $exe; close any running suzi and try again"
            }
        } else {
            [IO.File]::Move($staged, $exe)
        }

        Write-Host "Installed $exe"
        if (($env:Path -split [IO.Path]::PathSeparator) -notcontains $dir) {
            Write-Host "$dir is not on your PATH. Add it under 'Edit environment variables for your account'."
            Write-Host "For this session only: `$env:Path = `"$dir;`$env:Path`""
        }
    } finally {
        if ($staged) { Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue }
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Install-Suzi

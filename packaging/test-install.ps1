# Test docs/install.ps1 against fake release files, in Windows PowerShell 5.1 and PowerShell 7.
# Needs curl.exe and rustc (for a stand-in suzi.exe). Usage: packaging/test-install.ps1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

$script = Get-Content -Raw (Join-Path $PSScriptRoot '../docs/install.ps1')
$root = Join-Path ([IO.Path]::GetTempPath()) "suzi-test-$([Guid]::NewGuid())"
$web = Join-Path $root 'web'
$null = New-Item -ItemType Directory $web, "$root/tmp", "$root/local"
$realCurl = (Get-Command curl.exe -CommandType Application | Select-Object -First 1).Source
$saved = @{}
foreach ($name in 'SUZI_VERSION', 'SUZI_INSTALL_DIR', 'LOCALAPPDATA', 'TEMP', 'TMP', 'Path', 'PROCESSOR_ARCHITECTURE', 'PROCESSOR_ARCHITEW6432') {
    $saved[$name] = [Environment]::GetEnvironmentVariable($name)
}

# Takes the place of curl.exe in install.ps1: refuses a call without the HTTPS-only flags, then
# lets the real curl read the matching local file.
function curl.exe {
    if ("$($args[0]) $($args[1])" -ne '--proto =https') { throw 'curl called without --proto =https' }
    $base = 'https://github.com/lapayrus/suzi-http/releases/'
    if ($args[-1] -eq "${base}latest") {
        $global:LASTEXITCODE = 0
        return "${base}tag/v9.9.9"
    }
    if (-not $args[-1].StartsWith("${base}download/")) { throw "unexpected URL $($args[-1])" }
    $rest = $args[2..($args.Count - 2)]
    $file = Join-Path $web $args[-1].Substring("${base}download/".Length)
    & $realCurl --proto '=file' @rest ([Uri]"file:///$($file.TrimStart('/'))").AbsoluteUri
}

$script:fails = 0
function Check($what, $passed) {
    if ($passed) { Write-Host "ok   $what" } else { $script:fails++; Write-Host "FAIL $what`n$script:message" }
}
# Run install.ps1 the way `irm ... | iex` does, leaving any error in $message.
function Run($version, $dir) {
    $env:SUZI_VERSION = $version
    $env:SUZI_INSTALL_DIR = $dir
    $script:message = ''
    try { Invoke-Expression $script } catch { $script:message = "$_" }
}
function Clean { @(Get-ChildItem -Force "$root/tmp").Count -eq 0 }

try {
    # v9.9.9 is good, v9.9.8 has a wrong checksum, v9.9.7 lists no archive, v9.9.6 lists a missing
    # archive, v9.9.5 lists it twice, and the binary in v9.9.4 reports another version.
    Set-Content "$root/fake.rs" 'fn main() { println!("suzi 9.9.9"); }'
    rustc -o "$root/suzi.exe" "$root/fake.rs"
    if ($LASTEXITCODE -ne 0) { throw 'could not build the stand-in suzi.exe' }
    foreach ($v in '9.9.4', '9.9.5', '9.9.6', '9.9.7', '9.9.8', '9.9.9') {
        $name = "suzi-$v-x86_64-pc-windows-msvc"
        $null = New-Item -ItemType Directory "$web/v$v", "$root/stage/$name"
        Copy-Item "$root/suzi.exe" "$root/stage/$name/suzi.exe"
        $zip = "$web/v$v/$name.zip"
        [IO.Compression.ZipFile]::CreateFromDirectory("$root/stage/$name", $zip, 'Optimal', $true)
        $line = "$((Get-FileHash $zip -Algorithm SHA256).Hash.ToLower())  $name.zip"
        switch ($v) {
            '9.9.8' { $line = ('0' * 64) + "  $name.zip" }
            '9.9.7' { $line = ('0' * 64) + '  README.md' }
            '9.9.6' { Remove-Item $zip }
            '9.9.5' { $line = $line, $line }
        }
        Set-Content "$web/v$v/SHA256SUMS" $line
    }

    $env:LOCALAPPDATA = "$root/local"
    # GetTempPath reads TMP on Windows and TMPDIR elsewhere.
    $env:TEMP = $env:TMP = "$root/tmp"
    $env:PROCESSOR_ARCHITEW6432 = ''
    $env:PROCESSOR_ARCHITECTURE = 'AMD64'

    Run '' ''
    $exe = Join-Path $env:LOCALAPPDATA 'Programs\suzi\suzi.exe'
    Check 'installs the latest release into LOCALAPPDATA' (-not $message -and (Test-Path $exe) -and (& $exe) -eq 'suzi 9.9.9')
    Check 'leaves only the binary' (@(Get-ChildItem -Force (Split-Path $exe)).Count -eq 1)
    Check 'removes its temporary files' (Clean)
    Check 'does not change PATH' ($env:Path -eq $saved['Path'])

    Run 'v9.9.9' "$root/a dir/with  [spaces]"
    Check 'installs into a path with spaces and brackets' (-not $message -and (Test-Path -LiteralPath "$root/a dir/with  [spaces]/suzi.exe"))
    $env:PROCESSOR_ARCHITECTURE = 'ARM64'
    Run '9.9.9' "$root/arm"
    Check 'installs the x86_64 build on ARM64' (-not $message -and (Test-Path "$root/arm/suzi.exe"))

    $old = "$root/old"
    $null = New-Item -ItemType Directory $old
    Set-Content "$old/suzi.exe" 'old'
    function Refuse($what, $expected, $version) {
        Run $version $old
        Check "refuses $what" ($message -like "*$expected*" -and (Get-Content "$old/suzi.exe") -eq 'old' -and
            @(Get-ChildItem -Force $old).Count -eq 1 -and (Clean))
    }
    Refuse 'a bad checksum' 'checksum mismatch' '9.9.8'
    Refuse 'an archive without a checksum' 'has no x86_64-pc-windows-msvc archive' '9.9.7'
    Refuse 'an archive that is listed but missing' 'could not download' '9.9.6'
    Refuse 'duplicate checksums' 'malformed entry' '9.9.5'
    Refuse 'a binary that reports another version' 'did not report' '9.9.4'
    Refuse 'an unknown version' 'could not download' '1.0.0'
    Refuse 'an invalid version' 'invalid version' '../9.9.9'
    $env:PROCESSOR_ARCHITECTURE = 'x86'
    Refuse 'an unsupported architecture' 'no prebuilt binary' '9.9.9'
    $env:PROCESSOR_ARCHITECTURE = 'AMD64'

    Run '9.9.9' $old
    Check 'replaces an existing binary' (-not $message -and (& "$old/suzi.exe") -eq 'suzi 9.9.9')

    # Cut the script off after every line, and inside the last one.
    $env:SUZI_VERSION = '9.9.9'
    $env:SUZI_INSTALL_DIR = "$root/partial"
    $whole = $script.TrimEnd()
    $cuts = @(for ($at = $whole.IndexOf("`n"); $at -ge 0; $at = $whole.IndexOf("`n", $at + 1)) { $at + 1 })
    $cuts += ($whole.Length - 5), ($whole.Length - 1)
    $ran = @(foreach ($cut in $cuts) {
        try { $null = Invoke-Expression $whole.Substring(0, $cut) } catch { $null = $_ }
        if ((Test-Path "$root/partial") -or -not (Clean)) { $cut }
    })
    Check "does nothing when cut off (at: $ran)" ($ran.Count -eq 0)
} finally {
    foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
    Remove-Item -Recurse -Force $root
}

if ($script:fails) { throw "$script:fails failed" }
Write-Host 'all passed'
# Otherwise the exit code is that of the last program a cut-off script ran.
exit 0

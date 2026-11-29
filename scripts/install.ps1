# pkgwall installer for Windows (PowerShell 5.1+ / PowerShell 7+)
# Usage:
#   irm https://github.com/rxxusp/pkgwall/releases/latest/download/install.ps1 | iex
#   $env:PKGWALL_VERSION = "v0.1.0"; irm https://github.com/rxxusp/pkgwall/releases/latest/download/install.ps1 | iex

$ErrorActionPreference = "Stop"

$Repo = if ($env:PKGWALL_REPO) { $env:PKGWALL_REPO } else { "rxxusp/pkgwall" }
$Version = if ($env:PKGWALL_VERSION) { $env:PKGWALL_VERSION } else { "latest" }
$InstallDir = if ($env:PKGWALL_INSTALL_DIR) { $env:PKGWALL_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "pkgwall\bin" }

$Arch = $env:PROCESSOR_ARCHITECTURE
switch -Regex ($Arch) {
    "^(AMD64|x86_64)$" { $Target = "x86_64-pc-windows-msvc" }
    "^(ARM64|aarch64)$" { $Target = "aarch64-pc-windows-msvc" }
    default { throw "Unsupported Windows architecture: $Arch" }
}

if ($Version -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} else {
    $Tag = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"
}

$Archive = "pkgwall-$Target.zip"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("pkgwall-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $Archive
    Write-Host "Downloading $Archive from $BaseUrl..."
    Invoke-WebRequest -Uri "$BaseUrl/$Archive" -OutFile $ZipPath -UseBasicParsing

    $SumsPath = Join-Path $TmpDir "SHA256SUMS.txt"
    try {
        Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsPath -UseBasicParsing
        $ExpectedLine = Get-Content $SumsPath | Where-Object { $_ -match ("\s+" + [regex]::Escape($Archive) + "$") } | Select-Object -First 1
        if ($ExpectedLine) {
            $Expected = ($ExpectedLine -split "\s+")[0].ToLowerInvariant()
            $Actual = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($Actual -ne $Expected) {
                throw "SHA-256 verification failed for $Archive! Expected $Expected, got $Actual"
            }
            Write-Host "Verified SHA-256: $Actual"
        }
    } catch {
        Write-Warning "Skipping SHA256SUMS.txt check: $_"
    }

    $ExtractDir = Join-Path $TmpDir "extracted"
    Expand-Archive -Path $ZipPath -DestinationPath $ExtractDir -Force

    $BinFile = Get-ChildItem -Path $ExtractDir -Recurse -Filter "pkgwall.exe" | Select-Object -First 1
    if (-not $BinFile) {
        throw "pkgwall.exe not found inside $Archive"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $DestExe = Join-Path $InstallDir "pkgwall.exe"
    Copy-Item -Path $BinFile.FullName -Destination $DestExe -Force

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not $UserPath) { $UserPath = "" }
    $PathParts = $UserPath -split ";" | Where-Object { $_ -ne "" }
    if ($PathParts -notcontains $InstallDir) {
        $NewPath = if ($UserPath) { "$UserPath;$InstallDir" } else { $InstallDir }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to your User PATH (restart terminal to pick it up in other sessions)."
    }

    Write-Host "Installed pkgwall to $DestExe"
    & $DestExe --version
} finally {
    Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}

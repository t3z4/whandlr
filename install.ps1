# whandlr installer for Windows (PowerShell 5.1+).
# Usage:
#   .\install.ps1 [-Version <tag>] [-Uninstall]
# Environment:
#   WHANDLR_INSTALL_DIR   Install directory override
#   WHANDLR_REPO          GitHub repo slug (default: t3z4/whandlr)
#   WHANDLR_DOWNLOAD_BASE Override base URL for release assets

[CmdletBinding()]
param(
    [switch]$Uninstall,
    [string]$Version = "latest"
)

$ErrorActionPreference = "Stop"

$Repo = $env:WHANDLR_REPO
if ([string]::IsNullOrWhiteSpace($Repo)) { $Repo = "t3z4/whandlr" }

if (-not [string]::IsNullOrWhiteSpace($env:WHANDLR_INSTALL_DIR)) {
    $InstallDir = $env:WHANDLR_INSTALL_DIR
} else {
    $InstallDir = Join-Path $env:LOCALAPPDATA "Programs\whandlr"
}

$DataDir = Join-Path $env:USERPROFILE ".local\state\whandlr"

function Remove-FromUserPath {
    param([string]$Dir)
    $current = [Environment]::GetEnvironmentVariable("Path", "User")
    if ([string]::IsNullOrEmpty($current)) { return }
    $target = $Dir.TrimEnd('\')
    $kept = @()
    foreach ($entry in $current.Split(';')) {
        if ([string]::IsNullOrWhiteSpace($entry)) { continue }
        if ($entry.TrimEnd('\') -ieq $target) { continue }
        $kept += $entry
    }
    [Environment]::SetEnvironmentVariable("Path", ($kept -join ';'), "User")
}

function Add-ToUserPath {
    param([string]$Dir)
    $current = [Environment]::GetEnvironmentVariable("Path", "User")
    $entries = @()
    if (-not [string]::IsNullOrEmpty($current)) {
        $entries = $current.Split(';')
    }
    $target = $Dir.TrimEnd('\')
    foreach ($entry in $entries) {
        if ([string]::IsNullOrWhiteSpace($entry)) { continue }
        if ($entry.TrimEnd('\') -ieq $target) {
            Write-Host "PATH entry already present, leaving User PATH unchanged."
            return
        }
    }
    $newPath = $Dir
    if (-not [string]::IsNullOrEmpty($current)) {
        $newPath = $current.TrimEnd(';') + ';' + $Dir
    }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Write-Host "Added $Dir to your User PATH."
}

if ($Uninstall) {
    if (Test-Path $InstallDir) {
        Remove-Item -Path $InstallDir -Recurse -Force
        Write-Host "Removed $InstallDir"
    } else {
        Write-Host "No install folder found at $InstallDir"
    }
    Remove-FromUserPath -Dir $InstallDir
    Write-Host "Removed whandlr from your User PATH (if present)."
    Write-Host "Uninstall complete."
    Write-Host ""
    Write-Host "Your daemon data was NOT deleted. Default data location:"
    Write-Host "  $DataDir"
    Write-Host "Remove that folder manually if you want a full cleanup."
    return
}

# Release assets are named whandlr-<tag>-<os>-<arch>, so for the
# default "latest" install the exact asset name is resolved from the
# release's SHA256SUMS below instead of being constructed here.
if (-not [string]::IsNullOrWhiteSpace($env:WHANDLR_DOWNLOAD_BASE)) {
    $ReleaseDir = $env:WHANDLR_DOWNLOAD_BASE.TrimEnd('/')
} elseif ($Version -eq "latest") {
    $ReleaseDir = "https://github.com/$Repo/releases/latest/download"
} else {
    $ReleaseDir = "https://github.com/$Repo/releases/download/$Version"
}
$SumsUrl = "$ReleaseDir/SHA256SUMS"
$Artifact = $null
if ($Version -ne "latest") {
    $Artifact = "whandlr-$Version-windows-x86_64.zip"
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("whandlr-install-" + [System.Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
    $SumsPath = Join-Path $TmpDir "SHA256SUMS"

    Write-Host "Downloading SHA256SUMS ..."
    Invoke-WebRequest -Uri $SumsUrl -OutFile $SumsPath -UseBasicParsing

    if ($Version -eq "latest") {
        foreach ($line in Get-Content $SumsPath) {
            $parts = $line.Trim() -split '\s+'
            if ($parts.Count -ge 2) {
                $name = $parts[1].TrimStart('*')
                if ($name.StartsWith("whandlr-") -and $name.EndsWith("-windows-x86_64.zip")) {
                    $Artifact = $name
                    break
                }
            }
        }
        if ([string]::IsNullOrWhiteSpace($Artifact)) {
            throw "SHA256SUMS lists no whandlr build for windows-x86_64. Nothing was installed."
        }
    }
    $ArtifactUrl = "$ReleaseDir/$Artifact"
    $ZipPath = Join-Path $TmpDir $Artifact

    Write-Host "Downloading $Artifact ..."
    Invoke-WebRequest -Uri $ArtifactUrl -OutFile $ZipPath -UseBasicParsing

    $expected = $null
    foreach ($line in Get-Content $SumsPath) {
        $parts = $line.Trim() -split '\s+'
        if ($parts.Count -ge 2) {
            $name = $parts[1].TrimStart('*')
            if ($name -eq $Artifact) {
                $expected = $parts[0]
                break
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($expected)) {
        throw "No checksum entry for $Artifact in SHA256SUMS. Refusing to install without checksum verification."
    }

    $actual = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash
    if ($actual -ine $expected) {
        throw "Checksum mismatch for $Artifact. Expected $expected, got $actual. Nothing was installed."
    }
    Write-Host "Checksum verified."

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    Expand-Archive -Path $ZipPath -DestinationPath $InstallDir -Force

    $ExePath = Join-Path $InstallDir "whandlr.exe"
    if (-not (Test-Path $ExePath)) {
        throw "The archive did not contain whandlr.exe. Nothing was registered on PATH."
    }
    Write-Host "Installed whandlr to $ExePath"

    Add-ToUserPath -Dir $InstallDir

    Write-Host ""
    Write-Host "Open a new terminal so the updated PATH takes effect."
    Write-Host "Verifying the installation:"
    & $ExePath --version
    Write-Host "Done. Run 'whandlr --help' to get started."
}
finally {
    if (Test-Path $TmpDir) {
        Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$ErrorActionPreference = "Stop"
$Repo = "touchfish-lab/agy-family-dashboard"
$InstallDir = Join-Path $env:LOCALAPPDATA "agyfd\bin"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$Asset = "agyfd-windows-x86_64.exe"
$Target = Join-Path $InstallDir "agyfd.exe"
$TmpFile = Join-Path $env:TEMP "$Asset.$PID.tmp"
# Pin a complete release with $env:AGYFD_VERSION = "vX.Y.Z" if `latest` is partially uploaded.
$ReleaseTag = if ($env:AGYFD_VERSION) { $env:AGYFD_VERSION } else { "latest" }
if ($ReleaseTag -eq "latest") {
    $BaseUrl = "https://github.com/$Repo/releases/latest/download"
} elseif ($ReleaseTag -match '^v[A-Za-z0-9._-]+$') {
    $BaseUrl = "https://github.com/$Repo/releases/download/$ReleaseTag"
} else {
    throw "AGYFD_VERSION must be a release tag like v0.1.0 (or unset for latest)"
}
$Url = "$BaseUrl/$Asset"
$ShaUrl = "$BaseUrl/$Asset.sha256"

Write-Host "Downloading $Url ..."
Invoke-WebRequest -Uri $Url -OutFile $TmpFile

$ShaResp = Invoke-WebRequest -Uri $ShaUrl -UseBasicParsing -ErrorAction Stop
$Expected = ($ShaResp.Content.Trim() -split '\s+')[0].ToLowerInvariant()
$Actual = (Get-FileHash -Path $TmpFile -Algorithm SHA256).Hash.ToLowerInvariant()
if ($Expected -ne $Actual) {
    Remove-Item -Force -ErrorAction SilentlyContinue $TmpFile
    throw "SHA-256 checksum mismatch! expected=$Expected actual=$Actual"
}
Write-Host "SHA-256 checksum verified."

Move-Item -Force $TmpFile $Target

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ([string]::IsNullOrEmpty($UserPath)) {
    [Environment]::SetEnvironmentVariable("Path", $InstallDir, "User")
    $env:Path = "$env:Path;$InstallDir"
} elseif ($UserPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstallDir", "User")
    $env:Path = "$env:Path;$InstallDir"
}

Write-Host "Installed agyfd.exe to $Target"

$ErrorActionPreference = "Stop"
$Repo = "touchfish-lab/agy-family-dashboard"
$InstallDir = Join-Path $env:LOCALAPPDATA "agyfd\bin"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$Asset = "agyfd-windows-x86_64.exe"
$Target = Join-Path $InstallDir "agyfd.exe"
$TmpFile = Join-Path $env:TEMP "$Asset.$PID.tmp"
$BaseUrl = "https://github.com/$Repo/releases/latest/download"
$Url = "$BaseUrl/$Asset"
$ShaUrl = "$BaseUrl/$Asset.sha256"

Write-Host "Downloading $Url ..."
Invoke-WebRequest -Uri $Url -OutFile $TmpFile

try {
    $ShaResp = Invoke-WebRequest -Uri $ShaUrl -UseBasicParsing -ErrorAction Stop
    $Expected = ($ShaResp.Content.Trim() -split '\s+')[0].ToLowerInvariant()
    $Actual = (Get-FileHash -Path $TmpFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Expected -ne $Actual) {
        Remove-Item -Force -ErrorAction SilentlyContinue $TmpFile
        throw "SHA-256 checksum mismatch! expected=$Expected actual=$Actual"
    }
    Write-Host "SHA-256 checksum verified."
} catch {
    if ($_.Exception.Message -like "*checksum mismatch*") { throw }
}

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

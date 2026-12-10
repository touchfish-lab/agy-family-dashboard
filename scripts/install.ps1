$ErrorActionPreference = "Stop"
$Repo = "touchfish-lab/agy-family-dashboard"
$InstallDir = Join-Path $env:LOCALAPPDATA "agyfd\bin"
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$Target = Join-Path $InstallDir "agyfd.exe"
$Url = "https://github.com/$Repo/releases/latest/download/agyfd-windows-x86_64.exe"
Write-Host "Downloading $Url ..."
Invoke-WebRequest -Uri $Url -OutFile $Target

$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($UserPath -notlike "*$InstallDir*") {
    [Environment]::SetEnvironmentVariable("Path", "$UserPath;$InstallDir", "User")
    $env:Path = "$env:Path;$InstallDir"
}

Write-Host "Installed agyfd.exe to $Target"

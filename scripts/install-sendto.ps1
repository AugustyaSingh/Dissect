$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$exePath = Join-Path $repoRoot "bin\dissect.exe"
if (-not (Test-Path $exePath)) {
    $exePath = Join-Path $repoRoot "dissect.exe"
}
if (-not (Test-Path $exePath)) {
    throw "dissect.exe not found in bin\ or repo root. Build it first with: go build -o bin\dissect.exe ./cmd/dissect"
}

$wrapperPath = Join-Path $repoRoot "scripts\dissect-sendto.cmd"
$wrapper = "@echo off`r`n`"$exePath`" scan %1 --save`r`necho.`r`npause`r`n"
Set-Content -Path $wrapperPath -Value $wrapper -Encoding ASCII

$sendTo = [Environment]::GetFolderPath("SendTo")
$lnkPath = Join-Path $sendTo "Dissect.lnk"
$ws = New-Object -ComObject WScript.Shell
$lnk = $ws.CreateShortcut($lnkPath)
$lnk.TargetPath = $wrapperPath
$lnk.WorkingDirectory = $repoRoot
$lnk.Description = "Scan file statically with Dissect"
$lnk.Save()

Write-Host "Installed Send To shortcut at: $lnkPath"
Write-Host "Right-click any file -> Send to -> Dissect"

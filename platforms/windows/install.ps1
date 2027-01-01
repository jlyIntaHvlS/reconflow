#requires -Version 5.1
<#
  Install the ReconFlow launcher on Windows:
    · Start Menu shortcut  "ReconFlow"      -> starts the tray app (ReconFlow.vbs)
    · Desktop shortcut     "ReconFlow"
    · optional -Login: the same shortcut in the Startup folder (tray starts at login)
  Usage:
    powershell -ExecutionPolicy Bypass -File platforms\windows\install.ps1 [-Login]
#>
param([switch]$Login)

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$vbs = Join-Path $here 'ReconFlow.vbs'
if (-not (Test-Path $vbs)) { throw "ReconFlow.vbs not found next to install.ps1" }
$shell = New-Object -ComObject WScript.Shell

function New-Shortcut([string]$lnk) {
  $s = $shell.CreateShortcut($lnk)
  $s.TargetPath = Join-Path $env:SystemRoot 'System32\wscript.exe'
  $s.Arguments = '"' + $vbs + '"'
  $s.WorkingDirectory = $here
  $s.IconLocation = (Join-Path $env:SystemRoot 'System32\shell32.dll') + ',13'
  $s.Description = 'ReconFlow - local exposure assessment platform'
  $s.Save()
}

$programs = [Environment]::GetFolderPath('Programs')
$desktop = [Environment]::GetFolderPath('Desktop')
$startMenu = Join-Path $programs 'ReconFlow.lnk'
$desktopLnk = Join-Path $desktop 'ReconFlow.lnk'
New-Shortcut $startMenu
New-Shortcut $desktopLnk
Write-Host "installed: $startMenu"
Write-Host "installed: $desktopLnk"

if ($Login) {
  $startup = [Environment]::GetFolderPath('Startup')
  $loginLnk = Join-Path $startup 'ReconFlow.lnk'
  New-Shortcut $loginLnk
  Write-Host "installed (auto-start at login): $loginLnk"
}

Write-Host ''
Write-Host 'Launch it from the Start Menu ("ReconFlow") or the desktop shortcut.'
Write-Host 'CLI (optional): powershell -ExecutionPolicy Bypass -File platforms\windows\ReconFlow.ps1 -Action status|start|stop|restart|open'

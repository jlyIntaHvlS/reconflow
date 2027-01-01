#requires -Version 5.1
<#
  ReconFlow launcher and tray app for Windows.
  Usage:
    powershell -ExecutionPolicy Bypass -File platforms\windows\ReconFlow.ps1 -Action open|start|stop|restart|status|logs|tray
  No modules, no third-party tools: Windows PowerShell 5.1+ and Python 3.9+ are all it needs.
#>
param(
  [ValidateSet('open', 'start', 'stop', 'restart', 'status', 'logs', 'tray')]
  [string]$Action = 'open'
)

$ErrorActionPreference = 'SilentlyContinue'
$Root   = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Port   = 8848
$Url    = "http://127.0.0.1:$Port/"
$Health = "http://127.0.0.1:$Port/api/health"
$Server = Join-Path $Root 'app\server.py'
$LogDir = Join-Path $env:LOCALAPPDATA 'ReconFlow'
$LogOut = Join-Path $LogDir 'service.log'
$LogErr = Join-Path $LogDir 'service.err.log'

function Test-Running {
  try {
    $r = Invoke-WebRequest -Uri $Health -UseBasicParsing -TimeoutSec 2
    return $r.StatusCode -eq 200
  } catch { return $false }
}

function Get-Python {
  foreach ($n in @('python3', 'python', 'py')) {
    $c = Get-Command $n -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
  }
  return $null
}

function Start-Server {
  if (Test-Running) { return $true }
  $py = Get-Python
  if (-not $py) {
    Write-Host 'Python 3 not found - install Python 3.10+ from python.org or the Microsoft Store.'
    return $false
  }
  New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
  $env:RECONFLOW_NO_BROWSER = '1'
  $env:PYTHONUNBUFFERED = '1'
  Start-Process -FilePath $py -ArgumentList @("`"$Server`"", "$Port") -WorkingDirectory $Root `
    -WindowStyle Hidden -RedirectStandardOutput $LogOut -RedirectStandardError $LogErr
  for ($i = 0; $i -lt 60; $i++) {
    Start-Sleep -Milliseconds 250
    if (Test-Running) { return $true }
  }
  Write-Host "Service did not start - see $LogErr"
  return $false
}

function Stop-Server {
  $conns = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
  if (-not $conns) { Write-Host 'ReconFlow is not running'; return }
  $conns | Select-Object -ExpandProperty OwningProcess -Unique | ForEach-Object {
    Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue
  }
  Write-Host 'ReconFlow stopped'
}

function Open-Platform {
  if (Start-Server) { Start-Process $Url }
}

function Open-Log {
  if (-not (Test-Path $LogOut)) {
    New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
    New-Item -ItemType File -Force -Path $LogOut | Out-Null
  }
  Start-Process notepad.exe $LogOut
}

function New-DotIcon([bool]$on) {
  $bmp = New-Object System.Drawing.Bitmap 16, 16
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
  if ($on) { $color = [System.Drawing.Color]::FromArgb(86, 207, 142) }
  else { $color = [System.Drawing.Color]::FromArgb(140, 150, 165) }
  $brush = New-Object System.Drawing.SolidBrush($color)
  $g.FillEllipse($brush, 2, 2, 12, 12)
  if ($on) {
    $pen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(86, 182, 247), 1.5)
    $g.DrawEllipse($pen, 1, 1, 13, 13)
  }
  $g.Dispose()
  return [System.Drawing.Icon]::FromHandle($bmp.GetHicon())
}

function Update-Tray {
  $on = Test-Running
  $script:tray.Icon = if ($on) { $script:iconOn } else { $script:iconOff }
  $script:tray.Text = if ($on) { "ReconFlow - running on $Port" } else { 'ReconFlow - stopped' }
  $script:miStatus.Text = $script:tray.Text
  $script:miStart.Enabled = -not $on
  $script:miStop.Enabled = $on
  $script:miRestart.Enabled = $on
}

function Show-Tray {
  Add-Type -AssemblyName System.Windows.Forms
  Add-Type -AssemblyName System.Drawing

  $script:iconOn = New-DotIcon $true
  $script:iconOff = New-DotIcon $false
  $script:tray = New-Object System.Windows.Forms.NotifyIcon
  $script:tray.Icon = $script:iconOff
  $script:tray.Text = 'ReconFlow'

  $menu = New-Object System.Windows.Forms.ContextMenuStrip
  $script:miStatus  = New-Object System.Windows.Forms.ToolStripMenuItem 'ReconFlow - checking...'
  $script:miStatus.Enabled = $false
  $miOpen    = New-Object System.Windows.Forms.ToolStripMenuItem 'Open platform'
  $script:miStart   = New-Object System.Windows.Forms.ToolStripMenuItem 'Start service'
  $script:miStop    = New-Object System.Windows.Forms.ToolStripMenuItem 'Stop service'
  $script:miRestart = New-Object System.Windows.Forms.ToolStripMenuItem 'Restart service'
  $miLogs    = New-Object System.Windows.Forms.ToolStripMenuItem 'Open service log'
  $miExit    = New-Object System.Windows.Forms.ToolStripMenuItem 'Quit ReconFlow'
  $sep1 = New-Object System.Windows.Forms.ToolStripSeparator
  $sep2 = New-Object System.Windows.Forms.ToolStripSeparator

  $miOpen.Add_Click({ Open-Platform })
  $script:miStart.Add_Click({ Start-Server | Out-Null; Update-Tray })
  $script:miStop.Add_Click({ Stop-Server; Update-Tray })
  $script:miRestart.Add_Click({ Stop-Server; Start-Sleep -Milliseconds 800; Start-Server | Out-Null; Update-Tray })
  $miLogs.Add_Click({ Open-Log })
  $miExit.Add_Click({ $script:tray.Visible = $false; [System.Windows.Forms.Application]::ExitThread() })

  [void]$menu.Items.Add($script:miStatus)
  [void]$menu.Items.Add($sep1)
  [void]$menu.Items.Add($miOpen)
  [void]$menu.Items.Add($script:miStart)
  [void]$menu.Items.Add($script:miStop)
  [void]$menu.Items.Add($script:miRestart)
  [void]$menu.Items.Add($sep2)
  [void]$menu.Items.Add($miLogs)
  [void]$menu.Items.Add($miExit)
  $script:tray.ContextMenuStrip = $menu
  $script:tray.add_DoubleClick({ Open-Platform })

  $timer = New-Object System.Windows.Forms.Timer
  $timer.Interval = 2500
  $timer.Add_Tick({ Update-Tray })
  $timer.Start()
  Update-Tray
  $script:tray.Visible = $true
  [System.Windows.Forms.Application]::Run()
}

switch ($Action) {
  'open'    { Open-Platform }
  'start'   { if (Start-Server) { Write-Host "ReconFlow running at $Url" } }
  'stop'    { Stop-Server }
  'restart' { Stop-Server; Start-Sleep -Milliseconds 800; if (Start-Server) { Write-Host 'ReconFlow restarted' } }
  'status'  { if (Test-Running) { Write-Host "running  $Url" } else { Write-Host 'not running' } }
  'logs'    {
    if (-not (Test-Path $LogOut)) {
      New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
      New-Item -ItemType File -Force -Path $LogOut | Out-Null
    }
    Get-Content $LogOut -Wait -Tail 60
  }
  'tray'    { Show-Tray }
}

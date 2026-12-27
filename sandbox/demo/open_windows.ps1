<#
Opens the two demo windows side by side (A left: decision_watch, B right: demo_attacker).
Run AFTER prepare_demo.ps1 has finished and the sidecar window shows "model mode: OFFICIAL_EVALUATION".

  powershell -ExecutionPolicy Bypass -File .\sandbox\demo\open_windows.ps1

Window B waits for Enter, so start your screen recorder first, then press Enter in B.
It does not touch the VM, the firewall or the sidecar.
#>
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
$py   = Join-Path $repo '.venv\Scripts\python.exe'
if (-not (Test-Path $py)) { throw "Not found: $py" }

Add-Type -AssemblyName System.Windows.Forms
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class Win32 {
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr after, int x, int y, int w, int hgt, uint flags);
}
'@
[void][Win32]::SetProcessDPIAware()
$area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
$half = [int]($area.Width / 2)

$cmdA = "`$Host.UI.RawUI.WindowTitle='A - decision_watch'; Set-Location '$repo'; & '$py' -m sandbox.demo.decision_watch"
$cmdB = "`$Host.UI.RawUI.WindowTitle='B - demo_attacker'; Set-Location '$repo'; " +
        "Read-Host 'Bat quay man hinh truoc, roi nhan Enter de chay demo'; " +
        "& '$py' -m sandbox.demo.demo_attacker --act all"

$pa = Start-Process powershell -PassThru -ArgumentList '-NoExit','-ExecutionPolicy','Bypass','-Command',$cmdA
$pb = Start-Process powershell -PassThru -ArgumentList '-NoExit','-ExecutionPolicy','Bypass','-Command',$cmdB
Start-Sleep -Seconds 2

function Place($p, $x) {
  $p.Refresh()
  if ($p.MainWindowHandle -eq [IntPtr]::Zero) { return $false }
  # SWP_NOZORDER (0x4) | SWP_SHOWWINDOW (0x40)
  return [Win32]::SetWindowPos($p.MainWindowHandle, [IntPtr]::Zero, $x, $area.Y, $half, $area.Height, 0x44)
}
$okA = Place $pa $area.X
$okB = Place $pb ($area.X + $half)
if (-not ($okA -and $okB)) {
  Write-Warning 'Could not position the windows (Windows Terminal may host them). Snap them yourself: click a window, press Win+Left / Win+Right.'
}
Write-Host 'Opened A (left) and B (right). Increase font size with Ctrl+mouse wheel if needed.'

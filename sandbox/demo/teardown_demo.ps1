<#
Cleans up after the demo: stops the sidecar, re-enables the python.exe Block rules, shuts the VM down.
  .\sandbox\demo\teardown_demo.ps1 [-KeepVm]
#>
param([switch]$KeepVm)
$vmrun = 'C:\Program Files\VMware\VMware Workstation\vmrun.exe'
$vmx   = 'D:\VMware\t15-lab\t15-lab.vmx'
Get-CimInstance Win32_Process -Filter "Name like 'python%'" |
  Where-Object { $_.CommandLine -like '*decision_sidecar*' } |
  ForEach-Object { Write-Host "Stopping sidecar PID $($_.ProcessId)"; Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$cmd = 'Get-NetFirewallRule -Direction Inbound -Action Block | Where-Object { (Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $_).Program -like "*python.exe" } | Enable-NetFirewallRule'
if ($isAdmin) { Invoke-Expression $cmd; Write-Host 'python.exe Block rules re-enabled.' }
else { Write-Warning 'Not Administrator: in an Administrator PowerShell run:'; Write-Host "  $cmd" }
if (-not $KeepVm) { & $vmrun -T ws stop $vmx soft; Write-Host 'VM stopped.' }

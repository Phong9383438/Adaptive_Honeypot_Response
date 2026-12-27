<#
Prepares the live demo. Run from the repo root in PowerShell (Administrator is needed only for the firewall step).

  .\sandbox\demo\prepare_demo.ps1                 # adaptive Cowrie (snapshot s3-adaptive-hook) + sidecar
  .\sandbox\demo\prepare_demo.ps1 -Mode static    # static Cowrie (snapshot s2-lab-clean-isolated), no sidecar

OVERWRITES the current state of the VM t15-lab (it reverts to the snapshot). Afterwards run teardown_demo.ps1.
#>
param([ValidateSet('adaptive','static')][string]$Mode = 'adaptive')
$ErrorActionPreference = 'Stop'
$vmrun = 'C:\Program Files\VMware\VMware Workstation\vmrun.exe'
$vmx   = 'D:\VMware\t15-lab\t15-lab.vmx'
$vm    = 'labadmin@192.168.56.10'
$snap  = if ($Mode -eq 'adaptive') { 's3-adaptive-hook' } else { 's2-lab-clean-isolated' }
$repo  = (Resolve-Path "$PSScriptRoot\..\..").Path
$py    = Join-Path $repo '.venv\Scripts\python.exe'

function Test-Admin { ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) }
function Get-PyBlockRules {
  Get-NetFirewallRule -Direction Inbound -Action Block |
    Where-Object { (Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $_).Program -like '*python.exe' }
}

Write-Host "[1/5] Reverting VM to snapshot $snap ..."
& $vmrun -T ws list | Select-String 't15-lab.vmx' | ForEach-Object { & $vmrun -T ws stop $vmx hard | Out-Null }
& $vmrun -T ws revertToSnapshot $vmx $snap
& $vmrun -T ws start $vmx nogui

Write-Host "[2/5] Waiting for SSH ..."
$ok = $false
$ErrorActionPreference = 'Continue'   # Windows PowerShell 5.1 turns ssh's stderr into a terminating error otherwise
for ($i = 0; $i -lt 40 -and -not $ok; $i++) {
  ssh -o BatchMode=yes -o ConnectTimeout=3 $vm true 2>$null
  if ($LASTEXITCODE -eq 0) { $ok = $true } else { Start-Sleep -Seconds 3 }
}
$ErrorActionPreference = 'Stop'
if (-not $ok) { throw 'VM did not answer on SSH within ~2 minutes.' }

if ($Mode -eq 'adaptive') {
  Write-Host "[3/5] Installing the current hook (the snapshot holds an old version) ..."
  scp -q "$repo\sandbox\cowrie_adaptive\t15adaptive.py" "${vm}:/tmp/t15adaptive.py"
  ssh $vm 'sudo install -o cowrie -g cowrie -m 644 /tmp/t15adaptive.py /home/cowrie/cowrie/src/cowrie/output/t15adaptive.py'
} else { Write-Host '[3/5] Static mode: no hook to install.' }

Write-Host "[4/5] Restarting Cowrie with empty logs ..."
$bash = @'
cd /home/cowrie/cowrie && source cowrie-env/bin/activate
cowrie stop >/dev/null 2>&1
for i in $(seq 1 30); do cowrie status 2>&1 | grep -q "not running" && break; sleep 1; done
rm -f var/log/cowrie/cowrie.json* var/log/cowrie/cowrie.log* var/lib/cowrie/downloads/*
cowrie start >/dev/null 2>&1
sleep 3; cowrie status
'@
$b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($bash -replace "`r", '')))
ssh $vm "echo $b64 | base64 -d | sudo -u cowrie bash -s"

if ($Mode -eq 'adaptive') {
  Write-Host "[5/5] Firewall + sidecar ..."
  $rules = @(Get-PyBlockRules | Where-Object { $_.Enabled -eq 'True' })
  if ($rules.Count -gt 0) {
    if (Test-Admin) { $rules | Disable-NetFirewallRule; Write-Host "  Disabled $($rules.Count) python.exe Block rule(s) (re-enabled by teardown_demo.ps1)." }
    else {
      Write-Warning 'python.exe Block rules (Public) are enabled and will drop the sidecar traffic. In an Administrator PowerShell run:'
      Write-Host   '  Get-NetFirewallRule -Direction Inbound -Action Block | Where-Object { (Get-NetFirewallApplicationFilter -AssociatedNetFirewallRule $_).Program -like "*python.exe" } | Disable-NetFirewallRule'
      Read-Host 'Press Enter once done'
    }
  }
  Start-Process -FilePath $py -WorkingDirectory $repo -ArgumentList '-m','sandbox.cowrie_adaptive.decision_sidecar','--policy','rule','--model','artifacts/models/best_classifier.joblib'
  Write-Host '  Sidecar started in its own window (model mode must read OFFICIAL_EVALUATION).'
} else { Write-Host '[5/5] Static mode: no sidecar.' }

Write-Host @"

Ready ($Mode). Open three windows in the repo root:
  A  .venv\Scripts\python.exe -m sandbox.demo.decision_watch     # shows each decision (adaptive only)
  B  .venv\Scripts\python.exe -m sandbox.demo.demo_attacker --act all
"@

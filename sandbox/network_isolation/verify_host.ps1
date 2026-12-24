# Host-side isolation checks for the t15-lab host-only network (run in an elevated PowerShell).
#   .\sandbox\network_isolation\verify_host.ps1
param([string]$LabIp = "192.168.56.1", [string]$Prefix = "192.168.56.")

$fails = 0
function Pass($m) { Write-Host "PASS  $m" -ForegroundColor Green }
function Warn($m) { Write-Host "WARN  $m" -ForegroundColor Yellow }
function Fail($m) { Write-Host "FAIL  $m" -ForegroundColor Red; $script:fails++ }

# 1. Host-only adapter exists with the lab address
$addr = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -eq $LabIp }
if ($addr) { Pass "host adapter has $LabIp (prefix /$($addr.PrefixLength))" } else { Fail "no adapter with $LabIp (VMnet1 not configured?)" }

if ($addr) {
    # 2. The host-only adapter must not forward packets to other networks
    $iface = Get-NetIPInterface -InterfaceIndex $addr.InterfaceIndex -AddressFamily IPv4
    if ($iface.Forwarding -eq "Disabled") { Pass "IP forwarding disabled on '$($iface.InterfaceAlias)'" } else { Fail "IP forwarding is $($iface.Forwarding) on '$($iface.InterfaceAlias)'" }

    # 3. No default route through the host-only adapter
    $gw = Get-NetRoute -InterfaceIndex $addr.InterfaceIndex -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue
    if (-not $gw) { Pass "no default route via the host-only adapter" } else { Fail "default route exists via the host-only adapter" }
}

# 4. Internet Connection Sharing. The service also runs for WSL2/Hyper-V "Default Switch", so a running
#    service is only a warning: check by hand that VMnet1 has sharing OFF (ncpa.cpl -> VMnet1 -> Properties -> Sharing).
$ics = Get-Service -Name SharedAccess -ErrorAction SilentlyContinue
if (-not $ics -or $ics.Status -ne "Running") { Pass "Internet Connection Sharing (SharedAccess) not running" }
else { Warn "SharedAccess (ICS) is running (normal with WSL2/Hyper-V). MANUAL: confirm sharing is OFF on the VMnet1 adapter" }

# 5. Global IPv4 forwarding
$fwd = (Get-NetIPInterface -AddressFamily IPv4 | Where-Object { $_.Forwarding -eq "Enabled" } | Select-Object -ExpandProperty InterfaceAlias) -join ", "
if (-not $fwd) { Pass "no IPv4 interface has forwarding enabled" } else { Fail "forwarding enabled on: $fwd" }

# 6. Lab config agrees with what the code enforces
$cfg = Select-String -Path (Join-Path $PSScriptRoot "..\..\configs\project_config.yaml") -Pattern 'network_cidr:\s*"?([0-9./]+)"?'
if ($cfg -and $cfg.Matches[0].Groups[1].Value -eq "${Prefix}0/24") { Pass "configs/project_config.yaml lab.network_cidr = ${Prefix}0/24" } else { Fail "lab.network_cidr in config is not ${Prefix}0/24" }

Write-Host ""
if ($fails -eq 0) { Write-Host "HOST CHECKS PASSED" -ForegroundColor Green } else { Write-Host "$fails host check(s) failed" -ForegroundColor Red; exit 1 }

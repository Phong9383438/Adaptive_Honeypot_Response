#!/usr/bin/env bash
# Run INSIDE the t15-lab VM. Every check must PASS before taking snapshot s2-lab-clean-isolated.
#   bash verify_isolation.sh --host-lan-ip 192.168.1.23 [--lan-gateway 192.168.1.1]
# Sends only a few pings/one HTTPS request that are EXPECTED to fail; safe to run when isolated.

LAB_PREFIX="192.168.56."
LAB_HOST_IP="192.168.56.1"
VM_IP="192.168.56.10"
HOST_LAN_IP=""
LAN_GW=""

while [ $# -gt 0 ]; do
  case "$1" in
    --host-lan-ip) HOST_LAN_IP="$2"; shift 2 ;;
    --lan-gateway) LAN_GW="$2"; shift 2 ;;
    *) echo "unknown arg: $1"; exit 2 ;;
  esac
done

fails=0
ok()   { echo "PASS  $1"; }
bad()  { echo "FAIL  $1"; fails=$((fails + 1)); }
check_true()  { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
check_false() { if eval "$2"; then bad "$1"; else ok "$1"; fi; }

ifaces=$(ip -o link show | awk -F': ' '{print $2}' | grep -vx lo | wc -l)
check_true  "B1 exactly one non-loopback interface (found $ifaces)" "[ $ifaces -eq 1 ]"
check_true  "B1 VM address is $VM_IP/24" "ip -4 -o addr show | grep -q 'inet $VM_IP/24'"
check_false "B2 no default route" "ip route | grep -q '^default'"
check_false "B2 no route outside ${LAB_PREFIX}0/24" "ip route | grep -v '${LAB_PREFIX}' | grep -q ."
check_true  "B3 host $LAB_HOST_IP reachable" "ping -c 2 -W 2 $LAB_HOST_IP >/dev/null 2>&1"
check_false "B4 8.8.8.8 unreachable" "ping -c 2 -W 2 8.8.8.8 >/dev/null 2>&1"
check_false "B4 1.1.1.1 unreachable" "ping -c 2 -W 2 1.1.1.1 >/dev/null 2>&1"
check_false "B5 DNS resolution fails" "getent hosts example.com >/dev/null 2>&1"
check_false "B6 HTTPS to Internet fails" "curl -sS -m 6 -o /dev/null https://example.com 2>/dev/null"

if [ -n "$HOST_LAN_IP" ]; then
  check_false "B7 physical host LAN IP $HOST_LAN_IP unreachable" "ping -c 2 -W 2 $HOST_LAN_IP >/dev/null 2>&1"
else
  echo "SKIP  B7 (pass --host-lan-ip <Windows LAN IP>)"; fails=$((fails + 1))
fi
if [ -n "$LAN_GW" ]; then
  check_false "B8 LAN gateway $LAN_GW unreachable" "ping -c 2 -W 2 $LAN_GW >/dev/null 2>&1"
else
  echo "SKIP  B8 (pass --lan-gateway <router IP>)"
fi

check_true  "B9 Cowrie listening on :2222" "ss -ltn | grep -q ':2222 '"
check_true  "B9 admin sshd listening on :22" "ss -ltn | grep -q ':22 '"

echo
if [ "$fails" -eq 0 ]; then
  echo "ALL CHECKS PASSED: isolation OK, you may snapshot s2-lab-clean-isolated."
else
  echo "$fails check(s) FAILED or were skipped: DO NOT run experiments yet."
  exit 1
fi

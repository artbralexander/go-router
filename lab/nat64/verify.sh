#!/bin/bash
# Stateful NAT64 against a real kernel: an IPv6-only LAN reaches IPv4 hosts through
# the router, in the default VRF and in a VRF, with the eBPF fast path doing most of
# the work. Run from the repo root in Git Bash (needs the bgplab-gorouter image):
#   docker build -t bgplab-gorouter . && bash lab/nat64/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
for mode in plain vrf; do
  echo "== NAT64, $mode =="
  out=$(docker run -i --rm --network none --privileged \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
    --entrypoint sh bgplab-gorouter -s $mode 2>/dev/null < inside.sh)
  echo "$out"
  pass=$((pass + $(echo "$out" | grep -c '  PASS'))); fail=$((fail + $(echo "$out" | grep -c '  FAIL')))
  want=30; [ "$mode" = vrf ] && want=31
  check "$mode: all the NAT64 checks ran" [ "$(echo "$out" | grep -c 'PASS\|FAIL')" = $want ]
done
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]

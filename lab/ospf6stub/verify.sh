#!/bin/bash
# OSPFv3 stub area against FRR ospf6d: go-router is the ABR between the backbone
# (o6-fa, an ASBR) and stub area 0.0.0.1 (o6-fb).
# Run from the repo root in Git Bash:  bash lab/ospf6stub/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
docker compose up -d --force-recreate >/dev/null 2>&1
echo "== OSPFv3 stub area (vs FRR ospf6d) =="
wait_for 120 "go-router: both neighbors Full" sh -c '[ "$(docker exec o6-go bgprouter cli -c "show ipv6 ospf neighbor" | grep -ci full)" = 2 ]'
wait_for 60 "FRR stub router: neighbor Full with the go-router ABR (E-bit agreed)" sh -c 'docker exec o6-fb vtysh -c "show ipv6 ospf6 neighbor" | grep -q Full'
wait_for 60 "stub router gets a default route from the ABR" sh -c 'docker exec o6-fb vtysh -c "show ipv6 route ospf6" | grep -q "::/0"'
wait_for 60 "stub router learns the backbone loopback as an inter-area route" sh -c 'docker exec o6-fb vtysh -c "show ipv6 route ospf6" | grep -q "2001:db8:a::1/128"'
wait_for 60 "backbone sees the stub router loopback" sh -c 'docker exec o6-fa vtysh -c "show ipv6 route ospf6" | grep -q "2001:db8:b::1/128"'
wait_for 60 "go-router (ABR) has the external route from the backbone ASBR" sh -c 'docker exec o6-go bgprouter cli -c "show ipv6 route" | grep -q "2001:db8:ee::/48"'
check "stub router has NO AS-external route" sh -c '! docker exec o6-fb vtysh -c "show ipv6 route ospf6" | grep -q "2001:db8:ee::/48"'
check "stub router database holds no AS-external LSA" sh -c '! docker exec o6-fb vtysh -c "show ipv6 ospf6 database" | grep -q "AS-External"'
check "go-router log: no errors" sh -c '! docker logs o6-go 2>&1 | grep -E "level=(ERROR|WARN)"'
for c in o6-fa o6-fb; do check "$c log: no crash" sh -c "! docker logs $c 2>&1 | grep -iE 'crashed|assert|SIGSEGV'"; done
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]

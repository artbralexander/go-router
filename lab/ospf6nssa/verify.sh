#!/bin/bash
# OSPFv3 NSSA (RFC 3101) against FRR ospf6d: go-router is the ABR/translator between the
# backbone (o6n-fa, an ASBR for 2001:db8:ee::/48) and NSSA 0.0.0.1 (o6n-fb, an ASBR for
# 2001:db8:bb::/48 inside the NSSA).
# Run from the repo root in Git Bash:  bash lab/ospf6nssa/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
docker compose up -d --force-recreate >/dev/null 2>&1
echo "== OSPFv3 NSSA (vs FRR ospf6d) =="
wait_for 120 "go-router: both neighbors Full" sh -c '[ "$(docker exec o6n-go bgprouter cli -c "show ipv6 ospf neighbor" | grep -ci full)" = 2 ]'
wait_for 60 "FRR NSSA router: neighbor Full with the go-router ABR (N-bit agreed)" sh -c 'docker exec o6n-fb vtysh -c "show ipv6 ospf6 neighbor" | grep -q Full'
wait_for 60 "NSSA router gets a default route from the ABR" sh -c 'docker exec o6n-fb vtysh -c "show ipv6 route ospf6" | grep -q "::/0"'
wait_for 60 "NSSA router learns the backbone loopback (inter-area)" sh -c 'docker exec o6n-fb vtysh -c "show ipv6 route ospf6" | grep -q "2001:db8:a::1/128"'
wait_for 60 "go-router learns the type 7 route 2001:db8:bb::/48 from the NSSA" sh -c 'docker exec o6n-go bgprouter cli -c "show ipv6 route" | grep -q "2001:db8:bb::/48"'
wait_for 90 "backbone ASBR receives the translated 2001:db8:bb::/48 (type 7 -> type 5)" sh -c 'docker exec o6n-fa vtysh -c "show ipv6 route ospf6" | grep -q "2001:db8:bb::/48"'
wait_for 60 "go-router has the backbone external route 2001:db8:ee::/48" sh -c 'docker exec o6n-go bgprouter cli -c "show ipv6 route" | grep -q "2001:db8:ee::/48"'
check "NSSA router has NO backbone AS-external route" sh -c '! docker exec o6n-fb vtysh -c "show ipv6 route ospf6" | grep -q "2001:db8:ee::/48"'
check "NSSA router database holds no AS-External LSA from the ABR" sh -c '! docker exec o6n-fb vtysh -c "show ipv6 ospf6 database" | grep "AS-External" | grep -q 10.9.0.9'
check "go-router log: no errors" sh -c '! docker logs o6n-go 2>&1 | grep -E "level=(ERROR|WARN)"'
for c in o6n-fa o6n-fb; do check "$c log: no crash" sh -c "! docker logs $c 2>&1 | grep -iE 'crashed|assert|SIGSEGV'"; done
echo; echo "passed: $pass  failed: $fail"
docker compose down >/dev/null 2>&1
[ "$fail" = 0 ]

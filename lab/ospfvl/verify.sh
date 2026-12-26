#!/bin/bash
# OSPFv2 virtual link against FRR. ov-fa (ABR, areas 0 and 1) and go-router (area 1 only,
# so cut off from the backbone) are joined by a virtual link through area 1, whose far
# side is the transit router ov-fr. ov-fb sits in the backbone behind ov-fa.
# Run from the repo root in Git Bash:  bash lab/ospfvl/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
docker compose up -d --force-recreate >/dev/null 2>&1
echo "== OSPFv2 virtual link (vs FRR ospfd) =="
wait_for 90 "go-router: neighbor ov-fr Full in area 1" sh -c 'docker exec ov-go bgprouter cli -c "show ip ospf neighbor" | grep 10.9.0.1 | grep -qi full'
wait_for 90 "go-router: virtual link neighbor ov-fa Full" sh -c 'docker exec ov-go bgprouter cli -c "show ip ospf neighbor" | grep 10.9.0.2 | grep -qi full'
wait_for 60 "FRR ov-fa: virtual link up with go-router" sh -c 'docker exec ov-fa vtysh -c "show ip ospf neighbor" | grep 10.9.0.9 | grep -qi full'
wait_for 60 "go-router learns the backbone loopback 192.168.55.1 (through the virtual link)" sh -c 'docker exec ov-go bgprouter cli -c "show ip route" | grep -q "192.168.55.1"'
wait_for 60 "ov-fb (backbone) learns go-router's area 1 link prefix over the virtual link" sh -c 'docker exec ov-fb vtysh -c "show ip route ospf" | grep -q "10.96.1.0/24"'
check "go-router can ping the backbone loopback" sh -c 'docker exec ov-go ping -c2 -W2 192.168.55.1'
check "route to the loopback leaves via the transit router ov-fr" sh -c 'docker exec ov-go ip route show 192.168.55.1 | grep -q 10.96.1.3'
check "go-router log: no errors" sh -c '! docker logs ov-go 2>&1 | grep -E "level=(ERROR|WARN)"'
for c in ov-fr ov-fa ov-fb; do check "$c log: no crash" sh -c "! docker logs $c 2>&1 | grep -iE 'crashed|assert|SIGSEGV'"; done
if [ "$fail" != 0 ]; then
	docker exec ov-go bgprouter cli -c "show ip route" -c "show ip ospf neighbor" -c "show ip ospf database" 2>&1
	docker exec ov-go ip route; docker exec ov-go ip -br addr; docker logs ov-go 2>&1 | tail -30
	docker exec ov-fr vtysh -c "show ip route"
fi
echo; echo "passed: $pass  failed: $fail"
docker compose down >/dev/null 2>&1
[ "$fail" = 0 ]

#!/bin/bash
# OSPFv2 graceful restart, helper side, against FRR ospfd. og-fa announces a restart
# ("graceful-restart prepare ip ospf") and then freezes (SIGSTOP), which is what a restarting
# daemon looks like from outside: no hellos. go-router must keep the neighbor and the route
# beyond the 4 s dead interval. A freeze without the announcement must cost the neighbor.
# Run from the repo root in Git Bash:  bash lab/ospfgr/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=2)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 2; done; echo "  FAIL  $n"; fail=$((fail+1)); }
docker compose up -d --force-recreate >/dev/null 2>&1
echo "== OSPFv2 graceful restart helper (vs FRR ospfd) =="
wait_for 90 "go-router: neighbor og-fa Full" sh -c 'docker exec og-go bgprouter cli -c "show ip ospf neighbor" | grep 10.9.0.2 | grep -qi full'
wait_for 60 "go-router learns 192.168.66.1/32" sh -c 'docker exec og-go bgprouter cli -c "show ip route" | grep -q 192.168.66.1'
# ---- 1: control, no grace LSA
docker exec og-fa pkill -STOP ospfd
wait_for 30 "frozen without a grace LSA: the neighbor is declared dead" sh -c '! docker exec og-go bgprouter cli -c "show ip ospf neighbor" | grep -q 10.9.0.2'
check "...and the route is withdrawn" sh -c '! docker exec og-go bgprouter cli -c "show ip route" | grep -q 192.168.66.1'
docker exec og-fa pkill -CONT ospfd
wait_for 60 "neighbor back to Full after the thaw" sh -c 'docker exec og-go bgprouter cli -c "show ip ospf neighbor" | grep 10.9.0.2 | grep -qi full'
wait_for 60 "route back" sh -c 'docker exec og-go bgprouter cli -c "show ip route" | grep -q 192.168.66.1'
# ---- 2: with a grace LSA
docker exec og-fa vtysh -c "graceful-restart prepare ip ospf" >/dev/null 2>&1
sleep 2
docker exec og-fa pkill -STOP ospfd
sleep 12 # three dead intervals
check "frozen after the grace LSA: neighbor kept (helper)" sh -c 'docker exec og-go bgprouter cli -c "show ip ospf neighbor" | grep -q 10.9.0.2'
check "...route kept" sh -c 'docker exec og-go bgprouter cli -c "show ip route" | grep -q 192.168.66.1'
check "...and still forwarding to the loopback" sh -c 'docker exec og-go ip route show 192.168.66.1 | grep -q 10.95.1.3'
check "go-router logged helper mode" sh -c 'docker logs og-go 2>&1 | grep -q "helping neighbor"'
docker exec og-fa pkill -CONT ospfd
wait_for 60 "neighbor Full again after the thaw" sh -c 'docker exec og-go bgprouter cli -c "show ip ospf neighbor" | grep 10.9.0.2 | grep -qi full'
check "go-router log: no errors" sh -c '! docker logs og-go 2>&1 | grep -E "level=ERROR"'
echo; echo "passed: $pass  failed: $fail"
docker compose down >/dev/null 2>&1
[ "$fail" = 0 ]

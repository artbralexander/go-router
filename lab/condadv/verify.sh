#!/bin/bash
# BGP conditional advertisement (neighbor advertise-map ... non-exist-map) against FRR.
#   go-router originates 10.50.0.0/24 (conditional) and 10.51.0.0/24 (always) toward ca-c,
#   and learns 10.60.0.0/24 (the condition route) from ca-src.
#   non-exist-map: 10.50.0.0/24 is withheld from ca-c while 10.60.0.0/24 is in the table.
# Run from the repo root in Git Bash:  bash lab/condadv/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
docker compose up -d --force-recreate >/dev/null 2>&1
echo "== BGP conditional advertisement (vs FRR) =="
wait_for 120 "go-router: both sessions Established" sh -c '[ "$(docker exec ca-go bgprouter cli -c "show bgp summary" | grep -cE "[0-9]+:[0-9]{2}:[0-9]{2}")" = 2 ]'
wait_for 60 "go-router learned the condition route 10.60.0.0/24" sh -c 'docker exec ca-go bgprouter cli -c "show ip bgp 10.60.0.0/24" | grep -q "from 10.97.0.11"'
wait_for 30 "FRR client received the unconditional 10.51.0.0/24" sh -c 'docker exec ca-c vtysh -c "show ip bgp 10.51.0.0/24" | grep -q "65001"'
# the session to the client may be up before the condition route is known: the route goes
# out then, and is taken back
wait_for 15 "FRR client did not receive 10.50.0.0/24 (condition route present)" sh -c '! docker exec ca-c vtysh -c "show ip bgp 10.50.0.0/24" | grep -q "65001"'
check "show running-config keeps the advertise-map line" sh -c 'docker exec ca-go bgprouter cli -c "show running-config" | grep -q "neighbor 10.97.0.30 advertise-map ADV non-exist-map COND"'
# condition route goes away: the conditional route is advertised
docker exec ca-src vtysh -c "conf t" -c "router bgp 65002" -c "address-family ipv4 unicast" -c "no network 10.60.0.0/24" >/dev/null
wait_for 60 "condition route withdrawn: FRR client receives 10.50.0.0/24" sh -c 'docker exec ca-c vtysh -c "show ip bgp 10.50.0.0/24" | grep -q "65001"'
wait_for 10 "10.51.0.0/24 is still there" sh -c 'docker exec ca-c vtysh -c "show ip bgp 10.51.0.0/24" | grep -q "65001"'
# condition route returns: the conditional route is withdrawn again
docker exec ca-src vtysh -c "conf t" -c "router bgp 65002" -c "address-family ipv4 unicast" -c "network 10.60.0.0/24" >/dev/null
wait_for 60 "condition route back: 10.50.0.0/24 withdrawn from the FRR client" sh -c '! docker exec ca-c vtysh -c "show ip bgp 10.50.0.0/24" | grep -q "65001"'
check "go-router log: no errors" sh -c '! docker logs ca-go 2>&1 | grep -E "level=(ERROR|WARN)"'
check "ca-c log: no BGP errors" sh -c "! docker logs ca-c 2>&1 | grep -E 'BGP:.*(error|rejected|bad|malformed)'"
echo; echo "passed: $pass  failed: $fail"
docker compose down >/dev/null 2>&1
[ "$fail" = 0 ]

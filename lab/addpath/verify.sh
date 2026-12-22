#!/bin/bash
# BGP ADD-PATH (RFC 7911) against FRR, both directions.
#   ap-h (FRR hub) sends two paths for 10.50.0.0/24 (addpath-tx-all-paths) to go-router,
#   go-router sends all its paths for 10.60.0.0/24 (and 10.50.0.0/24) to ap-c.
# Run from the repo root in Git Bash:  bash lab/addpath/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
docker compose up -d --force-recreate >/dev/null 2>&1
echo "== BGP ADD-PATH (vs FRR) =="
wait_for 120 "go-router: all four sessions Established" sh -c '[ "$(docker exec ap-go bgprouter cli -c "show bgp summary" | grep -cE "[0-9]+:[0-9]{2}:[0-9]{2}")" = 4 ]'
wait_for 60 "FRR hub negotiated ADD-PATH transmit with go-router" sh -c 'docker exec ap-h vtysh -c "show bgp neighbors 10.98.0.2" | grep -A3 "AddPath" | grep -qi "TX"'
wait_for 60 "go-router: two paths for 10.50.0.0/24 received from the FRR hub" sh -c 'docker exec ap-go bgprouter cli -c "show ip bgp 10.50.0.0/24" | grep -c "from 10.98.0.20" | grep -q 2'
wait_for 60 "go-router: two paths for 10.60.0.0/24 (plain sessions)" sh -c 'docker exec ap-go bgprouter cli -c "show ip bgp 10.60.0.0/24" | grep -c "from 10.98.0" | grep -q 2'
wait_for 60 "FRR client: two paths for 10.60.0.0/24 from go-router (ADD-PATH)" sh -c 'docker exec ap-c vtysh -c "show ip bgp 10.60.0.0/24" | grep -q "2 available"'
wait_for 60 "FRR client: both 10.50.0.0/24 paths from the hub are forwarded too" sh -c 'docker exec ap-c vtysh -c "show ip bgp 10.50.0.0/24" | grep -q "2 available"'
wait_for 30 "FRR client sees distinct AS paths 65002 and 65003 for 10.60.0.0/24" sh -c 'o=$(docker exec ap-c vtysh -c "show ip bgp 10.60.0.0/24"); echo "$o" | grep -q "65001 65002" && echo "$o" | grep -q "65001 65003"'
# The hub sends every path again unchanged (soft out). Each re-send used to
# restart the path's age and swap the best path between the two equal eBGP
# paths ("Older Path"), re-advertising it and rewriting the kernel route.
best50() { docker exec ap-go bgprouter cli -c "show ip bgp 10.50.0.0/24" | awk '/^  [0-9]/{p=$0} /valid.*, best/{print p}'; }
kern50() { docker exec ap-go ip route show 10.50.0.0/24; }
b0=$(best50); k0=$(kern50); moved=0
for i in 1 2 3 4; do
  sleep 3; docker exec ap-h vtysh -c "clear bgp 10.98.0.2 soft out" >/dev/null; sleep 3
  [ "$(best50)" = "$b0" ] && [ "$(kern50)" = "$k0" ] || moved=$((moved+1))
done
check "unchanged re-sends from the hub do not move the best path or the kernel route ($b0)" test -n "$b0" -a "$moved" = 0
check "soft-reconfiguration inbound stores both hub paths" sh -c '[ "$(docker exec ap-go bgprouter cli -c "show ip bgp neighbors 10.98.0.20 received-routes" | grep -cE "65010 6500[23]")" = 2 ]'
docker exec ap-go bgprouter cli -c "clear ip bgp 10.98.0.20 soft in" >/dev/null 2>&1
wait_for 30 "soft clear in replays both hub paths" sh -c 'docker exec ap-go bgprouter cli -c "show ip bgp 10.50.0.0/24" | grep -c "from 10.98.0.20" | grep -q 2'
# withdraw one source: the client must drop exactly that path
docker exec ap-r1 vtysh -c "conf t" -c "router bgp 65002" -c "address-family ipv4 unicast" -c "no network 10.60.0.0/24" >/dev/null
wait_for 60 "withdrawal of one path propagates (client left with one path)" sh -c 'docker exec ap-c vtysh -c "show ip bgp 10.60.0.0/24" | grep -q "^Paths: (1 available"'
check "go-router log: no errors" sh -c '! docker logs ap-go 2>&1 | grep -E "level=(ERROR|WARN)"'
for c in ap-h ap-c; do check "$c log: no BGP errors" sh -c "! docker logs $c 2>&1 | grep -E 'BGP:.*(error|rejected|bad|malformed)'"; done
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]

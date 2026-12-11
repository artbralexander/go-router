#!/bin/bash
# BGP confederations (RFC 5065) against FRR: go-router is member AS 65001 of
# confederation 100, frr "a" is member 65010, frr "x" is outside (AS 200).
# Run from the repo root in Git Bash:  bash lab/confed/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
docker compose up -d --force-recreate >/dev/null 2>&1
echo "== BGP confederation (vs FRR) =="
wait_for 90 "go-router session to FRR confed peer Established" sh -c 'docker exec cf-go bgprouter cli -c "show bgp summary" | grep -q "10.99.1.3.*65010.*[0-9]:[0-9][0-9]:[0-9][0-9]"'
wait_for 60 "FRR a: sessions Established (confed peer and outside peer)" sh -c '[ "$(docker exec cf-a vtysh -c "show bgp summary" | grep -c "00:0")" = 2 ]'
wait_for 60 "go-router: FRR outside route carries (65010) 200" sh -c 'docker exec cf-go bgprouter cli -c "show ip bgp" | grep "192.168.60.0/24" | grep -q "(65010) 200"'
wait_for 60 "FRR a: go-router route has path (65001)" sh -c 'docker exec cf-a vtysh -c "show ip bgp 172.30.1.0/24" | grep -q "^ *(65001)"'
wait_for 60 "FRR a: LOCAL_PREF kept from confederation peer" sh -c 'docker exec cf-a vtysh -c "show ip bgp" | grep 172.30.1.0 | grep -q " 100 "'
wait_for 60 "outside FRR x: confederation hidden, path is just 100" sh -c 'docker exec cf-x vtysh -c "show ip bgp 172.30.1.0/24" | grep -qE "^ +100\$"'
check "go-router shows the neighbor as confederation member" sh -c 'docker exec cf-go bgprouter cli -c "show bgp neighbors 10.99.1.3" | grep -q "confederation member"'
check "go-router log has no errors" sh -c '! docker logs cf-go 2>&1 | grep -E "level=(ERROR|WARN)"'
check "FRR a log has no BGP errors" sh -c '! docker logs cf-a 2>&1 | grep -E "BGP:.*(error|rejected|bad)"'
check "FRR x log has no BGP errors" sh -c '! docker logs cf-x 2>&1 | grep -E "BGP:.*(error|rejected|bad)"'
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]

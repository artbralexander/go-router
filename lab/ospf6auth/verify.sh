#!/bin/bash
# OSPFv3 authentication trailer (RFC 7166, HMAC-SHA-256) against FRR ospf6d.
# Run from the repo root in Git Bash:  bash lab/ospf6auth/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
docker compose up -d --force-recreate >/dev/null 2>&1
echo "== OSPFv3 authentication trailer (vs FRR ospf6d) =="
wait_for 120 "go-router: neighbor Full with authentication" sh -c 'docker exec o6a-go bgprouter cli -c "show ipv6 ospf neighbor" | grep -qi full'
wait_for 60 "FRR: neighbor Full with authentication" sh -c 'docker exec o6a-fa vtysh -c "show ipv6 ospf6 neighbor" | grep -qi full'
wait_for 60 "go-router learned the FRR loopback" sh -c 'docker exec o6a-go bgprouter cli -c "show ipv6 route" | grep -q "2001:db8:a::1/128"'
check "FRR counts no authentication failures" sh -c '! docker exec o6a-fa vtysh -c "show ipv6 ospf6 interface" | grep -i "auth.*fail"'
# a wrong key on the FRR side must break the adjacency
docker exec o6a-fa vtysh -c "conf t" -c "interface eth0" -c "ipv6 ospf6 authentication key-id 7 hash-algo hmac-sha-256 key wrongkey" >/dev/null
wait_for 100 "wrong key: go-router drops the neighbor" sh -c '! docker exec o6a-go bgprouter cli -c "show ipv6 ospf neighbor" | grep -qi full'
docker exec o6a-fa vtysh -c "conf t" -c "interface eth0" -c "ipv6 ospf6 authentication key-id 7 hash-algo hmac-sha-256 key labospf6" >/dev/null
wait_for 120 "right key again: adjacency returns" sh -c 'docker exec o6a-go bgprouter cli -c "show ipv6 ospf neighbor" | grep -qi full'
check "go-router log: only the expected dead-neighbor warning from the wrong-key step" sh -c '! docker logs o6a-go 2>&1 | grep -E "level=(ERROR|WARN)" | grep -v "neighbor dead"'
check "FRR log: no crash" sh -c '! docker logs o6a-fa 2>&1 | grep -iE "crashed|assert|SIGSEGV"'
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]

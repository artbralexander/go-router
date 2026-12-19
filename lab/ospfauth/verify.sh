#!/bin/bash
# OSPFv2 key-chain authentication (RFC 5709 HMAC-SHA) and SPF/LSA throttling against FRR ospfd.
# The FRR image is built without OpenSSL: its key chains sign and check HMAC-SHA-256
# only (an hmac-sha-512 key is "incomplete" there), so the rollover uses SHA-256 keys.
# Run from the repo root in Git Bash, in your private Docker daemon:  bash lab/ospfauth/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
gocli() { docker exec o2a-go bgprouter cli -c "$1"; }
goconf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | docker exec -i o2a-go bgprouter cli >/dev/null; }
frr() { docker exec o2a-fa vtysh "$@" 2>/dev/null; }
docker compose up -d --force-recreate >/dev/null 2>&1
echo "== OSPFv2 key chain HMAC-SHA-256 (vs FRR ospfd) =="
wait_for 120 "go-router: neighbor Full with HMAC-SHA-256" sh -c 'docker exec o2a-go bgprouter cli -c "show ip ospf neighbor" | grep -qi full'
wait_for 60 "FRR: neighbor Full" sh -c 'docker exec o2a-fa vtysh -c "show ip ospf neighbor" | grep -qi full'
wait_for 60 "go-router learned the FRR loopback" sh -c 'docker exec o2a-go bgprouter cli -c "show ip route" | grep -q "10.96.9.1/32"'
wait_for 60 "FRR learned the go-router external" sh -c 'docker exec o2a-fa vtysh -c "show ip route 10.96.50.0/24" | grep -q ospf'
check "show ip ospf interface names the key chain and sending key" sh -c 'docker exec o2a-go bgprouter cli -c "show ip ospf interface" | grep -q "key chain K, sending with key id 1 (hmac-sha-256)"'
check "show key chain: key 1 sending, no key string" sh -c 'out=$(docker exec o2a-go bgprouter cli -c "show key chain K"); echo "$out" | grep -q "key 1 -- text set, algorithm hmac-sha-256 (sending)" && ! echo "$out" | grep -q labospfv2'
check "running-config hides the key string" sh -c 'out=$(docker exec o2a-go bgprouter cli -c "show running-config"); echo "$out" | grep -q "key-string \*\*\*\*\*\*\*\*" && ! echo "$out" | grep -q labospfv2'

echo "== key rollover without losing the adjacency =="
up_before=$(frr -c "show ip ospf neighbor json" | grep -o '"upTimeInMsec":[0-9]*' | head -1 | cut -d: -f2)
frr -c "conf t" -c "key chain K" -c "key 2" -c "key-string rollkey2" -c "cryptographic-algorithm hmac-sha-256" >/dev/null
goconf "key chain K" "key 2" "key-string rollkey2" "cryptographic-algorithm hmac-sha-256" "exit" "key 1" "send-lifetime 00:00:00 Jan 1 2020 00:00:00 Jan 2 2020"
wait_for 30 "go-router now signs with key 2" sh -c 'docker exec o2a-go bgprouter cli -c "show ip ospf interface" | grep -q "sending with key id 2 (hmac-sha-256)"'
sleep 12
check "FRR still Full after the rollover (more than a dead interval later)" sh -c 'docker exec o2a-fa vtysh -c "show ip ospf neighbor" | grep -qi full'
up_after=$(frr -c "show ip ospf neighbor json" | grep -o '"upTimeInMsec":[0-9]*' | head -1 | cut -d: -f2)
check "the adjacency did not restart (uptime $up_before -> $up_after ms)" test "${up_after:-0}" -gt "${up_before:-0}"
check "go-router logged no dead neighbour" sh -c '! docker logs o2a-go 2>&1 | grep -q "neighbor dead"'

echo "== wrong keys break the adjacency, right keys restore it =="
frr -c "conf t" -c "key chain K" -c "key 1" -c "key-string wrongkey1" -c "exit" -c "key 2" -c "key-string wrongkey2" >/dev/null
wait_for 60 "wrong keys: go-router drops the neighbour" sh -c '! docker exec o2a-go bgprouter cli -c "show ip ospf neighbor" | grep -qi full'
frr -c "conf t" -c "key chain K" -c "key 1" -c "key-string labospfv2" -c "exit" -c "key 2" -c "key-string rollkey2" >/dev/null
wait_for 90 "right keys again: adjacency returns" sh -c 'docker exec o2a-go bgprouter cli -c "show ip ospf neighbor" | grep -qi full'

echo "== SPF and LSA throttling =="
check "show ip ospf shows the SPF throttle" sh -c 'docker exec o2a-go bgprouter cli -c "show ip ospf" | grep -q "Initial SPF schedule delay 50 msecs"'
check "show ip ospf shows the LSA throttle and arrival" sh -c 'out=$(docker exec o2a-go bgprouter cli -c "show ip ospf"); echo "$out" | grep -q "Minimum hold time for LSA throttle 200 msecs" && echo "$out" | grep -q "Minimum LSA arrival 100 msecs"'
runs0=$(gocli "show ip ospf" | sed -n 's/.*SPF algorithm executed \([0-9]*\) times.*/\1/p')
for i in $(seq 1 20); do frr -c "conf t" -c "ip route 10.96.$((100+i)).0/24 Null0" >/dev/null; done
frr -c "conf t" -c "router ospf" -c "redistribute static" >/dev/null
for i in $(seq 21 40); do frr -c "conf t" -c "ip route 10.96.$((100+i)).0/24 Null0" >/dev/null; done
wait_for 60 "go-router learned the last of 40 churned routes" sh -c 'docker exec o2a-go bgprouter cli -c "show ip route" | grep -q "10.96.140.0/24"'
runs1=$(gocli "show ip ospf" | sed -n 's/.*SPF algorithm executed \([0-9]*\) times.*/\1/p')
check "SPF ran a few times for 40 changes, not once per change ($runs0 -> $runs1)" test $((runs1 - runs0)) -lt 15
goconf "router ospf 1" "no timers throttle spf"
check "no timers throttle spf: back to the one-second timer" sh -c 'docker exec o2a-go bgprouter cli -c "show ip ospf" | grep -q "SPF runs on the one-second timer"'
check "FRR still Full after removing the throttle (no reset)" sh -c 'docker exec o2a-fa vtysh -c "show ip ospf neighbor" | grep -qi full'

check "go-router log: no warnings except the wrong-key dead neighbour" sh -c '! docker logs o2a-go 2>&1 | grep -E "level=(ERROR|WARN)" | grep -v "neighbor dead"'
check "FRR log: no crash" sh -c '! docker logs o2a-fa 2>&1 | grep -iE "crashed|assert|SIGSEGV"'
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]

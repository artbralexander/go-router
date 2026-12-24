#!/bin/bash
# OSPFv2 key-chain authentication (RFC 5709 HMAC-SHA), SPF/LSA throttling, distance ospf and
# LDP-IGP sync against FRR ospfd/ldpd; BGP filter-list and shutdown communication against bgpd.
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

echo "== distance ospf per route type =="
goconf "router ospf 1" "distance ospf intra-area 90 external 150"
wait_for 30 "intra-area route at distance 90" sh -c 'docker exec o2a-go bgprouter cli -c "show ip route 10.96.9.1" | grep -q "distance 90"'
wait_for 30 "external route at distance 150" sh -c 'docker exec o2a-go bgprouter cli -c "show ip route 10.96.101.0" | grep -q "distance 150"'

echo "== LDP-IGP synchronization (FRR sees the metric) =="
goconf "router ospf 1" "mpls ldp sync"
wait_for 60 "LDP down on the link: FRR sees metric 65535" sh -c 'docker exec o2a-fa vtysh -c "show ip ospf database router 10.96.0.9" | grep -q "TOS 0 Metric: 65535"'
check "show ip ospf interface: not achieved" sh -c 'docker exec o2a-go bgprouter cli -c "show ip ospf interface" | grep -q "LDP-IGP sync not achieved: maximum metric"'
check "FRR still routes to the go-router external" sh -c 'docker exec o2a-fa vtysh -c "show ip route 10.96.50.0/24" | grep -q ospf'
# LDP itself cannot run here (no kernel MPLS: "cannot open hello socket"), so the link
# stays unsynchronized; sync achieved is covered by the in-memory lab (TestLDPIGPSyncLab).
goconf "interface eth0" "no mpls ldp igp sync"
wait_for 30 "no mpls ldp igp sync on the interface: metric 10" sh -c 'docker exec o2a-fa vtysh -c "show ip ospf database router 10.96.0.9" | grep -q "TOS 0 Metric: 10$"'
check "OSPF adjacency never reset by the sync changes" sh -c 'docker exec o2a-fa vtysh -c "show ip ospf neighbor" | grep -qi full'

echo "== BGP neighbor filter-list and policy show filters (vs FRR bgpd) =="
wait_for 90 "BGP session with FRR" sh -c 'docker exec o2a-go bgprouter cli -c "show ip bgp summary" | awk "\$1==\"10.86.1.3\"{print \$7}" | grep -qE "^[0-9]+$"'
wait_for 30 "FRR network learned" sh -c 'docker exec o2a-go bgprouter cli -c "show ip bgp" | grep -q "10.96.60.0/24"'
check "show ip bgp filter-list (undefined list) is refused" sh -c '! docker exec o2a-go bgprouter cli -c "show ip bgp filter-list 7" | grep -q 10.96.60.0'
goconf "bgp as-path access-list 7 deny _65002\$" "bgp as-path access-list 7 permit .*" "router bgp 65001" "neighbor 10.86.1.3 filter-list 7 in"
wait_for 30 "filter-list in drops the AS 65002 route" sh -c '! docker exec o2a-go bgprouter cli -c "show ip bgp" | grep -q "10.96.60.0/24"'
goconf "router bgp 65001" "no neighbor 10.86.1.3 filter-list 7 in"
wait_for 30 "filter-list removed: the route returns" sh -c 'docker exec o2a-go bgprouter cli -c "show ip bgp" | grep -q "10.96.60.0/24"'
check "show ip bgp filter-list 7: nothing (the list denies it)" sh -c '! docker exec o2a-go bgprouter cli -c "show ip bgp filter-list 7" | grep -q "10.96.60.0"'
goconf "ip prefix-list P60 seq 5 permit 10.96.60.0/24"
check "show ip bgp prefix-list P60 lists the route" sh -c 'docker exec o2a-go bgprouter cli -c "show ip bgp prefix-list P60" | grep -q "10.96.60.0/24"'
check "the BGP session never reset" sh -c '! docker logs o2a-go 2>&1 | grep -q "configuration change resets the session"'

echo "== BGP shutdown communication (RFC 8203) both ways =="
goconf "router bgp 65001" "neighbor 10.86.1.3 shutdown message lab maintenance 42"
wait_for 30 "FRR received our shutdown communication" sh -c 'docker logs o2a-fa 2>&1 | grep -q "Cease/Administrative Shutdown) \"lab maintenance 42\""'
goconf "router bgp 65001" "no neighbor 10.86.1.3 shutdown"
wait_for 90 "session back after no shutdown" sh -c 'docker exec o2a-go bgprouter cli -c "show ip bgp summary" | awk "\$1==\"10.86.1.3\"{print \$7}" | grep -qE "^[0-9]+$"'
frr -c "conf t" -c "router bgp 65002" -c "neighbor 10.86.1.2 shutdown message from frr 7" >/dev/null
wait_for 30 "go-router shows FRR's shutdown communication" sh -c 'docker exec o2a-go bgprouter cli -c "show ip bgp neighbors 10.86.1.3" | grep -q "Last reset: .*\"from frr 7\""'
frr -c "conf t" -c "router bgp 65002" -c "no neighbor 10.86.1.2 shutdown" >/dev/null

check "go-router log: no warnings except the wrong-key dead neighbour and the BGP/LDP sessions shut on purpose" sh -c '! docker logs o2a-go 2>&1 | grep -E "level=(ERROR|WARN)" | grep -vE "kernel MPLS routing not available|platform_labels.*read-only|neighbor dead|session|NOTIFICATION|ldp|LDP|Cease"'
docker logs o2a-go 2>&1 | grep -E "level=(ERROR|WARN)" | grep -vE "kernel MPLS routing not available|platform_labels.*read-only|neighbor dead|session|NOTIFICATION|ldp|LDP|Cease" | head -5
check "FRR log: no crash" sh -c '! docker logs o2a-fa 2>&1 | grep -iE "crashed|assert|SIGSEGV"'
echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1  # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]

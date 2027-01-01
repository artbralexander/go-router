#!/bin/bash
# EIGRP against FRR's eigrpd as far as that goes (IPv4, classic internal routes), and
# between two bgprouters for the rest: MD5, HMAC-SHA-256, IPv6, named mode, external
# routes, queries, variance, stub, summaries.
#
#   core (FRR, 10.89.1.3) --eth0-- go ==eth1, eth3 (longer)== peer (bgprouter)
#                                  go --eth2, VRF red, named-- peer
#
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image
# is built (docker compose build):  bash lab/eigrp/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=1)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 1; done; echo "  FAIL  $n"; fail=$((fail+1)); }
on() { local r=$1 a=(); shift; for c in "$@"; do a+=(-c "$c"); done; docker exec "eigrp-$r" bgprouter cli "${a[@]}"; }
conf() { local r=$1; shift; on "$r" "configure terminal" "$@" end >/dev/null 2>&1; }
has() { local re=$1; shift; "$@" 2>&1 | grep -qE "$re"; }
hasnt() { ! has "$@"; }
k4() { local r=$1; shift; docker exec "eigrp-$r" ip route show "$@"; }
k6() { local r=$1; shift; docker exec "eigrp-$r" ip -6 route show "$@"; }
core() { local a=(); for c in "$@"; do a+=(-c "$c"); done; docker exec eigrp-core vtysh "${a[@]}"; }
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== FRR's eigrpd =="
wait_for 60 "neighbor 10.89.1.3 up" has '10\.89\.1\.3 +eth0 +[0-9]+ [0-9]+:' on go "show ip eigrp neighbors"
wait_for 30 "eigrpd lists 10.89.1.2" has '10\.89\.1\.2 ' core "show ip eigrp neighbor"
wait_for 30 "kernel: core's 172.30.9.0/24 via eth0, protocol 192 (eigrp)" has 'via 10.89.1.3 dev eth0 proto (eigrp|192)' k4 go 172.30.9.0/24
check "show ip route eigrp: distance 90" has '^D.*172\.30\.9\.0/24 \[90/' on go "show ip route eigrp"
wait_for 30 "core: go's loopback in its kernel" has 'via 10.89.1.2' k4 core 10.88.0.2
wait_for 30 "core: peer's loopback, through go" has 'via 10.89.1.2' k4 core 10.88.0.3
wait_for 10 "ping core's 172.30.9.1 from peer's 10.88.0.3" docker exec eigrp-peer ping -c1 -W1 -I 10.88.0.3 172.30.9.1
# Not by taking dum0 down: FRR 10.2.1 then drops the network itself but tells nobody
# (only hellos on the wire).
docker pause eigrp-core >/dev/null
wait_for 25 "core frozen: its network goes with the hold time" hasnt via k4 go 172.30.9.0/24
docker unpause eigrp-core >/dev/null
wait_for 30 "and back" has via k4 go 172.30.9.0/24
wait_for 1 "the neighbor is back" sh -c 'docker exec eigrp-go bgprouter cli -c "show ip eigrp neighbors detail" | grep -qE "10.89.1.3 "'

echo "== bgprouter to bgprouter: classic, MD5 =="
wait_for 30 "peer's 10.88.0.3 via eth1, the shorter link" has 'via 10.89.2.3 dev eth1' k4 go 10.88.0.3
check "only one path" hasnt 'eth3' k4 go 10.88.0.3
check "external: 10.88.60.0/24 with distance 170" has '10\.88\.60\.0/24 \[170/' on go "show ip route eigrp"
check "peer has go's static, tag 77" has 'tag is 77|Administrator tag is 77' on peer "show ip eigrp topology 10.88.50.0/24"
check "the longer link is a feasible successor" has '10\.89\.4\.3 .*eth3' on go "show ip eigrp topology 10.88.0.3/32"
conf go "router eigrp 100" "variance 20"
wait_for 5 "variance: both links are used" has 'eth3' k4 go 10.88.0.3
conf go "router eigrp 100" "no variance 20"
wait_for 5 "no variance: one link" hasnt 'eth3' k4 go 10.88.0.3
docker exec eigrp-peer ip link set eth1 down
wait_for 20 "eth1 fails: over eth3" has 'via 10.89.4.3 dev eth3' k4 go 10.88.0.3
docker exec eigrp-peer ip link set eth1 up
wait_for 40 "and back to eth1" has 'via 10.89.2.3 dev eth1' k4 go 10.88.0.3
conf peer "key chain KC" "key 1" "key-string wrong"
wait_for 30 "a wrong MD5 key: over eth3" has 'via 10.89.4.3 dev eth3' k4 go 10.88.0.3
check "the reason is shown" has 'ignored: [1-9].*last:' on go "show ip eigrp interfaces detail"
conf peer "key chain KC" "key 1" "key-string side-secret"
wait_for 40 "the right key" has 'via 10.89.2.3 dev eth1' k4 go 10.88.0.3

echo "== summary, stub, filter =="
# With core out of the way: FRR 10.2.1 answers a query for a route that it learned from the
# querier with that old route instead of "unreachable", which makes a loop between the two.
docker pause eigrp-core >/dev/null
wait_for 25 "core frozen" hasnt '10\.89\.1\.3 ' on go "show ip eigrp neighbors"
conf peer "interface eth1" "ip summary-address eigrp 100 10.88.32.0 255.255.240.0" "interface eth3" "ip summary-address eigrp 100 10.88.32.0 255.255.240.0"
wait_for 10 "summary at go, without the route below it" sh -c 'docker exec eigrp-go ip route show 10.88.32.0/20 | grep -q via && ! docker exec eigrp-go ip route show 10.88.33.0/24 | grep -q via'
check "discard route at peer" has 'blackhole 10.88.32.0/20' k4 peer
conf peer "interface eth1" "no ip summary-address eigrp 100 10.88.32.0 255.255.240.0" "interface eth3" "no ip summary-address eigrp 100 10.88.32.0 255.255.240.0"
wait_for 10 "summary removed" has via k4 go 10.88.33.0/24
conf peer "router eigrp 100" "eigrp stub connected"
wait_for 40 "stub connected: its static goes, its networks stay" sh -c 'docker exec eigrp-go ip route show 10.88.33.0/24 | grep -q via && ! docker exec eigrp-go ip route show 10.88.60.0/24 | grep -q via'
check "neighbor detail names the stub" has 'Stub Peer Advertising \(CONNECTED\)' on go "show ip eigrp neighbors detail"
conf peer "router eigrp 100" "no eigrp stub connected"
wait_for 40 "no stub: the static returns" has via k4 go 10.88.60.0/24
conf go "access-list 20 deny 10.88.33.0 0.0.0.255" "access-list 20 permit any" "router eigrp 100" "distribute-list 20 in"
wait_for 5 "distribute-list in" hasnt via k4 go 10.88.33.0/24
conf go "router eigrp 100" "no distribute-list 20 in"
wait_for 5 "and off" has via k4 go 10.88.33.0/24
docker unpause eigrp-core >/dev/null
wait_for 40 "core returns" has 'via 10.89.1.3' k4 go 172.30.9.0/24

echo "== IPv6, named mode in VRF red =="
wait_for 30 "IPv6: peer's 2001:db8:88::3 via its link-local address" has 'via fe80::.* dev eth1' k6 go 2001:db8:88::3
wait_for 30 "red: peer's 10.88.0.1 with HMAC-SHA-256" has 'via 10.89.3.3 dev eth2' k4 go vrf red 10.88.0.1
check "red: wide metrics" has 'version 64bit|Total delay is [0-9]+ picoseconds' on go "show ip eigrp vrf red topology 10.88.0.1/32"
check "the default table has core's 10.88.0.1" has 'via 10.89.1.3 dev eth0' k4 go 10.88.0.1

echo "== restart and removal =="
# Without core again: it leaves queries unanswered, or answers with a sequence number it has
# used before, and the routes then stay active for 90 s and longer.
docker pause eigrp-core >/dev/null
wait_for 25 "core frozen" hasnt '10\.89\.1\.3 ' on go "show ip eigrp neighbors"
docker restart -t 5 eigrp-peer >/dev/null 2>&1
wait_for 30 "peer restarts: its routes return" has 'via 10.89.2.3 dev eth1' k4 go 10.88.0.3
wait_for 30 "and its static" has via k4 go 10.88.60.0/24
crash() { docker exec eigrp-go sh -c 'touch /hold; kill -9 $(pidof bgprouter)'; }
check "go's daemon is killed" crash
check "its routes stay in the kernel" has via k4 go 10.88.60.0/24
conf peer "no ip route 10.88.60.0 255.255.255.0 Null0"
docker exec eigrp-go ip route add 198.18.8.0/24 via 10.89.3.3 vrf red proto 192
docker exec eigrp-go ip -6 route add 2001:db8:7::/48 dev eth1 proto 192
docker exec eigrp-go ip route add 198.18.9.0/24 via 10.89.2.3 proto 99
docker exec eigrp-go rm /hold
wait_for 30 "the next start: what has gone meanwhile is removed" hasnt via k4 go 10.88.60.0/24
wait_for 5 "vrf red" hasnt via k4 go vrf red 198.18.8.0/24
wait_for 5 "IPv6" hasnt dev k6 go 2001:db8:7::/48
check "another protocol's route stays" has via k4 go 198.18.9.0/24
docker exec eigrp-go ip route del 198.18.9.0/24
wait_for 40 "what peer still has is back" has 'via 10.89.2.3 dev eth1' k4 go 10.88.0.3
wait_for 40 "in vrf red" has 'via 10.89.3.3 dev eth2' k4 go vrf red 10.88.0.1
wait_for 40 "IPv6" has 'via fe80::.* dev eth1' k6 go 2001:db8:88::3
conf peer "ip route 10.88.60.0 255.255.255.0 Null0"
docker unpause eigrp-core >/dev/null
wait_for 40 "core returns" has 'via 10.89.1.3' k4 go 172.30.9.0/24
conf go "no router eigrp 100"
wait_for 5 "no router eigrp 100: core's and peer's routes go" sh -c '! docker exec eigrp-go ip route show | grep -E "proto (eigrp|192)"'
check "red stays" has 'via 10.89.3.3 dev eth2' k4 go vrf red 10.88.0.1
wait_for 10 "peer heard the goodbye" hasnt via k4 peer 172.30.9.0/24
for r in go peer; do check "$r: no error in the log" sh -c "! docker logs eigrp-$r 2>&1 | grep -E 'level=ERROR|panic'"; done

echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1 # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]

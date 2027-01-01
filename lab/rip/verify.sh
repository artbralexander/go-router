#!/bin/bash
# RIPv2 and RIPng against FRR's ripd and ripngd, in both directions, in real kernels.
#
#   core (10.87.1.3) --eth0-- go (default | vrf red) --eth1-- ce (10.87.2.3)
#        MD5, BFD                                    plain text password
#
# Both FRR routers have 10.86.0.1/32, so each copy must land in its own table. The timers
# are short (update 5 s, invalid 20 s).
#
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image
# is built (docker compose build):  bash lab/rip/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=1)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 1; done; echo "  FAIL  $n"; fail=$((fail+1)); }
cli() { local a=(); for c in "$@"; do a+=(-c "$c"); done; docker exec rip-go bgprouter cli "${a[@]}"; }
conf() { cli "configure terminal" "$@" end; }
has() { local re=$1; shift; "$@" 2>&1 | grep -qE "$re"; }
hasnt() { ! has "$@"; }
k4() { docker exec rip-go ip route show "$@"; }
k6() { docker exec rip-go ip -6 route show "$@"; }
core() { local a=(); for c in "$@"; do a+=(-c "$c"); done; docker exec rip-core vtysh "${a[@]}"; }
ce() { local a=(); for c in "$@"; do a+=(-c "$c"); done; docker exec rip-ce vtysh "${a[@]}"; }
# What FRR's ripd believes is what go told it. FRR 10.2.1 sometimes leaves a route that ripd has
# dropped in zebra and in the kernel, so withdrawals are read from ripd's table; stale says so.
ripd_has() { has "$1 +10.87.1.2 +[0-9] " core "show ip rip"; }
ripd_lost() { ! ripd_has "$1"; }
summarized() { ripd_has 10.86.0.0/16 && ripd_lost 10.86.50.0/24; }
stale() { ripd_lost "$1" && has via docker exec rip-core ip route show "$1" && echo "  ----  FRR: ripd dropped $1, its kernel still has it"; return 0; }
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== routes from FRR =="
wait_for 60 "kernel: core's 10.86.0.1 via eth0, protocol 189 (rip)" has 'via 10.87.1.3 dev eth0 proto (rip|189)' k4 10.86.0.1
check "kernel: core's connected 172.30.1.0/24" has 'via 10.87.1.3' k4 172.30.1.0/24
# FRR may announce its static an update (5 s) after its networks
wait_for 12 "show ip route rip: hop count 1 for core's networks, 5 for its redistributed static" sh -c '
	o=$(docker exec rip-go bgprouter cli -c "show ip route rip")
	echo "$o" | grep -qE "10.86.0.1/32 \[120/1\]" && echo "$o" | grep -qE "10.86.60.0/24 \[120/5\]"'
wait_for 30 "vrf red: ce's 10.86.0.1 via eth1" has 'via 10.87.2.3 dev eth1' k4 vrf red 10.86.0.1
wait_for 15 "vrf red: the default route ce originates" has 'via 10.87.2.3 dev eth1' k4 vrf red default
check "ce's own 10.86.9.3 is not in the default table" hasnt via k4 10.86.9.3
wait_for 30 "RIPng: core's 2001:db8:861::/64 via its link-local address" has 'via fe80::.* dev eth0' k6 2001:db8:861::/64
wait_for 12 "RIPng: metric 2 for core's network, 6 for its redistributed static" sh -c '
	o=$(docker exec rip-go bgprouter cli -c "show ipv6 route rip")
	echo "$o" | grep -qE "2001:db8:861::/64 \[120/2\]" && echo "$o" | grep -qE "2001:db8:860::/48 \[120/6\]"'
wait_for 30 "RIPng in vrf red: ce's 2001:db8:862::/64" has 'dev eth1' k6 vrf red 2001:db8:862::/64

echo "== routes to FRR =="
wait_for 30 "core: go's 10.86.1.1 and 172.31.1.0/24, metric 2 (FRR counts its own hop)" sh -c '
	o=$(docker exec rip-core vtysh -c "show ip rip")
	echo "$o" | grep -qE "10.86.1.1/32 +10.87.1.2 +2 " && echo "$o" | grep -qE "172.31.1.0/24 +10.87.1.2 +2 "'
check "core: the redistributed static, metric 4 + 1, tag 77" has '10.86.50.0/24 +10.87.1.2 +5 .* 77 ' core "show ip rip"
check "core: installed in its kernel" has 'via 10.87.1.2' docker exec rip-core ip route show 10.86.50.0/24
wait_for 30 "ce: the vrf's static 10.86.70.0/24" has '10.86.70.0/24 +10.87.2.2 +5 ' ce "show ip rip"
check "ce: nothing of the default table" hasnt '10.86.50.0|10.86.1.1' ce "show ip rip"
wait_for 30 "core: RIPng 2001:db8:863::/64 and 2001:db8:850::/48" sh -c '
	o=$(docker exec rip-core vtysh -c "show ipv6 route ripng")
	echo "$o" | grep -q "2001:db8:863::/64" && echo "$o" | grep -q "2001:db8:850::/48"'
check "split horizon: core does not get its own networks back" hasnt '172.30.1.0/24 +10.87.1.2' core "show ip rip"
wait_for 10 "ping core's 172.30.1.1 from go's 172.31.1.1" docker exec rip-go ping -c1 -W1 -I 172.31.1.1 172.30.1.1
wait_for 10 "ping 2001:db8:861::1 from 2001:db8:863::1" docker exec rip-go ping -6 -c1 -W1 -I 2001:db8:863::1 2001:db8:861::1
check "ping ce's 10.86.9.3 in vrf red" docker exec rip-go ping -c1 -W1 -I red 10.86.9.3

echo "== show commands, BGP =="
check "show ip rip database" has 'directly connected' cli "show ip rip database"
check "show ip protocols: both instances, timers, gateway" sh -c '
	o=$(docker exec rip-go bgprouter cli -c "show ip protocols")
	echo "$o" | grep -q "Routing Protocol is \"rip\" (vrf red)" && echo "$o" | grep -q "Invalid after 20 seconds, hold down 20, flushed after 30" && echo "$o" | grep -qE "10.87.1.3 +120"'
check "show ipv6 rip" has 'RIP process "HOME", port 521' cli "show ipv6 rip"
check "vrf red BGP: RIP routes redistributed" has '10.86.9.3/32' cli "show ip bgp vrf red"

echo "== changes reach the other side by triggered update or withdrawal =="
core "conf t" "no ip route 10.86.60.0/24 Null0" >/dev/null 2>&1
wait_for 12 "core drops its static: withdrawn here" hasnt via k4 10.86.60.0/24
core "conf t" "ip route 10.86.60.0/24 Null0" >/dev/null 2>&1
wait_for 12 "and back" has via k4 10.86.60.0/24
conf "no ip route 10.86.50.0 255.255.255.0 Null0" >/dev/null 2>&1
wait_for 6 "go drops its static: core's kernel route goes" hasnt via docker exec rip-core ip route show 10.86.50.0/24
conf "ip route 10.86.50.0 255.255.255.0 Null0 tag 77" >/dev/null 2>&1
wait_for 6 "and back" has via docker exec rip-core ip route show 10.86.50.0/24
conf "access-list 20 deny 10.86.50.0 0.0.0.255" "access-list 20 permit any" "router rip" "distribute-list 20 out eth0" "offset-list 0 in 3 eth0" >/dev/null 2>&1
wait_for 6 "distribute-list out: withdrawn from core" ripd_lost 10.86.50.0/24
stale 10.86.50.0/24
wait_for 12 "offset-list in: 10.86.0.1 at 4 hops" has '10.86.0.1/32 \[120/4\]' cli "show ip route rip"
conf "router rip" "no distribute-list 20 out eth0" "no offset-list 0 in 3 eth0" "distance 90" "interface eth0" "ip summary-address rip 10.86.0.0 255.255.0.0" >/dev/null 2>&1
wait_for 12 "distance 90" has '10.86.0.1/32 \[90/1\]' cli "show ip route rip"
wait_for 6 "ip summary-address: core has 10.86.0.0/16 and not 10.86.50.0/24" summarized
stale 10.86.50.0/24
conf "interface eth0" "no ip summary-address rip 10.86.0.0 255.255.0.0" "router rip" "no distance 90" "default-information originate" >/dev/null 2>&1
wait_for 6 "default-information originate: core has a default route" has '0.0.0.0/0 +10.87.1.2' core "show ip rip"
check "ce was not disturbed" has 'via 10.87.2.3 dev eth1' k4 vrf red 10.86.0.1

echo "== BFD =="
wait_for 30 "session with core up" has '10.87.1.3.* up ' cli "show bfd peers brief"
docker pause rip-core >/dev/null
wait_for 5 "core frozen: its routes leave long before 20 s" hasnt via k4 10.86.0.1
docker unpause rip-core >/dev/null
wait_for 30 "core returns" has 'via 10.87.1.3' k4 10.86.0.1

echo "== authentication =="
conf "key chain KC" "key 1" "key-string wrong" >/dev/null 2>&1
wait_for 40 "a different MD5 key: core's routes time out here" hasnt via k4 172.30.1.0/24
wait_for 30 "and go's at core" ripd_lost 172.31.1.0/24
stale 172.31.1.0/24
conf "key chain KC" "key 1" "key-string core-secret" >/dev/null 2>&1
core "conf t" "interface eth0" "ip rip authentication mode md5 auth-length rfc" >/dev/null 2>&1
wait_for 30 "the right key, FRR with the RFC's digest length" has via k4 172.30.1.0/24
wait_for 30 "and at core" ripd_has 172.31.1.0/24

echo "== a crash =="
crash() { docker exec rip-go sh -c 'touch /hold; kill -9 $(pidof bgprouter)'; }
plant() { docker exec rip-go ip route add "$@"; }
check "the daemon is killed" crash
check "its routes stay in the kernel" has via k4 10.86.60.0/24
check "RIPng's too" has via k6 2001:db8:860::/48
core "conf t" "no ip route 10.86.60.0/24 Null0" "no ipv6 route 2001:db8:860::/48 Null0" >/dev/null 2>&1
plant 198.18.8.0/24 via 10.87.2.3 vrf red proto 189
docker exec rip-go ip -6 route add 2001:db8:7::/48 dev eth1 vrf red proto 190
plant 198.18.9.0/24 via 10.87.1.3 proto 99
docker exec rip-go rm /hold
wait_for 30 "the next start: what has gone meanwhile is removed" hasnt via k4 10.86.60.0/24
wait_for 5 "RIPng" hasnt via k6 2001:db8:860::/48
wait_for 5 "vrf red" hasnt via k4 vrf red 198.18.8.0/24
wait_for 5 "RIPng in vrf red" hasnt dev k6 vrf red 2001:db8:7::/48
check "another protocol's route stays" has via k4 198.18.9.0/24
docker exec rip-go ip route del 198.18.9.0/24
wait_for 30 "what core still has is back" has 'via 10.87.1.3' k4 10.86.0.1
wait_for 30 "and ce's in vrf red" has 'via 10.87.2.3' k4 vrf red 10.86.0.1
wait_for 30 "and core's IPv6 network" has via k6 2001:db8:861::/64
core "conf t" "ip route 10.86.60.0/24 Null0" "ipv6 route 2001:db8:860::/48 Null0" >/dev/null 2>&1

echo "== version 1 =="
ce "conf t" "interface eth0" "no ip rip authentication mode" "no ip rip authentication key-chain" "router rip" "version 1" >/dev/null 2>&1
conf "interface eth1" "no ip rip authentication mode text" "no ip rip authentication key-chain CEKEY" "router rip" "address-family ipv4 vrf red" "version 1" >/dev/null 2>&1
wait_for 40 "ce: go's subnet in version 1" sh -c 'docker exec rip-ce vtysh -c "show ip rip" | grep -qE "10.86.70.0/24 +10.87.2.2"'
wait_for 30 "go: ce's host route in version 1" has 'via 10.87.2.3 dev eth1' k4 vrf red 10.86.9.3
check "neighbor version 1" has '10.87.2.3 +eth1 +1 ' cli "show ip rip vrf red neighbors"

echo "== removal =="
conf "no ipv6 router rip HOME" "router rip" "no address-family ipv4 vrf red" >/dev/null 2>&1
wait_for 6 "no ipv6 router rip: its routes go here" hasnt via k6 2001:db8:861::/64
wait_for 6 "and at core at once" sh -c '! docker exec rip-core ip -6 route show 2001:db8:863::/64 | grep -q via'
wait_for 6 "vrf red: RIP routes go" hasnt via k4 vrf red 10.86.9.3
check "RIP in the default table stays" has 'via 10.87.1.3' k4 10.86.0.1
conf "no router rip" >/dev/null 2>&1
wait_for 6 "no router rip: core's routes go" hasnt via k4 10.86.0.1
check "no error in the log" sh -c '! docker logs rip-go 2>&1 | grep -E "level=ERROR|panic"'

echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1 # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]

#!/bin/bash
# "update-source" in a peer group that holds neighbors of both families, against FRR in
# real kernels. ps-fa is passive for both of its sessions, so they come up only if the
# router connects; ps-fb connects by itself and arrives through a listen range.
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image is
# built (docker compose build):  bash lab/peersource/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2 e; shift 2; e=$((SECONDS+t)); while :; do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; [ $SECONDS -ge $e ] && break; sleep 1; done; echo "  FAIL  $n"; fail=$((fail+1)); }
no() { ! "$@"; }
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | docker exec -i ps-go bgprouter cli; }
# up ROUTER NEIGHBOR: FRR's view of its session with the router
up() { docker exec "$1" vtysh -c "show bgp neighbors $2" | grep -q "BGP state = Established"; }
from() { docker exec "$1" vtysh -c "show bgp neighbors $2" | grep -q "Foreign host: $3,"; }
# nbr NEIGHBOR: one line with the router's own view of it, without blanks
nbr() { docker exec ps-go bgprouter api /api/bgp/neighbors | tr -d " \n" | sed "s/{\"address\"/\n&/g" | grep "\"address\":\"$1\""; }
export -f nbr
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== a group with an IPv6 update-source and an IPv4 neighbor =="
wait_for 60 "IPv6 neighbor: up" up ps-fa 2001:db8:97::2
wait_for 60 "IPv4 neighbor: up, the router connected from its default source" up ps-fa 10.97.1.2
check "one warning about the ignored source" sh -c '[ "$(docker logs ps-go 2>&1 | grep "address of the other family" | grep -c "peer=10.97.1.3")" = 1 ]'
check "none for the IPv6 neighbor" sh -c '! docker logs ps-go 2>&1 | grep "address of the other family" | grep -q "peer=2001"'
wait_for 60 "ps-fb: dynamic neighbor through the listen range" up ps-fb 10.97.1.2

echo "== family changes on the group =="
conf "router bgp 65000" "address-family ipv4 unicast" "no neighbor G activate" >/dev/null
wait_for 20 "IPv4 removed from the group: the sessions are up with IPv6 unicast only" bash -c 'nbr 10.97.1.3 | grep -q Established && nbr 10.97.1.3 | grep -vq "\"families\":\[\"ipv4" && ! docker exec ps-fa vtysh -c "show ip route 192.0.2.0/24" | grep -q "Known via"'
conf "router bgp 65000" "address-family ipv6 unicast" "no neighbor G activate" >/dev/null
wait_for 20 "no family left: Idle, with the reason" bash -c 'nbr 10.97.1.3 | grep Idle | grep -q "notactiveinanyaddressfamily"'
conf "router bgp 65000" "address-family ipv4 unicast" "neighbor G activate" "exit" "address-family ipv6 unicast" "neighbor G activate" >/dev/null
wait_for 20 "families back: IPv4 session up" up ps-fa 10.97.1.2
wait_for 20 "families back: IPv6 session up" up ps-fa 2001:db8:97::2
wait_for 20 "ps-fa has the IPv4 route again" sh -c 'docker exec ps-fa vtysh -c "show ip route 192.0.2.0/24" | grep -q "Known via"'

echo "== a dynamic neighbor becomes a configured one, then the range goes =="
wait_for 30 "ps-fb is up through the range" up ps-fb 10.97.1.2
conf "router bgp 65000" "neighbor 10.97.1.4 peer-group G" > /tmp/ps.out 2>&1
check "configuring it is accepted" no grep -qiE "already exists|error|failed" /tmp/ps.out
wait_for 30 "ps-fb is up as a configured neighbor" up ps-fb 10.97.1.2
check "show running-config has it" sh -c 'docker exec ps-go bgprouter cli -c "show running-config" | grep -q "neighbor 10.97.1.4 peer-group G"'
conf "router bgp 65000" "no bgp listen range 10.97.1.0/24 peer-group G" "address-family ipv6 unicast" "no neighbor G activate" >/dev/null
wait_for 30 "listen range and a family removed together: ps-fa's IPv4 session returns" up ps-fa 10.97.1.2
wait_for 30 "ps-fb's too" up ps-fb 10.97.1.2
wait_for 30 "and the IPv6 one" up ps-fa 2001:db8:97::2

echo "== an interface as update-source =="
conf "router bgp 65000" "neighbor G update-source eth0" >/dev/null
wait_for 30 "IPv4 neighbor: from eth0's IPv4 address" from ps-fa 10.97.1.2 10.97.1.2
wait_for 30 "both sessions up" bash -c 'nbr 10.97.1.3 | grep -q Established && nbr 2001:db8:97::3 | grep -q Established'
conf "router bgp 65000" "neighbor G update-source 10.97.1.2" >/dev/null
wait_for 30 "an IPv4 source in the group: the IPv6 neighbor is up" up ps-fa 2001:db8:97::2
wait_for 30 "the IPv4 neighbor too" up ps-fa 10.97.1.2

check "router log: no errors" sh -c '! docker logs ps-go 2>&1 | grep -E "level=ERROR|panic"'
echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1 # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]

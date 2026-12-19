#!/bin/bash
# Unnumbered OSPF links against FRR, in real kernels. go-router has two links, eth0 to
# FRR fa and eth1 to FRR fb, and both borrow the address of its Loopback0 with
# "ip unnumbered" (the same /32 on two interfaces). FRR runs them the same way, a /32 on
# a point-to-point interface. OSPFv3 runs on the same links with nothing but their
# IPv6 link-local addresses. Traffic between fa and fb crosses go-router.
#
#   fa (10.97.0.2) --eth0-- go (10.97.0.1) --eth1-- fb (10.97.0.3)
#
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image
# is built (docker compose build):  bash lab/ospfunnum/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== the links are unnumbered =="
wait_for 30 "go-router: eth0 and eth1 borrow 10.97.0.1/32, no other IPv4 address" sh -c '
	for i in eth0 eth1; do
		[ "$(docker exec oun-go ip -o -4 addr show dev $i | awk "{print \$4}")" = 10.97.0.1/32 ] || exit 1
	done'
check "go-router: eth0 and eth1 have no global IPv6 address" sh -c '! docker exec oun-go ip -6 addr show scope global | grep -qE "eth[01]"'
check "show ip ospf interface: both links unnumbered, point-to-point" sh -c '
	out=$(docker exec oun-go bgprouter cli -c "show ip ospf interface")
	[ "$(echo "$out" | grep -c "Interface is unnumbered, using address 10.97.0.1")" = 2 ] &&
	[ "$(echo "$out" | grep -c "Network Type POINT-TO-POINT")" = 2 ]'

# rp_filter is off: with no default route, even loose mode drops packets from the
# neighbors' addresses (no route back to them) until OSPF has installed one
check "rp_filter off on the links" sh -c '[ "$(docker exec oun-go cat /proc/sys/net/ipv4/conf/eth0/rp_filter)" = 0 ] && [ "$(docker exec oun-fb cat /proc/sys/net/ipv4/conf/eth0/rp_filter)" = 0 ]'

echo "== OSPFv2 over the unnumbered links =="
wait_for 90 "go-router: both FRR neighbors Full" sh -c '[ "$(docker exec oun-go bgprouter cli -c "show ip ospf neighbor" | grep -ci full)" = 2 ]'
wait_for 30 "FRR fa: go-router Full" sh -c 'docker exec oun-fa vtysh -c "show ip ospf neighbor" | grep -q "10.97.0.1 .*Full"'
wait_for 30 "FRR fb: go-router Full" sh -c 'docker exec oun-fb vtysh -c "show ip ospf neighbor" | grep -q "10.97.0.1 .*Full"'
for x in eth0:fa eth1:fb; do
	i=${x%:*}; f=${x#*:}
	idx=$(docker exec oun-go cat /sys/class/net/$i/ifindex)
	wait_for 30 "FRR $f: our router LSA names the $i link by its ifindex ($idx)" sh -c "docker exec oun-$f vtysh -c 'show ip ospf database router 10.97.0.1' | grep -q 'Router Interface address: 0.0.0.$idx\$'"
done
check "FRR fa: our router LSA has no stub network but the loopback" sh -c '
	out=$(docker exec oun-fa vtysh -c "show ip ospf database router 10.97.0.1")
	[ "$(echo "$out" | grep -c "Link connected to: Stub Network")" = 1 ] && echo "$out" | grep -q "(Link ID) Net: 10.97.0.1$"'
wait_for 30 "kernel: fa's loopback via 10.97.0.2 dev eth0 onlink" sh -c 'docker exec oun-go ip route show 10.97.10.1 | grep -q "via 10.97.0.2 dev eth0 .*onlink"'
wait_for 30 "kernel: fb's loopback via 10.97.0.3 dev eth1 onlink" sh -c 'docker exec oun-go ip route show 10.97.20.1 | grep -q "via 10.97.0.3 dev eth1 .*onlink"'
check "show ip route: fa's loopback from OSPF" sh -c 'docker exec oun-go bgprouter cli -c "show ip route 10.97.10.1" | grep -qi ospf'
wait_for 30 "FRR fa: fb's loopback through go-router (cost 20)" sh -c 'docker exec oun-fa vtysh -c "show ip route 10.97.20.1/32" | grep -q "Known via \"ospf\", distance 110, metric 20"'
wait_for 30 "IPv4 traffic fa -> fb through go-router" docker exec oun-fa ping -c2 -W1 -I 10.97.10.1 10.97.20.1
check "IPv4 traffic go-router -> fa's loopback" docker exec oun-go ping -c2 -W1 10.97.10.1

echo "== OSPFv3 over link-local addresses only =="
wait_for 90 "go-router: both OSPFv3 neighbors Full" sh -c '[ "$(docker exec oun-go bgprouter cli -c "show ipv6 ospf neighbor" | grep -ci full)" = 2 ]'
wait_for 30 "kernel: fa's IPv6 loopback via fe80:: dev eth0" sh -c 'docker exec oun-go ip -6 route show 2001:db8:97:a::1 | grep -q "via fe80::.* dev eth0"'
wait_for 30 "kernel: fb's IPv6 loopback via fe80:: dev eth1" sh -c 'docker exec oun-go ip -6 route show 2001:db8:97:b::1 | grep -q "via fe80::.* dev eth1"'
wait_for 30 "FRR fa: fb's IPv6 loopback through go-router" sh -c 'docker exec oun-fa vtysh -c "show ipv6 route 2001:db8:97:b::1/128" | grep -q "Known via \"ospf6\""'
wait_for 30 "IPv6 traffic fa -> fb through go-router" docker exec oun-fa ping -6 -c2 -W1 -I 2001:db8:97:a::1 2001:db8:97:b::1

echo "== one link fails, the other keeps running =="
docker exec oun-go ip link set eth1 down
wait_for 30 "eth1 down: fb's loopback withdrawn from the kernel" sh -c '! docker exec oun-go ip route show 10.97.20.1 | grep -q via'
check "eth1 down: fa still Full (the shared address did not confuse the links)" sh -c 'docker exec oun-fa vtysh -c "show ip ospf neighbor" | grep -q "10.97.0.1 .*Full"'
check "eth1 down: fa's loopback still via eth0" sh -c 'docker exec oun-go ip route show 10.97.10.1 | grep -q "dev eth0"'
docker exec oun-go ip link set eth1 up
wait_for 60 "eth1 up: fb Full again" sh -c 'docker exec oun-fb vtysh -c "show ip ospf neighbor" | grep -q "10.97.0.1 .*Full"'
wait_for 60 "eth1 up: IPv4 traffic fa -> fb again" docker exec oun-fa ping -c2 -W1 -I 10.97.10.1 10.97.20.1
wait_for 60 "eth1 up: IPv6 traffic fa -> fb again" docker exec oun-fa ping -6 -c2 -W1 -I 2001:db8:97:a::1 2001:db8:97:b::1

check "go-router log: no route the kernel refused" sh -c '! docker logs oun-go 2>&1 | grep -iE "fib install failed|invalid gateway|level=ERROR"'
check "FRR logs: no crash" sh -c '! docker logs oun-fa 2>&1 | grep -iE "crashed|assert|SIGSEGV" && ! docker logs oun-fb 2>&1 | grep -iE "crashed|assert|SIGSEGV"'
echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1  # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]

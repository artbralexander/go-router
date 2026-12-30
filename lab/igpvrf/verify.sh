#!/bin/bash
# OSPF, OSPFv3 and IS-IS instances in a VRF, against FRR, in real kernels. go-router is
# a PE: eth0 runs the default instances with FRR "core", eth1 is in VRF red and runs
# the VRF's instances with FRR "ce". Both FRR routers advertise the same loopbacks
# (10.89.0.1/32 and 2001:db8:89::1/128 in OSPF, 10.89.1.1/32 in IS-IS), so each copy
# must land in its own table; each also has one address of its own (core 10.89.9.2,
# ce 10.89.9.3) that must not leak into the other table.
#
#   core (10.88.0.2) --eth0-- go (default | vrf red) --eth1-- ce (10.88.0.3)
#
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image
# is built (docker compose build):  bash lab/igpvrf/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== the instances and their interfaces =="
wait_for 30 "eth1 is in vrf red" sh -c 'docker exec ivrf-go ip -o link show eth1 | grep -q "master red"'
wait_for 30 "show ip protocols lists the default and the vrf instances" sh -c '
	out=$(docker exec ivrf-go bgprouter cli -c "show ip protocols")
	echo "$out" | grep -q "\"ospf 1\"" && echo "$out" | grep -q "\"ospf 2\" (vrf red)" &&
	echo "$out" | grep -q "\"ospfv3 2\" (vrf red)" && echo "$out" | grep -q "\"isis CE\" (vrf red)" &&
	echo "$out" | grep -q "Router ID 10.88.0.11"'
check "show ip ospf interface: eth0 only" sh -c 'out=$(docker exec ivrf-go bgprouter cli -c "show ip ospf interface"); echo "$out" | grep -q eth0 && ! echo "$out" | grep -q eth1'
check "show ip ospf vrf red interface: eth1 only" sh -c 'out=$(docker exec ivrf-go bgprouter cli -c "show ip ospf vrf red interface"); echo "$out" | grep -q eth1 && ! echo "$out" | grep -q eth0'
check "show ip ospf vrf blue: not configured" sh -c 'docker exec ivrf-go bgprouter cli -c "show ip ospf vrf blue neighbor" 2>&1 | grep -q "not configured in vrf blue"'

echo "== adjacencies, each with its own neighbor =="
wait_for 90 "OSPF default: core Full" sh -c 'docker exec ivrf-go bgprouter cli -c "show ip ospf neighbor" | grep -qi "10.88.0.2 .*full"'
wait_for 60 "OSPF vrf red: ce Full" sh -c 'docker exec ivrf-go bgprouter cli -c "show ip ospf vrf red neighbor" | grep -qi "10.88.0.3 .*full"'
check "OSPF default does not see ce" sh -c '! docker exec ivrf-go bgprouter cli -c "show ip ospf neighbor" | grep -q 10.88.0.3'
check "OSPF vrf red does not see core" sh -c '! docker exec ivrf-go bgprouter cli -c "show ip ospf vrf red neighbor" | grep -q 10.88.0.2'
wait_for 30 "FRR ce: go-router's vrf instance (router-id 10.88.0.11) Full" sh -c 'docker exec ivrf-ce vtysh -c "show ip ospf neighbor" | grep -q "10.88.0.11 .*Full"'
wait_for 90 "OSPFv3 default: core Full" sh -c 'docker exec ivrf-go bgprouter cli -c "show ipv6 ospf neighbor" | grep -qi "10.88.0.2.*full"'
wait_for 60 "OSPFv3 vrf red: ce Full" sh -c 'docker exec ivrf-go bgprouter cli -c "show ipv6 ospf vrf red neighbor" | grep -qi "10.88.0.3.*full"'
wait_for 90 "IS-IS default: core Up" sh -c 'docker exec ivrf-go bgprouter cli -c "show isis neighbors" | grep -qE "eth0 +10.88.1.3 +UP"'
wait_for 60 "IS-IS vrf red: ce Up" sh -c 'docker exec ivrf-go bgprouter cli -c "show isis vrf red neighbors" | grep -qE "eth1 +10.88.2.3 +UP"'
check "IS-IS default does not see ce" sh -c '! docker exec ivrf-go bgprouter cli -c "show isis neighbors" | grep -q 10.88.2.3'

echo "== BFD for the instances: each session in the table of its interface =="
wait_for 60 "BFD up with core in the default table and with ce in vrf red, IPv4 and IPv6" sh -c '
	docker exec ivrf-go bgprouter cli -c "show bfd peers brief" | awk "
		\$4 == \"up\" && \$5 == \"default\" {if (\$3 ~ /^10.88.1.3/) a = 1; if (\$3 ~ /^fe80/) b = 1}
		\$4 == \"up\" && \$5 == \"red\" {if (\$3 ~ /^10.88.2.3/) c = 1; if (\$3 ~ /^fe80/) d = 1}
		END {exit a+b+c+d != 4}"'
docker pause ivrf-ce >/dev/null
wait_for 6 "ce frozen: vrf red loses its neighbor by BFD, before the dead interval" sh -c '! docker exec ivrf-go bgprouter cli -c "show ip ospf vrf red neighbor" | grep -qi "10.88.0.3 .*full"'
check "the default OSPF is still Full with core" sh -c 'docker exec ivrf-go bgprouter cli -c "show ip ospf neighbor" | grep -qi "10.88.0.2 .*full"'
docker unpause ivrf-ce >/dev/null
wait_for 60 "ce returns: Full in vrf red" sh -c 'docker exec ivrf-go bgprouter cli -c "show ip ospf vrf red neighbor" | grep -qi "10.88.0.3 .*full"'
wait_for 60 "ce returns: IS-IS Up in vrf red" sh -c 'docker exec ivrf-go bgprouter cli -c "show isis vrf red neighbors" | grep -qE "eth1 +10.88.2.3 +UP"'

echo "== routes in their own tables =="
wait_for 30 "FRR ce: OSPF route to the network of eth1's secondary address (vrf instance)" sh -c 'docker exec ivrf-ce vtysh -c "show ip route ospf" | grep -q " 10.89.20.0/24 "'
wait_for 30 "FRR ce: IS-IS prefix of eth1's secondary address (vrf instance)" sh -c 'docker exec ivrf-ce vtysh -c "show isis route" | grep -q 10.89.20.0/24'
check "FRR core: no route to it (default instance)" sh -c '! docker exec ivrf-core vtysh -c "show ip route" | grep -q 10.89.20.0'
wait_for 30 "kernel default: 10.89.0.1 via core (eth0)" sh -c 'docker exec ivrf-go ip route show 10.89.0.1 | grep -q "via 10.88.1.3 dev eth0"'
wait_for 30 "kernel vrf red: 10.89.0.1 via ce (eth1)" sh -c 'docker exec ivrf-go ip route show vrf red 10.89.0.1 | grep -q "via 10.88.2.3 dev eth1"'
wait_for 30 "kernel default: IS-IS 10.89.1.1 via core" sh -c 'docker exec ivrf-go ip route show 10.89.1.1 | grep -q "via 10.88.1.3 dev eth0"'
wait_for 30 "kernel vrf red: IS-IS 10.89.1.1 via ce" sh -c 'docker exec ivrf-go ip route show vrf red 10.89.1.1 | grep -q "via 10.88.2.3 dev eth1"'
check "show ip route vrf red 10.89.1.1: from IS-IS" sh -c 'docker exec ivrf-go bgprouter cli -c "show ip route vrf red 10.89.1.1" | grep -qi isis'
wait_for 30 "kernel default: 2001:db8:89::1 via core" sh -c 'docker exec ivrf-go ip -6 route show 2001:db8:89::1 | grep -q "dev eth0"'
wait_for 30 "kernel vrf red: 2001:db8:89::1 via ce" sh -c 'docker exec ivrf-go ip -6 route show vrf red 2001:db8:89::1 | grep -q "dev eth1"'
check "ce's own 10.89.9.3: in vrf red, not in the default table" sh -c 'docker exec ivrf-go ip route show vrf red 10.89.9.3 | grep -q eth1 && ! docker exec ivrf-go ip route show 10.89.9.3 | grep -q via'
check "core's own 10.89.9.2: in the default table, not in vrf red" sh -c 'docker exec ivrf-go ip route show 10.89.9.2 | grep -q eth0 && ! docker exec ivrf-go ip route show vrf red 10.89.9.2 | grep -q via'
wait_for 30 "traffic in vrf red reaches ce's 10.89.9.3" docker exec ivrf-go ping -c2 -W1 -I red 10.89.9.3
check "traffic in the default table reaches core's 10.89.9.2" docker exec ivrf-go ping -c2 -W1 10.89.9.2
check "the default table cannot reach ce's 10.89.9.3" sh -c '! docker exec ivrf-go ping -c1 -W1 10.89.9.3'

echo "== redistribution stays in the vrf =="
wait_for 30 "FRR ce: the vrf static 10.89.50.0/24 as an OSPF external" sh -c 'docker exec ivrf-ce vtysh -c "show ip route 10.89.50.0/24" | grep -q "Known via \"ospf\""'
check "FRR core: no 10.89.50.0/24" sh -c '! docker exec ivrf-core vtysh -c "show ip route 10.89.50.0/24" | grep -q "Known via"'
wait_for 30 "vrf red BGP: ce's 10.89.9.3/32 redistributed from OSPF" sh -c 'docker exec ivrf-go bgprouter cli -c "show ip bgp vrf red" | grep -q "10.89.9.3/32"'
wait_for 30 "vrf red BGP: ce's 10.89.1.1/32 redistributed from IS-IS" sh -c 'docker exec ivrf-go bgprouter cli -c "show ip bgp vrf red" | grep -q "10.89.1.1/32"'
check "default BGP: none of them" sh -c '! docker exec ivrf-go bgprouter cli -c "show ip bgp" | grep -qE "10.89.9.3/32|10.89.1.1/32"'

echo "== live changes touch only their instance =="
docker exec ivrf-go bgprouter cli -c "configure terminal" -c "no router ospf 2 vrf red" -c "end" >/dev/null 2>&1
wait_for 30 "no router ospf 2 vrf red: ce's OSPF routes leave vrf red" sh -c '! docker exec ivrf-go ip route show vrf red 10.89.9.3 | grep -q via'
check "the default OSPF still Full with core" sh -c 'docker exec ivrf-go bgprouter cli -c "show ip ospf neighbor" | grep -qi "10.88.0.2 .*full"'
check "the default table still has core's 10.89.9.2" sh -c 'docker exec ivrf-go ip route show 10.89.9.2 | grep -q eth0'
# FRR's OSPF, once its neighbor is gone (at the goodbye, or without one after the dead interval),
# gives up its share of the BFD session with IS-IS, and FRR says plain Down on it: IS-IS drops
# the adjacency for about a second. This router must not touch IS-IS itself.
wait_for 10 "vrf red keeps its IS-IS route" sh -c 'docker exec ivrf-go ip route show vrf red 10.89.1.1 | grep -q eth1'
check "vrf red's IS-IS lost its neighbor at most to FRR's BFD Down" sh -c '
	docker logs ivrf-go 2>&1 | sed -n "/unit=.ospf vrf red. action=stop/,\$p" >/tmp/ivrf-change.log
	grep -q action=stop /tmp/ivrf-change.log && ! grep -q "unit=.isis" /tmp/ivrf-change.log || exit 1
	drops=$(grep "proto=isis vrf=red" /tmp/ivrf-change.log | grep -cE "to=Down|dropping adjacency")
	signals=$(grep "proto=bfd peer=10.88.2.3 " /tmp/ivrf-change.log | grep -c "to=Down diag=.Neighbor Signaled")
	cat /tmp/ivrf-change.log; [ "$drops" -le "$signals" ]'
check "the interface lines of eth1 went with the instance" sh -c '! docker exec ivrf-go bgprouter cli -c "show running-config" | grep -q "ip ospf 2 area"'
docker exec ivrf-go bgprouter cli -c "configure terminal" -c "router ospf 2 vrf red" -c "router-id 10.88.0.11" -c "redistribute static" -c "exit" \
	-c "interface eth1" -c "ip ospf 2 area 0.0.0.0" -c "ip ospf network point-to-point" -c "ip ospf hello-interval 2" -c "ip ospf dead-interval 8" -c "end" >/dev/null 2>&1
wait_for 60 "added back: ce Full in vrf red" sh -c 'docker exec ivrf-go bgprouter cli -c "show ip ospf vrf red neighbor" | grep -qi "10.88.0.3 .*full"'
wait_for 30 "added back: 10.89.9.3 in vrf red again" sh -c 'docker exec ivrf-go ip route show vrf red 10.89.9.3 | grep -q eth1'
check "added back: still not in the default table" sh -c '! docker exec ivrf-go ip route show 10.89.9.3 | grep -q via'

echo "== a virtual link in the vrf =="
vl=$(mktemp); before=$fail
# FRR refuses another area on an interface before the first one is taken away
docker exec ivrf-ce vtysh -c "configure terminal" -c "interface eth0" -c "no ip ospf area 0.0.0.0" -c "ip ospf area 0.0.0.1" -c "router ospf" -c "area 0.0.0.1 virtual-link 10.88.0.11" -c "area 0.0.0.1 virtual-link 10.88.0.11 hello-interval 2 dead-interval 8" >"$vl" 2>&1
docker exec ivrf-go bgprouter cli -c "configure terminal" -c "interface eth1" -c "ip ospf 2 area 0.0.0.1" -c "router ospf 2 vrf red" \
	-c "area 1 virtual-link 10.88.0.3" -c "area 1 virtual-link 10.88.0.3 hello-interval 2 dead-interval 8" -c "end" >>"$vl" 2>&1
wait_for 90 "show ip ospf vrf red virtual-links: Full" sh -c 'docker exec ivrf-go bgprouter cli -c "show ip ospf vrf red virtual-links" | grep -qi full'
wait_for 30 "FRR ce: the virtual link is Full" sh -c 'docker exec ivrf-ce vtysh -c "show ip ospf neighbor" | grep -q "10.88.0.11 .*Full.*VLINK"'
wait_for 30 "ce's network of area 0 in vrf red" sh -c 'docker exec ivrf-go ip route show vrf red 10.89.9.3 | grep -q "dev eth1"'
check "and in no other table" sh -c '! docker exec ivrf-go ip route show 10.89.9.3 | grep -q via'
if [ "$fail" != "$before" ]; then
	cat "$vl"
	docker exec ivrf-go bgprouter cli -c "show ip ospf vrf red virtual-links" -c "show ip ospf vrf red neighbor" -c "show ip ospf vrf red database router"
	docker exec ivrf-ce vtysh -c "show ip ospf neighbor" -c "show ip ospf interface" -c "show ip ospf database router"
	docker logs --tail 40 ivrf-go 2>&1
fi
rm -f "$vl"

check "go-router log: no route the kernel refused, no error" sh -c '! docker logs ivrf-go 2>&1 | grep -iE "fib install failed|invalid gateway|level=ERROR"'
check "FRR logs: no crash" sh -c '! docker logs ivrf-core 2>&1 | grep -iE "crashed|assert|SIGSEGV" && ! docker logs ivrf-ce 2>&1 | grep -iE "crashed|assert|SIGSEGV"'
echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1 # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]

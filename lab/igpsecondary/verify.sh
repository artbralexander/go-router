#!/bin/bash
# Secondary addresses in OSPFv2 and IS-IS, and addresses added later in OSPFv3 and IS-IS,
# against FRR in real kernels. go-router has secondaries on Loopback0 and on the shared
# link; FRR must learn each one's network, follow changes without losing the adjacency,
# and see hellos from the primary address only.
#
#   go (eth0 10.96.0.2, 198.51.100.1 secondary; Loopback0 192.0.2.1, .2 secondary) --- fa (10.96.0.3)
#
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image
# is built (docker compose build):  bash lab/igpsecondary/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
fa() { docker exec igpsec-fa vtysh -c "$1"; }
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | docker exec -i igpsec-go bgprouter cli; }
# stubs: the stub networks in go-router's router LSA as FRR holds it, one "network/mask metric" per line
stubs() { fa "show ip ospf database router 192.0.2.1" | awk '/Link connected to:/ {s = /Stub/} s && /Net:/ {n=$NF} s && /Network Mask:/ {m=$NF} s && /TOS 0 Metric:/ {print n "/" m, $NF}' | sort; }
is_stubs() { [ "$(stubs)" = "$(printf '%s\n' "$@" | sort)" ]; }
ospf() { fa "show ip route ospf" | grep -q " $1 "; }
isis() { fa "show isis route" | grep -q "$1"; }
not() { ! "$@"; }
# FRR lists a flushed LSA (age 3600) for up to a minute more: that is not external any more
external() { fa "show ip ospf database external" | awk -v id="$1" '/LS age:/ {age=$3} /Link State ID:/ && $4 == id && age != 3600 {f=1} END {exit !f}'; }
changes() { fa "show ip ospf neighbor detail" | grep -oE "[0-9]+ state changes|State is [A-Za-z]+"; docker logs igpsec-fa 2>&1 | grep -c "ADJCHANGE"; }
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== ip ospf 1 area: every secondary address is a stub network =="
wait_for 90 "FRR: go-router is an OSPF neighbor, Full" sh -c 'docker exec igpsec-fa vtysh -c "show ip ospf neighbor" | grep -q "^192.0.2.1 .*Full"'
check "FRR: one neighbor only, at the primary address" sh -c 'out=$(docker exec igpsec-fa vtysh -c "show ip ospf neighbor" | grep Full); [ "$(echo "$out" | wc -l)" = 1 ] && echo "$out" | grep -q " 10.96.0.2 "'
wait_for 30 "FRR: stubs for both loopback addresses (/32, metric 0) and the link's secondary" is_stubs "192.0.2.1/255.255.255.255 0" "192.0.2.2/255.255.255.255 0" "198.51.100.0/255.255.255.0 10"
check "FRR: the shared link is still a transit network" sh -c 'docker exec igpsec-fa vtysh -c "show ip ospf database router 192.0.2.1" | grep -q "a Transit Network"'
wait_for 30 "FRR: OSPF route to the loopback's primary" ospf 192.0.2.1/32
wait_for 30 "FRR: OSPF route to the loopback's secondary" ospf 192.0.2.2/32
wait_for 30 "FRR: OSPF route to the link's secondary network" ospf 198.51.100.0/24
wait_for 15 "traffic from FRR to the loopback's secondary" docker exec igpsec-fa ping -c1 -W1 192.0.2.2
wait_for 15 "traffic from FRR to the link's secondary" docker exec igpsec-fa ping -c1 -W1 198.51.100.1
# FRR shows a flushed LSA for up to a minute, and one may have been out before OSPF had its networks
wait_for 75 "redistribute connected: no external LSA for what OSPF advertises itself" sh -c '! docker exec igpsec-fa vtysh -c "show ip ospf database external" | grep -E "Link State ID: (192.0.2.|198.51.100.|10.96.0.)"'

echo "== IS-IS =="
wait_for 60 "FRR: IS-IS adjacency up" sh -c 'docker exec igpsec-fa vtysh -c "show isis neighbor" | grep -q " Up "'
wait_for 30 "FRR: IS-IS prefix of the loopback's primary" isis 192.0.2.1/32
wait_for 30 "FRR: IS-IS prefix of the loopback's secondary" isis 192.0.2.2/32
wait_for 30 "FRR: IS-IS prefix of the link's secondary" isis 198.51.100.0/24
wait_for 60 "FRR: OSPFv3 route to the loopback" sh -c 'docker exec igpsec-fa vtysh -c "show ipv6 route ospf6" | grep -q 2001:db8:96::1/128'

echo "== secondaries added and removed live =="
before=$(changes)
conf "interface Loopback0" "ip address 192.0.2.3 255.255.255.255 secondary" "no ip address 192.0.2.2 255.255.255.255 secondary" "ipv6 address 2001:db8:96::2/128" \
	"interface eth0" "no ip address 198.51.100.1 255.255.255.0 secondary" >/dev/null
wait_for 30 "FRR: stubs follow the configuration" is_stubs "192.0.2.1/255.255.255.255 0" "192.0.2.3/255.255.255.255 0"
wait_for 30 "FRR: OSPF route to the added address" ospf 192.0.2.3/32
wait_for 30 "FRR: OSPF route to the removed address gone" not ospf 192.0.2.2/32
wait_for 30 "FRR: OSPF route to the removed network gone" not ospf 198.51.100.0/24
wait_for 30 "FRR: IS-IS prefix of the added address" isis 192.0.2.3/32
wait_for 30 "FRR: IS-IS prefix of the removed address gone" not isis 192.0.2.2/32
wait_for 30 "FRR: OSPFv3 route to the added IPv6 address" sh -c 'docker exec igpsec-fa vtysh -c "show ipv6 route ospf6" | grep -q 2001:db8:96::2/128'
check "the OSPF adjacency was not touched" [ "$before" = "$(changes)" ]
check "go-router log: no interface or circuit reset" sh -c '! docker logs igpsec-go 2>&1 | grep -E "interface changed or gone|resets adjacencies"'

echo "== network statements: only covered secondaries =="
conf "interface Loopback0" "no ip ospf 1 area 0.0.0.0" "ip address 192.0.2.2 255.255.255.255 secondary" "ip address 203.0.113.1 255.255.255.255 secondary" \
	"router ospf 1" "network 192.0.2.0 0.0.0.3 area 0.0.0.0" "no redistribute connected" >/dev/null
wait_for 30 "FRR: stubs for the covered addresses only" is_stubs "192.0.2.1/255.255.255.255 0" "192.0.2.2/255.255.255.255 0" "192.0.2.3/255.255.255.255 0"
check "FRR: no route to the uncovered secondary" not ospf 203.0.113.1/32
conf "router ospf 1" "redistribute connected" >/dev/null
wait_for 30 "redistribute connected: the uncovered secondary becomes external" external 203.0.113.1
check "redistribute connected: the covered ones do not" not external 192.0.2.2
conf "router ospf 1" "network 203.0.113.0 0.0.0.255 area 0.0.0.0" >/dev/null
wait_for 30 "once covered it is a stub" is_stubs "192.0.2.1/255.255.255.255 0" "192.0.2.2/255.255.255.255 0" "192.0.2.3/255.255.255.255 0" "203.0.113.1/255.255.255.255 0"
wait_for 30 "and no longer external" not external 203.0.113.1

check "the adjacency on the link never changed" [ "$before" = "$(changes)" ]
check "go-router log: no error" sh -c '! docker logs igpsec-go 2>&1 | grep "level=ERROR"'
echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1  # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]

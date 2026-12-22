#!/bin/bash
# VPNv4/VPNv6 export while the router runs: VRFs, loopbacks and route targets are added and
# changed with the sessions up, and the neighbors must have exactly what the router says it
# sent. ve-go (AS 65000) has three iBGP VPN neighbors:
#   ve-all  FRR that keeps every VPN route
#   ve-pe   FRR with "no bgp retain route-target all": like an IOS XE PE it drops routes whose
#           route targets no VRF of its own imports
#   ve-rtc  bgprouter with route target membership (RFC 4684): it is sent only what it imports
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image is
# built (docker compose build):  bash lab/vpnexport/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2 e; shift 2; e=$((SECONDS+t)); while :; do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; [ $SECONDS -ge $e ] && break; sleep 1; done; echo "  FAIL  $n"; fail=$((fail+1)); }
no() { ! "$@"; }
go() { docker exec ve-go bgprouter cli -c "$1"; }
conf() { local r=$1; shift; { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | docker exec -i "$r" bgprouter cli | grep "rejected\|Invalid"; }
# has ROUTER RD PREFIX RT: the router's own table has the route with that route target
has() {
	local f=4 d; [[ $3 == *:* ]] && f=6
	case $1 in
	ve-rtc) docker exec ve-rtc bgprouter cli -c "show bgp vpnv$f unicast all neighbors 10.95.1.2 routes" |
		awk -v rd="Route Distinguisher: $2" -v p="$3" -v rt="RT:$4" '/^Route Dist/ {hit = $0 == rd} hit && index(" " $0 " ", " " p " ") && index(" " $0 " ", " " rt " ") {ok = 1} END {exit !ok}' ;;
	*) docker exec "$1" vtysh -c "show bgp ipv$f vpn $3" | awk -v rd="$2:$3" -v rt="RT:$4" '/^BGP routing table entry/ {hit = index($0, rd) > 0} hit && index($0, rt) {ok = 1} END {exit !ok}' ;;
	esac
}
lacks() { ! has "$@"; }
adv() { go "show bgp vpnv$1 unicast all neighbors $2 advertised-routes"; }
# advrt FAMILY NEIGHBOR PREFIX RT: what the router says it sent
advrt() { adv "$1" "$2" | grep -F "$3" | grep -qw "RT:$4"; }
up() { [ "$(docker exec ve-go bgprouter api /api/bgp/neighbors | grep -c '"Established"')" = 3 ]; }
export -f go adv
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== sessions first, then the VRF, then its loopback =="
wait_for 90 "three VPN sessions established" up
conf ve-go "vrf definition red" "rd 65000:1" "route-target both 65000:1" "exit" \
	"router bgp 65000" "address-family ipv4 vrf red" "redistribute connected" "exit" "address-family ipv6 vrf red" "redistribute connected" "exit"
sleep 3
conf ve-go "interface Loopback10" "vrf forwarding red" "ip address 192.0.2.1 255.255.255.255" "ipv6 address 2001:db8:95::1/128"
wait_for 20 "first route of the RD: ve-all has 192.0.2.1/32" has ve-all 65000:1 192.0.2.1/32 65000:1
wait_for 20 "and 2001:db8:95::1/128" has ve-all 65000:1 2001:db8:95::1/128 65000:1
check "advertised-routes to ve-all: prefix with its route target" advrt 4 10.95.1.3 192.0.2.1/32 65000:1
check "advertised-routes, VPNv6" advrt 6 10.95.1.3 2001:db8:95::1/128 65000:1
adv 4 10.95.1.3 | sed 's/^/        /'

echo "== a second loopback in the running VRF =="
conf ve-go "interface Loopback11" "vrf forwarding red" "ip address 192.0.2.2 255.255.255.255"
wait_for 20 "ve-all has 192.0.2.2/32" has ve-all 65000:1 192.0.2.2/32 65000:1
label=$(adv 4 10.95.1.3 | awk '/192.0.2.2\/32/ {print $4}')
check "with the label advertised-routes shows ($label)" sh -c "[ -n '$label' ] && docker exec ve-all vtysh -c 'show bgp ipv4 vpn 192.0.2.2/32' | grep -qi 'label $label\b\|remote label: $label\b'"
conf ve-go "interface Loopback11" "shutdown"
wait_for 20 "loopback down: withdrawn" lacks ve-all 65000:1 192.0.2.2/32 65000:1
conf ve-go "interface Loopback11" "no shutdown"
wait_for 20 "loopback up: advertised again" has ve-all 65000:1 192.0.2.2/32 65000:1
conf ve-go "ip route vrf red 198.51.100.0 255.255.255.0 Null0" "router bgp 65000" "address-family ipv4 vrf red" "network 198.51.100.0 mask 255.255.255.0"
wait_for 20 "network statement: ve-all has 198.51.100.0/24" has ve-all 65000:1 198.51.100.0/24 65000:1

echo "== a neighbor that imports another route target =="
check "ve-pe was sent 192.0.2.2/32 (advertised-routes)" advrt 4 10.95.1.4 192.0.2.2/32 65000:1
check "ve-pe received it: its log names the prefix" sh -c 'docker logs ve-pe 2>&1 | grep "192.0.2.2/32" | grep -q "10.95.1.2"'
docker logs ve-pe 2>&1 | grep "192.0.2.2/32" | tail -2 | sed 's/^/        /'
check "but has no route with this RD: it imports 65000:9 only" lacks ve-pe 65000:1 192.0.2.2/32 65000:1
check "ve-rtc has none either" lacks ve-rtc 65000:1 192.0.2.2/32 65000:1
check "and the router says that it did not send ve-rtc any" no advrt 4 10.95.1.5 192.0.2 65000:1
conf ve-go "vrf definition red" "route-target export 65000:9"
wait_for 30 "VRF exports 65000:9 too: ve-pe has the route" has ve-pe 65000:1 192.0.2.2/32 65000:9
wait_for 30 "ve-rtc too" has ve-rtc 65000:1 192.0.2.2/32 65000:9
wait_for 30 "VPNv6 too" has ve-rtc 65000:1 2001:db8:95::1/128 65000:9
conf ve-go "vrf definition red" "no route-target export 65000:9"
wait_for 30 "65000:9 removed: ve-pe loses the route" lacks ve-pe 65000:1 192.0.2.2/32 65000:1
wait_for 30 "ve-rtc loses it" lacks ve-rtc 65000:1 192.0.2.2/32 65000:9
wait_for 30 "ve-all keeps it, without 65000:9" sh -c 'docker exec ve-all vtysh -c "show bgp ipv4 vpn 192.0.2.2/32" | grep "RT:65000:1" | grep -vq "RT:65000:9"'

echo "== the neighbor changes its import list =="
docker exec ve-pe vtysh -c "configure terminal" -c "router bgp 65000 vrf red" -c "address-family ipv4 unicast" -c "rt vpn import 65000:1" >/dev/null
# FRR 10.2 does not ask again by itself, IOS XE does: send the route refresh by hand
docker exec ve-pe vtysh -c "clear bgp ipv4 vpn 10.95.1.2 soft in" >/dev/null 2>&1
wait_for 30 "ve-pe imports 65000:1 and sends a route refresh: it has the routes" has ve-pe 65000:1 192.0.2.2/32 65000:1
conf ve-rtc "vrf definition red" "route-target import 65000:1"
wait_for 30 "ve-rtc imports 65000:1: its membership brings the routes" has ve-rtc 65000:1 192.0.2.2/32 65000:1

echo "== VRFs and sessions that go and return =="
conf ve-go "vrf definition blue" "rd 65000:2" "route-target both 65000:1" "exit" "interface Loopback20" "vrf forwarding blue" "ip address 192.0.2.1 255.255.255.255" "exit" \
	"router bgp 65000" "address-family ipv4 vrf blue" "redistribute connected"
for r in ve-all ve-pe ve-rtc; do wait_for 30 "$r: the same prefix with the second VRF's RD" has $r 65000:2 192.0.2.1/32 65000:1; done
conf ve-go "no interface Loopback20" "router bgp 65000" "no address-family ipv4 vrf blue" "exit" "no vrf definition blue"
check "vrf blue is gone" no sh -c 'docker exec ve-go bgprouter cli -c "show running-config" | grep -q "vrf definition blue"'
for r in ve-all ve-pe ve-rtc; do wait_for 30 "$r: VRF removed, route withdrawn" lacks $r 65000:2 192.0.2.1/32 65000:1; done
docker exec ve-rtc bgprouter cli -c "write memory" >/dev/null
docker compose restart all pe rtc >/dev/null 2>&1
wait_for 120 "neighbors restarted: sessions return" up
for r in ve-all ve-rtc; do wait_for 60 "$r has 192.0.2.1/32" has $r 65000:1 192.0.2.1/32 65000:1; done
go "write memory" >/dev/null
docker compose restart go >/dev/null 2>&1
wait_for 90 "router restarted, VRF first and sessions later: sessions return" up
for r in ve-all ve-rtc; do wait_for 60 "$r has 192.0.2.1/32" has $r 65000:1 192.0.2.1/32 65000:1; done

check "ve-go log: no errors" sh -c '! docker logs ve-go 2>&1 | grep -E "level=ERROR|panic"'
echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1 # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]

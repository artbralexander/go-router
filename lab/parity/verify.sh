#!/usr/bin/env bash
# Checks bgprouter in place of an FRR router: see compose.yml. Run from anywhere
# with Docker, preferably a private daemon (AGENTS.md):
#   docker build -t bgplab-gorouter . && bash lab/parity/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2 i; shift 2; for ((i=0; i<t; i++)); do "$@" >/dev/null 2>&1 && break; sleep 1; done; check "$n" "$@"; }
on() { local s=$1; shift; docker compose exec -T "$s" sh -c "$*"; }
# has SERVICE REGEX COMMAND / lacks SERVICE REGEX COMMAND
has() { on "$1" "$3" 2>/dev/null | grep -Eq -- "$2"; }
lacks() { local out; out=$(on "$1" "$3" 2>/dev/null) && ! grep -Eq -- "$2" <<<"$out"; }
cli() { echo "bgprouter cli -c \"$1\""; }
vt() { echo "vtysh -c \"$1\""; }

docker compose up -d --build --force-recreate >/dev/null 2>&1 || { echo "lab did not start"; exit 2; }

echo "== OSPF over WireGuard =="
for s in site1 site2; do
  wait_for 90 "$s: OSPFv2 neighbor Full" has $s "192.0.2.1 .*Full" "$(vt 'show ip ospf neighbor')"
  wait_for 90 "$s: OSPFv3 neighbor Full" has $s "192.0.2.1 .*Full" "$(vt 'show ipv6 ospf6 neighbor')"
done
wait_for 30 "BFD up with site1" has site1 "Status: up" "$(vt 'show bfd peers')"

echo "== BGP sessions =="
for p in 2001:db8:f::100 2001:db8:f::12 192.0.2.254 2001:db8:ffff::1 2001:db8:2::2; do
  wait_for 90 "$p established" has hub "BGP state = Established" "$(cli "show bgp neighbors $p")"
done

echo "== static routes through interfaces =="
wait_for 20 "interface route in the kernel" has hub "192.168.8.0/24 dev wg6 proto static" "ip route"
wait_for 20 "route leaked into the VRF interface" has hub "2001:db8:2::/64 dev wg1 proto static" "ip -6 route"
check "the VRF's subnet is not connected in the default table" lacks hub "C.*2001:db8:2::/64" "$(cli 'show ipv6 route')"

echo "== default-originate per address family =="
wait_for 60 "site1 has the IPv6 default" has site1 "::/0" "$(vt 'show bgp ipv6 unicast')"
check "site1 has no IPv4 default" lacks site1 "0.0.0.0/0" "$(vt 'show bgp ipv4 unicast')"
wait_for 30 "site2 has the IPv4 default" has site2 "0.0.0.0/0" "$(vt 'show bgp ipv4 unicast')"
check "site2 has the IPv6 default" has site2 "::/0" "$(vt 'show bgp ipv6 unicast')"

echo "== extended next hop =="
wait_for 60 "downstream got IPv4 routes with an IPv6 next hop" has down "192.0.2.1/32 +fe80::1" "$(vt 'show bgp ipv4 unicast')"
wait_for 30 "IPv4 route via an IPv6 gateway in the kernel" has hub "203.0.113.0/24 via inet6 2001:db8:2::2 dev wg1" "ip route"
wait_for 60 "site1 got it with our IPv4 next hop" has site1 "203.0.113.0/24.*192.0.2.1|192.0.2.1.*65534" "$(vt 'show bgp ipv4 unicast')"

check "a reflected route carries no link-local next hop" lacks site1 "fe80::" "$(vt 'show bgp ipv6 unicast 2001:db8:200::/48')"

echo "== upstream =="
wait_for 60 "got exactly the permitted IPv4 prefix" has upstream "Displayed +1 " "$(vt 'show bgp ipv4 unicast')"
check "it is the router's /32" has upstream "192.0.2.1/32 .*65010 i" "$(vt 'show bgp ipv4 unicast')"
wait_for 60 "got exactly the permitted IPv6 prefix" has upstream "Displayed +1 " "$(vt 'show bgp ipv6 unicast')"
check "it is the aggregate" has upstream "2001:db8:100::/48" "$(vt 'show bgp ipv6 unicast')"

echo "== traffic =="
wait_for 60 "site1 -> downstream, IPv4 over the IPv6-only tunnel" on site1 "ping -c2 -W2 -I 10.100.1.1 203.0.113.1"
wait_for 60 "site1 -> downstream, IPv6" on site1 "ping -c2 -W2 -I 2001:db8:a100::1 2001:db8:200::1"
wait_for 60 "site1 -> network behind wg6" on site1 "ping -c2 -W2 -I 10.100.1.1 192.168.8.1"

echo "== a link going down and up =="
on hub "ip link set wg6 down"
wait_for 15 "interface route removed" lacks hub "192.168.8.0/24 .*proto static" "$(cli 'show ip route')"
on hub "ip link set wg6 up"
wait_for 15 "interface route back in the kernel" has hub "192.168.8.0/24 dev wg6 proto static" "ip route"
wait_for 30 "traffic again" on site1 "ping -c2 -W2 -I 10.100.1.1 192.168.8.1"

check "hub logged no UPDATE errors" sh -c '! docker compose logs hub 2>/dev/null | grep -q "UPDATE Message Error"'
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]

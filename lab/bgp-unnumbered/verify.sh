#!/bin/bash
# BGP unnumbered ("neighbor IFNAME interface") against FRR 10.2.1 and between two
# bgprouters, in real kernels. No link has an address but the IPv6 link-local one.
#
#   fa  AS 65002 ==eth0, eth1== go AS 65001 ==eth2, eth3 (VRF red)== fb AS 65003
#   go2 AS 65001 (iBGP) --eth4-- go        host: a plain IPv6 host on go's eth0 link
#
# Both links of an FRR router have the same MAC, hence the same link-local address.
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image
# is built (docker compose build):  bash lab/bgp-unnumbered/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2 e=$((SECONDS+$1)); shift 2; while ((SECONDS<e)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 1; done; echo "  FAIL  $n"; fail=$((fail+1)); }
go() { docker exec bun-go "$@"; }
cli() { docker exec bun-go bgprouter cli -c "$1"; }
vty() { docker exec "bun-$1" vtysh -c "$2"; }
up() { cli "show bgp${2:+ vrf $2} neighbors $1" | grep -q "BGP state = Established"; }
notup() { ! up "$@"; }
since() { cli "show bgp neighbors $1" | sed -n 's/.*Established, up for //p'; }
export -f go cli vty up notup since
docker compose up -d --force-recreate >/dev/null 2>&1
# Docker drops IPv6 between containers of these IPv4-only networks once another lab has
# made it filter IPv6 (bridge-nf-call-ip6tables): no advertisement would arrive.
heard=
for _ in 1 2 3 4 5 6 7 8 9 10; do
	ll=$(docker exec bun-go2 ip -6 -o addr show dev eth0 scope link 2>/dev/null | awk '{print $4}' | cut -d/ -f1)
	[ -n "$ll" ] && docker exec bun-go ping -6 -c 1 -W 1 "$ll%eth4" >/dev/null 2>&1 && { heard=1; break; }
	sleep 2
done
[ -n "$heard" ] || { echo "PRECONDITION: no IPv6 between the lab's containers. Run this lab in a daemon of its own, or set net.bridge.bridge-nf-call-ip6tables=0 in the daemon's container." >&2; exit 2; }

echo "== the links have no addresses =="
wait_for 20 "go: only link-local addresses on eth0 to eth4" sh -c 'a=$(docker exec bun-go ip -o addr show | grep -E " eth[0-4] "); [ "$(echo "$a" | wc -l)" = 5 ] && ! echo "$a" | grep -v "inet6 fe80::"'
wait_for 20 "fa: the same link-local address on both links" sh -c '[ "$(docker exec bun-fa ip -o -6 addr show | grep -E " eth[01] " | awk "{print \$4}" | sort -u | wc -l)" = 1 ]'

echo "== sessions =="
for i in eth0 eth1 eth4; do wait_for 60 "$i established" up $i; done
for i in eth2 eth3; do wait_for 60 "VRF red: $i established (TCP MD5)" up $i red; done
wait_for 30 "FRR fa: both neighbors established by interface" bash -c 'vty fa "show bgp summary json" | grep -c "\"state\":\"Established\"" | grep -q 4'
check "summary names the neighbors by interface" bash -c 'o=$(cli "show bgp ipv4 unicast summary"); for i in eth0 eth1 eth4; do echo "$o" | grep -q "^$i "; done'
check "neighbor detail: the learned address, extended next hop" bash -c 'o=$(cli "show bgp neighbors eth0"); echo "$o" | grep -q "BGP neighbor on eth0: fe80::ff:fe00:99, remote AS 65002" && echo "$o" | grep -q "Extended next hop.*negotiated"'
wait_for 30 "BFD up on eth0 and on both links of VRF red" bash -c '[ "$(cli "show bfd peers brief" | grep fe80 | grep -ci " up")" = 3 ]'
check "running configuration" bash -c 'o=$(cli "show running-config"); echo "$o" | grep -q "^ neighbor eth0 interface remote-as 65002" && echo "$o" | grep -q "^ neighbor eth1 interface v6only peer-group FABRIC"'

echo "== routes and traffic =="
wait_for 30 "kernel: fa's IPv4 loopback over both links, by IPv6 next hop" sh -c 'o=$(docker exec bun-go ip route show 192.0.2.2); echo "$o" | grep -q "via inet6 fe80::ff:fe00:99 dev eth0" && echo "$o" | grep -q "via inet6 fe80::ff:fe00:99 dev eth1"'
wait_for 30 "kernel: fa's IPv6 loopback over both links" sh -c 'o=$(docker exec bun-go ip -6 route show 2001:db8::2); echo "$o" | grep -q "via fe80::ff:fe00:99 dev eth0" && echo "$o" | grep -q "via fe80::ff:fe00:99 dev eth1"'
wait_for 30 "kernel: VRF red, fb's IPv4 loopback by IPv6 next hop (one link: a VRF's BGP has no maximum-paths)" sh -c 'docker exec bun-go ip route show vrf red 192.0.2.3 | grep -q "via inet6 fe80::ff:fe00:99 dev eth[23]"'
check "FRR fa: our loopback over both links" sh -c '[ "$(docker exec bun-fa ip route show 192.0.2.1 | grep -c "via inet6 fe80")" = 2 ]'
wait_for 20 "IPv4 go -> fa between loopbacks" go ping -c3 -W1 -I 192.0.2.1 192.0.2.2
wait_for 20 "IPv6 go -> fa between loopbacks" go ping -6 -c3 -W1 -I 2001:db8::1 2001:db8::2
wait_for 20 "VRF red: IPv4 go -> fb" go ip vrf exec red ping -c3 -W1 -I 192.0.2.101 192.0.2.3
wait_for 20 "VRF red: IPv6 go -> fb" go ip vrf exec red ping -6 -c3 -W1 -I 2001:db8::101 2001:db8::3
wait_for 30 "transit: go2 (iBGP) reaches fa over IPv4" docker exec bun-go2 ping -c3 -W1 -I 192.0.2.4 192.0.2.2
wait_for 30 "transit: go2 (iBGP) reaches fa over IPv6" docker exec bun-go2 ping -6 -c3 -W1 -I 2001:db8::4 2001:db8::2
for p in $(seq 1 40); do echo "ip route get 192.0.2.2 ipproto udp sport $((40000+p)) dport 5000"; done | docker exec -i bun-go sh >/tmp/bun-ecmp.txt 2>/dev/null
check "ECMP: flows are spread over both links" sh -c 'grep -q "dev eth0" /tmp/bun-ecmp.txt && grep -q "dev eth1" /tmp/bun-ecmp.txt'

echo "== nothing else is disturbed =="
# FRR's own advertisements do carry a router lifetime, so fa may be the host's router: we must not
ll=$(go ip -6 -o addr show dev eth0 scope link | awk '{sub("/.*","",$4); print $4}')
ra=$(docker exec bun-host sh -c 'ip -6 route show default; ip -6 addr show dev eth0 scope global')
check "the host on eth0's link got no default route through go, and no address" bash -c "[ -n '$ll' ] && ! echo '$ra' | grep -qE 'via $ll |inet6'"
check "go sends advertisements with router lifetime 0" bash -c 'cli "show bgp neighbors eth0" | grep -q "sent for BGP, router lifetime 0"'
check "no advertisements on interfaces without a neighbor" bash -c '! docker exec bun-go2 bgprouter cli -c "show bgp neighbors" | grep -q "on eth1"'

echo "== link failure and recovery =="
go ip link set eth0 down
wait_for 5 "eth0 down: its session resets at once" notup eth0
check "eth1 keeps its session (same address, other link)" up eth1
wait_for 5 "routes continue over eth1 only" sh -c 'o=$(docker exec bun-go ip route show 192.0.2.2); echo "$o" | grep -q "dev eth1" && ! echo "$o" | grep -q "dev eth0"'
check "traffic continues" go ping -c3 -W1 -I 192.0.2.1 192.0.2.2
go ip link set eth0 up
wait_for 45 "eth0 up: established again" up eth0
wait_for 20 "both links in use again" sh -c '[ "$(docker exec bun-go ip route show 192.0.2.2 | grep -c "dev eth[01]")" = 2 ]'

go ip link set eth2 down
wait_for 5 "VRF red: eth2 down, the route moves to eth3" sh -c 'docker exec bun-go ip route show vrf red 192.0.2.3 | grep -q "dev eth3"'
check "VRF red: traffic continues" go ip vrf exec red ping -c3 -W1 -I 192.0.2.101 192.0.2.3
go ip link set eth2 up
wait_for 45 "VRF red: eth2 established again" up eth2 red

echo "== the interface goes away and returns =="
go sh -c 'ip link set eth1 down; ip link set eth1 name gone1; ip link set gone1 up'
wait_for 5 "eth1 gone: session ended, reason shown" bash -c 'notup eth1 && cli "show bgp neighbors eth1" | grep -q "interface eth1 does not exist"'
go sh -c 'ip link set gone1 down; ip link set gone1 name eth1; ip link set eth1 up'
wait_for 45 "eth1 back: established again" up eth1

echo "== the neighbor restarts, or changes its address =="
docker exec bun-fa pkill -9 bgpd
wait_for 15 "bgpd killed: the sessions end" bash -c 'notup eth0 || notup eth1'
wait_for 60 "bgpd restarted: eth0 established" up eth0
wait_for 60 "bgpd restarted: eth1 established" up eth1
wait_for 20 "traffic again" go ping -c3 -W1 -I 192.0.2.1 192.0.2.2
docker exec bun-go2 sh -c 'ip link set eth0 down; ip link set eth0 address 02:00:00:00:00:44; ip link set eth0 up'
wait_for 60 "go2 has a new link-local address: established with it" bash -c 'up eth4 && cli "show bgp neighbors eth4" | grep -q "on eth4: fe80::ff:fe00:44"'
wait_for 20 "traffic from go2 again" docker exec bun-go2 ping -c3 -W1 -I 192.0.2.4 192.0.2.2

echo "== several routers on one link =="
docker exec bun-host sh -c 'printf "router-id 192.0.2.9\nrouter bgp 65009\n neighbor eth0 interface remote-as external\n" >/tmp/h.cfg; bgprouter -config /tmp/h.cfg >/tmp/h.log 2>&1 &'
wait_for 30 "a third router on eth0's link is reported" bash -c 'cli "show bgp neighbors eth0" | grep -q "2 routers on eth0"'
check "the established session stays" up eth0
check "the newcomer gets no session" sh -c '! docker exec bun-host bgprouter cli -c "show bgp neighbors eth0" | grep -q Established'
cli "clear ip bgp eth0" >/dev/null
sleep 12
check "after a reset neither is picked" notup eth0
docker exec bun-host pkill bgprouter
wait_for 75 "it leaves: established again" up eth0

echo "== configuration changes =="
sleep 2; t=$(since eth1)
conf() { printf '%s\n' "configure terminal" "$@" "end" | docker exec -i bun-go bgprouter cli; }
conf "router bgp 65001" "no neighbor eth4 interface" >/dev/null
check "neighbor removed" bash -c '! cli "show bgp summary" | grep -q "^eth4 "'
check "running configuration has nothing of it left" bash -c '! cli "show running-config" | grep -q "neighbor eth4"'
conf "router bgp 65001" "neighbor eth4 interface remote-as internal" "neighbor eth4 timers 3 9" "neighbor eth4 password lab-key" "address-family ipv6" "neighbor eth4 activate" >/dev/null
wait_for 60 "neighbor added again: established" up eth4
check "the other sessions were not reset" bash -c 'up eth0 && up eth1 && up eth2 red && up eth3 red'
conf "interface eth0" "ipv6 address 2001:db8:a::1/64" "ipv6 nd ra interval 5" >/dev/null
wait_for 20 "with \"ipv6 nd\" on the interface, only those advertisements are sent" bash -c 'cli "show bgp neighbors eth0" | grep -q "as configured with"'
wait_for 30 "and the session stays or returns" up eth0

check "go log: nothing refused by the kernel, no errors" sh -c '! docker logs bun-go 2>&1 | grep -iE "fib install failed|invalid gateway|level=ERROR|panic"'
check "FRR logs: no crash" sh -c '! docker logs bun-fb 2>&1 | grep -iE "crashed|assert|SIGSEGV"'
echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1  # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]

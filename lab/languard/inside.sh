#!/bin/sh
# LAN guard lab: DHCP snooping, ARP inspection, source guard and the IPv6 guards against
# real attacks, with real DHCP clients, on a real kernel bridge. Runs in an isolated
# router container (lab/languard/verify.sh) and in the VM image (lab/languard/vm.sh).
# ATTACK is the test tool built from lab/languard/attack.
#
#   router: bgprouter; vlan10 10.10.0.1/24, 2001:db8:10::1/64, its own DHCP server and RAs
#           vlan20: no address; bg3 10.30.0.1/24 with its own DHCP server
#   h1 --p1  vlan 10, DHCP client, the victim: listens for whatever gets through
#   h2 --p2  vlan 10, static address 10.10.0.12
#   h3 --p3  vlan 10, DHCP client and attacker
#   h4 --p4  vlan 10, DHCP client with a second link to p5, to move between ports
#   s1 --p6  vlan 20, trusted: a DHCP server (busybox udhcpd)
#   h5 --p7  trunk with VLANs 10 and 20: a DHCP client in VLAN 20
#   h6 --p8  bridge group 3, DHCP client;  h7 --p9 bridge group 3, attacker
set -u
ATTACK=${ATTACK:-/tmp/attack}
pass=0
failed=0
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
check_not() { name=$1; shift; if "$@" >/dev/null 2>&1; then bad "$name"; else ok "$name"; fi; }
wait_for() {
	secs=$1 name=$2; shift 2
	i=0
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/dev/null 2>&1; then ok "$name"; return 0; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"
}
cli() { bgprouter cli -c "$1"; }
has() { cli "$1" | tr -s ' ' | grep -Eq -- "$2"; } # COMMAND REGEX
hasnt() { ! has "$1" "$2"; }
conf() {
	{ echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli >/tmp/conf.out 2>&1
	if grep '^% ' /tmp/conf.out | grep -qv 'running configuration differs'; then bad "configuration: $*"; cat /tmp/conf.out; fi
}

mac() { echo "02:00:00:00:00:$1"; }
plug() { # NS PORT IFNAME MAC
	ip netns add "$1" 2>/dev/null
	ip link add "$2" type veth peer name "$3" netns "$1"
	ip link set "$2" up
	ip -n "$1" link set lo up
	ip -n "$1" link set "$3" address "$4"
	ip -n "$1" link set "$3" up
}
plug h1 p1 eth0 "$(mac 01)"
plug h2 p2 eth0 "$(mac 02)"
plug h3 p3 eth0 "$(mac 03)"
plug h4 p4 eth0 "$(mac 04)"
plug h4 p5 eth1 "$(mac 04)"
plug s1 p6 eth0 "$(mac 20)"
plug h5 p7 eth0 "$(mac 05)"
plug h6 p8 eth0 "$(mac 06)"
plug h7 p9 eth0 "$(mac 07)"
ip -n h4 link set eth1 down
ip -n h5 link add link eth0 name eth0.20 type vlan id 20
ip -n h5 link set eth0.20 up
ip -n h2 addr add 10.10.0.12/24 dev eth0
ip -n s1 addr add 10.20.0.1/24 dev eth0

cat >/tmp/dhcp.sh <<'X'
#!/bin/sh
case $1 in
deconfig) ip addr flush dev "$interface" scope global ;;
bound | renew)
	ip addr replace "$ip/${mask:-24}" dev "$interface"
	echo "$1 $ip from $serverid lease $lease" >>/tmp/dhcp."$interface".$(ip netns identify)
	;;
esac
X
chmod +x /tmp/dhcp.sh
# lease NS IF [ARGS]: one exchange, the client then goes away
lease() { ns=$1 ifc=$2; shift 2; ip netns exec "$ns" udhcpc -i "$ifc" -n -q -f -t 5 -T 1 -s /tmp/dhcp.sh "$@"; }
addr() { ip -n "$1" -4 -o addr show dev "${2:-eth0}" scope global | awk '{sub("/.*","",$4); print $4; exit}'; }
ping4() { ip netns exec "$1" ping -c2 -i0.2 -W1 "$2"; }
ping6() { ip netns exec "$1" ping -6 -c2 -i0.2 -W1 "$2"; }
fresh() { for n in h1 h2 h3 h4; do ip -n "$n" neigh flush all 2>/dev/null; done; ip neigh flush dev vlan10 2>/dev/null; }

# seen MARKER: h1 received the frame
seen() { sleep 0.4; grep -qx "$1" /tmp/seen; }
unseen() { ! seen "$1"; }
atk() { ip netns exec h3 "$ATTACK" send eth0 "$@"; }
mkdir -p /etc
cat >/tmp/udhcpd.conf <<'X'
interface eth0
start 10.20.0.100
end 10.20.0.120
option subnet 255.255.255.0
option lease 600
lease_file /tmp/udhcpd.leases
pidfile /tmp/udhcpd.pid
X
: >/tmp/udhcpd.leases
# the VM image has the server only as an applet of busybox-extras
dhcpd=udhcpd
command -v udhcpd >/dev/null || dhcpd="busybox-extras udhcpd"
ip netns exec s1 $dhcpd -f /tmp/udhcpd.conf >/tmp/udhcpd.log 2>&1 &
udhcpd=$!

cat >/tmp/r.conf <<'X'
router-id 10.10.0.1
ip dhcp pool vlan10
 address range 10.10.0.100 10.10.0.199
 lease 0 0 4
ip dhcp pool bg3
 address range 10.30.0.100 10.30.0.199
bridge 3 protocol ieee
vlan 10
vlan 20
interface p1
 switchport mode access
 switchport access vlan 10
interface p2
 switchport mode access
 switchport access vlan 10
interface p3
 switchport mode access
 switchport access vlan 10
interface p4
 switchport mode access
 switchport access vlan 10
interface p5
 switchport mode access
 switchport access vlan 10
interface p6
 switchport mode access
 switchport access vlan 20
interface p7
 switchport mode trunk
 switchport trunk allowed vlan 10,20
interface p8
 bridge-group 3
interface p9
 bridge-group 3
interface vlan10
 ip address 10.10.0.1 255.255.255.0
 ipv6 address 2001:db8:10::1/64
 ipv6 nd prefix 2001:db8:10::/64
interface bg3
 ip address 10.30.0.1 255.255.255.0
X
start() {
	bgprouter -config /tmp/r.conf >>/tmp/router.log 2>&1 &
	pid=$!
	i=0
	until cli "show version" >/dev/null 2>&1 || [ $i -gt 30 ]; do sleep 1; i=$((i + 1)); done
}
start
trap 'kill $pid $udhcpd $listener 2>/dev/null; [ "$failed" = 0 ] || { echo "--- router log"; grep -E "WARN|ERROR" /tmp/router.log | tail -40; }' EXIT
ip netns exec h1 "$ATTACK" listen eth0 100000 >/tmp/seen 2>/tmp/listen.err &
listener=$!

echo "== a running network without any guard =="
wait_for 40 "h1 gets a lease from the router" lease h1 eth0
wait_for 20 "the static host reaches the router" ping4 h2 10.10.0.1
atk arp "$(mac 03)" free-arp "$(mac 03)" 10.10.0.1 10.10.0.100
check "ARP spoofing works without a guard" seen free-arp
ip netns exec h1 ping -6 -c1 -W1 ff02::1%eth0 >/dev/null 2>&1
wait_for 20 "h1 has an address from the router's advertisement" sh -c "ip -n h1 -6 addr show dev eth0 | grep -q 2001:db8:10:"

echo "== monitoring mode: everything passes, and is reported =="
conf "first-hop-security monitor vlan 10" \
	"ip dhcp snooping" "ip dhcp snooping vlan 10" "ip arp inspection vlan 10" "ip arp inspection validate src-mac" \
	"vlan configuration 10" " ipv6 nd raguard" " ipv6 dhcp guard" " ipv6 nd inspection" \
	"interface p1" " ip verify source port-security" " ipv6 source-guard" \
	"interface p2" " ip verify source port-security" \
	"interface p3" " ip verify source port-security" " ipv6 source-guard" \
	"interface p4" " ip verify source port-security" "interface p5" " ip verify source port-security"
wait_for 15 "the lease from before is bound (from the DHCP server and the MAC table)" has "show ip dhcp snooping binding" "10\.10\.0\.1[0-9][0-9] .*p1"
fresh
check "the static host without a binding still works" ping4 h2 10.10.0.1
wait_for 5 "... and is listed" has "show first-hop-security violations" "p2 vlan 10 0200.0000.0002 10\.10\.0\.12 .*passed"
atk dhcp-offer "$(mac 03)" mon-offer "$(mac 01)" 10.10.0.66
check "a rogue DHCP offer passes" seen mon-offer
for h in plain hopopts dstopts chain atomic frag snap vlan0 vlan qinq; do
	atk ra "$(mac 03)" "mon-ra-$h" "$h"
	check "a rogue RA passes: $h" seen "mon-ra-$h"
done
wait_for 5 "the rogue RA is counted" has "show first-hop-security statistics" "p3 vlan 10 [0-9]+ router advertisement"

echo "== enforcing =="
ip -n h1 -6 addr flush dev eth0 scope global 2>/dev/null
conf "ip source binding 0200.0000.0002 vlan 10 10.10.0.12 interface p2" "no first-hop-security monitor vlan 10"
check "the mode shows" has "show first-hop-security" "p3 vlan 10 enforce"
fresh
check "h1 with its lease works" ping4 h1 10.10.0.1
check "the static host with a static binding works" ping4 h2 10.10.0.1
check "hosts reach each other" ping4 h1 10.10.0.12
check_not "h3 has no address yet and cannot take one" sh -c "ip -n h3 addr add 10.10.0.50/24 dev eth0; ip netns exec h3 ping -c2 -i0.2 -W1 10.10.0.1; r=\$?; ip -n h3 addr flush dev eth0 scope global; exit \$r"
check "h3 gets a lease" lease h3 eth0
check "... and works at once" ping4 h3 10.10.0.1
h1a=$(addr h1); h3a=$(addr h3)
echo "  ---- h1 $h1a  h3 $h3a"

echo "== attacks from h3 =="
atk dhcp-offer "$(mac 03)" offer "$(mac 01)" 10.10.0.66
check "rogue DHCP offer" unseen offer
ip netns exec h3 "$ATTACK" dhcpd eth0 8 10.10.0.66 &
ip -n h1 addr flush dev eth0 scope global
check "with a rogue DHCP server running, h1 gets a lease" lease h1 eth0
check "... the router's" test "$(addr h1)" = "$h1a"
wait $!
atk arp "$(mac 03)" arp-gw "$(mac 03)" 10.10.0.1 "$h1a"
check "ARP spoofing: h3 claims the router's address" unseen arp-gw
atk arp "$(mac 03)" arp-h2 "$(mac 03)" 10.10.0.12 "$h1a"
check "ARP spoofing: h3 claims a host's address" unseen arp-h2
atk arp "$(mac 03)" arp-mac "$(mac 02)" 10.10.0.12 "$h1a"
check "ARP with another host's MAC inside" unseen arp-mac
atk arp "$(mac 03)" arp-own "$(mac 03)" "$h3a" "$h1a"
check "its own ARP passes" seen arp-own
atk ip "$(mac 03)" ip-h2 10.10.0.12 "$h1a"
check "packets from h2's address" unseen ip-h2
atk ip "$(mac 02)" ip-mac 10.10.0.12 "$h1a"
check "... with h2's MAC address too" unseen ip-mac
atk ip "$(mac 03)" ip-own "$h3a" "$h1a"
check "its own packets pass" seen ip-own
atk dhcp-release "$(mac 01)" rel "$(mac 01)" "$h1a"
sleep 1
check "a forged release does not end h1's lease" has "show ip dhcp binding" "${h1a} "
check "... nor its binding" has "show ip dhcp snooping binding" "$h1a .*p1"
for h in plain hopopts dstopts chain atomic frag snap vlan0 vlan qinq; do
	atk ra "$(mac 03)" "ra-$h" "$h"
	check "rogue RA: $h" unseen "ra-$h"
done
check "no address from a rogue RA" sh -c "! ip -n h1 -6 addr show dev eth0 | grep -q 2001:db8:bad:"
atk dhcp6-advertise "$(mac 03)" d6
check "rogue DHCPv6 server" unseen d6
wait_for 30 "violations are listed by host" has "show first-hop-security violations" "p3 vlan 10 0200.0000.0003 .*dropped"
check "... and logged" grep -q "lan guard: frame dropped.*interface=p3" /tmp/router.log

echo "== IPv6 =="
ip -n h1 link set eth0 down; ip -n h1 link set eth0 up # a router solicitation
lease h1 eth0 >/dev/null 2>&1
wait_for 30 "h1 gets its address from the router's RA" sh -c "ip -n h1 -6 addr show dev eth0 scope global | grep 2001:db8:10: | grep -vq tentative"
wait_for 10 "h1 reaches the router over IPv6" ping6 h1 2001:db8:10::1
h1six=$(ip -n h1 -6 -o addr show dev eth0 scope global | awk '{sub("/.*","",$4); print $4; exit}')
check "its address is bound to its port" has "show ipv6 neighbors binding" "0200.0000.0001 $h1six .*p1"
atk na "$(mac 03)" na-h1 "$h1six"
check "h3 claims h1's IPv6 address" unseen na-h1
atk na "$(mac 03)" na-gw 2001:db8:10::1
check "h3 claims the router's IPv6 address" unseen na-gw
atk ip6 "$(mac 03)" six-h1 "$h1six" ff02::1
check "h3 sends from h1's IPv6 address" unseen six-h1
ip -n h3 link set eth0 down; ip -n h3 link set eth0 up
lease h3 eth0 >/dev/null 2>&1
wait_for 20 "h3's own IPv6 works" ping6 h3 2001:db8:10::1

echo "== DHCP flood =="
conf "interface p3" " ip dhcp snooping limit rate 10"
before=$(cli "show ip dhcp binding" | grep -c 10.10.0.)
ip netns exec h3 "$ATTACK" flood eth0 2000
n=$(grep -cx flood /tmp/seen)
echo "  ---- $n of 2000 passed"
check "at most 10 messages a second pass" test "$n" -le 30
check "h1 renews during and after it" lease h1 eth0 -r "$h1a"
check "the pool is not used up" has "show ip dhcp pool" "vlan10"
after=$(cli "show ip dhcp binding" | grep -c 10.10.0.)
check "the lease table did not grow by more than those ($before -> $after)" test $((after - before)) -le 30
sleep 1
check "h3 still gets its lease" lease h3 eth0
wait_for 5 "the drops are counted" has "show ip dhcp snooping statistics" "p3 vlan 10 [0-9]+ DHCP rate limit"

echo "== renewal =="
ip netns exec h1 udhcpc -i eth0 -f -t 5 -T 1 -s /tmp/dhcp.sh >/tmp/udhcpc.h1 2>&1 &
client=$!
sleep 3
left() { cli "show ip dhcp snooping binding" | awk -v a="$h1a" '$2==a {print $3}'; }
sleep 8
# renew now: a unicast exchange, which only the router and h1 see. udhcpc misses the answer
# now and then and broadcasts a second later: that round does not count
renewed=
for i in 1 2 3; do
	a=$(left); n=$(grep -c 'broadcasting renew' /tmp/udhcpc.h1)
	kill -USR1 $client
	sleep 3
	b=$(left)
	echo "  ---- lease of the binding: $a s, after the renewal $b s"
	[ "${b:-0}" -gt "${a:-999}" ] && [ "$(grep -c 'broadcasting renew' /tmp/udhcpc.h1)" = "$n" ] && { renewed=1; break; }
	sleep 5
done
check "a unicast renewal renews the binding" test -n "$renewed"
[ -n "$renewed" ] || { cat /tmp/udhcpc.h1; cli "show logging" | tail -15; }
kill $client; wait $client 2>/dev/null
ip -n h1 addr replace "$h1a/24" dev eth0

echo "== moving to another port =="
check "h4 gets a lease on p4" lease h4 eth0
h4a=$(addr h4)
check "h4 works on p4" ping4 h4 10.10.0.1
ip -n h4 link set eth0 down
ip -n h4 link set eth1 up
ip -n h4 addr replace "$h4a/24" dev eth1
check_not "on p5 its address is not bound" ping4 h4 10.10.0.1
check "a DHCP exchange there" lease h4 eth1
check "... gives the same address" test "$(addr h4 eth1)" = "$h4a"
fresh
check "h4 works on p5" ping4 h4 10.10.0.1
check "the binding moved" has "show ip source binding" "$h4a .*p5"

echo "== an external DHCP server behind a trusted port, a client behind a trunk =="
check "the server runs" kill -0 $udhcpd
conf "ip dhcp snooping vlan 20"
check_not "untrusted, the server is not heard" lease h5 eth0.20
conf "interface p6" " ip dhcp snooping trust"
check "trusted, the client gets a lease" lease h5 eth0.20
wait_for 3 "... bound to the trunk in VLAN 20" has "show ip dhcp snooping binding" "10\.20\.0\.1[0-9]+ .*vlan 20 p7"

echo "== a bridge group =="
conf "ip dhcp snooping bridge 3" "ip arp inspection bridge 3" "interface p8" " ip verify source" "interface p9" " ip verify source"
wait_for 30 "h6 gets a lease" lease h6 eth0
check "h6 works" ping4 h6 10.30.0.1
ip netns exec h6 "$ATTACK" listen eth0 100000 >/tmp/seen6 2>/dev/null &
l6=$!
sleep 1
ip netns exec h7 "$ATTACK" send eth0 dhcp-offer "$(mac 07)" bg-offer "$(mac 06)" 10.30.0.66
ip netns exec h7 "$ATTACK" send eth0 arp "$(mac 07)" bg-arp "$(mac 07)" 10.30.0.1 10.30.0.100
sleep 1
check_not "rogue DHCP offer and ARP in the bridge group" grep -q bg- /tmp/seen6
kill $l6

echo "== restart of the router =="
cli "write memory" >/dev/null 2>&1
kill -KILL $pid; wait $pid 2>/dev/null
ip -n h1 neigh flush all
check "after a crash, bound hosts still reach each other" ping4 h1 10.10.0.12
atk arp "$(mac 03)" crash-arp "$(mac 03)" 10.10.0.12 "$h1a"
check "... and attacks are still refused" unseen crash-arp
start
wait_for 20 "the bindings are back" has "show ip dhcp snooping binding" "$h1a .*p1"
fresh
wait_for 20 "h1 works without a new lease" ping4 h1 10.10.0.1
check "so does h4 on its new port" ping4 h4 10.10.0.1
atk arp "$(mac 03)" crash2-arp "$(mac 03)" 10.10.0.12 "$h1a"
check "attacks are refused" unseen crash2-arp
kill -TERM $pid; wait $pid 2>/dev/null
start
fresh
wait_for 20 "h1 works after an orderly restart, too" ping4 h1 10.10.0.1
atk arp "$(mac 03)" term-arp "$(mac 03)" 10.10.0.12 "$h1a"
check "attacks are refused" unseen term-arp

echo "== an interface that is recreated =="
ip link del p2
plug h2 p2 eth0 "$(mac 02)"
ip -n h2 addr add 10.10.0.12/24 dev eth0
wait_for 10 "the port is back in the bridge" sh -c "ip link show p2 | grep -q 'master sw0'"
wait_for 10 "the program is on the new device" sh -c "tc filter show dev p2 ingress | grep -q bgprouter_guard"
wait_for 30 "the static host works on the new device" ping4 h2 10.10.0.1
atk arp "$(mac 03)" new-arp "$(mac 03)" 10.10.0.12 "$h1a"
check "... and stays protected" unseen new-arp

echo "== taking it away =="
filters() { for p in p1 p2 p3 p4 p5 p6 p7 p8 p9; do tc filter show dev $p ingress 2>/dev/null; done | grep bgprouter_guard; }
check "the program is on the ports" filters
conf "no ip dhcp snooping" "no ip dhcp snooping vlan 10,20" "no ip dhcp snooping bridge 3" "no ip arp inspection vlan 10" "no ip arp inspection bridge 3" \
	"no ip arp inspection validate src-mac" "no vlan configuration 10" "no ip source binding 0200.0000.0002 vlan 10 10.10.0.12 interface p2" \
	"interface p1" " no ip verify source port-security" " no ipv6 source-guard" "interface p2" " no ip verify source port-security" \
	"interface p3" " no ip verify source port-security" " no ipv6 source-guard" " no ip dhcp snooping limit rate 10" \
	"interface p4" " no ip verify source port-security" "interface p5" " no ip verify source port-security" "interface p6" " no ip dhcp snooping trust" \
	"interface p8" " no ip verify source" "interface p9" " no ip verify source"
sleep 1
check_not "no program is left" filters
check "nothing is left in the configuration" hasnt "show running-config" "snooping|inspection|verify source|raguard|source-guard"
atk arp "$(mac 03)" off-arp "$(mac 03)" 10.10.0.12 "$h1a"
check "spoofing works again: nothing is enforced" seen off-arp

echo
echo "passed: $pass  failed: $failed"
[ "$failed" = 0 ]

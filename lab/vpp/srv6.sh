#!/bin/bash
# SRv6 with "dataplane vpp": runs inside the bgplab-vpp image (bash lab/vpp/verify.sh srv6).
# VPP has no SID that serves a VRF as the kernel's End.DT46 does, so the ports of the SR
# domain and those of VRFs with a locator are forwarded by the kernel, and every other port
# by VPP. r1 is bgprouter on VPP, r2 bgprouter on the kernel dataplane:
#
#   a1 -- veth2 (vpp2, VRF red) r1 (vpp1) veth1 -- eth0 r2 eth1 (VRF red) -- a2
#   x  -- veth3 (vpp3, forwarded by VPP, outside the domain) r1
#
#   Locators: fc00:0:N::/48 of the shortest path, fc00:80:N::/48 of flexible algorithm 128
# Prints PASS/FAIL, or SKIP without SRv6 in the kernel.
check() { n=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "  PASS  $n"; else echo "  FAIL  $n"; failed=1; tail -8 /tmp/check.out | sed 's/^/    /'; fi; }
refute() { n=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "  FAIL  $n"; failed=1; tail -8 /tmp/check.out | sed 's/^/    /'; else echo "  PASS  $n"; fi; }
wait_for() { s=$1 n=$2; shift 2; e=$((SECONDS + s)); while [ $SECONDS -lt $e ]; do "$@" >/dev/null 2>&1 && break; sleep 1; done; check "$n" "$@"; }
V="vppctl -s /run/bgprouter/vpp/cli.sock"
nsx() { local n=$1; shift; ip netns exec "$n" "$@"; }
cli() { bgprouter cli -c "$1" 2>&1; }
r2() { nsx r2 bgprouter cli -a /run/r2.sock -c "$*" 2>&1; }
cfg() { local a=(-c "configure terminal") l; for l in "$@"; do a+=(-c "$l"); done; bgprouter cli "${a[@]}" -c end 2>&1; }
mode() { cli "show dataplane" | grep "^$1 "; }
export V; export -f nsx cli r2 mode
[ -e /dev/vhost-net ] || mknod /dev/vhost-net c 10 238
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
link() { # NS_A IF_A NS_B IF_B ("-": the container's own namespace)
  ip link add tmpa type veth peer name tmpb
  for x in "tmpa $1 $2" "tmpb $3 $4"; do
    set -- $x
    if [ "$2" = - ]; then ip link set $1 name $3; ip link set $3 up; ethtool -K $3 tx off >/dev/null
    else ip link set $1 netns $2 name $3; nsx $2 ip link set $3 up; nsx $2 ethtool -K $3 tx off >/dev/null; fi
  done
}
for n in r2 a1 a2 x; do
  ip netns add $n; nsx $n ip link set lo up
  nsx $n sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.conf.default.accept_dad=0 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done
nsx r2 sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
if ! nsx x ip -6 route add 2001:db8:dead::/64 encap seg6local action End dev lo 2>/tmp/seg6; then echo "SKIP: this kernel has no SRv6 ($(head -1 /tmp/seg6))"; exit 0; fi
nsx x ip -6 route del 2001:db8:dead::/64
link - veth1 r2 eth0; link - veth2 a1 eth0; link r2 eth1 a2 eth0; link - veth3 x eth0
host() { nsx $1 ip addr add $2/24 dev eth0; nsx $1 ip route add default via $3; nsx $1 ip addr add $4/64 dev eth0 nodad; nsx $1 ip -6 route add default via $5; }
host a1 10.1.0.2 10.1.0.1 fd01::2 fd01::1; host a2 10.2.0.2 10.2.0.1 fd02::2 fd02::1; host x 192.0.2.2 192.0.2.1 2001:db8:9::2 2001:db8:9::1

conf() { # N CORE_PORT CUSTOMER_PORT
  cat <<X
hostname r$1
router-id 10.255.0.$1
vrf definition red
 rd 65000:1$1
 route-target export 65000:100
 route-target import 65000:100
interface Loopback0
 ip address 10.255.0.$1 255.255.255.255
 ipv6 address 2001:db8:ffff::$1/128
 ip router isis
interface $2
 ip address 10.0.12.$1 255.255.255.0
 ipv6 address 2001:db8:12::$1/64
 ip router isis
 isis network point-to-point
 isis hello-interval 1
 segment-routing srv6
interface $3
 vrf forwarding red
 ip address 10.$1.0.1 255.255.255.0
 ipv6 address fd0$1::1/64
segment-routing srv6
 encapsulation source-address 2001:db8:ffff::$1
 locators
  locator MAIN
   prefix fc00:0:$1::/48 block-len 32 node-len 16
  locator FAST
   algorithm 128
   prefix fc00:80:$1::/48 block-len 32 node-len 16
router isis
 net 49.0001.0000.0000.000$1.00
 is-type level-2-only
 flex-algo 128
  advertise-definition
 segment-routing srv6 locator MAIN
 segment-routing srv6 locator FAST
router bgp 65000
 neighbor 2001:db8:ffff::$((3 - $1)) remote-as 65000
 neighbor 2001:db8:ffff::$((3 - $1)) update-source Loopback0
X
  for f in vpnv4 vpnv6; do printf ' address-family %s\n  neighbor 2001:db8:ffff::%s activate\n  neighbor 2001:db8:ffff::%s encapsulation-type srv6\n' $f $((3 - $1)) $((3 - $1)); done
  for f in ipv4 ipv6; do printf ' address-family %s vrf red\n  redistribute connected\n  segment-routing srv6 locator MAIN\n' $f; done
}
mkdir -p /etc/r1 /etc/r2
{ echo "dataplane vpp"; for i in 1 2 3; do echo " port vpp$i af-packet veth$i"; done; echo "!"; conf 1 vpp1 vpp2
  printf 'interface vpp3\n ip address 192.0.2.1 255.255.255.0\n ipv6 address 2001:db8:9::1/64\n'; } >/etc/r1/r.cfg
{ echo "api socket /run/r2.sock"; conf 2 eth0 eth1; } >/etc/r2/r.cfg
nsx r2 bgprouter -config /etc/r2/r.cfg >/tmp/r2.log 2>&1 &
bgprouter -config /etc/r1/r.cfg >/tmp/router.log 2>&1 &

wait_for 60 "r1 runs with VPP" bash -c '$V show version'
wait_for 30 "the port of the SR domain is the kernel's, with the reason" bash -c 'mode vpp1 | grep "kernel (SRv6 domain"'
check "so is the port of the VRF with a locator" bash -c 'mode vpp2 | grep "kernel (VRF red uses SRv6"'
check "the other port is VPP's" bash -c 'mode vpp3 | grep " VPP" | grep -v kernel'
wait_for 60 "IS-IS: r1 has a route to r2's locator" bash -c 'cli "show ipv6 route" | grep -E "^i.*fc00:0:2::/48"'
wait_for 60 "and to its locator in algorithm 128" bash -c 'cli "show ipv6 route" | grep -E "^i.*fc00:80:2::/48"'
wait_for 30 "r2 has both of r1's" bash -c 'r2 show ipv6 route >/tmp/r; grep -E "^i.*fc00:0:1::/48" /tmp/r && grep -E "^i.*fc00:80:1::/48" /tmp/r'
wait_for 60 "a1 reaches a2 over SIDs, IPv4" nsx a1 ping -c2 -i0.2 -W1 10.2.0.2
wait_for 30 "and IPv6" nsx a1 ping -c2 -i0.2 -W1 fd02::2
check "a2 reaches a1" nsx a2 ping -c2 -i0.2 -W1 10.1.0.2
nsx r2 timeout 6 tcpdump -lnvi eth0 -c2 'ip6 and dst net fc00:0:2::/48' >/tmp/wire 2>/dev/null & t=$!; sleep 1
nsx a1 ping -c3 -i0.3 -W1 10.2.0.2 >/dev/null; wait $t
check "in IPv6 from r1's source address" grep "2001:db8:ffff::1 > fc00:0:2:" /tmp/wire
lost() { nsx a1 ping -q -c 200 -i 0.02 -W 2 10.2.0.2 | tee /tmp/ping | grep " 0% packet loss"; }
check "200 pings, none lost" lost

sid() { "$@" | awk '$2=="End.DT46" && index($0,"vrf red") {print $1; exit}'; }
S1=$(sid cli "show segment-routing srv6 sid"); S2=$(sid r2 show segment-routing srv6 sid)
echo "  red SIDs: r1 $S1, r2 $S2"
# one packet with a source nobody has: seeing it proves how it came in
seen() { local h=$1 s=$2; shift 2; nsx $h timeout 4 tcpdump -lni eth0 -c1 "icmp and src $s" >/tmp/seen 2>/dev/null & local t=$!; sleep 1; "$@" >/dev/null 2>&1; wait $t; grep "$s" /tmp/seen; }
shoot() { local n=$1 d=$2; shift 2; nsx $n ip addr replace 10.66.6.6/32 dev lo; nsx $n ip route replace $d/32 "$@"; nsx $n ping -c2 -i0.3 -W1 -I 10.66.6.6 $d; nsx $n ip route del $d/32; }
check "control: a packet from the core to r1's red SID reaches a1" seen a1 10.66.6.6 shoot r2 10.1.0.2 encap seg6 mode encap segs $S1 via inet6 2001:db8:12::1 dev eth0
check "x reaches r1 through VPP" nsx x ping -c2 -i0.2 -W1 2001:db8:9::1
# VPP forwards what x sends, so the border in nftables is not all that stands in the way
refute "x, at VPP's own port, does not get into red by r1's SID" seen a1 10.66.6.6 shoot x 10.1.0.2 encap seg6 mode encap segs $S1 via inet6 2001:db8:9::1 dev eth0
refute "nor across r1 by r2's SID" seen a2 10.66.6.6 shoot x 10.2.0.2 encap seg6 mode encap segs $S2 via inet6 2001:db8:9::1 dev eth0
nsx r2 timeout 5 tcpdump -lni eth0 'ip6 and src 2001:db8:9::2 and (dst net fc00:0:2::/48 or dst net fc00:80:2::/48)' >/tmp/leak 2>/dev/null & t=$!; sleep 1
for i in 1 2 3; do nsx x ping -c1 -W1 $S2; nsx x ping -c1 -W1 fc00:80:2:1::; done >/dev/null 2>&1; wait $t
refute "no packet of x to a locator leaves r1 at all" grep -q "2001:db8:9::2" /tmp/leak
check "r1 to r2 goes on" nsx a1 ping -c2 -i0.2 -W1 10.2.0.2

cfg "no segment-routing srv6" >/dev/null
wait_for 30 "without SRv6 VPP forwards the core port" bash -c 'mode vpp1 | grep " VPP" | grep -v kernel'
check "and nothing of it is left in the kernel" bash -c '! ip link show srv6 && ! ip -6 rule | grep 1000320 && ! nft list tables | grep bgprouter_srv6'
check "no errors in the log" bash -c '! grep -E "level=ERROR|panic" /tmp/router.log /tmp/r2.log'
if [ -n "$failed" ]; then
  { cli "show dataplane"; cli "show segment-routing srv6 manager"; cli "show segment-routing srv6 sid"; cli "show isis segment-routing srv6 locators"; cli "show isis flex-algo"
    cli "show ipv6 route"; cli "show ip route vrf red"; $V show ip6 fib fc00:0:2::/48; r2 show bgp summary; nft list table inet bgprouter_srv6; tail -30 /tmp/router.log; } 2>&1 | cut -c1-220 | sed 's/^/    | /'
fi

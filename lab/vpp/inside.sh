#!/bin/sh
# Runs inside the bgplab-vpp container (verify.sh): bgprouter with "dataplane vpp",
# programming VPP itself over the binary API (no linux-nl, no lcp-sync), between a
# host (namespace host1) and an FRR OSPF and OSPFv3 neighbour (namespace peer), with
# two more ports in VRF red (hosts host3, host4), dual stack. All ports are AF_PACKET.
# Parity with the kernel dataplane: host5 sits behind k5, a kernel interface VPP
# does not own (VPP hands its traffic to the kernel), host6 behind VLAN 100 of
# vpp5, a port in kernel mode; static nexthop-vrf routes leak between the main
# table and VRF red; BFD (UDP) with FRR. A GRE tunnel (with OSPF across it) and
# a WireGuard tunnel to kernel tunnels in the peer's namespace, both carried by
# VPP. EVPN in VPP over IPv6 against a bgprouter with the kernel dataplane (pe2), and
# over IPv4 against FRR with kernel VXLAN (namespace vtep, behind vpp6):
# L2 VNI 10100 between host7 (access port vpp7) and host8, and VRF red's L3VNI
# 5000 (type-5) between host3/host4 and host9. BGP unnumbered with FRR (namespace
# unnum, behind vpp8): IPv4 and IPv6 over a link without addresses. BIRD in host1's
# namespace speaks OSPFv3 for IPv4 and IPv6 (RFC 5838). OSPF and OSPFv3 sham links in VRF
# red to a second bgprouter (namespace pe2, behind vpp11). Prints PASS/FAIL.
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; else echo "  FAIL  $n"; $DIAG; fi; }
wait_for() { s=$1 n=$2; shift 2; i=0; while [ $i -lt "$s" ]; do "$@" >/dev/null 2>&1 && break; sleep 1; i=$((i+1)); done; check "$n" "$@"; }
no() { ! "$@"; }
V="vppctl -s /run/bgprouter/vpp/cli.sock"
vpp() { $V "$@"; }
cli() { bgprouter cli -c "$1" 2>&1; }
# DIAG=diag: a failed check prints the state of the forwarding path as it is at
# that moment (at most three times a run): who the hosts think the gateway is, VPP's
# ports, routes, neighbours and errors, both ends' routes and OSPF databases, and
# both ends of the GRE tunnel.
DIAG=
diags=0
diag() {
  diags=$((diags+1)); [ $diags -le 3 ] || return 0
  {
    echo "at $(date +%T), load $(cut -d' ' -f1-3 /proc/loadavg)"
    for x in host1 host3 host4 peer; do ip netns exec $x ip neigh show | sed "s/^/$x neigh: /"; done
    for x in 1 2 3 4; do echo "veth$x (kernel) $(cat /sys/class/net/veth$x/address), VPP $(portmac $x)"; done
    vpp show ip neighbors; vpp show ip6 neighbors
    vpp show ip fib 10.99.0.1/32; vpp show ip fib table 1001 10.97.0.0/24; vpp show ip6 fib 2001:db8:99::1/128
    vpp show errors
    vpp show gre tunnel; vpp show interface gre0; vpp show ip fib 10.202.0.1/32
    ip netns exec peer sh -c 'ip -s link show gre1; ip rule; ip route show table 100; ip route get 10.91.1.10 from 10.202.0.1'
    ip -br addr show; ip route get 10.99.0.1; ip -6 route get 2001:db8:99::1
    ip netns exec peer ip route show 10.91.1.0/24; ip netns exec peer ip -6 route show 2001:db8:91:1::/64
    cli "show ip ospf neighbor"; cli "show ipv6 ospf neighbor"; cli "show ipv6 ospf database"
    vtysh --vty_socket /run/peer -c "show ipv6 ospf6 neighbor" -c "show ipv6 ospf6 database"
    cli "show dataplane vpp fib"; tail -n 25 /tmp/router.log
  } 2>&1 | sed 's/^/    | /'
}
# the MAC address of port vppN in VPP
portmac() { vpp show hardware-interfaces "host-veth$1" | sed -n 's/^ *Ethernet address \([0-9a-f:]*\).*/\1/p'; }

# linux-cp opens /dev/vhost-net for its taps; the module is loaded in the lab
# kernel but a container has no node for it
[ -e /dev/vhost-net ] || mknod /dev/vhost-net c 10 238
# Docker turns IPv6 off in a container without an IPv6 network
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
# the kernel forwards what VPP hands it (kernel interfaces, kernel-mode ports)
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

# veth pairs: vethN is the kernel device VPP reads, eth0 the far end
mk() { # mk NS N ADDR GW ADDR6 GW6
  ip netns add $1
  ip netns exec $1 sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
  ip link add veth$2 type veth peer name eth0 netns $1
  ip netns exec $1 ip link set lo up
  ip netns exec $1 ip addr add $3 dev eth0
  ip netns exec $1 ip -6 addr add $5 dev eth0 nodad
  ip netns exec $1 ip link set eth0 up
  [ -n "$4" ] && ip netns exec $1 ip route add default via $4
  [ -n "$6" ] && ip netns exec $1 ip -6 route add default via $6
  # AF_PACKET hands VPP frames whose checksum the veth would have filled in
  ip netns exec $1 ethtool -K eth0 tx off >/dev/null
  ethtool -K veth$2 tx off >/dev/null
}
mk host1 1 10.91.1.10/24 10.91.1.1 2001:db8:91:1::10/64 2001:db8:91:1::1
mk peer 2 10.91.2.10/24 "" 2001:db8:91:2::10/64
mk host3 3 10.93.0.10/24 10.93.0.1 2001:db8:93::10/64 2001:db8:93::1
mk host4 4 10.94.0.10/24 10.94.0.1 2001:db8:94::10/64 2001:db8:94::1
ip netns exec peer ip addr add 10.99.0.1/32 dev lo
ip netns exec peer ip -6 addr add 2001:db8:99::1/128 dev lo
ip netns exec host4 ip addr add 10.97.0.1/32 dev lo
ip netns exec host4 ip addr add 10.94.0.11/24 dev eth0
# tunnels to the peer: what its tunnel loopbacks (10.202.0.1 behind GRE,
# 10.201.0.1 behind WireGuard) answer goes back through the tunnel, so that VPP
# decapsulates on the way back too. Policy routing, not routes: FRR would
# announce those.
ip netns exec peer sh -c 'ip tunnel add gre1 mode gre local 10.91.2.10 remote 10.91.2.1 key 42 && ip addr add 10.110.0.2/30 dev gre1 && ip link set gre1 up && ip addr add 10.202.0.1/32 dev lo && ip route add 10.91.1.0/24 via 10.110.0.1 dev gre1 table 100 && ip rule add from 10.202.0.1 lookup 100'
mkdir -p /tmp/keys && chmod 700 /tmp/keys
wg genkey >/tmp/peer.key; rkey=$(wg genkey)
printf 'bgprouter-key v1\nkind: wireguard\ndata: %s\n' "$rkey" >/tmp/keys/LAB; chmod 600 /tmp/keys/LAB
peerpub=$(wg pubkey </tmp/peer.key); rpub=$(echo "$rkey" | wg pubkey)
ip netns exec peer sh -c "ip link add wgp type wireguard && wg set wgp private-key /tmp/peer.key listen-port 51820 peer $rpub endpoint 10.91.2.1:51820 allowed-ips 10.100.0.1/32,10.91.1.0/24 && ip addr add 10.100.0.2/24 dev wgp && ip link set wgp up && ip addr add 10.201.0.1/32 dev lo && ip route add 10.91.1.0/24 dev wgp table 101 && ip rule add from 10.201.0.1 lookup 101"
ip netns exec host4 ip -6 addr add 2001:db8:97::1/128 dev lo
# host5: behind a kernel interface (no VPP port)
ip netns add host5
ip link add k5 type veth peer name eth0 netns host5
ip link set k5 up
ip netns exec host5 sh -c 'ip link set lo up; ip addr add 10.95.0.10/24 dev eth0; ip -6 addr add 2001:db8:95::10/64 dev eth0 nodad; ip link set eth0 up; ip route add default via 10.95.0.1; ip -6 route add default via 2001:db8:95::1'
# host6: VLAN 100 on vpp5, a port in kernel mode (its subinterface)
ip netns add host6
ip link add veth5 type veth peer name eth0 netns host6
ip netns exec host6 sh -c 'ip link set lo up; ip link set eth0 up; ip link add link eth0 name eth0.100 type vlan id 100; ip addr add 10.96.0.10/24 dev eth0.100; ip link set eth0.100 up; ip route add default via 10.96.0.1'
ip netns exec host6 ethtool -K eth0 tx off >/dev/null; ethtool -K veth5 tx off >/dev/null

# EVPN: a second VTEP (FRR with kernel VXLAN, as lab/frr-evpn) behind vpp6,
# host8 on its VNI 10100 and host9 in its VRF red (L3VNI 5000); host7 behind
# access port vpp7 on the router's side of VNI 10100
mk vtep 6 10.91.6.10/24 "" 2001:db8:91:6::10/64
mk prov 12 10.91.12.10/24 10.91.12.1 2001:db8:91:12::10/64 2001:db8:91:12::1
mk pe2 11 10.91.9.10/24 10.91.9.1 2001:db8:91:9::10/64
mk host7 7 10.150.0.7/24 "" 2001:db8:150::7/64
ip netns exec host7 ip link set eth0 address 02:aa:00:00:00:07
ip netns exec vtep sh -c '
  sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
  ip link add br10100 type bridge && ip link set br10100 addrgenmode none up
  ip link add vxlan10100 type vxlan id 10100 local 10.91.6.10 dstport 4789 nolearning
  ip link set vxlan10100 master br10100 addrgenmode none up
  ip link add red type vrf table 1001 && ip link set red up
  ip link add br5000 type bridge && ip link set br5000 master red addrgenmode none up
  ip link add vxlan5000 type vxlan id 5000 local 10.91.6.10 dstport 4789 nolearning
  ip link set vxlan5000 master br5000 addrgenmode none up'
for n in 8 9; do
  ip netns add host$n
  ip netns exec host$n sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
  ip link add h$n netns vtep type veth peer name eth0 netns host$n
  ip netns exec host$n sh -c "ip link set lo up; ip link set eth0 address 02:aa:00:00:00:0$n mtu 1450 up; ethtool -K eth0 tx off >/dev/null"
  ip netns exec vtep ethtool -K h$n tx off >/dev/null
done
ip netns exec host8 sh -c 'ip addr add 10.150.0.8/24 dev eth0; ip -6 addr add 2001:db8:150::8/64 dev eth0 nodad'
ip netns exec vtep sh -c 'ip link set h8 master br10100 up; ip link set h9 master red up; ip addr add 10.98.0.1/24 dev h9; ip -6 addr add 2001:db8:98::1/64 dev h9 nodad'
ip netns exec host9 sh -c 'ip addr add 10.98.0.10/24 dev eth0; ip -6 addr add 2001:db8:98::10/64 dev eth0 nodad; ip route add default via 10.98.0.1; ip -6 route add default via 2001:db8:98::1'
ip netns exec host7 ip link set eth0 mtu 1450
mkdir -p /run/vtep && chown frr:frr /run/vtep
printf 'hostname vtep\n' >/run/vtep/frr.conf && chown frr:frr /run/vtep/frr.conf
for dm in zebra bfdd bgpd; do
  ip netns exec vtep /usr/lib/frr/$dm -d -N vtep -i /run/vtep/$dm.pid --vty_socket /run/vtep -z /run/vtep/zserv.api -f /run/vtep/frr.conf 2>/dev/null
done
# configured live, as for the peer (FRR 8.4 drops some file settings)
# 198.18.7.0/24 is announced with a next hop that only the BGP route 203.0.113.0/24 covers
i=0; until vtysh --vty_socket /run/vtep -c "configure terminal" \
  -c "ip prefix-list REC permit 198.18.7.0/24" -c "ip prefix-list COV permit 203.0.113.0/24" \
  -c "route-map REC permit 10" -c "match ip address prefix-list REC" -c "set ip next-hop 203.0.113.1" -c "exit" \
  -c "route-map REC permit 20" -c "match ip address prefix-list COV" -c "exit" \
  -c "vrf red" -c "vni 5000" -c "exit-vrf" \
  -c "router bgp 65004" -c "bgp router-id 10.91.6.10" -c "no bgp ebgp-requires-policy" \
  -c "neighbor 10.91.6.1 remote-as 65001" -c "neighbor 10.91.6.1 timers 3 9" \
  -c "no bgp network import-check" \
  -c "address-family ipv4 unicast" -c "neighbor 10.91.6.1 activate" -c "neighbor 10.91.6.1 route-map REC out" \
  -c "network 203.0.113.0/24" -c "network 198.18.7.0/24" -c "exit-address-family" \
  -c "address-family l2vpn evpn" -c "neighbor 10.91.6.1 activate" -c "advertise-all-vni" \
  -c "vni 10100" -c "route-target import 65000:10100" -c "route-target export 65000:10100" -c "exit-vni" -c "exit-address-family" \
  -c "router bgp 65004 vrf red" -c "bgp router-id 10.91.6.10" -c "no bgp ebgp-requires-policy" \
  -c "address-family ipv4 unicast" -c "redistribute connected" -c "exit-address-family" \
  -c "address-family ipv6 unicast" -c "redistribute connected" -c "exit-address-family" \
  -c "address-family l2vpn evpn" -c "advertise ipv4 unicast" -c "advertise ipv6 unicast" \
  -c "route-target import 65000:5000" -c "route-target export 65000:5000" >/dev/null 2>&1 || [ $i -ge 20 ]; do sleep 0.5; i=$((i+1)); done
FV="vtysh --vty_socket /run/vtep"

# BGP unnumbered: FRR behind vpp8, no address on the link but the link-local ones
ip netns add unnum
ip netns exec unnum sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.conf.all.forwarding=1 net.ipv4.ip_forward=1
ip link add veth8 type veth peer name eth0 netns unnum
ip netns exec unnum sh -c 'ip link set lo up; ip link set eth0 up; ip addr add 10.99.8.1/32 dev lo; ip -6 addr add 2001:db8:99:8::1/128 dev lo; ethtool -K eth0 tx off >/dev/null'
ethtool -K veth8 tx off >/dev/null
mkdir -p /run/unnum && chown frr:frr /run/unnum
cat >/run/unnum/frr.conf <<CFG
hostname unnum
router bgp 65008
 bgp router-id 10.99.8.1
 no bgp ebgp-requires-policy
 neighbor eth0 interface remote-as external
 neighbor eth0 timers 3 9
 address-family ipv4 unicast
  network 10.99.8.1/32
 exit-address-family
 address-family ipv6 unicast
  neighbor eth0 activate
  network 2001:db8:99:8::1/128
 exit-address-family
CFG
chown frr:frr /run/unnum/frr.conf
for dm in zebra bgpd; do
  ip netns exec unnum /usr/lib/frr/$dm -d -N unnum -i /run/unnum/$dm.pid --vty_socket /run/unnum -z /run/unnum/zserv.api -f /run/unnum/frr.conf 2>/dev/null
done

# a VLAN with two switch ports: host10 behind vpp9, a DHCP client, and host11 behind
# vpp10, the attacker of the LAN guard's checks
for n in 10 11; do
  ip netns add host$n
  ip link add veth$((n-1)) type veth peer name eth0 netns host$n
  ip netns exec host$n sh -c "ip link set lo up; ip link set eth0 address 02:aa:00:00:00:$n up; ethtool -K eth0 tx off >/dev/null"
  ethtool -K veth$((n-1)) tx off >/dev/null
done

# the FRR neighbour: OSPF and OSPFv3, announcing its loopback and (for the churn
# test) kernel routes
mkdir -p /run/peer && chown frr:frr /run/peer
cat >/run/peer/frr.conf <<CFG
hostname peer
router ospf
 ospf router-id 10.255.0.2
 network 10.91.2.0/24 area 0
 redistribute connected
 redistribute kernel
!
router ospf6
 ospf6 router-id 10.255.0.2
 redistribute connected
 redistribute kernel
CFG
chown frr:frr /run/peer/frr.conf
ip netns exec peer /usr/lib/frr/zebra -d -N peer -i /run/peer/zebra.pid --vty_socket /run/peer -z /run/peer/zserv.api -f /run/peer/frr.conf 2>/dev/null
ip netns exec peer /usr/lib/frr/ospfd -d -N peer -i /run/peer/ospfd.pid --vty_socket /run/peer -z /run/peer/zserv.api -f /run/peer/frr.conf 2>/dev/null
ip netns exec peer /usr/lib/frr/ospf6d -d -N peer -i /run/peer/ospf6d.pid --vty_socket /run/peer -z /run/peer/zserv.api -f /run/peer/frr.conf 2>/dev/null
ip netns exec peer /usr/lib/frr/bfdd -d -N peer -i /run/peer/bfdd.pid --vty_socket /run/peer -z /run/peer/zserv.api 2>/dev/null
# FRR 8.4 (Ubuntu 24.04) ignores "ipv6 ospf6 area" read from the file: set it live
i=0; until vtysh --vty_socket /run/peer -c "configure terminal" -c "interface eth0" -c "ipv6 ospf6 area 0" -c "ip ospf bfd" \
  -c "interface gre1" -c "ip ospf network point-to-point" -c "ip ospf cost 1000" -c "router ospf" -c "network 10.110.0.0/30 area 0" >/dev/null 2>&1 || [ $i -ge 20 ]; do sleep 0.5; i=$((i+1)); done

# BIRD beside host1: OSPFv3 with an IPv4 (instance 64) and an IPv6 address family,
# announcing 10.98.9.1 and 2001:db8:98:9::1 (on a dummy: BIRD ignores lo)
ip netns exec host1 sh -c 'ip link add dum0 type dummy; ip link set dum0 up; ip addr add 10.98.9.1/32 dev dum0; ip -6 addr add 2001:db8:98:9::1/128 dev dum0 nodad'
# the peer's way there is in a table of its own: in the main one FRR would redistribute it
# into OSPFv2, which wins over OSPFv3 at equal distance
ip netns exec peer sh -c 'ip route add 10.98.9.1/32 via 10.91.2.1 table 98; ip rule add to 10.98.9.1 lookup 98'
cat >/tmp/bird.conf <<'BIRD'
log "/tmp/bird.log" all;
router id 10.98.9.1;
protocol device {}
protocol ospf v3 o4 { ipv4 { import all; export none; }; area 0 { interface "eth0" instance 64 { hello 2; dead 8; }; interface "dum0" instance 64 { stub; }; }; }
protocol ospf v3 o6 { ipv6 { import all; export none; }; area 0 { interface "eth0" { hello 2; dead 8; }; interface "dum0" { stub; }; }; }
BIRD
ip netns exec host1 bird -c /tmp/bird.conf -s /run/bird1.ctl -P /run/bird1.pid
# and FRR's isisd, with IPv6 in a topology of its own (isis_mt.go), announcing 10.96.9.1 and
# 2001:db8:96:9::1
ip netns exec host1 sh -c 'ip link add dum1 type dummy; ip link set dum1 up; ip addr add 10.96.9.1/32 dev dum1; ip -6 addr add 2001:db8:96:9::1/128 dev dum1 nodad'
mkdir -p /run/h1 && chown frr:frr /run/h1
cat >/run/h1/frr.conf <<CFG
hostname host1
interface eth0
 ip router isis 1
 ipv6 router isis 1
 isis network point-to-point
interface dum1
 ip router isis 1
 ipv6 router isis 1
 isis passive
router isis 1
 net 49.0001.0000.0000.0009.00
 is-type level-2-only
 topology ipv6-unicast
CFG
chown frr:frr /run/h1/frr.conf
for dm in zebra isisd; do
  ip netns exec host1 /usr/lib/frr/$dm -d -N h1 -i /run/h1/$dm.pid --vty_socket /run/h1 -z /run/h1/zserv.api -f /run/h1/frr.conf 2>/dev/null
done

# an OSPF neighbour in VRF red: FRR in host4's namespace, behind vpp4, announcing
# 10.97.5.1 to the router's OSPF instance in the VRF (igp_vrf.go)
ip netns exec host4 ip addr add 10.97.5.1/32 dev lo
mkdir -p /run/h4 && chown frr:frr /run/h4
printf 'hostname host4\nrouter ospf\n ospf router-id 10.94.0.10\n network 10.94.0.0/24 area 0\n network 10.97.5.1/32 area 0\n' >/run/h4/frr.conf && chown frr:frr /run/h4/frr.conf
for dm in zebra ospfd bfdd; do
  ip netns exec host4 /usr/lib/frr/$dm -d -N h4 -i /run/h4/$dm.pid --vty_socket /run/h4 -z /run/h4/zserv.api -f /run/h4/frr.conf 2>/dev/null
done
i=0; until vtysh --vty_socket /run/h4 -c "configure terminal" -c "interface eth0" -c "ip ospf network point-to-point" \
  -c "ip ospf hello-interval 2" -c "ip ospf dead-interval 8" -c "ip ospf bfd" \
  -c "bfd" -c "peer 10.94.0.1 multihop local-address 10.97.0.1" >/dev/null 2>&1 || [ $i -ge 20 ]; do sleep 0.5; i=$((i+1)); done

# TCP MD5 per VRF: a neighbour with one address, 192.0.2.2, in the default table (peer,
# behind vpp2) and in VRF red (host4, behind vpp4), each with its own key
echo "peer peer 65010 def-key
host4 h4 65011 red-key" | while read -r ns dir as key; do
  ip netns exec "$ns" ip addr add 192.0.2.2/24 dev eth0
  printf 'router bgp %s\n bgp router-id 10.99.9.%s\n no bgp ebgp-requires-policy\n neighbor 192.0.2.1 remote-as 65001\n neighbor 192.0.2.1 password %s\n neighbor 192.0.2.1 timers 3 9\n neighbor 192.0.2.1 timers connect 2\n' \
    "$as" "$((as - 65000))" "$key" >/run/$dir/bgpd.conf && chown frr:frr /run/$dir/bgpd.conf
  ip netns exec "$ns" /usr/lib/frr/bgpd -d -N "$dir" -i /run/$dir/bgpd.pid --vty_socket /run/$dir -z /run/$dir/zserv.api -f /run/$dir/bgpd.conf 2>/dev/null
done

cat >/tmp/r.cfg <<CFG
hostname vpplab
router-id 10.255.0.1
!
vrf definition red
 vni 5000
 route-target both 65000:5000
!
dataplane vpp
 port vpp1 af-packet veth1
 port vpp2 af-packet veth2
 port vpp3 af-packet veth3
 port vpp4 af-packet veth4
 port vpp5 af-packet veth5
 port vpp6 af-packet veth6
 port vpp7 af-packet veth7
 port vpp8 af-packet veth8
 port vpp9 af-packet veth9
 port vpp10 af-packet veth10
 port vpp11 af-packet veth11
 port vpp12 af-packet veth12
!
vlan 30
ip dhcp pool LAN30
 network 10.92.0.0 255.255.255.0
 address range 10.92.0.100 10.92.0.150
 default-router 10.92.0.1
ip dhcp snooping
ip dhcp snooping vlan 30
ip arp inspection vlan 30
interface vpp9
 switchport access vlan 30
 ip verify source port-security
interface vpp10
 switchport access vlan 30
 ip verify source port-security
interface vlan30
 ip address 10.92.0.1/24
!
interface vpp11
 ip address 10.91.9.1/24
!
interface vpp12
 ip address 10.91.12.1/24
 ipv6 address 2001:db8:91:12::1/64
!
interface vpp6
 ip address 10.91.6.1/24
 ipv6 address 2001:db8:91:6::1/64
!
interface br10100
 ip address 10.150.0.1/24
 ipv6 address 2001:db8:150::1/64
!
interface vpp1
 ip address 10.91.1.1/24
 ip address 10.91.11.1/24 secondary
 ipv6 address 2001:db8:91:1::1/64
 ip ospf 1 area 0
 ipv6 ospf 1 area 0
 ospfv3 1 ipv4 area 0
 ospfv3 hello-interval 2
 ospfv3 dead-interval 8
 ipv6 ospf hello-interval 2
 ipv6 ospf dead-interval 8
 ip router isis
 isis network point-to-point
!
interface vpp2
 ip address 10.91.2.1/24
 ip address 192.0.2.1/24 secondary
 ipv6 address 2001:db8:91:2::1/64
 ip ospf 1 area 0
 ip ospf bfd
 ipv6 ospf 1 area 0
!
interface vpp3
 vrf forwarding red
 ip address 10.93.0.1/24
 ipv6 address 2001:db8:93::1/64
!
interface vpp4
 vrf forwarding red
 ip address 10.94.0.1/24
 ip address 192.0.2.1/24 secondary
 ipv6 address 2001:db8:94::1/64
 ip ospf 2 area 0
 ip ospf network point-to-point
 ip ospf hello-interval 2
 ip ospf dead-interval 8
 ip ospf bfd
!
interface vpp5.100
 encapsulation dot1q 100
 ip address 10.96.0.1/24
!
interface k5
 ip address 10.95.0.1/24
 ipv6 address 2001:db8:95::1/64
!
interface Tunnel1
 tunnel source vpp2
 tunnel destination 10.91.2.10
 tunnel key 42
 ip address 10.110.0.1/30
 ip ospf 1 area 0
 ip ospf network point-to-point
 ip ospf cost 1000
!
interface wg0
 ip address 10.100.0.1/24
 wireguard private-key LAB
 wireguard listen-port 51820
 wireguard peer far
  public-key $peerpub
  allowed-ips 10.100.0.2/32
  allowed-ips 10.201.0.0/24
  endpoint 10.91.2.10 port 51820
  persistent-keepalive 5
!
bfd
 peer 10.97.0.1 multihop local-address 10.94.0.1 vrf red
!
router ospf 1
!
router ospf 2 vrf red
!
ipv6 router ospf 1
!
router ospfv3 1
 address-family ipv4 unicast
  redistribute static
 exit-address-family
!
router bgp 65001
 bgp router-id 10.255.0.1
 neighbor 10.91.6.10 remote-as 65004
 neighbor 10.91.6.10 timers 3 9
 neighbor vpp8 interface remote-as external
 neighbor vpp8 timers 3 9
 neighbor 192.0.2.2 remote-as 65010
 neighbor 192.0.2.2 password def-key
 neighbor 192.0.2.2 timers 3 9
 neighbor 192.0.2.2 transport connection-mode passive
 address-family ipv4 unicast
  neighbor 192.0.2.2 activate
  neighbor 10.91.6.10 activate
  neighbor vpp8 activate
  network 10.91.1.0 mask 255.255.255.0
 exit-address-family
 address-family ipv6 unicast
  neighbor vpp8 activate
  network 2001:db8:91:1::/64
 exit-address-family
 address-family l2vpn evpn
  neighbor 10.91.6.10 activate
 exit-address-family
 address-family ipv4 vrf red
  redistribute connected
  neighbor 192.0.2.2 remote-as 65011
  neighbor 192.0.2.2 password red-key
  neighbor 192.0.2.2 timers 3 9
  neighbor 192.0.2.2 transport connection-mode passive
  neighbor 192.0.2.2 activate
 exit-address-family
!
router isis
 net 49.0001.0000.0000.0001.00
 address-family ipv6
  multi-topology
 exit-address-family
!
l2vpn evpn
 vtep source 10.91.6.1
 vni 10100
  route-target both 65000:10100
  member interface vpp7
!
ip route vrf red 10.97.0.0 255.255.255.0 10.94.0.10
! resolved in the main table through a BGP route
ip route vrf red 198.18.8.0 255.255.255.0 203.0.113.1 nexthop-vrf default
ipv6 route vrf red 2001:db8:97::/64 2001:db8:94::10
! route leaking: host4's subnet (VRF red) into the main table, host1's into red
ip route 10.94.0.0 255.255.255.0 vpp4 nexthop-vrf red
ip route vrf red 10.91.1.0 255.255.255.0 vpp1 nexthop-vrf default
! through the VRF device: the kernel looks it up again in red
ip route 10.94.0.11 255.255.255.255 red nexthop-vrf red
ipv6 route 2001:db8:94::/64 vpp4 nexthop-vrf red
ipv6 route vrf red 2001:db8:91:1::/64 vpp1 nexthop-vrf default
! /32: the peer announces its tunnel loopbacks over OSPF too, around the tunnels
ip route 10.202.0.1 255.255.255.255 10.110.0.2
ip route 10.201.0.1 255.255.255.255 wg0
!
end
CFG
bgprouter -config /tmp/r.cfg >/tmp/router.log 2>&1 &
# VPP omits a counter that is still zero
txc() { vpp show interface "$1" | awk '/tx packets/ {n=$3; exit} END {print n+0}'; }
fib() { cli "show dataplane vpp fib" | sed -n "s/^ *$1: *\([0-9]*\).*/\1/p"; }

echo "== VPP, programmed by bgprouter =="
wait_for 60 "VPP runs and mirrors its ports" sh -c 'bgprouter cli -c "show dataplane" | grep -q "running, pid"'
check "linux-nl is not loaded" sh -c "! $V show plugins | grep -q linux_nl"
check "no lcp-sync in startup.conf" sh -c '! grep -q "lcp-sync\|linux-nl {" /run/bgprouter/vpp/startup.conf'
check "linux-cp pairs" sh -c "$V show lcp | grep -q 'host-veth2.*vpp2'"
wait_for 20 "port addresses set over the API" sh -c "$V show interface address | grep -q 10.91.1.1/24"
check "VRF port bound to table 1001 in VPP" sh -c "$V show interface address | grep -A2 host-veth3 | grep -q 'fib_idx\|1001\|10.93.0.1/24'; $V show ip fib table 1001 | grep -q 10.93.0.0/24"
check "API connected" sh -c 'bgprouter cli -c "show dataplane vpp fib" | grep -q "VPP API: connected"'
wait_for 20 "IPv6 port addresses set over the API" sh -c "$V show interface address | grep -q 2001:db8:91:1::1/64"
check "IPv6 VRF port in VPP table 1001" sh -c "$V show ip6 fib table 1001 | grep -q 2001:db8:93::/64"

echo "== Control plane through the mirrors =="
wait_for 90 "OSPF adjacency with FRR (punted to Linux)" sh -c 'bgprouter cli -c "show ip ospf neighbor" | grep -qi full'
wait_for 90 "OSPF route in the kernel" sh -c 'ip route show 10.99.0.1 | grep -q "via 10.91.2.10 dev vpp2"'
wait_for 30 "FRR learned the network of vpp1's secondary address over OSPF" sh -c 'ip netns exec peer ip route show 10.91.11.0/24 | grep -q "via 10.91.2.1"'
wait_for 60 "OSPF in VRF red: host4 Full (vrf instance, punted to Linux)" sh -c 'bgprouter cli -c "show ip ospf vrf red neighbor" | grep -qi "10.94.0.10 .*full"'
check "OSPF in VRF red: the default instance does not see host4" no sh -c 'bgprouter cli -c "show ip ospf neighbor" | grep -q 10.94.0.10'
# TTL security (ospf2_opts.go): FRR cannot send with TTL 255, nftables beside it can
h4ospf() { bgprouter cli -c "show ip ospf vrf red neighbor" | grep -qi "10.94.0.10 .*full"; }
ip netns exec host4 nft 'table ip gtsm { chain post { type filter hook postrouting priority 0; ip protocol 89 ip ttl set 255; }; }'
bgprouter cli -c "configure terminal" -c "interface vpp4" -c "ip ospf ttl-security" -c "end" >/dev/null 2>&1
sleep 12
check "OSPF TTL security: packets with TTL 255 from a VPP port are accepted" h4ospf
ip netns exec host4 nft delete table ip gtsm
wait_for 20 "OSPF TTL security: packets with TTL 1 are not" no h4ospf
bgprouter cli -c "configure terminal" -c "interface vpp4" -c "no ip ospf ttl-security" -c "end" >/dev/null 2>&1
wait_for 60 "OSPF TTL security off: host4 Full again" h4ospf
wait_for 30 "OSPF in VRF red: route in the VRF's kernel table" sh -c 'ip route show vrf red 10.97.5.1 | grep -q "via 10.94.0.10 dev vpp4"'
check "OSPF in VRF red: not in the main table" no sh -c 'ip route show 10.97.5.1 | grep -q via'
wait_for 30 "OSPF in VRF red: route in VPP table 1001" sh -c "$V show ip fib table 1001 10.97.5.1/32 | grep -q '10.94.0.10 host-veth4'"
check "OSPF in VRF red: host3 reaches 10.97.5.1 through VPP" ip netns exec host3 ping -c 3 -i 0.2 -W 2 10.97.5.1
wait_for 30 "bgprouter wrote the OSPF route to VPP" sh -c "$V show ip fib 10.99.0.1/32 | grep -q '10.91.2.10 host-veth2'"
bgprouter cli -c "configure terminal" -c "ip route 198.18.5.0 255.255.255.0 Null0" -c "router ospf 1" -c "redistribute static" -c "summary-address 198.18.0.0 255.255.0.0" -c "end" >/dev/null 2>&1
wait_for 30 "OSPF summary-address: FRR has the summary only" sh -c 'ip netns exec peer ip route show 198.18.0.0/16 | grep -q "via 10.91.2.1" && [ -z "$(ip netns exec peer ip route show 198.18.5.0/24)" ]'
wait_for 30 "OSPF summary-address: discard route in the kernel" sh -c 'ip route show type blackhole 198.18.0.0/16 | grep -q "proto ospf"'
wait_for 30 "OSPF summary-address: VPP drops what the summary covers" sh -c "$V show ip fib 198.18.77.1 | grep -q '^198.18.0.0/16' && $V show ip fib 198.18.77.1 | grep -q 'dpo-drop\|drop'"
bgprouter cli -c "configure terminal" -c "no ip route 198.18.5.0 255.255.255.0 Null0" -c "router ospf 1" -c "no summary-address 198.18.0.0 255.255.0.0" -c "no redistribute static" -c "end" >/dev/null 2>&1
wait_for 30 "OSPF summary-address removed: the discard route is gone from VPP" sh -c "! $V show ip fib 198.18.0.0/16 | grep -q '^198.18.0.0/16'"
wait_for 30 "VRF static route in VPP table 1001" sh -c "$V show ip fib table 1001 10.97.0.0/24 | grep -q '10.94.0.10 host-veth4'"
wait_for 90 "OSPFv3 adjacency with FRR (ff02::5 punted to Linux)" sh -c 'bgprouter cli -c "show ipv6 ospf neighbor" | grep -qi full'
wait_for 30 "OSPFv3 route in the kernel (link-local next hop)" sh -c 'ip -6 route show 2001:db8:99::1 | grep -q "via fe80::.* dev vpp2"'
wait_for 30 "bgprouter wrote the OSPFv3 route to VPP" sh -c "$V show ip6 fib 2001:db8:99::1/128 | grep -q 'fe80::.*host-veth2'"
wait_for 60 "OSPFv3 address families: BIRD Full for IPv4 and IPv6" sh -c 'bgprouter cli -c "show ospfv3 ipv4 neighbor" | grep -q "^10.98.9.1 .*FULL" && bgprouter cli -c "show ospfv3 ipv6 neighbor" | grep -q "^10.98.9.1 .*FULL"'
wait_for 30 "OSPFv3 IPv4 route in the kernel" sh -c 'ip route show 10.98.9.1 | grep -q "via 10.91.1.10 dev vpp1"'
wait_for 30 "OSPFv3 IPv4 route in VPP" sh -c "$V show ip fib 10.98.9.1/32 | grep -q '10.91.1.10 host-veth1'"
wait_for 30 "OSPFv3 IPv6 route from BIRD in VPP" sh -c "$V show ip6 fib 2001:db8:98:9::1/128 | grep -q 'fe80::.*host-veth1'"
wait_for 30 "BIRD has the router's IPv4 static route over OSPFv3" sh -c 'ip netns exec host1 birdc -s /run/bird1.ctl show route protocol o4 | grep -q 10.202.0.1/32'
bgprouter cli -c "configure terminal" -c "ip route 198.19.5.0 255.255.255.0 Null0" -c "ipv6 route 2001:db8:77:5::/64 Null0" -c "router ospfv3 1" -c "address-family ipv4 unicast" -c "summary-prefix 198.19.0.0 255.255.0.0" -c "exit-address-family" \
  -c "ipv6 router ospf 1" -c "redistribute static" -c "summary-prefix 2001:db8:77::/48" -c "end" | grep '%'
wait_for 30 "OSPFv3 summary-prefix, both families: BIRD has the summaries only" sh -c 'r=$(ip netns exec host1 birdc -s /run/bird1.ctl show route); echo "$r" | grep -q 198.19.0.0/16 && echo "$r" | grep -q 2001:db8:77::/48 && ! echo "$r" | grep -qE "198.19.5.0|2001:db8:77:5::"'
wait_for 30 "OSPFv3 summary-prefix: VPP drops what the summaries cover" sh -c "$V show ip fib 198.19.77.1 | grep -q '^198.19.0.0/16' && $V show ip fib 198.19.77.1 | grep -q drop && $V show ip6 fib 2001:db8:77:9::1 | grep -q '^2001:db8:77::/48' && $V show ip6 fib 2001:db8:77:9::1 | grep -q drop"
bgprouter cli -c "configure terminal" -c "no ip route 198.19.5.0 255.255.255.0 Null0" -c "no ipv6 route 2001:db8:77:5::/64 Null0" -c "router ospfv3 1" -c "address-family ipv4 unicast" -c "no summary-prefix 198.19.0.0 255.255.0.0" -c "exit-address-family" \
  -c "ipv6 router ospf 1" -c "no redistribute static" -c "no summary-prefix 2001:db8:77::/48" -c "end" | grep '%'
wait_for 30 "OSPFv3 summary-prefix removed: gone from VPP" sh -c "! $V show ip fib 198.19.0.0/16 | grep -q '^198.19.0.0/16' && ! $V show ip6 fib 2001:db8:77::/48 | grep -q '^2001:db8:77::/48'"
wait_for 60 "IS-IS over a VPP port: IPv4 route from FRR in VPP" sh -c "$V show ip fib 10.96.9.1/32 | grep -q '10.91.1.10 host-veth1'"
wait_for 30 "IS-IS multi-topology: route of the IPv6 topology in VPP" sh -c "$V show ip6 fib 2001:db8:96:9::1/128 | grep -q 'fe80::.*host-veth1'"
wait_for 30 "IPv6 VRF static route in VPP table 1001" sh -c "$V show ip6 fib table 1001 2001:db8:97::/64 | grep -q '2001:db8:94::10 host-veth4'"

echo "== RIP through the mirrors =="
# networks that nothing but the protocol under test should bring: its distance beats OSPF,
# which announces them as external routes
for dm in ripd ripngd; do
  ip netns exec peer /usr/lib/frr/$dm -d -N peer -i /run/peer/$dm.pid --vty_socket /run/peer -z /run/peer/zserv.api 2>/dev/null
done
ip netns exec peer sh -c 'ip link add dvrip type dummy; ip link set dvrip up; ip addr add 198.51.100.1/24 dev dvrip; ip -6 addr add 2001:db8:5100::1/64 dev dvrip nodad'
i=0; until vtysh --vty_socket /run/peer -c "configure terminal" -c "router rip" -c "version 2" -c "network 10.91.2.0/24" -c "network dvrip" -c "exit" \
  -c "router ripng" -c "network eth0" -c "network dvrip" >/dev/null 2>&1 || [ $i -ge 20 ]; do sleep 0.5; i=$((i+1)); done
bgprouter cli -c "configure terminal" -c "router rip" -c "version 2" -c "network 10.0.0.0" -c "distance 80" \
  -c "ipv6 router rip HOME" -c "distance 80" -c "interface vpp2" -c "ipv6 rip HOME enable" -c "interface vpp1" -c "ipv6 rip HOME enable" -c "end" >/dev/null 2>&1
# FRR also sends its updates from its second address on this link, 192.0.2.2 (the TCP MD5
# checks): two equal paths, so the route may have two next hops
wait_for 60 "RIP: route from FRR in the kernel (multicast punted to Linux)" sh -c 'r=$(ip route show 198.51.100.0/24); echo "$r" | grep -qE "proto (rip|189)" && echo "$r" | grep -q "via 10.91.2.10 dev vpp2"'
wait_for 30 "RIP: bgprouter wrote the route to VPP" sh -c "$V show ip fib 198.51.100.0/24 | grep -q '10.91.2.10 host-veth2'"
wait_for 60 "RIP: FRR learned vpp1's network" sh -c 'vtysh --vty_socket /run/peer -c "show ip rip" | grep -qE "10.91.1.0/24 +10.91.2.1"'
wait_for 60 "RIPng: route from FRR in the kernel (ff02::9 punted to Linux)" sh -c 'ip -6 route show 2001:db8:5100::/64 | grep -qE "via fe80::.* dev vpp2 proto (rip|ripng|1[0-9][0-9])"'
wait_for 30 "RIPng: bgprouter wrote the route to VPP" sh -c "$V show ip6 fib 2001:db8:5100::/64 | grep -q 'fe80::.*host-veth2'"
check "RIP: host1 reaches the prefix through VPP" ip netns exec host1 ping -c 3 -i 0.2 -W 2 198.51.100.1
bgprouter cli -c "configure terminal" -c "no router rip" -c "no ipv6 router rip HOME" -c "end" >/dev/null 2>&1
ip netns exec peer ip link del dvrip
wait_for 20 "RIP removed: the route is gone from VPP" sh -c "! $V show ip fib 198.51.100.0/24 | grep -q '^198.51.100.0/24'"

echo "== EIGRP through the mirrors =="
ip netns exec peer /usr/lib/frr/eigrpd -d -N peer -i /run/peer/eigrpd.pid --vty_socket /run/peer -z /run/peer/zserv.api 2>/dev/null
ip netns exec peer sh -c 'ip link add dveigrp type dummy; ip link set dveigrp up; ip addr add 10.92.7.1/24 dev dveigrp'
i=0; until vtysh --vty_socket /run/peer -c "configure terminal" -c "router eigrp 100" -c "network 10.91.2.0/24" -c "network 10.92.7.0/24" >/dev/null 2>&1 || [ $i -ge 20 ]; do sleep 0.5; i=$((i+1)); done
bgprouter cli -c "configure terminal" -c "router eigrp 100" -c "network 10.91.0.0 0.0.3.255" -c "end" >/dev/null 2>&1
wait_for 60 "EIGRP: neighbor FRR (224.0.0.10 and unicast protocol 88 punted to Linux)" sh -c 'bgprouter cli -c "show ip eigrp neighbors" | grep -qE "10.91.2.10 +vpp2"'
wait_for 30 "EIGRP: route from FRR in the kernel" sh -c 'ip route show 10.92.7.0/24 | grep -qE "via 10.91.2.10 dev vpp2 proto (eigrp|192)"'
wait_for 30 "EIGRP: bgprouter wrote the route to VPP" sh -c "$V show ip fib 10.92.7.0/24 | grep -q '10.91.2.10 host-veth2'"
wait_for 30 "EIGRP: FRR learned vpp1's network" sh -c 'vtysh --vty_socket /run/peer -c "show ip eigrp topology" | grep -A1 "10.91.1.0/24" | grep -q "10.91.2.1 "'
check "EIGRP: host1 reaches the prefix through VPP" ip netns exec host1 ping -c 3 -i 0.2 -W 2 10.92.7.1
bgprouter cli -c "configure terminal" -c "no router eigrp 100" -c "end" >/dev/null 2>&1
ip netns exec peer ip link del dveigrp
wait_for 20 "EIGRP removed: the route is gone from VPP" sh -c "! $V show ip fib 10.92.7.0/24 | grep -q '^10.92.7.0/24'"

echo "== Babel through the mirrors =="
ip netns exec peer /usr/lib/frr/babeld -d -N peer -i /run/peer/babeld.pid --vty_socket /run/peer -z /run/peer/zserv.api 2>/dev/null
ip netns exec peer sh -c 'ip link add dvbab type dummy; ip link set dvbab up; ip addr add 198.18.5.1/24 dev dvbab; ip -6 addr add 2001:db8:5200::1/64 dev dvbab nodad'
i=0; until vtysh --vty_socket /run/peer -c "configure terminal" -c "router babel" -c "network eth0" -c "network dvbab" -c "redistribute ipv4 connected" \
  -c "redistribute ipv6 connected" -c "exit" -c "interface eth0" -c "babel wired" -c "babel hello-interval 2000" -c "babel update-interval 8000" >/dev/null 2>&1 || [ $i -ge 20 ]; do sleep 0.5; i=$((i+1)); done
bgprouter cli -c "configure terminal" -c "router babel" -c "distance 80" -c "interface vpp2" -c "babel enable" -c "babel hello-interval 2" -c "interface vpp1" -c "babel enable" -c "end" >/dev/null 2>&1
wait_for 60 "Babel: neighbor up on vpp2 (ff02::1:6 punted to Linux)" sh -c 'bgprouter cli -c "show babel neighbors" | grep -q " vpp2 *up "'
wait_for 30 "Babel: IPv4 route from FRR in the kernel" sh -c 'ip route show 198.18.5.0/24 | grep -E "proto (babel|42)" | grep -q "via 10.91.2.10 dev vpp2"'
wait_for 30 "Babel: bgprouter wrote it to VPP" sh -c "$V show ip fib 198.18.5.0/24 | grep -q '10.91.2.10 host-veth2'"
wait_for 30 "Babel: IPv6 route from FRR in VPP" sh -c "$V show ip6 fib 2001:db8:5200::/64 | grep -q 'fe80::.*host-veth2'"
wait_for 30 "Babel: FRR learned vpp1's network" sh -c 'vtysh --vty_socket /run/peer -c "show babel route" | grep -q "10.91.1.0/24"'
check "Babel: host1 reaches the prefix through VPP" ip netns exec host1 ping -c 3 -i 0.2 -W 2 198.18.5.1
bgprouter cli -c "configure terminal" -c "no router babel" -c "end" >/dev/null 2>&1
ip netns exec peer sh -c 'kill $(cat /run/peer/babeld.pid); ip link del dvbab'
wait_for 20 "Babel removed: the route is gone from VPP" sh -c "! $V show ip fib 198.18.5.0/24 | grep -q '^198.18.5.0/24'"

echo "== Forwarding in VPP =="
DIAG=diag
# Linux answers ARP for a local address on every interface, so the kernel's side of
# the port (veth1) would answer for the mirror's address too, and a host that took
# that answer would send around VPP. Asked 5 times: VPP's answer alone comes back.
arps() { ip netns exec host1 busybox arping -b -c 5 -I eth0 10.91.1.1; }
gwmac=$(portmac 1)
check "only VPP answers ARP for the port's address ($gwmac)" sh -c 'o="$1"; echo "$o" | grep -qi "reply from.*$2" && ! echo "$o" | grep -i "reply from" | grep -qvi "$2"' - "$(arps 2>&1)" "$gwmac"
before=$(txc host-veth2); kbefore=$(cat /sys/class/net/vpp2/statistics/tx_packets)
check "host1 reaches the OSPF prefix" ip netns exec host1 ping -c 20 -i 0.05 -W 2 10.99.0.1
after=$(txc host-veth2); kafter=$(cat /sys/class/net/vpp2/statistics/tx_packets)
check "VPP forwarded them (host-veth2 tx +$((after - before)), at least 20)" [ $((after - before)) -ge 20 ]
# the mirror still sends OSPF's own packets
check "the kernel did not (mirror vpp2 tx +$((kafter - kbefore)), under 10)" [ $((kafter - kbefore)) -lt 10 ]
before=$(txc host-veth1); kbefore=$(cat /sys/class/net/vpp1/statistics/tx_packets)
check "the peer reaches the OSPFv3 IPv4 prefix" ip netns exec peer ping -c 20 -i 0.05 -W 2 -I 10.91.2.10 10.98.9.1
after=$(txc host-veth1); kafter=$(cat /sys/class/net/vpp1/statistics/tx_packets)
check "VPP forwarded them (host-veth1 tx +$((after - before)), at least 20)" [ $((after - before)) -ge 20 ]
check "the kernel did not (mirror vpp1 tx +$((kafter - kbefore)), under 10)" [ $((kafter - kbefore)) -lt 10 ]
before=$(txc host-veth4)
check "VRF red: host3 reaches 10.97.0.1 behind host4" ip netns exec host3 ping -c 3 -i 0.2 -W 2 10.97.0.1
check "VPP forwarded the VRF pings (host-veth4 tx +3)" [ $(( $(txc host-veth4) - before )) -ge 3 ]
check "VRFs are apart: host1 cannot reach host3" no ip netns exec host1 ping -c 1 -W 1 10.93.0.10
before=$(txc host-veth2); kbefore=$(cat /sys/class/net/vpp2/statistics/tx_packets)
check "IPv6: host1 reaches the OSPFv3 prefix" ip netns exec host1 ping -6 -c 20 -i 0.05 -W 2 2001:db8:99::1
after=$(txc host-veth2); kafter=$(cat /sys/class/net/vpp2/statistics/tx_packets)
check "IPv6: VPP forwarded them (host-veth2 tx +$((after - before)), at least 20)" [ $((after - before)) -ge 20 ]
check "IPv6: the kernel did not (mirror vpp2 tx +$((kafter - kbefore)), under 10)" [ $((kafter - kbefore)) -lt 10 ]
before=$(txc host-veth4)
check "IPv6 VRF red: host3 reaches 2001:db8:97::1 behind host4" ip netns exec host3 ping -6 -c 3 -i 0.2 -W 2 2001:db8:97::1
check "IPv6: VPP forwarded the VRF pings (host-veth4 tx +3)" [ $(( $(txc host-veth4) - before )) -ge 3 ]
check "IPv6 VRFs are apart: host1 cannot reach host3" no ip netns exec host1 ping -6 -c 1 -W 1 2001:db8:93::10

echo "== Route leaking (static nexthop-vrf) =="
check "leaked subnet in VPP's main table: a lookup in table 1001" sh -c "$V show ip fib 10.94.0.0/24 | grep -A3 deag | grep -q 'fib-index:1'"
check "leaked subnet in VPP's table 1001: a lookup in the main table" sh -c "$V show ip fib table 1001 10.91.1.0/24 | grep -A3 deag | grep -q 'fib-index:0'"
before=$(txc host-veth4)
check "host1 (main) reaches host4 (VRF red)" ip netns exec host1 ping -c 10 -i 0.05 -W 2 10.94.0.10
check "VPP forwarded the leaked traffic (host-veth4 tx +$(( $(txc host-veth4) - before )), at least 10)" [ $(( $(txc host-veth4) - before )) -ge 10 ]
check "host1 reaches host4's second address through the VRF device (kernel)" ip netns exec host1 ping -c 3 -W 2 10.94.0.11
check "IPv6: host1 (main) reaches host4 (VRF red)" ip netns exec host1 ping -6 -c 3 -W 2 2001:db8:94::10
# the router's own address in red: the main table needs a route through red's device,
# or the answers to what the router sends from red are lost (vrf_own.go)
wait_for 20 "the router's own address in red: in VPP, handed to the kernel" sh -c "$V show ip fib 10.94.0.1/32 | grep -q 169.254.255.254"
check "the router reaches host1 (main) from VRF red" ping -c 3 -W 2 -I red -I 10.94.0.1 10.91.1.10
check "IPv6: the router reaches host1 (main) from VRF red" ping -6 -c 3 -W 2 -I red -I 2001:db8:94::1 2001:db8:91:1::10
check "host1 (main) reaches the router's address in red" ip netns exec host1 ping -c 3 -W 2 10.94.0.1
check "IPv6: host1 (main) reaches the router's address in red" ip netns exec host1 ping -6 -c 3 -W 2 2001:db8:94::1
check "only the leaked subnets: host1 still cannot reach host3" no ip netns exec host1 ping -c 1 -W 1 10.93.0.10

# the leaked route goes and comes back while VPP has forgotten the neighbour behind it
# and other routes still use that neighbour. As an attached path this left the
# neighbour unresolved in the main table for good, and removing the route could
# crash VPP.
pid=$(pidof vpp)
leak() { bgprouter cli -c "configure terminal" -c "$1 ip route 10.94.0.0 255.255.255.0 vpp4 nexthop-vrf red" -c "end"; }
unresolve() { $V set ip neighbor del host-veth4 10.94.0.10 "$(ip netns exec host4 cat /sys/class/net/eth0/address)"; }
relearn() { ip netns exec host3 ping -c 3 -i 0.3 -W 1 10.97.0.1; ip netns exec host1 ping -c 5 -i 0.2 -W 1 10.94.0.10; }
for round in 1 2 3; do
  leak no >/dev/null 2>&1; unresolve >/dev/null 2>&1; leak "" >/dev/null 2>&1
  wait_for 10 "round $round: leaked route written again" sh -c "$V show ip fib 10.94.0.0/24 | grep -q '10.94.0.0/24'"
  check "round $round: host1 reaches host4 once its neighbour is resolved again" relearn
done
check "VPP did not restart" [ "$(pidof vpp)" = "$pid" ]

echo "== Next hops reached through BGP routes =="
ip netns exec vtep sh -c 'ip addr add 198.18.7.1/32 dev lo; ip route add 10.91.1.0/24 via 10.91.6.1'
wait_for 60 "BGP route over a BGP route in VPP, fully resolved" sh -c "$V show ip fib 198.18.7.0/24 | grep -q '10.91.6.10 host-veth6'"
wait_for 10 "nexthop-vrf default over a BGP route in VPP's table 1001" sh -c "$V show ip fib table 1001 198.18.8.0/24 | grep -q '10.91.6.10 host-veth6'"
check "host1 reaches 198.18.7.1 through it" ip netns exec host1 ping -c 5 -i 0.1 -W 2 198.18.7.1
$FV -c "configure terminal" -c "router bgp 65004" -c "address-family ipv4 unicast" -c "no network 203.0.113.0/24" >/dev/null 2>&1
wait_for 30 "both leave VPP with the covering route" sh -c "! $V show ip fib 198.18.7.0/24 | grep -q 10.91.6.10 && ! $V show ip fib table 1001 198.18.8.0/24 | grep -q 10.91.6.10"
$FV -c "configure terminal" -c "router bgp 65004" -c "address-family ipv4 unicast" -c "network 203.0.113.0/24" >/dev/null 2>&1
wait_for 30 "and return with it" sh -c "$V show ip fib 198.18.7.0/24 | grep -q '10.91.6.10 host-veth6' && $V show ip fib table 1001 198.18.8.0/24 | grep -q '10.91.6.10 host-veth6'"

echo "== Kernel fallback =="
check "a kernel interface's subnet is in VPP, handed to the kernel" sh -c "$V show ip fib 10.95.0.0/24 | grep -q 169.254.255.254"
check "host1 reaches host5 behind kernel interface k5" ip netns exec host1 ping -c 5 -i 0.1 -W 2 10.95.0.10
check "IPv6: host1 reaches host5" ip netns exec host1 ping -6 -c 3 -W 2 2001:db8:95::10
check "the kernel forwarded them (k5 tx)" sh -c '[ $(cat /sys/class/net/k5/statistics/tx_packets) -ge 5 ]'
check "port vpp5 in kernel mode (its VLAN subinterface)" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp5" | grep -q "kernel (VLAN subinterface vpp5.100)"'
check "vpp5 is cross-connected to its mirror in VPP" sh -c "$V show mode host-veth5 | grep -q 'l2 xconnect'"
check "host1 reaches host6 on VLAN 100 of the kernel-mode port" ip netns exec host1 ping -c 5 -i 0.1 -W 2 10.96.0.10
check "the router answers pings to its addresses (VPP answers ICMP echo)" ip netns exec host1 ping -c 2 -W 2 10.91.1.1
wait_for 60 "BFD with FRR over a VPP port (UDP 3784 punted)" sh -c 'bgprouter cli -c "show bfd peers brief" | grep "10.91.2.10" | grep -qi up'
wait_for 60 "BFD in VRF red over a VPP port: single-hop (OSPF)" sh -c 'bgprouter cli -c "show bfd peers brief" | awk "\$3 == \"10.94.0.10\" && \$4 == \"up\" && \$5 == \"red\" {f = 1} END {exit !f}"'
wait_for 60 "BFD in VRF red over a VPP port: multihop" sh -c 'bgprouter cli -c "show bfd peers brief" | awk "\$3 == \"10.97.0.1\" && \$4 == \"up\" && \$5 == \"red\" {f = 1} END {exit !f}"'
echo "== Tunnels in VPP =="
check "the GRE tunnel is VPP's (key 42)" sh -c "$V show gre tunnel | grep -q 'dst 10.91.2.10'"
check "its mirror Tunnel1 is a TUN in Linux" sh -c 'ip -d link show Tunnel1 | grep -q tun'
wait_for 60 "OSPF across the GRE tunnel (multicast decapsulated and punted)" sh -c 'bgprouter cli -c "show ip ospf neighbor" | grep Tunnel1 | grep -qi full'
before=$(txc gre0)
check "host1 reaches the peer through GRE, both ways" ip netns exec host1 ping -c 5 -i 0.1 -W 2 10.202.0.1
check "VPP encapsulated it (gre0 tx +$(( $(txc gre0) - before )))" [ $(( $(txc gre0) - before )) -ge 5 ]
# TCP from the peer: host1's SYN-ACKs have IP ID 0. VPP once made the outer TTL of a
# tunnel with a key from the high byte of that ID, so it dropped IDs below 512: every
# SYN-ACK, and one run of pings in 128.
ip netns exec host1 socat TCP-LISTEN:7001,reuseaddr,fork SYSTEM:'echo hello' &
gretcp=$!; sleep 1
grehello() { for i in 1 2 3; do [ "$(ip netns exec peer timeout 3 socat -T2 TCP:10.91.1.10:7001,bind=10.202.0.1 - </dev/null 2>/dev/null)" = hello ] || return 1; done; }
check "TCP through GRE from the peer to host1 (SYN-ACKs with IP ID 0)" grehello
kill $gretcp
wait_for 30 "WireGuard handshake between VPP and the kernel" sh -c 'ip netns exec peer wg show wgp latest-handshakes | awk "{exit !(\$2 > 0)}"'
check "show wireguard: forwarded by VPP, established" sh -c 'o=$(bgprouter cli -c "show wireguard"); echo "$o" | grep -q "forwarded by VPP" && echo "$o" | grep -q "session: established"'
before=$(txc wg0)
check "host1 reaches the peer through WireGuard, both ways" ip netns exec host1 ping -c 5 -i 0.1 -W 2 10.201.0.1
check "VPP encrypted it (wg0 tx +$(( $(txc wg0) - before )))" [ $(( $(txc wg0) - before )) -ge 5 ]
check "the peer received it encrypted" sh -c 'ip netns exec peer wg show wgp transfer | awk "{exit !(\$2 > 0)}"'
check "show dataplane lists the tunnels" sh -c 'o=$(bgprouter cli -c "show dataplane"); echo "$o" | grep Tunnel1 | grep -q VPP && echo "$o" | grep wg0 | grep -q VPP'
check "show dataplane vpp fib counts the kernel's routes" sh -c 'bgprouter cli -c "show dataplane vpp fib" | grep -q "handed to the kernel: *[1-9]"'

echo "== LAN guard on switch ports of VPP =="
check "vpp9 and vpp10 are kernel-mode ports (switch ports)" sh -c 'o=$(bgprouter cli -c "show dataplane"); echo "$o" | grep "^vpp9 " | grep -qi kernel && echo "$o" | grep "^vpp10 " | grep -qi kernel'
# what udhcpc got goes on the interface; the lease file tells who gave it
cat >/tmp/lease.sh <<'X'
#!/bin/sh
case $1 in bound|renew) ip addr replace "$ip/${mask:-24}" dev "$interface"; [ -z "$router" ] || ip route replace default via "${router%% *}"; echo "$ip $serverid" >/tmp/lease ;; esac
X
chmod +x /tmp/lease.sh
lease() { rm -f /tmp/lease; ip netns exec host10 busybox udhcpc -i eth0 -n -q -f -t 6 -T 1 -s /tmp/lease.sh && cat /tmp/lease; }
reach() { ip netns exec "$1" ping -c 3 -i 0.2 -W 2 "${2:-10.92.0.1}"; }
stat30() { cli "show first-hop-security statistics" | grep -E "^ *$1 " | grep -qi "$2"; }
# spoof: host11 announces the gateway's address as its own; does host10 believe it?
spoof() {
  ip netns exec host11 busybox arping -U -c 3 -I eth0 -s 10.92.0.1 10.92.0.1 >/dev/null 2>&1
  ip netns exec host10 ip neigh show 10.92.0.1 | grep -q 02:aa:00:00:00:11
}
spoofing() { # LABEL
  ip netns exec host11 ip addr add 10.92.0.1/24 dev eth0
  check "$1: host11 cannot take the gateway's address (ARP)" no spoof
  ip netns exec host11 ip addr flush dev eth0
  ip netns exec host11 ip addr add 10.92.0.200/24 dev eth0
  check "$1: host11 cannot use an address it did not lease" no reach host11
  ip netns exec host11 ip addr flush dev eth0
}
wait_for 20 "the guard is on the mirrors" sh -c 'tc filter show dev vpp9 ingress | grep -q bgprouter_guard && tc filter show dev vpp10 ingress | grep -q bgprouter_guard'
wait_for 30 "host10 leases an address through VPP's port" lease
lip=$(cut -d' ' -f1 /tmp/lease)
check "its binding: $lip on vpp9" sh -c "bgprouter cli -c 'show ip dhcp snooping binding' | grep '$lip' | grep -q vpp9"
check "host10 reaches the router" reach host10
check "host10 reaches host1 behind a VPP-forwarded port" reach host10 10.91.1.10
spoofing "guarded"
check "the drops are counted on vpp10" stat30 vpp10 arp
printf 'start 10.92.0.60\nend 10.92.0.66\ninterface eth0\nlease_file /tmp/rogue.leases\nopt subnet 255.255.255.0\n' >/tmp/rogue.conf; : >/tmp/rogue.leases; mkdir -p /var/lib/misc
ip netns exec host11 ip addr add 10.92.0.200/24 dev eth0
ip netns exec host11 busybox udhcpd -f /tmp/rogue.conf >/tmp/rogue.log 2>&1 & rogue=$!
sleep 1
check "a rogue DHCP server runs on host11" kill -0 $rogue
check "host10 leases again" lease
check "from the router ($(cat /tmp/lease))" grep -q "^10.92.0.1[0-5][0-9] 10.92.0.1$" /tmp/lease
kill $rogue
ip netns exec host11 ip addr flush dev eth0
# the control: in monitoring mode the same attack works, so the path does carry it
bgprouter cli -c "configure terminal" -c "first-hop-security monitor" -c "end" >/dev/null 2>&1
reach host10 >/dev/null 2>&1
ip netns exec host11 ip addr add 10.92.0.1/24 dev eth0
check "monitoring mode: the same ARP attack works" spoof
ip netns exec host11 ip addr flush dev eth0
bgprouter cli -c "configure terminal" -c "no first-hop-security monitor" -c "end" >/dev/null 2>&1
ip netns exec host10 ip neigh flush dev eth0
wait_for 10 "enforcing again, host10 works" reach host10

echo "== EVPN in VPP =="
# the counters of the VXLAN tunnel to the far VTEP for a VNI
vxif() { echo "vxlan_tunnel$($V show vxlan tunnel | sed -n "s/^\[\([0-9]*\)\].*dst 10.91.6.10.* vni $1 .*/\1/p" | head -1)"; }
rxc() { vpp show interface "$1" | awk '/rx packets/ {n=$NF; exit} END {print n+0}'; }
check "show dataplane: EVPN in VPP" sh -c 'bgprouter cli -c "show dataplane" | grep -q "^EVPN: VPP"'
check "access port vpp7 is in VNI 10100's bridge domain" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp7" | grep -q "VPP, VNI 10100 bridge domain"'
check "vxlan plugin loaded, no kernel VXLAN device for VNI 10100" sh -c "$V show plugins | grep -q vxlan_plugin && ! ip link show vxlan10100"
wait_for 90 "EVPN session with FRR" sh -c 'bgprouter cli -c "show bgp l2vpn evpn summary" | grep 10.91.6.10 | grep -qv -iE "idle|active|connect"'
wait_for 60 "IMET from FRR: a VXLAN tunnel in VPP, split horizon" sh -c "$V show bridge-domain 10100 detail | grep -E 'vxlan_tunnel[0-9]+ +[0-9]+ +[0-9]+ +1 '"
check "the router's VNI is present in Linux: br10100 is the BVI's mirror" sh -c "$V show lcp | grep -q 'bvi.*br10100' && ip -d link show br10100 | grep -q tun"
wait_for 30 "L2: host7 reaches host8 across VNI 10100" ip netns exec host7 ping -c 2 -W 2 10.150.0.8
t=$(vxif 10100); before=$(txc "$t"); rbefore=$(rxc "$t")
check "L2: 20 pings host7 -> host8" ip netns exec host7 ping -c 20 -i 0.05 -W 2 10.150.0.8
check "VPP encapsulated them ($t tx +$(( $(txc "$t") - before )))" [ $(( $(txc "$t") - before )) -ge 20 ]
check "VPP decapsulated the replies ($t rx +$(( $(rxc "$t") - rbefore )))" [ $(( $(rxc "$t") - rbefore )) -ge 20 ]
check "IPv6 L2: host7 reaches host8" ip netns exec host7 ping -6 -c 3 -W 2 2001:db8:150::8
wait_for 30 "VPP learned host7's MAC on the access port" sh -c "$V show l2fib all | grep 02:aa:00:00:00:07 | grep -q host-veth7"
wait_for 30 "the router advertises it: FRR has host7's MAC behind 10.91.6.1" sh -c "$FV -c 'show evpn mac vni 10100' | grep 02:aa:00:00:00:07 | grep -q 10.91.6.1"
wait_for 30 "FRR's host8 MAC is static in VPP, into the tunnel" sh -c "$V show l2fib all | grep 02:aa:00:00:00:08 | grep -q vxlan_tunnel"
check "show evpn mac: host7 local, host8 remote" sh -c 'o=$(bgprouter cli -c "show evpn mac vni all"); echo "$o" | grep 02:aa:00:00:00:07 | grep -q local && echo "$o" | grep 02:aa:00:00:00:08 | grep -q 10.91.6.10'
check "VPP learns nothing through the tunnel" sh -c "! $V show l2fib all | grep vxlan_tunnel | grep -v ' \* ' | grep -q ."
wait_for 30 "IRB: host7 reaches the router on br10100 (the BVI)" ip netns exec host7 ping -c 2 -W 2 10.150.0.1
check "IRB: host8 reaches it across the VNI" ip netns exec host8 ping -c 2 -W 2 10.150.0.1
check "IRB IPv6: host8 reaches the router" ip netns exec host8 ping -6 -c 2 -W 2 2001:db8:150::1
wait_for 60 "type-5: FRR's 10.98.0.0/24 in VPP table 1001 via the BVI" sh -c "$V show ip fib table 1001 10.98.0.0/24 | grep -q '10.91.6.10 bvi'"
check "type-5: the remote router MAC is a neighbour on the BVI" sh -c "$V show ip neighbor | grep 10.91.6.10 | grep -q bvi"
wait_for 60 "type-5: host3 (VRF red) reaches host9 behind FRR" ip netns exec host3 ping -c 2 -W 2 10.98.0.10
t=$(vxif 5000); before=$(txc "$t"); rbefore=$(rxc "$t"); kbefore=$(cat /sys/class/net/l3vx5000/statistics/tx_packets 2>/dev/null || echo 0)
check "type-5: 20 pings host3 -> host9" ip netns exec host3 ping -c 20 -i 0.05 -W 2 10.98.0.10
check "VPP encapsulated them ($t tx +$(( $(txc "$t") - before )))" [ $(( $(txc "$t") - before )) -ge 20 ]
check "VPP decapsulated the replies ($t rx +$(( $(rxc "$t") - rbefore )))" [ $(( $(rxc "$t") - rbefore )) -ge 20 ]
check "the kernel's L3VNI did not (l3vx5000 tx +$(( $(cat /sys/class/net/l3vx5000/statistics/tx_packets 2>/dev/null || echo 0) - kbefore )))" [ $(( $(cat /sys/class/net/l3vx5000/statistics/tx_packets 2>/dev/null || echo 0) - kbefore )) -lt 5 ]
wait_for 60 "type-5 IPv6: via the VTEP's IPv4-mapped address (::ffff:10.91.6.10) on the BVI" sh -c "$V show ip6 fib table 1001 2001:db8:98::/64 | grep -q '::ffff:a5b:60a bvi'"
wait_for 30 "type-5 IPv6: host4 (VRF red) reaches host9" ip netns exec host4 ping -6 -c 3 -W 2 2001:db8:98::10
check "show dataplane: both VNIs ready" sh -c 'o=$(bgprouter cli -c "show dataplane"); echo "$o" | grep -E "^5000 +L3 +1001" | grep -q ready && echo "$o" | grep -E "^10100 +L2" | grep -q ready'
# a static MAC (evpn_mobility.go): in VPP's table before the host speaks, sticky for FRR
printf 'configure terminal\nl2vpn evpn\nvni 10100\nmac-address static 02aa.0000.0017 interface vpp7\nend\n' | bgprouter cli >/dev/null
wait_for 30 "a static MAC is a static entry on the port in VPP" sh -c "$V show l2fib all | grep 02:aa:00:00:00:17 | grep ' \* ' | grep -q host-veth7"
wait_for 30 "FRR: its route is sticky" sh -c "$FV -c 'show bgp l2vpn evpn route type macip' | grep -A4 02:aa:00:00:00:17 | grep -qi sticky"
printf 'configure terminal\nl2vpn evpn\nvni 10100\nno mac-address static 02aa.0000.0017 interface vpp7\nend\n' | bgprouter cli >/dev/null
wait_for 30 "removed from VPP" sh -c "! $V show l2fib all | grep -q 02:aa:00:00:00:17"
# a network behind host9, whose type-5 route names host9 as its gateway (evpn_gwip.go)
ip netns exec host9 ip addr add 198.18.5.1/32 dev lo
ip netns exec vtep ip route add 198.18.5.0/24 via 10.98.0.10 vrf red
$FV -c "configure terminal" -c "router bgp 65004 vrf red" -c "address-family ipv4 unicast" -c "redistribute kernel" -c "exit-address-family" \
  -c "address-family l2vpn evpn" -c "no advertise ipv4 unicast" -c "advertise ipv4 unicast gateway-ip" >/dev/null
printf 'configure terminal\nrouter bgp 65001\naddress-family l2vpn evpn\nenable-resolve-overlay-index\nend\n' | bgprouter cli >/dev/null
wait_for 30 "type-5 with a gateway: resolved in the VRF" sh -c 'bgprouter cli -c "show bgp l2vpn evpn" | grep "198.18.5.0" | grep -q "GW:10.98.0.10" && bgprouter cli -c "show ip bgp vrf red 198.18.5.0/24" | grep -q "10.98.0.10"'
wait_for 30 "in VPP it leads to the gateway's VTEP" sh -c "$V show ip fib table 1001 198.18.5.0/24 | grep -q '10.91.6.10 bvi'"
wait_for 30 "host3 reaches the network behind host9" ip netns exec host3 ping -c 2 -W 2 198.18.5.1
printf 'configure terminal\nrouter bgp 65001\naddress-family l2vpn evpn\nno enable-resolve-overlay-index\nend\n' | bgprouter cli >/dev/null
$FV -c "configure terminal" -c "router bgp 65004 vrf red" -c "address-family ipv4 unicast" -c "no redistribute kernel" -c "exit-address-family" \
  -c "address-family l2vpn evpn" -c "no advertise ipv4 unicast" -c "advertise ipv4 unicast" >/dev/null
ip netns exec vtep ip route del 198.18.5.0/24 vrf red
wait_for 30 "type-5: host3 reaches host9 as before" ip netns exec host3 ping -c 2 -W 2 10.98.0.10

echo "== BGP unnumbered on a VPP port =="
wait_for 90 "session with FRR by interface (router advertisements punted)" sh -c 'bgprouter cli -c "show bgp neighbors vpp8" | grep -q "BGP state = Established"'
check "port vpp8 is forwarded by VPP and has no addresses" sh -c '! bgprouter cli -c "show dataplane" | grep "^vpp8" | grep -q kernel && ! ip -o addr show vpp8 | grep -v "inet6 fe80::" | grep -q inet'
wait_for 30 "IPv4 route with an IPv6 next hop in VPP" sh -c "$V show ip fib 10.99.8.1/32 | grep -q 'fe80::.*host-veth8'"
wait_for 30 "IPv6 route in VPP" sh -c "$V show ip6 fib 2001:db8:99:8::1/128 | grep -q 'fe80::.*host-veth8'"
wait_for 30 "host1 reaches FRR's IPv4 loopback" ip netns exec host1 ping -c 2 -W 2 10.99.8.1
before=$(txc host-veth8); kbefore=$(cat /sys/class/net/vpp8/statistics/tx_packets)
check "20 IPv4 pings, both ways over the unnumbered link" ip netns exec host1 ping -c 20 -i 0.05 -W 2 10.99.8.1
check "VPP forwarded them (host-veth8 tx +$(( $(txc host-veth8) - before )), at least 20)" [ $(( $(txc host-veth8) - before )) -ge 20 ]
check "the kernel did not (mirror vpp8 tx +$(( $(cat /sys/class/net/vpp8/statistics/tx_packets) - kbefore )), under 15)" [ $(( $(cat /sys/class/net/vpp8/statistics/tx_packets) - kbefore )) -lt 15 ]
check "IPv6: host1 reaches FRR's loopback" ip netns exec host1 ping -6 -c 3 -W 2 2001:db8:99:8::1

echo "== BGP backup path and suppress-fib-pending =="
# 198.18.20.0/24 from both FRR routers, through vpp6 (preferred) and vpp8. The failure: FRR
# behind vpp6 sends to a wrong MAC address, so that only BFD notices it.
bconf() { { echo "configure terminal"; echo "router bgp 65001"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli >/dev/null; }
UV="vtysh --vty_socket /run/unnum"
for ns in vtep unnum; do ip netns exec $ns ip addr add 198.18.20.1/32 dev lo; done
# vtep's outbound route-map only lets through what its prefix lists name
$FV -c "configure terminal" -c "ip prefix-list COV permit 198.18.20.0/23 le 24" >/dev/null 2>&1
$FV -c "configure terminal" -c "router bgp 65004" -c "neighbor 10.91.6.1 bfd" -c "address-family ipv4 unicast" -c "network 198.18.20.0/24" >/dev/null 2>&1
$UV -c "configure terminal" -c "router bgp 65008" -c "no bgp network import-check" -c "address-family ipv4 unicast" -c "network 198.18.20.0/24" >/dev/null 2>&1
bconf "neighbor 10.91.6.10 weight 50" "neighbor 10.91.6.10 fall-over bfd" "bgp suppress-fib-pending" "address-family ipv4 unicast" "bgp additional-paths install"
wait_for 60 "BFD with the BGP neighbor behind vpp6" sh -c 'bgprouter cli -c "show bfd peers brief" | grep "10.91.6.10" | grep -qi up'
wait_for 30 "the route goes through vpp6 in VPP" sh -c "$V show ip fib 198.18.20.0/24 | grep -q '10.91.6.10 host-veth6'"
wait_for 30 "with a backup through vpp8" sh -c 'bgprouter cli -c "show ip route 198.18.20.0/24" | grep -q "Backup via"'
$FV -c "configure terminal" -c "router bgp 65004" -c "address-family ipv4 unicast" -c "network 198.18.21.0/24" >/dev/null 2>&1
wait_for 30 "suppress-fib-pending: a route VPP has confirmed is advertised" sh -c "$UV -c 'show ip bgp' | grep -q 198.18.21.0/24 && $V show ip fib 198.18.21.0/24 | grep -q host-veth6"
wait_for 30 "host1 reaches 198.18.20.1" ip netns exec host1 ping -c 2 -W 2 198.18.20.1
check "through vpp6 before the failure" sh -c "$V show ip fib 198.18.20.0/24 | grep -q '10.91.6.10 host-veth6'"
ip netns exec host1 ping -q -i 0.01 -w 8 198.18.20.1 >/tmp/pic.out 2>&1 &
ping=$!; sleep 2
ip netns exec vtep ip neigh replace 10.91.6.1 lladdr 02:00:00:00:00:99 dev eth0 nud permanent
wait $ping
lost=$(awk '/packets transmitted/ {print ($1-$4)*10}' /tmp/pic.out)
check "BFD failure: VPP forwards through vpp8 after ${lost:-?} ms (hold time 9 s)" [ "${lost:-9999}" -lt 3000 ]
check "by the backup path's port" sh -c "$V show ip fib 198.18.20.0/24 | grep -q host-veth8"
ip netns exec vtep ip neigh del 10.91.6.1 dev eth0
wait_for 90 "the route returns to vpp6" sh -c "$V show ip fib 198.18.20.0/24 | grep -q '10.91.6.10 host-veth6'"
wait_for 60 "EVPN is back" sh -c 'bgprouter cli -c "show bgp l2vpn evpn summary" | grep 10.91.6.10 | grep -qv -iE "idle|active|connect"'
wait_for 60 "and forwards" ip netns exec host7 ping -c 2 -W 2 10.150.0.8
bconf "no neighbor 10.91.6.10 fall-over bfd" "no neighbor 10.91.6.10 weight" "no bgp suppress-fib-pending" "address-family ipv4 unicast" "no bgp additional-paths install"
$FV -c "configure terminal" -c "router bgp 65004" -c "no neighbor 10.91.6.1 bfd" -c "address-family ipv4 unicast" -c "no network 198.18.20.0/24" -c "no network 198.18.21.0/24" \
  -c "exit-address-family" -c "exit" -c "no ip prefix-list COV permit 198.18.20.0/23 le 24" >/dev/null 2>&1
$UV -c "configure terminal" -c "router bgp 65008" -c "address-family ipv4 unicast" -c "no network 198.18.20.0/24" >/dev/null 2>&1

echo "== BGP keys: one neighbor address in two VRFs =="
kup() { cli "show bgp$1 neighbors 192.0.2.2" | grep -q "BGP state = Established"; }
knever() { for _ in 1 2 3 4 5 6 7 8; do kup "$1" && return 1; sleep 1; done; }
fkey() { d=$1 as=$2; shift 2; for l in "$@"; do vtysh --vty_socket /run/"$d" -c "configure terminal" -c "router bgp $as" -c "$l"; done >/dev/null 2>&1; }
kdown() { ! kup "$1"; }
wait_for 60 "FRR opens, default table: its key" kup ""
wait_for 60 "FRR opens, VRF red: the same address with another key" kup " vrf red"
fkey h4 65011 "neighbor 192.0.2.1 password def-key"
wait_for 20 "VRF red: FRR changes to the default table's key, session ends" kdown " vrf red"
check "VRF red: that key does not open a session" knever " vrf red"
fkey h4 65011 "no neighbor 192.0.2.1 password"
check "VRF red: an unsigned session is refused" knever " vrf red"
check "the default table's session is not disturbed" kup ""
fkey h4 65011 "neighbor 192.0.2.1 password red-key" "neighbor 192.0.2.1 passive"
fkey peer 65010 "neighbor 192.0.2.1 passive"
printf '%s\n' "configure terminal" "router bgp 65001" "no neighbor 192.0.2.2 transport connection-mode passive" \
  "address-family ipv4 vrf red" "no neighbor 192.0.2.2 transport connection-mode passive" "end" | bgprouter cli >/dev/null
wait_for 60 "the router opens, default table" kup ""
wait_for 60 "the router opens, VRF red" kup " vrf red"

echo "== Sham links in VRF red, to a bgprouter with the kernel dataplane =="
cat >/tmp/pe2.cfg <<CFG
hostname pe2
router-id 10.91.9.10
api socket /run/pe2.sock
!
vrf definition red
 vni 5000
 route-target both 65000:5000
!
interface Loopback1
 vrf forwarding red
 ip address 10.83.0.2 255.255.255.255
 ipv6 address 2001:db8:83::2/128
!
interface Loopback2
 vrf forwarding red
 ip address 10.97.9.1 255.255.255.255
 ipv6 address 2001:db8:97:9::1/128
 ip ospf 2 area 0
 ipv6 ospf 2 area 0
!
router ospf 2 vrf red
 domain-id 192.0.2.1
 redistribute bgp
 area 0 sham-link 10.83.0.2 10.83.0.1 hello-interval 1 dead-interval 4 bfd
!
ipv6 router ospf 2 vrf red
 domain-id 192.0.2.1
 redistribute bgp
 area 0 sham-link 2001:db8:83::2 2001:db8:83::1 hello-interval 1 dead-interval 4
!
router bgp 65001
 no bgp default ipv4-unicast
 timers bgp 3 9
 neighbor 10.91.9.1 remote-as 65001
 address-family l2vpn evpn
  neighbor 10.91.9.1 activate
 exit-address-family
 address-family ipv4 vrf red
  redistribute ospf
  network 10.83.0.2 mask 255.255.255.255
 exit-address-family
 address-family ipv6 vrf red
  redistribute ospf6
  network 2001:db8:83::2/128
 exit-address-family
!
l2vpn evpn
 vtep source 10.91.9.10
!
end
CFG
ip netns exec pe2 sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
ip netns exec pe2 bgprouter -config /tmp/pe2.cfg >/tmp/pe2.log 2>&1 &
pe2() { ip netns exec pe2 bgprouter cli -a /run/pe2.sock -c "$1" 2>&1; }
printf '%s\n' "configure terminal" "interface Loopback1" "vrf forwarding red" "ip address 10.83.0.1 255.255.255.255" "ipv6 address 2001:db8:83::1/128" \
  "router ospf 2 vrf red" "domain-id 192.0.2.1" "redistribute bgp" "area 0 sham-link 10.83.0.1 10.83.0.2 hello-interval 1 dead-interval 4 bfd" \
  "ipv6 router ospf 2 vrf red" "domain-id 192.0.2.1" "redistribute bgp" "area 0 sham-link 2001:db8:83::1 2001:db8:83::2 hello-interval 1 dead-interval 4" \
  "router bgp 65001" "neighbor 10.91.9.10 remote-as 65001" "neighbor 10.91.9.10 timers 3 9" "address-family l2vpn evpn" "neighbor 10.91.9.10 activate" "exit-address-family" \
  "address-family ipv4 vrf red" "redistribute ospf" "network 10.83.0.1 mask 255.255.255.255" "exit-address-family" \
  "address-family ipv6 vrf red" "redistribute ospf6" "network 2001:db8:83::1/128" "exit-address-family" "end" | bgprouter cli | grep '%'
sham() { cli "show $1 ospf vrf red sham-links" | grep -q "Adjacency State FULL"; }
wait_for 90 "OSPF neighbor Full over the sham link" sham ip
wait_for 60 "OSPFv3 neighbor Full over the sham link" sham ipv6
[ $? = 0 ] && sham ip || { cli "show ip ospf vrf red sham-links"; cli "show ipv6 ospf vrf red sham-links"; pe2 "show ip ospf vrf red sham-links"; tail -5 /tmp/pe2.log; } | sed 's/^/    | /'
wait_for 30 "BFD up between the endpoints" sh -c 'bgprouter cli -c "show bfd peers brief" | grep 10.83.0.2 | grep -qi up'
wait_for 30 "the far site's prefix goes to VPP as the VPN route, not as OSPF's" sh -c "$V show ip fib table 1001 10.97.9.1/32 | grep -qi 'vxlan\|bvi\|loop' && bgprouter cli -c 'show ip route vrf red 10.97.9.1' | grep -qi bgp"
wait_for 30 "host3 reaches it" ip netns exec host3 ping -c 3 -i 0.2 -W 2 10.97.9.1
wait_for 30 "host3 reaches it over IPv6" ip netns exec host3 ping -6 -c 3 -i 0.2 -W 2 2001:db8:97:9::1
wait_for 30 "host4 (FRR) has it as an intra-area route" sh -c 'vtysh --vty_socket /run/h4 -c "show ip ospf route" | grep -q "^N  *10.97.9.1/32"'

echo "== EVPN in VPP over an IPv6 underlay, to a bgprouter with the kernel dataplane =="
# the VTEP address changes on the running router, and back again afterwards
ip netns add host12
ip netns exec host12 sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
ip link add h12 netns pe2 type veth peer name eth0 netns host12
ip netns exec host12 sh -c 'ip link set lo up; ip link set eth0 address 02:aa:00:00:00:12 mtu 1430 up; ip addr add 10.150.0.12/24 dev eth0; ip -6 addr add 2001:db8:150::12/64 dev eth0 nodad; ethtool -K eth0 tx off >/dev/null'
ip netns exec pe2 ethtool -K h12 tx off >/dev/null
vtep_is() { # OURS PE2'S
  printf '%s\n' "configure terminal" "interface vpp11" "ipv6 address 2001:db8:91:9::1/64" "l2vpn evpn" "vtep source $1" "end" | bgprouter cli | grep "%" | grep -v "write memory"
  printf '%s\n' "configure terminal" "l2vpn evpn" "vtep source $2" "vni 10100" "route-target both 65000:10100" "member interface h12" "end" |
    ip netns exec pe2 bgprouter cli -a /run/pe2.sock | grep "%" | grep -v "write memory"
}
vtep_is 2001:db8:91:9::1 2001:db8:91:9::10
check "EVPN is still in VPP" sh -c 'bgprouter cli -c "show dataplane" | grep -q "^EVPN: VPP"'
wait_for 60 "a VXLAN tunnel in VPP between the IPv6 addresses" sh -c "$V show vxlan tunnel | grep 'src 2001:db8:91:9::1 dst 2001:db8:91:9::10 ' | grep -q 'vni 10100 '"
check "none of an IPv4 VTEP is left" sh -c "! $V show vxlan tunnel | grep 'dst 10\\.'"
wait_for 60 "L2: host7 reaches host12" ip netns exec host7 ping -c 2 -W 2 10.150.0.12
vx6() { echo "vxlan_tunnel$($V show vxlan tunnel | sed -n "s/^\[\([0-9]*\)\].*dst 2001:db8:91:9::10 .* vni $1 .*/\1/p" | head -1)"; }
t=$(vx6 10100); before=$(txc "$t"); rbefore=$(rxc "$t")
check "L2: 20 pings host7 -> host12" ip netns exec host7 ping -c 20 -i 0.05 -W 2 10.150.0.12
check "VPP encapsulated them ($t tx +$(( $(txc "$t") - before )))" [ $(( $(txc "$t") - before )) -ge 20 ]
check "VPP decapsulated the replies ($t rx +$(( $(rxc "$t") - rbefore )))" [ $(( $(rxc "$t") - rbefore )) -ge 20 ]
check "IPv6 L2: host7 reaches host12" ip netns exec host7 ping -6 -c 3 -W 2 2001:db8:150::12
wait_for 60 "type-5: IPv4 route via the IPv6 VTEP on the BVI" sh -c "$V show ip fib table 1001 10.97.9.1/32 | grep -q '2001:db8:91:9::10 bvi'"
wait_for 30 "type-5: IPv6 route via the IPv6 VTEP on the BVI" sh -c "$V show ip6 fib table 1001 2001:db8:97:9::1/128 | grep -q '2001:db8:91:9::10 bvi'"
wait_for 60 "type-5: host3 reaches the far site" ip netns exec host3 ping -c 3 -i 0.2 -W 2 10.97.9.1
wait_for 30 "type-5: and over IPv6" ip netns exec host3 ping -6 -c 3 -i 0.2 -W 2 2001:db8:97:9::1
check "show dataplane: both VNIs ready" sh -c 'o=$(bgprouter cli -c "show dataplane"); echo "$o" | grep -E "^5000 +L3 +1001" | grep -q ready && echo "$o" | grep -E "^10100 +L2" | grep -q ready'
grep "routes of a vtep not used" /tmp/router.log | tail -1 | sed 's/^/    | /'
check "the log names the VTEP with an IPv4 address" sh -c 'grep "routes of a vtep not used" /tmp/router.log | grep -q "vtep=10.91.6.10"'
vtep_is 10.91.6.1 10.91.9.10
wait_for 60 "IPv4 again: host7 reaches host8 and host12" sh -c 'ip netns exec host7 ping -c 2 -W 2 10.150.0.8 && ip netns exec host7 ping -c 2 -W 2 10.150.0.12'
wait_for 90 "and the sham links are back" sh -c 'for f in ip ipv6; do bgprouter cli -c "show $f ospf vrf red sham-links" | grep -q FULL || exit 1; done'
wait_for 60 "type-5: host3 reaches FRR's side" ip netns exec host3 ping -c 2 -W 2 10.98.0.10

echo "== a border gateway in VPP: another L3VNI in each fabric =="
# VRF far has VNI 5500 at FRR (host13 behind it) and VNI 6500 at the other bgprouter, which is
# now in another fabric. This router has no port in it: packets go from tunnel to tunnel in VPP.
ip netns add host13 # not inside "ip netns exec": nobody else could use it
ip link add h13 netns vtep type veth peer name eth0 netns host13
ip netns exec vtep sh -c '
  ip link add far type vrf table 1003 && ip link set far up; ethtool -K h13 tx off >/dev/null
  ip link set h13 master far up; ip addr add 10.51.0.1/24 dev h13; ip -6 addr add 2001:db8:51::1/64 dev h13 nodad'
ip netns exec host13 sh -c 'sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0; ip link set lo up; ip link set eth0 mtu 1400 up; ethtool -K eth0 tx off >/dev/null
  ip addr add 10.51.0.10/24 dev eth0; ip -6 addr add 2001:db8:51::10/64 dev eth0 nodad; ip route add default via 10.51.0.1; ip -6 route add default via 2001:db8:51::1'
$FV -c "configure terminal" -c "vrf far" -c "vni 5500" -c "exit-vrf" \
  -c "router bgp 65004 vrf far" -c "bgp router-id 10.91.6.10" -c "no bgp ebgp-requires-policy" \
  -c "address-family ipv4 unicast" -c "redistribute connected" -c "exit-address-family" \
  -c "address-family ipv6 unicast" -c "redistribute connected" -c "exit-address-family" \
  -c "address-family l2vpn evpn" -c "advertise ipv4 unicast" -c "advertise ipv6 unicast" \
  -c "route-target import 65000:5500" -c "route-target export 65000:5500" >/dev/null
ip netns exec vtep sh -c '
  ip link add br5500 type bridge && ip link set br5500 master far addrgenmode none up
  ip link add vxlan5500 type vxlan id 5500 local 10.91.6.10 dstport 4789 nolearning
  ip link set vxlan5500 master br5500 addrgenmode none up'
printf '%s\n' "configure terminal" "vrf definition far" "vni 6500" "route-target both 65000:6500" "interface Loopback5" "vrf forwarding far" \
  "ip address 10.52.0.1 255.255.255.255" "ipv6 address 2001:db8:52::1/128" "router bgp 65001" "address-family ipv4 vrf far" "redistribute connected" "exit-address-family" \
  "address-family ipv6 vrf far" "redistribute connected" "exit-address-family" "end" | ip netns exec pe2 bgprouter cli -a /run/pe2.sock | grep "%" | grep -v "write memory"
printf '%s\n' "configure terminal" "vrf definition far" "vni 5500" "route-target both 65000:5500" "vni 6500 fabric-external" "route-target both 65000:6500 fabric-external" \
  "router bgp 65001" "address-family l2vpn evpn" "neighbor 10.91.9.10 peer-type fabric-external" "end" | bgprouter cli | grep "%" | grep -v "write memory"
check "EVPN is still in VPP" sh -c 'bgprouter cli -c "show dataplane" | grep -q "^EVPN: VPP"'
wait_for 60 "both VNIs are ready, in one table" sh -c 'o=$(bgprouter cli -c "show dataplane"); a=$(echo "$o" | awk "/^5500 +L3/ && /ready/ {print \$3}"); b=$(echo "$o" | awk "/^6500 +L3/ && /ready/ {print \$3}"); [ -n "$a" ] && [ "$a" = "$b" ]'
wait_for 60 "from fabric to fabric: host13 reaches the other side" ip netns exec host13 ping -c 2 -W 2 10.52.0.1
wait_for 30 "and over IPv6" ip netns exec host13 ping -6 -c 2 -W 2 2001:db8:52::1
vxto() { echo "vxlan_tunnel$($V show vxlan tunnel | sed -n "s/^\[\([0-9]*\)\].*dst $1 .* vni $2 .*/\1/p" | head -1)"; }
t=$(vxto 10.91.6.10 5500); u=$(vxto 10.91.9.10 6500); r5=$(rxc "$t"); t5=$(txc "$t"); r6=$(rxc "$u"); t6=$(txc "$u")
kern55() { cat /sys/class/net/l3vx5500/statistics/tx_packets /sys/class/net/l3vx6500/statistics/tx_packets | awk '{n += $1} END {print n+0}'; }
kbefore=$(kern55)
check "20 pings" ip netns exec host13 ping -c 20 -i 0.05 -W 2 10.52.0.1
check "VPP took them with VNI 5500 ($t rx +$(( $(rxc "$t") - r5 )), tx +$(( $(txc "$t") - t5 )))" [ $(( $(rxc "$t") - r5 )) -ge 20 -a $(( $(txc "$t") - t5 )) -ge 20 ]
check "and sent them with VNI 6500 ($u tx +$(( $(txc "$u") - t6 )), rx +$(( $(rxc "$u") - r6 )))" [ $(( $(txc "$u") - t6 )) -ge 20 -a $(( $(rxc "$u") - r6 )) -ge 20 ]
check "the kernel sent none of them" [ $(( $(kern55) - kbefore )) -lt 5 ]
printf '%s\n' "configure terminal" "vrf definition far" "no vni 6500 fabric-external" "end" | bgprouter cli >/dev/null
wait_for 30 "without the second VNI its domain leaves VPP" sh -c "! $V show vxlan tunnel | grep -q 'vni 6500 ' && ! ip link show l3vx6500 2>/dev/null"
printf '%s\n' "configure terminal" "router bgp 65001" "address-family l2vpn evpn" "no neighbor 10.91.9.10 peer-type fabric-external" "exit" "exit" "no vrf definition far" "end" | bgprouter cli >/dev/null
wait_for 60 "the VRF is gone, the others go on" sh -c '! ip link show far 2>/dev/null && ip netns exec host3 ping -c 2 -W 2 10.98.0.10 && ip netns exec host7 ping -c 2 -W 2 10.150.0.12'

echo "== Route churn =="
base=$(fib "Routes in VPP") # what came before may add or take a route meanwhile: a few more or less are no churn
for round in 1 2; do
  for i in $(seq 0 1999); do echo "route add 10.200.$((i/250)).$((i%250))/32 dev lo"; done | ip netns exec peer ip -batch -
  wait_for 90 "round $round: 2000 OSPF externals in VPP" sh -c "[ \$(bgprouter cli -c 'show dataplane vpp fib' | sed -n 's/^ *Routes in VPP: *\([0-9]*\).*/\1/p') -ge $((base + 2000)) ]"
  check "round $round: VPP's FIB has them" sh -c "$V show ip fib 10.200.7.249/32 | grep -q 10.91.2.10"
  for i in $(seq 0 1999); do echo "route del 10.200.$((i/250)).$((i%250))/32 dev lo"; done | ip netns exec peer ip -batch -
  wait_for 90 "round $round: withdrawn from VPP" sh -c "[ \$(bgprouter cli -c 'show dataplane vpp fib' | sed -n 's/^ *Routes in VPP: *\([0-9]*\).*/\1/p') -le $((base + 5)) ]"
  check "round $round: VPP's FIB lost them" sh -c "! $V show ip fib 10.200.7.249/32 | grep -q 10.91.2.10"
done
for i in $(seq 0 999); do printf 'route add 2001:db8:200::%x/128 dev lo\n' $i; done | ip netns exec peer ip -6 -batch -
wait_for 90 "IPv6: 1000 OSPFv3 externals in VPP" sh -c "[ \$(bgprouter cli -c 'show dataplane vpp fib' | sed -n 's/^ *Routes in VPP: *\([0-9]*\).*/\1/p') -ge $((base + 1000)) ]"
check "IPv6: VPP's FIB has them" sh -c "$V show ip6 fib 2001:db8:200::3e7/128 | grep -q 'fe80::.*host-veth2'"
for i in $(seq 0 999); do printf 'route del 2001:db8:200::%x/128 dev lo\n' $i; done | ip netns exec peer ip -6 -batch -
wait_for 90 "IPv6: withdrawn from VPP" sh -c "[ \$(bgprouter cli -c 'show dataplane vpp fib' | sed -n 's/^ *Routes in VPP: *\([0-9]*\).*/\1/p') -le $((base + 5)) ]"
check "IPv6: VPP's FIB lost them" sh -c "! $V show ip6 fib 2001:db8:200::3e7/128 | grep -q host-veth2"
check "no failed VPP writes" sh -c 'bgprouter cli -c "show dataplane vpp fib" | grep -q "Failed: *0"'

echo "== Alerts leave through a VPP port =="
mkdir -p /tmp/www/cgi-bin
printf '#!/bin/sh\ncat >>/tmp/hook.log\necho >>/tmp/hook.log\nprintf "Content-Type: text/plain\\r\\n\\r\\nok"\n' >/tmp/www/cgi-bin/hook
chmod +x /tmp/www/cgi-bin/hook
ip netns exec peer busybox httpd -p 10.91.2.10:8099 -h /tmp/www
bgprouter cli -c "configure terminal" -c "call-home" -c "hold-time 0" -c "group-delay 0" -c "profile LAB" \
  -c "destination address http http://10.91.2.10:8099/cgi-bin/hook" -c "subscribe-to-alert-group all" -c end >/dev/null
check "call-home test over the port's mirror" sh -c 'bgprouter cli -c "call-home test" | grep -q ": sent" && grep -q "Test message" /tmp/hook.log'

echo "== History graphs from VPP's counters =="
# packets a second out of vpp2: the highest the history recorded
hpps() { bgprouter cli -c "show history interface vpp2 packets last 10m" | awk '/Output packets/ {o=1} o && /lowest/ {v=$(NF-1); if ($NF ~ /^k/) v*=1000; print int(v); exit}'; }
bgprouter cli -c "configure terminal" -c "history" -c end >/dev/null
sleep 22 # two readings before the traffic
kbefore=$(cat /sys/class/net/vpp2/statistics/tx_packets)
ip netns exec host1 ping -c 2500 -i 0.01 -W 2 -q 10.99.0.1 >/dev/null
kafter=$(cat /sys/class/net/vpp2/statistics/tx_packets)
sleep 12
rate=$(hpps)
check "a flow VPP forwards is recorded (${rate:-0} packets/s out of vpp2, the kernel's mirror saw $((kafter - kbefore)))" [ "${rate:-0}" -ge 40 ]

echo "== VPP restart =="
gidx=$(cat /sys/class/net/vpp9/ifindex)
macs="$(portmac 1) $(portmac 2) $(portmac 3)"; t0=$(date +%s)
logn=$(wc -l </tmp/router.log)
kill -9 "$(pidof vpp)"
wait_for 90 "bgprouter starts VPP again" sh -c 'bgprouter cli -c "show dataplane" | grep -q "Starts: 2"'
wait_for 30 "reconciled against the new VPP" sh -c 'bgprouter cli -c "show dataplane vpp fib" | grep -q "Last reconcile"'
wait_for 30 "addresses back in VPP" sh -c "$V show interface address | grep -q 10.91.1.1/24"
wait_for 30 "addresses back on the mirrors" sh -c 'ip addr show vpp1 | grep -q 10.91.1.1/24'
check "the ports keep their MAC addresses, which the neighbours have cached" [ "$(portmac 1) $(portmac 2) $(portmac 3)" = "$macs" ]
wait_for 90 "OSPF comes back" sh -c 'bgprouter cli -c "show ip ospf neighbor" | grep -qi full'
wait_for 60 "forwarding comes back" ip netns exec host1 ping -c 2 -W 2 10.99.0.1
wait_for 60 "alert about VPP's crash, delivered once VPP forwards again" grep -q 'Component vpp has failed' /tmp/hook.log
wait_for 30 "VRF forwarding comes back" ip netns exec host3 ping -c 2 -W 2 10.97.0.1
wait_for 60 "OSPF in VRF red comes back" sh -c "bgprouter cli -c 'show ip ospf vrf red neighbor' | grep -qi full && $V show ip fib table 1001 10.97.5.1/32 | grep -q host-veth4"
wait_for 90 "the sham links come back" sh -c 'for f in ip ipv6; do bgprouter cli -c "show $f ospf vrf red sham-links" | grep -q FULL || exit 1; done'
wait_for 30 "and traffic of the far site" ip netns exec host3 ping -c 2 -W 2 10.97.9.1
wait_for 30 "IPv6 addresses back in VPP" sh -c "$V show interface address | grep -q 2001:db8:91:1::1/64"
wait_for 90 "OSPFv3 comes back" sh -c 'bgprouter cli -c "show ipv6 ospf neighbor" | grep -qi full'
wait_for 60 "IPv6 forwarding comes back" ip netns exec host1 ping -6 -c 2 -W 2 2001:db8:99::1
wait_for 30 "IPv6 VRF forwarding comes back" ip netns exec host3 ping -6 -c 2 -W 2 2001:db8:97::1
check "routes in VPP match the RIB again" sh -c 'o=$(bgprouter cli -c "show dataplane vpp fib"); w=$(echo "$o" | sed -n "s/^ *forwarded by VPP: *\([0-9]*\).*/\1/p"); k=$(echo "$o" | sed -n "s/^ *handed to the kernel: *\([0-9]*\).*/\1/p"); v=$(echo "$o" | sed -n "s/^ *Routes in VPP: *\([0-9]*\).*/\1/p"); [ $((w + k)) = "$v" ]'
echo "    main table, VRF, IPv4 and IPv6 forward again $(($(date +%s) - t0)) s after the kill"
sleep 21
rate=$(hpps)
check "VPP's counters started again at 0: no spike in the history (${rate:-0} packets/s)" [ "${rate:-0}" -ge 40 -a "${rate:-0}" -le 2000 ]
wait_for 60 "kernel fallback comes back" ip netns exec host1 ping -c 2 -W 2 10.95.0.10
wait_for 30 "kernel-mode port comes back" ip netns exec host1 ping -c 2 -W 2 10.96.0.10
wait_for 30 "leaked route comes back" ip netns exec host1 ping -c 2 -W 2 10.94.0.10
wait_for 90 "BGP unnumbered comes back" sh -c 'bgprouter cli -c "show bgp neighbors vpp8" | grep -q "BGP state = Established"'
wait_for 30 "IPv4 over the unnumbered link comes back" ip netns exec host1 ping -c 2 -W 2 10.99.8.1
wait_for 90 "BGP with keys comes back, default table" kup ""
wait_for 60 "BGP with keys comes back, VRF red" kup " vrf red"
wait_for 60 "GRE tunnel comes back" ip netns exec host1 ping -c 2 -W 2 10.202.0.1
wait_for 60 "WireGuard tunnel comes back" ip netns exec host1 ping -c 2 -W 2 10.201.0.1
wait_for 60 "EVPN L2 comes back" ip netns exec host7 ping -c 2 -W 2 10.150.0.8
wait_for 60 "EVPN type-5 comes back" ip netns exec host3 ping -c 2 -W 2 10.98.0.10
wait_for 30 "EVPN type-5 IPv6 comes back" ip netns exec host4 ping -6 -c 2 -W 2 2001:db8:98::10
wait_for 30 "MACs learned again after the restart" sh -c "$V show l2fib all | grep 02:aa:00:00:00:07 | grep -q host-veth7"
wait_for 30 "IRB comes back" ip netns exec host8 ping -c 2 -W 2 10.150.0.1
check "switch ports: the mirrors are new devices" [ "$(cat /sys/class/net/vpp9/ifindex)" != "$gidx" ]
wait_for 20 "they are back in the switch, in VLAN 30" sh -c 'for p in vpp9 vpp10; do ip link show $p | grep -q "master sw0" && bridge vlan show dev $p | grep -q " 30 PVID" || exit 1; done'
wait_for 20 "the LAN guard is on them" sh -c 'tc filter show dev vpp9 ingress | grep -q bgprouter_guard && tc filter show dev vpp10 ingress | grep -q bgprouter_guard'
wait_for 30 "host10 works without a new lease" reach host10
spoofing "after the restart"

DIAG=

echo "== IPv4 over IPv6 and 6rd: tunnels of the kernel =="
# prov is a provider: NAT64 and MAP border relay (bgprouter), AFTR (ip6tnl), 6rd relay (sit);
# behind it inet4 with 198.51.100.1-4 and 2001:db8:12::7
ip netns add inet4
ip link add n0 netns prov type veth peer name eth0 netns inet4
ip netns exec prov sh -c 'ip addr add 203.0.114.1/24 dev n0; ip -6 addr add 2001:db8:12:1::1/64 dev n0 nodad; ip link set n0 up
  ip link add aftr type ip6tnl mode ipip6 local 2001:db8:91:12::10 remote 2001:db8:91:12::1 encaplimit none && ip link set aftr up && ip route add 10.91.1.0/24 dev aftr
  ip link add rd type sit mode ip6ip local 10.91.12.10 6rd-prefix 2001:db8:6000::/36 6rd-relay_prefix 10.0.0.0/8 ttl 64 && ip link set rd up && ip -6 route add 2001:db8:6000::/36 dev rd
  ip route add 198.51.100.0/24 via 203.0.114.10; ip -6 route add 2001:db8:12::7/128 via 2001:db8:12:1::10
  sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1'
ip netns exec inet4 sh -c 'sysctl -qw net.ipv6.conf.all.disable_ipv6=0; ip link set lo up; ip addr add 203.0.114.10/24 dev eth0; ip -6 addr add 2001:db8:12:1::10/64 dev eth0 nodad; ip link set eth0 up
  for i in 1 2 3 4; do ip addr add 198.51.100.$i/32 dev lo; done; ip -6 addr add 2001:db8:12::7/128 dev lo
  ip route add default via 203.0.114.1; ip -6 route add default via 2001:db8:12:1::1'
printf 'accesslab %.0s' $(seq 300000) >/tmp/blob
ip netns exec inet4 sh -c 'while true; do nc -l -p 81 -N </tmp/blob; done' >/dev/null 2>&1 &
mapdom='nat64 map-t domain 1
 default-mapping-rule 2001:db8:cc:1::/64
 basic-mapping-rule
  ipv6-prefix 2001:db8:100::/48
  ipv4-prefix 192.0.3.0/28
  port-parameters share-ratio 16 start-port 1024
nat64 map-e domain 1
 border-relay 2001:db8:cc::1
 basic-mapping-rule
  ipv6-prefix 2001:db8:100::/48
  ipv4-prefix 192.0.3.16/28
  port-parameters share-ratio 16 start-port 1024'
cat >/tmp/prov.cfg <<CFG
hostname prov
router-id 10.91.12.10
api socket /run/prov.sock
ipv6 local pool CUST 2001:db8:7000::/40 56
ipv6 dhcp pool eth0
 prefix-delegation pool CUST lifetime 900 600
ip routing
ipv6 unicast-routing
$mapdom
interface eth0
 ip address 10.91.12.10/24
 ipv6 address 2001:db8:91:12::10/64
 nat64 enable
interface n0
 ip address 203.0.114.1/24
 ipv6 address 2001:db8:12:1::1/64
 nat64 enable
interface Tunnel1
 tunnel mode nat64 map-t
 tunnel source eth0
 tunnel map domain 1
 tunnel map border-relay
interface Tunnel2
 tunnel mode map-e
 tunnel source eth0
 tunnel map domain 1
 tunnel map border-relay
!
ipv6 access-list CUST
 permit ipv6 2001:db8::/32 any
!
nat64 prefix stateful 2001:db8:64::/96
nat64 v6v4 list CUST interface n0 overload
ip route 198.51.100.0/24 203.0.114.10
ipv6 route ::/0 2001:db8:91:12::1
end
CFG
ip netns exec prov bgprouter -config /tmp/prov.cfg >/tmp/prov.log 2>&1 &
kmode() { cli "show dataplane" | grep "^vpp12 " | grep -q "$1"; }
fetch() { [ "$(ip netns exec host1 timeout 30 nc -w 5 "$1" 81 </dev/null | md5sum)" = "$(md5sum </tmp/blob)" ]; }
wait_for 10 "vpp12 is a port of VPP" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp12 " | grep -qv kernel'
printf '%s\n' "configure terminal" "interface Tunnel64" "ip address 192.0.0.1 255.255.255.255" "tunnel mode nat64 clat" "tunnel source vpp12" \
  "tunnel nat64 prefix 2001:db8:64::/96" "tunnel clat source 2001:db8:c1a7::/96" exit "ip route 198.51.100.1 255.255.255.255 Tunnel64" \
  "ipv6 route 2001:db8:64::/96 2001:db8:91:12::10" end | bgprouter cli >/tmp/access.out 2>&1
wait_for 20 "464XLAT: its source port goes to kernel mode, with the reason" kmode "source of Tunnel64: tunnel mode nat64 clat (runs in the kernel)"
wait_for 60 "464XLAT: host1, on a port of VPP, reaches an IPv4 host" ip netns exec host1 ping -c 2 -W 2 198.51.100.1
check "464XLAT: 3 MB of TCP, intact" fetch 198.51.100.1
printf '%s\n' "configure terminal" "interface Tunnel65" "tunnel mode ds-lite" "tunnel source vpp12" "tunnel destination 2001:db8:91:12::10" \
  exit "ip route 198.51.100.2 255.255.255.255 Tunnel65" end | bgprouter cli >>/tmp/access.out 2>&1
wait_for 30 "DS-Lite: host1 reaches an IPv4 host" ip netns exec host1 ping -c 2 -W 2 198.51.100.2
check "DS-Lite: 3 MB of TCP, intact" fetch 198.51.100.2
{ echo "configure terminal"; echo "$mapdom"; printf '%s\n' exit exit "interface Tunnel66" "tunnel mode nat64 map-t" "tunnel source vpp12" "tunnel map domain 1" \
  "tunnel map end-user-prefix 2001:db8:100:3400::/56" exit "interface Tunnel67" "tunnel mode map-e" "tunnel source vpp12" "tunnel map domain 1" \
  "tunnel map end-user-prefix 2001:db8:100:3400::/56" exit "ip route 198.51.100.3 255.255.255.255 Tunnel66" "ip route 198.51.100.4 255.255.255.255 Tunnel67" \
  "ipv6 route 2001:db8:cc::/48 2001:db8:91:12::10" end; } | bgprouter cli >>/tmp/access.out 2>&1
wait_for 30 "MAP-T: host1 reaches an IPv4 host" ip netns exec host1 ping -c 2 -W 2 198.51.100.3
check "MAP-T: 3 MB of TCP, intact" fetch 198.51.100.3
wait_for 30 "MAP-E: host1 reaches an IPv4 host" ip netns exec host1 ping -c 2 -W 2 198.51.100.4
check "MAP-E: 3 MB of TCP, intact" fetch 198.51.100.4
printf '%s\n' "configure terminal" "ipv6 general-prefix ISP 6rd Tunnel68" "interface Tunnel68" "tunnel mode ipv6ip 6rd" "tunnel source vpp12" \
  "tunnel 6rd prefix 2001:db8:6000::/36" "tunnel 6rd ipv4 prefix-len 8" "tunnel 6rd br 10.91.12.10" exit "interface k5" "ipv6 address ISP ::1:0:0:0:1/64" \
  exit "ipv6 route 2001:db8:12::7/128 Tunnel68" end | bgprouter cli >>/tmp/access.out 2>&1
# 2001:db8:6000::/36 and 91.12.1: 2001:db8:65b0:c010::/60
wait_for 20 "6rd: k5 has an address from the customer's prefix" sh -c 'ip -6 addr show dev k5 | grep -q 2001:db8:65b0:c011::1/64'
ip netns exec host5 ip -6 addr add 2001:db8:65b0:c011::10/64 dev eth0 nodad
wait_for 30 "6rd: host5 reaches an IPv6 host through the relay" ip netns exec host5 ping -6 -c 2 -W 2 -I 2001:db8:65b0:c011::10 2001:db8:12::7
# the same prefix on a port of VPP: VPP gets the address and goes on forwarding the port
printf '%s\n' "configure terminal" "interface vpp1" "ipv6 address ISP ::2:0:0:0:1/64" end | bgprouter cli >>/tmp/access.out 2>&1
wait_for 20 "general prefix: vpp1's address is on the mirror" sh -c 'ip -6 addr show dev vpp1 | grep -q 2001:db8:65b0:c012::1/64'
wait_for 10 "and in VPP" sh -c "$V show interface address | grep -q 2001:db8:65b0:c012::1/64"
check "vpp1 is still forwarded by VPP" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp1 " | grep -qv kernel'
printf '%s\n' "configure terminal" "interface vpp1" "no ipv6 address ISP ::2:0:0:0:1/64" end | bgprouter cli >>/tmp/access.out 2>&1
wait_for 20 "removed: gone from the mirror and from VPP" sh -c "! ip -6 addr show dev vpp1 | grep -q 2001:db8:65b0 && ! $V show interface address | grep -q 2001:db8:65b0"
[ -s /tmp/access.out ] && sed 's/^/    config: /' /tmp/access.out | grep -i "%\|error\|invalid" | head
printf '%s\n' "configure terminal" "interface k5" "no ipv6 address ISP ::1:0:0:0:1/64" exit "no interface Tunnel64" "no interface Tunnel65" "no interface Tunnel66" "no interface Tunnel67" "no interface Tunnel68" \
  "no ipv6 general-prefix ISP" end | bgprouter cli >/dev/null 2>&1
wait_for 30 "without the tunnels vpp12 is a port of VPP again" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp12 " | grep -qv kernel'
check "and works" ping -c 2 -W 2 10.91.12.10

echo "== Delegated prefix on a LAN port of VPP =="
# prov delegates a /56 to the router on vpp12; vpp1, a port VPP forwards, takes subnet 7
ip netns exec peer ip -6 route add 2001:db8:7000::/40 via 2001:db8:91:2::1
printf '%s\n' "configure terminal" "interface vpp12" "ipv6 dhcp client pd hint ::/56" exit "interface vpp1" "ipv6 address dhcp-pd subnet-id 7" end | bgprouter cli
pd_addr() { ip -6 addr show dev vpp1 | sed -n 's/.* \(2001:db8:70[0-9a-f:]*7::1\)\/64.*/\1/p'; }
wait_for 40 "vpp1's mirror has the delegated address" sh -c 'ip -6 addr show dev vpp1 | grep -q "2001:db8:70.*7::1/64"'
A=$(pd_addr); LANH=${A%1}10
echo "    $A"
check "vpp1 is still forwarded by VPP" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp1 " | grep -qv kernel'
wait_for 10 "VPP has the address" sh -c "$V show interface address | grep -q '$A/64'"
ip netns exec host1 ip -6 addr add "$LANH/64" dev eth0 nodad
check "host1 reaches the router at it" ip netns exec host1 ping -6 -c 3 -W 2 -I "$LANH" "$A"
wait_for 10 "peer reaches host1's delegated address" ip netns exec peer ping -6 -c 1 -W 2 "$LANH"
kbefore=$(cat /sys/class/net/vpp1/statistics/tx_packets)
check "50 pings into the delegated prefix" ip netns exec peer ping -6 -c 50 -i 0.05 -W 2 -q "$LANH"
kafter=$(cat /sys/class/net/vpp1/statistics/tx_packets)
check "the kernel did not forward them (mirror vpp1 tx +$((kafter - kbefore)), under 20)" [ $((kafter - kbefore)) -lt 20 ]
kill -9 "$(pidof vpp)"
wait_for 90 "VPP is killed and started again" sh -c 'bgprouter cli -c "show dataplane" | grep -q "Starts: 3"'
wait_for 30 "the delegated address is back in VPP" sh -c "$V show interface address | grep -q '$A/64'"
wait_for 30 "and on the mirror, with the rest of its lifetime" sh -c "ip -6 addr show dev vpp1 | grep -A1 '$A/64' | grep -q 'valid_lft [0-9]*sec'"
wait_for 60 "peer reaches host1's delegated address again" ip netns exec peer ping -6 -c 2 -W 2 "$LANH"
printf '%s\n' "configure terminal" "interface vpp1" "no ipv6 address dhcp-pd subnet-id 7" exit "interface vpp12" "no ipv6 dhcp client pd" end | bgprouter cli
wait_for 30 "without the client the address is gone from the mirror and from VPP" sh -c "! ip -6 addr show dev vpp1 | grep -q '$A/64' && ! $V show interface address | grep -q '$A/64'"
ip netns exec host1 ip -6 addr del "$LANH/64" dev eth0
wait_for 30 "vpp12 is a port of VPP again" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp12 " | grep -qv kernel'
wait_for 60 "and forwards" ip netns exec host1 ping -c 2 -W 2 10.99.0.1

echo "== LISP beside VPP =="
# the kernel encapsulates and decapsulates (lisp_dp.go): the ports of the EIDs and of the
# locators go to it. host1's network is the site here, 10.77.0.0/24 the one of prov
ip netns exec prov ip route del 10.91.1.0/24 # the way back of DS-Lite: a specific route goes before LISP
lispsite() { # LOCATOR SITE OTHER-SITE OTHER-LOCATOR
  printf '%s\n' "configure terminal" "router lisp" "locator-set L" "$1 priority 1 weight 1" exit "instance-id 0" "service ipv4" "eid-table default" itr etr \
    "database-mapping $2 locator-set L" "map-cache $3 $4 priority 1 weight 1" end
}
printf '%s\n' "configure terminal" "interface Loopback7" "ip address 10.77.0.1 255.255.255.0" end | BGPROUTER_API=/run/prov.sock bgprouter cli
lispsite 10.91.12.10 10.77.0.0/24 10.91.1.0/24 10.91.12.1 | BGPROUTER_API=/run/prov.sock bgprouter cli
lispsite 10.91.12.1 10.91.1.0/24 10.77.0.0/24 10.91.12.10 | bgprouter cli
wait_for 30 "the ports go to kernel mode, with the reason" kmode "LISP (tunnels in the kernel)"
wait_for 60 "host1 reaches the other site" ip netns exec host1 ping -c 2 -W 2 10.77.0.1
wait_for 20 "through the tunnel" sh -c "bgprouter cli -c 'show ip lisp map-cache' | grep -A9 '^10.77.0.0/24' | grep -q 'Encapsulated: [1-9]'"
printf '%s\n' "configure terminal" "no router lisp" end | bgprouter cli
wait_for 60 "without LISP vpp1 and vpp12 are ports of VPP again" sh -c 'o=$(bgprouter cli -c "show dataplane"); echo "$o" | grep "^vpp1 " | grep -qv kernel && echo "$o" | grep "^vpp12 " | grep -qv kernel'
wait_for 60 "and VPP forwards" ip netns exec host1 ping -c 2 -W 2 10.99.0.1

echo "== API against VPP 26.10 =="
out=$(VPP_API_SOCK=/run/bgprouter/vpp/api.sock VPP_CLI_SOCK=/run/bgprouter/vpp/cli.sock VPP_LIVE_ROUTES=100000 \
  vpptest -test.run 'TestVPPAPILive$' -test.v -test.count=1 2>&1)
echo "$out" | grep -E 'API:|vppctl:|lcp pairs' | sed 's/^/    /'
check "codec and client against real VPP (100000 routes, MPLS)" sh -c "echo '$out' | grep -q '^--- PASS: TestVPPAPILive'"
out=$(VPP_API_SOCK=/run/bgprouter/vpp/api.sock VPP_CLI_SOCK=/run/bgprouter/vpp/cli.sock vpptest -test.run 'TestVPPLinkEventsLive$' -test.v -test.count=1 2>&1)
echo "$out" | grep -E 'vpp_live_test' | sed 's/^/    /'
check "link events of real VPP" sh -c "echo '$out' | grep -q '^--- PASS: TestVPPLinkEventsLive'"

echo "== Logs =="
check "no router errors before the forced VPP restart" no sh -c "head -n $logn /tmp/router.log | grep -E 'level=ERROR'"
check "after it, only the expected one (vpp exited: signal: killed)" no sh -c "tail -n +$((logn + 1)) /tmp/router.log | grep -E 'level=ERROR' | grep -v 'component=vpp err=\"vpp exited: signal: killed\"'"
grep 'level=ERROR' /tmp/router.log | head -20 | sed 's/^/    error: /'
grep -E 'WARN|ERROR' /tmp/router.log | head -20 | sed 's/^/    log: /'
cli "show dataplane vpp fib" | sed 's/^/    /'

echo "== An Ethernet segment moves EVPN to the kernel =="
printf 'configure terminal\ninterface po1\nevpn ethernet-segment 1\nexit\nl2vpn evpn ethernet-segment 1\nidentifier type 3 system-mac 0200.0000.0a01\nend\n' | bgprouter cli >/dev/null
wait_for 60 "show dataplane names the reason" sh -c 'bgprouter cli -c "show dataplane" | grep "^EVPN: kernel" | grep -q "Ethernet segments"'
wait_for 90 "host7 reaches host8 through the kernel's VXLAN device" sh -c 'ip link show vxlan10100 && ip netns exec host7 ping -c 2 -W 2 10.150.0.8'
printf 'configure terminal\ninterface po1\nno evpn ethernet-segment 1\nexit\nno l2vpn evpn ethernet-segment 1\nend\n' | bgprouter cli >/dev/null
wait_for 90 "without the segment EVPN is back in VPP" sh -c 'bgprouter cli -c "show dataplane" | grep -q "^EVPN: VPP" && ip netns exec host7 ping -c 2 -W 2 10.150.0.8'

echo "== An anycast gateway moves EVPN to the kernel =="
printf 'configure terminal\nfabric forwarding anycast-gateway-mac 0200.5e00.0001\ninterface br10100\nfabric forwarding mode anycast-gateway\nend\n' | bgprouter cli >/dev/null
wait_for 60 "show dataplane names the reason" sh -c 'bgprouter cli -c "show dataplane" | grep "^EVPN: kernel" | grep -q "anycast gateways"'
wait_for 90 "host7 reaches host8 through the kernel's VXLAN device" sh -c 'ip link show vxlan10100 && ip netns exec host7 ping -c 2 -W 2 10.150.0.8'
wait_for 30 "host7 reaches the gateway, which has the fabric's MAC" sh -c 'ip netns exec host7 ip neigh flush all; ip netns exec host7 ping -c 2 -W 2 10.150.0.1 && ip netns exec host7 ip neigh show 10.150.0.1 | grep 02:00:5e:00:00:01'
wait_for 30 "FRR has host7 with its address" sh -c "$FV -c 'show evpn arp-cache vni 10100' | grep '10.150.0.7 .*remote.*10.91.6.1'"
printf 'configure terminal\ninterface br10100\nno fabric forwarding mode anycast-gateway\nend\n' | bgprouter cli >/dev/null
wait_for 90 "without it EVPN is back in VPP" sh -c 'bgprouter cli -c "show dataplane" | grep -q "^EVPN: VPP" && ip netns exec host7 ping -c 2 -W 2 10.150.0.8 && ip netns exec host7 ping -c 2 -W 2 10.150.0.1'

echo "== A VNI joined to another VXLAN fabric moves EVPN to the kernel =="
# the second fabric has no VTEP here (two fabrics with traffic: lab/evpnsites); this router's own
# side of the bridge domain goes on
printf 'configure terminal\nl2vpn evpn\nvni 10100\nno member interface vpp7\nroute-target both 65200:20100 stitching\nstitching vni 20100\nexit\nexit\nbridge-domain 10\nmember vpp7\nmember vni 10100\nend\n' | bgprouter cli | grep '%'
wait_for 60 "show dataplane names the reason" sh -c 'bgprouter cli -c "show dataplane" | grep "^EVPN: kernel" | grep -q "joined to another VXLAN fabric"'
wait_for 90 "host7 reaches host8 through the kernel's VXLAN device" sh -c 'ip link show vxlan10100 && ip netns exec host7 ping -c 2 -W 2 10.150.0.8'
wait_for 30 "the device of the other fabric is in the bridge" sh -c 'ip link show master l2bd10 | grep -q vxlan20100s'
printf 'configure terminal\nno bridge-domain 10\nl2vpn evpn\nvni 10100\nno route-target both 65200:20100 stitching\nno stitching vni 20100\nmember interface vpp7\nend\n' | bgprouter cli | grep '%'
wait_for 90 "without it EVPN is back in VPP" sh -c 'bgprouter cli -c "show dataplane" | grep -q "^EVPN: VPP"'
wait_for 60 "and forwards there" ip netns exec host7 ping -c 2 -W 2 10.150.0.8
check "the device of the other fabric is gone" no ip link show vxlan20100s

echo "== A crypto map puts its port in kernel mode =="
cmkeys="crypto ikev2 keyring CM|peer x|address 10.91.9.0 255.255.255.0|pre-shared-key lab-key-0123456789-abcdef|crypto ikev2 profile CM|match identity remote address 10.91.9.0 255.255.255.0|authentication local pre-share|authentication remote pre-share|keyring local CM"
echo "configure terminal|interface Loopback9|ip address 10.84.0.1 255.255.255.0|ip route 10.91.1.0 255.255.255.0 10.91.9.1|ip access-list extended CM|permit ip 10.84.0.0 0.0.0.255 10.91.1.0 0.0.0.255|$cmkeys|crypto map CM 10 ipsec-isakmp|match address CM|set peer 10.91.9.1|set ikev2-profile CM|interface eth0|ip address 10.91.9.10 255.255.255.0|crypto map CM|end" |
  tr '|' '\n' | ip netns exec pe2 bgprouter cli -a /run/pe2.sock | grep '%.*reject'
echo "configure terminal|ip route 10.84.0.0 255.255.255.0 10.91.9.10|ip access-list extended CM|permit ip 10.91.1.0 0.0.0.255 10.84.0.0 0.0.0.255|$cmkeys|crypto map CM 10 ipsec-isakmp|match address CM|set peer 10.91.9.10|set ikev2-profile CM|interface vpp11|crypto map CM|end" |
  tr '|' '\n' | bgprouter cli | grep '%.*reject'
wait_for 30 "show dataplane names the reason" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp11" | grep -q "kernel (crypto map (IPsec runs in the kernel)"'
wait_for 30 "host1, behind a VPP port, reaches the peer's network" ip netns exec host1 ping -c 2 -W 1 10.84.0.1
# Counted at the other end: VPP's sending on veth11 does not show in a capture there, and a
# capture on the receiver shows each packet again after decryption.
ip netns exec pe2 nft -f - <<'X'
table ip cmcount {
  chain in {
    type filter hook prerouting priority -500
    iifname "eth0" ip saddr 10.91.9.1 ip protocol esp counter comment "esp"
    iifname "eth0" ip saddr 10.91.1.0/24 ip daddr 10.84.0.0/24 meta ipsec missing counter comment "clear"
  }
}
X
ip netns exec host1 ping -c 5 -i 0.2 -W 1 10.84.0.1 >/dev/null
cmcount=$(ip netns exec pe2 nft list table ip cmcount); ip netns exec pe2 nft delete table ip cmcount
check "encrypted on the wire" sh -c 'echo "$1" | grep esp | grep -q "packets [1-9]" && echo "$1" | grep clear | grep -q "packets 0 "' - "$cmcount"
echo "$cmcount" | grep counter | sed 's/^ */    /'
check "the other end can begin" sh -c 'bgprouter cli -c "clear crypto sa map CM"; for i in 1 2 3 4 5; do ip netns exec pe2 ping -c 1 -W 1 -I 10.84.0.1 10.91.1.10 && exit 0; done; exit 1'
printf 'configure terminal\ninterface vpp11\nno crypto map\nend\n' | bgprouter cli >/dev/null
wait_for 60 "without the map the port is VPP's again" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp11" | grep -qv kernel'

echo "== Ethernet OAM puts its port in kernel mode =="
cfmlines="ethernet cfm global|ethernet cfm domain LINK level 0|service P port|continuity-check|continuity-check interval 1s"
echo "configure terminal|$cfmlines|interface eth0|ethernet cfm mep domain LINK mpid 2 port|end" | tr '|' '\n' | ip netns exec pe2 bgprouter cli -a /run/pe2.sock | grep '%.*reject'
echo "configure terminal|$cfmlines|interface vpp11|ethernet cfm mep domain LINK mpid 1 port|end" | tr '|' '\n' | bgprouter cli | grep '%.*reject'
wait_for 30 "show dataplane names the reason" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp11" | grep -q "kernel (Ethernet CFM"'
wait_for 30 "the MEPs of both ends hear each other" sh -c 'bgprouter cli -c "show ethernet cfm maintenance-points remote" | tr -s " " | grep -q "^2 LINK P port .* vpp11 up" && ip netns exec pe2 bgprouter cli -a /run/pe2.sock -c "show ethernet cfm maintenance-points remote" | tr -s " " | grep -q "^1 LINK P port .* up"'
check "ping ethernet from the VPP port" sh -c 'bgprouter cli -c "ping ethernet mpid 2 domain LINK port repeat 3 timeout 1" | grep "(3/3)"'
check "host1 reaches the other end meanwhile" ip netns exec host1 ping -c 2 -W 2 10.91.9.1
printf 'configure terminal\nno ethernet cfm global\nend\n' | bgprouter cli >/dev/null
wait_for 60 "without it the port is VPP's again" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp11" | grep -qv kernel'

echo "== link OAM puts its port in kernel mode =="
printf 'configure terminal\ninterface eth0\nethernet oam\nend\n' | ip netns exec pe2 bgprouter cli -a /run/pe2.sock | grep '%.*reject'
printf 'configure terminal\ninterface vpp11\nethernet oam\nend\n' | bgprouter cli | grep '%.*reject'
wait_for 30 "show dataplane names the reason" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp11" | grep -q "kernel (link OAM"'
wait_for 30 "both ends have a session" sh -c 'bgprouter cli -c "show ethernet oam summary" | grep "^vpp11" | grep -q operational'
printf 'configure terminal\ninterface vpp11\nno ethernet oam\nend\n' | bgprouter cli >/dev/null
wait_for 60 "without it the port is VPP's again" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp11" | grep -qv kernel'

echo "== ring protection puts its ports in kernel mode =="
printf 'configure terminal\nethernet ring g8032 R\nport0 interface vpp11\nend\n' | bgprouter cli | grep '%.*reject'
wait_for 30 "show dataplane names the reason" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp11" | grep -q "kernel (ring protection"'
printf 'configure terminal\nno ethernet ring g8032 R\nend\n' | bgprouter cli >/dev/null
wait_for 60 "without it the port is VPP's again" sh -c 'bgprouter cli -c "show dataplane" | grep "^vpp11" | grep -qv kernel'

# HOLD=1 keeps the lab up after the checks, for debugging:
# docker run -d --privileged --network none -e HOLD=1 bgplab-vpp, then docker exec
if [ -n "$HOLD" ]; then sleep infinity; fi

#!/bin/sh
# Kernel VXLAN data plane for FRR (FRR's zebra discovers it; bgpd advertises it),
# plus an EVPN test host in network namespace "host2" behind access port h2.
set -e
ip link add br10100 type bridge
ip link add vxlan10100 type vxlan id 10100 local 10.91.4.3 dstport 4789 nolearning
ip netns add host2
ip link add h2 type veth peer name eth0 netns host2
ip netns exec host2 ip addr add 192.168.100.12/24 dev eth0
ip netns exec host2 ip link set eth0 mtu 1450 up
ip netns exec host2 ip link set lo up
ip link set vxlan10100 master br10100
ip link set h2 master br10100
ip link set h2 up
ip link set vxlan10100 up
ip link set br10100 up
# VRF "red" with L3VNI 5000 (EVPN type-5, symmetric IRB) and test host
# "host4" (10.200.2.10, 2001:db8:200:2::10) routed by the VRF.
ip link add red type vrf table 1001
ip link set red up
# The L3VNI devices come only after bgpd has read "router bgp 65004 vrf red": when zebra
# reports L3VNI 5000 first, FRR 10.2.1 sometimes creates a second, automatic BGP instance
# "red" (show bgp vrfs lists it twice) and binds the VNI to it. That instance has no route
# targets and no redistribution, so type-5 for 10.200.2.0/24 is never originated.
# On some starts zebra did not have "vrf red / vni 5000" of its configuration when the devices
# came, and 5000 stayed a layer 2 VNI: "show vrf vni" was empty. So wait for it too, and type the
# line again when it does not come.
l3vni() {
  i=0
  until vtysh -c "show bgp vrfs" 2>/dev/null | grep -q " red "; do
    i=$((i+1)); [ $i -gt 120 ] && { echo "setup: bgpd never configured vrf red" >&2; break; }
    sleep 0.5
  done
  i=0
  until vtysh -c "show vrf vni" 2>/dev/null | grep -Eq "^red +5000 "; do
    i=$((i+1)); [ $i -gt 60 ] && { echo "setup: zebra has no L3VNI for vrf red" >&2; break; }
    [ $((i % 10)) = 0 ] && { echo "setup: zebra lost the L3VNI of vrf red: once more" >&2; vtysh -c "configure terminal" -c "vrf red" -c "no vni 5000" -c "vni 5000" >&2; }
    sleep 0.5
  done
  ip link add br5000 type bridge
  ip link set br5000 master red addrgenmode none
  ip link add vxlan5000 type vxlan id 5000 local 10.91.4.3 dstport 4789 nolearning
  ip link set vxlan5000 master br5000 addrgenmode none
  ip link set vxlan5000 up
  ip link set br5000 up
}
l3vni &
ip netns add host4
ip link add h4 type veth peer name eth0 netns host4
ip link set h4 master red
ip addr add 10.200.2.1/24 dev h4
ip -6 addr add 2001:db8:200:2::1/64 dev h4 nodad
ip link set h4 up
ip netns exec host4 ip addr add 10.200.2.10/24 dev eth0
ip netns exec host4 ip -6 addr add 2001:db8:200:2::10/64 dev eth0 nodad
ip netns exec host4 ip link set eth0 mtu 1400 up
ip netns exec host4 ip link set lo up
ip netns exec host4 ip route add default via 10.200.2.1
ip netns exec host4 ip -6 route add default via 2001:db8:200:2::1
exec /sbin/tini -- /usr/lib/frr/docker-start

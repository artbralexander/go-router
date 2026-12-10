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
ip link add br5000 type bridge
ip link set br5000 master red addrgenmode none
ip link add vxlan5000 type vxlan id 5000 local 10.91.4.3 dstport 4789 nolearning
ip link set vxlan5000 master br5000 addrgenmode none
ip link set vxlan5000 up
ip link set br5000 up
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

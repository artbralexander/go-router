#!/bin/sh
# Local "customer" prefixes on the Go router, announced by every protocol.
ip addr add 172.16.0.1/24 dev lo 2>/dev/null
ip -6 addr add 2001:db8:172::1/64 dev lo 2>/dev/null

# EVPN test host: network namespace "host1" behind access port h1 (VNI 10100).
if [ -n "$EVPN_HOST" ]; then
  ip netns add host1 2>/dev/null
  ip link add h1 type veth peer name eth0 netns host1 2>/dev/null
  ip netns exec host1 ip addr add "$EVPN_HOST" dev eth0
  ip netns exec host1 ip link set eth0 mtu 1450 up
  ip netns exec host1 ip link set lo up
  ip link set h1 up
fi
# VRF "red" (EVPN type-5) test host "host3" behind h5, and the VRF "blue"
# (MPLS VPN) customer interface blue0. The router puts them into the VRFs.
ip netns add host3 2>/dev/null
ip link add h5 type veth peer name eth0 netns host3 2>/dev/null
ip netns exec host3 ip addr add 10.200.1.10/24 dev eth0
ip netns exec host3 ip -6 addr add 2001:db8:200:1::10/64 dev eth0 nodad
ip netns exec host3 ip link set eth0 mtu 1400 up
ip netns exec host3 ip link set lo up
ip netns exec host3 ip route add default via 10.200.1.1
ip netns exec host3 ip -6 route add default via 2001:db8:200:1::1
ip link set h5 up
# Multicast source host "msrc" (PIM lab): 10.95.0.100 behind ms0 (10.95.0.1).
ip netns add msrc 2>/dev/null
ip link add ms0 type veth peer name eth0 netns msrc 2>/dev/null
ip addr add 10.95.0.1/24 dev ms0 2>/dev/null
ip link set ms0 up
ip netns exec msrc ip addr add 10.95.0.100/24 dev eth0
ip netns exec msrc ip link set eth0 up
ip netns exec msrc ip link set lo up
ip netns exec msrc ip route add default via 10.95.0.1
ip link add blue0 type dummy 2>/dev/null
ip link set blue0 up
# run from a writable copy so "configure terminal" / the web UI can save changes
mkdir -p /var/lib/bgprouter
cp /etc/bgprouter/config.json /var/lib/bgprouter/config.json
exec bgprouter -config /var/lib/bgprouter/config.json "$@"

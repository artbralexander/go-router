#!/bin/sh
# Scenario D's router container: a host behind lan0, and the configuration kept in
# the volume at /var/lib/bgprouter, which survives the container ("reboot").
ip link set lo up
ip netns add host
ip link add lan0 type veth peer name eth0 netns host
ip link set lan0 up
ip netns exec host ip link set lo up
ip netns exec host ip link set eth0 up
ip netns exec host ip addr add 10.77.0.10/24 dev eth0
ip netns exec host ip addr add 10.77.1.10/24 dev eth0
# the commit-confirm checks add 10.77.2.1/24 as a secondary address on lan0
ip netns exec host ip route add 10.77.2.0/24 dev eth0
ip link add dummy9 type dummy
ip link set dummy9 up
mkdir -p /var/lib/bgprouter
[ -f /var/lib/bgprouter/router.conf ] || cat >/var/lib/bgprouter/router.conf <<'CFG'
hostname qa-rec
router-id 10.77.0.1
interface lan0
 ip address 10.77.0.1 255.255.255.0
!
ip route 10.99.0.0 255.255.0.0 10.77.0.10
CFG
exec bgprouter -config /var/lib/bgprouter/router.conf

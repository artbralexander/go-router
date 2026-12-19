#!/bin/sh
# The router of lab/cfgmgmt/verify.sh: a management host in the namespace "mgmt" behind
# lan0, and the configuration in the volume at /var/lib/bgprouter, which survives the
# container ("reboot").
ip link set lo up
ip netns add mgmt
ip link add lan0 type veth peer name eth0 netns mgmt
ip link set lan0 up
ip netns exec mgmt ip link set lo up
ip netns exec mgmt ip link set eth0 up
ip netns exec mgmt ip addr add 10.88.0.10/24 dev eth0
mkdir -p /var/lib/bgprouter
[ -f /var/lib/bgprouter/router.conf ] || cat >/var/lib/bgprouter/router.conf <<'CFG'
hostname cm
router-id 10.88.0.1
ip http server 10.88.0.1:8080
username admin secret labpass
interface lan0
 ip address 10.88.0.1 255.255.255.0
 ip ospf 1 area 0.0.0.0
 ip ospf authentication-key ospfkey1
!
router ospf 1
!
ip route 10.99.0.0 255.255.0.0 10.88.0.10
CFG
exec bgprouter -config /var/lib/bgprouter/router.conf

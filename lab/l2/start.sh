#!/bin/sh
# Layer 2 lab, everything inside one container: the router under test (DUT) in the main
# namespace, a second and third switch and an lldpd system in namespaces, and hosts.
host() { # name, port, addr, gw : namespace with eth0 and a veth peer port in the DUT/switch namespace
  ip netns add $1 2>/dev/null
  ip link add $2 type veth peer name eth0 netns $1 2>/dev/null
  ip netns exec $1 ip addr add $3 dev eth0
  ip netns exec $1 ip link set eth0 up
  ip netns exec $1 ip link set lo up
  [ -n "$4" ] && ip netns exec $1 ip route add default via $4
}
sw() { ip netns add $1 2>/dev/null; ip netns exec $1 ip link set lo up; }

# hosts on the DUT
host h1 p1 10.10.0.11/24 10.10.0.1
host h2 p2 10.10.0.12/24 10.10.0.1
host h3 p3 10.20.0.13/24 10.20.0.1
host hb1 b1 10.50.0.21/24 10.50.0.1
host hb2 b2 10.50.0.22/24 10.50.0.1
for p in p1 p2 p3 b1 b2; do ip link set $p up; done

# sw2: two links to the DUT (a loop for spanning tree), hosts h4 (VLAN 10) and h5 (VLAN 20)
sw sw2
for n in 1 2; do ip link add t$n type veth peer name t${n}b netns sw2; ip link set t$n up; ip netns exec sw2 ip link set t${n}b up; done
ip netns add h4; ip netns add h5
ip netns exec sw2 ip link add s1 type veth peer name eth0 netns h4
ip netns exec sw2 ip link add s2 type veth peer name eth0 netns h5
ip netns exec h4 ip addr add 10.10.0.14/24 dev eth0; ip netns exec h4 ip link set eth0 up; ip netns exec h4 ip route add default via 10.10.0.1
ip netns exec h5 ip addr add 10.20.0.15/24 dev eth0; ip netns exec h5 ip link set eth0 up; ip netns exec h5 ip route add default via 10.20.0.1
ip netns exec sw2 ip link set s1 up; ip netns exec sw2 ip link set s2 up

# sw3: two links bundled into a LACP port-channel, host h6 (VLAN 10)
sw sw3
for n in 1 2; do ip link add l$n type veth peer name l${n}b netns sw3; done
ip netns add h6
ip netns exec sw3 ip link add s3 type veth peer name eth0 netns h6
ip netns exec h6 ip addr add 10.10.0.16/24 dev eth0; ip netns exec h6 ip link set eth0 up; ip netns exec h6 ip route add default via 10.10.0.1
ip netns exec sw3 ip link set s3 up

# lp: an lldpd system on a routed link
ip netns add lp
ip link add x1 type veth peer name x1b netns lp
ip link set x1 up
ip netns exec lp ip addr add 10.99.0.2/30 dev x1b; ip netns exec lp ip link set x1b up; ip netns exec lp ip link set lo up
ip netns exec lp ip link add link x1b name x1b.50 type vlan id 50
ip netns exec lp ip addr add 10.98.0.2/30 dev x1b.50; ip netns exec lp ip link set x1b.50 up
ip netns exec lp lldpd -M 4 2>/dev/null || ip netns exec lp lldpd

mkdir -p /var/log/lab
ip netns exec sw2 bgprouter -config /lab/sw2.cfg > /var/log/lab/sw2.log 2>&1 &
ip netns exec sw3 bgprouter -config /lab/sw3.cfg > /var/log/lab/sw3.log 2>&1 &
exec bgprouter -config /lab/dut.cfg

#!/bin/sh
# Runs inside the VM: three PEs (bgprouter), each in its own namespace, around a P router
# that also reflects the EVPN routes (FRR). OSPF and LDP between them.
#
#   srv ==bond0==  pe1 --\
#         \======  pe2 --- p (FRR) --- pe3 -- h1 (instance 10)
#   sa ----------  pe1                  | \-- h2 (instance 20, another subnet)
#                                       \---- h3 (a routed port of vrf red)
#
# Point-to-point services (EVPN-VPWS) of instance 30, their other ends at pe3:
#   SOLO    w1 on pe1 -- w2
#   ALL     VLAN 50 of srv's bond, on both PEs of its segment -- w3
#   SINGLE  dual, a bridge with one link to pe1 and one to pe2, single-active -- w4
#
# Instance 40: site, a switch without spanning tree with one link to pe1 and one to pe2
# (single-active, a loop if both forwarded) -- h4 on pe3.
#
# Instance 10 is 192.168.10.0/24 with the anycast gateway .254 on every PE; srv is on an
# Ethernet segment, all-active, with an LACP bond.
set -u
export PATH=/mnt:$PATH # the bgprouter under test
rc-service bgprouter stop >/dev/null 2>&1; pkill -x bgprouter 2>/dev/null; sleep 1
for m in mpls_router mpls_iptunnel vrf dummy veth bonding; do modprobe $m; done
fwd="net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0"
for n in p pe1 pe2 pe3 srv sa h1 h2 h3 w1 w2 w3 w4 dual site h4; do
  ip netns add $n; ip netns exec $n ip link set lo up
done
for n in p pe1 pe2 pe3; do ip netns exec $n sysctl -qw $fwd net.ipv4.fib_multipath_hash_policy=1; done
link() { # NS_A IF_A NS_B IF_B MTU
  ip link add tmpa mtu $5 type veth peer name tmpb mtu $5
  ip link set tmpa netns $1 name $2; ip link set tmpb netns $3 name $4
  ip netns exec $1 ip link set $2 up; ip netns exec $3 ip link set $4 up
}
for i in 1 2 3; do
  link pe$i eth0 p to-pe$i 1600
  ip netns exec p ip addr add 10.1.$i.2/30 dev to-pe$i
done
link pe1 eth1 srv s-a 1500; link pe2 eth1 srv s-b 1500; link pe1 eth2 sa eth0 1500
link pe3 eth1 h1 eth0 1500; link pe3 eth2 h2 eth0 1500; link pe3 eth3 h3 eth0 1500
link pe1 eth3 w1 eth0 1500; link pe3 eth4 w2 eth0 1500; link pe3 eth5 w3 eth0 1500; link pe3 eth6 w4 eth0 1500
link pe1 eth4 dual d-a 1500; link pe2 eth2 dual d-b 1500
link pe1 eth5 site e-a 1500; link pe2 eth3 site e-b 1500; link pe3 eth7 h4 eth0 1500
host() { # NS IF ADDR GW
  ip netns exec $1 ip addr add $3/24 dev $2; ip netns exec $1 ip link set $2 up; ip netns exec $1 ip route add default via $4
}
ip netns exec srv sh -c 'ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4
  for i in s-a s-b; do ip link set $i down; ip link set $i master bond0; ip link set $i up; done'
host srv bond0 192.168.10.10 192.168.10.254
host sa eth0 192.168.10.11 192.168.10.254
host h1 eth0 192.168.10.21 192.168.10.254
host h2 eth0 192.168.20.22 192.168.20.254
host h3 eth0 192.168.30.23 192.168.30.1

wire() { ip netns exec $1 ip addr add $3/24 dev $2; ip netns exec $1 ip link set $2 up; }
ip netns exec srv ip link add bond0.50 link bond0 type vlan id 50
ip netns exec dual sh -c 'ip link add br0 type bridge; ip link set d-a master br0; ip link set d-b master br0'
ip netns exec site sh -c 'ip link add br0 type bridge; ip link set e-a master br0; ip link set e-b master br0'
wire site br0 192.168.70.1; wire h4 eth0 192.168.70.2
wire w1 eth0 192.168.40.1; wire w2 eth0 192.168.40.2
wire srv bond0.50 192.168.50.1; wire w3 eth0 192.168.50.2
wire dual br0 192.168.60.1; wire w4 eth0 192.168.60.2

addgroup -S frr 2>/dev/null; addgroup -S frrvty 2>/dev/null
adduser -S -D -H -G frr frr 2>/dev/null; addgroup frr frrvty 2>/dev/null
ip netns exec p ip addr add 10.255.0.10/32 dev lo
ip netns exec p sysctl -qw net.mpls.platform_labels=100000
for i in lo to-pe1 to-pe2 to-pe3; do ip netns exec p sysctl -qw net.mpls.conf.$i.input=1; done
mkdir -p /etc/frr/p /var/run/frr/p /lib/frr/p
cp /mnt/p.conf /etc/frr/p/frr.conf
echo "service integrated-vtysh-config" > /etc/frr/p/vtysh.conf
chown -R frr:frr /etc/frr /var/run/frr /lib/frr
for d in mgmtd zebra ospfd ldpd bgpd; do
  ip netns exec p /usr/lib/frr/$d -d -N p --log file:/var/log/frr-p-$d.log </dev/null >/dev/null 2>&1 || echo "FAILED to start $d"
done
sleep 2
vtysh -N p -f /etc/frr/p/frr.conf >/var/log/vtysh-p.log 2>&1 || { echo "vtysh failed"; cat /var/log/vtysh-p.log; }
for n in 1 2 3; do
  mkdir -p /etc/pe$n; cp /mnt/pe$n.cfg /etc/pe$n/pe.cfg
  ip netns exec pe$n bgprouter -config /etc/pe$n/pe.cfg >>/var/log/pe$n.log 2>&1 </dev/null &
  echo $! > /tmp/pe$n.pid
done

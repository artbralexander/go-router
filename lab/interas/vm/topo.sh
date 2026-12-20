#!/bin/sh
# The inter-AS topology, the same for every scenario. Each router and each CE host is a
# network namespace; the routers' interfaces are eth1..eth6 (GigabitEthernet0/0/1..6 in
# the IOS-style configurations).
#
#        AS 64500 (OSPF + LDP)                         AS 64501 (IS-IS + LDP)
#
#  a1 --eth5                                                               eth5-- a2
#        PE1 eth1 --- eth1 P1 eth2 --- eth1 ASBR1 eth3 === eth3 ASBR2 eth1 --- eth2 P2 eth1 --- eth1 PE2
#  b1 --eth6  eth2 -------(cost 100)------ eth2   eth4 === eth4  eth2 ------(cost 100)------ eth2    eth6-- b2
#
#   loopbacks  PE1 10.64.0.1  P1 10.64.0.2  ASBR1 10.64.0.3 | ASBR2 10.65.0.3  P2 10.65.0.2  PE2 10.65.0.1
#   links      PE1-P1 10.64.12.0/24  P1-ASBR1 10.64.23.0/24  PE1-ASBR1 10.64.13.0/24
#              PE2-P2 10.65.12.0/24  P2-ASBR2 10.65.23.0/24  PE2-ASBR2 10.65.13.0/24
#   inter-AS   eth3 10.66.0.0/24, eth4 10.66.1.0/24 (untagged: options B, C, LDP)
#              eth3.100 / eth4.100 VRF red   10.66.100.0/24 10.66.101.0/24 2001:db8:66:100::/64 2001:db8:66:101::/64
#              eth3.200 / eth4.200 VRF blue  10.66.200.0/24 10.66.201.0/24 2001:db8:66:200::/64 2001:db8:66:201::/64
#   CEs        a1 and b1 are both 192.168.10.10/24 fd00:10::10/64 (VRFs red and blue on PE1)
#              a2 and b2 are both 192.168.20.10/24 fd00:20::10/64 (VRFs red and blue on PE2)
#              PE1/PE2 are .1 on their CE links.
ROUTERS="pe1 p1 asbr1 asbr2 p2 pe2"
CES="a1 b1 a2 b2"
# the core links carry up to three labels and a VLAN tag; CE links stay at 1500
CORE_MTU=1520

_sysctls="net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.tcp_l3mdev_accept=1 net.ipv4.udp_l3mdev_accept=1"

# link NS_A IF_A NS_B IF_B [MTU]
link() {
  _mtu=${5:-}
  ip link add tmpa type veth peer name tmpb
  ip link set tmpa netns $1 name $2
  ip link set tmpb netns $3 name $4
  for _e in "$1 $2" "$3 $4"; do
    set -- $_e
    [ -n "$_mtu" ] && ns $1 ip link set $2 mtu $_mtu
    ns $1 ip link set $2 up
  done
}
# addr NS IF ADDR...: addresses the routers do not configure themselves (FRR, CEs)
addr() {
  _n=$1 _i=$2; shift 2
  for _a; do case $_a in *:*) ns $_n ip addr add $_a dev $_i nodad ;; *) ns $_n ip addr add $_a dev $_i ;; esac; done
}

build_topo() {
  for n in $ROUTERS $CES; do
    ip netns add $n
    ns $n ip link set lo up
    ns $n sysctl -qw $_sysctls
  done
  link pe1 eth1 p1 eth1 $CORE_MTU
  link p1 eth2 asbr1 eth1 $CORE_MTU
  link pe1 eth2 asbr1 eth2 $CORE_MTU
  link asbr1 eth3 asbr2 eth3 $CORE_MTU
  link asbr1 eth4 asbr2 eth4 $CORE_MTU
  link asbr2 eth1 p2 eth2 $CORE_MTU
  link p2 eth1 pe2 eth1 $CORE_MTU
  link asbr2 eth2 pe2 eth2 $CORE_MTU
  link pe1 eth5 a1 eth0
  link pe1 eth6 b1 eth0
  link pe2 eth5 a2 eth0
  link pe2 eth6 b2 eth0
  for c in a1 b1; do addr $c eth0 192.168.10.10/24 fd00:10::10/64; done
  for c in a2 b2; do addr $c eth0 192.168.20.10/24 fd00:20::10/64; done
  for c in a1 b1; do ns $c ip route add default via 192.168.10.1; ns $c ip -6 route add default via fd00:10::1; done
  for c in a2 b2; do ns $c ip route add default via 192.168.20.1; ns $c ip -6 route add default via fd00:20::1; done
  # MPLS input on every interface for the FRR routers; bgprouter sets its own
  for n in $ROUTERS; do
    ns $n sysctl -qw net.mpls.platform_labels=1048575 2>/dev/null
  done
}

# frr_mpls NS: accept labelled packets on every interface of an FRR router
frr_mpls() {
  for i in $(ns $1 ip -o link show | awk -F'[:@ ]+' '{print $2}'); do ns $1 sysctl -qw net.mpls.conf.$i.input=1 2>/dev/null; done
}

teardown_topo() {
  rm -f /tmp/ce-*.pid
  for n in $ROUTERS $CES; do ip netns pids $n 2>/dev/null | xargs -r kill -9 2>/dev/null; done
  sleep 1
  for n in $ROUTERS $CES; do ip netns del $n 2>/dev/null; done
}

#!/bin/sh
# Runs inside the VM. Each router is a namespace.
#
#   hx, hy, mx -- vt (FRR VTEP) --- gw1 --- p (FRR) --- pe3 -- h1, c3, m3
#                       \--------- gw2 ---/   \------- pe4 -- h4, c4
#
#   bridge domain 10  vni 10100 + evpn-instance 10: hx (vt), a1 (gw1), a2 (gw2), h1 (pe3)
#   bridge domain 11  vni 10111 + VPLS: hy (vt), b1 (gw1), h4 (pe4); p speaks LDP only
#   bridge domain 12  evpn-instance 12 + VPLS (RFC 8560): c1 (gw1), c3 (pe3); c4 (pe4) VPLS only
#
# mx and m3 are one machine that moves between the VXLAN and the MPLS side.
set -u
export PATH=/mnt:$PATH # the bgprouter under test
rc-service bgprouter stop >/dev/null 2>&1; pkill -x bgprouter 2>/dev/null; sleep 1
for m in mpls_router mpls_iptunnel vrf dummy veth vxlan; do modprobe $m; done
fwd="net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0"
hosts="hx hy mx h1 c3 m3 h4 c4 a1 a2 b1 c1"
for n in p vt gw1 gw2 pe3 pe4 $hosts; do ip netns add $n; ip netns exec $n ip link set lo up; done
for n in p vt gw1 gw2 pe3 pe4; do ip netns exec $n sysctl -qw $fwd; done
link() { # NS_A IF_A NS_B IF_B MTU
  ip link add tmpa mtu $5 type veth peer name tmpb mtu $5
  ip link set tmpa netns $1 name $2; ip link set tmpb netns $3 name $4
  ip netns exec $1 ip link set $2 up; ip netns exec $3 ip link set $4 up
}
i=0
for n in gw1 gw2 pe3 pe4; do
  i=$((i + 1)); link $n eth0 p to-$n 1600
  ip netns exec p ip addr add 10.1.$i.2/30 dev to-$n
done
link gw1 eth1 vt to-gw1 1600; ip netns exec vt ip addr add 10.2.1.2/30 dev to-gw1
link gw2 eth1 vt to-gw2 1600; ip netns exec vt ip addr add 10.2.2.2/30 dev to-gw2
host() { # NS ADDR ROUTER IF
  link $3 $4 $1 eth0 1500; ip netns exec $1 ip addr add $2/24 dev eth0
}
host hx 192.168.10.1 vt p-hx; host hy 192.168.11.1 vt p-hy; host mx 192.168.10.99 vt p-mx
host h1 192.168.10.3 pe3 eth2; host c3 192.168.12.3 pe3 eth3; host m3 192.168.10.99 pe3 eth4
host h4 192.168.11.4 pe4 eth2; host c4 192.168.12.4 pe4 eth3
host a1 192.168.10.11 gw1 eth2; host b1 192.168.11.11 gw1 eth3; host c1 192.168.12.1 gw1 eth4
host a2 192.168.10.12 gw2 eth2
for n in mx m3; do
  ip netns exec $n sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
  ip netns exec $n ip addr flush dev eth0; ip netns exec $n ip link set eth0 address 02:00:00:00:00:99
done

# the VTEP
ip netns exec vt ip addr add 10.254.0.1/32 dev lo
ip netns exec vt ip route add 10.255.0.1/32 via 10.2.1.1 src 10.254.0.1
ip netns exec vt ip route add 10.255.0.2/32 via 10.2.2.1 src 10.254.0.1
for x in "10100 p-hx p-mx" "10111 p-hy"; do
  set -- $x; v=$1; shift
  ip netns exec vt sh -c "ip link add br$v type bridge; ip link add vxlan$v mtu 1500 type vxlan id $v local 10.254.0.1 dstport 4789 nolearning
    for p in vxlan$v $*; do ip link set \$p master br$v; ip link set \$p up; done
    bridge link set dev vxlan$v learning off; ip link set br$v up"
done
# the VPLS at p: the pseudowires need an interface each
ip netns exec p ip addr add 10.255.0.10/32 dev lo
ip netns exec p sysctl -qw net.mpls.platform_labels=100000
for i in lo to-gw1 to-gw2 to-pe3 to-pe4; do ip netns exec p sysctl -qw net.mpls.conf.$i.input=1; done
for i in 0 1; do ip netns exec p ip link add mpw$i type dummy; ip netns exec p ip link set mpw$i up; done
ip netns exec p ip link add br11 type bridge; ip netns exec p ip link set br11 up

addgroup -S frr 2>/dev/null; addgroup -S frrvty 2>/dev/null
adduser -S -D -H -G frr frr 2>/dev/null; addgroup frr frrvty 2>/dev/null
frr() { # NS DAEMON...
  n=$1; shift
  mkdir -p /etc/frr/$n /var/run/frr/$n /lib/frr/$n
  cp /mnt/$n.conf /etc/frr/$n/frr.conf
  echo "service integrated-vtysh-config" > /etc/frr/$n/vtysh.conf
  chown -R frr:frr /etc/frr /var/run/frr /lib/frr
  for d in "$@"; do
    ip netns exec $n /usr/lib/frr/$d -d -N $n --log file:/var/log/frr-$n-$d.log </dev/null >/dev/null 2>&1 || echo "FAILED to start $d"
  done
  sleep 2
  vtysh -N $n -f /etc/frr/$n/frr.conf >/var/log/vtysh-$n.log 2>&1 || { echo "vtysh failed"; cat /var/log/vtysh-$n.log; }
}
frr p mgmtd zebra ospfd ldpd bgpd
frr vt mgmtd zebra bgpd
for n in gw1 gw2 pe3 pe4; do
  mkdir -p /etc/$n; cp /mnt/$n.cfg /etc/$n/pe.cfg
  ip netns exec $n bgprouter -config /etc/$n/pe.cfg >>/var/log/$n.log 2>&1 </dev/null &
  echo $! > /tmp/$n.pid
done

#!/bin/sh
# Runs inside the VM: four PEs and a route reflector (bgprouter), each in its own namespace,
# around a P router (FRR). OSPF and LDP between them.
#
#   s1 --\        /-- pe1 --\        /-- pe3 -- h3
#         lan ---<           >-- p --<
#   s2 --/        \-- pe2 --/   |    \-- pe4 -- h4
#                               rr
#
# VRF RED: 192.168.1.0/24 (2001:db8:1::/64) on the lan, 192.168.3.0/24 at h3, 192.168.4.0/24 at
# h4. pe1 and pe2 are the rendezvous point of 239.1.0.0/16, with one address (10.9.9.9).
set -u
export PATH=/mnt:$PATH # the bgprouter under test
rc-service bgprouter stop >/dev/null 2>&1; pkill -x bgprouter 2>/dev/null; sleep 1
for m in mpls_router mpls_iptunnel vrf dummy veth; do modprobe $m; done
sys="net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0"
for n in p rr pe1 pe2 pe3 pe4 lan s1 s2 h3 h4; do ip netns add $n; ip netns exec $n ip link set lo up; done
for n in p rr pe1 pe2 pe3 pe4; do ip netns exec $n sysctl -qw $sys; done
link() { # NS_A IF_A NS_B IF_B MTU
  ip link add tmpa mtu $5 type veth peer name tmpb mtu $5
  ip link set tmpa netns $1 name $2; ip link set tmpb netns $3 name $4
  ip netns exec $1 ip link set $2 up; ip netns exec $3 ip link set $4 up
}
for i in 1 2 3 4; do link pe$i eth0 p to-pe$i 1600; ip netns exec p ip addr add 10.1.$i.2/30 dev to-pe$i; done
link rr eth0 p to-rr 1600; ip netns exec p ip addr add 10.1.10.2/30 dev to-rr
ip netns exec lan ip link add br0 type bridge mcast_snooping 0
ip netns exec lan ip link set br0 up
for i in "pe1 eth1" "pe2 eth1" "s1 eth0" "s2 eth0"; do
  set -- $i; link $1 $2 lan l-$1 1500; ip netns exec lan ip link set l-$1 master br0
done
link pe3 eth1 h3 eth0 1500; link pe4 eth1 h4 eth0 1500
host() { # NS SUBNET HOST GW
  ip netns exec $1 ip addr add 192.168.$2.$3/24 dev eth0; ip netns exec $1 ip addr add 2001:db8:$2::$3/64 dev eth0 nodad
  ip netns exec $1 ip route add default via 192.168.$2.$4; ip netns exec $1 ip -6 route add default via 2001:db8:$2::$4
}
host s1 1 10 1; host s2 1 20 2; host h3 3 10 3; host h4 4 10 4

addgroup -S frr 2>/dev/null; addgroup -S frrvty 2>/dev/null
adduser -S -D -H -G frr frr 2>/dev/null; addgroup frr frrvty 2>/dev/null
ip netns exec p ip addr add 10.255.0.20/32 dev lo
ip netns exec p sysctl -qw net.mpls.platform_labels=100000
mkdir -p /etc/frr/p /var/run/frr/p /lib/frr/p
{
  echo "frr defaults traditional"; echo "hostname p"
  for i in pe1 pe2 pe3 pe4 rr; do
    ip netns exec p sysctl -qw net.mpls.conf.to-$i.input=1
    echo "interface to-$i"; echo " ip ospf network point-to-point"
  done
  echo "!"; echo "mpls ldp"; echo " router-id 10.255.0.20"; echo " address-family ipv4"; echo "  discovery transport-address 10.255.0.20"
  for i in pe1 pe2 pe3 pe4; do echo "  interface to-$i"; done
  echo " exit-address-family"; echo "!"
  echo "router ospf"; echo " ospf router-id 10.255.0.20"; echo " network 10.0.0.0/8 area 0"
} > /etc/frr/p/frr.conf
echo "service integrated-vtysh-config" > /etc/frr/p/vtysh.conf
chown -R frr:frr /etc/frr /var/run/frr /lib/frr
for d in mgmtd zebra ospfd ldpd; do
  ip netns exec p /usr/lib/frr/$d -d -N p --log file:/var/log/frr-p-$d.log </dev/null >/dev/null 2>&1 || echo "FAILED to start $d"
done
sleep 2
vtysh -N p -f /etc/frr/p/frr.conf >/var/log/vtysh-p.log 2>&1 || { echo "vtysh failed"; cat /var/log/vtysh-p.log; }

pe() { # N SITE
  cat <<X
hostname pe$1
router-id 10.255.0.$1
api socket /run/pe$1.sock
ip multicast-routing vrf RED
ipv6 multicast-routing vrf RED
ip pim vrf RED rp-address 10.9.9.9 group-list 239.1.0.0/16
ip pim vrf RED ssm range 232.0.0.0/8
!
vrf definition RED
 rd 65000:$1
 route-target both 65000:100
 address-family ipv4
  mdt auto-discovery ingress-replication
  mdt default ingress-replication
  mdt overlay use-bgp spt-only
 exit-address-family
 address-family ipv6
  mdt auto-discovery ingress-replication
  mdt default ingress-replication
  mdt overlay use-bgp spt-only
 exit-address-family
!
interface Loopback0
 ip address 10.255.0.$1 255.255.255.255
 ip ospf 1 area 0
X
  [ $2 = 1 ] && cat <<X
interface Loopback1
 vrf forwarding RED
 ip address 10.9.9.9 255.255.255.255
 ip pim sparse-mode
X
  cat <<X
interface eth0
 ip address 10.1.$1.1 255.255.255.252
 mtu 1600
 ip ospf network point-to-point
 ip ospf 1 area 0
 mpls ip
interface eth1
 vrf forwarding RED
 ip address 192.168.$2.$1 255.255.255.0
 ipv6 address 2001:db8:$2::$1/64
 ip pim sparse-mode
!
router ospf 1
mpls ldp router-id 10.255.0.$1
!
router bgp 65000
 neighbor 10.255.0.10 remote-as 65000
 neighbor 10.255.0.10 update-source Loopback0
$(for f in vpnv4 vpnv6 "ipv4 mvpn" "ipv6 mvpn"; do printf ' address-family %s\n  neighbor 10.255.0.10 activate\n exit-address-family\n' "$f"; done)
 address-family ipv4 vrf RED
  redistribute connected
 exit-address-family
 address-family ipv6 vrf RED
  redistribute connected
 exit-address-family
end
X
}
rr() {
  cat <<X
hostname rr
router-id 10.255.0.10
api socket /run/rr.sock
interface Loopback0
 ip address 10.255.0.10 255.255.255.255
 ip ospf 1 area 0
interface eth0
 ip address 10.1.10.1 255.255.255.252
 ip ospf network point-to-point
 ip ospf 1 area 0
router ospf 1
router bgp 65000
 neighbor PE peer-group
 neighbor PE remote-as 65000
 neighbor PE update-source Loopback0
$(for i in 1 2 3 4; do echo " neighbor 10.255.0.$i peer-group PE"; done)
$(for f in vpnv4 vpnv6 "ipv4 mvpn" "ipv6 mvpn"; do printf ' address-family %s\n  neighbor PE activate\n  neighbor PE route-reflector-client\n exit-address-family\n' "$f"; done)
end
X
}
mkdir -p /etc/lab
pe 1 1 > /etc/lab/pe1.cfg; pe 2 1 > /etc/lab/pe2.cfg; pe 3 3 > /etc/lab/pe3.cfg; pe 4 4 > /etc/lab/pe4.cfg; rr > /etc/lab/rr.cfg
for n in rr pe1 pe2 pe3 pe4; do
  mkdir -p /etc/$n; cp /etc/lab/$n.cfg /etc/$n/r.cfg
  ip netns exec $n bgprouter -config /etc/$n/r.cfg >>/var/log/$n.log 2>&1 </dev/null &
  echo $! > /tmp/$n.pid
done

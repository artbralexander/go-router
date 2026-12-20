#!/bin/sh
# Runs inside the VM. No IGP and no LDP anywhere: every label comes from BGP.
#
#   option B:  h1 - PA (FRR, AS 64500) ---- GW (bgprouter, AS 64501) ---- PB (FRR, AS 64502) - h2
#                                            |  vrf red: h3, vrf blue: h4
#   option C:  h5 - PC1 (FRR, AS 64510) ---- GW ---- PC2 (FRR, AS 64512) - h6
#
# PA and PB exchange VPNv4 with GW, which passes the routes on with its own labels
# (option B). PC1, GW and PC2 run labeled unicast for their loopbacks, GW passing each
# on with a label of its own (BGP-only MPLS); PC1 has multihop VPNv4 sessions to GW and
# PC2, whose next hops resolve through those labeled routes (option C). VPNv6 runs over
# IPv6 sessions between GW and PA/PB, and over the IPv4 sessions (6VPE, IPv4-mapped next
# hops) in option C.
set -u
rc-service bgprouter stop >/dev/null 2>&1; pkill -x bgprouter 2>/dev/null; sleep 1
for m in mpls_router mpls_iptunnel vrf dummy veth; do modprobe $m; done
fwd="net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0"
sysctl -qw $fwd net.ipv4.tcp_l3mdev_accept=1 net.ipv4.udp_l3mdev_accept=1
for n in pa pb pc1 pc2 h1 h2 h3 h4 h5 h6; do
  ip netns add $n; ip netns exec $n ip link set lo up
  ip netns exec $n sysctl -qw $fwd net.ipv4.tcp_l3mdev_accept=1 net.ipv4.udp_l3mdev_accept=1
done
in_ns() { n=$1; shift; if [ "$n" = - ]; then "$@"; else ip netns exec "$n" "$@"; fi; }
# link NS_A IF_A ADDR_A NS_B IF_B ADDR_B ("-" is the initial namespace)
link() {
  ip link add tmpa type veth peer name tmpb
  for side in "$1 $2 $3 tmpa" "$4 $5 $6 tmpb"; do
    set -- $side "$@"
    ns=$1 ifn=$2 addr=$3 tmp=$4; shift 4
    if [ "$ns" = - ]; then ip link set $tmp name $ifn; else ip link set $tmp netns $ns name $ifn; fi
    in_ns $ns ip link set $ifn up
    [ "$addr" = none ] || for a in $(echo $addr | tr , ' '); do
      case $a in *:*) in_ns $ns ip addr add $a dev $ifn nodad ;; *) in_ns $ns ip addr add $a dev $ifn ;; esac
    done
  done
}
link - paa none pa to-gw 10.2.1.2/24,fd00:21::2/64
link - pba none pb to-gw 10.2.2.2/24,fd00:22::2/64
link - c1a none pc1 to-gw 10.3.1.2/24
link - c2a none pc2 to-gw 10.3.2.2/24
# the labels add 8 bytes
for x in "pa to-gw" "pb to-gw" "pc1 to-gw" "pc2 to-gw"; do set -- $x; ip netns exec $1 ip link set $2 mtu 1508; done
link - h3a none h3 eth0 192.168.3.10/24,fd00:3::10/64
link - h4a none h4 eth0 192.168.4.10/24,fd00:4::10/64
for x in "pa h1 1 red" "pb h2 2 red" "pc1 h5 5 blue" "pc2 h6 6 blue"; do
  set -- $x
  link $1 to-$2 none $2 eth0 192.168.$3.10/24,fd00:$3::10/64
  ip netns exec $1 ip link add $4 type vrf table 10
  ip netns exec $1 ip link set $4 up
  ip netns exec $1 ip link set to-$2 master $4
  ip netns exec $1 ip addr add 192.168.$3.1/24 dev to-$2
  ip netns exec $1 ip addr add fd00:$3::1/64 dev to-$2 nodad
done
for n in 1 2 3 4 5 6; do ip netns exec h$n ip route add default via 192.168.$n.1; ip netns exec h$n ip -6 route add default via fd00:$n::1; done
# a VRF on PA whose route target nobody imports: the route-target filter test
ip netns exec pa ip link add green type vrf table 20
ip netns exec pa ip link set green up
ip netns exec pa ip link add g0 type dummy
ip netns exec pa ip link set g0 master green
ip netns exec pa ip link set g0 up
ip netns exec pa ip addr add 192.168.9.1/24 dev g0
ip link add loop0 type dummy; ip link set loop0 up
addgroup -S frr 2>/dev/null; addgroup -S frrvty 2>/dev/null
adduser -S -D -H -G frr frr 2>/dev/null; addgroup frr frrvty 2>/dev/null
for x in "pa 10.255.2.1" "pb 10.255.2.2" "pc1 10.255.1.3" "pc2 10.255.1.4"; do
  set -- $x
  ip netns exec $1 ip addr add $2/32 dev lo
  # FRR will not negotiate VPNv6 from a router without an IPv6 address
  ip netns exec $1 ip addr add fd00:ff::${2##*.}/128 dev lo
  ip netns exec $1 sysctl -qw net.mpls.platform_labels=100000
  for i in $(ip netns exec $1 ip -o link show | awk -F'[:@ ]+' '{print $2}'); do ip netns exec $1 sysctl -qw net.mpls.conf.$i.input=1; done
  mkdir -p /etc/frr/$1 /var/run/frr/$1
  cp /mnt/$1.conf /etc/frr/$1/frr.conf
  echo "service integrated-vtysh-config" > /etc/frr/$1/vtysh.conf
  chown -R frr:frr /etc/frr /var/run/frr
  for d in mgmtd zebra bgpd; do
    ip netns exec $1 /usr/lib/frr/$d -d -N $1 --log file:/var/log/frr-$1-$d.log </dev/null >/dev/null 2>&1 || echo "FAILED to start $d in $1"
  done
done
sleep 2
for n in pa pb pc1 pc2; do vtysh -N $n -f /etc/frr/$n/frr.conf >/var/log/vtysh-$n.log 2>&1 || { echo "vtysh $n failed"; cat /var/log/vtysh-$n.log; }; done
cp /mnt/gw.cfg /tmp/gw.cfg
bgprouter -config /tmp/gw.cfg >>/var/log/gw.log 2>&1 </dev/null &

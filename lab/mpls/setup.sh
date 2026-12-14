#!/bin/sh
# Runs inside the VM. Builds the topology from network namespaces and starts FRR in
# each of them; bgprouter is PE1 in the initial namespace.
#
#   h1 --- PE1 (bgprouter) --- P1 (FRR) --- PE2 (FRR) --- h2
#           |      \---------- P2 (FRR) ----/
#          PE3 (FRR) --- h3
set -u
rc-service bgprouter stop >/dev/null 2>&1; pkill -x bgprouter 2>/dev/null; sleep 1
for m in mpls_router mpls_iptunnel vrf dummy veth; do modprobe $m; done
fwd="net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0"
sysctl -qw $fwd net.ipv4.tcp_l3mdev_accept=1 net.ipv4.udp_l3mdev_accept=1
for n in p1 p2 pe2 pe3 h1 h2 h3; do
  ip netns add $n; ip netns exec $n ip link set lo up
  ip netns exec $n sysctl -qw $fwd net.ipv4.tcp_l3mdev_accept=1 net.ipv4.udp_l3mdev_accept=1
done
# link NS_A IF_A ADDR_A NS_B IF_B ADDR_B ("-" is the initial namespace)
in_ns() { n=$1; shift; if [ "$n" = - ]; then "$@"; else ip netns exec "$n" "$@"; fi; }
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
link - p1a none p1 to-pe1 10.1.1.2/24
link - p2a none p2 to-pe1 10.1.2.2/24
link - pe3a none pe3 to-pe1 10.1.3.2/24
link p1 to-pe2 10.1.11.1/24 pe2 to-p1 10.1.11.2/24
link p2 to-pe2 10.1.12.1/24 pe2 to-p2 10.1.12.2/24
# A full-size tenant packet carries two labels across the core, so the core links take
# 1508 bytes. bgprouter's side is "mtu 1508" in pe1.cfg.
for x in "p1 to-pe1" "p2 to-pe1" "pe3 to-pe1" "p1 to-pe2" "pe2 to-p1" "p2 to-pe2" "pe2 to-p2"; do
  set -- $x
  ip netns exec $1 ip link set $2 mtu 1508
done
link - h1a none h1 eth0 192.168.1.10/24,fd00:1::10/64
link pe2 to-h2 none h2 eth0 192.168.2.10/24,fd00:2::10/64
link pe3 to-h3 none h3 eth0 192.168.3.10/24,fd00:3::10/64
for n in 1 2 3; do
  ip netns exec h$n ip route add default via 192.168.$n.1
  ip netns exec h$n ip -6 route add default via fd00:$n::1
done
for i in loop0 ext0; do ip link add $i type dummy; ip link set $i up; done
# the image was built without package scripts, so FRR's users are missing
addgroup -S frr 2>/dev/null; addgroup -S frrvty 2>/dev/null
adduser -S -D -H -G frr frr 2>/dev/null; addgroup frr frrvty 2>/dev/null
# customer VRFs on the FRR provider edges
for pe in "pe2 2" "pe3 3"; do
  set -- $pe
  ip netns exec $1 ip link add red type vrf table 10
  ip netns exec $1 ip link set red up
  ip netns exec $1 ip link set to-h$2 master red
  ip netns exec $1 ip addr add 192.168.$2.1/24 dev to-h$2
  ip netns exec $1 ip addr add fd00:$2::1/64 dev to-h$2 nodad
done
ip netns exec pe2 ip link add ext0 type dummy; ip netns exec pe2 ip link set ext0 up
ip netns exec pe2 ip addr add 203.0.113.1/24 dev ext0
for x in "p1 10.255.0.11" "p2 10.255.0.12" "pe2 10.255.0.2" "pe3 10.255.0.3"; do
  set -- $x
  ip netns exec $1 ip addr add $2/32 dev lo
  # FRR will not negotiate VPNv6 from an interface without an IPv6 address
  ip netns exec $1 ip addr add fd00:ff::${2##*.}/128 dev lo
  ip netns exec $1 sysctl -qw net.mpls.platform_labels=100000
  for i in $(ip netns exec $1 ip -o link show | awk -F'[:@ ]+' '{print $2}'); do ip netns exec $1 sysctl -qw net.mpls.conf.$i.input=1; done
  mkdir -p /etc/frr/$1 /var/run/frr/$1
  cp /mnt/$1.conf /etc/frr/$1/frr.conf
  echo "service integrated-vtysh-config" > /etc/frr/$1/vtysh.conf
  chown -R frr:frr /etc/frr /var/run/frr
  for d in mgmtd zebra ospfd ldpd bgpd; do
    ip netns exec $1 /usr/lib/frr/$d -d -N $1 --log file:/var/log/frr-$1-$d.log </dev/null >/dev/null 2>&1 || echo "FAILED to start $d in $1"
  done
done
sleep 2
for n in p1 p2 pe2 pe3; do vtysh -N $n -f /etc/frr/$n/frr.conf >/var/log/vtysh-$n.log 2>&1 || { echo "vtysh $n failed"; cat /var/log/vtysh-$n.log; }; done
# Native XDP on our side redirects frames into these veths; the peer must be able to
# take them (GRO gives the veth the NAPI context that needs). The same for every
# backend, so the runs differ only in the backend.
for x in "p1 to-pe1" "p2 to-pe1" "pe3 to-pe1" "h1 eth0"; do
  set -- $x
  ip netns exec $1 ethtool -K $2 gro on >/dev/null 2>&1 || echo "ethtool: cannot enable GRO on $1 $2"
done
cp /mnt/pe1.cfg /tmp/pe1.cfg
BACKEND=$(cat /mnt/backend 2>/dev/null || echo linux)
case $BACKEND in
linux) ;;
ebpf-xdp-native)
  # native XDP on veth: the peers must not leave checksums to offload, or TCP
  # redirected by XDP arrives with bad checksums (see docs/mpls-ebpf.md)
  for x in "p1 to-pe1" "p2 to-pe1" "pe3 to-pe1"; do
    set -- $x
    ip netns exec $1 ethtool -K $2 tx off >/dev/null 2>&1 || echo "ethtool: cannot turn off tx checksumming on $1 $2"
  done
  { echo "mpls forwarding backend ebpf-xdp"; echo "mpls forwarding xdp-mode native"; cat /mnt/pe1.cfg; } > /tmp/pe1.cfg ;;
*) { echo "mpls forwarding backend $BACKEND"; cat /mnt/pe1.cfg; } > /tmp/pe1.cfg ;;
esac
bgprouter -config /tmp/pe1.cfg >>/var/log/pe1.log 2>&1 </dev/null &

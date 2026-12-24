#!/bin/bash
# Runs inside the bgplab-vpp container (verify.sh map): VPP's own MAP and 6rd as the
# provider's border relay, an implementation that shares nothing with bgprouter's. The
# router under test is an ordinary customer with the kernel dataplane.
#
#   lan --eth0-- cpe [bgprouter] --wan0-- acc VPP nat0 --eth0-- inet
#                    192.0.2.0/24, 2001:db8:7::/64        203.0.113.0/24, 2001:db8:9::/64
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; else echo "  FAIL  $n"; state; fi; }
wait_for() { s=$1 n=$2; shift 2; i=0; while [ $i -lt "$s" ]; do "$@" >/dev/null 2>&1 && break; sleep 1; i=$((i+1)); done; check "$n" "$@"; }
V="vppctl -s /run/vpp-map.sock"
vpp() { $V "$@"; }
at() { local ns=$1; shift; ip netns exec "$ns" "$@"; }
shown=0
state() { shown=$((shown + 1)); [ $shown -le 3 ] || return 0
  { at cpe bgprouter cli -c "show tunnel" -c "show ip route" -c "show ipv6 route"; at cpe nft list ruleset; vpp show map domain; vpp show errors; vpp show map stats; vpp show interface; vpp show interface address; tail -5 /tmp/r.log; } 2>&1 | sed 's/^/    | /'; }
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
for ns in lan cpe inet; do ip netns add $ns; at $ns sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0 net.ipv6.conf.default.accept_dad=0; at $ns ip link set lo up; done
ip link add lan0 netns cpe type veth peer name eth0 netns lan
ip link add acc type veth peer name wan0 netns cpe
ip link add nat0 type veth peer name eth0 netns inet
at cpe ip link set lan0 up
for x in "lan eth0" "cpe wan0" "inet eth0"; do at ${x% *} ip link set ${x#* } up; at ${x% *} ethtool -K ${x#* } tx off >/dev/null 2>&1; done
for x in acc nat0; do ip link set $x up; ethtool -K $x tx off >/dev/null 2>&1; done
at lan sh -c 'ip addr add 192.168.1.10/24 dev eth0; ip route add default via 192.168.1.1; ip -6 addr add 2001:db8:6002:201::10/64 dev eth0; ip -6 route add default via 2001:db8:6002:201::1'
S=198.51.100.7
at inet sh -c "ip addr add 203.0.113.1/24 dev eth0; ip addr add $S/32 dev lo; ip route add default via 203.0.113.2; ip -6 addr add 2001:db8:9::1/64 dev eth0; ip -6 route add default via 2001:db8:9::2"
cat >/tmp/vpp.conf <<'C'
unix { nodaemon cli-listen /run/vpp-map.sock log /tmp/vpp.log }
api-segment { prefix maplab }
buffers { buffers-per-numa 8192 }
plugins { plugin default { disable } plugin af_packet_plugin.so { enable } plugin map_plugin.so { enable } plugin ipip_plugin.so { enable } }
C
command vpp -c /tmp/vpp.conf >/tmp/vpp.out 2>&1 &
for i in $(seq 30); do vpp show version >/dev/null 2>&1 && break; sleep 1; done
while read -r l; do [ -n "$l" ] && { o=$(vpp $l 2>&1); echo "$o" | grep -v '^host-' | sed "s|^|    vpp $l: |" | grep -v ': $'; }; done <<'C'
create host-interface name acc
create host-interface name nat0
set interface state host-acc up
set interface state host-nat0 up
set interface ip address host-acc 192.0.2.1/24
set interface ip address host-acc 2001:db8:7::1/64
set interface ip address host-nat0 203.0.113.2/24
set interface ip address host-nat0 2001:db8:9::2/64
set interface mtu 1500 host-acc
set interface mtu 1500 host-nat0
ip route add 198.51.100.0/24 via 203.0.113.1 host-nat0
ip route add 2001:db8:100:3400::/56 via 2001:db8:7::2 host-acc
C
nomap() { for i in acc nat0; do vpp map interface host-$i del; vpp map interface host-$i map-t del; done >/dev/null 2>&1; }
relay() { # relay map-t|map-e: VPP is the relay of that kind
  vpp map del domain index 0 >/dev/null 2>&1
  nomap
  local src=2001:db8:cc:1::/64 t=map-t
  [ $1 = map-e ] && src=2001:db8:cc::1/128 t=
  vpp map add domain ip4-pfx 203.0.114.0/28 ip6-pfx 2001:db8:100::/48 ip6-src $src ea-bits-len 8 psid-offset 6 psid-len 4
  for i in acc nat0; do vpp map interface host-$i $t; done
}
cat >/tmp/r.conf <<'C'
hostname cpe
router-id 192.0.2.2
ip routing
ipv6 unicast-routing
nat64 map-t domain 1
 default-mapping-rule 2001:db8:cc:1::/64
 basic-mapping-rule
  ipv6-prefix 2001:db8:100::/48
  ipv4-prefix 203.0.114.0/28
  port-parameters share-ratio 16 start-port 1024
!
nat64 map-e domain 1
 border-relay 2001:db8:cc::1
 basic-mapping-rule
  ipv6-prefix 2001:db8:100::/48
  ipv4-prefix 203.0.114.0/28
  port-parameters share-ratio 16 start-port 1024
!
ipv6 general-prefix ISP 6rd Tunnel2
interface wan0
 ip address 192.0.2.2 255.255.255.0
 ipv6 address 2001:db8:7::2/64
!
interface lan0
 ip address 192.168.1.1 255.255.255.0
 ipv6 address ISP ::1:0:0:0:1/64
!
interface Tunnel1
 tunnel mode nat64 map-t
 tunnel source wan0
 tunnel map domain 1
 tunnel map end-user-prefix 2001:db8:100:3400::/56
!
interface Tunnel2
 tunnel mode ipv6ip 6rd
 tunnel source wan0
 tunnel 6rd prefix 2001:db8:6000::/40
 tunnel 6rd ipv4 prefix-len 16
 tunnel 6rd br 192.0.2.1
!
ip route 198.51.100.0 255.255.255.0 Tunnel1
ipv6 route 2001:db8:cc::/48 2001:db8:7::1
ipv6 route 2001:db8:9::/64 Tunnel2
end
C
at cpe bgprouter -config /tmp/r.conf >/tmp/r.log 2>&1 &
cfg() { { echo "configure terminal"; printf '%s\n' "$@"; echo end; } | at cpe bgprouter cli; }
head -c 2000000 /dev/urandom >/tmp/blob; sum=$(md5sum </tmp/blob)
at inet sh -c 'while true; do nc -l -p 81 -N </tmp/blob; done' >/dev/null 2>&1 &
at inet sh -c 'while true; do nc -l -p 82 </dev/null >/tmp/up.part; mv /tmp/up.part /tmp/up; done' >/dev/null 2>&1 &
at inet socat TCP4-LISTEN:83,fork,reuseaddr SYSTEM:'echo $SOCAT_PEERADDR $SOCAT_PEERPORT' >/dev/null 2>&1 &
at inet socat UDP4-LISTEN:5000,bind=$S,fork EXEC:cat >/dev/null 2>&1 &
ping4() { at lan ping -c2 -W2 $S; }
udp() { [ "$(echo hello | at lan socat -t3 - UDP4:$S:5000,shut-none)" = hello ]; }
download() { [ "$(at lan timeout 60 nc -w 5 $S 81 </dev/null | md5sum)" = "$sum" ]; }
upload() { rm -f /tmp/up; at lan timeout 60 nc -N -w 5 $S 82 </tmp/blob; for i in 1 2 3 4 5; do [ -f /tmp/up ] && break; sleep 1; done; [ "$(md5sum </tmp/up)" = "$sum" ]; }
ports() { # 20 connections from the address and port set 4
  local i a p
  for i in $(seq 20); do
    read -r a p <<<"$(at lan timeout 5 nc -w 3 $S 83 </dev/null)"
    [ "$a" = 203.0.114.3 ] && [ $p -ge 1024 ] && [ $((p >> 6 & 15)) = 4 ] || return 1
  done
}
traffic() {
  wait_for 30 "$1: ping an IPv4 host" ping4
  check "$1: UDP" udp
  check "$1: 2 MB download intact" download
  check "$1: 2 MB upload intact" upload
  check "$1: 20 connections from the address and port set" ports
}
echo "== MAP-T with VPP as the border relay =="
relay map-t
traffic MAP-T
echo "== MAP-E with VPP as the border relay =="
relay map-e
# the MSS as docs/ipv4-over-ipv6.md recommends: VPP does not answer what is too long for MAP-E
cfg "interface Tunnel1" "tunnel mode map-e" "ip tcp adjust-mss 1420" >/tmp/cfg.out
traffic "MAP-E (kernel device)"
cfg "nat64 map-e domain 1" "forwarding-mapping-rule 1" "ipv6-prefix 2001:db8:200::/48" "ipv4-prefix 203.0.115.0/28" "port-parameters share-ratio 16" >/tmp/cfg.out
wait_for 20 "a forwarding rule makes it a TUN device" sh -c 'ip netns exec cpe ip -d link show dev Tunnel1 | grep -q tun'
traffic "MAP-E (user space)"
echo "== 6rd with VPP as the border relay =="
nomap # it takes neighbour advertisements for packets to relay
vpp create 6rd tunnel ip6-pfx 2001:db8:6000::/40 ip4-pfx 192.0.0.0/16 ip4-src 192.0.2.1 # with its route
r=$(vpp show interface | grep -o '^ip6ip-6rd[0-9]*')
echo "    VPP's interface: $r"
vpp set interface state $r up; vpp set interface unnumbered $r use host-nat0
wait_for 30 "6rd: the LAN reaches an IPv6 host" at lan ping -6 -c2 -W2 2001:db8:9::1
at inet sh -c 'while true; do nc -6 -l -p 91 -N </tmp/blob; done' >/dev/null 2>&1 &
sleep 1
check "6rd: 2 MB download intact" [ "$(at lan timeout 60 nc -6 -w 5 2001:db8:9::1 91 </dev/null | md5sum)" = "$sum" ]
check "no errors in the log" sh -c '! grep -E "level=ERROR|panic" /tmp/r.log'
[ -n "$HOLD" ] && sleep infinity
exit 0

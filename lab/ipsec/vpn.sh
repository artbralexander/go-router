#!/bin/sh
# Protected GRE and DMVPN, revocation and remote access, run inside the VM by
# "run.sh --vpn". Every site is a network namespace on the "Internet", the namespace inet:
#
#   srv 10.1.0.2 -- hub 192.0.2.1 --+-- s1 198.51.100.1, LAN 10.2.0.1    bgprouter spokes
#                                   +-- s2 203.0.113.1,  LAN 10.3.0.1
#                                   +-- s3 192.168.3.2, s4 192.168.4.2: behind 198.18.0.3
#                                   +-- ss 198.18.5.1, LAN 10.6.0.1      strongSwan, FRR
#                                   +-- pc1, pc2 192.168.8.2, .9.2: behind 198.18.0.8, VPN clients
#
# inet records everything it carries for the whole run: at the end the recording may hold
# no GRE and no packet of the inner networks.
#   sh vpn.sh [SECTION...]    SECTIONS: gre dmvpn dmvpn-nat frr revoke access mobike radius live
set -u
M=$(cd "$(dirname "$0")" && pwd)
[ $# -gt 0 ] || set -- $(cat $M/sections 2>/dev/null)
[ $# -gt 0 ] || set -- gre dmvpn dmvpn-nat frr revoke access mobike radius live
SECTIONS="$*"
. $M/lib.sh
R=hub # the router whose state a failure shows
diag() { cli $R -c "show crypto session" -c "show dmvpn" 2>&1 | head -40 | sed 's/^/       /'; grep -E 'WARN|ERROR|refused' /tmp/$R.log | tail -5 | cut -c1-300 | sed 's/^/       /'; for f in /tmp/ss-*/charon.log; do tail -4 $f; done 2>/dev/null | sed 's/^/       /'; }
want() { case " $SECTIONS " in *" $1 "*) echo "== $1"; return 0 ;; esac; return 1; }
both() { ns $1 ping -c1 -W1 -I $2 $3; }

echo "=== IPSEC VM START ==="
[ -f $M/bgprouter ] && cp $M/bgprouter /tmp/bgprouter && mount --bind /tmp/bgprouter /usr/local/bin/bgprouter
# "xs ROUTER COMMAND" shows, for use inside sh -c
printf '#!/bin/sh\nr=$1; shift\nexec ip netns exec $r bgprouter cli -a /run/bgprouter-$r/api.sock -c "$*"\n' >/usr/local/bin/xs; chmod +x /usr/local/bin/xs

# mkimage.sh installs packages without their scripts, which make these
for u in frr radius; do grep -q "^$u:" /etc/passwd || { addgroup -S $u; adduser -S -D -H -G $u $u; }; done 2>/dev/null
grep -q ^frrvty: /etc/group || addgroup -S frrvty
addgroup root frrvty

# ---------------------------------------------------------------- topology
for n in inet srv hub s1 s2 s3 s4 ss pc1 pc2; do
  ip netns add $n; ip -n $n link set lo up
  ns $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
done
site() { # NAMESPACE ADDRESS GATEWAY: the router namespaces get their addresses from bgprouter
  ip -n $1 link add wan type veth peer name $1 netns inet; ip -n $1 link set wan up; ip -n inet link set $1 up
  ip -n inet addr add $3/24 dev $1
  case $1 in
    hub) return ;;
    s1|s2|s3|s4) ip -n $1 link add lan type dummy; ip -n $1 link set lan up; return ;;
  esac
  ip -n $1 addr add $2/24 dev wan; ip -n $1 route add default via $3
}
site hub 192.0.2.1 192.0.2.254; site s1 198.51.100.1 198.51.100.254; site s2 203.0.113.1 203.0.113.254
site s3 192.168.3.2 192.168.3.254; site s4 192.168.4.2 192.168.4.254; site ss 198.18.5.1 198.18.5.254
site pc1 192.168.8.2 192.168.8.254; site pc2 192.168.9.2 192.168.9.254
ip -n srv link add eth0 type veth peer name lan netns hub; ip -n srv link set eth0 up; ip -n hub link set lan up
ip -n srv addr add 10.1.0.2/24 dev eth0; ip -n srv addr add 2001:db8:1::2/64 dev eth0
ip -n srv route add default via 10.1.0.1; ip -n srv -6 route add default via 2001:db8:1::1
ip -n ss link add lan type dummy; ip -n ss link set lan up; ip -n ss addr add 10.6.0.1/24 dev lan
ip -n inet addr add 198.18.0.3/32 dev lo; ip -n inet addr add 198.18.0.8/32 dev lo
ns inet nft 'add table ip n; add chain ip n post { type nat hook postrouting priority 100; }
add rule ip n post ip saddr { 192.168.3.0/24, 192.168.4.0/24 } meta l4proto { tcp, udp } snat to 198.18.0.3:20000-40000
add rule ip n post ip saddr { 192.168.8.0/24, 192.168.9.0/24 } meta l4proto { tcp, udp } snat to 198.18.0.8:20000-40000'
ns inet tcpdump -i any -s 160 -U -w /tmp/wan.pcap >/dev/null 2>&1 &
pcap=$!

# ---------------------------------------------------------------- strongSwan, one per namespace
KEY=lab-key-0123456789-abcdef
ssstart() { # NAMESPACE
  d=/tmp/ss-$1; mkdir -p $d/etc/x509 $d/etc/x509ca $d/etc/private $d/etc/conf.d
  v=$d/charon.vici routes=no; case $1 in pc*) routes=yes ;; ss) v=/var/run/charon.vici ;; esac # FRR looks there
  cat >$d/strongswan.conf <<X
charon {
  install_routes = $routes
  user = root
  group = root
  retransmit_tries = 3
  retransmit_timeout = 1.0
  load_modular = yes
  plugins {
    include /etc/strongswan.d/charon/*.conf
    vici { socket = unix://$v }
    resolve { file = $d/resolv.conf }
    revocation { load = no }
  }
  filelog { log { path = $d/charon.log
      default = 1
      flush_line = yes } }
}
X
  rm -f /var/run/charon.pid "$v"; : >$d/charon.log
  STRONGSWAN_CONF=$d/strongswan.conf ip netns exec $1 /usr/lib/strongswan/charon >/dev/null 2>&1 &
  echo $! >$d/pid
  # the first start reads all plugins from the disk: 3 s on an idle host, 0.1 s afterwards
  for i in $(seq 300); do [ -S $v ] && sw $1 --stats >/dev/null 2>&1 && return; sleep 0.1; done
  bad "strongSwan starts in $1" "$(tail -5 $d/charon.log)"
}
ssstop() { [ -f /tmp/ss-$1/pid ] && kill -9 $(cat /tmp/ss-$1/pid) 2>/dev/null; sleep 0.2; ip -n $1 xfrm state flush; ip -n $1 xfrm policy flush; ip -n $1 route flush table 220 2>/dev/null; }
sw() { n_=$1; shift; u=unix:///tmp/ss-$n_/charon.vici; [ $n_ = ss ] && u=unix:///var/run/charon.vici
  c_=$1; shift; STRONGSWAN_CONF=/tmp/ss-$n_/strongswan.conf SWANCTL_DIR=/tmp/ss-$n_/etc swanctl $c_ --uri $u "$@"; }
load() { cat >/tmp/ss-$1/etc/swanctl.conf; sw $1 --load-all --clear >/tmp/ss-$1/load 2>&1 || bad "strongSwan in $1 takes its configuration" "$(tail -3 /tmp/ss-$1/load)"; }

full() { # stop routers for good
  for r in "$@"; do
    if [ -f /tmp/$r.pid ] && kill -0 $(cat /tmp/$r.pid) 2>/dev/null; then touch /run/bgprouter-$r/api.sock.full-stop; stop $r; fi
  done
}
fresh() { # ROUTER, configuration on stdin
  full $1; rm -rf "/etc/lab-${1:?}"; mkdir -p /etc/lab-$1; cat >/etc/lab-$1/$1.cfg; start $1; }
clean() { # ROUTER: nothing of ours may be left in the kernel
  l=$(ip -n $1 xfrm state; ip -n $1 xfrm policy; ip -n $1 -o link show type xfrm; ip -n $1 -o link show type gre | grep -v gre0; ip -n $1 route show proto 171)
  [ -z "$l" ] && ok "a full stop of $1 leaves no SA, policy, tunnel or guard" || bad "a full stop of $1 leaves no SA, policy, tunnel or guard" "$l"; }
wanof() { case $1 in hub) echo 192.0.2.1 ;; s1) echo 198.51.100.1 ;; s2) echo 203.0.113.1 ;; s3) echo 192.168.3.2 ;; s4) echo 192.168.4.2 ;; esac; }
head_() { # ROUTER: what all configurations begin with. VRF=1 puts the outside in one
  w=$(wanof $1); f= v=; [ -n "${VRF:-}" ] && f=" vrf forwarding OUT" v="vrf OUT "
  cat <<X
hostname $1
router-id $w
api socket /run/bgprouter-$1/api.sock
ip routing
ipv6 unicast-routing
!
vrf definition OUT
!
vrf definition IN
!
interface wan
$f
 ip address $w 255.255.255.0
!
ip route ${v}0.0.0.0 0.0.0.0 ${w%.*}.254
!
firewall
 input-policy drop
!
X
}

# ---------------------------------------------------------------- GRE to strongSwan
if want gre; then
  ssstart ss
  ssgre() { # LOCAL REMOTE MODE
    load ss <<X
connections { hub { version = 2
    local_addrs = $1
    remote_addrs = $2
    proposals = aes256gcm16-prfsha384-ecp384
    local { auth = psk }
    remote { auth = psk }
    children { gre { mode = $3
        local_ts = dynamic[gre]
        remote_ts = dynamic[gre]
        esp_proposals = aes256gcm16 } } } }
secrets { ike-1 { secret = $KEY } }
X
  }
  hubgre() { # PEER MODE [TUNNEL-LINES]
    VRF=1 head_ hub; cat <<X
crypto ikev2 keyring K
 peer ss
  address $1
  pre-shared-key $KEY
!
crypto ikev2 profile P
 match identity remote address $1
 authentication local pre-share
 authentication remote pre-share
 keyring local K
 dpd 10 2 periodic
!
crypto ipsec transform-set T esp-gcm 256
 mode $2
!
crypto ipsec profile P
 set transform-set T
 set ikev2-profile P
!
interface lan
 vrf forwarding IN
 ip address 10.1.0.1 255.255.255.0
!
interface Tunnel1
 vrf forwarding IN
 ip address 10.0.0.1 255.255.255.252
 tunnel source 192.0.2.1
 tunnel destination $1
 tunnel vrf OUT
${3:-}
 tunnel protection ipsec profile P
!
ip route vrf IN 10.6.0.0 255.255.255.0 10.0.0.2
!
end
X
  }
  ip -n ss tunnel add gre1 mode gre local 198.18.5.1 remote 192.0.2.1 key 7 ttl 64
  ip -n ss link set gre1 mtu 1400 up; ip -n ss addr add 10.0.0.2/30 dev gre1; ip -n ss route add 10.1.0.0/24 dev gre1
  for m in transport tunnel; do
    ssgre 198.18.5.1 192.0.2.1 $m; hubgre 198.18.5.1 $m " tunnel key 7" | fresh hub
    wait_for 20 "GRE to strongSwan in $m mode, outside in a VRF" both srv 10.1.0.2 10.6.0.1
    check "the kernel's SAs are in $m mode" sh -c "ip -n hub xfrm state | grep -q 'mode $m'"
    m_=$(ip -n hub -o link show Tunnel1 | grep -o 'mtu [0-9]*' | cut -d' ' -f2)
    check "a packet of the tunnel's MTU ($m_) passes" sh -c "ip -n ss link set gre1 mtu $m_; ip netns exec srv ping -M do -c1 -W1 -s $((m_ - 28)) 10.6.0.1"
    sw ss --initiate --child gre --timeout 10 >/dev/null 2>&1
    check "strongSwan may initiate as well" both srv 10.1.0.2 10.6.0.1
  done
  # strongSwan gone, and GRE in clear from its address
  ns ss ping -q -i 0.2 -I 10.6.0.1 10.1.0.2 >/dev/null 2>&1 &
  ns srv ping -q -i 0.2 10.6.0.1 >/dev/null 2>&1 &
  n1=$(ns hub cat /sys/class/net/Tunnel1/statistics/rx_packets)
  ssstop ss; sleep 3
  n2=$(ns hub cat /sys/class/net/Tunnel1/statistics/rx_packets); sleep 3; n3=$(ns hub cat /sys/class/net/Tunnel1/statistics/rx_packets)
  [ "$n2" = "$n3" ] && ok "GRE that comes in clear is not taken ($n1, $n2, $n3 packets)" || bad "GRE that comes in clear is not taken" "$n1 $n2 $n3"
  quiet
  ip -n ss link del gre1
  full hub; clean hub
fi

# ---------------------------------------------------------------- DMVPN
dm() { # ROUTER NUMBER MODE: tunnel address 10.255.0.N, LAN 10.N.0.1; VRF=1: outside and inside in VRFs
  head_ $1; i= b="address-family ipv4 unicast" o=; [ -n "${VRF:-}" ] && i=" vrf forwarding IN" b="address-family ipv4 vrf IN" o=" tunnel vrf OUT"
  cat <<X
crypto ikev2 keyring K
 peer all
  address 0.0.0.0 0.0.0.0
  pre-shared-key $KEY
!
crypto ikev2 profile P
 match identity remote fqdn domain dmvpn.example.com
 identity local fqdn $1.dmvpn.example.com
 authentication local pre-share
 authentication remote pre-share
 keyring local K
 dpd 10 2 periodic
!
crypto ipsec transform-set T esp-gcm 256
 mode $3
!
crypto ipsec profile P
 set transform-set T
 set ikev2-profile P
!
interface lan
$i
 ip address 10.$2.0.1 255.255.255.0
!
interface Tunnel0
$i
 tunnel mode gre multipoint
 tunnel source wan
$o
 tunnel key 42
 tunnel mtu 1360
 ip address 10.255.0.$2 255.255.255.0
 ip nhrp network-id 1
 ip nhrp authentication dmvpn
 ip nhrp holdtime 60
X
  if [ $1 = hub ]; then
    echo " ip nhrp redirect"
  else
    printf ' ip nhrp nhs 10.255.0.1 nbma 192.0.2.1\n ip nhrp shortcut\n'
  fi
  printf ' tunnel protection ipsec profile P\n!\n'
  v=; [ -n "${VRF:-}" ] && v="vrf IN "
  if [ $1 = hub ]; then
    echo "ip route ${v}10.0.0.0 255.0.0.0 Null0"
    printf 'router bgp 65000\n'; [ -z "${VRF:-}" ] && for n in 2 3 4 5; do echo " neighbor 10.255.0.$n remote-as 65000"; done
    echo " $b"; [ -n "${VRF:-}" ] && for n in 2 3 4 5; do echo "  neighbor 10.255.0.$n remote-as 65000"; done
    echo "  network 10.0.0.0/8"
  else
    printf 'router bgp 65000\n'; [ -z "${VRF:-}" ] && echo " neighbor 10.255.0.1 remote-as 65000"
    echo " $b"; [ -n "${VRF:-}" ] && echo "  neighbor 10.255.0.1 remote-as 65000"
    echo "  network 10.$2.0.0/24"
  fi
  printf '!\nend\n'
}
from() { # ROUTER DESTINATION SOURCE: a ping of the inside
  if [ -n "${VRF:-}" ]; then ns $1 ip vrf exec IN ping -c1 -W1 -I $3 $2; else ns $1 ping -c1 -W1 -I $3 $2; fi; }

if want dmvpn; then
  VRF=1; T="vrf IN"
  dm hub 1 transport | fresh hub; dm s1 2 transport | fresh s1; dm s2 3 transport | fresh s2; dm s3 4 transport | fresh s3
  wait_for 40 "three spokes register over IPsec, one behind a NAT" sh -c "[ \$(ip -n hub neigh show dev Tunnel0 | grep -c 'lladdr.*PERMANENT') = 3 ]"
  check "the hub has a session with each" sh -c "[ \$(xs hub show crypto session | grep -c 'Session status: UP$') = 3 ]"
  check "phase 1: the hub's tunnel address" from s1 10.255.0.1 10.255.0.2
  wait_for 60 "BGP in the tunnel" sh -c "for n in 2 3 4; do ip -n hub route show $T | grep -q \"10.\$n.0.0/24\" || exit 1; done"
  wait_for 30 "the spokes have the summary" sh -c "ip -n s1 route show $T | grep -q 10.0.0.0/8 && ip -n s2 route show $T | grep -q 10.0.0.0/8 && ip -n s3 route show $T | grep -q 10.0.0.0/8"
  check "no SA between spokes yet" sh -c "! ip -n s1 xfrm state | grep -q 203.0.113.1"
  wait_for 20 "phase 2: a spoke's tunnel address" from s1 10.255.0.3 10.255.0.2
  wait_for 20 "phase 3: LAN to LAN" from s1 10.3.0.1 10.2.0.1
  wait_for 20 "s1 has an SA of its own with s2" sh -c "ip -n s1 xfrm state | grep -q 'dst 203.0.113.1'"
  wait_for 20 "and a shortcut route" sh -c "ip netns exec s1 ip vrf exec IN ping -c1 -W1 -I 10.2.0.1 10.3.0.1; ip -n s1 route show $T | grep -q '10.3.0.0/24.*via 10.255.0.3'"
  b1=$(ns hub cat /sys/class/net/Tunnel0/statistics/rx_packets)
  ns s1 ip vrf exec IN ping -q -c50 -i0.05 -W1 -I 10.2.0.1 10.3.0.1 >/tmp/direct.out
  b2=$(ns hub cat /sys/class/net/Tunnel0/statistics/rx_packets)
  grep -q ' 0% packet loss' /tmp/direct.out && [ $((b2 - b1)) -lt 20 ] && ok "50 packets went directly, none lost (the hub saw $((b2 - b1)))" || bad "50 packets went directly" "$((b2 - b1)) at the hub, $(grep loss /tmp/direct.out)"
  wait_for 20 "a spoke behind a NAT: LAN to LAN" from s3 10.2.0.1 10.4.0.1
  wait_for 40 "directly, in UDP through the NAT" sh -c "ip netns exec s3 ip vrf exec IN ping -c1 -W1 -I 10.4.0.1 10.2.0.1; ip -n s3 route show $T | grep -q '10.2.0.0/24.*via 10.255.0.2' && ip -n s3 xfrm state | grep -A9 'dst 198.51.100.1' | grep -q espinudp"
  check "traffic on that path" from s3 10.2.0.1 10.4.0.1
  # both ends of a shortcut are quiet: mapping, route and SA go
  wait_for 300 "without traffic the SA between the spokes goes" sh -c "! ip -n s1 xfrm state | grep -q 203.0.113.1 && ! ip -n s2 xfrm state | grep -q 198.51.100.1"
  check "and the hub's stay" sh -c "[ \$(xs hub show crypto session | grep -c 'Session status: UP$') = 3 ]"
  wait_for 20 "traffic makes a new one" sh -c "ip netns exec s1 ip vrf exec IN ping -c1 -W1 -I 10.2.0.1 10.3.0.1; ip -n s1 xfrm state | grep -q 'dst 203.0.113.1'"
  # a spoke dies, and one comes back
  (while [ ! -f /tmp/enough ]; do ns s1 ip vrf exec IN ping -c1 -W1 -I 10.2.0.1 10.3.0.1; ns s1 ip vrf exec IN ping -c1 -W1 -I 10.2.0.1 10.1.0.2; sleep 0.1; done) >/dev/null 2>&1 &
  stop s2 -KILL; sleep 3; start s2
  R=s2; wait_for 90 "a spoke was killed and started again: traffic is back" from s1 10.3.0.1 10.2.0.1; R=hub
  stop hub; sleep 3; start hub
  wait_for 90 "the hub was restarted: spokes register again" sh -c "[ \$(ip -n hub neigh show dev Tunnel0 | grep -c 'lladdr.*PERMANENT') = 3 ]"
  wait_for 90 "traffic to the hub's LAN is back" from s1 10.1.0.2 10.2.0.1
  cli hub -c "clear crypto session" >/dev/null
  wait_for 60 "clear crypto session on the hub: they come back" sh -c "[ \$(xs hub show crypto session | grep -c 'Session status: UP$') = 3 ]"
  wait_for 30 "and traffic" from s3 10.1.0.2 10.4.0.1
  touch /tmp/enough; sleep 2; rm /tmp/enough
  full s1 s2 s3 hub; clean s1; clean hub; VRF=
fi

if want dmvpn-nat; then
  dm hub 1 tunnel | fresh hub; dm s1 2 tunnel | fresh s1; dm s3 4 tunnel | fresh s3; dm s4 5 tunnel | fresh s4
  wait_for 40 "tunnel mode: two spokes behind one address register" sh -c "[ \$(ip -n hub neigh show dev Tunnel0 | grep -c 'lladdr.*PERMANENT') = 3 ]"
  wait_for 60 "BGP with all" sh -c "for n in 2 4 5; do ip -n hub route | grep -q \"10.\$n.0.0/24\" || exit 1; done"
  wait_for 30 "the first reaches the hub's LAN" from s3 10.1.0.2 10.4.0.1
  wait_for 30 "and so does the second" from s4 10.1.0.2 10.5.0.1
  ns s3 ping -q -c40 -i0.05 -W1 -I 10.4.0.1 10.1.0.2 >/tmp/a.out & ns s4 ping -q -c40 -i0.05 -W1 -I 10.5.0.1 10.1.0.2 >/tmp/b.out; sleep 1
  grep -q ' 0% packet loss' /tmp/a.out && grep -q ' 0% packet loss' /tmp/b.out && ok "both at once lose nothing" || bad "both at once lose nothing" "$(grep loss /tmp/a.out /tmp/b.out)"
  wait_for 30 "between them, through the hub" from s3 10.5.0.1 10.4.0.1
  wait_for 40 "one of them directly with a public spoke" sh -c "ip netns exec s4 ping -c1 -W1 -I 10.5.0.1 10.2.0.1; ip -n s4 route | grep -q '10.2.0.0/24.*via 10.255.0.2'"
  check "traffic on that path" from s4 10.2.0.1 10.5.0.1
  full s1 s3 s4 hub; clean s4
fi

# ---------------------------------------------------------------- FRR nhrpd with strongSwan
if want frr; then
  dm hub 1 transport | sed 's/^ ip nhrp authentication.*//; s/^router bgp/ip route 10.6.0.0 255.255.255.0 10.255.0.6\n&/' | fresh hub
  dm s1 2 transport | sed 's/^ ip nhrp authentication.*//' | fresh s1
  ip -n ss link add gre1 type gre key 42 ttl 64 local 198.18.5.1; ip -n ss addr add 10.255.0.6/32 dev gre1; ip -n ss link set gre1 mtu 1360 up
  ssstart ss
  load ss <<X
connections { dmvpn { version = 2
    proposals = aes256gcm16-prfsha384-ecp384
    dpd_delay = 15s
    local { auth = psk
      id = frr.dmvpn.example.com }
    remote { auth = psk }
    children { dmvpn { mode = transport
        local_ts = dynamic[gre]
        remote_ts = dynamic[gre]
        esp_proposals = aes256gcm16 } } } }
secrets { ike-1 { secret = $KEY } }
X
  mkdir -p /tmp/frr; chmod 777 /tmp/frr
  cat >/tmp/frr/nhrpd.conf <<X
hostname frr
interface gre1
 ip nhrp network-id 1
 ip nhrp holdtime 60
 ip nhrp nhs 10.255.0.1 nbma 192.0.2.1
 ip nhrp registration no-unique
 ip nhrp shortcut
 tunnel source wan
 tunnel protection vici profile dmvpn
X
  : >/tmp/frr/zebra.conf
  f="-u root -g root -z /tmp/frr/zserv.api --vty_socket /tmp/frr"
  ns ss /usr/lib/frr/zebra -d $f -i /tmp/frr/zebra.pid -f /tmp/frr/zebra.conf --log file:/tmp/frr/zebra.log >/tmp/frr/out 2>&1
  ns ss /usr/lib/frr/nhrpd -d $f -i /tmp/frr/nhrpd.pid -f /tmp/frr/nhrpd.conf --log file:/tmp/frr/nhrpd.log >>/tmp/frr/out 2>&1
  # for "tunnel source" nhrpd sets the tunnel up again without its key and leaves it down
  sleep 2; ip -n ss link set gre1 type gre key 42 ttl 64 local 198.18.5.1; ip -n ss link set gre1 up; ip -n ss route replace 10.0.0.0/8 via 10.255.0.1 dev gre1 onlink
  wait_for 60 "FRR with strongSwan registers at our hub" sh -c "ip -n hub neigh show dev Tunnel0 | grep -q '10.255.0.6 lladdr 198.18.5.1'" || { cat /tmp/frr/out; tail -5 /tmp/frr/*.log; }
  check "over IPsec" sh -c "ip -n ss xfrm state | grep -q 'dst 192.0.2.1' && xs hub show crypto session | grep -q frr.dmvpn.example.com"
  wait_for 30 "FRR's LAN reaches the hub's" both ss 10.6.0.1 10.1.0.2
  wait_for 60 "our spoke gets an SA with FRR's, and a shortcut" sh -c "ip netns exec s1 ping -c1 -W1 -I 10.2.0.1 10.6.0.1; ip -n s1 route | grep -q '10.6.0.0/24.*via 10.255.0.6' && ip -n s1 xfrm state | grep -q 'dst 198.18.5.1'" || { R=s1; diag; R=hub; vtysh --vty_socket /tmp/frr -c 'show ip nhrp cache' -c 'show dmvpn'; }
  wait_for 30 "spoke to spoke with FRR" from s1 10.6.0.1 10.2.0.1
  kill $(cat /tmp/frr/nhrpd.pid) $(cat /tmp/frr/zebra.pid); ssstop ss; ip -n ss link del gre1
  full s1 hub
fi

# ---------------------------------------------------------------- certificates
P=/tmp/pki; mkdir -p $P /tmp/www
mkca() { [ -f $P/ca.pem ] || { pki --gen --type ecdsa --size 256 --outform pem >$P/ca.key; pki --self --ca --lifetime 3650 --in $P/ca.key --type ecdsa --dn "CN=Lab CA" --outform pem >$P/ca.pem; : >$P/index.txt; }; }
ser=16
issue() { # NAME [OPTIONS]: a certificate for NAME.example.com
  n=$1; shift; ser=$((ser + 1)); s=$(printf %02X $ser); echo $s >$P/$n.serial
  pki --gen --type ecdsa --size 256 --outform pem >$P/$n.key
  pki --pub --in $P/$n.key --type ecdsa | pki --issue --cacert $P/ca.pem --cakey $P/ca.key --serial $s --dn "CN=$n.example.com" --san $n.example.com --lifetime 365 --outform pem "$@" >$P/$n.pem
  printf 'V\t301231235959Z\t\t%s\tunknown\t/CN=%s.example.com\n' $s $n >>$P/index.txt
  cat $P/$n.pem $P/ca.pem $P/$n.key >$P/$n.chain; }
give() { # NAMESPACE NAME: strongSwan's certificate, in place of the previous
  d=/tmp/ss-$1/etc; cp $P/ca.pem $d/x509ca/; cp $P/$2.pem $d/x509/own.pem; cp $P/$2.key $d/private/own.key; }
crl() { # [NAME]: publishes a new list, with this one on it
  pki --signcrl --cacert $P/ca.pem --cakey $P/ca.key --lifetime 1 --digest sha256 ${1:+--reason key-compromise --serial $(cat $P/$1.serial)} >/tmp/www/ca.crl 2>/tmp/crl.err || bad "the CA signs a list" "$(cat /tmp/crl.err)"; }
import() { cli hub -c "crypto pki import LAB pem url $P/$1.chain" >/tmp/import.out 2>&1 && cli hub -c "write memory" >>/tmp/import.out 2>&1 || bad "import" "$(cat /tmp/import.out)"; }

if want revoke; then
  mkca; W=http://192.0.2.254
  for n in hub ss ss2; do issue $n --crl $W/ca.crl --ocsp $W:8888; done
  crl
  ip netns exec inet busybox-extras httpd -f -p 192.0.2.254:80 -h /tmp/www & web=$!
  ocsp() { ip netns exec inet openssl ocsp -port 8888 -index $P/index.txt -CA $P/ca.pem -rsigner $P/ca.pem -rkey $P/ca.key -rmd sha256 -nmin 60 >/tmp/ocsp.log 2>&1 & ocsp=$!; sleep 0.5; }
  ocsp
  ip -n ss link add ipsec0 type xfrm if_id 7; ip -n ss link set ipsec0 mtu 1400 up; ip -n ss route add 10.1.0.0/24 dev ipsec0
  hubcert() { head_ hub; cat <<X
crypto pki trustpoint LAB
 revocation-check $1
!
crypto ikev2 profile P
 match identity remote fqdn domain example.com
 identity local fqdn hub.example.com
 authentication local ecdsa-sig
 authentication remote ecdsa-sig
 pki trustpoint LAB
!
crypto ipsec profile P
 set ikev2-profile P
!
interface lan
 ip address 10.1.0.1 255.255.255.0
!
interface Tunnel1
 ip address 10.0.0.1 255.255.255.252
 tunnel source 192.0.2.1
 tunnel destination 198.18.5.1
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile P
!
ip route 10.6.0.0 255.255.255.0 Tunnel1
!
end
X
  }
  sscert() { # NAME
    ssstop ss 2>/dev/null; ssstart ss; give ss $1; load ss <<X
connections { hub { version = 2
    remote_addrs = 192.0.2.1
    proposals = aes256gcm16-prfsha384-ecp384
    local { auth = pubkey
      certs = own.pem
      id = $1.example.com }
    remote { auth = pubkey
      id = hub.example.com }
    children { net { local_ts = 0.0.0.0/0
        remote_ts = 0.0.0.0/0
        if_id_in = 7
        if_id_out = 7
        esp_proposals = aes256gcm16 } } } }
X
  }
  refused() { xs hub show crypto session | grep -v "${2:-cannot be checked}" | grep -q "$1"; }
  gone="the certificate .* is revoked" # not "it cannot be checked whether the certificate ... is revoked"
  sscert ss; hubcert crl | fresh hub; import hub
  wait_for 40 "the CA's list is fetched, the tunnel comes up" both srv 10.1.0.2 10.6.0.1
  check "show crypto pki crls has the list" sh -c "xs hub show crypto pki crls | grep -q ca.crl"
  crl ss; cli hub -c "clear crypto pki crls" >/dev/null
  wait_for 330 "the certificate is revoked: the session ends" sh -c "! ip netns exec srv ping -c1 -W1 10.6.0.1"
  wait_for 60 "and does not come back, for that reason" refused "$gone"
  sscert ss2
  wait_for 90 "another certificate of the CA works" both srv 10.1.0.2 10.6.0.1

  sscert ss2; hubcert ocsp | fresh hub; import hub
  wait_for 40 "OCSP says good: the tunnel comes up" both srv 10.1.0.2 10.6.0.1
  check "the responder was asked" sh -c "xs hub show crypto pki crls | grep -q 8888"
  kill $ocsp; sed -i "s/^V\(\t[^\t]*\t\)\t$(cat $P/ss2.serial)\t/R\1240101000000Z\t$(cat $P/ss2.serial)\t/" $P/index.txt; ocsp
  sscert ss2; hubcert ocsp | fresh hub; import hub
  wait_for 60 "OCSP says revoked: refused" refused "$gone"
  if both srv 10.1.0.2 10.6.0.1 >/dev/null 2>&1; then bad "no tunnel"; else ok "no tunnel"; fi
  kill $ocsp; issue ss3 --crl $W/ca.crl --ocsp $W:8888
  sscert ss3; hubcert ocsp | fresh hub; import hub
  wait_for 60 "the responder is down: refused" refused "cannot be checked" "^$"
  sscert ss3; hubcert "ocsp none" | fresh hub; import hub
  wait_for 60 "with none it is accepted" both srv 10.1.0.2 10.6.0.1
  kill $web; ssstop ss; ip -n ss link del ipsec0; full hub
fi

# ---------------------------------------------------------------- remote access
hubra() { # PROFILE-LINES [LIST-METHODS] [VRF-LINE]
  head_ hub; cat <<X
aaa new-model
radius server RAD
 address ipv4 10.1.0.2 auth-port 1812 acct-port 1813
 key radius-secret-1
 timeout 2
 retransmit 1
!
aaa authentication login VPN ${2:-local}
aaa local authentication attempts max-fail 5
!
username alice password wonder-land-1
username bob password builder-22
!
ip local pool CLIENTS 10.9.0.10 10.9.0.20
ipv6 local pool CLIENTS6 2001:db8:9::/112 128
!
crypto pki trustpoint LAB
!
crypto ikev2 authorization policy CLIENTS
 pool CLIENTS
 ipv6 pool CLIENTS6
 dns 10.1.0.2
 route set remote ipv4 10.1.0.0 255.255.255.0
 route set remote ipv4 10.9.0.0 255.255.255.0
 route set remote ipv6 2001:db8:1::/64
!
crypto ikev2 profile C
 match identity remote any
 identity local fqdn hub.example.com
 authentication local ecdsa-sig
$1
 pki trustpoint LAB
 lifetime 120
 virtual-template 1
!
crypto ipsec transform-set T esp-gcm 256
!
crypto ipsec profile C
 set transform-set T
 set ikev2-profile C
 set security-association lifetime seconds 120
!
interface lan
${3:-}
 ip address 10.1.0.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
!
interface other
 ip address 10.20.0.1 255.255.255.0
!
interface Virtual-Template1
${3:-}
 ip address 10.9.0.1 255.255.255.0
 ipv6 address 2001:db8:9::ffff/112
 tunnel source wan
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile C
!
end
X
}
EAP=" authentication remote eap query-identity
 aaa authentication eap VPN
 aaa authorization group eap list default CLIENTS"
pc() { # NAMESPACE LOCAL-LINES [CHILD-LINES]; SECRET=...
  load $1 <<X
connections { office { version = 2
    remote_addrs = 192.0.2.1
    vips = 0.0.0.0, ::
    proposals = aes256gcm16-prfsha256-ecp256
    ${IKEX:-}
    local { $2 }
    remote { auth = pubkey
      id = hub.example.com }
    children { net { remote_ts = 0.0.0.0/0, ::/0
        esp_proposals = aes256gcm16
        ${3:-} } } } }
secrets { ${SECRET:-} }
X
}
dial() { sw $1 --initiate --child net --timeout 15; }
hang() { sw $1 --terminate --ike office --timeout 5 >/dev/null 2>&1; }
vip() { ip -n $1 -${2:-4} -o addr show | grep -o "10\.9\.0\.[0-9]*\|2001:db8:9::[0-9a-f]*" | head -1; }
alice="auth = eap-mschapv2
      id = laptop
      eap_id = alice"
bob="auth = eap-mschapv2
      id = laptop
      eap_id = bob"
AS='eap-a { id = alice
    secret = wonder-land-1 }' BS='eap-b { id = bob
    secret = builder-22 }'

has() { case " $SECTIONS " in *" $1 "*) ;; *) return 1 ;; esac; }
if has access || has mobike || has radius || has live; then
  mkca; issue hub; issue phone
  ip -n hub link add other type dummy; ip -n hub link set other up
  ssstart pc1; ssstart pc2; for n in pc1 pc2; do cp $P/ca.pem /tmp/ss-$n/etc/x509ca/; done
fi
if want access; then
  hubra "$EAP" | fresh hub; import hub
  SECRET=$AS pc pc1 "$alice"; SECRET=$BS pc pc2 "$bob"
  check "a client logs in with a password" dial pc1
  check "and another one behind the same address" dial pc2
  A=$(vip pc1) B=$(vip pc2)
  [ -n "$A" ] && [ -n "$B" ] && [ "$A" != "$B" ] && ok "they have addresses of the pool: $A, $B" || { bad "addresses" "$A $B"; diag; }
  check "a client reaches the LAN" ns pc1 ping -c1 -W1 10.1.0.2
  check "the LAN reaches the client" ns srv ping -c1 -W1 $A
  check "with IPv6" ns pc1 ping -c1 -W1 -I "$(vip pc1 6)" 2001:db8:1::2
  check "client to client through the router" ns pc1 ping -c1 -W2 $B
  ns pc1 ping -q -c100 -i0.02 -W1 10.1.0.2 >/tmp/a.out & ns pc2 ping -q -c100 -i0.02 -W1 10.1.0.2 >/tmp/b.out; sleep 1
  grep -q ' 0% packet loss' /tmp/a.out && grep -q ' 0% packet loss' /tmp/b.out && ok "both at once lose nothing" || bad "both at once lose nothing" "$(grep loss /tmp/a.out /tmp/b.out)"
  check "the client knows its DNS server" grep -q 10.1.0.2 /tmp/ss-pc1/resolv.conf
  check "it is given only the permitted networks" sh -c "ip -n pc1 xfrm policy | grep -q 'dst 10.1.0.0/24' && ! ip -n pc1 xfrm policy | grep 'src 10.9' | grep -q 'dst 0.0.0.0/0 '"
  check "show crypto session names user and address" sh -c "xs hub show crypto session | grep -q 'User: alice, assigned address: $A'"
  check "show ip route has the pool" sh -c "xs hub show ip route | grep -Eq '^U.*10.9.0'"
  # what the kernel of the router refuses, whatever a client sends
  spoof() { # SOURCE DESTINATION WHERE: pc1 sends this through its SA; it may not appear in WHERE
    # the router's own tcpdump sees what IPsec has decrypted before the kernel refuses it: there an answer counts
    f_="icmp and src $1 and dst $2"; [ $3 = hub ] && f_="icmp and src $2 and dst $1"
    ip -n pc1 xfrm policy flush; [ "$1" = $A ] || ip -n pc1 addr add $1/32 dev lo; ip -n pc1 route replace $2 dev wan src $1
    rq=$(ip -n pc1 xfrm state | grep -A1 'dst 192.0.2.1' | grep -o 'reqid [0-9]*' | head -1)
    ip -n pc1 xfrm policy add src $1/32 dst $2/32 dir out tmpl src 192.168.8.2 dst 192.0.2.1 proto esp $rq mode tunnel
    ns $3 timeout 4 tcpdump -ni any "$f_" >/tmp/spoof.out 2>/dev/null & sleep 1
    c1=$(ns hub awk '{n += $2} END{print n}' /proc/net/xfrm_stat)
    ns pc1 ping -c3 -i0.3 -W1 -I $1 $2 >/dev/null 2>&1
    c2=$(ns hub awk '{n += $2} END{print n}' /proc/net/xfrm_stat)
    sleep 3; ip -n pc1 xfrm policy flush; [ "$1" = $A ] || ip -n pc1 addr del $1/32 dev lo; ip -n pc1 route del $2 dev wan 2>/dev/null
    ! grep -q ICMP /tmp/spoof.out || { cat /tmp/spoof.out; return 1; }
    [ $((c2 - c1)) -ge 3 ] || { echo "the router's kernel refused $((c2 - c1)) packets, not 3: were they sent?"; return 1; }; }
  check "a client cannot use another's address" spoof $B 10.1.0.2 srv
  check "nor a LAN address" spoof 10.1.0.77 10.1.0.2 srv
  check "nor reach a network that is not permitted" spoof $A 10.20.0.1 hub
  hang pc1; check "pc1 connects again" dial pc1
  [ "$(vip pc1)" = "$A" ] && ok "and has the same address" || bad "and has the same address" "$A, now $(vip pc1)"
  hang pc1; hang pc2

  SECRET='eap-a { id = alice
    secret = wrong-one }' pc pc1 "$alice"
  if dial pc1 >/dev/null 2>&1; then bad "a wrong password is refused"; else ok "a wrong password is refused"; fi
  check "the log says who and why" sh -c "grep 'ikev2 client refused' /tmp/hub.log | grep alice | grep -q 'wrong password'"
  for i in 1 2 3 4; do dial pc1 >/dev/null 2>&1; done
  SECRET=$AS pc pc1 "$alice"
  if dial pc1 >/dev/null 2>&1; then bad "locked out after five"; else ok "locked out after five"; fi
  xs hub clear aaa local user lockout username vpn/alice >/dev/null
  check "unlocked" dial pc1
  check "clear crypto session username" sh -c "xs hub clear crypto session username alice; sleep 1; ! xs hub show crypto session | grep -q 'User: alice'"
  hang pc1

  IKEX="rekey_time = 9s
    over_time = 60s" SECRET=$AS pc pc1 "$alice" "rekey_time = 5s
        life_time = 60s"
  dial pc1 >/dev/null 2>&1
  ns pc1 ping -q -i 0.05 -w 40 10.1.0.2 >/tmp/a.out
  l=$(awk '/packets transmitted/{print $1 - $4}' /tmp/a.out)
  [ "${l:-99}" -le 2 ] && ok "the client rekeys ESP every 5 s and IKE every 9 s: $l packets lost (strongSwan drops its old SA at once)" || bad "the client rekeys" "$(grep loss /tmp/a.out)"
  hang pc1; IKEX= ; SECRET=$AS pc pc1 "$alice" "rekey_time = 0"
  dial pc1 >/dev/null 2>&1
  a=$(ip -n hub xfrm state | grep spi | sort)
  ns pc1 ping -q -i 0.05 -w 150 10.1.0.2 >/tmp/a.out
  [ "$a" != "$(ip -n hub xfrm state | grep spi | sort)" ] && grep -q ' 0% packet loss' /tmp/a.out && ok "the router rekeys both with lifetimes of 120 s, no packet lost" || bad "the router rekeys" "$(grep loss /tmp/a.out)"

  # nothing for a client leaves in clear, whatever happens to the interface
  ns srv ping -q -i 0.05 $A >/dev/null 2>&1 &
  ns srv ping -q -i 0.05 10.9.0.19 >/dev/null 2>&1 & # nobody has it
  printf 'interface Virtual-Template1\nshutdown\n' | conf hub >/dev/null; sleep 2
  check "shut down: the pool is refused" sh -c "ip -n hub route get $A 2>&1 | grep -qi unreachable"
  printf 'interface Virtual-Template1\nno shutdown\n' | conf hub >/dev/null; hang pc1
  wait_for 20 "open again" dial pc1
  stop hub; sleep 2; start hub; hang pc1
  wait_for 30 "the router was restarted, the client dials again" dial pc1
  check "and reaches the LAN" ns pc1 ping -c1 -W1 10.1.0.2
  quiet; hang pc1; hang pc2

  # certificates, with the inside in a VRF
  hubra " authentication remote ecdsa-sig
 aaa authorization group cert list default CLIENTS" local " vrf forwarding IN" | fresh hub; import hub
  give pc1 phone; pc pc1 "auth = pubkey
      certs = own.pem
      id = phone.example.com"
  check "a client with a certificate, inside in a VRF" dial pc1
  check "it reaches the LAN" ns pc1 ping -c1 -W1 10.1.0.2
  SECRET=$BS pc pc2 "$bob"
  if dial pc2 >/dev/null 2>&1; then bad "a password is not enough there"; else ok "a password is not enough there"; fi
  hang pc1; full hub; clean hub
fi

# ---------------------------------------------------------------- a client that changes networks
if want mobike; then
  # pc1 has two ways out: "wan", behind the NAT, and "cell", with a public address
  ip -n pc1 link add cell type veth peer name pc1c netns inet; ip -n inet link set pc1c up; ip -n inet addr add 198.18.7.254/24 dev pc1c
  ip -n pc1 link set cell up; ip -n pc1 addr add 198.18.7.2/24 dev cell; ip -n pc1 link set cell down
  # strongSwan takes its routes (table 220) away for a moment when it moves: then the client itself
  # would send in clear
  ip -n pc1 route add unreachable 10.1.0.0/24
  cell() { ip -n pc1 link set cell up; ip -n pc1 route replace default via 198.18.7.254 dev cell metric 500; }
  wan() { ip -n pc1 link set wan up; ip -n pc1 route replace default via 192.168.8.254 dev wan; }
  outside() { ip -n hub xfrm state | grep -c "$1"; }
  spis() { ip -n hub xfrm state | grep -o 'spi 0x[0-9a-f]*' | sort | tr '\n' ' '; }
  hubra "$EAP
 mobike" | fresh hub; import hub
  SECRET=$AS pc pc1 "$alice"; check "a client behind the NAT" dial pc1
  A=$(vip pc1); S=$(spis)
  check "MOBIKE is agreed" sh -c "xs hub show crypto ikev2 sa detailed | grep -q 'MOBIKE: in use, changes of address: 0'"
  move() { # WHAT NEW-ADDRESS OLD-ADDRESS LEAVE-COMMAND...: under traffic both ways
    w_=$1 n_a=$2 o_a=$3; shift 3
    ns pc1 ping -q -i 0.05 -w 20 10.1.0.2 >/tmp/m1.out & p1=$!
    ns srv ping -q -i 0.05 -w 20 $A >/tmp/m2.out & p2=$!
    sleep 3; "$@"; wait $p1 $p2
    for f in m1 m2; do l=$(awk '/packets transmitted/{print $1 - $4}' /tmp/$f.out)
      [ "${l:-999}" -le 100 ] && ok "$w_: $l of 400 packets lost ($f)" || { bad "$w_: $f" "$(grep loss /tmp/$f.out)"; diag; }; done
    [ $(outside "$n_a") = 2 ] && [ $(outside "$o_a") = 0 ] && ok "$w_: both SAs are at $n_a" || bad "$w_: both SAs are at $n_a" "$(ip -n hub xfrm state | grep src)"
    [ "$(vip pc1)" = "$A" ] && [ "$(spis)" = "$S" ] && ok "$w_: the same address inside, the same SAs" || bad "$w_: the same session" "$(vip pc1), was $A; $(spis), was $S"; }
  cell; move "to a network without NAT" 198.18.7.2 198.18.0.8 ip -n pc1 link set wan down
  [ $(outside encap) = 0 ] && ok "no UDP there" || bad "no UDP there" "$(ip -n hub xfrm state | grep encap)"
  wan; sleep 1; move "and back behind the NAT" 198.18.0.8 198.18.7.2 ip -n pc1 link set cell down
  [ $(outside encap) = 2 ] && ok "UDP again" || bad "UDP again" "$(ip -n hub xfrm state)"
  check "the changes are counted" sh -c "xs hub show crypto ikev2 sa detailed | grep -q 'changes of address: [2-9]'"
  sw pc1 --rekey --child net >/dev/null 2>&1; sleep 2
  [ "$(spis)" != "$S" ] && ns pc1 ping -c1 -W1 10.1.0.2 >/dev/null && ok "rekeyed afterwards" || bad "rekeyed afterwards" "$(spis), was $S"
  sw pc1 --rekey --ike office >/dev/null 2>&1; sleep 2
  two() { [ "$(ip -n hub xfrm state | grep -c 'proto esp')" = 2 ]; }
  wait_for 10 "the replaced SAs are gone" two; S=$(spis)
  cell; move "after a new IKE SA" 198.18.7.2 198.18.0.8 ip -n pc1 link set wan down
  # both networks gone, long enough for the client to notice
  ns srv ping -q -i 0.05 $A >/dev/null 2>&1 & p=$!
  ip -n pc1 link set cell down; sleep 5; wan
  wait_for 20 "after a while without any network" ns pc1 ping -c1 -W1 10.1.0.2
  kill $p; quiet; hang pc1

  # without the command such a client has to connect anew
  hubra "$EAP" | fresh hub; import hub; hang pc1
  check "without \"mobike\"" dial pc1
  check "it is not agreed" sh -c "! xs hub show crypto ikev2 sa detailed | grep -q MOBIKE"
  hang pc1; ip -n pc1 link del cell; ip -n pc1 route del unreachable 10.1.0.0/24; full hub; clean hub
fi

if want radius; then
  D=/etc/raddb; rm -f /etc/raddb/mods-enabled/eap /etc/raddb/sites-enabled/default /etc/raddb/sites-enabled/inner-tunnel
  for m in mschap files; do ln -sf ../mods-available/$m $D/mods-enabled/$m; done
  cat >$D/clients.conf <<X
client hub { ipaddr = 10.1.0.1
  secret = radius-secret-1 }
X
  printf 'carol Cleartext-Password := "carols-own-3"\n  Session-Timeout = 60\n' >$D/mods-config/files/authorize
  issue rad; cat $P/rad.pem $P/rad.key >$P/rad.both
  cat >$D/mods-enabled/eap <<X
eap {
  default_eap_type = mschapv2
  timer_expire = 60
  max_sessions = 100
  tls-config tls-common {
    private_key_file = $P/rad.both
    certificate_file = $P/rad.both
    ca_file = $P/ca.pem
    tls_min_version = "1.2"
    tls_max_version = "1.2"
    fragment_size = 1024
  }
  tls {
    tls = tls-common
  }
  mschapv2 {
  }
}
X
  cat >$D/sites-enabled/lab <<X
server lab {
  listen {
    type = auth
    ipaddr = 10.1.0.2
    port = 1812
  }
  authorize {
    files
    eap {
      ok = return
    }
  }
  authenticate {
    Auth-Type MS-CHAP {
      mschap
    }
    eap
  }
  listen {
    type = acct
    ipaddr = 10.1.0.2
    port = 1813
  }
  accounting {
    detail
  }
}
X
  cat >$D/mods-enabled/detail <<X
detail {
  filename = /tmp/acct/detail
}
X
  mkdir -p /tmp/acct; rm -f /tmp/acct/detail; chown radius:radius /tmp/acct
  hubra "$EAP" "group radius local" | fresh hub; import hub
  # the image is made without the package scripts that give the files to the user radius
  mkdir -p /var/run/radiusd; chown -R radius:radius $D /var/run/radiusd /var/log/radius
  ip netns exec srv radiusd -X >/tmp/radius.log 2>&1 & rad=$!
  sleep 2; kill -0 $rad 2>/dev/null || bad "FreeRADIUS starts" "$(tail -5 /tmp/radius.log)"
  SECRET='eap-c { id = carol
    secret = carols-own-3 }' pc pc1 "auth = eap-mschapv2
      eap_id = carol"
  check "a password that only the RADIUS server knows" dial pc1
  t0=$(date +%s)
  check "traffic" ns pc1 ping -c1 -W1 10.1.0.2
  give pc2 phone; pc pc2 "auth = eap-tls
      certs = own.pem
      id = phone.example.com
      aaa_id = rad.example.com"
  check "EAP-TLS through the RADIUS server" dial pc2
  check "traffic" ns pc2 ping -c1 -W1 10.1.0.2
  wait_for 80 "Session-Timeout ends a session" sh -c "! xs hub show crypto session | grep -q 'User: carol'"
  t0=$(($(date +%s) - t0)); [ $t0 -ge 50 ] && ok "after $t0 s" || bad "after $t0 s, not 60"
  hang pc1; hang pc2
  SECRET=$AS pc pc1 "$alice"
  if dial pc1 >/dev/null 2>&1; then bad "a refusal by the server is final"; else ok "a refusal by the server is final"; fi
  kill $rad; sleep 1
  check "the server is down: local users" dial pc1
  hang pc1

  # ---- what single users get, and accounting
  # rec USER TYPE [REGEXP...]: the newest record of this type has all of them
  rec() { u_=$1 t_=$2; shift 2
    awk -v RS= -v u="$u_" -v t="$t_" '$0 ~ "User-Name = \"" u "\"" && $0 ~ "Acct-Status-Type = " t {x = $0} END{print x}' /tmp/acct/detail >/tmp/rec
    for x_; do grep -qE "$x_" /tmp/rec || { echo "no $x_ in"; cat /tmp/rec; return 1; }; done; [ -s /tmp/rec ]; }
  num() { awk -v k="$1" '$1 == k {print $3}' /tmp/rec; }
  has() { ip -n $1 addr show | grep -q "$2/"; }
  radius() { ip netns exec srv radiusd -X >>/tmp/radius.log 2>&1 & rad=$!; sleep 2; kill -0 $rad 2>/dev/null || bad "FreeRADIUS starts" "$(tail -5 /tmp/radius.log)"; }
  ask() { printf '%s\n' "$2" | ip netns exec srv radclient -d $D -x -t 2 -r 1 10.1.0.1:3799 $1 coa-secret-1 2>&1; } # disconnect|coa ATTRIBUTES
  cat >$D/mods-config/files/authorize <<X
dora Cleartext-Password := "doras-own-4"
  Framed-IP-Address = 10.9.0.15,
  Framed-IPv6-Address = 2001:db8:9::15,
  MS-Primary-DNS-Server = 10.1.0.3,
  Class = "0x646f7261",
  Acct-Interim-Interval = 60
erik Cleartext-Password := "eriks-own-5"
  Framed-IP-Address = 10.77.0.5
fred Cleartext-Password := "freds-own-6"
  Framed-Pool = "STAFF",
  Idle-Timeout = 25
gina Cleartext-Password := "ginas-own-7"
  Framed-IP-Address = 10.9.0.15
X
  chown -R radius:radius $D; radius
  {
    hubra "$EAP
 aaa authorization user eap cached
 aaa accounting eap ACCT" "group radius local" | sed '/^end$/d'
    cat <<X
aaa accounting network ACCT start-stop group radius
aaa attribute list ALICE
 attribute type addr 10.9.0.18
!
username alice aaa attribute list ALICE
ip local pool STAFF 10.9.0.40 10.9.0.41
aaa server radius dynamic-author
 client 10.1.0.2 server-key coa-secret-1
 port 3799
!
end
X
  } | fresh hub; import hub
  user() { # NAMESPACE NAME SECRET
    SECRET="eap-x { id = $2
    secret = $3 }" pc $1 "auth = eap-mschapv2
      eap_id = $2"; }
  user pc1 dora doras-own-4; user pc2 gina ginas-own-7
  check "a user with Framed-IP-Address logs in" dial pc1
  check "it has that address" has pc1 10.9.0.15
  check "and that IPv6 address" has pc1 2001:db8:9::15
  check "and its own DNS server" grep -q 10.1.0.3 /tmp/ss-pc1/resolv.conf
  wait_for 10 "a start record" rec dora Start "Framed-IP-Address = 10.9.0.15" "Class = 0x646f7261" "Acct-Session-Id" "NAS-Port-Type = Virtual" 'Calling-Station-Id = "198.18.0.8"'
  if dial pc2 >/dev/null 2>&1; then bad "another user with the same address is refused"; else ok "another user with the same address is refused"; fi
  check "the log says why" grep -q "in use by user dora" /tmp/hub.log
  ns pc1 ping -q -c50 -i0.02 -s 1000 10.1.0.2 >/dev/null
  wait_for 75 "an interim record after a minute" rec dora Interim-Update "Acct-Input-Packets = [5-9][0-9]"
  ns pc1 ping -q -c50 -i0.02 -s 1000 10.1.0.2 >/dev/null
  hang pc1
  wait_for 10 "a stop record with the cause" rec dora Stop "Acct-Terminate-Cause = User-Request" "Class = 0x646f7261"
  i=$(num Acct-Input-Octets) o=$(num Acct-Output-Octets) n=$(num Acct-Input-Packets) s=$(num Acct-Session-Time)
  [ "${n:-0}" -ge 100 ] && [ "$n" -le 130 ] && [ "$i" -ge 102800 ] && [ "$i" -le 125000 ] && [ "$o" -ge 102800 ] && [ "$s" -ge 60 ] && ok "with what 100 pings of 1028 bytes are: $n packets, $i bytes in, $o out, $s s" || bad "the counters" "$(cat /tmp/rec)"

  user pc1 erik eriks-own-5
  check "a user with an address outside of the pool" dial pc1
  check "it has it" has pc1 10.77.0.5
  check "the LAN reaches it" ns srv ping -c1 -W1 10.77.0.5
  check "there is a route" sh -c "xs hub show ip route | grep -q 10.77.0.5"
  check "Disconnect ends the session" sh -c "printf 'User-Name = erik\n' | ip netns exec srv radclient -d $D -x -t 2 -r 1 10.1.0.1:3799 disconnect coa-secret-1 | grep -q Disconnect-ACK"
  wait_for 10 "with a record" rec erik Stop "Acct-Terminate-Cause = Admin-Reset"
  wait_for 5 "and the route is gone" sh -c "! ip -n hub route show table all | grep -q 10.77.0.5"
  hang pc1
  user pc1 fred freds-own-6
  check "a user with Framed-Pool" dial pc1
  check "its address is of that pool" has pc1 10.9.0.4[01]
  wait_for 10 "its start record" rec fred Start; ask coa "Acct-Session-Id = $(num Acct-Session-Id)
Session-Timeout = 600" >/tmp/coa.out; grep -q CoA-ACK /tmp/coa.out && xs hub show crypto session | grep -q "Session ends in: 0*[0-9:hms]*" && ok "CoA sets the time that is left" || bad "CoA" "$(cat /tmp/coa.out; xs hub show crypto session)"
  ns pc1 ping -q -i 1 -c 30 10.1.0.2 >/tmp/a.out; grep -q ' 0% packet loss' /tmp/a.out && ok "30 s with traffic: no idle timeout" || bad "traffic" "$(cat /tmp/a.out)"
  wait_for 45 "Idle-Timeout ends a session without traffic" rec fred Stop "Acct-Terminate-Cause = Idle-Timeout"
  hang pc1

  # nothing waits for a server that does not answer
  user pc1 dora doras-own-4; check "dora again" dial pc1; wait_for 10 "started" rec dora Start
  kill $rad; sleep 1; : >/tmp/acct/detail
  SECRET=$AS pc pc2 "$alice"
  check "the accounting server is dead: a local user logs in" dial pc2
  check "with the address of its attribute list" has pc2 10.9.0.18
  check "traffic" ns pc2 ping -c1 -W1 10.1.0.2
  hang pc2
  check "the records wait" sh -c "xs hub show crypto session | grep -Eq 'Accounting records: .* [1-9][0-9]* waiting'"
  check "the other session goes on" ns pc1 ping -c1 -W1 10.1.0.2
  radius
  wait_for 30 "the server is back: the start is delivered" rec alice Start "Acct-Delay-Time = [1-9]"
  wait_for 15 "and the stop" rec alice Stop "Acct-Terminate-Cause = User-Request" "Acct-Authentic = Local"
  stop hub
  wait_for 5 "the router stops: a stop record with that cause" rec dora Stop "Acct-Terminate-Cause = Admin-Reboot"
  kill $rad; hang pc1; hang pc2; start hub; full hub; clean hub # an ordinary stop keeps the guards
fi

# ---------------------------------------------------------------- "reload live"
if want live; then
  VRF=1; T="vrf IN"
  dm hub 1 transport | fresh hub; dm s1 2 transport | fresh s1; dm s2 3 transport | fresh s2; dm s3 4 transport | fresh s3
  wait_for 60 "a DMVPN with three spokes, one behind a NAT" from s3 10.1.0.2 10.4.0.1
  wait_for 60 "a shortcut between two" sh -c "ip netns exec s1 ip vrf exec IN ping -c1 -W1 -I 10.2.0.1 10.3.0.1; ip -n s1 route show $T | grep -q '10.3.0.0/24.*via 10.255.0.3'"
  wait_for 60 "the first spoke and the hub's LAN" from s1 10.1.0.2 10.2.0.1
  sleep 15 # no exchange is under way
  for r in hub s1; do
    flow spoke-hub "ns s1 ip vrf exec IN" "-I 10.2.0.1" 10.1.0.2; flow shortcut "ns s1 ip vrf exec IN" "-I 10.2.0.1" 10.3.0.1; flow NAT "ns s3 ip vrf exec IN" "-I 10.4.0.1" 10.1.0.2
    upgrade $r
    check "$r: NHRP goes on" sh -c "grep 'live upgrade: nhrp goes on' /tmp/$r.log | grep -q 'mappings=[1-9]'"
  done
  check "the hub still has three mappings" sh -c "[ \$(ip -n hub neigh show dev Tunnel0 | grep -c 'lladdr.*PERMANENT') = 3 ]"
  check "and a session with each" sh -c "[ \$(xs hub show crypto session | grep -c 'Session status: UP$') = 3 ]"
  sleep 70 # longer than the holding time: the registrations go on
  check "after the holding time too" sh -c "[ \$(ip -n hub neigh show dev Tunnel0 | grep -c 'lladdr.*PERMANENT') = 3 ]"
  check "traffic" from s3 10.1.0.2 10.4.0.1
  check "a new shortcut, to the spoke behind the NAT" sh -c "for i in 1 2 3 4 5 6 7 8 9 10; do ip netns exec s2 ip vrf exec IN ping -c1 -W1 -I 10.3.0.1 10.4.0.1 && ip -n s2 route show $T | grep -q '10.4.0.0/24.*via 10.255.0.4' && exit 0; sleep 1; done; exit 1"
  full s1 s2 s3 hub; clean hub; VRF=

  hubra "$EAP" | fresh hub; import hub
  SECRET=$AS pc pc1 "$alice"; SECRET=$BS pc pc2 "$bob"
  check "a VPN client" dial pc1; check "and another behind the same address" dial pc2
  A=$(vip pc1); logins() { grep -c 'EAP method EAP_MSCHAPV2 succeeded' /tmp/ss-pc1/charon.log; }; L=$(logins)
  flow client-1 "ns pc1" "" 10.1.0.2; flow client-2 "ns pc2" "" 10.1.0.2; flow to-client-1 "ns srv" "" $A
  upgrade hub
  check "the new process knows the user and the address" sh -c "xs hub show crypto session | grep -q 'User: alice, assigned address: $A'"
  hang pc2; check "a client leaves and comes again" dial pc2
  B=$(vip pc2); [ -n "$B" ] && [ "$B" != "$A" ] && ok "with an address of its own" || bad "with an address of its own" "$A $B"
  sleep 120; check "the clients' SAs were rekeyed" ns pc1 ping -c1 -W1 10.1.0.2
  [ "$L" -gt 0 ] && [ "$(logins)" = "$L" ] && [ "$(vip pc1)" = "$A" ] && ok "without a new login, with the same address" || bad "without a new login" "$L logins, now $(logins); $A, now $(vip pc1)"
  check "clear crypto session username" sh -c "xs hub clear crypto session username alice; sleep 1; ! xs hub show crypto session | grep -q 'User: alice'"
  hang pc1; hang pc2; full hub; clean hub
fi

echo "== the recording of the Internet"
sleep 1; kill $pcap; sleep 1
total=$(tcpdump -r /tmp/wan.pcap -n esp or udp port 4500 2>/dev/null | wc -l)
[ $total -ge 8 ] && ok "$total ESP packets were recorded" || bad "only $total ESP packets were recorded"
# the lab itself sent GRE in clear from ss, to see it refused
clear=$(tcpdump -r /tmp/wan.pcap -n 'proto gre and not src host 198.18.5.1' 2>/dev/null)
[ -z "$clear" ] && ok "no router sent GRE in clear" || bad "GRE in clear" "$(echo "$clear" | wc -l) packets: $(echo "$clear" | head -5)"
inner=$(tcpdump -r /tmp/wan.pcap -n 'not proto gre and (net 10.0.0.0/8 or net 2001:db8:1::/64 or net 2001:db8:9::/64)' 2>/dev/null)
[ -z "$inner" ] && ok "no packet of the inner networks went out in clear" || bad "packets went out in clear" "$(echo "$inner" | wc -l) packets: $(echo "$inner" | head -5)"
o=$(grep -hE 'level=ERROR|panic' /tmp/hub.log /tmp/s?.log 2>/dev/null | head -5); [ -z "$o" ] && ok "no errors in the logs" || bad "errors in the logs" "$o"
for r in hub s1 s2 s3 s4; do [ -f /tmp/$r.pid ] && kill -9 $(cat /tmp/$r.pid); done 2>/dev/null
pkill charon
echo "=== IPSEC VM DONE passed=$pass failed=$fail ==="

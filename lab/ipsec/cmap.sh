#!/bin/sh
# Crypto maps (docs/ipsec.md, "Crypto maps"), run inside the VM by "run.sh --maps". Every
# site is a network namespace on the "Internet", the namespace inet:
#
#   srv 10.1.0.2 -- hub 192.0.2.1, 198.18.7.1 --+-- s1  198.51.100.1, LAN 10.2.0.1   bgprouter
#        (NAT)      2001:db8:f1::1              +-- ss  198.18.5.1,   LAN 10.6.0.1   strongSwan
#                                               +-- st  203.0.113.1,  LAN 10.6.0.1   strongSwan
#                                               +-- sn  192.168.3.2,  LAN 10.7.0.1   strongSwan,
#                                                       behind the NAT 198.18.0.3
# inet has routes to all LANs, so a packet in clear would arrive. It records everything it
# carries for the whole run: at the end the recording may hold no packet of the LANs but
# those that this script itself sends in clear, from ss and st.
#   sh cmap.sh [SECTION...]    SECTIONS: basic nat selectors change stop failover dynamic pair tunnels vrf live
set -u
M=$(cd "$(dirname "$0")" && pwd)
[ $# -gt 0 ] || set -- $(cat $M/sections 2>/dev/null)
[ $# -gt 0 ] || set -- basic nat selectors change stop failover dynamic pair tunnels vrf live
SECTIONS="$*"
. $M/lib.sh
R=hub
diag() { cli $R -c "show crypto map" -c "show crypto session" 2>&1 | head -70 | sed 's/^/       /'; grep -E 'WARN|ERROR' /tmp/$R.log | tail -5 | cut -c1-300 | sed 's/^/       /'; for f in /tmp/ss-*/charon.log; do tail -4 $f; done 2>/dev/null | sed 's/^/       /'; }
want() { case " $SECTIONS " in *" $1 "*) echo "== $1"; return 0 ;; esac; return 1; }

echo "=== IPSEC VM START ==="
[ -f $M/bgprouter ] && cp $M/bgprouter /tmp/bgprouter && mount --bind /tmp/bgprouter /usr/local/bin/bgprouter
printf '#!/bin/sh\nr=$1; shift\nexec ip netns exec $r bgprouter cli -a /run/bgprouter-$r/api.sock -c "$*"\n' >/usr/local/bin/xs; chmod +x /usr/local/bin/xs

# ---------------------------------------------------------------- topology
for n in inet srv hub s1 ss st sn; do
  ip netns add $n; ip -n $n link set lo up
  ns $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
done
site() { # NAMESPACE GATEWAY [LAN]
  ip -n $1 link add wan type veth peer name $1 netns inet; ip -n $1 link set wan up; ip -n inet link set $1 up
  ip -n inet addr add $2/24 dev $1; [ -z "${3:-}" ] && return
  ip -n $1 link add lan type dummy; ip -n $1 link set lan up; ip -n $1 addr add $3/24 dev lan
}
site hub 192.0.2.254; site s1 198.51.100.254; site ss 198.18.5.254 10.6.0.1; site st 203.0.113.254 10.6.0.1; site sn 192.168.3.254 10.7.0.1
for x in "ss 198.18.5" "st 203.0.113" "sn 192.168.3"; do set -- $x; a=1; [ $1 = sn ] && a=2; ip -n $1 addr add $2.$a/24 dev wan; ip -n $1 route add default via $2.254; done
ip -n s1 link add lan type dummy; ip -n s1 link set lan up
ip -n hub link add wan2 type veth peer name hub2 netns inet; ip -n hub link set wan2 up; ip -n inet link set hub2 up; ip -n inet addr add 198.18.7.254/24 dev hub2
ip -n srv link add eth0 type veth peer name lan netns hub; ip -n srv link set eth0 up; ip -n hub link set lan up
ip -n srv addr add 10.1.0.2/24 dev eth0; ip -n srv addr add 10.1.0.3/24 dev eth0; ip -n srv addr add 2001:db8:1::2/64 dev eth0
ip -n srv route add default via 10.1.0.1; ip -n srv -6 route add default via 2001:db8:1::1
ip -n inet addr add 198.18.0.3/32 dev lo; ip -n inet addr add 198.18.9.9/32 dev lo
ip -n inet addr add 2001:db8:f1::fe/64 dev hub; ip -n inet addr add 2001:db8:f2::fe/64 dev s1; ip -n inet addr add 2001:db8:f5::fe/64 dev ss
ip -n ss addr add 2001:db8:f5::1/64 dev wan; ip -n ss addr add 2001:db8:6::1/64 dev lan; ip -n ss -6 route add default via 2001:db8:f5::fe
for x in "10.1.0.0/24 via 192.0.2.1" "10.2.0.0/24 via 198.51.100.1" "10.6.0.0/24 via 198.18.5.1" "2001:db8:1::/64 via 2001:db8:f1::1" "2001:db8:6::/64 via 2001:db8:f5::1"; do ip -n inet route add $x; done
ns inet nft 'add table ip n; add chain ip n post { type nat hook postrouting priority 100; }
add rule ip n post ip saddr 192.168.3.0/24 meta l4proto { tcp, udp } snat to 198.18.0.3:20000-40000'

# ---------------------------------------------------------------- strongSwan, one per namespace
KEY=lab-key-0123456789-abcdef
sw() { n_=$1; shift; c_=$1; shift; STRONGSWAN_CONF=/tmp/ss-$n_/strongswan.conf SWANCTL_DIR=/tmp/ss-$n_/etc swanctl $c_ --uri unix:///tmp/ss-$n_/charon.vici "$@"; }
ssstart() {
  d=/tmp/ss-$1; mkdir -p $d/etc
  cat >$d/strongswan.conf <<X
charon {
  user = root
  group = root
  retransmit_tries = 3
  retransmit_timeout = 1.0
  load_modular = yes
  plugins {
    include /etc/strongswan.d/charon/*.conf
    vici { socket = unix://$d/charon.vici }
  }
  filelog { log { path = $d/charon.log
      default = 1
      flush_line = yes } }
}
X
  rm -f /var/run/charon.pid $d/charon.vici; : >$d/charon.log
  STRONGSWAN_CONF=$d/strongswan.conf ip netns exec $1 /usr/lib/strongswan/charon >/dev/null 2>&1 &
  echo $! >$d/pid
  for i in $(seq 50); do [ -S $d/charon.vici ] && sw $1 --stats >/dev/null 2>&1 && return; sleep 0.1; done
  bad "strongSwan starts in $1" "$(tail -5 $d/charon.log)"
}
ssstop() { [ -f /tmp/ss-$1/pid ] && kill -9 $(cat /tmp/ss-$1/pid) 2>/dev/null; rm -f /tmp/ss-$1/pid; sleep 0.2; ip -n $1 xfrm state flush; ip -n $1 xfrm policy flush; ip -n $1 route flush table 220 2>/dev/null; }
load() { cat >/tmp/ss-$1/etc/swanctl.conf; sw $1 --load-all --clear >/tmp/ss-$1/load 2>&1 || bad "strongSwan in $1 takes its configuration" "$(tail -3 /tmp/ss-$1/load)"; }
peer() { # NAMESPACE LOCAL REMOTE LOCAL-TS REMOTE-TS [CHILD-LINES] [IKE-LINES]
  load $1 <<X
connections { c { version = 2
    local_addrs = $2
    remote_addrs = $3
    proposals = aes256gcm16-prfsha384-ecp384
    ${7:-}
    local { auth = psk
      id = $2 }
    remote { auth = psk
      id = $3 }
    children { net {
        local_ts = $4
        remote_ts = $5
        ${6:-esp_proposals = aes256gcm16} } } } }
secrets { ike-1 { secret = $KEY } }
X
}

# ---------------------------------------------------------------- bgprouter
full() { for r in "$@"; do
  if [ -f /tmp/$r.pid ] && kill -0 $(cat /tmp/$r.pid) 2>/dev/null; then touch /run/bgprouter-$r/api.sock.full-stop; stop $r; fi; done; }
fresh() { full $1; rm -rf "/etc/lab-${1:?}"; mkdir -p /etc/lab-$1; cat >/etc/lab-$1/$1.cfg; start $1; }
clean() { # ROUTER: nothing of ours may be left in the kernel (an SA with SPI 0 is a request of the
  # kernel's own, which goes by itself after 30 s)
  l=$(ip -n $1 xfrm state | grep 'proto esp' | grep -v 'spi 0x00000000'; ip -n $1 xfrm policy; ip -n $1 route show proto 171; ns $1 nft list tables | grep cmap)
  [ -z "$l" ] && ok "a full stop of $1 leaves no SA, policy, shield or guard" || bad "a full stop of $1 leaves no SA, policy, shield or guard" "$l"; }
base() { # ROUTER WAN-ADDRESS LAN-ADDRESS IPV6-NETWORK LAN6 [WAN-LINES] [VRF]
  v= f=; [ -n "${7:-}" ] && v="vrf $7 " f=" vrf forwarding $7"
  cat <<X
hostname $1
router-id $2
api socket /run/bgprouter-$1/api.sock
ip routing
ipv6 unicast-routing
!
vrf definition V
!
crypto ikev2 keyring K
 peer all
  address 0.0.0.0 0.0.0.0
  pre-shared-key $KEY
 peer six
  address 2001:db8::/32
  pre-shared-key $KEY
!
crypto ikev2 profile P
 match identity remote address 0.0.0.0 0.0.0.0
 match identity remote address 2001:db8::/32
 authentication local pre-share
 authentication remote pre-share
 keyring local K
 dpd 10 2 periodic
!
crypto ipsec transform-set CBC esp-aes 256 esp-sha256-hmac
!
interface lan
$f
 ip address $3 255.255.255.0
 ipv6 address $5
!
interface wan
$f
 ip address $2 255.255.255.0
 ipv6 address $4::1/64
${6:-}
!
ip route ${v}0.0.0.0 0.0.0.0 ${2%.*}.254
ipv6 route ${v}::/0 $4::fe
!
firewall
 input-policy drop
!
X
}
hub() { base hub 192.0.2.1 10.1.0.1 2001:db8:f1 2001:db8:1::1/64 "$@"; }
TOSS='ip access-list extended TO-SS
 permit ip 10.1.0.0 0.0.0.255 10.6.0.0 0.0.0.255
!'
MAP="crypto map M 10 ipsec-isakmp
 match address TO-SS
 set peer 198.18.5.1
 set ikev2-profile P
!"
srv() { ns srv ping -c1 -W1 "$@"; }
esp_only() { # NAME COMMAND...: the command runs, and meanwhile inet sees ESP and nothing of the LANs
  ns inet timeout 20 tcpdump -i hub -nn -l "$inner" >/tmp/eo 2>/dev/null & sleep 0.5; n=$1; shift; "$@" >/dev/null 2>&1; sleep 0.5; pkill -f "tcpdump -i hub"; sleep 0.2
  grep -q ' > ' /tmp/eo && bad "$n" "$(head -3 /tmp/eo)" || ok "$n"; }
inner='net 10.0.0.0/8 or net 2001:db8:1::/64 or net 2001:db8:6::/64'
now() { ns hub cat /proc/net/xfrm_stat | awk -v k=$1 '$1==k{print $2}'; }

# the lab itself: without a map the packets do arrive, in clear
(hub; echo end) | fresh hub
check "without a map, traffic passes in clear: the lab would show a leak" srv 10.6.0.1
check "and IPv6" srv 2001:db8:6::1
full hub
ns inet tcpdump -i any -s 160 -U -w /tmp/wan.pcap >/dev/null 2>&1 &
pcap=$!
sleep 1

if want basic; then
  ssstart ss; peer ss 198.18.5.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24
  (hub " crypto map M"; echo "$TOSS"; echo "$MAP"; echo end) | fresh hub
  sleep 3
  check "no negotiation without traffic" sh -c "[ -z \"\$(ip -n hub xfrm state)\" ]"
  wait_for 10 "the first packets make the SA" srv 10.6.0.1
  check "show crypto map says so" sh -c "xs hub show crypto map | grep -q '10.1.0.0/24 to 10.6.0.0/24: UP, 1 SAs, peer 198.18.5.1'"
  check "50 packets, none lost" sh -c "ip netns exec srv ping -q -c50 -i0.02 -W1 10.6.0.1 | grep -q ' 0% packet loss'"
  check "from the router's own address" ns hub ping -c1 -W1 -I 10.1.0.1 10.6.0.1
  check "from the far end" ns ss ping -c1 -W1 -I 10.6.0.1 10.1.0.2
  check "a packet that needs fragments" srv -s 4000 10.6.0.1
  check "a full packet with DF is answered with the MTU" sh -c "ip netns exec srv ping -M do -c2 -W1 -s 1472 10.6.0.1 | grep -qi 'mtu'"
  ns ss iperf3 -s -1 -B 10.6.0.1 >/dev/null 2>&1 & sleep 0.5
  r=$(ns srv iperf3 -c 10.6.0.1 -t 3 -f m 2>&1 | awk '/receiver/{print $7}'); [ "${r%.*}" -gt 10 ] 2>/dev/null && ok "TCP: $r Mbit/s" || bad "TCP" "$r"
  check "traffic that no list permits passes in clear" ns hub ping -c1 -W1 198.18.9.9
  cli hub -c "clear crypto sa map M" >/dev/null
  wait_for 10 "clear crypto sa map: traffic makes new ones" srv 10.6.0.1
  sw ss --terminate --ike c >/dev/null 2>&1; sleep 1
  check "the peer deleted the SAs, and begins again itself" sh -c "for i in 1 2 3; do STRONGSWAN_CONF=/tmp/ss-ss/strongswan.conf swanctl --initiate --child net --timeout 5 --uri unix:///tmp/ss-ss/charon.vici && break; sleep 1; done; ip netns exec ss ping -c1 -W1 -I 10.6.0.1 10.1.0.2"
  # rekeying under traffic
  conf hub <<X >/dev/null
crypto map M 10 ipsec-isakmp
set security-association lifetime seconds 120
X
  check "a new lifetime keeps the SA" srv 10.6.0.1
  ns srv ping -q -i0.02 -c 9000 10.6.0.1 >/tmp/rekey.out; l=$(grep -o '[0-9]* received' /tmp/rekey.out | cut -d' ' -f1)
  [ "$l" = 9000 ] && ok "9000 packets over rekeyings, none lost" || bad "9000 packets over rekeyings" "$(tail -3 /tmp/rekey.out)"
  check "it was rekeyed" sh -c "grep -c 'ipsec sa up' /tmp/hub.log | grep -qv '^[012]$'"
  # IPv6
  peer ss 2001:db8:f5::1 2001:db8:f1::1 2001:db8:6::/64 2001:db8:1::/64
  conf hub <<X >/dev/null
ipv6 access-list SIX
permit ipv6 2001:db8:1::/64 2001:db8:6::/64
exit
crypto map ipv6 M6 10 ipsec-isakmp
match address SIX
set peer 2001:db8:f5::1
set ikev2-profile P
exit
interface wan
ipv6 crypto map M6
X
  wait_for 10 "IPv6" srv 2001:db8:6::1
  check "IPv6 from the router's own address" ns hub ping -c1 -W1 -I 2001:db8:1::1 2001:db8:6::1
  check "neighbor discovery is left alone" sh -c "ip -n hub neigh flush dev wan; ip netns exec srv ping -c1 -W2 2001:db8:6::1"
  ssstop ss; ip -n hub xfrm state flush
  esp_only "IPv6 without SAs: nothing in clear, not from the router either" sh -c "for i in 1 2 3; do ip netns exec srv ping -c1 -W1 2001:db8:6::1; ip netns exec hub ping -c1 -W1 -I 2001:db8:1::1 2001:db8:6::1; done"
  full hub; clean hub
fi

if want nat; then
  ssstart ss; peer ss 198.18.5.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24
  NAT='ip access-list extended NAT
 deny ip 10.1.0.0 0.0.0.255 10.6.0.0 0.0.0.255
 permit ip 10.1.0.0 0.0.0.255 any
!
ip nat inside source list NAT interface wan overload
!'
  (hub " crypto map M
 ip nat outside" | sed 's/^ ip address 10.1.0.1 .*/&\n ip nat inside/'; echo "$TOSS"; echo "$MAP"; echo "$NAT"; echo end) | fresh hub
  wait_for 10 "exempt from NAT: the VPN" srv 10.6.0.1
  check "and the Internet with NAT" srv 198.18.9.9
  # translated on purpose: the peer sees only 192.0.2.1
  peer ss 198.18.5.1 192.0.2.1 10.6.0.0/24 192.0.2.1/32
  conf hub <<X >/dev/null
ip access-list extended TO-SS
permit ip host 192.0.2.1 10.6.0.0 0.0.0.255
exit
ip access-list extended NAT
no deny ip 10.1.0.0 0.0.0.255 10.6.0.0 0.0.0.255
X
  wait_for 15 "NAT first, then the map: the translated source is what the list sees" srv 10.6.0.1
  ssstop ss; sleep 0.5; ip -n hub xfrm state flush
  ns inet timeout 8 tcpdump -i hub -nn -l 'host 192.0.2.1 and net 10.6.0.0/24' >/tmp/eo 2>/dev/null & for i in 1 2 3; do srv 10.6.0.1 >/dev/null; done; wait $!
  grep -q ' > ' /tmp/eo && bad "translated traffic without SAs stays here" "$(head -3 /tmp/eo)" || ok "translated traffic without SAs stays here"
  full hub; clean hub
fi

if want selectors; then
  ssstart ss
  load ss <<X
connections { c { version = 2
    local_addrs = 198.18.5.1
    remote_addrs = 192.0.2.1
    proposals = aes256gcm16-prfsha384-ecp384
    local { auth = psk
      id = 198.18.5.1 }
    remote { auth = psk
      id = 192.0.2.1 }
    children {
      a { local_ts = 10.6.0.1/32
        remote_ts = 10.1.0.0/24
        esp_proposals = aes256gcm16 }
      b { local_ts = 10.6.0.0/24[tcp/5201]
        remote_ts = 10.1.0.0/24[tcp]
        esp_proposals = aes256-sha256-ecp256 } } } }
secrets { ike-1 { secret = $KEY } }
X
  ip -n ss addr add 10.6.0.7/24 dev lan 2>/dev/null; ip -n ss addr add 10.6.0.8/24 dev lan 2>/dev/null
  (hub " crypto map M"; cat <<X
ip access-list extended L1
 deny ip any host 10.6.0.8
 deny tcp any any eq 5201
 permit ip 10.1.0.0 0.0.0.255 10.6.0.0 0.0.0.255
ip access-list extended L2
 permit tcp 10.1.0.0 0.0.0.255 10.6.0.0 0.0.0.255 eq 5201
!
crypto map M 10 ipsec-isakmp
 match address L1
 set peer 198.18.5.1
 set ikev2-profile P
crypto map M 20 ipsec-isakmp
 match address L2
 set peer 198.18.5.1
 set transform-set CBC
 set pfs group19
 set ikev2-profile P
!
end
X
  ) | fresh hub
  wait_for 10 "the peer narrows to one host" srv 10.6.0.1
  check "the SA is for that host" sh -c "ip -n hub xfrm state | grep -q 'dst 10.6.0.1/32'"
  esp_only "another host of the list, which the peer does not take, is dropped" sh -c "for i in 1 2 3; do ip netns exec srv ping -c1 -W1 10.6.0.7; done"
  check "the narrowed SA still works" srv 10.6.0.1
  ns ss iperf3 -s -B 10.6.0.7 -p 5201 >/dev/null 2>&1 & ipf=$!
  wait_for 15 "one TCP port with another entry, transform set and PFS" ns srv iperf3 -c 10.6.0.7 -n 100K --connect-timeout 2000
  check "with its own SA" sh -c "ip -n hub xfrm state | grep -q 'cbc(aes)'"
  check "both entries share an IKE SA" sh -c "[ \$(xs hub show crypto ikev2 sa | grep -c 198.18.5.1) = 1 ]"
  kill $ipf
  # denied by all entries: in clear, as the list says (this host is excluded from the recording)
  check "what is denied by the entries passes in clear" srv 10.6.0.8
  ip -n ss addr del 10.6.0.7/24 dev lan; ip -n ss addr del 10.6.0.8/24 dev lan
  full hub; clean hub; ssstop ss
fi

leaktest() { # SECONDS COMMAND...: traffic all the time while the command runs
  touch /tmp/run; (while [ -f /tmp/run ]; do ns srv ping -c1 -W0.2 10.6.0.1; done) >/dev/null 2>&1 &
  (while [ -f /tmp/run ]; do ns hub ping -c1 -W0.2 -I 10.1.0.1 10.6.0.1; done) >/dev/null 2>&1 &
  (while [ -f /tmp/run ]; do ns srv ping -c1 -W0.2 2001:db8:6::1; done) >/dev/null 2>&1 &
  s_=$1; shift; "$@"; sleep $s_; rm -f /tmp/run; sleep 0.5; }
V6MAP='ipv6 access-list SIX
 permit ipv6 2001:db8:1::/64 2001:db8:6::/64
!
crypto map ipv6 M6 10 ipsec-isakmp
 match address SIX
 set peer 2001:db8:f5::1
 set ikev2-profile P
!'
if want change; then
  # only the IPv4 peer is there: what is IPv6 must stay here all the time
  ssstart ss; peer ss 198.18.5.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24
  (hub " crypto map M
 ipv6 crypto map M6"; echo "$TOSS"; echo "$MAP"; echo "$V6MAP"; echo end) | fresh hub
  wait_for 10 "up" srv 10.6.0.1
  s=$(ip -n hub xfrm state | grep -c spi)
  conf hub <<X >/dev/null
ip access-list extended OTHER
permit ip 10.1.0.0 0.0.0.255 10.9.0.0 0.0.0.255
exit
crypto map M 20 ipsec-isakmp
match address OTHER
set peer 203.0.113.1
set ikev2-profile P
X
  [ "$(ip -n hub xfrm state | grep -c spi)" = $s ] && srv 10.6.0.1 >/dev/null && ok "another entry, typed line by line, does not touch the SAs" || bad "another entry does not touch the SAs" "$(ip -n hub xfrm state | grep spi)"
  many() { for i in 1 2 3 4; do
    conf hub <<X
crypto map M 10 ipsec-isakmp
set pfs group20
set transform-set CBC
X
    conf hub <<X
crypto map M 10 ipsec-isakmp
no set pfs
no set transform-set
no set peer 198.18.5.1
X
    sleep 1
    conf hub <<X
crypto map M 10 ipsec-isakmp
set peer 198.18.5.1
exit
interface wan
shutdown
no shutdown
mtu 1450
no mtu
X
    sleep 1
  done >/dev/null 2>&1; }
  leaktest 1 many
  wait_for 20 "after many changes under traffic it works" srv 10.6.0.1
  # what a mistake of ours would leave open, the shield closes
  c1=$(ns hub nft list table inet bgprouter_cmap | grep -o 'packets [0-9]*' | awk '{s+=$2}END{print s}')
  kill -STOP $(cat /tmp/hub.pid); ip -n hub xfrm policy flush; ip -n hub xfrm state flush
  leaktest 2 true
  c2=$(ns hub nft list table inet bgprouter_cmap | grep -o 'packets [0-9]*' | awk '{s+=$2}END{print s}')
  [ $c2 -gt $c1 ] && ok "the kernel's policies are gone: the shield drops ($((c2 - c1)) packets)" || bad "the shield drops" "$c1 $c2"
  kill -CONT $(cat /tmp/hub.pid)
  # in clear from the peer
  full hub; (hub " crypto map M
 ipv6 crypto map M6"; echo "$TOSS"; echo "$MAP"; echo "$V6MAP"; echo end) | fresh hub
  ssstop ss
  ns srv timeout 5 tcpdump -i eth0 -nn -l 'src net 10.6.0.0/24 or src net 2001:db8:6::/64' >/tmp/eo 2>/dev/null & tp=$!; sleep 1
  ns ss ping -c3 -i0.3 -W1 -I 10.6.0.1 10.1.0.2 >/dev/null 2>&1; ns ss ping -c3 -i0.3 -W1 -I 2001:db8:6::1 2001:db8:1::2 >/dev/null 2>&1; wait $tp
  grep -q ' > ' /tmp/eo && bad "what the peer sends in clear is dropped" "$(head -3 /tmp/eo)" || ok "what the peer sends in clear is dropped"
  # the interface is made anew
  remake() { ip -n hub link del wan; ip -n hub link add wan type veth peer name hub netns inet; ip -n hub link set wan up; ip -n inet link set hub up
    ip -n inet addr add 192.0.2.254/24 dev hub; ip -n inet addr add 2001:db8:f1::fe/64 dev hub; ip -n inet route replace 10.1.0.0/24 via 192.0.2.1; ip -n inet route replace 2001:db8:1::/64 via 2001:db8:f1::1; }
  ssstart ss; peer ss 198.18.5.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24
  leaktest 5 remake
  wait_for 40 "the outside interface was deleted and made again" srv 10.6.0.1
  full hub; clean hub; ssstop ss
fi

if want stop; then
  ssstart ss; peer ss 198.18.5.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24
  (hub " crypto map M
 ipv6 crypto map M6"; echo "$TOSS"; echo "$MAP" | sed 's/^ set peer/ reverse-route static\n&/'; echo "$V6MAP"; echo end) | fresh hub
  wait_for 10 "up" srv 10.6.0.1
  check "reverse-route static" sh -c "ip -n hub route show 10.6.0.0/24 | grep -q 'via 192.0.2.254'"
  again() { stop hub; sleep 3; ip -n hub route show proto 171 >/tmp/guards; start hub; }
  leaktest 1 again
  grep -q 10.6.0.0/24 /tmp/guards && ok "while it was stopped a guard stood behind the route" || bad "a guard behind the reverse route" "$(ip -n hub route)"
  wait_for 40 "stopped and started under traffic" srv 10.6.0.1
  again() { stop hub -KILL; sleep 3; start hub; }
  leaktest 1 again
  wait_for 40 "killed and started under traffic" srv 10.6.0.1
  again() { ssstop ss; ip -n hub xfrm state flush; stop hub -KILL; sleep 2; ip -n hub xfrm policy flush; sleep 2; start hub; }
  leaktest 3 again
  ok "killed without SAs, then without policies (see the recording)"
  # the kernel keeps the request of a daemon that is gone for 30 s; the next one must not wait for that
  stop hub; ssstop ss; ip -n hub xfrm state flush; start hub
  wait_for 15 "an unanswered request is in the kernel" sh -c "ip netns exec srv ping -c1 -W1 10.6.0.1; ip -n hub xfrm state | grep -q 'spi 0x00000000'"
  stop hub -KILL; ssstart ss; peer ss 198.18.5.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24; start hub
  ip -n hub xfrm state | grep -q 'spi 0x00000000' && ok "it is still there after the restart" || bad "it is still there after the restart" "$(ip -n hub xfrm state)"
  wait_for 8 "and does not delay the first packet's SA" srv 10.6.0.1
  full hub; clean hub; ssstop ss
fi

if want failover; then
  ssstart ss; peer ss 198.18.5.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24
  ssstart st; peer st 203.0.113.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24
  (hub " crypto map M"; echo "$TOSS"; echo "$MAP" | sed 's/^ set peer.*/ set peer 203.0.113.1\n set peer 198.18.5.1 default/'; echo end) | fresh hub
  wait_for 10 "the default peer is first" sh -c "ip netns exec srv ping -c1 -W1 10.6.0.1; ip -n hub xfrm state | grep -q 'dst 198.18.5.1'"
  ssstop ss; ip -n inet link set ss down; t0=$(date +%s)
  wait_for 90 "it is gone: the other one" sh -c "ip netns exec srv ping -c1 -W1 10.6.0.1"
  echo "       after $(($(date +%s) - t0)) s"
  check "show crypto map names it" sh -c "xs hub show crypto map | grep -q 'Current peer: 203.0.113.1'"
  ip -n inet link set ss up; ip -n inet route replace 10.6.0.0/24 via 198.18.5.1; ssstart ss; peer ss 198.18.5.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24
  ssstop st; ip -n inet link set st down
  wait_for 90 "and back" sh -c "ip netns exec srv ping -c1 -W1 10.6.0.1"
  ip -n inet link set st up; full hub; clean hub; ssstop ss
fi

if want dynamic; then
  ssstart ss; peer ss 198.18.5.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24
  ssstart sn; peer sn 192.168.3.2 192.0.2.1 10.7.0.0/24 10.1.0.0/24
  (hub " crypto map M"; cat <<X
ip access-list extended ROAM
 permit ip 10.1.0.0 0.0.0.255 10.0.0.0 0.255.255.255
!
crypto dynamic-map D 10
 match address ROAM
 set ikev2-profile P
 reverse-route
!
crypto map M 65000 ipsec-isakmp dynamic D
!
end
X
  ) | fresh hub
  esp_only "a network of a client that is not there is dropped" sh -c "ip netns exec srv ping -c2 -W1 10.6.0.1"
  check "strongSwan connects" sw ss --initiate --child net --timeout 10
  check "one behind a NAT connects" sw sn --initiate --child net --timeout 10
  check "traffic with the first" srv 10.6.0.1
  check "and with the second, in UDP" sh -c "ip netns exec srv ping -c1 -W1 10.7.0.1 && ip -n hub xfrm state | grep -q espinudp"
  wait_for 5 "reverse routes to both" sh -c "ip -n hub route | grep -q '^10.6.0.0/24' && ip -n hub route | grep -q '^10.7.0.0/24'"
  xs hub show crypto map | grep 'Traffic' | sed 's/^/       /'
  ssstart st; peer st 203.0.113.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24
  sw st --initiate --child net --timeout 5 >/dev/null 2>&1 && bad "a second client cannot have the same network" || ok "a second client cannot have the same network"
  check "the first keeps it" srv 10.6.0.1
  sw sn --terminate --ike c >/dev/null 2>&1
  wait_for 10 "a client leaves: its route goes" sh -c "! ip -n hub route | grep -q '^10.7.0.0/24'"
  esp_only "and its traffic stays here" sh -c "ip netns exec srv ping -c2 -W1 10.7.0.1"
  # only the client can connect again, so it must learn of the restart: it has no liveness check
  ssstop st; ssstop sn; ssstop ss; ssstart ss
  peer ss 198.18.5.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24 "esp_proposals = aes256gcm16
        start_action = trap"
  wait_for 20 "a client that connects with its traffic" ns ss ping -c1 -W1 -I 10.6.0.1 10.1.0.2
  stop hub; sleep 3; start hub
  wait_for 25 "the router is restarted: the client's traffic is back" ns ss ping -c1 -W1 -I 10.6.0.1 10.1.0.2
  full hub; clean hub; ssstop ss
fi

s1() { (base s1 198.51.100.1 10.2.0.1 2001:db8:f2 2001:db8:2::1/64 "$1"; cat; echo end) | fresh s1; }
HS='ip access-list extended TO-S1
 permit ip 10.1.0.0 0.0.0.255 10.2.0.0 0.0.0.255
!
crypto map M 30 ipsec-isakmp
 match address TO-S1
 set peer 198.51.100.1
 set ikev2-profile P
!'
SH='ip access-list extended TO-HUB
 permit ip 10.2.0.0 0.0.0.255 10.1.0.0 0.0.0.255
!
crypto map M 10 ipsec-isakmp
 match address TO-HUB
 set peer 192.0.2.1
 set ikev2-profile P
!'
if want pair; then
  (hub " crypto map M"; echo "$HS"; echo end) | fresh hub; echo "$SH" | s1 " crypto map M"
  both() { srv 10.2.0.1 & ns s1 ping -c1 -W1 -I 10.2.0.1 10.1.0.2; sleep 1; }
  both >/dev/null 2>&1
  wait_for 10 "two bgprouters, both begin at once" srv 10.2.0.1
  touch /tmp/run; (while [ -f /tmp/run ]; do srv 10.2.0.1; ns s1 ping -c1 -W0.2 -I 10.2.0.1 10.1.0.2; done) >/dev/null 2>&1 &
  stop s1; sleep 2; start s1
  wait_for 40 "one is restarted" srv 10.2.0.1
  stop s1 -KILL; sleep 1; start s1
  wait_for 40 "one is killed" srv 10.2.0.1
  stop hub -KILL; sleep 1; start hub
  wait_for 40 "the other is killed" srv 10.2.0.1
  sleep 10; rm /tmp/run; sleep 1
  n=$(ip -n hub xfrm state | grep -c spi); [ $n -le 4 ] && ok "$n SAs are left" || bad "SAs are left over" "$(ip -n hub xfrm state | grep -B1 spi)"
  # local-address: another way out with the same SAs
  ip -n inet route add 192.0.2.77/32 via 192.0.2.1 2>/dev/null
  conf s1 <<X >/dev/null
crypto map M 10 ipsec-isakmp
set peer 192.0.2.77
no set peer 192.0.2.1
X
  conf hub <<X >/dev/null
interface Loopback0
ip address 192.0.2.77 255.255.255.255
interface wan2
ip address 198.18.7.1 255.255.255.0
exit
crypto map M local-address Loopback0
interface wan2
crypto map M
X
  wait_for 30 "local-address" srv 10.2.0.1
  ups=$(grep -c 'ipsec sa up' /tmp/hub.log)
  ip -n inet route replace 192.0.2.77/32 via 198.18.7.1
  conf hub <<X >/dev/null
ip route 198.51.100.1 255.255.255.255 198.18.7.254
ip route 10.2.0.0 255.255.255.0 198.18.7.254
X
  wait_for 10 "the traffic takes the other interface" srv 10.2.0.1
  [ $(grep -c 'ipsec sa up' /tmp/hub.log) = $ups ] && ok "with the same SAs" || bad "with the same SAs"
  full hub s1; clean hub; clean s1; ip -n inet route del 192.0.2.77/32
fi

if want tunnels; then
  # a tunnel interface and a map on the same outside interface
  ssstart ss; peer ss 198.18.5.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24
  T='crypto ipsec profile T
 set ikev2-profile P
!'
  (hub " crypto map M"; echo "$TOSS"; echo "$MAP"; echo "$T"; cat <<X
interface Tunnel1
 ip address 10.0.0.1 255.255.255.252
 tunnel source 192.0.2.1
 tunnel destination 198.51.100.1
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile T
!
ip route 10.2.0.0 255.255.255.0 Tunnel1
!
end
X
  ) | fresh hub
  s1 "" <<X
$T
interface Tunnel1
 ip address 10.0.0.2 255.255.255.252
 tunnel source 198.51.100.1
 tunnel destination 192.0.2.1
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile T
!
ip route 10.1.0.0 255.255.255.0 Tunnel1
!
X
  wait_for 20 "a tunnel interface beside a map" srv 10.2.0.1
  wait_for 10 "and the map" srv 10.6.0.1
  conf hub <<X >/dev/null
interface wan
no crypto map
X
  check "the map is removed: the tunnel does not notice" srv 10.2.0.1
  check "and no policy of it is left" sh -c "! ip -n hub xfrm policy | grep -q 'dev wan' && ! ip netns exec hub nft list tables | grep -q cmap"
  full hub s1; clean hub; ssstop ss
fi

if want vrf; then
  ssstart ss; peer ss 198.18.5.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24
  (hub " crypto map M" V; echo "$TOSS"; echo "$MAP" | sed 's/^ set peer/ reverse-route\n&/'; echo end) | fresh hub
  wait_for 15 "the interface is in a VRF" srv 10.6.0.1
  wait_for 5 "the reverse route is in the VRF" sh -c "ip -n hub route show vrf V | grep -q '^10.6.0.0/24'"
  check "from the router in the VRF" ns hub ip vrf exec V ping -c1 -W1 -I 10.1.0.1 10.6.0.1
  ssstop ss; ip -n hub xfrm state flush
  esp_only "without SAs nothing leaves in clear" sh -c "for i in 1 2 3; do ip netns exec srv ping -c1 -W1 10.6.0.1; ip netns exec hub ip vrf exec V ping -c1 -W1 -I 10.1.0.1 10.6.0.1; done"
  full hub; clean hub
fi

if want live; then
  ssstart ss; peer ss 198.18.5.1 192.0.2.1 10.6.0.0/24 10.1.0.0/24
  ssstart sn; peer sn 192.168.3.2 192.0.2.1 10.7.0.0/24 10.1.0.0/24
  (hub " crypto map M
 ipv6 crypto map M6"; echo "$TOSS"; echo "$MAP"; echo "$V6MAP"; cat <<X
ip access-list extended ROAM
 permit ip 10.1.0.0 0.0.0.255 10.7.0.0 0.0.0.255
!
crypto dynamic-map D 10
 match address ROAM
 set ikev2-profile P
 reverse-route
!
crypto map M 65000 ipsec-isakmp dynamic D
!
end
X
  ) | fresh hub
  wait_for 20 "a static entry" srv 10.6.0.1
  check "a client of the dynamic map, behind a NAT" sw sn --initiate --child net --timeout 10
  check "traffic with it" srv 10.7.0.1
  flow static "ns srv" "" 10.6.0.1; flow dynamic "ns srv" "" 10.7.0.1; flow from-the-client "ns sn" "-I 10.7.0.1" 10.1.0.2
  upgrade hub
  check "the reverse route is there" sh -c "ip -n hub route | grep -q '^10.7.0.0/24'"
  check "strongSwan rekeys with the new process" sw ss --rekey --child net
  check "and the client" sw sn --rekey --ike c
  sleep 1; check "traffic" srv 10.6.0.1; check "traffic with the client" srv 10.7.0.1
  ssstop ss; ip -n hub xfrm state flush
  esp_only "without SAs the new process sends nothing in clear" sh -c "for i in 1 2 3; do ip netns exec srv ping -c1 -W1 10.6.0.1; ip netns exec srv ping -c1 -W1 10.7.0.1; done"
  full hub; clean hub; ssstop sn
fi

echo "== the recording of the Internet"
sleep 1; kill $pcap; sleep 1
total=$(tcpdump -r /tmp/wan.pcap -n esp or udp port 4500 2>/dev/null | wc -l)
[ $total -ge 8 ] && ok "$total ESP packets were recorded" || bad "only $total ESP packets were recorded"
# from the peers' side the lab sends in clear on purpose; 10.6.0.8 is denied in "selectors"
leak=$(tcpdump -r /tmp/wan.pcap -nn '(src net 10.1.0.0/24 or src net 10.2.0.0/24 or src net 2001:db8:1::/64) and not host 10.6.0.8' 2>/dev/null)
[ -z "$leak" ] && ok "no packet of a router's inside went out in clear" || bad "packets went out in clear" "$(echo "$leak" | wc -l) packets: $(echo "$leak" | head -5)"
o=$(grep -hE 'level=ERROR|panic' /tmp/hub.log /tmp/s1.log 2>/dev/null | head -5); [ -z "$o" ] && ok "no errors in the logs" || bad "errors in the logs" "$o"
for r in hub s1; do [ -f /tmp/$r.pid ] && kill -9 $(cat /tmp/$r.pid); done 2>/dev/null
pkill charon
echo "=== IPSEC VM DONE passed=$pass failed=$fail ==="

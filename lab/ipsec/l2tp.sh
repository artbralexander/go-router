#!/bin/sh
# L2TP version 2 (docs/l2tp.md), run inside the VM by "run.sh --l2tp": xl2tpd as a client
# and as an LNS, PPPoE sessions that a bgprouter LAC forwards, and L2TP over IPsec
# (IKEv2, transport mode) with strongSwan, also behind NAT.
#
#   srv 10.20.0.2 -- lns 198.51.100.1, .3 (IPsec) --+-- c1 .11, c2 .12     xl2tpd clients
#   v1 203.0.113.2 -- (VRF RED)                     +-- lac .2 -- sub1, sub2 (PPPoE)
#                                                   +-- xlns .4            xl2tpd as LNS
#                                                   +-- ike .13            strongSwan, xl2tpd
#                                                   +-- nat .7 -- nike 10.77.0.2   the same
# Every namespace has an /etc/ppp of its own (/etc/netns/NAME/ppp).
#   sh l2tp.sh [SECTION...]    SECTIONS: lns lac ipsec
set -u
M=$(cd "$(dirname "$0")" && pwd)
[ $# -gt 0 ] || set -- $(cat $M/sections 2>/dev/null)
[ $# -gt 0 ] || set -- lns lac ipsec
SECTIONS="$*"
. $M/lib.sh
R=lns
diag() {
  cli $R -c "show vpdn" -c "show crypto session" 2>&1 | head -40 | sed 's/^/       /'
  for f in /tmp/$R.log $([ $R = lns ] || echo /tmp/lns.log) /tmp/x-*.log /tmp/ss-*/charon.log; do [ -f $f ] && { echo "       == $f"; tail -14 $f | cut -c1-300 | sed 's/^/       /'; }; done
  dmesg | grep -iE 'trap|segfault|ppp' | tail -5 | sed 's/^/       /'
  for r in lns ike; do ip -n $r -s xfrm state 2>/dev/null | grep -vE 'aead|auth|enc' | head -30 | sed "s/^/       $r /"; grep -vE '[[:space:]]0$' /proc/$(ip netns pids $r | head -1)/net/xfrm_stat 2>/dev/null | sed "s/^/       $r /"; done
  ip -n ike xfrm policy 2>/dev/null | head -30 | sed 's/^/       ike /'; ip -n ike route get 198.51.100.3 ipproto udp sport 1701 dport 1701 2>&1 | sed 's/^/       ike /'
  ns ike ss -uanpe 2>/dev/null | sed 's/^/       ike /'
  ip netns exec lns nft list ruleset 2>/dev/null | grep -E 'l4proto 50|1701|500' | sed 's/^/       /'
  [ -f /tmp/s1.pcap ] && tcpdump -r /tmp/s1.pcap -n -e -xx pppoes 2>/dev/null | head -40 | cut -c1-200 | sed 's/^/       /'
  tcpdump -r /tmp/wan.pcap -n -e host 198.51.100.13 2>/dev/null | tail -12 | cut -c1-200 | sed 's/^/       /'
  grep -E 'pppd|pppoe' /var/log/messages 2>/dev/null | tail -12 | cut -c1-200 | sed 's/^/       /'
}
want() { case " $SECTIONS " in *" $1 "*) echo "== $1"; return 0 ;; esac; return 1; }

echo "=== IPSEC VM START ==="
[ -f $M/bgprouter ] && cp $M/bgprouter /tmp/bgprouter && mount --bind /tmp/bgprouter /usr/local/bin/bgprouter
printf '#!/bin/sh\nr=$1; shift\nexec ip netns exec $r bgprouter cli -a /run/bgprouter-$r/api.sock -c "$*"\n' >/usr/local/bin/xs; chmod +x /usr/local/bin/xs
modprobe -a l2tp_ppp pppoe 2>/dev/null

for n in sw srv lns lac c1 c2 xlns ike nat nike v1 sub1 sub2; do
  ip netns add $n; ip -n $n link set lo up
  mkdir -p /etc/netns/$n/ppp; cp -r /etc/ppp/. /etc/netns/$n/ppp/
  ns $n sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
done
for n in lns lac nat; do ns $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1; done
ip -n sw link add br0 type bridge; ip -n sw link set br0 up
wan() { # NAMESPACE [ADDRESS]
  ip -n $1 link add wan type veth peer name $1 netns sw; ip -n $1 link set wan up; ip -n sw link set $1 master br0 up
  [ -z "${2:-}" ] || ip -n $1 addr add $2/24 dev wan
}
wan lns; wan lac; wan c1 198.51.100.11; wan c2 198.51.100.12; wan xlns 198.51.100.4; wan ike 198.51.100.13; wan nat 198.51.100.7
pair() { ip -n $1 link add $2 type veth peer name $4 netns $3; ip -n $1 link set $2 up; ip -n $3 link set $4 up; }
pair srv eth0 lns lan; ip -n srv addr add 10.20.0.2/24 dev eth0; ip -n srv route add default via 10.20.0.1
ip -n srv addr add 2001:db8:20::2/64 dev eth0; ip -n srv -6 route add default via 2001:db8:20::1
pair v1 wan lns red; ip -n v1 addr add 203.0.113.2/24 dev wan
pair sub1 eth0 lac s1; pair sub2 eth0 lac s2
pair nike wan nat in; ip -n nat addr add 10.77.0.1/24 dev in; ip -n nike addr add 10.77.0.2/24 dev wan; ip -n nike route add default via 10.77.0.1
ns nat nft 'add table ip n; add chain ip n post { type nat hook postrouting priority 100; }
add rule ip n post oifname "wan" meta l4proto { tcp, udp } masquerade to :20000-40000'
ns sw tcpdump -i br0 -s 400 -U -w /tmp/wan.pcap >/dev/null 2>&1 &
pcap=$!

KEY=lab-key-0123456789-abcdef
lnsconf() { cat <<X
hostname lns
router-id 198.51.100.1
api socket /run/bgprouter-lns/api.sock
ip routing
ipv6 unicast-routing
!
vrf definition RED
!
vrf definition BLUE
!
username alice password 0 alice-secret
username bob password 0 bob-secret
ip local pool VPN 10.9.0.10 10.9.0.13
ip local pool BLUE 10.9.2.10 10.9.2.13
ip local pool SEC 10.9.1.10 10.9.1.13
ipv6 local pool VPN6 2001:db8:9::/56 64
!
interface Loopback0
 ip address 10.9.0.1 255.255.255.255
interface Loopback1
 ip address 10.9.1.1 255.255.255.255
interface wan
 ip address 198.51.100.1 255.255.255.0
 ip address 198.51.100.3 255.255.255.0 secondary
interface lan
 ip address 10.20.0.1 255.255.255.0
 ipv6 address 2001:db8:20::1/64
interface red
 vrf forwarding RED
 ip address 203.0.113.1 255.255.255.0
interface Virtual-Template1
 ip unnumbered Loopback0
 peer default ip address pool VPN
 peer default ipv6 pool VPN6
 ppp authentication ms-chap-v2 chap
 ppp ipcp dns 10.20.0.2
interface Virtual-Template2
 ip unnumbered Loopback1
 peer default ip address pool SEC
 ppp authentication ms-chap-v2
interface Virtual-Template3
 vrf forwarding BLUE
 ip address 10.9.2.1 255.255.255.255
 peer default ip address pool BLUE
 ppp authentication ms-chap-v2
!
crypto ikev2 keyring K
 peer all
  address 0.0.0.0 0.0.0.0
  pre-shared-key $KEY
crypto ikev2 profile P
 match identity remote fqdn domain vpn.example.com
 identity local fqdn lns.example.com
 authentication local pre-share
 authentication remote pre-share
 keyring local K
 dpd 10 2 periodic
crypto ipsec transform-set T esp-gcm 256
 mode transport
crypto ipsec profile P
 set transform-set T
 set ikev2-profile P
!
vpdn enable
vpdn-group REMOTE
 accept-dialin
  protocol l2tp
  virtual-template 1
 source-ip 198.51.100.1
 l2tp tunnel password 0 tunnel-secret
 l2tp tunnel hello 5
vpdn-group BLUE
 accept-dialin
  protocol l2tp
  virtual-template 3
 terminate-from hostname blue.example.com
 source-ip 198.51.100.1
 l2tp tunnel password 0 blue-secret
vpdn-group RED
 accept-dialin
  protocol l2tp
  virtual-template 1
 vpn vrf RED
 l2tp tunnel password 0 tunnel-secret
vpdn-group SEC
 accept-dialin
  protocol l2tp
  virtual-template 2
 source-ip 198.51.100.3
 no l2tp tunnel authentication
 l2tp security crypto-profile P
!
firewall
 input-policy drop
!
end
X
}
begin() { mkdir -p /etc/lab-$1; cat >/etc/lab-$1/$1.cfg; start $1; }

xl() { # NAMESPACE LNS HOSTNAME USER PASSWORD TUNNEL-SECRET [PPP-LINES]: an xl2tpd client
  d=/tmp/x-$1; mkdir -p $d
  cat >$d/ppp <<X
nodetach
name $4
password $5
noauth
ipcp-accept-local
ipcp-accept-remote
noccp
mtu 1400
mru 1400
ifname l2tp0
nodefaultroute
lcp-echo-interval 5
lcp-echo-failure 3
${7:-}
X
  echo "* * $6" >$d/secrets; chmod 600 $d/secrets
  cat >$d/conf <<X
[global]
port = 1701
auth file = $d/secrets
debug tunnel = yes
debug state = yes
[lac vpn]
lns = $2
hostname = $3
name = $4
$([ -z "$6" ] || [ "$6" = wrong-secret ] || echo "challenge = yes")
pppoptfile = $d/ppp
length bit = yes
X
  ip netns exec $1 xl2tpd -D -c $d/conf -C $d/ctl -p $d/pid >/tmp/x-$1.log 2>&1 </dev/null &
  echo $! >$d/shpid
  for i in $(seq 50); do [ -p $d/ctl ] && break; sleep 0.1; done
  echo "c vpn" >$d/ctl
}
xstop() { [ -f /tmp/x-$1/pid ] && kill $(cat /tmp/x-$1/pid) 2>/dev/null; for i in $(seq 50); do ip -n $1 link show l2tp0 >/dev/null 2>&1 || break; sleep 0.1; done; sleep 0.3; }
got() { ip -n $1 -4 -o addr show dev l2tp0 2>/dev/null | grep -q "inet $2"; }
lnsppp() { ip -n lns -o link show type ppp | wc -l; }
none() { [ "$(lnsppp)" = 0 ]; }

lnsconf | begin lns
if ! cli lns -c "show version" >/dev/null 2>&1; then # nothing below would mean anything
  echo "=== IPSEC VM DONE passed=0 failed=$fail ==="; exit
fi
wait_for 15 "show vpdn: the groups run" sh -c "xs lns show vpdn | grep -c ': running' | grep -q 4"
check "UDP 1701 is open in the main table and in VRF RED" sh -c "xs lns show vpdn | grep 'UDP port 1701' | grep -q RED"

# ---------------------------------------------------------------- the LNS and xl2tpd
if want lns; then
  xl c1 198.51.100.1 c1.example.com alice alice-secret tunnel-secret "+ipv6"
  wait_for 25 "xl2tpd connects with tunnel authentication and MS-CHAPv2" got c1 10.9.0.1
  ip -n c1 route add 10.20.0.0/24 dev l2tp0
  wait_for 5 "a host behind the LNS answers the client" ns c1 ping -c1 -W1 10.20.0.2
  check "... and reaches it" ns srv ping -c2 -i0.2 -W1 $(ip -n c1 -4 -o addr show dev l2tp0 | sed 's/.*inet \([0-9.]*\).*/\1/')
  check "a full packet passes" ns c1 ping -c1 -W1 -M do -s 1372 10.20.0.2
  wait_for 25 "IPv6: a prefix from the ipv6 local pool" sh -c "ip -n c1 -6 addr show dev l2tp0 scope global | grep -q 2001:db8:9:"
  check "show vpdn session has the user, the device and the address" sh -c "xs lns show vpdn session | grep alice | grep -q 'vt1-0 *10.9.0.10 *established'"
  check "show vpdn tunnel has the client" sh -c "xs lns show vpdn tunnel | grep 198.51.100.11:1701 | grep c1.example.com | grep -q established"
  check "the user's address is a connected route" sh -c "for i in 1 2 3 4 5 6; do xs lns show ip route | grep -E '^C>.*10.9.0.10/32' && exit; sleep 1; done; exit 1"
  c_=$(ip -n lns -s link show vt1-0 | awk '/RX:/ {getline; print $2}')
  check "the kernel carries the data ($c_ packets on vt1-0)" [ "${c_:-0}" -gt 3 ]
  ns c1 ping -i 0.1 -c 150 -W1 10.20.0.2 >/tmp/hello.out 2>&1
  check "15 s of traffic across the hellos without loss" grep -q " 0% packet loss" /tmp/hello.out
  xl c2 198.51.100.1 blue.example.com bob bob-secret blue-secret
  wait_for 25 "another LAC name: the group BLUE, whose users are in a VRF" got c2 10.9.2.1
  check "the VRF's gateway answers it" ns c2 ping -c1 -W1 10.9.2.1
  ip -n c2 route add 10.20.0.0/24 dev l2tp0
  check "it does not reach the main table's hosts" sh -c "! ip netns exec c2 ping -c2 -i0.3 -W1 10.20.0.2"
  check "clear vpdn username bob" sh -c "xs lns clear vpdn username bob; sleep 2; ! xs lns show vpdn session | grep bob"
  check "alice stays" ns c1 ping -c1 -W1 10.20.0.2
  xstop c2
  xl c2 198.51.100.1 c2.example.com bob wrong tunnel-secret
  sleep 10
  check "a wrong password gets no session" sh -c "! ip -n c2 -4 -o addr show dev l2tp0 2>/dev/null | grep inet"
  xstop c2
  xl c2 198.51.100.1 c2.example.com bob bob-secret wrong-secret
  sleep 6
  check "a wrong tunnel password gets no tunnel, and it is counted" sh -c "! xs lns show vpdn tunnel | grep c2.example; xs lns show vpdn | grep -q 'failed tunnel authentication: [1-9]'"
  xstop c2
  xl v1 203.0.113.1 v1.example.com bob bob-secret tunnel-secret
  wait_for 25 "a client in the VRF RED" got v1 10.9.0.1
  check "it reaches the LNS" ns v1 ping -c1 -W1 10.9.0.1
  xstop v1
  wait_for 20 "its session goes when it hangs up" sh -c "! xs lns show vpdn session | grep bob"
  # the client vanishes without a word
  ip -n sw link set c1 down
  wait_for 70 "a client that vanished is noticed" none
  ip -n sw link set c1 up
  xstop c1
  xl c1 198.51.100.1 c1.example.com alice alice-secret tunnel-secret
  wait_for 25 "it connects again" got c1 10.9.0.1
  # a change that does not concern the sessions keeps them, "no vpdn enable" ends them
  p_=$(ip -n lns -o link show vt1-0 | cut -d: -f1)
  printf 'vpdn-group REMOTE\n description changed\n l2tp tunnel hello 7\nusername carol password 0 carol-secret\n' | conf lns >/dev/null
  check "changing the group keeps the session" [ "$(ip -n lns -o link show vt1-0 | cut -d: -f1)" = "$p_" ]
  echo "no vpdn enable" | conf lns >/dev/null
  wait_for 10 "no vpdn enable ends all" none
  check "and closes the port" sh -c "! ip netns exec lns ss -Huln | grep -q ':1701 '"
  echo "vpdn enable" | conf lns >/dev/null
  xstop c1
fi

# ---------------------------------------------------------------- PPPoE sessions forwarded by the LAC
if want lac; then
  R=lac
  d=/tmp/x-xlns; mkdir -p $d
  printf 'nodetach\nauth\nrequire-chap\nname xlns\nms-dns 10.20.0.2\nnoccp\nifname lt0\n' >$d/ppp
  printf 'carol * carol-secret *\n' >/etc/netns/xlns/ppp/chap-secrets
  echo "* * other-secret" >$d/secrets; chmod 600 $d/secrets
  cat >$d/conf <<X
[global]
port = 1701
auth file = $d/secrets
debug tunnel = yes
[lns default]
ip range = 10.30.0.10-10.30.0.20
local ip = 10.30.0.1
challenge = yes
hostname = xlns
pppoptfile = $d/ppp
X
  ip netns exec xlns xl2tpd -D -c $d/conf -C $d/ctl -p $d/pid >/tmp/x-xlns.log 2>&1 </dev/null &
  begin lac <<X
hostname lac
router-id 198.51.100.2
api socket /run/bgprouter-lac/api.sock
ip routing
interface wan
 ip address 198.51.100.2 255.255.255.0
vpdn enable
vpdn-group ISP
 request-dialin
  protocol l2tp
 initiate-to ip 198.51.100.1
 local name lac.example.com
 l2tp tunnel password 0 tunnel-secret
vpdn-group XL
 request-dialin
  protocol l2tp
 initiate-to ip 198.51.100.4
 l2tp tunnel password 0 other-secret
pppoe server s1 vpdn-group ISP
pppoe server s2 vpdn-group XL
firewall
 input-policy drop
end
X
  P=/tmp/pppd; mkdir -p $P/dev $P/proc $P/sys $P/run $P/var/run $P/tmp; tar xzf $M/pppd.tgz -C $P
  mount --bind /dev $P/dev; mount --bind /proc $P/proc
  dial() { # NAMESPACE USER PASSWORD [COMMAND]
    ip netns exec $1 ${4:-} pppd debug plugin pppoe.so eth0 nodetach noauth user $2 password $3 ifname l2tp0 mtu 1460 mru 1460 defaultroute persist holdoff 2 >/tmp/x-$1.log 2>&1 </dev/null &
    echo $! >/tmp/$1.ppp
  }
  ns sub1 tcpdump -i eth0 -s 300 -U -w /tmp/s1.pcap >/dev/null 2>&1 &
  dial sub1 alice alice-secret "chroot $P"
  wait_for 40 "a PPPoE client is authenticated by the LNS behind the LAC" got sub1 10.9.0.1
  check "it reaches the host behind the LNS" ns sub1 ping -c3 -i0.2 -W1 10.20.0.2
  check "a full packet passes" ns sub1 ping -c1 -W1 -M do -s 1432 10.20.0.2
  check "the LAC shows the session" sh -c "xs lac show vpdn session | grep 's1 session' | grep -q established"
  check "the LAC has no PPP interface: the kernel bridges the channels" sh -c "[ -z \"\$(ip -n lac -o link show type ppp)\" ]"
  check "the LNS shows the user" sh -c "xs lns show vpdn session | grep -q alice"
  dial sub2 carol carol-secret
  wait_for 40 "xl2tpd as the LNS of the second group" got sub2 10.30.0.1
  check "its LNS answers" ns sub2 ping -c3 -i0.2 -W1 10.30.0.1
  kill $(cat /tmp/sub1.ppp); sleep 3
  check "the client hangs up: the LAC and the LNS drop the session" sh -c "! xs lac show vpdn session | grep 's1 session'; ! xs lns show vpdn session | grep alice"
  check "the other session goes on" ns sub2 ping -c1 -W1 10.30.0.1
  dial sub1 alice alice-secret "chroot $P"
  wait_for 40 "it dials again" got sub1 10.9.0.1
  xs lns clear vpdn all
  wait_for 10 "clear vpdn all at the LNS ends the client's session" sh -c "! ip -n sub1 -4 -o addr show dev l2tp0 2>/dev/null | grep inet"
  wait_for 60 "the client comes back by itself" got sub1 10.9.0.1
  stop lac
  wait_for 40 "the LAC stops: the LNS has no session left" none
  check "nothing of the LAC is left" sh -c "! pgrep -af '[p]ppoe-relay' && ! pgrep -a -x pppoe-server"
  kill $(cat /tmp/sub1.ppp /tmp/sub2.ppp $d/pid) 2>/dev/null
  R=lns
fi

# ---------------------------------------------------------------- L2TP over IPsec
ssstart() { # NAMESPACE
  d=/tmp/ss-$1; mkdir -p $d/etc/x509 $d/etc/x509ca $d/etc/private $d/etc/conf.d
  cat >$d/strongswan.conf <<X
charon {
  install_routes = no
  user = root
  group = root
  retransmit_tries = 3
  retransmit_timeout = 1.0
  load_modular = yes
  plugins {
    include /etc/strongswan.d/charon/*.conf
    bypass-lan { load = no } # it exempts the network of the LNS from IPsec
    vici { socket = unix://$d/charon.vici }
    resolve { file = $d/resolv.conf }
  }
  filelog { log { path = $d/charon.log
      default = 1
      flush_line = yes } }
}
X
  rm -f /var/run/charon.pid; : >$d/charon.log
  STRONGSWAN_CONF=$d/strongswan.conf ip netns exec $1 /usr/lib/strongswan/charon >/dev/null 2>&1 &
  echo $! >$d/pid
  for i in $(seq 50); do [ -S $d/charon.vici ] && sw $1 --stats >/dev/null 2>&1 && break; sleep 0.1; done
  cat >$d/etc/swanctl.conf <<X
connections { lns { version = 2
    remote_addrs = 198.51.100.3
    proposals = aes256gcm16-prfsha384-ecp384
    local { auth = psk
      id = $1.vpn.example.com }
    remote { auth = psk
      id = lns.example.com }
    children { l2tp { mode = transport
        local_ts = dynamic[udp/1701]
        remote_ts = dynamic[udp/1701]
        esp_proposals = aes256gcm16 } } } }
secrets { ike-1 { secret = $KEY } }
X
  sw $1 --load-all --clear >$d/load 2>&1 || bad "strongSwan in $1 takes its configuration" "$(tail -3 $d/load)"
}
sw() { n_=$1; shift; c_=$1; shift; STRONGSWAN_CONF=/tmp/ss-$n_/strongswan.conf SWANCTL_DIR=/tmp/ss-$n_/etc swanctl $c_ --uri unix:///tmp/ss-$n_/charon.vici "$@"; }
if want ipsec; then
  xl ike 198.51.100.3 ike.example.com bob bob-secret ""
  sleep 6
  check "without IPsec the protected group hears nothing" sh -c "! xs lns show vpdn tunnel | grep ike.example; ! ip -n ike link show l2tp0"
  xstop ike
  ssstart ike
  check "IKEv2 with strongSwan, transport mode, UDP 1701" sw ike --initiate --child l2tp --timeout 10
  check "the kernel's SAs are in transport mode for UDP 1701" sh -c "ip -n lns xfrm policy | grep -q 'sport 1701\|dport 1701' && ip -n lns xfrm state | grep -q 'mode transport'"
  xl ike 198.51.100.3 ike.example.com bob bob-secret ""
  wait_for 25 "L2TP inside it" got ike 10.9.1.1
  ip -n ike route add 10.20.0.0/24 dev l2tp0
  check "traffic to a host behind the LNS" ns ike ping -c5 -i0.2 -W1 10.20.0.2
  check "a full packet (1380) passes" ns ike ping -c1 -W1 -M do -s 1352 10.20.0.2
  check "show crypto session has the group" sh -c "xs lns show crypto session | grep -q 'vpdn'"
  ssstart nike
  check "a client behind NAT" sw nike --initiate --child l2tp --timeout 10
  xl nike 198.51.100.3 nike.example.com alice alice-secret ""
  wait_for 25 "L2TP inside its SAs" got nike 10.9.1.1
  ip -n nike route add 10.20.0.0/24 dev l2tp0
  check "traffic from behind the NAT" ns nike ping -c5 -i0.2 -W1 10.20.0.2
  check "the first client still works" ns ike ping -c2 -i0.2 -W1 10.20.0.2
  # the SAs end while the client goes on in clear
  sw ike --terminate --ike lns >/dev/null 2>&1
  ip -n ike xfrm policy flush; ip -n ike xfrm state flush
  a_=$(ip -n lns -s link show type ppp | awk '/RX:/ {getline; s += $2} END {print s + 0}')
  check "without the SAs nothing passes" sh -c "! ip netns exec ike ping -c3 -i0.3 -W1 10.20.0.2"
  wait_for 80 "the LNS drops the client whose SAs are gone" sh -c "! xs lns show vpdn session | grep bob"
  xstop ike; xstop nike
fi

echo "== the end"
stop lns
check "a stopped router leaves no session, tunnel, SA or policy" sh -c "[ -z \"\$(ip -n lns -o link show type ppp; ip -n lns l2tp show tunnel; ip -n lns xfrm state; ip -n lns xfrm policy | grep 1701)\" ]"
sleep 1; kill $pcap; sleep 1
clear=$(tcpdump -r /tmp/wan.pcap -n 'udp port 1701 and src host 198.51.100.3' 2>/dev/null)
[ -z "$clear" ] && ok "nothing of the protected address went out in clear" || bad "L2TP in clear" "$(echo "$clear" | head -5)"
if want ipsec; then
  n_=$(tcpdump -r /tmp/wan.pcap -n esp or udp port 4500 2>/dev/null | wc -l)
  [ $n_ -ge 20 ] && ok "$n_ ESP packets were recorded" || bad "only $n_ ESP packets were recorded"
fi
s_=$(grep -hE 'alice-secret|bob-secret|tunnel-secret|blue-secret|other-secret' /tmp/lns.log /tmp/lac.log 2>/dev/null | head -3)
[ -z "$s_" ] && ok "no secret in the logs" || bad "secrets in the logs" "$s_"
o=$(grep -hE 'level=ERROR|panic' /tmp/lns.log /tmp/lac.log 2>/dev/null | head -5); [ -z "$o" ] && ok "no errors in the logs" || bad "errors in the logs" "$o"
for r in lns lac; do [ -f /tmp/$r.pid ] && kill -9 $(cat /tmp/$r.pid); done 2>/dev/null
pkill charon; pkill xl2tpd; pkill pppd
echo "=== IPSEC VM DONE passed=$pass failed=$fail ==="

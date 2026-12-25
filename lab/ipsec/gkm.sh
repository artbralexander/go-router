#!/bin/sh
# GETVPN (docs/getvpn.md), run inside the VM by "run.sh --gkm". Every site is a network
# namespace on the provider's network, the namespace inet:
#
#   ks  192.0.2.10    key server                 h1 10.1.0.2 -- m1 198.51.100.1 --+
#   ks2 192.0.3.10    the second key server      h2 10.2.0.2 -- m2 203.0.113.1  --+-- inet
#   ev  198.18.9.1    writes any address         h3 10.3.0.2 -- m3 198.18.5.1   --+
#
# inet has routes to all LANs, as the provider of a private network does. It records what it
# carries for the whole run: at the end no packet between the LANs may have been in clear,
# but for SSH, which the policy leaves out, and what ev sends.
#   sh gkm.sh [SECTION...]    SECTIONS: basic size rekey clear restart lost second revoke open
set -u
M=$(cd "$(dirname "$0")" && pwd)
[ $# -gt 0 ] || set -- $(cat $M/sections 2>/dev/null)
[ $# -gt 0 ] || set -- basic size rekey clear restart lost second revoke open
SECTIONS="$*"
. $M/lib.sh
diag() { cli ks -c "show crypto gkm ks members" 2>&1 | head -40 | sed 's/^/       /'; for r in m1 m2 m3; do cli $r -c "show crypto gkm gm" 2>&1 | head -40; grep -E 'WARN|ERROR' /tmp/$r.log | tail -4 | cut -c1-300; done | sed 's/^/       /'; }
want() { case " $SECTIONS " in *" $1 "*) echo "== $1"; return 0 ;; esac; return 1; }

echo "=== IPSEC VM START ==="
[ -f $M/bgprouter ] && cp $M/bgprouter /tmp/bgprouter && mount --bind /tmp/bgprouter /usr/local/bin/bgprouter
printf '#!/bin/sh\nr=$1; shift\nexec ip netns exec $r bgprouter cli -a /run/bgprouter-$r/api.sock -c "$*"\n' >/usr/local/bin/xs; chmod +x /usr/local/bin/xs

# ---------------------------------------------------------------- topology
for n in inet ks ks2 ev m1 m2 m3 h1 h2 h3; do
  ip netns add $n; ip -n $n link set lo up
  ns $n sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done
site() { # NAMESPACE PREFIX: .254 is the provider
  ip -n $1 link add wan type veth peer name $1 netns inet; ip -n $1 link set wan up; ip -n inet link set $1 up
  ip -n inet addr add $2.254/24 dev $1
}
site ks 192.0.2; site ks2 192.0.3; site ev 198.18.9; site m1 198.51.100; site m2 203.0.113; site m3 198.18.5
i=0; for x in 198.51.100.1 203.0.113.1 198.18.5.1; do i=$((i + 1))
  ip -n h$i link add eth0 type veth peer name lan netns m$i; ip -n h$i link set eth0 up; ip -n m$i link set lan up
  ip -n h$i addr add 10.$i.0.2/24 dev eth0; ip -n h$i route add default via 10.$i.0.1
  ip -n inet route add 10.$i.0.0/24 via $x
done
ip -n ev addr add 198.18.9.1/24 dev wan; ip -n ev addr add 10.2.0.66/32 dev lo; ip -n ev route add default via 198.18.9.254

# ---------------------------------------------------------------- routers
KEY=lab-key-0123456789-abcdef
full() { for r in "$@"; do
  if [ -f /tmp/$r.pid ] && kill -0 $(cat /tmp/$r.pid) 2>/dev/null; then touch /run/bgprouter-$r/api.sock.full-stop; stop $r; fi; done; }
fresh() { full $1; rm -rf "/etc/lab-${1:?}"; mkdir -p /etc/lab-$1; cat >/etc/lab-$1/$1.cfg; start $1; }
base() { # ROUTER ADDRESS [WAN-LINES]
  cat <<X
hostname $1
router-id $2
api socket /run/bgprouter-$1/api.sock
ip routing
!
crypto ikev2 keyring K
 peer all
  address 0.0.0.0 0.0.0.0
  pre-shared-key $KEY
!
crypto ikev2 profile P
 match identity remote address 0.0.0.0 0.0.0.0
 authentication local pre-share
 authentication remote pre-share
 keyring local K
!
interface wan
 ip address $2 255.255.255.0
${3:-}
!
ip route 0.0.0.0 0.0.0.0 ${2%.*}.254
!
firewall
 input-policy drop
!
X
}
server() { # ROUTER ADDRESS [LIFETIME] [SERVER-LINES]
  base $1 $2; cat <<X
ip access-list extended PRIVATE
 deny tcp any any eq 22
 deny tcp any eq 22 any
 permit ip 10.0.0.0 0.255.255.255 10.0.0.0 0.255.255.255
!
ip access-list standard SITES
 permit 198.51.100.0 0.0.0.255
 permit 203.0.113.0 0.0.0.255
 permit 198.18.5.0 0.0.0.255
!
crypto ipsec transform-set CBC esp-aes 256 esp-sha256-hmac
!
crypto ipsec profile G
 set transform-set CBC
 set security-association lifetime seconds ${3:-3600}
!
crypto gkm group LANS
 identity number 77
 server local
  gikev2 P
  address ipv4 $2
  rekey retransmit 2 number 5
  authorization address ipv4 SITES
${4:-}
  sa ipsec 1
   profile G
   match address ipv4 PRIVATE
!
end
X
}
member() { # NUMBER [MAP-LINES]
  a=$(echo 198.51.100.1 203.0.113.1 198.18.5.1 | cut -d' ' -f$1)
  base m$1 $a " crypto map WAN"; cat <<X
interface lan
 ip address 10.$1.0.1 255.255.255.0
!
crypto gkm group LANS
 identity number 77
 server address ipv4 192.0.2.10
 server address ipv4 192.0.3.10
 client protocol gikev2 P
!
${2:-}
crypto map WAN 10 gkm
 set group LANS
!
end
X
}
members() { for m in 1 2 3; do member $m | fresh m$m; done; }
P() { ns h$1 ping -c1 -W1 10.$2.0.2; }
mesh() { P 1 2 && P 2 3 && P 3 1; }
registered() { for m in 1 2 3; do xs m$m show crypto gkm gm | grep -q 'State: registered' || return 1; done; }
flood() { # SECONDS: all pairs, 20 packets a second and more, in the background
  for x in "1 2" "2 3" "3 1"; do set -- $1 $x; ns h$2 ping -q -i0.05 -c $(($1 * 20)) 10.$3.0.2 >/tmp/flood$2 2>&1 & done; }
flooded() { # NAME: none was lost
  while pgrep -f 'ping -q -i0.05' >/dev/null; do sleep 0.5; done
  l=$(grep -h 'packet loss' /tmp/flood1 /tmp/flood2 /tmp/flood3)
  [ "$(echo "$l" | grep -c ' 0% packet loss')" = 3 ] && ok "$1: $(echo "$l" | awk '{s += $1} END {print s}') packets, none lost" || { bad "$1" "$l"; diag; }; }
spi() { xs m$1 show crypto gkm gm | sed -n 's/.*SPI 0x\([0-9A-Fa-f]*\), .*in use.*/\1/p' | head -1; }
clean() { l=$(ip -n $1 xfrm state | grep 'proto esp'; ip -n $1 xfrm policy; ip -n $1 rule | grep 'fwmark 0x4[67]'; ip -n $1 link | grep gkm; ns $1 nft list tables | grep gkm; ns $1 tc filter show dev wan egress; ns $1 tc filter show dev wan ingress)
  [ -z "$l" ] && ok "a full stop of $1 leaves nothing in the kernel" || bad "a full stop of $1 leaves nothing in the kernel" "$l"; }

# the lab itself: without a group the packets do arrive, in clear
for m in 1 2 3; do member $m | sed '/crypto map WAN/,$d' >/tmp/x; { cat /tmp/x; echo "!"; echo "interface lan"; echo " ip address 10.$m.0.1 255.255.255.0"; echo "ip route 0.0.0.0 0.0.0.0 $(echo 198.51.100 203.0.113 198.18.5 | cut -d' ' -f$m).254"; echo end; } | fresh m$m; done
check "without a group, traffic passes in clear: the lab would show a leak" mesh
full m1 m2 m3
ns inet tcpdump -i any -s 160 -U -w /tmp/wan.pcap >/dev/null 2>&1 &
pcap=$!
sleep 1

if want basic; then
  members
  for x in 1 2 3; do ns h1 ping -c1 -W1 10.2.0.2 >/dev/null 2>&1; ns m1 ping -c1 -W1 -I 10.1.0.1 10.2.0.2 >/dev/null 2>&1; done
  check "without a key server nothing passes" sh -c "! ip netns exec h1 ping -c1 -W1 10.2.0.2"
  check "nor anything else: the interface is closed" sh -c "! ip netns exec h1 ping -c1 -W1 198.18.9.1"
  server ks 192.0.2.10 | fresh ks
  wait_for 60 "three members register" registered
  wait_for 10 "all sites reach each other" mesh
  check "and the router itself" ns m1 ping -c1 -W1 -I 10.1.0.1 10.3.0.1
  check "what the policy does not name passes in clear" ns h1 ping -c1 -W1 198.18.9.1
  ns inet timeout 5 tcpdump -i m2 -nn -c 4 -l esp >/tmp/esp 2>/dev/null & sleep 0.7; ns h1 ping -c3 -i0.2 10.2.0.2 >/dev/null; sleep 0.5; pkill -f 'tcpdump -i m2'
  grep -q 'IP 10.1.0.2 > 10.2.0.2: ESP' /tmp/esp && ok "ESP has the hosts' addresses" || bad "ESP has the hosts' addresses" "$(cat /tmp/esp)"
  # hops are the two members: the provider only sees the TTL of ESP
  check "the group device is no hop" sh -c "ip netns exec h1 ping -c1 -W1 -t 3 10.2.0.2 && ! ip netns exec h1 ping -c1 -W1 -t 2 10.2.0.2"
  ns h2 busybox nc -l -p 22 </etc/hostname >/dev/null 2>&1 & sleep 0.5
  check "SSH, which the key server's list denies, passes" sh -c "ip netns exec h1 timeout 3 nc 10.2.0.2 22 </dev/null | grep -q ."
  check "show crypto gkm of the key server has three members" sh -c "xs ks show crypto gkm | grep -q 'Members: 3'"
  o=$(for r in ks m1; do cli $r -c "show crypto gkm" -c "show running-config" -c "show logging"; ns $r ip xfrm state | sed -n 's/.*\(enc\|auth-trunc\) [^ ]* 0x\([0-9a-f]*\).*/\2/p' >>/tmp/keys; done)
  [ -s /tmp/keys ] || ns m1 ip xfrm state | grep -o '0x[0-9a-f]\{32,\}' | cut -c3- >/tmp/keys
  { echo "$o"; cat /tmp/ks.log /tmp/m1.log; } >/tmp/said
  [ -s /tmp/keys ] && ! grep -iqFf /tmp/keys /tmp/said && ok "no key in a log or show command" || bad "no key in a log or show command" "$(wc -l </tmp/keys) keys"
fi

ready() { xs ks show crypto gkm 2>/dev/null | grep -q 'Members: 3' && registered && mesh >/dev/null 2>&1 && return
  server ks 192.0.2.10 "$@" | fresh ks; members; wait_for 60 "the group works" registered; wait_for 10 "in all directions" mesh; }

if want size; then
  ready
  check "4000 octets, in fragments" ns h1 ping -c3 -i0.2 -W1 -s 4000 10.2.0.2
  check "a packet of the full MTU without DF" ns h1 ping -M dont -c3 -i0.2 -W1 -s 1472 10.2.0.2
  check "with DF the host is told the MTU" sh -c "ip netns exec h1 ping -M do -c2 -W1 -s 1472 10.2.0.2 | grep -qi 'mtu *= *14'"
  ip -n h1 route flush cache
  ns h2 iperf3 -s -1 >/dev/null 2>&1 & sleep 0.5
  r=$(ns h1 iperf3 -c 10.2.0.2 -t 3 -f m 2>&1 | awk '/receiver/{print $7}'); [ "${r%.*}" -gt 10 ] 2>/dev/null && ok "TCP: $r Mbit/s" || bad "TCP" "$r"
  o=$(ns inet tcpdump -r /tmp/wan.pcap -nn 'ip proto 50 and ip[6:2] & 0x3fff != 0' 2>/dev/null | head -3)
  [ -z "$o" ] && ok "no ESP packet was fragmented" || bad "no ESP packet was fragmented" "$o"
  ip -n inet route replace 10.2.0.0/24 via 203.0.113.1 mtu lock 1000 # the provider fragments ESP
  check "ESP that is fragmented on the way" ns h1 ping -M dont -c5 -i0.2 -W1 -s 1200 10.2.0.2
  ip -n inet route replace 10.2.0.0/24 via 203.0.113.1
fi

if want rekey; then
  ready; a=$(spi 1); flood 20; sleep 2
  check "crypto gkm ks rekey" cli ks -c "crypto gkm ks rekey group LANS"
  flooded "a rekey by hand"
  conf ks <<X >/dev/null
crypto ipsec profile G
set security-association lifetime seconds 120
X
  flood 330; sleep 325; b=$(spi 1)
  flooded "a lifetime of 120 s, for 330 s"
  [ -n "$b" ] && [ "$a" != "$b" ] && ok "the keys were changed" || bad "the keys were changed" "$a $b"
  check "each member acknowledged them" sh -c "! xs ks show crypto gkm ks members | grep -q 'not acknowledged'"
  # a member that cannot be reached while the key changes
  ns inet nft 'add table ip cut; add chain ip cut f { type filter hook forward priority 0; }; add rule ip cut f udp dport 848 ip daddr 203.0.113.1 drop'
  flood 25; cli ks -c "crypto gkm ks rekey" >/dev/null; sleep 6; ns inet nft delete table ip cut
  flooded "a member that does not hear the rekey for 6 s"
  conf ks <<X >/dev/null
crypto ipsec profile G
set security-association lifetime seconds 3600
X
fi

if want clear; then
  ready
  b=$(cli m1 -c "show crypto gkm gm" | sed -n 's/.*in clear \([0-9]*\),.*/\1/p')
  ns h1 timeout 4 tcpdump -i eth0 -nn -l host 10.2.0.66 >/tmp/ev 2>/dev/null & sleep 0.7
  ns ev ping -c3 -i0.3 -W1 -I 10.2.0.66 10.1.0.2 >/dev/null; ns ev ping -c2 -i0.3 -W1 -s 3000 -I 10.2.0.66 10.1.0.2 >/dev/null; sleep 1; pkill -f 'tcpdump -i eth0'
  ! grep -q IP /tmp/ev && ok "packets in clear with a protected source do not get in" || bad "packets in clear with a protected source do not get in" "$(cat /tmp/ev)"
  a=$(cli m1 -c "show crypto gkm gm" | sed -n 's/.*in clear \([0-9]*\),.*/\1/p')
  [ "${a:-0}" -ge $((${b:-0} + 7)) ] && ok "and are counted, fragments too" || bad "and are counted, fragments too" "$b then $a"
fi

if want restart; then
  ready; flood 12; sleep 2; stop m1 -KILL
  flooded "the daemon of a member is killed: the kernel goes on"
  flood 15; sleep 1; start m1; wait_for 30 "it registers again" registered; wait_for 10 "and works" mesh
  while pgrep -f 'ping -q -i0.05' >/dev/null; do sleep 0.5; done
  l=$(awk '/packets transmitted/{print $1 - $4}' /tmp/flood1)
  [ "$l" -lt 100 ] && ok "its start stopped traffic for $((l * 50)) ms" || bad "its start stopped traffic for $((l * 50)) ms"
  # the static routes go with the service, the SAs and programs stay
  stop m1; check "a stop of the service keeps the SAs" sh -c "[ \$(ip -n m1 xfrm state | grep -c 'proto esp') -ge 2 ] && ip netns exec m1 tc filter show dev wan egress | grep -q bgkm_tx"
  ns m1 ip route add default via 198.51.100.254; check "and packets are still encrypted" P 1 2; ns m1 ip route del default
  start m1; wait_for 30 "and it registers again" registered; wait_for 10 "and works" mesh
  flood 170; sleep 2; stop ks -KILL; start ks
  flooded "the key server is killed and started: 170 s"
  check "the members registered again" sh -c "xs ks show crypto gkm | grep -q 'Members: 3'"
  ip -n m1 link set wan down; sleep 1; ip -n m1 link set wan up
  wait_for 60 "the interface was down and up" mesh
fi

if want lost; then
  full ks; server ks 192.0.2.10 120 | fresh ks; members; wait_for 60 "a group with a lifetime of 120 s" registered; wait_for 10 "works" mesh
  flood 40; sleep 1; stop ks -KILL; flooded "the key server is gone: the key stays in use"
  wait_for 200 "until its lifetime ends" sh -c "! ip netns exec h1 ping -c1 -W1 10.2.0.2"
  check "then nothing passes that should be encrypted" sh -c "! ip netns exec h2 ping -c3 -i0.3 -W1 10.3.0.2 && ! ip netns exec m1 ping -c1 -W1 -I 10.1.0.1 10.3.0.1"
  check "and the rest passes" ns h1 ping -c1 -W1 198.18.9.1
  start ks; wait_for 120 "the key server is back" mesh
fi

if want second; then
  ready; full ks; server ks2 192.0.3.10 | fresh ks2
  cli m1 -c "clear crypto gkm" >/dev/null; cli m2 -c "clear crypto gkm" >/dev/null; cli m3 -c "clear crypto gkm" >/dev/null
  wait_for 120 "all members go to the second key server" sh -c "xs ks2 show crypto gkm | grep -q 'Members: 3'"
  wait_for 120 "and reach each other" mesh
  full ks2 m1 m2 m3
fi

if want revoke; then
  full ks m1 m2 m3; ready
  conf ks <<X >/dev/null
ip access-list standard SITES
no permit 198.18.5.0 0.0.0.255
X
  wait_for 90 "a site that may not be a member any more is out" sh -c "! ip netns exec h1 ping -c1 -W1 10.3.0.2 && xs ks show crypto gkm | grep -q 'Members: 2'"
  check "it does not have the new key" sh -c "! ip -n m3 xfrm state | grep -qi \"\$(xs m1 show crypto gkm gm | sed -n 's/.*SPI 0x\\([0-9A-Fa-f]*\\), .*in use.*/\\1/p' | head -1)\""
  check "the others go on" P 1 2
fi

if want open; then
  full ks m1 m2 m3
  OPEN='crypto map WAN gkm fail-close
 no activate
!'
  # nothing between the LANs here: the recording is for the closed ones
  member 1 "$OPEN" | fresh m1
  check "no activate: traffic passes without a key" ns h1 ping -c1 -W1 198.18.9.1
  full m1
  member 1 "$OPEN" | sed 's/^ no activate/ activate/' | fresh m1
  check "activate: it does not" sh -c "! ip netns exec h1 ping -c1 -W1 198.18.9.1"
  conf m1 <<X >/dev/null
interface wan
no crypto map
X
  check "without the map it does" ns h1 ping -c1 -W1 198.18.9.1
fi
full ks ks2 m1 m2 m3
clean m1; clean ks

echo "== the recording of the provider"
sleep 1; kill $pcap; sleep 1
total=$(tcpdump -r /tmp/wan.pcap -nn esp 2>/dev/null | wc -l)
[ $total -ge 8 ] && ok "$total ESP packets were recorded" || bad "only $total ESP packets were recorded"
leak=$(tcpdump -r /tmp/wan.pcap -nn 'src net 10.0.0.0/8 and dst net 10.0.0.0/8 and not ip proto 50 and not tcp port 22 and not host 10.2.0.66' 2>/dev/null)
[ -z "$leak" ] && ok "no packet between the sites was in clear" || bad "packets between the sites in clear" "$(echo "$leak" | wc -l) packets: $(echo "$leak" | head -5)"
o=$(grep -hE 'level=ERROR|panic' /tmp/ks.log /tmp/ks2.log /tmp/m?.log 2>/dev/null | { case " $SECTIONS " in *" lost "*) grep -v "the group's last key has expired" ;; *) cat ;; esac; } | head -5); [ -z "$o" ] && ok "no errors in the logs" || bad "errors in the logs" "$o"
for r in ks ks2 m1 m2 m3; do [ -f /tmp/$r.pid ] && kill -9 $(cat /tmp/$r.pid); done 2>/dev/null
echo "=== IPSEC VM DONE passed=$pass failed=$fail ==="

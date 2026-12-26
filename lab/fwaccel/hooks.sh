#!/bin/sh
# Does a feature lose its effect when the flowtable carries the packets? Offloaded packets
# skip the prerouting, forward and postrouting hooks, so whatever works there on every
# packet must keep its interfaces out of the flowtable (docs/firewall-acceleration.md).
# Each feature is measured twice with the same kind of connection, under plain nftables and
# with the flowtable: the results must be the same. Runs like accel.sh: in a container
# (verify.sh --hooks) or in the VM image (vm.sh --hooks).
#
#   lan (10.1.0.2) --lan0-- router --wan0-- wan (10.2.0.2)
#       (10.3.0.2) --lan1--        --wan1--     (10.4.0.2)    second links, for policy routing
PROBE=${PROBE:-probe}
pass=0 fail=0
ok() { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli >/tmp/conf.out 2>&1; grep '^%' /tmp/conf.out | grep -v "differs from the saved" >&2; true; }
inns() { ns=$1; shift; ip netns exec "$ns" "$@"; }

echo "=== FWACCEL HOOKS START ==="
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 2>/dev/null
leg() { # leg NS PORT DEV V4 V6
  ip link add "$2" type veth peer name "$3" netns "$1"
  ip link set dev "$2" up; sysctl -qw "net.ipv4.conf.$2.rp_filter=0"
  # packets as a network card sends them: a policer drops a segment of 64 KB as a whole
  ip -n "$1" link set dev "$3" gso_max_segs 1
  ip -n "$1" link set dev "$3" up
  ip -n "$1" addr add "$4" dev "$3"
  ip -n "$1" addr add "$5" dev "$3" nodad
}
for n in lan wan; do ip netns add $n; ip -n $n link set lo up; inns $n sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0; done
leg lan lan0 eth0 10.1.0.2/24 2001:db8:1::2/64
leg lan lan1 eth1 10.3.0.2/24 2001:db8:3::2/64
leg wan wan0 eth0 10.2.0.2/24 2001:db8:2::2/64
leg wan wan1 eth1 10.4.0.2/24 2001:db8:4::2/64
ip -n lan addr add 10.9.0.2/32 dev lo
ip -n lan route add default via 10.1.0.1
ip -n lan route add 192.0.2.66/32 via 10.1.0.1 src 10.9.0.2
ip -n lan -6 route add default via 2001:db8:1::1
ip -n wan addr add 192.0.2.66/32 dev lo
ip -n wan route add default via 10.2.0.1
ip -n wan -6 route add default via 2001:db8:2::1
inns wan nft -f - <<'EOF'
table inet c {
  counter tot4 { }
  counter af4 { }
  counter tot6 { }
  counter af6 { }
  counter alt { }
  counter alt6 { }
  counter spoof { }
  counter tcp4 { }
  counter tcp6 { }
  chain in {
    type filter hook input priority 0;
    meta nfproto ipv4 udp dport 9000 counter name tot4
    meta nfproto ipv6 udp dport 9000 counter name tot6
    udp dport 9000 ip dscp af41 counter name af4
    udp dport 9000 ip6 dscp af41 counter name af6
    iifname eth1 meta nfproto ipv4 udp dport 9000 counter name alt
    iifname eth1 meta nfproto ipv6 udp dport 9000 counter name alt6
    udp dport 9001 counter name spoof
    meta nfproto ipv4 tcp dport 9100 counter name tcp4
    meta nfproto ipv6 tcp dport 9100 counter name tcp6
  }
}
EOF
inns lan nft -f - <<'EOF'
table inet c {
  counter alt { }
  chain in {
    type filter hook input priority 0;
    iifname eth1 udp sport 9000 counter name alt
  }
}
EOF
# what the router itself sees of the test's connections in the forward hook
nft -f - <<'EOF'
table inet seen {
  counter orig { }
  chain f {
    type filter hook forward priority -300;
    udp dport { 9000, 9001 } counter name orig
    tcp dport 9100 counter name orig
  }
}
EOF
inns wan $PROBE udp-echo :9000 >/dev/null 2>&1 &
inns wan $PROBE udp-echo 192.0.2.66:9001 >/dev/null 2>&1 &
inns wan $PROBE tcp-sink :9100 >/dev/null 2>&1 &

cat >/tmp/r.cfg <<'EOF'
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
!
ip access-list extended P9000
 permit udp any any eq 9000
ip access-list extended CNT
 permit udp any any eq 9000
 permit ip any any
ip access-list extended LIMITED
 permit udp any any eq 9000 dscp default
 permit ip any any
access-list 1 permit 10.1.0.0 0.0.0.255
!
class-map match-any V6
 match protocol ipv6
class-map match-any V4UDP
 match access-group name P9000
policy-map MARK
 class class-default
  set dscp af41
policy-map POLICE
 class class-default
  police cir 1000000 bc 15000 conform-action transmit exceed-action drop
policy-map QUEUES
 class V6
  bandwidth 10000
 class V4UDP
  bandwidth 10000
 class class-default
  bandwidth 10000
policy-map SHAPED
 class class-default
  shape average 50000000
  service-policy QUEUES
policy-map SHAPE
 class class-default
  shape average 4000000
!
route-map VIA-WAN1 permit 10
 set ip next-hop 10.4.0.2
route-map VIA6-WAN1 permit 10
 set ipv6 next-hop 2001:db8:4::2
route-map BACK-LAN1 permit 10
 set ip next-hop 10.3.0.2
route-map LARGE-WAN1 permit 10
 match length 1000 1500
 set ip next-hop 10.4.0.2
!
class-map type inspect match-any ANY
 match protocol tcp
 match protocol udp
policy-map type inspect LIMIT
 class type inspect ANY
  police rate 1000000 burst 15000
  inspect
zone security LAN
zone security WAN
zone-pair security LW source LAN destination WAN
 service-policy type inspect LIMIT
!
ip nat pool SUBS 203.0.113.1 203.0.113.1 prefix-length 24
!
sflow collector-ip 10.4.0.2
sflow sampling-rate 10
sflow agent-ip 192.0.2.1
!
interface lan0
 ip address 10.1.0.1/24
 ipv6 address 2001:db8:1::1/64
 firewall acceleration flowtable
interface lan1
 ip address 10.3.0.1/24
 ipv6 address 2001:db8:3::1/64
 firewall acceleration flowtable
interface wan0
 ip address 10.2.0.1/24
 ipv6 address 2001:db8:2::1/64
 firewall acceleration flowtable
interface wan1
 ip address 10.4.0.1/24
 ipv6 address 2001:db8:4::1/64
 firewall acceleration flowtable
!
ip route 192.0.2.66 255.255.255.255 10.2.0.2
ip route 10.9.0.0 255.255.255.0 10.1.0.2
!
firewall
!
end
EOF
bgprouter -config /tmp/r.cfg >/tmp/router.log 2>&1 &
i=0; while [ $i -lt 30 ] && ! bgprouter cli -c "show version" >/dev/null 2>&1; do sleep 1; i=$((i+1)); done
sleep 2

# ---------------------------------------------------------------- measuring
pk() { sed -n 's/.*packets \([0-9]*\) bytes \([0-9]*\).*/\1/p' | head -1; }
by() { sed -n 's/.*packets \([0-9]*\) bytes \([0-9]*\).*/\2/p' | head -1; }
fresh() { inns wan nft reset counters table inet c >/dev/null; inns lan nft reset counters table inet c >/dev/null; }
wanc() { inns wan nft list counter inet c "$1" | pk; }
lanc() { inns lan nft list counter inet c "$1" | pk; }
N=2000
udp() { fresh; inns lan $PROBE rtt "${1:-10.2.0.2:9000}" -n $N -size 100 -w 1s -lost 20 >/tmp/rtt.out; }
V6='[2001:db8:2::2]:9000'
marked4() { udp; wanc af4; }
marked6() { udp "$V6"; wanc af6; }
tcp() { fresh; inns lan $PROBE stream "$1" -t 6 -p 1 >/dev/null; inns wan nft list counter inet c "$2" | by; }
tcp4() { tcp 10.2.0.2:9100 tcp4; }
tcp6() { tcp '[2001:db8:2::2]:9100' tcp6; }
qpk() { tc -s class show dev "$1" | grep -A1 "class htb $2 " | sed -n 's/.* bytes \([0-9]*\) pkt.*/\1/p'; }
queued() { a=$(qpk "$1" "$2"); udp "$3"; b=$(qpk "$1" "$2"); echo $((b - a)); }
alt4() { udp; wanc alt; }
alt6() { udp "$V6"; wanc alt6; }
altback() { udp; lanc alt; }
altlarge() { fresh; inns lan $PROBE rtt 10.2.0.2:9000 -n $N -size 100 -mix 1200 -w 1s -lost 20 >/tmp/rtt.out; wanc alt; }
# during COUNTER ADDR LINE...: the packets a running connection has after a change
during() {
  c=$1 to=$2; shift 2
  ip netns exec lan $PROBE rtt "$to" -n 100000 -gap 2ms -w 50ms >/dev/null 2>&1 & # not inns: kill must reach the program
  bg=$!
  sleep 2; conf "$@" >/dev/null; sleep 2; fresh; sleep 2; wanc "$c"
  kill $bg; wait $bg 2>/dev/null
}
rule() { nft list ruleset | grep -F "comment \"$1\"" | pk; }
hits() { a=$(rule "$1"); udp; b=$(rule "$1"); echo $((b - a)); }
samples() { bgprouter api /api/sflow | tr -d ' \n' | sed 's/.*"flow_samples":\([0-9]*\).*/\1/'; }
sampled() { a=$(samples); udp; sleep 1; b=$(samples); echo $((b - a)); }
ctpackets() { udp; bgprouter api '/api/conntrack?dport=9000' | tr -d ' \n' | grep -o '"orig_packets":[0-9]*' | sed 's/.*://' | sort -n | tail -1; }
# the seconds an endpoint-independent mapping has left while its connection runs
mapping() {
  ip netns exec lan $PROBE rtt 10.2.0.2:9000 -n 100000 -gap 2ms -w 50ms >/dev/null 2>&1 &
  bg=$!
  sleep 12
  nft list map ip bgprouter_cgn eim_0 | grep -o 'expires [0-9a-z]*' | sed 's/expires //; s/m$/m0/; s/\([0-9]\)m\([0-9]*s*\)/\1 \2/; s/s.*//' | awk '{ if (NF > 1) print $1 * 60 + $2; else print $1 }' | sort -n | tail -1
  kill $bg; wait $bg 2>/dev/null
}
seen() { nft list counter inet seen orig | pk; }
mode() {
  if [ "$1" = nft ]; then conf firewall "no acceleration flowtable"; else conf firewall "acceleration flowtable"; fi
  sleep 1; bgprouter api -X POST '/api/conntrack/clear?all=1' >/dev/null
}
# same NAME LOW HIGH CMD...: CMD prints a number from LOW to HIGH in both modes. A probe that
# loses 20 answers in a row gives up, and the check fails: counts alone do not show that
diag= # commands whose output explains a wrong baseline
same() {
  name=$1 lo=$2 hi=$3; shift 3
  : >/tmp/rtt.out
  mode nft; v1=$("$@"); v1=${v1:-0}; lost=$(grep 'gave up\|no replies' /tmp/rtt.out)
  mode flowtable; s=$(seen); v2=$("$@"); v2=${v2:-0}; s=$(($(seen) - s))
  if [ -n "$lost" ]; then bad "$name: without the flowtable: $lost: the test is wrong"
  elif grep -q 'gave up\|no replies' /tmp/rtt.out; then bad "$name: with the flowtable: $(cat /tmp/rtt.out)"
  elif [ "$v1" -lt "$lo" ] || [ "$v1" -gt "$hi" ]; then bad "$name: without the flowtable $v1, not $lo-$hi: the test is wrong (with it $v2)"; [ -z "$diag" ] || sh -c "$diag" 2>&1 | head -60
  elif [ "$v2" -lt "$lo" ] || [ "$v2" -gt "$hi" ]; then bad "$name: LOST with the flowtable: $v1 -> $v2 ($s packets in the forward hook)"
  else ok "$name: $v1, with the flowtable $v2 ($s packets in the forward hook)"; fi
}
# offloaded NAME: connections take the flowtable; excluded IF REASON: they do not, and why
offloaded() { s=$(seen); udp "$2"; s=$(($(seen) - s)); if [ $s -lt 100 ] && grep -q "replies $N/$N" /tmp/rtt.out; then ok "$1 ($s of $N packets in the forward hook)"; else bad "$1 ($s of $N packets in the forward hook, $(cat /tmp/rtt.out))"; fi; }
excluded() { check "show firewall acceleration says why $1 is excluded: $2" sh -c "bgprouter cli -c 'show firewall acceleration interfaces' | grep '^$1 ' | grep -q '$2'"; }
# skipped REASON: connections between members that are left out are listed with the reason
skipped() { check "show firewall acceleration tells: $1" sh -c "bgprouter cli -c 'show firewall acceleration' | sed -n '/Not offloaded between/,\$p' | grep -q '$1'"; }

echo "== the flowtable works here =="
mode flowtable
check "it is loaded" sh -c 'nft list table inet bgprouter | grep -q "flowtable ft"'
offloaded "IPv4 is offloaded" 10.2.0.2:9000
offloaded "IPv6 is offloaded" "$V6"

echo "== service-policy output =="
conf "interface wan0" "service-policy output MARK"
same "set dscp, IPv4" $N $N marked4
same "set dscp, IPv6" $N $N marked6
excluded wan0 "service-policy output MARK"
conf "interface wan0" "no service-policy output MARK"
mode flowtable
offloaded "without the policy connections are offloaded again" 10.2.0.2:9000
v=$(during af4 10.2.0.2:9000 "interface wan0" "service-policy output MARK")
[ "${v:-0}" -gt 200 ] && ok "a policy attached now reaches a running connection ($v marked)" || bad "a policy attached now does not reach a running connection ($v marked)"
conf "interface wan0" "no service-policy output MARK" "service-policy output POLICE"
same "police 1 Mbit/s, IPv4 (bytes in 6 s)" 200000 1600000 tcp4
same "police 1 Mbit/s, IPv6 (bytes in 6 s)" 200000 1600000 tcp6
conf "interface wan0" "no service-policy output POLICE" "service-policy output SHAPED"
sleep 2
same "queue of a class, IPv6" $N $((N + 50)) queued wan0 4242:11 "$V6"
same "queue of a class, IPv4" $N $((N + 50)) queued wan0 4242:12 10.2.0.2:9000
conf "interface wan0" "no service-policy output SHAPED" "service-policy output SHAPE"
sleep 2
same "one queue for everything: the shaped rate, IPv4 (bytes in 6 s)" 1800000 3800000 tcp4
same "one queue for everything: the shaped rate, IPv6 (bytes in 6 s)" 1800000 3800000 tcp6
offloaded "one queue for everything: connections are still offloaded" 10.2.0.2:9000
conf "interface wan0" "no service-policy output SHAPE"

echo "== service-policy input =="
conf "interface lan0" "service-policy input MARK"
same "set dscp, IPv4" $N $N marked4
same "set dscp, IPv6" $N $N marked6
conf "interface lan0" "no service-policy input MARK" "service-policy input POLICE"
same "police 1 Mbit/s, IPv4 (bytes in 6 s)" 200000 1600000 tcp4
same "police 1 Mbit/s, IPv6 (bytes in 6 s)" 200000 1600000 tcp6
conf "interface lan0" "no service-policy input POLICE" "service-policy input SHAPED"
sleep 2
# which class a received packet gets is another matter (docs/qos.md, limits): here only
# whether the packets go through the port's queues
same "the queues for received traffic, IPv6" $N $((N + 50)) queued ifb-lan0 4242:10 "$V6"
same "the queues for received traffic, IPv4" $N $((N + 50)) queued ifb-lan0 4242:10 10.2.0.2:9000
echo "  ----  of $N IPv4 packets, $(queued ifb-lan0 4242:12 10.2.0.2:9000) were in the queue of their class"
conf "interface lan0" "no service-policy input SHAPED"

echo "== policy routing =="
conf "interface lan0" "ip policy route-map VIA-WAN1" "ipv6 policy route-map VIA6-WAN1"
sleep 3
same "next hop, IPv4" $N $N alt4
same "next hop, IPv6" $N $N alt6
ip -n wan route add 10.1.0.0/24 via 10.4.0.1 src 10.2.0.2 # the answers must come from the address asked
same "next hop, IPv4, the replies come back the same way" $N $N alt4
ip -n wan route del 10.1.0.0/24
conf "interface lan0" "no ipv6 policy route-map VIA6-WAN1" "no ip policy route-map VIA-WAN1"
mode flowtable
v=$(during alt 10.2.0.2:9000 "interface lan0" "ip policy route-map VIA-WAN1")
[ "${v:-0}" -gt 200 ] && ok "a policy added now moves a running connection ($v packets on the new way)" || bad "a policy added now does not move a running connection ($v)"
v=$(during alt 10.2.0.2:9000 "interface lan0" "no ip policy route-map VIA-WAN1")
[ "${v:-1}" = 0 ] && ok "a policy removed now lets a running connection go back" || bad "a policy removed now still holds a running connection ($v)"
conf "interface wan0" "ip policy route-map BACK-LAN1"
sleep 3
same "a policy for the replies" $N $N altback
skipped "ip policy route-map BACK-LAN1"
offloaded "IPv6 is still offloaded next to a policy for IPv4" "$V6"
conf "interface wan0" "no ip policy route-map BACK-LAN1" "interface lan0" "ip policy route-map LARGE-WAN1"
sleep 3
same "match length within one connection" $((N / 2)) $((N / 2)) altlarge
skipped "packet length"
conf "interface lan0" "no ip policy route-map LARGE-WAN1"

echo "== firewall =="
conf "interface lan0" "ip access-group CNT in"
mode flowtable
v=$(hits "ip CNT seq 10")
[ "$v" -ge 1 ] && [ "$v" -lt 100 ] && ok "counters of an access list count packets until the connection is offloaded, as documented ($v of $N)" || bad "counters of an access list: $v of $N"
conf "interface lan0" "no ip access-group CNT in" "ip access-group LIMITED in"
same "an access list that matches DSCP" $N $N hits "ip LIMITED seq 10"
conf "interface lan0" "no ip access-group LIMITED in" "zone-member security LAN" "interface wan0" "zone-member security WAN"
same "police in a zone policy, IPv4 (bytes in 6 s)" 100000 1600000 tcp4
same "police in a zone policy, IPv6 (bytes in 6 s)" 100000 1600000 tcp6
skipped "zone-pair LW"
conf "interface lan0" "no zone-member security LAN" "interface wan0" "no zone-member security WAN"
conf "interface lan0" "ip verify unicast source reachable-via rx allow-default"
# the way back to 10.9.0.2 moves to lan1 while its packets arrive on lan0
moves() {
  during spoof 192.0.2.66:9001 "no ip route 10.9.0.0 255.255.255.0 10.1.0.2" "ip route 10.9.0.0 255.255.255.0 10.3.0.2"
  conf "no ip route 10.9.0.0 255.255.255.0 10.3.0.2" "ip route 10.9.0.0 255.255.255.0 10.1.0.2" >&2
}
mode flowtable
udp 192.0.2.66:9001
check "10.9.0.2 passes the reverse path check before (control)" grep -q "replies $N/$N" /tmp/rtt.out
same "reverse path check after the route to a source has moved (packets that pass)" 0 0 moves
conf "interface lan0" "no ip verify unicast source reachable-via rx allow-default"

echo "== counting =="
conf "interface lan0" "ip nat inside" "interface wan0" "ip nat outside" "exit" "ip nat inside source list 1 interface wan0 overload"
same "translations a NAT statement counts" 1 1 hits "list 1 out"
conf "no ip nat inside source list 1 interface wan0 overload"
sysctl -qw net.netfilter.nf_conntrack_acct=1
diag='bgprouter api /api/conntrack; cat /proc/sys/net/netfilter/nf_conntrack_acct'
same "packets of a connection (flow export reads them)" $N $N ctpackets
diag=
conf "sflow data-source interface lan0"
same "sFlow samples, one in 10" $((N / 20)) $((N / 5)) sampled
conf "no sflow data-source interface lan0"

echo "== carrier-grade NAT =="
conf "ip nat inside source list 1 pool SUBS overload" "ip nat settings mode cgn" "ip nat settings pap" "no ip nat settings support mapping outside"
sleep 1
diag='nft list table ip bgprouter_cgn; bgprouter cli -c "show running-config" | grep "ip nat"; tail -5 /tmp/router.log; cat /tmp/conf.out'
same "an endpoint-independent mapping is kept alive by its connection (seconds left)" 296 300 mapping
skipped "endpoint-independent mapping"

echo "== end =="
grep -E 'ERROR|panic' /tmp/router.log | head
echo "=== FWACCEL HOOKS DONE passed=$pass failed=$fail ==="

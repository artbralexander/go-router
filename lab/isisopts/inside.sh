#!/bin/bash
# Runs in the container of lab/isisopts/verify.sh. Every node is a network namespace; go, gb
# and gc run bgprouter, fa runs FRR:
#
#        10.76.12.0/24, IPv4 only
#   gc --- go ------------------ gb        links: dual stack except go-gb
#           \                   /          loopbacks: 10.76.255.N/32, 2001:db8:76:N::1/128
#            `------ fa -------'           (go 1, gb 2, fa 3, gc 4)
. /lib.sh
cat >/tmp/f.sh <<'X'
h() { local n=$1; shift; ip netns exec "$n" "$@"; }
c() { BGPROUTER_API=/run/$1/api.sock bgprouter cli -c "$2"; }
conf() { local r=$1; shift; { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | BGPROUTER_API=/run/$r/api.sock bgprouter cli; }
v() { vtysh --vty_socket /run/fa -c "$1"; }
fc() { local a=(-c "configure terminal") l; for l in "$@"; do a+=(-c "$l"); done; vtysh --vty_socket /run/fa "${a[@]}"; }
r4() { h "$1" ip route show "$2" proto isis | tr '\n' ' '; }
r6() { h "$1" ip -6 route show "$2" proto isis | tr '\n' ' '; }
via() { r$1 "$2" "$3" | grep -q "dev $4 "; }        # FAMILY NODE PREFIX DEVICE
no() { [ -z "$(r$1 "$2" "$3")" ]; }
adjs() { [ "$(c "$1" 'show isis neighbors' | grep -c ' UP ')" = "$2" ]; }
db() { v "show isis database detail $1"; }           # FRR's copy of an LSP
log() { grep -c "$2" "/tmp/$1.log"; }
X
. /tmp/f.sh; export BASH_ENV=/tmp/f.sh
is() { bash -c "$1"; }

for n in go gb fa gc; do
  ip netns add $n; mkdir -p /run/$n
  h $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  h $n ip link set lo up
done
link() { ip link add "$2" netns "$1" type veth peer name "$4" netns "$3"; h "$1" ip link set "$2" up; h "$3" ip link set "$4" up; }
link go eth0 gb eth0; link go eth1 fa eth0; link gb eth1 fa eth1; link go eth2 gc eth0
h go sysctl -qw net.ipv6.conf.eth0.disable_ipv6=1; h gb sysctl -qw net.ipv6.conf.eth0.disable_ipv6=1

router() { # NAME ID; interfaces and extra router isis lines on stdin
  local n=$1 id=$2
  { echo "hostname $n"; echo "router-id 10.76.255.$id"; echo "api socket /run/$n/api.sock"
    echo "interface Loopback0"; echo " ip address 10.76.255.$id 255.255.255.255"; echo " ipv6 address 2001:db8:76:$id::1/128"; echo " ip router isis"
    cat; } >/tmp/$n.cfg
  start $n
}
start() {
  h $1 bgprouter -config /tmp/$1.cfg >>/tmp/$1.log 2>&1 &
  for i in $(seq 1 60); do c $1 "show version" >/dev/null 2>&1 && return 0; sleep 0.5; done; return 1
}
iface() { # NAME IPV4 [IPV6]
  echo "interface $1"; echo " ip address $2 255.255.255.0"; [ -n "$3" ] && echo " ipv6 address $3"
  echo " ip router isis"; echo " isis network point-to-point"; echo " isis hello-interval 1"; echo " isis hello-multiplier 4"
}
mt=" address-family ipv6
  multi-topology"
router go 1 <<X
$(iface eth0 10.76.12.1)
$(iface eth1 10.76.13.1 2001:db8:76:13::1/64)
$(iface eth2 10.76.14.1 2001:db8:76:14::1/64)
router isis
 net 49.0001.0000.0000.0001.00
 hostname go
 purge-originator
 nsf ietf
 nsf t3 manual 60
$mt
X
router gb 2 <<X
$(iface eth0 10.76.12.2)
$(iface eth1 10.76.23.2 2001:db8:76:23::2/64)
router isis
 net 49.0001.0000.0000.0002.00
 hostname gb
$mt
X
router gc 4 <<X
$(iface eth0 10.76.14.4 2001:db8:76:14::4/64)
router isis
 net 49.0001.0000.0000.0004.00
 hostname gc
$mt
X
h fa ip addr add 10.76.13.3/24 dev eth0; h fa ip addr add 2001:db8:76:13::3/64 dev eth0 nodad
h fa ip addr add 10.76.23.3/24 dev eth1; h fa ip addr add 2001:db8:76:23::3/64 dev eth1 nodad
h fa ip addr add 10.76.255.3/32 dev lo; h fa ip addr add 2001:db8:76:3::1/128 dev lo
frrif() { printf 'interface %s\n ip router isis X\n ipv6 router isis X\n' $1; [ $1 = lo ] || printf ' isis network point-to-point\n isis hello-interval 1\n isis hello-multiplier 4\n'; }
cat >/run/fa/frr.conf <<X
hostname fa
log file /tmp/fa.log
$(frrif lo)
$(frrif eth0)
$(frrif eth1)
router isis X
 net 49.0001.0000.0000.0003.00
 is-type level-2-only
 topology ipv6-unicast
 purge-originator
 lsp-gen-interval 1
X
chown -R frr:frr /run/fa
for d in zebra isisd; do h fa /usr/lib/frr/$d -d -i /run/fa/$d.pid --vty_socket /run/fa -z /run/fa/zserv.api -f /run/fa/frr.conf 2>/dev/null; done

section "multi-topology"
wait_for 60 "go: three neighbors up" adjs go 3
wait_for 30 "gb: two neighbors up" adjs gb 2
wait_for 30 "IPv4 between go and gb: the direct link" is "via 4 go 10.76.255.2 eth0 && via 4 gb 10.76.255.1 eth0"
wait_for 30 "IPv6 between go and gb: over FRR, which has IPv6 on both links" is "via 6 go 2001:db8:76:2::1 eth1 && via 6 gb 2001:db8:76:1::1 eth1"
wait_for 30 "FRR has the IPv6 prefixes of both (its own MT tree)" is "via 6 fa 2001:db8:76:1::1 eth0 && via 6 fa 2001:db8:76:2::1 eth1 && via 6 fa 2001:db8:76:4::1 eth0"
wait_for 15 "traffic: gc to gb, IPv4 and IPv6" is "h gc ping -c1 -W1 -I 10.76.255.4 10.76.255.2 && h gc ping -c1 -W1 -I 2001:db8:76:4::1 2001:db8:76:2::1"
check "FRR decodes go's topologies, MT links and MT prefixes" is 'd=$(db go.00-00); echo "$d" | grep -q "MT Router Info: ipv6-unicast" && echo "$d" | grep -q "MT Reachability: 0000.0000.0003.00 (Metric: 10) ipv6-unicast" && echo "$d" | grep -q "MT IPv6 Reachability: 2001:db8:76:1::1/128 (Metric: 0) ipv6-unicast"'
check "go announces no IPv6 link to gb" is '! db go.00-00 | grep "MT Reachability" | grep -q 0000.0000.0002'
check "go shows both trees" is 'c go "show isis topology" | grep -q "IPv6 (multi-topology)"'
check "go shows the topologies of its neighbors" is 'c go "show isis neighbors detail" | grep -c "Topologies: ipv4-unicast, ipv6-unicast" | grep -qx 2'
conf go "interface eth1" "isis ipv6 metric 77" >/dev/null
wait_for 20 "isis ipv6 metric: FRR has it, and the IPv4 metric stays" is 'd=$(db go.00-00); echo "$d" | grep -q "MT Reachability: 0000.0000.0003.00 (Metric: 77)" && echo "$d" | grep -q "Extended Reachability: 0000.0000.0003.00 (Metric: 10)"'
conf go "interface eth1" "no isis ipv6 metric 77" >/dev/null

section "one topology, and transition"
for r in go gb gc; do conf $r "router isis" "address-family ipv6" "multi-topology transition" >/dev/null; done
wait_for 30 "transition: FRR (MT) still has the prefixes" is "via 6 fa 2001:db8:76:1::1 eth0 && via 6 fa 2001:db8:76:4::1 eth0"
wait_for 30 "transition: gc reads FRR's MT prefixes in the one tree" via 6 gc 2001:db8:76:3::1 eth0
wait_for 30 "transition: IPv6 to gb is lost at the link without it" no 6 go 2001:db8:76:2::1
check "transition: both forms are announced" is 'd=$(db go.00-00); echo "$d" | grep -q " IPv6 Reachability: 2001:db8:76:1::1/128" && echo "$d" | grep -q "MT IPv6 Reachability: 2001:db8:76:1::1/128"'
for r in go gb gc; do conf $r "router isis" "address-family ipv6" "multi-topology" >/dev/null; done
wait_for 30 "back to multi-topology" is "via 6 go 2001:db8:76:2::1 eth1 && via 6 gb 2001:db8:76:4::1 eth1"
check "no adjacency was reset by the changes" is '! c go "show isis neighbors detail" | grep -qE "uptime ([0-9]|1[0-9])s"'

section "summaries, distance"
conf gc "interface Loopback0" "ip address 10.77.1.1 255.255.255.255 secondary" "ip address 10.77.2.1 255.255.255.255 secondary" >/dev/null
wait_for 20 "FRR has two host routes" is "via 4 fa 10.77.1.1 eth0 && via 4 fa 10.77.2.1 eth0"
conf gc "router isis" "summary-address 10.77.0.0 255.255.0.0" "address-family ipv6" "summary-prefix 2001:db8:76:4::/64" >/dev/null
wait_for 20 "FRR has the summaries instead" is "via 4 fa 10.77.0.0/16 eth0 && no 4 fa 10.77.1.1 && no 4 fa 10.77.2.1 && via 6 fa 2001:db8:76:4::/64 eth0 && no 6 fa 2001:db8:76:4::1"
check "gc has the discard routes" is 'h gc ip route show type blackhole | grep -q 10.77.0.0/16 && h gc ip -6 route show type blackhole | grep -q 2001:db8:76:4::/64'
check "a hole in the summary answers unreachable or nothing, and does not loop" is '! h go ping -c1 -W1 10.77.3.1'
conf gc "router isis" "no summary-address 10.77.0.0 255.255.0.0" "address-family ipv6" "no summary-prefix 2001:db8:76:4::/64" >/dev/null
wait_for 20 "without the summaries: the host routes again" is "via 4 fa 10.77.1.1 eth0 && no 4 fa 10.77.0.0/16 && via 6 fa 2001:db8:76:4::1 eth0"
conf gc "router isis" "distance 130" >/dev/null
wait_for 10 "distance" is 'c gc "show ip route 10.76.255.3" | grep -q "distance 130"'

section "LDP-IGP synchronization"
conf go "router isis" "mpls ldp sync" "interface eth1" "mpls ip" >/dev/null
wait_for 60 "no LDP neighbor on the link: FRR sees metric 16777214, and the IPv6 metric stays" is 'd=$(db go.00-00); echo "$d" | grep -q "Extended Reachability: 0000.0000.0003.00 (Metric: 16777214)" && echo "$d" | grep -q "MT Reachability: 0000.0000.0003.00 (Metric: 10)"'
check "show isis interface detail says why" is 'c go "show isis interface detail" | grep -q "LDP-IGP sync not achieved: maximum metric"'
conf go "interface eth1" "no mpls ldp igp sync" >/dev/null
wait_for 20 "switched off on the interface: metric 10" is 'db go.00-00 | grep -q "Extended Reachability: 0000.0000.0003.00 (Metric: 10)"'
conf go "interface eth1" "no mpls ip" "mpls ldp igp sync" "router isis" "no mpls ldp sync" >/dev/null

section "SPF back-off"
runs() { c go "show isis summary" | sed -n 's/.*Level-2:.* \([0-9]*\) SPF runs.*/\1/p'; }
conf go "router isis" "spf-delay-ietf init-delay 50 short-delay 200 long-delay 3000 holddown 6000 time-to-learn 500" >/dev/null
check "show isis summary has the timers" is 'c go "show isis summary" | grep -q "RFC 8405"'
sleep 7; before=$(runs)
for i in $(seq 1 40); do h fa ip addr add 10.78.$i.1/32 dev lo; sleep 0.2; done
wait_for 15 "the last of 40 changes arrived" via 4 go 10.78.40.1 eth1
after=$(runs)
check "a few SPF runs for 40 changes ($before -> $after)" [ $((after - before)) -lt 10 ]
conf go "router isis" "no spf-delay-ietf init-delay 50 short-delay 200 long-delay 3000 holddown 6000 time-to-learn 500" "spf-interval 5 50 200" >/dev/null
sleep 11
h fa ip addr add 10.79.1.1/32 dev lo
wait_for 5 "spf-interval with waits: a single change is there at once" via 4 go 10.79.1.1 eth1
conf go "router isis" "no spf-interval 5 50 200" >/dev/null

section "purge originator"
h fa ip link set eth1 down # nothing but a way to have FRR and go agree on a topology change
h fa ip link set eth1 up; h fa ip addr replace 2001:db8:76:23::3/64 dev eth1 nodad
wait_for 40 "gb and FRR adjacent again" adjs gb 2
conf go "router isis" "lsp-mtu 180" >/dev/null
wait_for 20 "a small lsp-mtu gives go fragments" is 'v "show isis database" | grep -q "go.00-01"'
conf go "router isis" "no lsp-mtu 180" >/dev/null
wait_for 20 "FRR has go's purge of the fragment, with its originator" is 'db go.00-01 | grep -qi "Purge Originator Identification"'
check "gc shows it too" is 'c gc "show isis database detail" | grep -q "Purge Originator: go"'

section "MTU changes"
# hellos are padded to the MTU: with an old one they are too long for the link
lost() { grep -h "msg=adjacency" /tmp/go.log /tmp/gc.log | grep -c "to=Down"; }
l0=$(lost)
conf go "interface eth2" "mtu 1400" >/dev/null; conf gc "interface eth0" "mtu 1400" >/dev/null
wait_for 10 "mtu 1400 on both ends: go and gc use it" is '[ $(log go "MTU changed.*to=1400") = 1 ] && [ $(log gc "MTU changed.*to=1400") = 1 ]'
sleep 6 # past the 4 s hold time
check "the adjacency stayed" [ "$(lost)" = "$l0" ]
check "and packets of that size pass" is "h gc ping -c1 -W1 -s 1372 -M do 10.76.14.1"
conf go "interface eth2" "no mtu" >/dev/null; conf gc "interface eth0" "no mtu" >/dev/null
wait_for 10 "no mtu: back to 1500" is '[ $(log go "MTU changed.*to=1500") = 1 ] && [ $(log gc "MTU changed.*to=1500") = 1 ]'
sleep 6
check "the adjacency stayed" [ "$(lost)" = "$l0" ]
h go ip link set eth1 mtu 1400; h fa ip link set eth0 mtu 1400 # by somebody else, and FRR at the other end
wait_for 10 "changed with ip link: go uses it" is '[ $(log go "MTU changed.*if=eth1.*to=1400") = 1 ]'
sleep 6
wait_for 10 "go and FRR are adjacent" is "adjs go 3 && v 'show isis neighbor' | grep go | grep -q Up"
h go ip link set eth1 mtu 1500
sleep 6 # FRR's end is not changed yet
h fa ip link set eth0 mtu 1500
wait_for 10 "raised one after the other: go and FRR are adjacent" is "adjs go 3 && v 'show isis neighbor' | grep go | grep -q Up"
h go ip link set eth2 mtu 1300
wait_for 15 "changed at one end only: long hellos are lost, and the adjacency ends" adjs go 2
h gc ip link set eth0 mtu 1300
wait_for 6 "the other end follows: adjacent again" is "adjs go 3 && adjs gc 1"
h go ip link set eth2 mtu 1500; h gc ip link set eth0 mtu 1500
wait_for 10 "and with the old MTU" is '[ $(log go "MTU changed.*if=eth2.*to=1500") = 2 ] && adjs go 3 && adjs gc 1'

section "clear isis"
c go "clear isis neighbors fa" >/dev/null
wait_for 20 "clear isis neighbors NAME: the adjacency forms again" is 'c go "show isis neighbors detail" | grep -A1 " fa, " | grep -qE "uptime [0-9]s" && adjs go 3'
check "the other adjacencies stayed" is 'c go "show isis neighbors detail" | grep -A1 -E " g[bc], " | grep -oE "uptime .*" | grep -qE "m[0-9]+s"'
check "an unknown neighbor is refused" is 'c go "clear isis neighbors nobody" 2>&1 | grep -qi "no IS-IS neighbor"'
c go "clear isis *" >/dev/null
wait_for 30 "clear isis *: everything back" is "adjs go 3 && via 4 fa 10.76.255.1 eth0 && via 4 go 10.76.255.2 eth0 && via 6 go 2001:db8:76:2::1 eth1"

section "planned restart of go (gb and gc help)"
conf go "interface eth1" "isis metric 100" >/dev/null # all IPv4 between gb and gc over go only
wait_for 20 "gc and gb reach each other" is "h gc ping -c1 -W1 -I 10.76.255.4 10.76.255.2"
BGPROUTER_API=/run/go/api.sock bgprouter cli -c "write memory" >/dev/null
h go ip route replace 10.124.0.0/24 via 10.76.12.2 proto isis; h go ip -6 route replace 2001:db8:124::/64 via 2001:db8:76:14::4 proto isis
upsec() { c "$1" "show isis neighbors detail" | grep -A1 " go, " | grep -oE "uptime .*"; }
h gc ping -i 0.05 -c 400 -W 1 -I 10.76.255.4 10.76.255.2 >/tmp/p4 2>&1 & p4=$!
sleep 1
old=$(pgrep -f 'bgprouter -config /tmp/go.cfg')
kill -TERM $old
wait_for 10 "the daemon stopped" is "! kill -0 $old"
check "it told its neighbors" is '[ $(log go "graceful restart: neighbors told") = 1 ]'
sleep 6 # past the 4 s hold time
check "while down: the kernel keeps the IS-IS routes, IPv4 and IPv6" is 'via 4 go 10.76.255.2 eth0 && via 6 go 2001:db8:76:4::1 eth2'
check "while down: gb, gc and FRR keep the adjacency" is "adjs gb 2 && adjs gc 1 && v 'show isis neighbor' | grep go | grep -q Up"
check "gb and gc show that they help" is 'c gb "show isis neighbors detail" | grep -q "helping this neighbor" && c gc "show isis summary" | grep -q "Helping 1"'
check "the router starts again" start go
wait_for 40 "the restart is over: databases synchronized" is 'c go "show isis summary" | grep -q "Last graceful restart: databases synchronized"'
wait $p4
l4=$(grep -o '[0-9.]*% packet loss' /tmp/p4 | cut -d% -f1)
check "no ping lost between gc and gb over go ($l4%)" [ "$l4" = 0 ]
check "gb and gc never lost the adjacency" is '! grep -h "adjacency" /tmp/gb.log /tmp/gc.log | tail -n +1 | grep -A999 "announces a restart" | grep -q "to=Down"; [ "$(log gb "hold time expired.*nbr=go")" = 0 ] && [ "$(log gc "hold time expired")" = 0 ]'
wait_for 15 "the stale routes were swept" is '[ -z "$(h go ip route show 10.124.0.0/24)$(h go ip -6 route show 2001:db8:124::/64)" ]'
wait_for 30 "FRR, which cannot help a restart, is adjacent again" is "adjs go 3 && via 4 fa 10.76.255.4 eth0"
check "nobody helps any more" is '! c gb "show isis summary" | grep -q Helping && ! c gc "show isis summary" | grep -q Helping'

section "full stop"
: >/run/go/api.sock.full-stop
kill -TERM $(pgrep -f 'bgprouter -config /tmp/go.cfg')
wait_for 10 "no IS-IS route is left in the kernel" is '[ -z "$(h go ip route show proto isis)$(h go ip -6 route show proto isis)" ]'
check "the neighbors were not told" is '[ $(log go "graceful restart: neighbors told") = 1 ]'

section "end"
[ -n "$HOLD" ] && { echo "HOLD: docker exec -it qa-isisopts bash"; sleep infinity; }
check "no ERROR logged" is '! grep -h "level=ERROR" /tmp/g?.log'
[ ${#failed[@]} -gt 0 ] && { for r in go gb gc; do echo "-- $r"; grep -vE "level=DEBUG" /tmp/$r.log | tail -40; done; c go "show isis database detail" 2>/dev/null | head -80; }
pkill -x bgprouter; pkill isisd; pkill zebra
summary

#!/bin/sh
# QoS for what is inside WireGuard tunnels (docs/qos.md), with two routers, a plain tunnel and
# the WireGuard mesh over one shaped uplink:
#
#   lan (10.44.1.10) -- A == wan, 8 Mbit/s == B (198.51.100.1 behind wg0)
#   red (10.55.1.10) -- A, VRF red ==== the mesh ==== B (10.55.2.1 in VRF red), which is the anchor
#
#   docker run --rm --network none --privileged -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/qos-tunnel.sh
set -u
pass=0 fail=0
command -v bgprouter >/dev/null && command -v tc >/dev/null || { echo "run it in the router's container" >&2; exit 2; }
check() { # name cmd...
	name=$1; shift
	if "$@" >/tmp/check.out 2>&1; then pass=$((pass + 1)); echo "  PASS $name"; else fail=$((fail + 1)); echo "  FAIL $name"; head -n 5 /tmp/check.out; fi
}
wait_for() { # seconds name cmd...
	t=$1 name=$2; shift 2
	i=0
	while [ $i -lt "$t" ]; do
		if "$@" >/dev/null 2>&1; then pass=$((pass + 1)); echo "  PASS $name"; return; fi
		sleep 1; i=$((i + 1))
	done
	fail=$((fail + 1)); echo "  FAIL $name"
}
between() { [ "$1" -ge "$2" ] && [ "$1" -le "$3" ]; }
sysctl -qw net.ipv4.ip_forward=1 net.ipv4.udp_l3mdev_accept=1 net.ipv4.tcp_l3mdev_accept=1 net.ipv6.conf.all.disable_ipv6=0
B="ip netns exec peer"
L="ip netns exec lan"
R="ip netns exec red"

ip netns add peer; ip netns add lan; ip netns add red
$B sysctl -qw net.ipv4.ip_forward=1 net.ipv4.udp_l3mdev_accept=1 net.ipv4.tcp_l3mdev_accept=1
ip link add wan type veth peer name under netns peer
ip link add lan0 type veth peer name host netns lan
ip link add red0 type veth peer name host netns red
for d in wan lan0 red0; do ip link set $d up; done
for n in peer lan red; do ip -n $n link set lo up; done
ip -n peer link add far type dummy
ip -n peer link set under up; ip -n peer link set far up
ip -n lan addr add 10.44.1.10/24 dev host; ip -n lan link set host up; ip -n lan route add default via 10.44.1.1
ip -n red addr add 10.55.1.10/24 dev host; ip -n red link set host up; ip -n red route add default via 10.55.1.1
# packets as a network card sends them, not segments of 64 KB
ip -n lan link set host gso_max_segs 1
ip -n red link set host gso_max_segs 1

mkdir -p /tmp/a /tmp/b
echo 'router-id 192.0.2.1' >/tmp/a/router.conf
printf 'router-id 192.0.2.2\napi socket /run/bgprouter-b/api.sock\n' >/tmp/b/router.conf
a() { bgprouter cli "$@"; }
b() { $B bgprouter cli -a /run/bgprouter-b/api.sock "$@"; }
start_a() { bgprouter -config /tmp/a/router.conf >>/tmp/a/log 2>&1 & pid_a=$!; }
start_a
$B bgprouter -config /tmp/b/router.conf >/tmp/b/log 2>&1 &
i=0
until { a -c "show version" && b -c "show version"; } >/dev/null 2>&1 || [ $i -gt 30 ]; do sleep 1; i=$((i + 1)); done
key() { sed -n 's/.*Public key: //p'; }
pub_a=$(a -c "crypto key generate wireguard TUN" | key)
pub_b=$(b -c "crypto key generate wireguard TUN" | key)
a -c "crypto key generate wireguard MESH" >/dev/null
mesh_b=$(b -c "crypto key generate wireguard MESH" | key)
secret=$(head -c 32 /dev/urandom | base64)
for d in a b; do echo "$secret" | bgprouter mesh key import -dir /tmp/$d/keys ed25519 SECRET >/dev/null || exit 2; done
[ -n "$pub_a" ] && [ -n "$pub_b" ] && [ -n "$mesh_b" ] || { echo "no keys"; exit 2; }

conf() { # router: configuration lines from stdin
	{ echo "configure terminal"; cat; echo end; } | "$1" 2>&1 | grep '^%'
	true
}
conf b <<EOF
vrf definition red
rd 10.255.0.2:100
route-target both 65000:100
wireguard-overlay
listen-port 51901
tunnel-address 100.64.1.2/24
exit
exit
interface under
ip address 192.0.2.2 255.255.255.0
interface far
vrf forwarding red
ip address 10.55.2.1 255.255.255.0
interface Loopback0
ip address 198.51.100.1 255.255.255.255
interface wg0
ip address 10.9.0.2 255.255.255.0
wireguard private-key TUN
wireguard listen-port 51910
wireguard peer a
public-key $pub_a
allowed-ips 10.9.0.1/32
allowed-ips 10.44.1.0/24
exit
exit
ip route 10.44.1.0 255.255.255.0 10.9.0.1
wireguard mesh
local-identity key MESH
shared-secret key SECRET
site-id 10.255.0.2
role anchor
endpoint advertise ipv4 static 192.0.2.2
exit
router bgp 4200000002
address-family ipv4 vrf red
network 10.55.2.0/24
EOF
conf a <<EOF
vrf definition red
rd 10.255.0.1:100
route-target both 65000:100
wireguard-overlay
listen-port 51901
tunnel-address 100.64.1.1/24
exit
exit
ip access-list extended MEDIA
permit tcp any any eq 5001
exit
class-map match-any VOICE
match dscp ef
class-map match-any MEDIA
match access-group name MEDIA
policy-map LINE
class VOICE
priority 1000
class MEDIA
bandwidth 500
excess-priority 1
fair-queue
class class-default
bandwidth 500
excess-priority 7
queue-limit 500 packets
policy-map WAN
class class-default
shape average 8000000 account user-defined 4
service-policy LINE
exit
exit
interface wan
ip address 192.0.2.1 255.255.255.0
service-policy output WAN
interface lan0
ip address 10.44.1.1 255.255.255.0
interface red0
vrf forwarding red
ip address 10.55.1.1 255.255.255.0
interface wg0
ip address 10.9.0.1 255.255.255.0
wireguard private-key TUN
wireguard listen-port 51910
qos pre-classify
wireguard peer b
public-key $pub_b
allowed-ips 10.9.0.2/32
allowed-ips 198.51.100.1/32
endpoint 192.0.2.2 port 51910
persistent-keepalive 5
exit
exit
ip route 198.51.100.1 255.255.255.255 10.9.0.2
wireguard mesh
local-identity key MESH
shared-secret key SECRET
site-id 10.255.0.1
source-interface wan
endpoint advertise ipv4 static 192.0.2.1
qos pre-classify
anchor 192.0.2.2 port 51820 key $mesh_b
exit
router bgp 4200000001
address-family ipv4 vrf red
network 10.55.1.0/24
EOF
# everything B hears from A: how much, and whether an outer packet shows a DSCP
$B nft -f - <<'EOF'
table inet tally {
	chain in {
		type filter hook input priority 0; policy accept;
		ip saddr 192.0.2.1 udp dport { 51820, 51901, 51910 } @th,64,8 4 ip dscp != cs0 counter comment "dscp"
		ip saddr 192.0.2.1 udp dport { 51820, 51901, 51910 } @th,64,8 != 4 ip dscp != cs0 ip dscp != af41 counter comment "other"
		ip saddr 192.0.2.1 udp dport { 51820, 51901, 51910 } counter comment "tunnels"
		tcp dport 5001 counter comment "rx5001"
		tcp dport 5002 counter comment "rx5002"
	}
}
EOF
tally() { $B nft list chain inet tally in | sed -n "s/.*counter packets \([0-9]*\) bytes \([0-9]*\) comment \"$1\".*/\\$2/p"; } # NAME 1 (packets) or 2 (bytes)
rx() { tally "$1" 2; }
# sent CLASS: the packets that the queue of a class has sent
sent() { a -c "show policy-map interface wan" | sed -n "/Class-map: $1 /,/pkts output/s|.*(pkts output/bytes output) \([0-9]*\)/.*|\1|p" | head -n 1; }
classified() { a -c "show policy-map interface wan" | sed -n "/Class-map: $1 /,/ packets/s/^ *\([0-9]*\) packets.*/\1/p" | head -n 1; }
# avg CMD: the average RTT in ms of pings
avg() { "$@" -c 15 -i 0.2 -W 5 | sed -n 's|.*= [0-9.]*/\([0-9]*\)[.0-9]*/.*|\1|p'; }

echo "== setup"
wait_for 20 "the plain tunnel is up" $L ping -c1 -W1 198.51.100.1
wait_for 60 "the mesh is up" $R ping -c1 -W1 10.55.2.1
wait_for 20 "the uplink has its queues" sh -c 'tc qdisc show dev wan | grep -q "qdisc htb 4242: root"'
a -c "show policy-map interface wan" | sed 's/^/     /' | head -n 12
for t in wg0 wg-ctl wg-red; do
	check "show names $t" sh -c "bgprouter cli -c 'show policy-map interface wan' | grep 'Classified before encryption: ' | grep -qw -- $t"
done
check "the shaper counts 4 more bytes per packet" sh -c 'tc -d class show dev wan | grep "class htb 4242:1 root" | grep -q "overhead 4"'
if [ $fail -gt 0 ]; then a -c "show wireguard mesh"; tail -n 8 /tmp/a/log /tmp/b/log; tc -s -d class show dev wan; ip -n peer -br a
	a -c "show wireguard"; b -c "show wireguard"; ip route; ip -n peer route; ip route get 198.51.100.1 from 10.44.1.10 iif lan0
	ping -c 2 -W 1 10.9.0.2; ping -c 1 -W 1 -I 10.44.1.1 198.51.100.1; $L ping -c 2 -W 1 10.44.1.1; tc -s filter show dev wg0 egress; nft list table inet bgprouter_qos
	echo "the setup is not complete: nothing else is tested"; echo "passed: $pass  failed: $fail"; exit 1; fi

echo "== which queue"
goes() { # name class cmd...: 50 packets go through the queue of a class
	n=$1 cl=$2; shift 2
	x=$(sent "$cl"); "$@" >/dev/null; y=$(sent "$cl")
	echo "     $n: $((y - x)) packets in $cl"
	check "$n" between $((y - x)) 48 80
}
goes "a call in the plain tunnel" VOICE $L ping -c 50 -i 0.02 -Q 0xb8 198.51.100.1
goes "a call in the mesh" VOICE $R ping -c 50 -i 0.02 -Q 0xb8 10.55.2.1
goes "a call of the router itself, in the mesh" VOICE ip vrf exec red ping -c 50 -i 0.02 -Q 0xb8 10.55.2.1
goes "a call outside of tunnels" VOICE ping -c 50 -i 0.02 -Q 0xb8 192.0.2.2
goes "best effort in the plain tunnel" class-default $L ping -c 50 -i 0.02 198.51.100.1
goes "best effort in the mesh" class-default $R ping -c 50 -i 0.02 10.55.2.1

echo "== a call while its own tunnel is full"
listen() { while sleep 0.2; do $B $2 nc -l -p "$1"; done >/dev/null 2>&1 & }
listen 5001 "ip vrf exec red"; listen 5002 "ip vrf exec red"; listen 5012 ""
sleep 1
$R timeout 14 nc 10.55.2.1 5002 </dev/zero 2>/dev/null &
bulk=$!
sleep 4
ef=$(avg $R ping -Q 0xb8 10.55.2.1)
be=$(avg $R ping 10.55.2.1)
echo "     mesh, RTT under load: EF ${ef:-?} ms, best effort ${be:-?} ms"
check "in the mesh the call does not wait (< 40 ms)" between "${ef:-9999}" 0 39
check "best effort waits behind the transfer (> 10 ms)" between "${be:-0}" 11 100000
wait $bulk
$L timeout 10 nc 198.51.100.1 5012 </dev/zero 2>/dev/null &
bulk=$!
sleep 4
ef=$(avg $L ping -Q 0xb8 198.51.100.1)
echo "     plain tunnel, RTT under load: EF ${ef:-?} ms"
check "nor in the plain tunnel (< 40 ms)" between "${ef:-9999}" 0 39
wait $bulk

echo "== who gets spare bandwidth, inside one tunnel"
sleep 3
$R timeout 20 nc 10.55.2.1 5001 </dev/zero 2>/dev/null &
m=$!
$R timeout 20 nc 10.55.2.1 5002 </dev/zero 2>/dev/null &
d=$!
sleep 5
m1=$(rx rx5001) d1=$(rx rx5002) t1=$(rx tunnels)
sleep 8
# bytes in 8 s are bits in 1 s
media=$(($(rx rx5001) - m1)) other=$(($(rx rx5002) - d1)) all=$(($(rx tunnels) - t1))
echo "     MEDIA $media bit/s, class-default $other bit/s, encrypted $all bit/s"
check "MEDIA gets nearly all that is spare (> 5.5 Mbit/s)" between $media 5500000 8000000
check "class-default keeps its guarantee and little more (0.3-1.2 Mbit/s)" between $other 300000 1200000
check "together no more than the line (7-8 Mbit/s)" between $all 7000000 8000000
a -c "show policy-map interface wan" >/tmp/rates
check "show has the current rate, delay and marks" grep -Eq 'current rate/queue delay/ECN marks\) [1-9][0-9.]* [kM]bit/s/' /tmp/rates

echo "== a change while traffic runs"
before=$(classified MEDIA)
printf 'policy-map WAN\nclass class-default\nshape average 6000000 account user-defined 4\n' | conf a
wait_for 10 "the rate is new" sh -c 'tc class show dev wan | grep "class htb 4242:1 root" | grep -q "rate 6Mbit"'
check "the queues were changed in place, not built again" grep -q 'qos: queues changed in place.*interface=wan' /tmp/a/log
after=$(classified MEDIA)
echo "     MEDIA: $before packets before, $after after"
check "the counters go on" [ "${after:-0}" -gt "${before:-0}" ]
wait $m $d
# WireGuard itself gives its handshakes AF41, whatever is in the tunnel
check "no encrypted packet has a DSCP" [ "$(tally dscp 1)" = 0 ]
check "and handshakes have only WireGuard's own" [ "$(tally other 1)" = 0 ]

echo "== a restart, and taking it back"
a -c "write memory" >/dev/null
kill -TERM $pid_a; wait $pid_a 2>/dev/null
check "a stopped router leaves no classifier" sh -c '! tc filter show dev wan egress | grep -q qos_pre'
start_a
wait_for 90 "the mesh is back after a restart" $R ping -c1 -W1 10.55.2.1
goes "a call in the mesh, after the restart" VOICE $R ping -c 50 -i 0.02 -Q 0xb8 10.55.2.1
printf 'wireguard mesh\nno qos pre-classify\ninterface wg0\nno qos pre-classify\n' | conf a
wait_for 10 "without the command there are no classifiers" sh -c '! tc filter show dev wan egress | grep -q qos_pre'
x=$(sent VOICE); $R ping -c 50 -i 0.02 -Q 0xb8 10.55.2.1 >/dev/null; y=$(sent VOICE)
check "and a call in the mesh is best effort again" [ "$x" = "$y" ]

[ $fail -gt 0 ] && { echo "---- log of A"; grep -E 'WARN|ERROR' /tmp/a/log | tail -n 15; tc -s class show dev wan; nft list table inet bgprouter_qos; }
echo "passed: $pass  failed: $fail"
[ $fail -eq 0 ]

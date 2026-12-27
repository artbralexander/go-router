#!/bin/sh
# Ring protection beside the router's own spanning tree. The kernel leaves the port states
# to user space only outside of containers and network namespaces, so this runs in the VM:
#   SCRIPT=ethernetoam/erps-stp.sh bash lab/qos-vm.sh
#
#	[r1] e1 -- p0 [r2] p1 -- p0 [r3] p1 -- e2 [r1]     the ring, VLAN 10 and 99
#	[r1] t1, t2 == a bridge without spanning tree       a loop that spanning tree must cut
#
# r1 is the VM itself and runs Rapid PVST+, then MSTP; r2 and r3 are namespaces.
pass=0 failed=0
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/tmp/check.out 2>&1; then ok "$name"; else bad "$name"; sed 's/^/       /' /tmp/check.out | tail -30; fi; }
wait_for() {
	secs=$1 name=$2; shift 2
	while [ "$secs" -gt 0 ]; do "$@" >/tmp/check.out 2>&1 && ok "$name" && return; sleep 1; secs=$((secs - 1)); done
	bad "$name"; sed 's/^/       /' /tmp/check.out | tail -30
}
cli() { if [ "$1" = r1 ]; then shift; bgprouter cli -a /run/r1.sock "$@"; else r=$1; shift; ip netns exec "$r" bgprouter cli -a "/run/$r.sock" "$@"; fi; }
has() { cli "$1" -c "$2" >/tmp/has.out 2>&1; tr -s ' ' </tmp/has.out | grep -Eq -- "$3" || { cat /tmp/has.out; return 1; }; }
conf() { r=$1; shift; { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | cli "$r" >/tmp/conf.out 2>&1; grep '^% ' /tmp/conf.out | grep -v differs; }

mkdir -p /run/netns
for n in r2 r3 h1 h3 sw; do ip netns add $n; ip -n $n link set lo up; done
ip link add e1 type veth peer name p0 netns r2
ip -n r2 link add p1 type veth peer name p0 netns r3
ip link add e2 type veth peer name p1 netns r3
ip link add c1 type veth peer name eth0 netns h1
ip -n r3 link add c1 type veth peer name eth0 netns h3
ip link add t1 type veth peer name t1 netns sw
ip link add t2 type veth peer name t2 netns sw
for l in e1 e2 c1 t1 t2; do ip link set $l up; done
for x in "r2 p0" "r2 p1" "r3 p0" "r3 p1" "r3 c1" "h1 eth0" "h3 eth0" "sw t1" "sw t2"; do ip -n ${x% *} link set ${x#* } up; done
ip -n h1 addr add 10.10.0.1/24 dev eth0; ip -n h3 addr add 10.10.0.3/24 dev eth0
ip -n sw link add br0 type bridge; ip -n sw link set t1 master br0; ip -n sw link set t2 master br0
ip -n sw link set br0 up # a bridge that is down passes nothing: no loop

trunk() { printf 'interface %s\n switchport mode trunk\n switchport trunk allowed vlan 10,99\n' $1; }
ringconf() { # PORT0 PORT1 ROLE
	printf 'ethernet ring g8032 profile lab\n timer wtr 1\nethernet ring g8032 R\n port0 interface %s\n port1 interface %s\n instance 1\n  profile lab\n' $1 $2
	[ -z "$3" ] || echo "  $3"
	printf '  inclusion-list vlan-ids 10\n  aps-channel\n   vlan 99\n'
}
access='interface c1
 switchport mode access
 switchport access vlan 10'
{
	printf 'hostname r1\nrouter-id 10.255.0.1\napi socket /run/r1.sock\nvlan 10\nvlan 99\nspanning-tree mode rapid-pvst\nspanning-tree extend system-id\n%s\n' "$access"
	for p in e1 e2 t1 t2; do trunk $p; done
	ringconf e1 e2 "rpl port0 owner"
} >/tmp/r1.conf
{ printf 'hostname r2\nrouter-id 10.255.0.2\napi socket /run/r2.sock\nvlan 10\nvlan 99\n'; trunk p0; trunk p1; ringconf p0 p1 "rpl port0 neighbor"; } >/tmp/r2.conf
{ printf 'hostname r3\nrouter-id 10.255.0.3\napi socket /run/r3.sock\nvlan 10\nvlan 99\n%s\n' "$access"; trunk p0; trunk p1; ringconf p0 p1 ""; } >/tmp/r3.conf
ping_() { ip netns exec h1 ping -c3 -i0.2 -W1 10.10.0.3; }
idle() { has r1 "show ethernet ring g8032 brief" "^R 1 Owner Idle R,B"; }
state() { [ "$(cat /sys/class/net/$1/brport/state)" = "$2" ]; }
quiet() { # what a host gets in two seconds when nobody talks
	f=/sys/class/net/eth0/statistics/rx_packets
	a=$(ip netns exec h1 cat $f); sleep 2; b=$(ip netns exec h1 cat $f)
	echo "$((b - a)) frames in 2 s"; [ $((b - a)) -lt 200 ]
}
one() { # of the two ports to the plain bridge forwards VLAN 10
	n=0; for p in t1 t2; do bridge -d vlan show dev $p | tr -s ' \n' ' ' | grep -Eq '10 state forwarding' && [ "$(cat /sys/class/net/$p/brport/state)" = 3 ] && n=$((n + 1)); done
	bridge -d vlan show; cat /sys/class/net/t1/brport/state /sys/class/net/t2/brport/state
	[ $n = 1 ]
}

# r2 and r3 run no spanning tree and take /sbin/bridge-stp away at their start, which all three
# share here: r1, which needs it, comes after them
for r in r2 r3; do ip netns exec $r bgprouter -config /tmp/$r.conf >/tmp/$r.log 2>&1 </dev/null & done
for r in r2 r3; do wait_for 60 "$r runs its ring" has $r "show ethernet ring g8032 brief" "^R 1 (Neighbor|Normal) (Pending|Idle|Protection)"; done
bgprouter -config /tmp/r1.conf >/tmp/r1.log 2>&1 </dev/null &
wait_for 30 "r1 runs" has r1 "show version" bgprouter
check "spanning tree is in user space" grep -q 2 /sys/class/net/sw0/bridge/stp_state
wait_for 100 "the ring is idle" idle
wait_for 40 "traffic over the ring" ping_ # c1 has no portfast: 30 s until it forwards
check "the bridge's own state of both ring ports is forwarding" sh -c '[ "$(cat /sys/class/net/e1/brport/state)$(cat /sys/class/net/e2/brport/state)" = 33 ]'
check "spanning tree does not have them" sh -c '! bgprouter cli -a /run/r1.sock -c "show spanning-tree" | grep -E "^e[12] "'
wait_for 40 "it cuts the other loop" one
[ "$failed" = 0 ] || { cli r1 -c "show spanning-tree vlan 10" -c "show ethernet ring g8032 brief"; cat /tmp/r1.log; uptime; } | tail -90
check "no storm" quiet

echo "== a ring link fails and comes back: the kernel starts the port in state blocking =="
ip link set e2 down
wait_for 5 "traffic the other way" ping_
ip link set e2 up
wait_for 5 "the ring port forwards in the bridge again" state e2 3
wait_for 100 "the ring is idle" idle
check "traffic" ping_
check "no storm" quiet

echo "== another spanning tree mode =="
conf r1 "spanning-tree mode mst"
sleep 5
wait_for 40 "traffic" ping_
wait_for 5 "the ring ports forward" sh -c '[ "$(cat /sys/class/net/e1/brport/state)$(cat /sys/class/net/e2/brport/state)" = 33 ]'
check "no storm" quiet

echo "== the ring goes, spanning tree takes the ports =="
ip -n r3 link set p0 down # a ring without protection needs an open link
conf r1 "no ethernet ring g8032 R"
wait_for 40 "spanning tree has them" sh -c 'bgprouter cli -a /run/r1.sock -c "show spanning-tree" | grep -Eq "^e2 "'
check "no program is left" sh -c '! tc filter show dev e1 ingress | grep erps'
check "no storm" quiet
conf r1 "ethernet ring g8032 R" "port0 interface e1" "port1 interface e2" "instance 1" "profile lab" "rpl port0 owner" "inclusion-list vlan-ids 10" "aps-channel" "vlan 99"
ip -n r3 link set p0 up
wait_for 100 "and gives them back" idle
check "traffic" ping_
check "no storm" quiet
grep -E 'WARN|ERROR|panic' /tmp/r1.log | tail -20
echo "passed: $pass  failed: $failed"
pkill bgprouter

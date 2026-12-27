#!/bin/sh
# Queues for received traffic (docs/qos.md, "Shaping received traffic"): every packet must
# wait in the queue of its class. Counts packets per queue, IPv4 and IPv6, for every kind of
# match, in nested policies, on a routed port, a trunk, a VLAN subinterface and a bridge port;
# then what happens around the detour: marking, other tables on the same hook, the port the
# packets leave through, and removing the policy while traffic runs. Run it in an isolated
# container:
#   docker run --rm --network none --privileged -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/qos-ingress.sh
# or in the VM image, with its kernel (and cake): SCRIPT=qos-ingress.sh bash lab/qos-vm.sh
#
#   up    behind "wan0": 10.2.0.2, fd02::2; it sends, the router receives on wan0
#   down  behind "lan0": 10.1.0.2, .3, fd01::2, ::3
#   trk   behind "trk0": VLAN 10 (priority 5) and VLAN 20 (priority 0)
#   b1,b2 behind "sw1" and "sw2", ports of bridge 5
#
# A kernel without nftables' fwd (module nft_fwd_netdev) cannot choose a class: the lab says
# so and checks the fallback only. FWD=no tests the fallback on any kernel.
set -u
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  PASS $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL $1"; [ -z "${2:-}" ] || echo "$2" | tail -25 | sed 's/^/       /'; }
check() { _n=$1; shift; if "$@" >/tmp/check.out 2>&1; then ok "$_n"; else bad "$_n" "$(cat /tmp/check.out)"; fi; }
wait_for() {
	_t=$1 _n=$2; shift 2; _i=0
	while [ $_i -lt "$_t" ]; do
		"$@" >/tmp/check.out 2>&1 && { ok "$_n"; return; }
		sleep 1; _i=$((_i + 1))
	done
	bad "$_n" "$(cat /tmp/check.out)"
}
ns() { _ns=$1; shift; ip netns exec "$_ns" "$@"; }
cfg() {
	{ echo "configure terminal"; for _l in "$@"; do echo "$_l"; done; echo end; } | bgprouter cli >/tmp/cfg.out 2>&1
	if grep '^%' /tmp/cfg.out | grep -v 'write memory' >/tmp/cfg.err; then bad "configuration: $1 ..." "$(cat /tmp/cfg.out)"; fi
}
show() { bgprouter cli -c "$1"; }
# queue DEV CLASSID: packets the class has sent
queue() { tc -s class show dev "$1" | awk -v id="$2" '$1 == "class" {on = ($3 == id)} on && $1 == "Sent" {print $4; exit}'; }
summary() { tc -s class show dev "$1" | awk '$1 == "class" {id = $3} $1 == "Sent" && $4 {printf "%s=%s ", id, $4}'; }

# counts "NAME" DEV CLASSID COUNT COMMAND...: the command's COUNT packets go to that queue
counts() {
	_name=$1 _dev=$2 _id=$3 _want=$4; shift 4
	_a=$(queue "$_dev" "$_id"); "$@" >/tmp/send.out 2>&1; sleep 0.3
	_b=$(queue "$_dev" "$_id"); _d=$((${_b:-0} - ${_a:-0}))
	# a neighbor or routing packet may be among them
	if [ $_d -ge "$_want" ] && [ $_d -le $((_want + 6)) ]; then ok "$_name ($_d of $_want)"; else
		bad "$_name: $_d of $_want in $_id" "$(summary "$_dev"; echo; tail -3 /tmp/send.out)"
	fi
}
N=60
p4() { _d=$1; shift; ns up ping -c $N -i 0.01 -W 1 "$@" "$_d"; }
p6() { _d=$1; shift; ns up ping -6 -c $N -i 0.01 -W 1 "$@" "$_d"; }

echo "== setup"
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.all.forwarding=1 2>/dev/null
ip link set lo up
for l in "up wan0" "down lan0" "trk trk0" "b1 sw1" "b2 sw2"; do
	set -- $l
	ip netns add "$1"
	ip link add "$2" type veth peer name eth0 netns "$1"
	ns "$1" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.eth0.accept_dad=0
	sysctl -qw "net.ipv6.conf.$2.accept_dad=0"
	ip link set "$2" up; ns "$1" ip link set lo up; ns "$1" ip link set eth0 up
done
ns up ip addr add 10.2.0.2/24 dev eth0; ns up ip addr add fd02::2/64 dev eth0
ns up ip route add default via 10.2.0.1; ns up ip -6 route add default via fd02::1
for h in 2 3; do ns down ip addr add 10.1.0.$h/24 dev eth0; ns down ip addr add fd01::$h/64 dev eth0; done
ns down ip route add default via 10.1.0.1; ns down ip -6 route add default via fd01::1
ns trk ip link add link eth0 name v10 type vlan id 10 egress-qos-map 0:5
ns trk ip link add link eth0 name v20 type vlan id 20
for v in 10 20; do
	ns trk ip link set v$v up
	ns trk ip addr add 10.$v.0.2/24 dev v$v; ns trk ip addr add fd$v::2/64 dev v$v
done
ns b1 ip addr add 10.5.0.1/24 dev eth0; ns b1 ip addr add fd05::1/64 dev eth0
ns b2 ip addr add 10.5.0.2/24 dev eth0; ns b2 ip addr add fd05::2/64 dev eth0

cake=no
ip link add qt type dummy; tc qdisc add dev qt root cake 2>/dev/null && cake=yes; ip link del qt
fwd=${FWD:-}
if [ -z "$fwd" ]; then
	ip link add ft type dummy
	fwd=no
	printf 'table netdev fwdtest {\n chain c {\n type filter hook ingress device "ft" priority 0;\n fwd to "ft"\n }\n}\n' | nft -f - 2>/tmp/fwd.err && fwd=yes
	nft delete table netdev fwdtest 2>/dev/null; ip link del ft
fi
echo "     kernel $(uname -r): cake $cake, nftables fwd $fwd"
[ $cake = yes ] && FQ="fair-queue cake" || FQ="fair-queue"

cat >/tmp/r.conf <<'X2'
hostname qosin
router-id 192.0.2.1
api socket /run/bgprouter/api.sock
bridge 5 protocol ieee
ip access-list extended HOST3
 permit ip any host 10.1.0.3
ipv6 access-list HOST3
 permit ipv6 any host fd01::3
ip access-list extended PORT
 permit udp any any eq 6000
ipv6 access-list PORT
 permit udp any any eq 6000
class-map match-any EF
 match dscp ef
class-map match-any HOST3
 match access-group name HOST3
class-map match-any PORT
 match access-group name PORT
class-map match-all LARGE6
 match protocol ipv6
 match packet length min 1000
class-map match-any PREC2
 match precedence 2
class-map match-any FROMWAN
 match input-interface wan0
class-map match-any VLAN20
 match vlan 20
class-map match-any COS5
 match cos 5
class-map match-any SSH
 match protocol ssh
interface wan0
 ip address 10.2.0.1 255.255.255.0
 ipv6 address fd02::1/64
interface lan0
 ip address 10.1.0.1 255.255.255.0
 ipv6 address fd01::1/64
interface trk0.10
 encapsulation dot1q 10
 ip address 10.10.0.1 255.255.255.0
 ipv6 address fd10::1/64
interface trk0.20
 encapsulation dot1q 20
 ip address 10.20.0.1 255.255.255.0
 ipv6 address fd20::1/64
interface sw1
 bridge-group 5
interface sw2
 bridge-group 5
X2
mkdir -p /run/bgprouter
: >/tmp/shim.log
if [ "$fwd" = no ] && [ -n "${FWD:-}" ]; then # an nft that refuses fwd, as such a kernel does
	real=$(command -v nft); mkdir -p /tmp/shim
	cat >/tmp/shim/nft <<X3
#!/bin/sh
case "\$*" in *"-f -"*|*"-f"*) ;; *) exec $real "\$@" ;; esac
in=\$(mktemp); for a; do last=\$a; done
if [ "\$last" = - ]; then cat >\$in; else cat "\$last" >\$in; fi
if grep -q 'fwd to' \$in; then echo "Error: Could not process rule: No such file or directory (fwd)" >&2; rm \$in; exit 1; fi
$real -f \$in; rc=\$?; rm \$in; exit \$rc
X3
	chmod +x /tmp/shim/nft; PATH=/tmp/shim:$PATH; export PATH
fi
start() { bgprouter -config /tmp/r.conf >>/tmp/router.log 2>&1 & pid=$!; }
start
i=0; until bgprouter cli -c "show version" >/dev/null 2>&1; do
	i=$((i + 1)); sleep 1
	[ $i -lt 60 ] || { echo "  FAIL the router did not start"; tail /tmp/router.log; exit 1; }
done
wait_for 30 "IPv4 passes" ns up ping -c1 -W1 10.1.0.2
wait_for 30 "IPv6 passes" ns up ping -6 -c1 -W1 fd01::2
wait_for 30 "the bridge passes" ns b1 ping -c1 -W1 10.5.0.2
wait_for 30 "the trunk passes" ns trk ping -c1 -W1 10.20.0.1

finish() {
	kill -TERM $pid; wait $pid
	check "a stopped router leaves no ifb and no table" sh -c '! ip -o link show type ifb | grep -q "ifb-" && ! nft list tables | grep bgprouter_ifb'
	check "router log: no errors" sh -c '! grep "level=ERROR" /tmp/router.log'
	grep -E 'level=(WARN|ERROR)' /tmp/router.log | sort | uniq -c | sort -rn | head -10
	echo "passed: $pass  failed: $fail"
	[ $fail = 0 ]; exit
}
down_rate() { # bit/s of a TCP transfer from up to down through wan0
	ns down nft -f - <<'X4'
table inet tally
delete table inet tally
table inet tally {
	chain in {
		type filter hook input priority 0;
		tcp dport 7001 counter
	}
}
X4
	ns down timeout 11 nc -l -p 7001 </dev/null >/dev/null 2>&1 &
	sleep 0.5
	ns up timeout 8 nc 10.1.0.2 7001 </dev/zero >/dev/null 2>&1 &
	sleep 3; _a=$(ns down nft list table inet tally | sed -n 's/.*bytes \([0-9]*\).*/\1/p')
	sleep 4; _b=$(ns down nft list table inet tally | sed -n 's/.*bytes \([0-9]*\).*/\1/p')
	sleep 2
	echo $(((_b - _a) * 2))
}

cfg "policy-map LEAVES" "class EF" "priority 5000" "class HOST3" "bandwidth 5000" "class PORT" "bandwidth 5000" \
	"class LARGE6" "bandwidth 5000" "class PREC2" "bandwidth 5000" "class class-default" "$FQ"

if [ $fwd = no ]; then
	echo "== this kernel has no nftables fwd (module nft_fwd_netdev): the fallback"
	cfg "policy-map TOP" "class class-default" "shape average 4000000" "service-policy LEAVES" exit exit \
		"policy-map MARK" "class EF" "set dscp cs1" exit exit "interface wan0" "service-policy input TOP"
	wait_for 20 "the queues are there" sh -c 'tc qdisc show dev ifb-wan0 | grep -q "htb 4246: root"'
	check "show gives the reason" sh -c 'bgprouter cli -c "show policy-map interface wan0" | tee /dev/stderr | grep -q "wait in the queue of class-default.*nft_fwd_netdev"'
	counts "all packets wait in class-default" ifb-wan0 4246:160 $N p4 10.1.0.2 -Q 0xb8
	r=$(down_rate); echo "     shaped: $r bit/s"
	check "the rate of all together is kept (3.4-4.1 Mbit/s)" [ "$r" -ge 3400000 ] && [ "$r" -le 4100000 ]
	check "other rules were loaded" sh -c 'nft list table inet bgprouter_qos'
	cfg "interface wan0" "no service-policy input TOP"
	wait_for 20 "removed" sh -c '! ip link show ifb-wan0 && ! tc filter show dev wan0 ingress | grep -q mirred'
	finish
fi

echo "== a packet waits in the queue of its class"
# minors in tree order, 100 upward: TOP/default 100, EF 110, HOST3 120, PORT 130, LARGE6 140, PREC2 150, default 160
cfg "policy-map TOP" "class class-default" "shape average 50000000" "service-policy LEAVES" exit exit "interface wan0" "service-policy input TOP"
wait_for 20 "the ifb has the tree" sh -c 'tc class show dev ifb-wan0 | grep -q "4246:160"'
sleep 1
D=ifb-wan0
udp() { ns up sh -c "i=0; while [ \$i -lt $N ]; do echo x; sleep 0.01; i=\$((i + 1)); done | nc -u -w 1 $1 6000"; }
counts "dscp, IPv4" $D 4246:110 $N p4 10.1.0.2 -Q 0xb8
counts "dscp, IPv6" $D 4246:110 $N p6 fd01::2 -Q 0xb8
counts "access list, address, IPv4" $D 4246:120 $N p4 10.1.0.3
counts "access list, address, IPv6" $D 4246:120 $N p6 fd01::3
counts "access list, port, IPv4" $D 4246:130 $N udp 10.1.0.2
counts "access list, port, IPv6" $D 4246:130 $N udp fd01::2
counts "protocol and length, IPv6" $D 4246:140 $N p6 fd01::2 -s 1100
counts "... not IPv4" $D 4246:160 $N p4 10.1.0.2 -s 1100
counts "precedence, IPv4" $D 4246:150 $N p4 10.1.0.2 -Q 0x40
counts "precedence, IPv6" $D 4246:150 $N p6 fd01::2 -Q 0x40
counts "the rest, IPv4" $D 4246:160 $N p4 10.1.0.2
counts "the rest, IPv6" $D 4246:160 $N p6 fd01::2
counts "to the router itself" $D 4246:110 $N p4 10.2.0.1 -Q 0xb8
[ $cake = no ] || check "class-default has cake" sh -c 'tc qdisc show dev ifb-wan0 | grep -q "cake 160: parent 4246:160"'
check "show has the packets in the queue of the class" sh -c 'bgprouter cli -c "show policy-map interface wan0" | tee /dev/stderr | sed -n "/Class-map: EF/,/Class-map: HOST3/p" | grep -q "4246:110"'

echo "== nested policies with the same child"

cfg "interface wan0" "no service-policy input TOP" exit "policy-map NEST" "class HOST3" "bandwidth 20000" "service-policy LEAVES" \
	"class class-default" "bandwidth 20000" "service-policy LEAVES" exit exit \
	"policy-map NESTTOP" "class class-default" "shape average 50000000" "service-policy NEST" exit exit "interface wan0" "service-policy input NESTTOP"
# NESTTOP/default 100, HOST3 110 (120-170), default 180 (190-240)
wait_for 20 "the ifb has the tree" sh -c 'tc class show dev ifb-wan0 | grep -q "4246:240"'
sleep 1
counts "EF to host 3, IPv4" $D 4246:120 $N p4 10.1.0.3 -Q 0xb8
counts "EF to host 3, IPv6" $D 4246:120 $N p6 fd01::3 -Q 0xb8
counts "EF to others, IPv4" $D 4246:190 $N p4 10.1.0.2 -Q 0xb8
counts "EF to others, IPv6" $D 4246:190 $N p6 fd01::2 -Q 0xb8
counts "the rest of the others, IPv4" $D 4246:240 $N p4 10.1.0.2
counts "the rest of the others, IPv6" $D 4246:240 $N p6 fd01::2

echo "== input-interface, applications"
cfg "interface wan0" "no service-policy input NESTTOP" exit "policy-map APP" "class SSH" "bandwidth 5000" "class FROMWAN" "bandwidth 5000" \
	"class class-default" "fair-queue" exit exit "interface wan0" "service-policy input APP"
wait_for 20 "the ifb has the tree" sh -c 'tc class show dev ifb-wan0 | grep -q "4246:120"'
sleep 1
counts "match input-interface" $D 4246:110 $N p4 10.1.0.2
check "show says that applications have no queue here" sh -c 'bgprouter cli -c "show policy-map interface wan0" | tee /dev/stderr | grep -q "cannot tell applications"'
cfg "interface wan0" "no service-policy input APP"

echo "== marking and policing behind the queues"
ns down nft -f - <<'X5'
table inet marks {
	chain in {
		type filter hook input priority 0;
		ip dscp cs1 counter comment "m4"
		ip6 dscp cs1 counter comment "m6"
	}
}
X5
marked() { ns down nft list table inet marks | sed -n "s/.*packets \([0-9]*\) .*\"$1\".*/\1/p"; }
cfg "policy-map BOTH" "class EF" "bandwidth 5000" "set dscp cs1" "class class-default" "bandwidth 5000" exit exit "interface wan0" "service-policy input BOTH"
wait_for 20 "the ifb has the tree" sh -c 'tc class show dev ifb-wan0 | grep -q "4246:110"'
sleep 1
counts "in the queue by the old DSCP, IPv4" $D 4246:100 $N p4 10.1.0.2 -Q 0xb8
counts "in the queue by the old DSCP, IPv6" $D 4246:100 $N p6 fd01::2 -Q 0xb8
check "and marked, IPv4 and IPv6" [ "$(marked m4) $(marked m6)" = "$N $N" ]
cfg "interface wan0" "no service-policy input BOTH"

echo "== the port they leave through does not see the priority of the queue"
cfg "policy-map SPLIT" "class EF" "bandwidth 5000" "class class-default" "bandwidth 5000" exit exit \
	"interface sw1" "service-policy input SPLIT" "interface sw2" "service-policy output SPLIT"
wait_for 20 "queues on both bridge ports" sh -c 'tc class show dev ifb-sw1 | grep -q "4246:110" && tc class show dev sw2 | grep -q "4242:11"'
sleep 1
b4() { ns b1 ping -c $N -i 0.01 -W 1 "$@" 10.5.0.2; }
b6() { ns b1 ping -6 -c $N -i 0.01 -W 1 "$@" fd05::2; }
counts "a bridge port: EF, IPv4" ifb-sw1 4246:100 $N b4 -Q 0xb8
counts "a bridge port: EF, IPv6" ifb-sw1 4246:100 $N b6 -Q 0xb8
counts "a bridge port: the rest" ifb-sw1 4246:110 $N b4
counts "bridged frames are in class-default on output, as without the input policy" sw2 4242:11 $N b4 -Q 0xb8
cfg "interface sw1" "no service-policy input SPLIT" "interface sw2" "no service-policy output SPLIT"

echo "== VLANs"
cfg "policy-map TRUNK" "class VLAN20" "bandwidth 5000" "class COS5" "bandwidth 5000" "class class-default" "bandwidth 5000" exit exit "interface trk0" "service-policy input TRUNK"
wait_for 20 "queues on the trunk" sh -c 'tc class show dev ifb-trk0 | grep -q "4246:120"'
sleep 1
t4() { ns trk ping -c $N -i 0.01 -W 1 10.$1.0.1; }
t6() { ns trk ping -6 -c $N -i 0.01 -W 1 fd$1::1; }
counts "match vlan, IPv4" ifb-trk0 4246:100 $N t4 20
counts "match vlan, IPv6" ifb-trk0 4246:100 $N t6 20
counts "match cos, IPv4" ifb-trk0 4246:110 $N t4 10
counts "match cos, IPv6" ifb-trk0 4246:110 $N t6 10
cfg "interface trk0" "no service-policy input TRUNK" "interface trk0.10" "service-policy input TRUNK"
wait_for 20 "queues on the subinterface" sh -c 'tc class show dev ifb-trk0.10 | grep -q "4246:120"'
sleep 1
counts "a subinterface: match cos, IPv4" ifb-trk0.10 4246:110 $N t4 10
counts "a subinterface: match cos, IPv6" ifb-trk0.10 4246:110 $N t6 10
cfg "interface trk0.10" "no service-policy input TRUNK"

echo "== the policy comes, changes and goes while packets pass"
ns up ping -c 1500 -i 0.01 -W 2 10.1.0.2 >/tmp/run4 2>&1 & r4=$!
ns up ping -6 -c 1500 -i 0.01 -W 2 fd01::2 >/tmp/run6 2>&1 & r6=$!
sleep 1
for i in 1 2; do
	cfg "interface wan0" "service-policy input TOP"; sleep 2
	cfg "policy-map TOP" "class class-default" "shape average $((60 + i))000000"; sleep 2
	cfg "interface wan0" "no service-policy input TOP"; sleep 1
done
wait $r4; wait $r6
grep -h loss /tmp/run4 /tmp/run6 | sed 's/^/     /'
check "none is lost, IPv4" grep -q ' 0% packet loss' /tmp/run4
check "none is lost, IPv6" grep -q ' 0% packet loss' /tmp/run6

echo "== the port is made again; the router is killed"
cfg "interface wan0" "service-policy input TOP"
wait_for 20 "queues" sh -c 'tc class show dev ifb-wan0 | grep -q "4246:160"'
ip link del wan0
ip link add wan0 type veth peer name eth0 netns up
sysctl -qw net.ipv6.conf.wan0.accept_dad=0; ip link set wan0 up
ns up sysctl -qw net.ipv6.conf.eth0.accept_dad=0; ns up ip link set eth0 up
ns up ip addr add 10.2.0.2/24 dev eth0; ns up ip addr add fd02::2/64 dev eth0
ns up ip route add default via 10.2.0.1; ns up ip -6 route add default via fd02::1
wait_for 40 "the port passes again" ns up ping -c1 -W1 10.1.0.2
wait_for 30 "its packets go through the queues again" sh -c 'nft list chain netdev $(nft list tables netdev | sed -n "s/.*\(bgprouter_ifb_.*\)/\1/p") select | grep -q "\"wan0\""'
counts "in the right one" $D 4246:110 $N p4 10.1.0.2 -Q 0xb8
kill -9 $pid; wait $pid 2>/dev/null
check "a killed router leaves queues that work" ns up ping -c2 -W1 10.1.0.2
start
wait_for 40 "a new one without the policy removes them" sh -c '! ip link show ifb-wan0 && ! nft list tables | grep bgprouter_ifb'
wait_for 20 "the port passes" ns up ping -c1 -W1 10.1.0.2
finish

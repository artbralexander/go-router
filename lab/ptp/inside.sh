#!/bin/sh
# PTP with real packets (run by lab/ptp/verify.sh, without the right to set the clock).
#
#   r1 a0 (192.0.2.1, 2001:db8:1::1) --- ns "gm" a0 (.2, ::2): ptp4l
#   r1 b0 (198.51.100.1, 2001:db8:2::1; VRF blue in one check) --- ns "sl" b0 (.2, ::2): ptp4l
#   lan: a bridge with r1 l0, ns "m1" l0 and ns "m2" l0 for the election
#   r1 u0 (203.0.113.1) --- r2 u0 (203.0.113.2): unicast between two bgprouters
#
# r1 has "input-policy drop". Everybody reads the same system clock, so the right offset is 0.
set -u
pass=0
failed=0
ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/tmp/last 2>&1; then ok "$name"; else bad "$name"; sed 's/^/      /' /tmp/last | head -60; fi; }
wait_for() {
	secs=$1 name=$2; shift 2
	i=0
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/tmp/last 2>&1; then ok "$name"; return 0; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"; sed 's/^/      /' /tmp/last | head -60
	return 1
}
S1=/run/bgprouter-r1/api.sock
S2=/run/bgprouter-r2/api.sock
r1() { bgprouter cli --api $S1 -c "$1"; }
r2() { bgprouter cli --api $S2 -c "$1"; }
conf() { # conf SOCKET LINE...
	s=$1; shift
	{ echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli --api "$s"
}
shows() { $1 "$2" >/tmp/sh 2>&1; cat /tmp/sh; grep -Eq "$3" /tmp/sh; }

caps=$(awk '/CapEff/ { print $2 }' /proc/self/status)
[ $((0x$caps & 0x2000000)) -eq 0 ] || { echo "FAIL: this lab could set the machine's clock"; exit 2; }

for n in r1 r2 gm sl m1 m2; do
	ip netns add $n
	ip -n $n link set lo up
	ip netns exec $n sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
done
ip link add a0 netns r1 type veth peer name a0 netns gm
ip link add b0 netns r1 type veth peer name b0 netns sl
ip link add u0 netns r1 type veth peer name u0 netns r2
ip link add br0 type bridge && ip link set br0 up
for n in r1 m1 m2; do
	ip link add l0 netns $n type veth peer name br-$n
	ip link set br-$n master br0 up
	ip -n $n link set l0 up
done
for l in "r1 a0" "r1 b0" "r1 u0" "r2 u0" "gm a0" "sl b0"; do set -- $l; ip -n $1 link set $2 up; done
ip -n gm addr add 192.0.2.2/24 dev a0
ip -n gm addr add 2001:db8:1::2/64 dev a0 nodad
ip -n sl addr add 198.51.100.2/24 dev b0
ip -n sl addr add 2001:db8:2::2/64 dev b0 nodad
ip -n m1 addr add 10.0.0.2/24 dev l0
ip -n m2 addr add 10.0.0.3/24 dev l0

cat >/tmp/r1.conf <<X
hostname r1
router-id 192.0.2.1
api socket $S1
interface a0
 ip address 192.0.2.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
interface b0
 ip address 198.51.100.1 255.255.255.0
 ipv6 address 2001:db8:2::1/64
interface l0
 ip address 10.0.0.1 255.255.255.0
interface u0
 ip address 203.0.113.1 255.255.255.0
firewall
 input-policy drop
X
cat >/tmp/r2.conf <<X
hostname r2
router-id 203.0.113.2
api socket $S2
interface u0
 ip address 203.0.113.2 255.255.255.0
firewall
 input-policy drop
X
for r in r1 r2; do
	ip netns exec $r bgprouter -config /tmp/$r.conf >/tmp/$r.log 2>&1 &
done
wait_for 30 "both routers are up" sh -c "bgprouter cli --api $S1 -c 'show version' && bgprouter cli --api $S2 -c 'show version'"
check "nothing listens without a configuration" sh -c "! ip netns exec r1 ss -lunp | grep -E ':(319|320) '"

# ptp NAMESPACE INTERFACE LINE...: ptp4l there, which never sets a clock
ptp() {
	n=$1 i=$2; shift 2
	{ echo "[global]"; for l in "$@"; do echo "$l"; done; } >/tmp/ptp4l-$n.cfg
	ip netns exec $n ptp4l -S -m -q -i $i -f /tmp/ptp4l-$n.cfg --free_running 1 --uds_address /tmp/uds-$n --uds_ro_address /tmp/uds-ro-$n \
		--summary_interval -4 >/tmp/ptp4l-$n.log 2>&1 &
	echo $! >/tmp/ptp4l-$n.pid
}
unptp() { for n in "$@"; do kill "$(cat /tmp/ptp4l-$n.pid)" 2>/dev/null; done; sleep 1; }
# near ROUTER: the master is followed, and the measured offset is under 1 ms
near() {
	$1 "show ptp clock dataset current" >/tmp/cur; cat /tmp/cur
	$1 "show ptp clock running"
	$1 "show ptp clock dataset parent" | tee /tmp/par
	grep -q "Parent Port Identity" /tmp/par || return 1
	awk '/Offset From Master/ { o = $4 < 0 ? -$4 : $4; f = 1 } /Mean Path Delay/ { d = $4 } END { exit !(f && o != 0 && o < 1000000 && d > 0 && d < 1000000) }' /tmp/cur
}
# near4l NAMESPACE: ptp4l follows a master, and its last offsets are under 1 ms
near4l() {
	tail -5 /tmp/ptp4l-$1.log
	grep -q "to UNCALIBRATED" /tmp/ptp4l-$1.log || return 1
	awk '/ rms | master offset / { n++; v = ($0 ~ / rms /) ? $3 : $4 } END { if (v < 0) v = -v; exit !(n > 5 && v < 1000000) }' /tmp/ptp4l-$1.log
}

echo "== transports and delay mechanisms, both ways =="
FAST="logSyncInterval -3|logAnnounceInterval -1|logMinDelayReqInterval -3|logMinPdelayReqInterval -3"
for t in ipv4 ipv6 ethernet; do
	case $t in ipv4) nt=UDPv4 ;; ipv6) nt=UDPv6 ;; ethernet) nt=L2 ;; esac
	for d in e2e p2p; do
		D=$(echo $d | tr ep EP)
		oldifs=$IFS; IFS='|'
		# shellcheck disable=SC2086
		ptp gm a0 $FAST "network_transport $nt" "delay_mechanism $D" "priority1 10" "udp_ttl 1"
		# shellcheck disable=SC2086
		ptp sl b0 $FAST "network_transport $nt" "delay_mechanism $D" "slaveOnly 1" "udp_ttl 1"
		IFS=$oldifs
		conf $S1 "no ptp clock" "ptp clock boundary domain 0" \
			"clock-port UP slave" "transport $t multicast interface a0" "delay-mechanism $d" "sync interval -3" "announce interval -1" "delay-req interval -3" "exit" \
			"clock-port DOWN master" "transport $t multicast interface b0" "delay-mechanism $d" "sync interval -3" "announce interval -1" "delay-req interval -3" >/tmp/conf.out
		wait_for 30 "$t $d: bgprouter follows ptp4l" near r1
		wait_for 40 "$t $d: ptp4l follows bgprouter" near4l sl
		check "$t $d: nothing malformed" sh -c "bgprouter cli --api $S1 -c 'show ptp port counters' | tee /tmp/cnt; ! grep -Eq 'malformed [1-9]|not sent [1-9]' /tmp/cnt && ! grep -qi 'bad message' /tmp/ptp4l-*.log"
		unptp gm sl
	done
done
check "ptp4l never complained about a message" sh -c "! grep -iE 'bad|malformed|invalid' /tmp/ptp4l-*.log"
check "without \"clock protocol ptp\" the clock stays alone, and the command says so" shows r1 "show ptp clock running" 'System clock: .*clock protocol ptp'
wait_for 20 "the port says that the master is gone" shows r1 "show ptp clock dataset parent" "There is no master"

echo "== Wireshark =="
for t in ipv4 ethernet; do
	conf $S1 "no ptp clock" >/dev/null # a step of its own: a clock that is only changed keeps the time scale of its last master
	conf $S1 "ptp clock ordinary domain 0" "clock-port DOWN master" "transport $t multicast interface b0" "sync interval -3" "announce interval -1" >/dev/null
	wait_for 10 "$t: it is the master" shows r1 "show ptp clock running" "DOWN .* Master "
	ip netns exec sl timeout 8 tshark -q -i b0 -w /tmp/ptp.pcap >/dev/null 2>&1
	# in two passes: in one, no Sync has its Follow_Up yet; the capture may end between the two
	check "$t: the messages are right in its eyes" sh -c "tshark -2 -r /tmp/ptp.pcap -Y ptp -V >/tmp/ptp.txt 2>/dev/null
		grep -c 'Precision Time Protocol' /tmp/ptp.txt && ! grep -iE 'malformed|expert info .*(warn|error)' /tmp/ptp.txt | grep -v 'No Follow Up' &&
		[ \$(grep -c 'No Follow Up' /tmp/ptp.txt) -le 1 ]"
	# PTP time is 37 s ahead of the capture's
	check "$t: each Follow_Up has the time that its Sync left" sh -c "tshark -r /tmp/ptp.pcap -Y 'ptp.v2.messagetype==8' -T fields -e frame.time_epoch -e ptp.v2.fu.preciseorigintimestamp.seconds 2>&1 |
		tee /dev/stderr | awk 'NF == 2 { d = \$1 - \$2; if (d < -37.5 || d > -35) bad = 1; n++ } END { exit bad || n < 10 }'"
done
conf $S1 "no ptp clock" >/dev/null

echo "== the best master of a LAN =="
conf $S1 "no ptp clock" "ptp clock ordinary domain 5" "priority1 100" "clock-port LAN" "transport ipv4 multicast interface l0" \
	"sync interval -3" "announce interval -2" "delay-req interval -3" >/dev/null
wait_for 20 "alone, bgprouter is the master" shows r1 "show ptp clock running" "LAN .* Master "
ptp m2 l0 "domainNumber 5" "priority1 120" "logAnnounceInterval -2" "logSyncInterval -3" "logMinDelayReqInterval -3" "udp_ttl 1"
wait_for 30 "a worse one follows" near4l m2
ptp m1 l0 "domainNumber 5" "priority1 50" "logAnnounceInterval -2" "logSyncInterval -3" "logMinDelayReqInterval -3" "udp_ttl 1"
wait_for 30 "a better one takes over" near r1
check "it is the right one" shows r1 "show ptp port dataset foreign-master" "^ *\* .* 10.0.0.2 .* 50 "
unptp m1
wait_for 30 "it goes: bgprouter is the master again" shows r1 "show ptp clock running" "LAN .* Master "
ptp m1 l0 "domainNumber 6" "priority1 1" "logAnnounceInterval -2" "udp_ttl 1"
sleep 4
check "a master of another domain does not count" shows r1 "show ptp clock running" "LAN .* Master "
unptp m1 m2

echo "== G.8275.1 =="
TEL="dataset_comparison G.8275.x|domainNumber 24|logSyncInterval -4|logMinDelayReqInterval -4|logAnnounceInterval -3|network_transport L2|ptp_dst_mac 01:80:C2:00:00:0E|priority2 100"
oldifs=$IFS; IFS='|'
# shellcheck disable=SC2086
ptp gm a0 $TEL "clockClass 6" "clockAccuracy 0x21" "offsetScaledLogVariance 0x4E5D" "G.8275.defaultDS.localPriority 10"
IFS=$oldifs
conf $S1 "no ptp clock" "ptp clock boundary domain 24" "clock-port UP profile g8275.1" "transport ethernet multicast interface a0" "exit" \
	"clock-port DOWN master profile g8275.1 local-priority 20" "transport ethernet multicast interface b0" >/dev/null
wait_for 30 "bgprouter follows a telecom grandmaster" near r1
check "its class, and the profile's intervals" sh -c "bgprouter cli --api $S1 -c 'show ptp clock dataset parent' | tee /tmp/x | grep -q 'Class: 6$' && bgprouter cli --api $S1 -c 'show ptp port dataset port' | tee -a /tmp/x | grep -q 'Sync Interval (log base 2): -4'; r=\$?; cat /tmp/x; exit \$r"
unptp gm

echo "== unicast, VRF =="
conf $S2 "ptp clock ordinary domain 7" "priority1 5" "clock-port D master" "transport ipv4 unicast interface u0" "clock destination 203.0.113.1" "sync interval -3" "delay-req interval -3" >/dev/null
conf $S1 "no ptp clock" "ptp clock ordinary domain 7" "clock-port U slave" "transport ipv4 unicast interface u0" "clock source 203.0.113.2 1" "sync interval -3" "delay-req interval -3" >/dev/null
wait_for 30 "unicast between two bgprouters" near r1
conf $S1 "ptp clock ordinary domain 7" "clock-port U slave" "clock source 203.0.113.9" "no clock source 203.0.113.2 1" >/dev/null
wait_for 20 "a master that is not configured is not heard" shows r1 "show ptp clock dataset parent" "There is no master"
conf $S1 "no ptp clock" "vrf definition blue" "exit" "interface b0" "vrf forwarding blue" "ip address 198.51.100.1 255.255.255.0" "exit" \
	"ptp clock ordinary domain 0" "clock-port V slave" "transport ipv4 multicast interface b0" "sync interval -3" "delay-req interval -3" >/dev/null
ptp sl b0 "logSyncInterval -3" "logAnnounceInterval -1" "logMinDelayReqInterval -3" "priority1 10" "udp_ttl 1"
wait_for 40 "a port in a VRF" near r1
check "it is shown there" shows r1 "show ptp port dataset port" "VRF: blue"

echo "== clock protocol ptp without the right to set the clock =="
conf $S1 "access-list 99 permit any" "ntp access-group serve-only 99" "ntp master 8" "clock protocol ptp" >/dev/null
wait_for 40 "the kernel's refusal is shown" shows r1 "show ptp clock running" "not permitted"
check "NTP says who owns the clock" shows r1 "show ntp status" "PTP sets the system clock"
conf $S1 "no clock protocol ptp" "no ntp master" "no ntp access-group" >/dev/null
unptp sl

echo "== the end =="
conf $S1 "no ptp clock" >/dev/null
sleep 2
check "the sockets are closed" sh -c "! ip netns exec r1 ss -lunp | grep -E ':(319|320) '"
check "the groups are left" sh -c "! ip netns exec r1 ip maddr show | grep -E '224.0.1.129|224.0.0.107|01:1b:19|ff0e::181'"
check "the configuration is empty" sh -c "! bgprouter cli --api $S1 -c 'show running-config' | grep -iE 'ptp|clock-port'"
check "no panic, no error in the logs" sh -c "! grep -hE 'panic|level=ERROR| ERROR ' /tmp/r1.log /tmp/r2.log"
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]

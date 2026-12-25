#!/bin/sh
# IP SLA with real packets (run by lab/sla/verify.sh).
#
#   r1 (192.0.2.1, 2001:db8:1::1) --- mid (.2, ::2 | 198.51.100.2, 2001:db8:2::2) --- r2 (198.51.100.1, 2001:db8:2::1)
#   r1 b1 (VRF blue, 203.0.113.1) ------------------------------------------- r2 b2 (VRF blue, 203.0.113.2)
#
# mid drops a fixed share of the measurement packets of one port, in one direction, and
# receives the SNMP notifications. r2 is the responder, behind "input-policy drop".
set -u
pass=0
failed=0
ok() { echo "PASS: $1"; pass=$((pass + 1)); }
bad() { echo "FAIL: $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/tmp/last 2>&1; then ok "$name"; else bad "$name"; sed 's/^/      /' /tmp/last | head -40; fi; }
wait_for() {
	secs=$1 name=$2; shift 2
	i=0
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/tmp/last 2>&1; then ok "$name"; return 0; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"; sed 's/^/      /' /tmp/last | head -40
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
stat() { r1 "show ip sla statistics $1 details"; }
# has N TEXT: the statistics of operation N have a line with TEXT
has() { stat "$1" >/tmp/st; cat /tmp/st; grep -Eq "$2" /tmp/st; }
code() { has "$1" "Latest operation return code: $2\$"; }
# newrun N: the operation has finished a run that started after now
runs() { stat "$1" | sed -n 's/^Number of successes: //p;s/^Number of failures: //p' | awk '{n+=$1} END {print n+0}'; }

snmp=0
apk add -q --no-cache net-snmp >/dev/null 2>&1 && snmp=1

for n in r1 mid r2; do
	ip netns add $n
	ip -n $n link set lo up
	ip netns exec $n sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 \
		net.ipv4.tcp_l3mdev_accept=1 net.ipv4.udp_l3mdev_accept=1 # as the VM image has them
done
ip netns exec mid sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
ip link add a0 netns r1 type veth peer name m1 netns mid
ip link add a0 netns r2 type veth peer name m2 netns mid
ip link add b0 netns r1 type veth peer name b0 netns r2
for l in "r1 a0" "r1 b0" "r2 a0" "r2 b0" "mid m1" "mid m2"; do set -- $l; ip -n $1 link set $2 up; done
ip -n mid addr add 192.0.2.2/24 dev m1
ip -n mid addr add 198.51.100.2/24 dev m2
ip -n mid addr add 2001:db8:1::2/64 dev m1 nodad
ip -n mid addr add 2001:db8:2::2/64 dev m2 nodad
# one in five of port 5010 is lost on the way there, one in five of port 5020 on the way back
ip netns exec mid nft -f - <<'X' || { echo "FAIL: this kernel cannot count packets in nftables (numgen)"; exit 2; }
table inet loss {
  chain transit {
    type filter hook forward priority 0;
    iifname "m1" udp dport 5010 numgen inc mod 5 == 4 counter drop
    iifname "m2" udp sport 5020 numgen inc mod 5 == 4 counter drop
  }
  chain cut {
    type filter hook forward priority 1;
  }
}
X

cat >/tmp/r2.conf <<X
hostname r2
router-id 198.51.100.1
api socket $S2
key chain SLA
 key 1
  key-string lab-sla-key
vrf definition blue
interface a0
 ip address 198.51.100.1 255.255.255.0
 ipv6 address 2001:db8:2::1/64
interface b0
 vrf forwarding blue
 ip address 203.0.113.2 255.255.255.0
ip route 192.0.2.0 255.255.255.0 198.51.100.2
ipv6 route 2001:db8:1::/64 2001:db8:2::2
access-list 10 permit 192.0.2.0 0.0.0.255
ip dns server
ip dns server access-group 10
ip dns listen interface a0
ip host www.example.com 192.0.2.80
firewall
 input-policy drop
ip sla responder
ip sla responder udp-echo port 5500
ip sla responder tcp-connect port 5501
X
cat >/tmp/r1.conf <<X
hostname r1
router-id 192.0.2.1
api socket $S1
key chain SLA
 key 1
  key-string lab-sla-key
vrf definition blue
interface a0
 ip address 192.0.2.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
interface b0
 vrf forwarding blue
 ip address 203.0.113.1 255.255.255.0
ip route 198.51.100.0 255.255.255.0 192.0.2.2
ipv6 route 2001:db8:2::/64 2001:db8:1::2
snmp-server community slaread ro
snmp-server enable traps ipsla
snmp-server host 192.0.2.2 traps version 2c slacomm
X
op() { # op N "TYPE LINE" ["VRF"]
	{
		echo "ip sla $1"
		echo " $2"
		[ -n "${3:-}" ] && echo "  vrf $3"
		echo "  frequency 3"
		echo "  timeout 1500"
		echo "ip sla schedule $1 life forever start-time now"
	} >>/tmp/r1.conf
}
op 1 "udp-echo 198.51.100.1 5000"
op 2 "udp-echo 2001:db8:2::1 5000"
op 3 "udp-echo 203.0.113.2 5000" blue
op 4 "udp-echo 198.51.100.1 5500 control disable"
op 5 "tcp-connect 198.51.100.1 5501"
op 6 "udp-echo 198.51.100.1 5999 control disable"
op 10 "udp-jitter 198.51.100.1 5010 num-packets 50 interval 10"
op 11 "udp-jitter 2001:db8:2::1 5010 num-packets 50 interval 10"
op 12 "udp-jitter 198.51.100.1 5020 num-packets 50 interval 10"
op 13 "udp-jitter 203.0.113.2 5010 num-packets 50 interval 10" blue
op 14 "udp-jitter 198.51.100.1 5030 codec g729a codec-numpackets 50 codec-interval 10"
op 20 "icmp-jitter 198.51.100.1 num-packets 10 interval 20"
op 21 "icmp-jitter 2001:db8:2::1 num-packets 10 interval 20"
op 22 "path-echo 198.51.100.1"
op 23 "path-echo 2001:db8:2::1"
op 30 "dns www.example.com name-server 198.51.100.1"
op 31 "dns nothere.example.com name-server 198.51.100.1"
cat >>/tmp/r1.conf <<'X'
ip sla 40
 icmp-echo 198.51.100.1
  frequency 2
  timeout 1000
  tag core
  history lives-kept 1
  history filter all
ip sla schedule 40 life forever start-time now
ip sla 41
 icmp-echo 192.0.2.2
  frequency 2
  timeout 1000
ip sla schedule 41 life 6 start-time pending
ip sla reaction-configuration 40 react timeout threshold-type consecutive 2 action-type trapAndTrigger
ip sla reaction-trigger 40 41
event manager applet SLA40
 event ipsla operation-id 40 reaction-type timeout
 action 1.0 syslog msg "applet saw $_ipsla_condition of $_ipsla_oper_id"
X

if [ $snmp = 1 ]; then
	printf 'disableAuthorization yes\n' >/tmp/snmptrapd.conf
	ip netns exec mid snmptrapd -f -n -On -Lf /tmp/traps.log -C -c /tmp/snmptrapd.conf udp:162 &
fi
ip netns exec r2 bgprouter -config /tmp/r2.conf >/tmp/r2.log 2>&1 &
p2=$!
ip netns exec r1 bgprouter -config /tmp/r1.conf >/tmp/r1.log 2>&1 &
p1=$!
trap 'kill $p1 $p2 2>/dev/null' EXIT
wait_for 40 "r1 is up" r1 "show version" || { tail -20 /tmp/r1.log; exit 1; }
wait_for 40 "r2 is up" r2 "show version" || { tail -20 /tmp/r2.log; exit 1; }

echo "== echo operations"
wait_for 30 "udp-echo over IPv4" code 1 OK
wait_for 15 "udp-echo over IPv6" code 2 OK
wait_for 15 "udp-echo in a VRF" code 3 OK
wait_for 15 "udp-echo to a permanent port, without the control protocol" code 4 OK
wait_for 15 "tcp-connect to the responder's port" code 5 OK
check "a port that nobody opened does not answer" sh -c '! bgprouter cli --api '$S1' -c "show ip sla statistics 6" | grep -q "return code: OK"'
wait_for 15 "path-echo shows the router between" has 22 'Hop 1: 192\.0\.2\.2 '
check "path-echo shows the target" has 22 'Hop 2: 198\.51\.100\.1 '
wait_for 15 "path-echo over IPv6" has 23 'Hop 1: 2001:db8:1::2 '
wait_for 15 "dns finds the record" code 30 OK
wait_for 15 "dns reports a name that does not exist" code 31 "DNS query error"

echo "== jitter operations"
wait_for 20 "udp-jitter, lost on the way there" has 10 'Loss Source to Destination: (9|10|11) +Loss Destination to Source: 0 '
check "the run counts what was sent and received" has 10 'Sent: 50 +Received: (3[6-9]|40|41) '
check "and shows the jitter of each direction" has 10 'Source to Destination Jitter Min/Avg/Max'
wait_for 20 "udp-jitter over IPv6, lost on the way there" has 11 'Loss Source to Destination: (9|10|11) +Loss Destination to Source: 0 '
wait_for 20 "udp-jitter, lost on the way back" has 12 'Loss Source to Destination: 0 +Loss Destination to Source: (9|10|11) '
wait_for 20 "udp-jitter in a VRF, nothing lost" has 13 'Sent: 50 +Received: 50 '
wait_for 20 "udp-jitter with a codec has a MOS" has 14 'MOS score: [34]\.[0-9][0-9]'
check "and an ICPIF" has 14 'ICPIF\): [0-9]+'
# both routers share this machine's clock: one-way times if the kernel calls it synchronised
if stat 13 | grep -q 'latency one way\|Latency one way'; then ok "one-way delay (the kernel's clock is synchronised)"
else check "no one-way delay without synchronised clocks" has 13 'Latency one-way time: not available'; fi
wait_for 20 "icmp-jitter over IPv4 (time stamps)" code 20 OK
check "icmp-jitter counts" has 20 'Sent: 10 +Received: 10 '
wait_for 20 "icmp-jitter over IPv6" code 21 OK
check "aggregated statistics" sh -c 'bgprouter cli --api '$S1' -c "show ip sla statistics aggregated 10" | tee /dev/stderr | grep -q "Number of successful operations: [1-9]"'
check "the responder counts" sh -c 'bgprouter cli --api '$S2' -c "show ip sla responder" | tee /dev/stderr | grep -q "Number of control messages received: [1-9]"'
check "the responder's firewall still drops other ports" sh -c '! ip netns exec r1 nc -z -w 2 198.51.100.1 5502'

echo "== signed control messages"
conf $S2 "ip sla key-chain SLA" >/dev/null
wait_for 20 "an unsigned request is refused" sh -c '! bgprouter cli --api '$S1' -c "show ip sla statistics 1" | tee /dev/stderr | grep -q "return code: OK"'
check "and counted" sh -c 'bgprouter cli --api '$S2' -c "show ip sla responder" | tee /dev/stderr | grep -q "authentication failures: [1-9]"'
conf $S1 "ip sla key-chain SLA" >/dev/null
wait_for 20 "signed on both sides" code 1 OK
conf $S1 "key chain SLA" " key 1" "  key-string other-key" >/dev/null
wait_for 20 "a wrong key is refused" sh -c '! bgprouter cli --api '$S1' -c "show ip sla statistics 1" | tee /dev/stderr | grep -q "return code: OK"'
conf $S1 "no ip sla key-chain SLA" >/dev/null
conf $S2 "no ip sla key-chain SLA" >/dev/null
wait_for 20 "unsigned again" code 1 OK

echo "== the responder in one VRF"
conf $S2 "ip sla responder vrf blue" >/dev/null
wait_for 20 "the global table gets no answer" sh -c '! bgprouter cli --api '$S1' -c "show ip sla statistics 1" | tee /dev/stderr | grep -q "return code: OK"'
sleep 4
check "VRF blue does" code 3 OK
conf $S2 "no ip sla responder vrf blue" "ip sla responder" >/dev/null
wait_for 20 "everywhere again" code 1 OK

echo "== reactions"
check "operation 41 waits for its trigger" has 41 'Latest operation return code: Unknown'
ip netns exec mid nft add rule inet loss cut ip protocol icmp drop
wait_for 20 "the reaction occurs" sh -c 'bgprouter cli --api '$S1' -c "show ip sla reaction-configuration 40" | tee /dev/stderr | grep -q occurred'
check "it is logged" grep -q 'ip sla threshold occurred' /tmp/r1.log
wait_for 10 "it starts operation 41" code 41 OK
wait_for 10 "the applet runs" grep -q 'applet saw occurred of 40' /tmp/r1.log
if [ $snmp = 1 ]; then
	wait_for 10 "the SNMP notification arrives" grep -q '1\.3\.6\.1\.4\.1\.9\.9\.42\.2\.0\.5' /tmp/traps.log
	check "with the tag" grep -q '9\.9\.42\.1\.2\.1\.1\.3\.40.*core' /tmp/traps.log
else echo "SKIP: SNMP notification (net-snmp could not be installed)"; fi
ip netns exec mid nft flush chain inet loss cut
wait_for 20 "the reaction clears" sh -c 'bgprouter cli --api '$S1' -c "show ip sla reaction-configuration 40" | tee /dev/stderr | grep -q "clear "'
check "the clearing is logged" grep -q 'ip sla threshold cleared' /tmp/r1.log
check "history has the results" sh -c 'bgprouter cli --api '$S1' -c "show ip sla history 40" | tee /dev/stderr | grep -q "^40 .*Timeout"'
wait_for 20 "operation 41 ends after its life" sh -c 'bgprouter cli --api '$S1' -c "show ip sla summary" | tee /dev/stderr | grep "^41 " | grep -vq -i " active"'

echo "== removal"
conf $S1 "no ip sla 40" >/dev/null
check "no ip sla takes its schedule, reactions and triggers along" sh -c '! bgprouter cli --api '$S1' -c "show running-config" | tee /dev/stderr | grep -E "^ip sla.* 40( |\$)"'
conf $S2 "no ip sla responder" "no ip sla responder udp-echo port 5500" "no ip sla responder tcp-connect port 5501" >/dev/null
wait_for 10 "no socket of the responder is left" sh -c '! ip netns exec r2 ss -lnutH | tee /dev/stderr | grep -E ":(1167|5000|5010|5500|5501) "'
[ "$failed" = 0 ] || { echo "---- r1's log"; grep -avE 'level=INFO msg="(configuration change|firewall)' /tmp/r1.log | tail -60; echo "---- counters"; r1 "show logging" | head -20; }
check "no errors in the logs" sh -c '! grep -hE "level=ERROR|panic" /tmp/r1.log /tmp/r2.log'
grep -hE 'level=WARN' /tmp/r1.log /tmp/r2.log | grep -v 'ip sla' | tail -10
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]

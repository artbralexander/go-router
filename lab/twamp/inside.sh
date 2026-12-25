#!/bin/sh
# TWAMP and STAMP with real packets (run by lab/twamp/verify.sh).
#
#   r1 (192.0.2.1, 2001:db8:1::1) --- mid (.2, ::2 | 198.51.100.2, 2001:db8:2::2) --- r2 (198.51.100.1, 2001:db8:2::1)
#   r1 b0 (VRF blue, 203.0.113.1) ------------------------------------------- r2 b0 (VRF blue, 203.0.113.2)
#
# r2 is the TWAMP server and reflector, behind "input-policy drop". mid runs perfSONAR's
# twping against r2 and its twampd for r1, and drops a fixed share of the test packets of one
# port in one direction.
set -u
export PATH=$PATH:/opt/owamp/bin:/opt/owamp/sbin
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
# has N TEXT: the statistics of operation N have a line with TEXT
has() { r1 "show ip sla statistics $1 details" >/tmp/st; cat /tmp/st; grep -Eq "$2" /tmp/st; }
code() { has "$1" "Latest operation return code: $2\$"; }
# shows ROUTER COMMAND TEXT
shows() { $1 "$2" >/tmp/sh 2>&1; cat /tmp/sh; grep -Eq "$3" /tmp/sh; }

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
# one in five toward port 5010 is lost, and one in five from port 5020
ip netns exec mid nft -f - <<'X' || { echo "FAIL: this kernel cannot count packets in nftables (numgen)"; exit 2; }
table inet loss {
  chain transit {
    type filter hook forward priority 0;
    iifname "m1" udp dport 5010 numgen inc mod 5 == 4 counter drop
    iifname "m2" udp sport 5020 numgen inc mod 5 == 4 counter drop
    iifname "m2" udp sport 862 ip dscp ef counter
    iifname "m2" udp sport 862 ip ttl 254 counter
  }
}
X

cat >/tmp/r2.conf <<X
hostname r2
router-id 198.51.100.1
api socket $S2
vrf definition blue
interface a0
 ip address 198.51.100.1 255.255.255.0
 ipv6 address 2001:db8:2::1/64
interface b0
 vrf forwarding blue
 ip address 203.0.113.2 255.255.255.0
ip route 192.0.2.0 255.255.255.0 198.51.100.2
ipv6 route 2001:db8:1::/64 2001:db8:2::2
ip access-list standard CLIENTS
 permit 192.0.2.0 0.0.0.255
 permit 198.51.100.0 0.0.0.255
 permit 203.0.113.0 0.0.0.255
ipv6 access-list CLIENTS6
 permit ipv6 any any
firewall
 input-policy drop
ip sla server twamp
ip sla responder twamp
ip sla responder twamp-light test-session 1 local-ip 198.51.100.1 local-port 5010 remote-ip 192.0.2.1
ip sla responder twamp-light test-session 2 local-ip 198.51.100.1 local-port 5020 remote-ip 192.0.2.1
ip sla responder twamp-light test-session 3 local-ip 2001:db8:2::1 local-port 862 remote-ip 2001:db8:1::1
ip sla responder twamp-light test-session 4 local-ip 203.0.113.2 local-port 862 remote-ip 203.0.113.1 vrf blue
ip sla responder twamp-light test-session 5 local-ip 198.51.100.1 local-port 5030 remote-ip 192.0.2.1 remote-port 6000
X
cat >/tmp/r1.conf <<X
hostname r1
router-id 192.0.2.1
api socket $S1
vrf definition blue
interface a0
 ip address 192.0.2.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
interface b0
 vrf forwarding blue
 ip address 203.0.113.1 255.255.255.0
ip route 198.51.100.0 255.255.255.0 192.0.2.2
ipv6 route 2001:db8:2::/64 2001:db8:1::2
X
op() { # op N "TYPE LINE" ["OPTION"]...
	n=$1
	{
		echo "ip sla $1"
		echo " $2"
		shift 2
		for o in "$@"; do echo "  $o"; done
		echo "  frequency 3"
		echo "  timeout 1000"
		echo "ip sla schedule $n life forever start-time now"
	} >>/tmp/r1.conf
}
op 1 "twamp 198.51.100.1 num-packets 50 interval 10" "tos 184"
op 2 "twamp 2001:db8:2::1 num-packets 50 interval 10"
op 3 "twamp 203.0.113.2 num-packets 20 interval 10" "vrf blue"
op 4 "twamp 192.0.2.2 num-packets 50 interval 10"
op 5 "twamp 2001:db8:1::2 num-packets 20 interval 10"
op 10 "twamp-light 198.51.100.1 5010 num-packets 50 interval 10"
op 11 "twamp-light 198.51.100.1 5020 num-packets 50 interval 10" "request-data-size 1400"
op 12 "twamp-light 2001:db8:2::1 862"
op 13 "twamp-light 203.0.113.2 862" "vrf blue"
op 14 "twamp-light 198.51.100.1 5030 source-port 6000"
op 15 "twamp-light 198.51.100.1 5030 source-port 6001"
cat >>/tmp/r1.conf <<'X'
track 1 ip sla 1
ip sla reaction-configuration 10 react packetLossSD threshold-value 5 2 threshold-type immediate action-type trapOnly
X

ip netns exec r2 bgprouter -config /tmp/r2.conf >/tmp/r2.log 2>&1 &
p2=$!
ip netns exec r1 bgprouter -config /tmp/r1.conf >/tmp/r1.log 2>&1 &
p1=$!
trap 'kill $p1 $p2 2>/dev/null' EXIT
wait_for 40 "r1 is up" r1 "show version" || { tail -20 /tmp/r1.log; exit 1; }
wait_for 40 "r2 is up" r2 "show version" || { tail -20 /tmp/r2.log; exit 1; }
useradd -r twamp 2>/dev/null
mkdir -p /etc/twamp /var/tw && chown twamp /var/tw && printf "testports 18760-19960\n" >/etc/twamp/twamp-server.conf
printf 'limit root with bandwidth=0, disk=0\nassign default root\n' >/etc/twamp/twamp-server.limits
ip netns exec mid twampd -c /etc/twamp -R /var/tw -d /var/tw -U twamp -G twamp -a O -v >/tmp/twampd.log 2>&1

echo "== operations toward bgprouter's server"
wait_for 30 "twamp over IPv4" code 1 OK
check "nothing is lost" has 1 'Sent: 50 +Received: 50 '
check "the jitter of each direction" has 1 'Source to Destination Jitter Min/Avg/Max'
wait_for 15 "twamp over IPv6" code 2 OK
wait_for 15 "twamp in a VRF" code 3 OK
wait_for 10 "a track object follows it" shows r1 "show track 1" 'is Up|Up'
check "the answers have the requested DSCP" sh -c 'ip netns exec mid nft list table inet loss | tee /dev/stderr | grep "dscp ef" | grep -vq "packets 0 "'
check "and leave with TTL 255" sh -c 'ip netns exec mid nft list table inet loss | tee /dev/stderr | grep "ttl 254" | grep -vq "packets 0 "'

echo "== twamp-light"
wait_for 15 "lost on the way there" has 10 'Loss Source to Destination: (9|10|11) +Loss Destination to Source: 0 '
wait_for 15 "lost on the way back, with 1400 octets" has 11 'Loss Source to Destination: 0 +Loss Destination to Source: (9|10|11) '
wait_for 15 "over IPv6, on the port of the server's sessions" code 12 OK
wait_for 15 "in a VRF" code 13 OK
wait_for 15 "from the configured port" code 14 OK
check "another port of that host gets no answer" sh -c '! bgprouter cli --api '$S1' -c "show ip sla statistics 15" | tee /dev/stderr | grep -q "return code: OK"'
wait_for 10 "a reaction to the loss there" shows r1 "show ip sla reaction-configuration 10" occurred
check "the reflector's sessions" shows r2 "show ip sla twamp-light session" 'Test packet received: [1-9]'

echo "== perfSONAR's twping toward bgprouter"
ip netns exec mid tshark -q -i m2 -w /tmp/tw.pcap -f 'port 862' >/tmp/tshark.log 2>&1 &
ts=$!
sleep 3
( sleep 2; r2 "show ip sla twamp connection detail"; r2 "show ip sla twamp session source-ip 198.51.100.2" ) >/tmp/during 2>&1 &
dur=$!
check "twping over IPv4" ip netns exec mid twping -A O -c 100 -i 0.05f -L 1 198.51.100.1
cp /tmp/last /tmp/twping4
check "it lost nothing" grep -Eq '100 sent, 0 lost' /tmp/twping4
wait $dur
check "the connection while it ran" grep -q 'Control State: *Active' /tmp/during
check "and its session" grep -q 'Sender Addr: 198.51.100.2' /tmp/during
check "twping over IPv6, 1000 octets of padding" sh -c 'ip netns exec mid twping -A O -c 20 -i 0.02f -L 1 -s 1000 "[2001:db8:2::1]:862" 2>&1 | tee /dev/stderr | grep -Eq "20 sent, 0 lost"'
check "twping without padding is refused: the answers would be longer" sh -c '! ip netns exec mid twping -A O -c 5 -i 0.02f -L 1 -s 0 198.51.100.1 2>&1 | tee /dev/stderr | grep -q "0 lost"'
sleep 1
kill -TERM $ts # not INT: a shell's background jobs ignore it
( sleep 15; kill -KILL $ts ) 2>/dev/null &
wait $ts 2>/dev/null
tshark -r /tmp/tw.pcap -V >/tmp/tw.txt 2>/tmp/tw.err
check "Wireshark reads the control protocol" grep -qi 'TWAMP-Control\|TwoWay Active Measurement Control' /tmp/tw.txt
check "and finds nothing malformed" sh -c '! grep -n -i -B3 "malformed" /tmp/tw.txt'
check "answers have the size of the questions" sh -c '
	tshark -r /tmp/tw.pcap -Y "udp && ip" -T fields -e udp.srcport -e udp.length 2>/dev/null | awk '"'"'{n[$1==862 ? "a" : "q"]+=$2} END {print n["q"], n["a"]; exit !(n["q"] > 0 && n["q"] == n["a"])}'"'"

echo "== operations toward perfSONAR's twampd"
wait_for 20 "twamp over IPv4" code 4 OK
check "nothing is lost" has 4 'Sent: 50 +Received: 50 '
wait_for 20 "twamp over IPv6" code 5 OK

echo "== who may ask"
conf $S2 "ip sla server twamp" " access-group CLIENTS" >/dev/null
sleep 4
check "a client the list permits" code 1 OK
wait_for 15 "IPv6 is not in the list" code 2 "No connection"
conf $S2 "ip access-list standard CLIENTS" " no permit 192.0.2.0 0.0.0.255" >/dev/null
wait_for 15 "a client taken off the list" code 1 "No connection"
check "it is counted" shows r2 "show ip sla twamp connection requests" 'Connections refused: [1-9]'
conf $S2 "ip sla server twamp" " no access-group CLIENTS" " vrf blue" >/dev/null
sleep 5
check "in VRF blue only: the global table gets no answer" sh -c '! bgprouter cli --api '$S1' -c "show ip sla statistics 1" | tee /dev/stderr | grep -q "return code: OK"'
check "VRF blue does" code 3 OK
check "light sessions go on" code 14 OK
conf $S2 "ip sla server twamp" " no vrf blue" " port 8620" >/dev/null
conf $S1 "no ip sla 1" "ip sla 1" " twamp 198.51.100.1 control-port 8620" "  frequency 3" "  timeout 1000" "ip sla schedule 1 life forever start-time now" >/dev/null
wait_for 20 "another control port" code 1 OK

echo "== removal"
conf $S2 "no ip sla responder twamp" >/dev/null
check "the server alone says what is missing" shows r2 "show ip sla twamp connection requests" 'Reason: .*responder twamp'
check "and closes its port" sh -c '! ip netns exec r2 ss -lntH | tee /dev/stderr | grep -E ":8620 "'
conf $S2 "no ip sla server twamp" "no ip sla responder twamp-light test-session 1" "no ip sla responder twamp-light test-session 2" \
	"no ip sla responder twamp-light test-session 3" "no ip sla responder twamp-light test-session 4" "no ip sla responder twamp-light test-session 5" >/dev/null
wait_for 10 "no socket is left" sh -c '! ip netns exec r2 ss -lnutH | tee /dev/stderr | grep -E ":(862|8620|5010|5020|5030) "'
[ "$failed" = 0 ] || { echo "---- r1's log"; grep -av 'level=INFO' /tmp/r1.log | tail -30; echo "---- r2's log"; grep -av 'level=INFO msg="configuration' /tmp/r2.log | tail -30; echo "---- twampd"; tail -20 /tmp/twampd.log; r1 "show ip sla statistics"; r2 "show ip sla twamp session"; }
check "no errors in the logs" sh -c '! grep -hE "level=ERROR|panic" /tmp/r1.log /tmp/r2.log'
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]

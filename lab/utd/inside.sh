#!/bin/bash
# Runs inside the container of lab/utd/verify.sh.
#
#   h1 (10.1.0.10, 2001:db8:1::10) --eth1-- router --eth2, NAT-- srv (203.0.113.80, 2001:db8:80::80)
#   h2 (10.4.0.10) --eth4, vrf red-- router --eth5, vrf red-- srv2 (203.0.113.80)
set -u
pass=0
failed=0
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/tmp/check.out 2>&1; then ok "$name"; else bad "$name"; head -5 /tmp/check.out | cut -c1-300; fi; }
wait_for() {
	local secs=$1 name=$2 i=0; shift 2
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/tmp/check.out 2>&1; then ok "$name"; return 0; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"; head -5 /tmp/check.out | cut -c1-300
}
cli() { bgprouter cli -c "$1"; }
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli >/tmp/conf.out 2>&1; grep '^%' /tmp/conf.out; true; }
status() { cli "show utd engine standard status"; }
is() { status | head -1 | grep -q "detection: $1\$"; }
says() { status | grep -q -- "$1"; }
events() { cli "show utd engine standard logging events" | grep -A1 -- "$1" | grep -q -- "${2:-}"; }
engine() { status | sed -n 's/^  Process \([0-9]*\),.*/\1/p'; }
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

leg() { # leg NS PORT DEV ADDR...
	local ns=$1 port=$2 dev=$3 a; shift 3
	ip link add "$port" type veth peer name "$dev" netns "$ns"
	ip link set dev "$port" up
	ip -n "$ns" link set dev "$dev" up
	for a in "$@"; do case $a in *:*) ip -n "$ns" addr add "$a" dev "$dev" nodad ;; *) ip -n "$ns" addr add "$a" dev "$dev" ;; esac; done
}
for n in h1 srv h2 srv2; do ip netns add $n; ip -n $n link set lo up; ip netns exec $n sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0; done
leg h1 eth1 eth0 10.1.0.10/24 2001:db8:1::10/64
leg srv eth2 eth0 10.2.0.2/24 2001:db8:2::2/64
leg h2 eth4 eth0 10.4.0.10/24
leg srv2 eth5 eth0 10.5.0.2/24
ip -n h1 route add default via 10.1.0.1
ip -n h1 -6 route add default via 2001:db8:1::1
ip -n srv addr add 203.0.113.80/32 dev lo
ip -n srv addr add 2001:db8:80::80/128 dev lo nodad
ip -n srv -6 route add default via 2001:db8:2::1
ip -n h2 route add default via 10.4.0.1
ip -n srv2 addr add 203.0.113.80/32 dev lo
ip -n srv2 route add default via 10.5.0.1
mkdir -p /tmp/www
for f in page lab-watch lab-block lab-major; do echo "$f" >/tmp/www/$f; done
for n in srv srv2; do ip netns exec $n busybox-extras httpd -p 80 -h /tmp/www; ip netns exec $n nc -lk -p 7 -e cat & ip netns exec $n iperf3 -s -D >/dev/null; done

cat >/tmp/lab.rules <<'EOR'
alert http any any -> any any (msg:"LAB watch"; http.uri; content:"lab-watch"; sid:1000001; rev:1;)
drop http any any -> any any (msg:"LAB block"; http.uri; content:"lab-block"; sid:1000002; rev:1;)
alert http any any -> any any (msg:"LAB major"; http.uri; content:"lab-major"; classtype:trojan-activity; metadata:signature_severity Major, confidence High; sid:1000003; rev:1;)
alert http any any -> any any (msg:"LAB minor"; http.uri; content:"page"; metadata:signature_severity Minor; sid:1000004; rev:1;)
drop tcp any any -> any 7 (msg:"LAB late"; flow:established,to_server; content:"lab-late"; sid:1000005; rev:1;)
EOR
cp /tmp/lab.rules /tmp/use.rules

cat >/tmp/r.conf <<'EOC'
router-id 10.1.0.1
vrf definition red
!
access-list 1 permit 10.1.0.0 0.0.0.255
firewall
 acceleration flowtable
!
ip nat inside source list 1 interface eth2 overload
interface eth1
 ip address 10.1.0.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
 ip nat inside
 firewall acceleration flowtable
interface eth2
 ip address 10.2.0.1 255.255.255.0
 ipv6 address 2001:db8:2::1/64
 ip nat outside
 firewall acceleration flowtable
interface eth4
 vrf forwarding red
 ip address 10.4.0.1 255.255.255.0
interface eth5
 vrf forwarding red
 ip address 10.5.0.1 255.255.255.0
!
ip route 203.0.113.0 255.255.255.0 10.2.0.2
ip route vrf red 203.0.113.0 255.255.255.0 10.5.0.2
ipv6 route 2001:db8:80::/64 2001:db8:2::2
EOC
start() { bgprouter -config /tmp/r.conf >>/tmp/router.log 2>&1 & pid=$!; local i=0; until cli "show version" >/dev/null 2>&1 || [ $i -gt 30 ]; do sleep 1; i=$((i + 1)); done; }
trap 'kill $pid 2>/dev/null' EXIT
start
get() { ip netns exec "${NS:-h1}" curl -s -m "${T:-5}" -o /dev/null "http://${S:-203.0.113.80}/$1"; }
blocked() { ! get "$1"; }
pings() { ip netns exec h1 ping -q -i 0.05 -c "$1" 203.0.113.80 | sed -n 's/.* \([0-9]*\) received.*/\1/p'; }
offloaded() { conntrack -L 2>/dev/null | grep 203.0.113.80 | grep -q OFFLOAD; }
long() { # long WORD: a connection to an echo server that has been offloaded, if that is possible, before it says WORD
	{ head -c 300000 /dev/zero | tr '\0' 'x'; sleep 3; printf '%s\n' "$1"; sleep 2; } | ip netns exec h1 timeout 8 nc 203.0.113.80 7 >/tmp/long.out
}

wait_for 30 "the server answers (precondition)" get page
wait_for 10 "and over IPv6" env S='[2001:db8:80::80]' bash -c 'ip netns exec h1 curl -s -m 5 -o /dev/null "http://$S/page"'
[ "$failed" -eq 0 ] || { tail -5 /tmp/router.log; exit 2; }
NS=h2 check "and in the VRF" get page
check "without configuration nothing is there" sh -c '! nft list tables | grep -q bgprouter_utd && ! pidof suricata && bgprouter cli -c "show utd engine standard status" | grep -q "detection: off"'
fl=
ip netns exec h1 iperf3 -c 203.0.113.80 -t 3 >/dev/null 2>&1 &
sleep 1.5
if offloaded; then fl=1; ok "without inspection a connection is offloaded (precondition of a later check)"; else echo "  SKIP this kernel offloads nothing: $(cli "show firewall acceleration" | grep -i flowtable | head -2)"; fi
wait $!

echo "== detection =="
t0=$(date +%s)
conf "utd engine standard" "logging syslog" "memory-limit 512" "cpu-threads 2" "threat-inspection" "signature update LAB" "file /tmp/use.rules" \
	"utd" "engine standard" "interface eth1" "utd enable" "interface eth4" "utd enable"
wait_for 90 "the engine runs" is running
echo "  ($(($(date +%s) - t0)) s after the configuration)"
check "as a user without rights, with the router's limits" sh -c 'p=$(pidof suricata | tr " " "\n" | tail -1); grep "^Uid:.965" /proc/$p/status && grep -q 1000 /proc/$p/oom_score_adj && grep "^CapEff:.0000000000001000" /proc/$p/status'
check "it holds four signatures: the policy leaves the minor one out" says "Signatures: 4 in use"
get lab-watch; get lab-block; get page
wait_for 10 "an alert, with the inside address although there is NAT" events "LAB watch" "10.1.0.10:.* -> 203.0.113.80:80"
wait_for 5 "a drop signature only alerts in detection" events "alert .*LAB block"
check "and the page came" get lab-block
S='[2001:db8:80::80]' get lab-major
wait_for 10 "an alert over IPv6" events "LAB major" "2001:db8:1::10"
NS=h2 get lab-watch
wait_for 10 "an alert from a VRF" events "LAB watch" "10.4.0.10"
check "alerts are in the log" grep -q "intrusion detection: alert: LAB watch" /tmp/router.log
if [ -n "$fl" ]; then
	check "the interface says why it is not offloaded" sh -c 'bgprouter cli -c "show firewall acceleration" | grep -q "intrusion detection"'
	cli "clear utd engine standard logging events" >/dev/null
	long lab-late
	wait_for 10 "what comes late in a long connection is still seen" events "LAB late" "10.1.0.10"
fi

echo "== protection =="
conf "utd engine standard" "threat-inspection" "threat protection"
sleep 1
check "traffic passes while the engine starts" get page
wait_for 90 "the engine runs" is running
check "a page without a threat" get page
check "a request with a drop signature is stopped" blocked lab-block
check "one of severity major found with high confidence, too" blocked lab-major
check "a signature that says nothing about severity only alerts" get lab-watch
S='[2001:db8:80::80]' check "stopped over IPv6" blocked lab-block
NS=h2 check "stopped in the VRF" blocked lab-block
wait_for 10 "the event says drop" events "drop .*LAB block" "10.1.0.10"
check "the alert does not" events "alert .*LAB watch"
if [ -n "$fl" ]; then
	long harmless
	check "a word late in a long connection passes" grep -q harmless /tmp/long.out
	long lab-late
	check "and is stopped when it should be" sh -c '[ $(wc -c </tmp/long.out) -ge 300000 ] && ! grep -q lab-late /tmp/long.out'
fi
conf "utd engine standard" "threat-inspection" "signature id 1000002 disable"
wait_for 60 "a signature that is turned off: its page comes again" get lab-block
conf "utd engine standard" "threat-inspection" "no signature id 1000002 disable"
wait_for 60 "and not any more when it is on again" blocked lab-block
check "without a new start of the engine" says "Ended by itself: 0 times"

echo "== the engine fails =="
p=$(engine); kill -9 "$p"
n=$(pings 40)
check "killed: no ping is lost ($n of 40)" [ "$n" = 40 ]
check "threats pass meanwhile, or it is back already" sh -c 'bgprouter cli -c "show utd engine standard status" | grep -q "Ended by itself: 1 times"'
wait_for 60 "it is started again" is running
check "and stops threats again" blocked lab-block
p=$(engine); kill -STOP "$p"
t0=${EPOCHREALTIME/./}
while kill -0 "$p" 2>/dev/null && [ $(((${EPOCHREALTIME/./} - t0) / 1000000)) -le 60 ]; do get page; sleep 0.2; done
echo "  (stopped with SIGSTOP; killed after $(((${EPOCHREALTIME/./} - t0) / 1000)) ms)"
wait_for 5 "hung: it is found and killed" says "it hung"
wait_for 20 "and traffic passes" get page
wait_for 60 "it is started again" is running
box=$(ls -d /sys/fs/cgroup/bgprouter-utd-* /run/bgprouter/utd/cgroup/bgprouter-utd-* 2>/dev/null | head -1)
if [ -n "$box" ]; then
	echo 20M >"$box/memory.max"
	for _ in 1 2 3; do get page; done
	wait_for 20 "out of memory in its control group: said so" says "memory limit"
	wait_for 90 "and it is started again" is running
else
	echo "  SKIP no control group with a memory limit here: the router looks every second instead"
fi
get page; get page
check "the router itself did not stop" kill -0 $pid

echo "== fail close =="
conf "utd" "engine standard" "fail close"
wait_for 90 "the engine runs" is running
check "traffic passes" get page
kill -9 "$(engine)"
T=1 check "killed: nothing passes" blocked page
NS=h2 T=1 check "nor in the VRF" blocked page
wait_for 60 "until it runs again" get page
conf "utd" "engine standard" "no fail close"
wait_for 90 "fail open again" is running

echo "== signatures =="
r() { says "Ended by itself: $1 times"; }
p=$(engine)
echo "<html>no rules</html>" >/tmp/use.rules
wait_for 30 "a file that is no rule set is refused" sh -c 'bgprouter cli -c "show utd engine standard signature update status" | grep -q "State: stale"'
check "those in use stay" blocked lab-block
{ cat /tmp/lab.rules; for i in $(seq 20); do echo "alert http any any -> any any (msg:\"LAB more\"; content:\"lab-more-$i\"; sid:10001$i;)"; done; echo 'alert http any any -> any any (msg:"LAB broken"; labnosuchkeyword:1; sid:1000099;)'; } >/tmp/use.rules
wait_for 60 "one that the engine does not know is left out" says "1 refused by the engine"
wait_for 20 "the others are used" says "Signatures: 24 in use"
echo 'alert http any any -> any any (msg:"LAB broken"; labnosuchkeyword:1; sid:1000099;)' >/tmp/use.rules
wait_for 60 "only broken ones are refused" says "Newer ones are not used: the engine refuses 1 of 1"
check "those in use stay, in the same engine ($p, $(engine))" [ "$(engine)" = "$p" ]
check "and work" blocked lab-block
cp /tmp/lab.rules /tmp/use.rules
wait_for 60 "good ones are used again" says "Signatures: 4 in use"

echo "== the router ends =="
cli "write memory" >/dev/null 2>&1
e=$(engine)
kill -9 $pid; sleep 1
check "the engine does not outlive the router" sh -c "! kill -0 $e"
check "traffic passes without the router and the engine" get page
rm -f /tmp/use.rules
start
wait_for 60 "after a crash it starts with the signatures of before, without their source" is running
check "and stops threats" blocked lab-block
cp /tmp/lab.rules /tmp/use.rules
cli "show utd engine standard status"; cli "show utd engine standard statistics"

bench() { # bench NAME
	local a l
	sleep 2
	a=$(ip netns exec h1 iperf3 -c 203.0.113.80 -t 10 -O 1 -J | tr -d ' \t\n' | sed 's/.*"sum_received":{[^}]*"bits_per_second":\([0-9]*\).*/\1/')
	b=$(ip netns exec h1 iperf3 -c 203.0.113.80 -t 10 -O 1 -P 8 -J | tr -d ' \t\n' | sed 's/.*"sum_received":{[^}]*"bits_per_second":\([0-9]*\).*/\1/')
	l=$(ip netns exec h1 ping -q -i 0.002 -c 2000 203.0.113.80 | sed -n 's/^rtt [^=]*= //p')
	echo "  BENCH $1: $((a / 1000000)) Mbit/s one connection, $((b / 1000000)) Mbit/s eight; ping min/avg/max/mdev $l; $(status | grep Memory: | sed 's/, limit.*//;s/ *//')"
}
many() { cat /tmp/lab.rules; awk -v n="$1" 'BEGIN { srand(7); for (i = 0; i < n; i++) { w = ""; for (j = 0; j < 14; j++) w = w sprintf("%c", 97 + int(rand() * 26)); printf "alert http any any -> any any (msg:\"LAB many %d\"; flow:established,to_server; http.%s; content:\"%s\"; sid:%d;)\n", i, (i % 2 ? "uri" : "user_agent"), w, 2000000 + i } }'; }
if [ "${BENCH:-}" = bench ]; then
	echo "== measurements: $(nproc) CPUs, $(sed -n 's/^model name.*: //p' /proc/cpuinfo | head -1), 2 threads =="
	conf "utd engine standard" "memory-limit 1100"
	for n in 0 10000 30000; do
		many $n >/tmp/use.rules
		t0=$(date +%s)
		sleep 12
		for _ in $(seq 300); do is running && says "Signatures: $((n + 4)) in use" && ! says "loads new\|checks new" && break; sleep 1; done
		echo "  $n more signatures: in use after $(($(date +%s) - t0)) s"; status | grep -E "^Signatures|Memory|not used"
		conf "utd engine standard" "threat-inspection" "threat protection"; sleep 3; for _ in $(seq 300); do is running && break; sleep 1; done
		bench "protection, $((n + 4)) signatures"
		t0=$(date +%s); conf "utd engine standard" "threat-inspection" "threat detection"; sleep 3; for _ in $(seq 300); do is running && break; sleep 1; done
		echo "  engine started in $(($(date +%s) - t0)) s"
		bench "detection, $((n + 4)) signatures"
		cli "show utd engine standard statistics" | sed -n 1,4p
	done
fi

echo "== removal =="
conf "interface eth1" "no utd enable" "interface eth4" "no utd enable"
check "without an interface there is no engine and no table" sh -c 'sleep 1; ! pidof suricata && ! nft list tables | grep -q bgprouter_utd'
[ "${BENCH:-}" != bench ] || { bench "flowtable, no inspection"; conf "interface eth1" "no firewall acceleration flowtable" "interface eth2" "no firewall acceleration flowtable"; bench "no flowtable, no inspection"; }
check "no error in the router's log" sh -c '! grep -E "ERROR|recovered from a panic" /tmp/router.log'

grep -E 'the engine is stopped|uses the new' /tmp/router.log | cut -c1-260
grep -E 'WARN|ERROR' /tmp/router.log | sed 's/^[^ ]* [^ ]* //;s/time=[^ ]* //' | sort | uniq -c | sort -rn | head -30 | cut -c1-260
echo
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]

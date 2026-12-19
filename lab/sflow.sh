#!/bin/sh
# sFlow v5 agent with real traffic; tcpdump in the collector's namespace decodes the
# datagrams (an independent decoder). Run in an isolated router container (in your
# private Docker daemon):
#   docker run -i --rm --network none --privileged --entrypoint sh bgplab-gorouter -s < lab/sflow.sh
#
#   h1 (10.1.0.10) --eth1-- router --eth2-- h2 (10.2.0.10)
#                             \--eth3-- col (192.0.2.2, the collector; later in vrf mgmt)
set -u
pass=0
failed=0
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
wait_for() {
	secs=$1 name=$2; shift 2
	i=0
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/dev/null 2>&1; then ok "$name"; return 0; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"
}
cli() { bgprouter cli -c "$1"; }
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli >/dev/null; }
sysctl -qw net.ipv4.ip_forward=1

host() { # host NAME PORT ADDR GW
	ip netns add "$1"
	ip link add "$2" type veth peer name eth0 netns "$1"
	ip link set "$2" up
	ip -n "$1" link set lo up
	ip -n "$1" link set eth0 up
	ip -n "$1" addr add "$3" dev eth0
	ip -n "$1" route add default via "$4"
}
host h1 eth1 10.1.0.10/24 10.1.0.1
host h2 eth2 10.2.0.10/24 10.2.0.1
host col eth3 192.0.2.2/24 192.0.2.1

cat >/tmp/r.conf <<'EOF'
router-id 192.0.2.1
interface eth1
 ip address 10.1.0.1 255.255.255.0
interface eth2
 ip address 10.2.0.1 255.255.255.0
interface eth3
 ip address 192.0.2.1 255.255.255.0
sflow collector-ip 192.0.2.2
sflow sampling-rate 10
sflow counter-poll-interval 2
sflow agent-ip 192.0.2.1
sflow data-source interface eth1
EOF
ip netns exec col tcpdump -l -nvv -i eth0 udp port 6343 >/tmp/col.txt 2>/dev/null &
tdpid=$!
sleep 1
bgprouter -config /tmp/r.conf >/tmp/router.log 2>&1 &
pid=$!
trap 'kill -TERM $pid $tdpid 2>/dev/null' EXIT
i=0
until cli "show version" >/dev/null 2>&1 || [ $i -gt 30 ]; do sleep 1; i=$((i + 1)); done

flows() { grep -c 'flow sample' /tmp/col.txt; }
echo "== sampling on eth1 =="
wait_for 15 "show sflow: running, eth1 a data source" sh -c 'bgprouter cli -c "show sflow" | grep -E "^  eth1 +ifindex"'
wait_for 10 "the collector decodes sFlow v5 counter samples from agent 192.0.2.1" sh -c 'grep -q "sFlowv5, IPv4 agent 192.0.2.1" /tmp/col.txt && grep -q "counter sample" /tmp/col.txt'
idx=$(cat /sys/class/net/eth1/ifindex)
check "the counter samples are eth1's (ifindex $idx, generic counters)" sh -c "grep -q 'ifindex $idx, iftype 6' /tmp/col.txt"
before=$(flows)
ip netns exec h1 ping -q -c 400 -i 0.01 -s 200 10.2.0.10 >/dev/null 2>&1
sleep 2
n=$(( $(flows) - before ))
echo "     400 echo requests through eth1 at 1 in 10: $n flow samples ($(bgprouter cli -c "show sflow" | grep Datagrams))"
# the replies leave through eth1 and are not sampled: 800 frames would give about 80
check "about one in ten received packets is sampled (20-65)" [ "$n" -ge 20 ] && [ "$n" -le 65 ]
check "the flow samples carry rate 10 and input ifindex $idx" sh -c "grep 'flow sample' /tmp/col.txt | grep -q 'rate 10, pool [0-9]*, drops 0, input $idx output 0'"
check "the raw header record holds the frame length (246 = 242 + FCS)" sh -c 'grep -q "protocol Ethernet (1), length 246, stripped bytes 4" /tmp/col.txt || grep -q "length 246, stripped bytes 4" /tmp/col.txt'
before=$(flows)
ip netns exec h2 ping -q -c 200 -i 0.01 10.2.0.1 >/dev/null 2>&1
sleep 2
n=$(( $(flows) - before ))
echo "     200 echo requests from h2 to the router (eth2 is not a data source): $n"
check "traffic on eth2 is not sampled (< 3)" [ "$n" -lt 3 ]
check "show sflow counts samples and datagrams" sh -c 'bgprouter cli -c "show sflow" | grep -Eq "Datagrams sent [1-9][0-9]*, flow samples [1-9]"'
check "/api/sflow" sh -c 'bgprouter api /api/sflow | grep -q "\"sampling_rate\": *10"'

echo "== collector in a VRF (live change) =="
conf "vrf definition mgmt" "exit" "interface eth3" "vrf forwarding mgmt" "ip address 192.0.2.1 255.255.255.0" "exit" \
	"sflow collector-ip 192.0.2.2 vrf mgmt"
wait_for 15 "show sflow names vrf mgmt" sh -c 'bgprouter cli -c "show sflow" | grep -q "vrf mgmt"'
check "the global table has no route to the collector" sh -c '! ip route get 192.0.2.2 2>/dev/null | grep -q eth3'
before=$(flows)
ip netns exec h1 ping -q -c 200 -i 0.01 10.2.0.10 >/dev/null 2>&1
sleep 3
check "samples still reach the collector through vrf mgmt" [ "$(flows)" -gt "$before" ]

echo "== removal =="
conf "no sflow data-source interface eth1"
wait_for 10 "without a data source the agent stops" sh -c 'bgprouter cli -c "show sflow" | grep -q "not running"'
sleep 3
c1=$(grep -c sFlowv5 /tmp/col.txt)
ip netns exec h1 ping -q -c 100 -i 0.01 10.2.0.10 >/dev/null 2>&1
sleep 3
check "no more datagrams" [ "$(grep -c sFlowv5 /tmp/col.txt)" = "$c1" ]

echo "== shutdown =="
kill -TERM "$pid"
wait "$pid"
trap - EXIT
kill $tdpid 2>/dev/null
check "no error in the log" sh -c '! grep -E "level=ERROR" /tmp/router.log'
grep -E 'WARN|ERROR' /tmp/router.log | head -20
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]

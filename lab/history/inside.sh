#!/bin/bash
# Runs inside the container of lab/history/verify.sh.
#
#   nb (FRR: BGP AS 65002, traffic) --eth1-- router --eth2-- tr (in vrf mgmt)
#                                            router --eth4-- isp (a WAN uplink, probed)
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
q() { python3 /lab/history/q.py "$@"; }
status() { curl -s --unix-socket /run/bgprouter/api.sock http://r/api/history; }
field() { status | python3 -c 'import json, sys; print(json.load(sys.stdin).get(sys.argv[1], ""))' "$1"; }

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
host nb eth1 10.1.0.2/24 10.1.0.1
host tr eth2 192.0.2.2/24 192.0.2.1
host isp eth4 203.0.113.1/24 203.0.113.2

cat >/tmp/frr.conf <<'X'
hostname nb
router bgp 65002
 bgp router-id 10.0.0.2
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor 10.1.0.1 remote-as 65001
 neighbor 10.1.0.1 timers 3 9
 neighbor 10.1.0.1 timers connect 2
 address-family ipv4 unicast
  network 198.51.100.0/24
X
mkdir -p /run/frr && chown frr:frr /run/frr /tmp/frr.conf
frr() { for b in /usr/lib/frr /usr/sbin; do [ -x "$b/$1" ] && ip netns exec nb "$b/$1" -d -A 127.0.0.1 -f /tmp/frr.conf -i "/run/frr/$1.pid" >"/tmp/$1.log" 2>&1 && return; done; }
frr zebra; sleep 1; frr bgpd

cat >/tmp/r.conf <<'X'
hostname edge1
router-id 10.0.0.1
username admin secret adminpw
ip http server 10.1.0.1:8088
vrf definition mgmt
interface eth1
 description to the neighbor
 ip address 10.1.0.1 255.255.255.0
interface eth2
 vrf forwarding mgmt
 ip address 192.0.2.1 255.255.255.0
interface eth4
 ip address 203.0.113.2 255.255.255.0
router bgp 65001
 neighbor 10.1.0.2 remote-as 65002
 neighbor 10.1.0.2 description transit
ip sla 1
 icmp-echo 203.0.113.1
  frequency 2
  timeout 500
ip sla schedule 1 life forever start-time now
track 1 ip sla 1 reachability
wan uplink ISP1
 interface eth4
 ip next-hop 203.0.113.1
 track 1
history
 save-interval 30
 exclude interface tun*
X
start_router() {
	bgprouter -config /tmp/r.conf >>/tmp/router.log 2>&1 &
	pid=$!
	local i=0
	until cli "show version" >/dev/null 2>&1 || [ $i -gt 30 ]; do sleep 1; i=$((i + 1)); done
}
start_router
rx() { cat /sys/class/net/eth1/statistics/rx_bytes; }
flood() { # flood NETNS TO SECONDS: about 1 MB a second of UDP
	ip netns exec "$1" python3 -c '
import socket, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
end = time.time() + float(sys.argv[2])
while time.time() < end:
    for _ in range(10):
        s.sendto(b"x" * 1000, (sys.argv[1], 9))
    time.sleep(0.01)' "$2" "$3"
}

echo "== what is recorded =="
wait_for 90 "the BGP session is up, with its prefix" q "group=bgp&range=5m" 's("bgp-up", "10.1.0.2").have[-1] == 1 and s("bgp-prefixes", "10.1.0.2").have[-1] == 1 and s("bgp-up", "10.1.0.2").label == "transit"'
wait_for 30 "CPU, memory, connections and routes" q "range=5m" 'all(s(m).have for m in ("cpu", "memory")) and 0 < s("memory").have[-1] < 100 and s("routes", "default").have[-1] >= 3'
wait_for 30 "round trip time and loss of the probe, named after its uplink" q "group=ip-sla&range=5m" '0 < s("sla-rtt", "1").have[-1] < 100 and s("sla-loss", "1").have[-1] == 0 and "uplink ISP1" in s("sla-rtt", "1").label'
wait_for 30 "the interface of a VRF is found by the VRF" q "group=interface&vrf=mgmt&range=5m" 's("rx-bps", "eth2").have and not s("rx-bps", "eth1").have'

check "the kernel's fallback tunnel devices are left out" q "group=interface&range=5m" 'not any(x["object"] in ("gre0", "sit0", "tunl0", "ip6tnl0") for x in d["series"])'

echo "== traffic: the graph against the kernel's counter =="
sleep 12 # an idle step before
t0=$(date +%s); b0=$(rx)
flood nb 10.1.0.1 35
sleep 22; b1=$(rx)
echo "     $((b1 - b0)) bytes in the kernel, recorded $(q "metric=rx-bps&object=eth1&from=$t0&to=$(date +%s)" 'int(total("rx-bps", "eth1") / 8)')"
check "the recorded rate adds up to the bytes received (5 %)" q "metric=rx-bps&object=eth1&from=$t0&to=$(date +%s)" "abs(total('rx-bps', 'eth1') / 8 - $((b1 - b0))) < 0.05 * $((b1 - b0))"
cli "show history interface eth1 last 10m" | tee /tmp/graph.out
check "show history interface draws it" sh -c 'grep -q "Input rate (to the neighbor), last 10m" /tmp/graph.out && grep -q "M |.*#" /tmp/graph.out'
check "show processes cpu history" sh -c 'bgprouter cli -c "show processes cpu history" | grep -q "last 72 hours"'

echo "== a device is made anew: its counters start at 0 =="
peak=$(q "metric=rx-bps&object=eth2&range=10m" 'max(s("rx-bps", "eth2").max, key=lambda v: v or 0) or 1')
flood tr 192.0.2.1 12
ip link del eth2; sleep 1
ip link add eth2 type veth peer name eth0 netns tr; ip link set eth2 up; ip -n tr link set eth0 up; ip -n tr addr add 192.0.2.2/24 dev eth0
wait_for 45 "it is recorded again" q "metric=rx-bps&object=eth2&range=1m" 's("rx-bps", "eth2").have and s("rx-bps", "eth2").avg[-2] is not None'
check "no spike: at most the 10 Mbit/s that were sent" q "metric=rx-bps&object=eth2&range=10m" 'max(s("rx-bps", "eth2").have) < 12e6'

echo "== failures are in the graphs and marked =="
ip -n nb link set eth0 down; ip -n isp link set eth0 down
wait_for 60 "BGP down, with a mark" q "group=bgp&range=5m" 's("bgp-up", "10.1.0.2").have[-1] == 0 and ev("bgp", False)'
wait_for 30 "the link, the probe and the uplink too" q "range=5m" 'ev("link", False) and ev("ip-sla", False) and ev("uplink", False) and s("sla-loss", "1").have[-1] == 100 and s("uplink-up", "ISP1").have[-1] == 0'
wait_for 25 "no round trip time is a gap, not zero" q "metric=sla-rtt&range=5m" 's("sla-rtt", "1").avg[-2] is None and min(s("sla-rtt", "1").have) > 0'
ip -n nb link set eth0 up; ip -n isp link set eth0 up; ip -n nb route replace default via 10.1.0.1; ip -n isp route replace default via 203.0.113.2
wait_for 90 "all of it up again" q "range=5m" 'ev("bgp", True) and ev("uplink", True) and s("bgp-up", "10.1.0.2").have[-1] == 1 and s("uplink-up", "ISP1").have[-1] == 1'
cli "show history events" | tee /tmp/events.out
check "show history events" grep -q "BGP neighbor 10.1.0.2 is down" /tmp/events.out

echo "== the web UI's requests =="
web() { ip netns exec nb curl -s -o /tmp/web.out -w '%{http_code}' "$@"; }
check "page and script" sh -c "ip netns exec nb curl -s -u admin:adminpw http://10.1.0.1:8088/ | grep -q 'src=\"history.js\"' && ip netns exec nb curl -s -u admin:adminpw http://10.1.0.1:8088/history.js | grep -q loadHistory"
check "data with a login" test "$(web -u admin:adminpw 'http://10.1.0.1:8088/api/history/data?metric=cpu')" = 200
check "none without" test "$(web 'http://10.1.0.1:8088/api/history/data?metric=cpu')" = 401
check "clearing is for the CLI only" test "$(web -u admin:adminpw -H 'X-Requested-With: x' -X POST 'http://10.1.0.1:8088/api/history/clear')" = 403

echo "== restart =="
f=/var/lib/bgprouter/history.db
check "nothing was written to disk so far" test ! -e $f
n=$(q "metric=cpu&range=15m" 'len(s("cpu").have)') # all of them must be there after the restart
kill -TERM "$pid"; wait "$pid"
check "saved at the orderly stop" test -s $f
ls -l $f
sleep 15
start_router
wait_for 40 "old and new values with a gap between" q "metric=cpu&range=15m" 'old("cpu") >= '"$n"' > 5 and s("cpu").avg[-2] is not None and None in s("cpu").avg[-8:-1] and len(ev("start")) == 2'
check "show history: saved, and since when" sh -c 'bgprouter cli -c "show history" | tee /tmp/h.out; grep -q "Saved to disk every 30 minutes, last 20" /tmp/h.out && grep -q "Recorded from 20" /tmp/h.out'
kill -9 "$pid"; wait "$pid" 2>/dev/null
start_router
wait_for 40 "after a crash: what was saved before" q "metric=cpu&range=15m" 'len(ev("start")) >= 2 and old("cpu") >= '"$n"' > 5'
kill -9 "$pid"; wait "$pid" 2>/dev/null
head -c $(($(stat -c %s $f) / 2)) $f >/tmp/half; cat /tmp/half >$f
start_router
check "a damaged file: a warning, and the router runs" sh -c 'grep -q "history: the saved history cannot be used" /tmp/router.log && bgprouter cli -c "show history" | grep -q "^Recording"'
wait_for 40 "and records" q "metric=cpu&range=1m" 's("cpu").have'

echo "== limits and removal =="
# a rate needs two readings, one more than the CPU load above
wait_for 40 "a rate of eth1 to keep" q "metric=rx-bps&range=1m" 's("rx-bps", "eth1").have'
conf history "max-series 50" "exclude interface eth*"
check "max-series" test "$(field max_series)" = 50
sleep 21
check "excluded interfaces get no new values" q "metric=rx-bps&range=1m" 's("rx-bps", "eth1").have and all(v is None for x in d["series"] if x["object"].startswith("eth") for v in x["avg"][-2:])'
cli "clear history" >/dev/null
check "clear history" q "range=1h" 'len(s("rx-bps", "eth1").have) == 0'
check "and the file" test ! -e $f
conf "no history"
check "no history: gone from the configuration" sh -c '! bgprouter cli -c "show running-config" | grep -q "^history"'
check "nothing recorded" test "$(field configured)" = False
check "show history says so" sh -c 'bgprouter cli -c "show history" | grep -q "not configured"'
kill -TERM "$pid"; wait "$pid"
check "no error and no panic in the log" sh -c '! grep -E "level=ERROR|panic" /tmp/router.log'
if [ "$failed" -ne 0 ]; then echo "--- router log"; grep -E 'WARN|ERROR|history' /tmp/router.log | tail -30 | cut -c1-300; fi
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]

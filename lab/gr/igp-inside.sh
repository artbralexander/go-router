#!/bin/bash
# Runs in the bgplab-gr container (lab/gr/igp.sh). FRR in the root namespace and bgprouter in
# namespace rtr run OSPFv2 and OSPFv3 (hello 1 s, dead 4 s) on a broadcast link:
#   h1 (10.20.0.10, 2001:db8:20::10) -- rtr:lan0 | rtr:eth0 -- FRR to-rtr (10.92.0.3, fd00:92::3)
# FRR's loopback is 192.168.92.1/32 and 2001:db8:92::1/128. Hosts ping across while either
# side restarts gracefully; the other is the helper.
. /lib.sh
R="ip netns exec rtr"
for n in rtr h1; do ip netns add $n; nsx $n ip link set lo up; done
ip link add eth0 netns rtr type veth peer name to-rtr
ip link add lan0 netns rtr type veth peer name eth0 netns h1
ip link set to-rtr up
ip addr add 10.92.0.3/24 dev to-rtr; ip -6 addr add fd00:92::3/64 dev to-rtr nodad
$R ip link set eth0 up; $R ip link set lan0 up
$R sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv4.ip_forward=1
nsx h1 ip link set eth0 up; nsx h1 ip addr add 10.20.0.10/24 dev eth0; nsx h1 ip -6 addr add 2001:db8:20::10/64 dev eth0 nodad
nsx h1 ip route add default via 10.20.0.1; nsx h1 ip -6 route add default via 2001:db8:20::1
sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv4.ip_forward=1

# FRR waits for the disk (fsync) when it saves its restart state, and says no hello meanwhile:
# on a busy disk that takes longer than the dead interval. So the state is in memory.
mkdir -p /var/lib/frr && mount -t tmpfs tmpfs /var/lib/frr && chown frr:frr /var/lib/frr
cp /gr/igp-frr.conf /etc/frr/frr.conf
sed -i 's/^bgpd=yes/bgpd=no/; s/^ospfd=no/ospfd=yes/; s/^ospf6d=no/ospf6d=yes/; s/^isisd=yes/isisd=no/; s/^bfdd=yes/bfdd=no/' /etc/frr/daemons
/usr/lib/frr/frrinit.sh start >/tmp/frr.log 2>&1
cp /gr/igp-rtr.conf /tmp/rtr.conf # the router saves its configuration

start() { $R bgprouter -config /tmp/rtr.conf >>/tmp/router.log 2>&1 & wait_router; }
pid() { pgrep -f 'bgprouter -config /tmp/rtr.conf'; }
up() {
  $R ip route show 192.168.92.1 | grep -q 'proto ospf' && $R ip -6 route show 2001:db8:92::1 | grep -q 'proto ospf' &&
    ip route show 10.20.0.0/24 | grep -q 'proto ospf' && ip -6 route show 2001:db8:20::/64 | grep -q 'proto ospf'
}
section "start"
check "FRR runs ospfd and ospf6d" sh -c 'pidof ospfd && pidof ospf6d'
check "the router starts" start
wait_for 60 "OSPFv2 and OSPFv3 routes in both kernels" up
check "h1 reaches FRR (IPv4)" nsx h1 ping -c1 -W2 192.168.92.1
check "h1 reaches FRR (IPv6)" nsx h1 ping -c1 -W2 2001:db8:92::1
check "show ip ospf: graceful restart enabled, 60 s" sh -c "bgprouter cli -c 'show ip ospf' | grep -q 'Graceful restart: enabled, grace period 60 s'"
check "show ipv6 ospf: graceful restart enabled, 60 s" sh -c "bgprouter cli -c 'show ipv6 ospf' | grep -q 'Graceful restart: enabled, grace period 60 s'"

# probes of both kernels every 0.1 s until $1 exists
cat >/tmp/probe.sh <<'P'
last=${EPOCHREALTIME/./}
while [ ! -e "$1" ]; do
  # a machine that stood still for longer than the dead interval ends adjacencies by itself
  now=${EPOCHREALTIME/./}; [ $((now - last)) -gt 1500000 ] && echo "nothing-ran-for-$(((now - last) / 1000))ms $(date +%s)"; last=$now
  ip route show 10.20.0.0/24 | grep -q 10.92.0.2 || echo "frr-v4-gone $(date +%s.%N)"
  ip -6 route show 2001:db8:20::/64 | grep -q "proto ospf" || echo "frr-v6-gone $(date +%s.%N)"
  ip netns exec rtr ip route show 192.168.92.1 | grep -q 10.92.0.3 || echo "rtr-v4-gone $(date +%s.%N)"
  ip netns exec rtr ip -6 route show 2001:db8:92::1 | grep -q "proto ospf" || echo "rtr-v6-gone $(date +%s.%N)"
  sleep 0.1
done
P
# watch NAME, unwatch NAME: the route changes of both kernels, printed when a route was gone
watch() { ip -ts monitor route >/tmp/mon.frr.$1 2>&1 & w1=$!; $R ip -ts monitor route >/tmp/mon.rtr.$1 2>&1 & w2=$!; }
unwatch() {
  kill $w1 $w2 2>/dev/null
  awk '{n[$1]++; if (!f[$1]) f[$1] = $2; l[$1] = $2} END {for (k in n) print "    probe: " k " " n[k] " times, from " f[k] " to " l[k]}' /tmp/probe.$1
  grep -q -- -gone /tmp/probe.$1 || return 0
  for k in frr rtr; do echo "    -- route changes, $k"; tail -n 40 /tmp/mon.$k.$1; done
  echo "    -- router log"; tail -n 40 /tmp/router.log
  echo "    -- FRR log"; tail -n 40 /tmp/frr.log
}
pings() { # NAME: 300 pings per family, 50 ms apart, in the background
  nsx h1 ping -i 0.05 -c 300 -W 1 192.168.92.1 >/tmp/p4.$1 2>&1 & p4=$!
  nsx h1 ping -i 0.05 -c 300 -W 1 2001:db8:92::1 >/tmp/p6.$1 2>&1 & p6=$!
}
loss() { grep -o '[0-9.]*% packet loss' /tmp/$1 | cut -d% -f1; }

section "planned restart of bgprouter (FRR helps)"
role() { vtysh -c 'show ip ospf neighbor' | awk '$1 == "10.92.0.2" {print $3}'; }
before=$(role)
$R ip route replace 10.124.0.0/24 via 10.92.0.3 proto ospf   # left by an earlier process,
$R ip -6 route replace 2001:db8:124::/64 via fd00:92::3 proto ospf  # announced by nobody
bash /tmp/probe.sh /tmp/stop.planned >/tmp/probe.planned 2>&1 &
watch planned
pings planned
sleep 2
old=$(pid)
kill -TERM $old
for i in $(seq 1 50); do pid >/dev/null || break; sleep 0.1; done
wait_for 5 "the daemon stopped" sh -c "! kill -0 $old 2>/dev/null"
check "it sent grace LSAs (OSPFv2 and OSPFv3)" sh -c '[ $(grep -c "grace LSAs sent" /tmp/router.log) = 2 ]'
check "markers written" sh -c 'ls /run/bgprouter/api.sock.gr-ospf /run/bgprouter/api.sock.gr-ospf6'
sleep 5 # past the 4 s dead interval
check "while down: the kernel keeps the OSPF routes" sh -c \
  "$R ip route show 192.168.92.1 | grep -q 10.92.0.3 && $R ip -6 route show 2001:db8:92::1 | grep -q 'proto ospf'"
check "while down: FRR keeps the OSPFv2 neighbor (helper)" sh -c "vtysh -c 'show ip ospf neighbor' | grep -q 10.92.0.2"
check "while down: FRR keeps the OSPFv3 neighbor (helper)" sh -c "vtysh -c 'show ipv6 ospf6 neighbor' | grep -q 10.92.0.2"
check "while down: FRR helps (show ip ospf graceful-restart helper)" sh -c \
  "vtysh -c 'show ip ospf graceful-restart helper detail' | grep -qi 'restarting\|helper'"
check "the router starts again" start
wait_for 30 "OSPFv2 restart over: adjacencies re-formed" sh -c "bgprouter cli -c 'show ip ospf' | grep -q 'Last graceful restart: adjacencies re-formed'"
wait_for 30 "OSPFv3 restart over: adjacencies re-formed" sh -c "bgprouter cli -c 'show ipv6 ospf' | grep -q 'Last graceful restart: adjacencies re-formed'"
wait $p4 $p6
touch /tmp/stop.planned; sleep 0.3
l4=$(loss p4.planned); l6=$(loss p6.planned)
echo "    planned restart: ping loss IPv4 $l4%, IPv6 $l6% (300 pings each, 50 ms apart)"
unwatch planned
check "no IPv4 ping lost ($l4%)" [ "$l4" = 0 ]
check "no IPv6 ping lost ($l6%)" [ "$l6" = 0 ]
check "FRR kept our routes throughout" sh -c "! grep -q frr- /tmp/probe.planned"
check "our kernel kept FRR's routes throughout" sh -c "! grep -q rtr- /tmp/probe.planned"
wait_for 10 "the stale OSPF routes were swept (IPv4, IPv6)" sh -c \
  "! $R ip route show 10.124.0.0/24 | grep -q . && ! $R ip -6 route show 2001:db8:124::/64 | grep -q ."
check "one route per prefix" [ "$($R ip route show 192.168.92.1 | wc -l)" = 1 ]
wait_for 20 "FRR ended helper mode (neighbor Full)" sh -c "vtysh -c 'show ip ospf neighbor' | grep 10.92.0.2 | grep -q Full"
check "the segment's DR and BDR did not change ($before)" [ "$(role)" = "$before" ]

section "full stop (rc-service bgprouter stop)"
: > /run/bgprouter/api.sock.full-stop
kill -TERM $(pid)
for i in $(seq 1 50); do pid >/dev/null || break; sleep 0.1; done
check "no grace LSA on a full stop" sh -c '[ $(grep -c "grace LSAs sent" /tmp/router.log) = 2 ]'
check "the OSPF routes are gone from the kernel" sh -c "! $R ip route show 192.168.92.1 | grep -q ."
check "the router starts again" start
wait_for 60 "routes back" up
check "a normal start (no graceful restart)" sh -c "! bgprouter cli -c 'show ip ospf' | grep -q 'Last graceful restart'"

section "planned restart of FRR (bgprouter helps)"
wait_for 30 "adjacencies Full" sh -c "bgprouter cli -c 'show ip ospf neighbor' | grep -q FULL && bgprouter cli -c 'show ipv6 ospf neighbor' | grep -q FULL"
bash /tmp/probe.sh /tmp/stop.frr >/tmp/probe.frr 2>&1 &
watch frr
pings frr
sleep 2
vtysh -c "graceful-restart prepare ip ospf" -c "graceful-restart prepare ipv6 ospf" >/tmp/prepare.out 2>&1
sleep 1
# watchfrr would start them too: two of each, or one without its configuration
kill $(pidof watchfrr) 2>/dev/null
kill -TERM $(pidof ospfd) $(pidof ospf6d)
for i in $(seq 1 50); do pidof ospfd ospf6d >/dev/null || break; sleep 0.1; done
check "FRR's ospfd and ospf6d stopped" sh -c '! pidof ospfd && ! pidof ospf6d'
sleep 5 # past the dead interval
wait_for 5 "bgprouter helps FRR (OSPFv2)" sh -c "bgprouter cli -c 'show ip ospf' | grep -q 'Helping 1 restarting'"
wait_for 5 "bgprouter helps FRR (OSPFv3)" sh -c "bgprouter cli -c 'show ipv6 ospf' | grep -q 'Helping 1 restarting'"
check "FRR's route stays in our kernel" sh -c "$R ip route show 192.168.92.1 | grep -q 10.92.0.3"
/usr/lib/frr/ospfd -d -F traditional -A 127.0.0.1
/usr/lib/frr/ospf6d -d -F traditional -A ::1
vtysh -b >/dev/null 2>&1 # the integrated configuration, as watchfrr loads it
check "FRR has its configuration again" sh -c "vtysh -c 'show running-config' 2>/dev/null | grep -q '^router ospf$' && vtysh -c 'show running-config' 2>/dev/null | grep -q '^router ospf6$'"
wait_for 40 "helper mode over: neighbor Full, not helping" sh -c \
  "bgprouter cli -c 'show ip ospf neighbor' | grep -q FULL && ! bgprouter cli -c 'show ip ospf' | grep -q Helping && ! bgprouter cli -c 'show ipv6 ospf' | grep -q Helping"
wait $p4 $p6
touch /tmp/stop.frr; sleep 0.3
l4=$(loss p4.frr); l6=$(loss p6.frr)
echo "    FRR restart: ping loss IPv4 $l4%, IPv6 $l6% (300 pings each, 50 ms apart)"
unwatch frr
check "no IPv4 ping lost ($l4%)" [ "$l4" = 0 ]
check "no IPv6 ping lost ($l6%)" [ "$l6" = 0 ]
check "our kernel kept FRR's routes throughout" sh -c "! grep -q rtr- /tmp/probe.frr"
check "FRR's kernel kept our routes throughout" sh -c "! grep -q frr- /tmp/probe.frr"
wait_for 30 "routes still in both kernels" up

section "end"
[ -n "$HOLD" ] && { echo "HOLD: docker exec -it qa-igpgr bash"; sleep infinity; }
check "no ERROR logged" sh -c '! grep -q "level=ERROR" /tmp/router.log'
grep -E 'graceful|helper' /tmp/router.log | sed 's/^/    log: /' | tail -12
grep -iE 'HELPER|exiting graceful restart' /tmp/frr.log | sed 's/^/    frr: /' | head -12
pkill -x bgprouter
summary

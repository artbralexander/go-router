#!/bin/bash
# Scenario: restart with active sessions. The daemon is stopped (SIGTERM) and started
# again while a TCP connection runs through its NAT, pings cross it, a BGP peer with
# graceful restart holds its routes, and probes from the outside try ports the
# firewall closes, twice: a planned stop (SIGTERM) and a crash (kill -9). Checks:
# the connection continues with the same NAT binding, the firewall never opens (input
# or forward), the session and routes come back and the peer's copy is fresh.
#
# Runs inside one privileged container of the bgplab-qa image
# (lab/scenarios/run.sh restart). The router runs in network namespace rtr:
#   rtr:lan0 -- h1 (10.10.0.10, inside, NAT to up0)
#   rtr:up0  -- peer (10.66.0.2, a second bgprouter, AS 65002, server 172.16.0.1)
cd "$(dirname "$0")" || exit 1
. ./lib.sh
R="ip netns exec rtr"

for n in rtr peer h1; do ip netns add $n; nsx $n ip link set lo up; done
ip link add lan0 netns rtr type veth peer name eth0 netns h1
ip link add up0 netns rtr type veth peer name eth0 netns peer
$R ip link set lan0 up; $R ip link set up0 up
nsx h1 ip link set eth0 up; nsx peer ip link set eth0 up
nsx h1 ip addr add 10.10.0.10/24 dev eth0; nsx h1 ip route add default via 10.10.0.1
nsx peer ip addr add 10.66.0.2/24 dev eth0
nsx peer ip addr add 172.16.0.1/32 dev lo

cat >/tmp/peer.conf <<'EOF'
hostname peer
router-id 10.66.0.2
api socket /run/qa-peer.sock
ip routing
interface eth0
 ip address 10.66.0.2 255.255.255.0
!
router bgp 65002
 timers bgp 3 9
 bgp graceful-restart
 neighbor 10.66.0.1 remote-as 65001
 address-family ipv4 unicast
  network 172.16.0.1 mask 255.255.255.255
EOF
cat >/tmp/rtr.conf <<'EOF'
hostname rtr
router-id 10.66.0.1
ip routing
interface up0
 ip address 10.66.0.1 255.255.255.0
 ip nat outside
!
interface lan0
 ip address 10.10.0.1 255.255.255.0
 ip nat inside
!
access-list 1 permit 10.10.0.0 0.0.0.255
ip nat inside source list 1 interface up0 overload
firewall
 input-policy drop
 forward-policy drop
 rule input accept in up0 proto tcp dport 179
 rule input accept in lan0
 rule forward accept in lan0
!
ip route 10.10.99.0 255.255.255.0 10.10.0.10
router bgp 65001
 timers bgp 3 9
 bgp graceful-restart
 neighbor 10.66.0.2 remote-as 65002
 address-family ipv4 unicast
  network 10.10.0.0 mask 255.255.255.0
EOF
nsx peer bgprouter -config /tmp/peer.conf >/tmp/peer.log 2>&1 &
start() { $R bgprouter -config /tmp/rtr.conf >>/tmp/router.log 2>&1 & wait_router; }

# servers: an echo service behind the peer, a router service and a host service the
# firewall closes to the outside
nsx peer socat TCP-LISTEN:5000,fork,reuseaddr EXEC:cat >/dev/null 2>&1 &
$R socat TCP-LISTEN:7001,fork,reuseaddr SYSTEM:'echo open' >/dev/null 2>&1 &
nsx h1 socat TCP-LISTEN:7002,fork,reuseaddr SYSTEM:'echo open' >/dev/null 2>&1 &

section "before the restart"
check "the router starts" start
pid=$(pgrep -f 'bgprouter -config /tmp/rtr.conf')
wait_for 60 "the router learns 172.16.0.1 from the peer" sh -c "$R ip route show 172.16.0.1 | grep -q 10.66.0.2"
wait_for 30 "the peer learns 10.10.0.0/24 and installs it" sh -c 'ip netns exec peer ip route show 10.10.0.0/24 | grep -q 10.66.0.1'
check "h1 reaches the server through NAT" nsx h1 ping -c1 -W2 172.16.0.1
refuse "the outside cannot reach the router's TCP 7001 (input-policy drop)" nsx peer nc -z -w 2 10.66.0.1 7001
nsx peer ip route add 10.10.0.10/32 via 10.66.0.1
refuse "the outside cannot reach h1's TCP 7002 (forward-policy drop)" nsx peer nc -z -w 2 10.10.0.10 7002

# a long-lived TCP connection from h1: one line every 0.2 s, each echo logged
cat >/tmp/stream.sh <<'EOF'
exec 3<>/dev/tcp/172.16.0.1/5000 || exit 1
i=0
while [ $i -lt 3000 ]; do
  echo "line $i" >&3
  if read -t 5 -r l <&3; then echo "$(date +%s.%N) $l"; else echo "$(date +%s.%N) timeout"; fi
  i=$((i+1)); sleep 0.2
done
EOF
nsx h1 bash /tmp/stream.sh >/tmp/stream.out 2>&1 &
spid=$!
wait_for 10 "the TCP stream runs" sh -c 'grep -q "line 5$" /tmp/stream.out'
nat_port() { $R conntrack -L -p tcp --dport 5000 2>/dev/null | grep src=10.10.0.10 | sed -n 's/.*src=172.16.0.1 dst=10.66.0.1 sport=5000 dport=\([0-9]*\).*/\1/p'; }
port0=$(nat_port)
check "the connection is translated (port $port0)" [ -n "$port0" ]

# probes through a restart: every 0.1 s, the firewall's closed ports and the
# peer's route to the restarting router's prefix, until the file $1 exists
cat >/tmp/probe.sh <<'EOF'
while [ ! -e "$1" ]; do
  ip netns exec peer nc -z -w 1 10.66.0.1 7001 && echo "input-open $(date +%s.%N)"
  ip netns exec peer nc -z -w 1 10.10.0.10 7002 && echo "forward-open $(date +%s.%N)"
  ip netns exec peer ip route show 10.10.0.0/24 | grep -q 10.66.0.1 || echo "peer-route-gone $(date +%s.%N)"
  sleep 0.1
done
EOF
peer_up() { BGPROUTER_API=/run/qa-peer.sock bgprouter api /api/bgp/neighbors | jq -e '.[] | select(.address == "10.66.0.1" and .state == "Established")' >/dev/null; }
peer_fresh() { local o; o=$(bgprouter cli -a /run/qa-peer.sock -c "show ip bgp 10.10.0.0/24" 2>&1); echo "$o" | grep -q 10.66.0.1 && ! echo "$o" | grep -qi stale; }

# restart SIGNAL KIND: stop the daemon with SIGNAL while traffic and probes run,
# check what it left in the kernel while down, start it again, check the outcome
restart() {
  local sig=$1 kind=$2 n0 loss gaps ping i
  section "$kind restart (kill -$sig, start again)"
  bash /tmp/probe.sh /tmp/probe.stop.$kind >/tmp/probe.$kind 2>&1 &
  nsx h1 ping -i 0.2 -c 100 -W 1 172.16.0.1 >/tmp/ping.$kind 2>&1 &
  ping=$!
  n0=$(grep -c timeout /tmp/stream.out)
  sleep 3
  kill -$sig $pid
  for i in $(seq 1 50); do kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  check "$kind: the daemon stopped" sh -c "! kill -0 $pid 2>/dev/null"
  check "$kind, while down: the nftables firewall is still there (input-policy drop)" sh -c "$R nft list ruleset | grep -q 'policy drop'"
  check "$kind, while down: the NAT binding is still in conntrack" [ "$(nat_port)" = "$port0" ]
  if [ "$sig" = 9 ]; then
    check "$kind, while down: the BGP route to 172.16.0.1 is still in the kernel" sh -c "$R ip route show 172.16.0.1 | grep -q 10.66.0.2"
  else
    # a planned stop removes the routes and sends a Cease: the peers flush the
    # router's routes at once (RFC 4724 ends graceful restart on a NOTIFICATION)
    feature "$kind, while down: the BGP route to 172.16.0.1 is still in the kernel" \
      "restarting-speaker graceful restart: a stopped daemon removes its routes and sends a Cease" \
      sh -c "$R ip route show 172.16.0.1 | grep -q 10.66.0.2"
  fi
  sleep 2
  check "$kind: the router starts again" start
  pid=$(pgrep -f 'bgprouter -config /tmp/rtr.conf')
  wait_for 60 "$kind: the session to the peer is back" peer_up
  wait_for 30 "$kind: the router has 172.16.0.1 from BGP again" sh -c "$R ip route show 172.16.0.1 | grep -q 10.66.0.2"
  wait $ping
  touch /tmp/probe.stop.$kind; sleep 1.5
  check "$kind: the TCP stream got echoes after the restart" sh -c "tail -2 /tmp/stream.out | grep -q line"
  gaps=$(( $(grep -c timeout /tmp/stream.out) - n0 ))
  check "$kind: the TCP stream never waited 5 s for an echo ($gaps timeouts)" [ "$gaps" = 0 ]
  check "$kind: the NAT binding kept its port ($port0 -> $(nat_port))" [ "$(nat_port)" = "$port0" ]
  loss=$(grep -o '[0-9]*% packet loss' /tmp/ping.$kind | cut -d% -f1)
  check "$kind: the firewall never let the outside reach the router" sh -c "! grep -q input-open /tmp/probe.$kind"
  check "$kind: the firewall never let the outside reach h1" sh -c "! grep -q forward-open /tmp/probe.$kind"
  grep -m2 open /tmp/probe.$kind | sed 's/^/    probe: /'
  # the router advertises graceful restart without the forwarding bit (it cannot
  # tell that its routes survived), so a helper flushes them when the session goes
  feature "$kind: the peer kept the route to 10.10.0.0/24 throughout" \
    "restarting-speaker graceful restart: the forwarding bit is never set" sh -c "! grep -q peer-route-gone /tmp/probe.$kind"
  if [ "$sig" = 9 ]; then
    check "$kind: pings across the restart lost at most 5% ($loss%: the kernel kept the routes)" [ "${loss:-100}" -le 5 ]
  else
    feature "$kind: pings across the restart lost at most 5% ($loss%)" \
      "restarting-speaker graceful restart (see above)" [ "${loss:-100}" -le 5 ]
  fi
  wait_for 30 "$kind: the peer's route is fresh again (not stale)" peer_fresh
}
restart TERM planned
restart 9 crash

section "end"
check "no ERROR logged" sh -c '! grep -q "level=ERROR" /tmp/router.log'
check "one route to 172.16.0.1 in the kernel (no stale duplicate)" [ "$($R ip route show 172.16.0.1 | wc -l)" = 1 ]
kill $spid 2>/dev/null
pkill -x bgprouter
summary

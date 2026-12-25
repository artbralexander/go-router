#!/bin/bash
# Runs in the bgplab-gr container (lab/gr/verify.sh). FRR in the root namespace is the
# graceful restart helper; bgprouter in namespace rtr restarts while hosts ping across it:
#   h1 (10.20.0.10, 2001:db8:20::10) -- rtr:lan0 | rtr:eth0 -- FRR (10.92.0.3, fd00:92::3)
#   h2 (10.21.0.10, VRF red)          -- rtr:lan1 | rtr:eth1 -- FRR (10.93.0.3)
# FRR announces 192.168.92.0/24 and 2001:db8:92::/64 (its loopback).
. /lib.sh
R="ip netns exec rtr"
for n in rtr h1 h2; do ip netns add $n; nsx $n ip link set lo up; done
ip link add eth0 netns rtr type veth peer name to-rtr
ip link add eth1 netns rtr type veth peer name to-red
ip link add lan0 netns rtr type veth peer name eth0 netns h1
ip link add lan1 netns rtr type veth peer name eth0 netns h2
ip link set to-rtr up; ip link set to-red up
ip addr add 10.92.0.3/24 dev to-rtr; ip -6 addr add fd00:92::3/64 dev to-rtr nodad
ip addr add 10.93.0.3/24 dev to-red
$R ip link set eth0 up; $R ip link set eth1 up; $R ip link set lan0 up; $R ip link set lan1 up
$R sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv4.ip_forward=1
nsx h1 ip link set eth0 up; nsx h1 ip addr add 10.20.0.10/24 dev eth0; nsx h1 ip -6 addr add 2001:db8:20::10/64 dev eth0 nodad
nsx h1 ip route add default via 10.20.0.1; nsx h1 ip -6 route add default via 2001:db8:20::1
nsx h2 ip link set eth0 up; nsx h2 ip addr add 10.21.0.10/24 dev eth0; nsx h2 ip route add default via 10.21.0.1
sysctl -qw net.ipv6.conf.all.forwarding=1

cp /gr/frr.conf /etc/frr/frr.conf
sed 's/^ospfd=yes/ospfd=no/; s/^ospf6d=yes/ospf6d=no/; s/^isisd=yes/isisd=no/; s/^bfdd=yes/bfdd=no/' /etc/frr/daemons >/tmp/daemons 2>/dev/null || true
grep -q '^bgpd=yes' /tmp/daemons || sed -i 's/^bgpd=no/bgpd=yes/' /tmp/daemons
cp /tmp/daemons /etc/frr/daemons
/usr/lib/frr/frrinit.sh start >/tmp/frr.log 2>&1
vty() { vtysh -c "$@" 2>/dev/null; }

start() { $R bgprouter -config /gr/rtr.conf >>/tmp/router.log 2>&1 & wait_router; }
section "start"
check "FRR runs" sh -c 'vtysh -c "show bgp summary" >/dev/null'
check "the router starts" start
pid=$(pgrep -f 'bgprouter -config /gr/rtr.conf')
wait_for 60 "IPv4 route from FRR in the kernel" sh -c "$R ip route show 192.168.92.0/24 | grep -q 'proto bgp'"
wait_for 30 "IPv6 route from FRR in the kernel" sh -c "$R ip -6 route show 2001:db8:92::/64 | grep -q 'proto bgp'"
wait_for 30 "VRF red route from FRR in the kernel" sh -c "$R ip route show vrf red 192.168.92.0/24 | grep -q 'proto bgp'"
wait_for 30 "FRR has 10.20.0.0/24, 10.21.0.0/24 and 2001:db8:20::/64" sh -c \
  'ip route show 10.20.0.0/24 | grep -q 10.92.0.2 && ip route show 10.21.0.0/24 | grep -q 10.93.0.2 && ip -6 route show 2001:db8:20::/64 | grep -q "proto bgp"'
wait_for 30 "FRR has the EVPN routes of VNI 10100 (type 3) and of VRF red (type 5)" sh -c \
  "vtysh -c 'show bgp l2vpn evpn' | grep -q '\[3\]:' && vtysh -c 'show bgp l2vpn evpn' | grep -q '\[5\]:.*10.21.0.0'"
check "h1 reaches FRR (IPv4)" nsx h1 ping -c1 -W2 192.168.92.1
check "h1 reaches FRR (IPv6)" nsx h1 ping -c1 -W2 2001:db8:92::1
check "h2 reaches FRR from VRF red" nsx h2 ping -c1 -W2 192.168.92.1
check "FRR sees our graceful restart capability" sh -c \
  "vtysh -c 'show bgp neighbors 10.92.0.2 json' | jq -e '.[\"10.92.0.2\"].gracefulRestartInfo.remoteGrMode == \"Restart\"'"
check "the router shows the neighbor's capability" sh -c \
  "bgprouter cli -c 'show ip bgp neighbors 10.92.0.3' | grep -q 'Neighbor: advertised'"

# probes of FRR's view while the router is away, every 0.1 s, until $1 exists
cat >/tmp/probe.sh <<'P'
while [ ! -e "$1" ]; do
  ip route show 10.20.0.0/24 | grep -q 10.92.0.2 || echo "frr-v4-gone $(date +%s.%N)"
  ip route show 10.21.0.0/24 | grep -q 10.93.0.2 || echo "frr-vrf-gone $(date +%s.%N)"
  ip -6 route show 2001:db8:20::/64 | grep -q "proto bgp" || echo "frr-v6-gone $(date +%s.%N)"
  ip netns exec rtr ip route show 192.168.92.0/24 | grep -q 10.92.0.3 || echo "rtr-v4-gone $(date +%s.%N)"
  ip netns exec rtr ip route show vrf red 192.168.92.0/24 | grep -q 10.93.0.3 || echo "rtr-vrf-gone $(date +%s.%N)"
  ip netns exec rtr ip -6 route show 2001:db8:92::/64 | grep -q fd00:92::3 || echo "rtr-v6-gone $(date +%s.%N)"
  sleep 0.1
done
P

# restart KIND: KIND planned = SIGTERM (graceful), crash = kill -9, full = SIGTERM after
# the init script's full-stop request
restart() {
  local kind=$1 sig=TERM p4 p6 pv l4 l6 lv
  [ "$kind" = crash ] && sig=9
  section "$kind restart"
  # a BGP route an earlier process left in each table that nobody announces now
  $R ip route replace 10.123.0.0/24 via 10.92.0.3 proto bgp
  $R ip route replace 10.123.0.0/24 via 10.93.0.3 proto bgp vrf red
  [ "$kind" = full ] && : > /run/bgprouter/api.sock.full-stop
  bash /tmp/probe.sh /tmp/stop.$kind >/tmp/probe.$kind 2>&1 &
  nsx h1 ping -i 0.05 -c 300 -W 1 192.168.92.1 >/tmp/p4.$kind 2>&1 & p4=$!
  nsx h1 ping -i 0.05 -c 300 -W 1 2001:db8:92::1 >/tmp/p6.$kind 2>&1 & p6=$!
  nsx h2 ping -i 0.05 -c 300 -W 1 192.168.92.1 >/tmp/pv.$kind 2>&1 & pv=$!
  sleep 2
  kill -$sig $pid
  for i in $(seq 1 50); do kill -0 $pid 2>/dev/null || break; sleep 0.1; done
  check "$kind: the daemon stopped" sh -c "! kill -0 $pid 2>/dev/null"
  if [ "$kind" != full ]; then
    check "$kind, while down: the kernel keeps the IPv4, IPv6 and VRF routes" sh -c \
      "$R ip route show 192.168.92.0/24 | grep -q 10.92.0.3 && $R ip -6 route show 2001:db8:92::/64 | grep -q fd00:92::3 && $R ip route show vrf red 192.168.92.0/24 | grep -q 10.93.0.3"
    check "$kind, while down: FRR keeps our routes as stale" sh -c \
      "vtysh -c 'show bgp ipv4 unicast 10.20.0.0/24' | grep -qi stale"
    # Only printed: FRR drops all EVPN routes with the session, after a crash too, so it
    # cannot show that the router withdrew those of the L2 VNI. TestGRGracefulStopWithdrawsLayer2
    # does, with a neighbor that keeps them.
    echo "    $kind, while down: EVPN routes FRR holds: $(vty 'show bgp l2vpn evpn' | grep -oE '\[[1-5]\]:[^ ]*' | tr '\n' ' ')"
    if [ "$kind" = planned ]; then
      check "$kind, while down: the devices of the L3VNI stay, that of the L2 VNI is gone" sh -c \
        "$R ip link show l3vx5000 && $R ip link show l3br5000 && ! $R ip -o link show type vxlan | grep -v l3vx5000 | grep ."
    fi
  else
    check "$kind, while down: the routes are gone from the kernel" sh -c "! $R ip route show 192.168.92.0/24 | grep -q ."
    wait_for 5 "$kind, while down: FRR flushed our routes at once" sh -c '! ip route show 10.20.0.0/24 | grep -q .'
  fi
  sleep 1
  check "$kind: the router starts again" start
  pid=$(pgrep -f 'bgprouter -config /gr/rtr.conf')
  wait_for 60 "$kind: sessions back (IPv4, IPv6, VRF)" sh -c \
    "vtysh -c 'show bgp summary json' | jq -e '[.ipv4Unicast.peers[] | select(.state == \"Established\")] | length == 2' >/dev/null &&
     vtysh -c 'show bgp summary json' | jq -e '.ipv6Unicast.peers[\"fd00:92::2\"].state == \"Established\"' >/dev/null"
  wait $p4 $p6 $pv
  touch /tmp/stop.$kind; sleep 0.3
  l4=$(grep -o '[0-9.]*% packet loss' /tmp/p4.$kind | cut -d% -f1)
  l6=$(grep -o '[0-9.]*% packet loss' /tmp/p6.$kind | cut -d% -f1)
  lv=$(grep -o '[0-9.]*% packet loss' /tmp/pv.$kind | cut -d% -f1)
  echo "    $kind: ping loss across the restart: IPv4 $l4%, IPv6 $l6%, VRF red $lv% (300 pings each, 50 ms apart)"
  sort -u -k1,1 /tmp/probe.$kind | sed 's/^/    probe: first /'
  if [ "$kind" != full ]; then
    check "$kind: FRR kept our routes throughout" sh -c "! grep -q frr- /tmp/probe.$kind"
    check "$kind: our kernel kept FRR's routes throughout" sh -c "! grep -q rtr- /tmp/probe.$kind"
    check "$kind: no IPv4 ping lost ($l4%)" [ "$l4" = 0 ]
    check "$kind: no IPv6 ping lost ($l6%)" [ "$l6" = 0 ]
    check "$kind: no VRF ping lost ($lv%)" [ "$lv" = 0 ]
    check "$kind: FRR saw the restart and forwarding bits" sh -c \
      "vtysh -c 'show ip bgp neighbors 10.92.0.2 json' | jq -e '.[\"10.92.0.2\"].gracefulRestartInfo.remoteGrMode == \"Restart\"' >/dev/null"
  else
    check "$kind: FRR lost our routes (no graceful restart)" grep -q frr- /tmp/probe.$kind
  fi
  wait_for 40 "$kind: the router converged after the restart" sh -c \
    "bgprouter cli -c 'show ip bgp neighbors 10.92.0.3' | grep -q 'This router restarted: converged'"
  wait_for 10 "$kind: FRR's routes are fresh (no stale path)" sh -c "! vtysh -c 'show bgp ipv4 unicast 10.20.0.0/24' | grep -qi stale"
  check "$kind: the leftover BGP routes were swept (main and VRF)" sh -c \
    "! $R ip route show 10.123.0.0/24 | grep -q . && ! $R ip route show vrf red 10.123.0.0/24 | grep -q ."
  check "$kind: one route per prefix (no duplicate)" [ "$($R ip route show 192.168.92.0/24 | wc -l)" = 1 ]
}
restart planned
restart crash
restart full

section "end"
[ -n "$HOLD" ] && { echo "HOLD: docker exec -it qa-gr bash"; sleep infinity; }
check "no ERROR logged" sh -c '! grep -q "level=ERROR" /tmp/router.log'
grep -E 'graceful|converged' /tmp/router.log | sed 's/^/    log: /' | tail -8
pkill -x bgprouter
summary

#!/bin/bash
# Scenario E: mixed lifecycle. Services, rules, routes, a VLAN and VRFs are added,
# changed and removed on the running router, one configure-terminal session at a time.
# After each step: the change works, the BGP session to an unrelated peer was not
# reset and the daemon did not restart. At the end the kernel state (links, addresses,
# routes of every table, rules, the nftables ruleset, sysctls, listening sockets) and
# the goroutine count are compared with a fresh boot of the same final configuration:
# anything left only after the step sequence is a stale object.
#
# Runs inside one privileged container of the bgplab-qa image
# (lab/scenarios/run.sh lifecycle). The router itself runs in network namespace rtr,
# so that a "fresh boot" can start from an empty namespace:
#   rtr:lan0 -- h1 (10.10.0.10, VLAN 100: 10.100.0.10 / 10.101.0.10)
#   rtr:lan1 -- h2 (10.20.0.10)
#   rtr:up0  -- peer (10.66.0.2, a second bgprouter, AS 65002)
cd "$(dirname "$0")" || exit 1
. ./lib.sh
R="ip netns exec rtr"

topo() {
  local n
  for n in rtr peer h1 h2; do ip netns add $n; ip netns exec $n ip link set lo up; done
  ip link add lan0 netns rtr type veth peer name eth0 netns h1
  ip link add lan1 netns rtr type veth peer name eth0 netns h2
  ip link add up0 netns rtr type veth peer name eth0 netns peer
  for n in lan0 lan1 up0; do $R ip link set $n up; done
  for n in peer h1 h2; do ip netns exec $n ip link set eth0 up; done
  $R sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
  ip netns exec h1 ip addr add 10.10.0.10/24 dev eth0
  ip netns exec h1 ip -6 addr add 2001:db8:10::10/64 dev eth0 nodad
  ip netns exec h1 ip route add default via 10.10.0.1
  ip netns exec h1 ip link add link eth0 name eth0.100 type vlan id 100
  ip netns exec h1 ip link set eth0.100 up
  ip netns exec h1 ip addr add 10.100.0.10/24 dev eth0.100
  ip netns exec h1 ip addr add 10.101.0.10/24 dev eth0.100
  ip netns exec h2 ip addr add 10.20.0.10/24 dev eth0
  ip netns exec h2 ip route add default via 10.20.0.1
  cat >/tmp/peer.conf <<'EOF'
hostname peer
router-id 10.66.0.2
api socket /run/qa-peer.sock
interface eth0
 ip address 10.66.0.2 255.255.255.0
!
router bgp 65002
 timers bgp 3 9
 neighbor 10.66.0.1 remote-as 65001
EOF
  ip netns exec peer bgprouter -config /tmp/peer.conf >/tmp/peer.log 2>&1 &
}
start_router() { # $1: configuration file, $2: log file
  $R bgprouter -config "$1" >"${2:-/tmp/router.log}" 2>&1 &
  wait_router
}
teardown() {
  pkill -x bgprouter; sleep 1; pkill -9 -x bgprouter 2>/dev/null
  local n; for n in rtr peer h1 h2; do ip netns del $n 2>/dev/null; done
  rm -f /run/qa-peer.sock; sleep 1
}

cat >/tmp/base.conf <<'EOF'
hostname qa-life
router-id 10.66.0.1
interface up0
 ip address 10.66.0.1 255.255.255.0
!
interface lan0
 ip address 10.10.0.1 255.255.255.0
 ipv6 address 2001:db8:10::1/64
!
interface lan1
 ip address 10.20.0.1 255.255.255.0
!
router bgp 65001
 timers bgp 3 9
 neighbor 10.66.0.2 remote-as 65002
EOF

established() { grep -c "session established" "$1"; }
bgp_up() { BGPROUTER_API=/run/qa-peer.sock bgprouter api /api/bgp/neighbors | jq -e '.[] | select(.address == "10.66.0.1" and .state == "Established")' >/dev/null; }
pid0=""
# after: the checks every step ends with
after() {
  echo "  ($1: sessions established: router $(established /tmp/router.log), peer $(established /tmp/peer.log); daemon pid $(pgrep -f 'bgprouter -config /tmp/base.conf'))"
  check "$1: BGP session not reset (router)" [ "$(established /tmp/router.log)" = "$est_r" ]
  check "$1: BGP session not reset (peer)" [ "$(established /tmp/peer.log)" = "$est_p" ]
  check "$1: no BGP session down" [ "$(grep -c "session down" /tmp/router.log /tmp/peer.log | awk -F: '{n+=$2} END {print n}')" = "$downs" ]
  check "$1: the daemon did not restart" [ "$(pgrep -f 'bgprouter -config /tmp/base.conf')" = "$pid0" ]
  check "$1: no ERROR logged" sh -c '! grep -q "level=ERROR" /tmp/router.log'
}
# a socket bound to a device shows as ADDR%DEV:PORT
listening() { $R ss -H -lnu | awk '{print $4}' | sed 's/%[^:]*:/:/' | grep -q "$1\$"; }
tcp_listening() { $R ss -H -lnt | awk '{print $4}' | sed 's/%[^:]*:/:/' | grep -q "$1\$"; }

# state: the kernel state of rtr, normalised (no counters, indexes, MACs, link-local
# addresses or lifetimes; route tables named by their VRF)
state() {
  local map
  map=$($R ip -d -j link show | jq -r '.[] | select(.linkinfo.info_kind == "vrf") | "s/table \(.linkinfo.info_data.table)\\b/table vrf:\(.ifname)/"' | tr '\n' ';')
  echo "## links"
  $R ip -d -j link show | jq -S -c '.[] | {ifname, mtu, flags: (.flags | sort), master, kind: .linkinfo.info_kind, slave: .linkinfo.info_slave_kind, vlan: .linkinfo.info_data.id}' | sort
  echo "## addresses"
  $R ip -j addr show | jq -r '.[] | .ifname as $i | .addr_info[] | select(.scope != "link") | "\($i) \(.local)/\(.prefixlen)"' | sort
  echo "## routes"
  { $R ip route show table all; $R ip -6 route show table all; } | grep -vE 'fe80|^multicast|ff00::/8' |
    sed -E 's/ expires [0-9]+sec//; s/ linkdown//; s/ +$//' | sed -E "${map:-s/x/x/}" | sort
  echo "## rules"
  { $R ip rule; $R ip -6 rule; } | sed -E "${map:-s/x/x/}" | sort
  echo "## nftables"
  $R nft list ruleset | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/'
  echo "## sysctls"
  $R sysctl -a 2>/dev/null | grep -E '^net\.ipv4\.ip_forward|^net\.ipv[46]\.conf\.[^.]+\.(forwarding|proxy_arp|accept_ra|disable_ipv6) ' | sort
  echo "## listening"
  { $R ss -H -lnu; $R ss -H -lnt; } | awk '{print $1, $4}' | sort
}
goroutines() { bgprouter api /api/processes | jq .goroutines; }

trap '[ "$fail" = 0 ] || { echo "---- router log"; grep -iE "session|bgp|error|warn" /tmp/router.log | head -20; echo "---- peer log"; grep -iE "session|bgp|error|warn" /tmp/peer.log | head -20; echo "---- fresh boot log"; tail -20 /tmp/router.fresh.log; }' EXIT

section "boot"
topo
check "the router starts" start_router /tmp/base.conf
pid0=$(pgrep -f 'bgprouter -config /tmp/base.conf')
wait_for 60 "BGP session to the peer" bgp_up
check "h1 reaches lan0" ip netns exec h1 ping -c1 -W2 10.10.0.1
sleep 2
# the baseline: a collision of the two speakers' first connections may log more than one
est_r=$(established /tmp/router.log) est_p=$(established /tmp/peer.log)
downs=$(grep -c "session down" /tmp/router.log /tmp/peer.log | awk -F: '{n+=$2} END {print n}')

section "step 1: add a DHCP pool and the DNS forwarder"
cfg "ip dhcp pool lan0" "address range 10.10.0.100 10.10.0.120" "default-router 10.10.0.1" "dns-server 10.10.0.1" "exit" "ip dns server" >/dev/null
check "h1 gets a lease" sh -c 'ip netns exec h1 timeout 15 udhcpc -i eth0 -n -q -t 4 -T 2 -s /bin/true 2>&1 | grep -q "10.10.0.1[0-2][0-9]"'
check "DHCP server listening" listening ':67'
wait_for 15 "DNS listening on lan0" listening '10.10.0.1:53' # listeners follow addresses every 5 s
after "step 1"

section "step 2: change the pool range and add a local name"
cfg "ip dhcp pool lan0" "no address range 10.10.0.100 10.10.0.120" "address range 10.10.0.130 10.10.0.140" "exit" "ip host nas 10.10.0.5" >/dev/null
check "the new range is served" sh -c 'ip netns exec h1 timeout 15 udhcpc -i eth0 -n -q -t 4 -T 2 -s /bin/true -r 10.10.0.105 2>&1 | grep -q "10.10.0.1[34][0-9]"'
check "the local name resolves" sh -c 'ip netns exec h1 dig +short +time=2 +tries=1 @10.10.0.1 nas.lan | grep -qx 10.10.0.5'
after "step 2"

section "step 3: firewall on, a rule added and changed"
cfg "firewall" "input-policy drop" "rule input accept in lan0 proto tcp dport 2222 comment qa" >/dev/null
check "the ruleset is loaded" sh -c "$R nft list table inet bgprouter | grep -q 'tcp dport 2222'"
cfg "firewall" "no rule input accept in lan0 proto tcp dport 2222 comment qa" "rule input accept in lan0 proto tcp dport 2223 comment qa" >/dev/null
check "the changed rule replaced the old one" sh -c "$R nft list table inet bgprouter | grep -q 'dport 2223' && ! $R nft list table inet bgprouter | grep -q 'dport 2222'"
check "the BGP peer is still allowed in" bgp_up
after "step 3"

section "step 4: static routes added and changed"
cfg "ip route 10.200.0.0 255.255.0.0 10.20.0.10" "ipv6 route 2001:db8:200::/48 2001:db8:10::10" >/dev/null
check "IPv4 static route" sh -c "$R ip route show 10.200.0.0/16 | grep -q 'via 10.20.0.10'"
check "IPv6 static route" sh -c "$R ip -6 route show 2001:db8:200::/48 | grep -q 'via 2001:db8:10::10'"
cfg "no ip route 10.200.0.0 255.255.0.0 10.20.0.10" "ip route 10.200.0.0 255.255.0.0 10.10.0.10" >/dev/null
check "the next hop changed" sh -c "$R ip route show 10.200.0.0/16 | grep -q 'via 10.10.0.10' && ! $R ip route show 10.200.0.0/16 | grep -q 10.20.0.10"
after "step 4"

section "step 5: a VLAN subinterface"
cfg "interface lan0.100" "encapsulation dot1q 100" "ip address 10.100.0.1 255.255.255.0" >/dev/null
check "lan0.100 exists as VLAN 100" sh -c "$R ip -d link show lan0.100 | grep -q 'vlan protocol 802.1Q id 100'"
check "h1 reaches the router on VLAN 100" ip netns exec h1 ping -c1 -W2 10.100.0.1
after "step 5"

section "step 6: VRF blue, lan1 moved into it"
cfg "vrf definition blue" "exit" "interface lan1" "vrf forwarding blue" "ip address 10.20.0.1 255.255.255.0" "exit" \
    "ip route vrf blue 10.201.0.0 255.255.0.0 10.20.0.10" >/dev/null
check "lan1 is enslaved to blue" sh -c "$R ip link show lan1 | grep -q 'master blue'"
check "the VRF route is in blue's table" sh -c "$R ip route show vrf blue | grep -q '10.201.0.0/16 via 10.20.0.10'"
check "h2 reaches the router in blue" ip netns exec h2 ping -c1 -W2 10.20.0.1
refuse "the default table no longer reaches h2" $R ping -c1 -W1 10.20.0.10
after "step 6"

section "step 7: lan1 moved to VRF green, blue removed"
cfg "vrf definition green" "exit" "interface lan1" "vrf forwarding green" "ip address 10.20.0.1 255.255.255.0" "exit" \
    "no ip route vrf blue 10.201.0.0 255.255.0.0 10.20.0.10" "no vrf definition blue" >/dev/null
check "lan1 is enslaved to green" sh -c "$R ip link show lan1 | grep -q 'master green'"
check "h2 reaches the router in green" ip netns exec h2 ping -c1 -W2 10.20.0.1
refuse "the blue device is gone" $R ip link show blue
refuse "no route is left in blue's old table" sh -c "$R ip route show table all | grep -q '10.201.0.0/16'"
after "step 7"

section "step 8: the VLAN deleted and recreated with another address"
cfg "no interface lan0.100" >/dev/null
refuse "lan0.100 is gone" $R ip link show lan0.100
cfg "interface lan0.100" "encapsulation dot1q 100" "ip address 10.101.0.1 255.255.255.0" >/dev/null
check "lan0.100 is back" $R ip link show lan0.100
check "h1 reaches the new address" ip netns exec h1 ping -c1 -W2 10.101.0.1
refuse "the old address is not back" sh -c "$R ip addr show lan0.100 | grep -q 10.100.0.1"
after "step 8"

section "step 9: DHCP and DNS removed"
cfg "no ip dhcp pool lan0" "no ip dns server" "no ip host nas 10.10.0.5" >/dev/null
refuse "the DHCP server stopped listening" listening ':67'
refuse "the DNS forwarder stopped listening" listening ':53'
after "step 9"

section "step 10: a firewall rule and an IPv6 route removed"
cfg "firewall" "no rule input accept in lan0 proto tcp dport 2223 comment qa" "exit" "no ipv6 route 2001:db8:200::/48 2001:db8:10::10" >/dev/null
refuse "the rule is gone" sh -c "$R nft list table inet bgprouter | grep -q 'dport 2223'"
refuse "the IPv6 route is gone" sh -c "$R ip -6 route show 2001:db8:200::/48 | grep -q via"
after "step 10"

section "the final state against a fresh boot of the same configuration"
bgprouter api /api/config/ios >/tmp/final.conf
sleep 3
state >/tmp/state.steps
g1=$(goroutines)
teardown
topo
check "a fresh router starts from the final configuration" start_router /tmp/final.conf /tmp/router.fresh.log
wait_for 60 "BGP session after the fresh boot" bgp_up
sleep 3
state >/tmp/state.fresh
g2=$(goroutines)
if diff -u /tmp/state.fresh /tmp/state.steps >/tmp/state.diff; then
  check "kernel state after the steps equals a fresh boot" true
else
  check "kernel state after the steps equals a fresh boot (diff: - fresh, + after the steps)" false
  sed -n '3,200p' /tmp/state.diff | grep -E '^[-+]' | sed 's/^/        /'
fi
echo "  (goroutines: after the steps $g1, fresh boot $g2)"
check "no leaked goroutines (after the steps <= fresh boot + 5)" [ "$g1" -le $((g2 + 5)) ]
teardown
summary

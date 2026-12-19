#!/bin/bash
# Scenario: DHCPv6 prefix delegation across routers. Router A (a bgprouter, the ISP)
# delegates /56s from "ipv6 local pool"; router B (the router under test) requests one
# on its WAN with "ipv6 dhcp client pd", numbers its LAN from it ("ipv6 address dhcp-pd
# subnet-id 7") and announces it; a host on B's LAN autoconfigures and reaches A.
# Then B stops asking: A's binding and its route to the prefix go, B's LAN loses it.
#
# Runs inside one privileged container of the bgplab-qa image
# (lab/scenarios/run.sh pd-chain). Network namespaces:
#   a:eth0 (2001:db8:f::1) -- rtr:up0 (SLAAC)      rtr:lan0 -- h1 (SLAAC)
#   a holds 2001:db8:ffff::1 on its loopback, the "Internet"
cd "$(dirname "$0")" || exit 1
. ./lib.sh
R="ip netns exec rtr"

for n in a rtr h1; do
  ip netns add $n; nsx $n ip link set lo up
  nsx $n sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
done
ip link add eth0 netns a type veth peer name up0 netns rtr
ip link add lan0 netns rtr type veth peer name eth0 netns h1
nsx a ip link set eth0 up; $R ip link set up0 up; $R ip link set lan0 up; nsx h1 ip link set eth0 up
nsx a ip -6 addr add 2001:db8:ffff::1/128 dev lo
nsx h1 sysctl -qw net.ipv6.conf.eth0.accept_ra=2 net.ipv6.conf.eth0.autoconf=1

cat >/tmp/a.conf <<'EOF'
hostname isp
router-id 10.0.0.1
api socket /run/qa-a.sock
ipv6 unicast-routing
interface eth0
 ipv6 address 2001:db8:f::1/64
 ipv6 nd ra
!
ipv6 local pool CUST 2001:db8:100::/40 56
ipv6 dhcp pool eth0
 prefix-delegation pool CUST lifetime 600 300
ipv6 dhcp database /tmp/a-dhcp6.json
EOF
cat >/tmp/rtr.conf <<'EOF'
hostname cpe
router-id 10.0.0.2
ipv6 unicast-routing
interface up0
 ipv6 address autoconfig
 ipv6 dhcp client pd hint ::/56
!
interface lan0
 ipv6 address dhcp-pd subnet-id 7
 ipv6 nd ra
EOF
nsx a bgprouter -config /tmp/a.conf >/tmp/a.log 2>&1 &
$R bgprouter -config /tmp/rtr.conf >/tmp/router.log 2>&1 &
wait_router
acli() { BGPROUTER_API=/run/qa-a.sock bgprouter cli -c "$1" 2>&1; }
# the /56 A delegated, from its kernel route to it (through B's link-local address)
delegated() { nsx a ip -6 route show | awk '/^2001:db8:1[0-9a-f:]*\/56 via fe80/ {print $1; exit}'; }
lanpfx() { $R ip -6 addr show dev lan0 scope global | awk '/inet6 2001:db8:1/ {print $2; exit}'; }
h1addr() { nsx h1 ip -6 addr show dev eth0 scope global | awk '/inet6 2001:db8:1/ {print $2; exit}'; }
has_delegation() { [ -n "$(delegated)" ]; }
no_delegation() { [ -z "$(delegated)" ]; }
lan_numbered() { lanpfx | grep -q ':7::1/64$'; }
lan_empty() { [ -z "$(lanpfx)" ]; }
h1_numbered() { [ -n "$(h1addr)" ]; }
h1_in_lan() { [ "$(h1addr | cut -d: -f1-4)" = "$(lanpfx | cut -d: -f1-4)" ]; }
in_pool() { delegated | grep -Eq '^2001:db8:1[0-9a-f]{2}(:[0-9a-f]{1,2}00)?::/56$'; }
bound_at_a() { acli 'show ipv6 dhcp binding' | grep -q "$(delegated | sed 's|::/56||')"; }

section "delegation"
wait_for 60 "B's WAN autoconfigures from A's RA" sh -c "$R ip -6 addr show dev up0 scope global | grep -q 2001:db8:f:"
wait_for 60 "A delegated a /56 from its pool and routes it to B" has_delegation
p=$(delegated); echo "  (delegated: $p)"
check "the delegation is a /56 inside 2001:db8:100::/40" in_pool
check "A's show ipv6 dhcp binding lists it" bound_at_a
wait_for 30 "B numbers lan0 from the delegation, subnet ID 7" lan_numbered
echo "  (lan0: $(lanpfx))"
wait_for 60 "h1 autoconfigures from B's RA" h1_numbered
echo "  (h1: $(h1addr))"
check "h1's address is in B's LAN prefix" h1_in_lan
wait_for 30 "h1 reaches A's 2001:db8:ffff::1 through B (A routes the delegation)" nsx h1 ping -6 -c 1 -W 2 2001:db8:ffff::1

section "B stops asking (no ipv6 dhcp client pd, and the LAN no longer uses it)"
# the LAN's dhcp-pd address needs the client: the router refuses removing the client alone
o=$(cfg "interface up0" "no ipv6 dhcp client pd hint ::/56" 2>&1)
check "removing only the client is refused (lan0 depends on it)" sh -c "echo '$o' | grep -q 'needs \"ipv6 dhcp client pd\"'"
o=$(cfg "interface lan0" "no ipv6 address dhcp-pd subnet-id 7" "exit" "interface up0" "no ipv6 dhcp client pd hint ::/56" 2>&1)
check "removing the LAN's dhcp-pd address and the client is accepted" sh -c "! echo '$o' | grep '^%' | grep -qv 'differs from the saved'"
wait_for 30 "A releases the binding and withdraws its route" no_delegation
wait_for 30 "B's LAN loses the delegated address" lan_empty
check "B's WAN address stays" sh -c "$R ip -6 addr show dev up0 scope global | grep -q 2001:db8:f:"
cfg "interface up0" "ipv6 dhcp client pd hint ::/56" "exit" "interface lan0" "ipv6 address dhcp-pd subnet-id 7" >/dev/null
wait_for 60 "asking again: a delegation comes back" has_delegation
wait_for 30 "and lan0 is numbered from it again" lan_numbered
check "no ERROR logged (B)" sh -c '! grep -q "level=ERROR" /tmp/router.log'
check "no ERROR logged (A)" sh -c '! grep -q "level=ERROR" /tmp/a.log'
pkill -x bgprouter
summary

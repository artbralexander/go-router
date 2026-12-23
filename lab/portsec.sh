#!/bin/sh
# Port security (switchport port-security) on a real kernel bridge.
# Run in an isolated router container (in your private Docker daemon):
#   docker run -i --rm --network none --privileged --entrypoint sh bgplab-gorouter -s < lab/portsec.sh
# It needs the nftables bridge family, which the WSL2 kernel of Docker Desktop lacks; there
# the script stops at once (exit 2). Run it in the VM image instead:
#   SCRIPT=portsec.sh bash lab/qos-vm.sh
#
#   h1 --p1 (access vlan 10, maximum 2, restrict, one configured address)
#   h2 --p2 (access vlan 10, maximum 1, shutdown)      router: interface vlan10 10.10.0.1/24
#   h3 --p3 (access vlan 10, no port security)
# A host sends from a new source address by changing its MAC address.
set -u
if ! nft add table bridge bgprouter_probe 2>/dev/null; then
	echo "portsec.sh: this kernel has no nftables bridge family; run SCRIPT=portsec.sh bash lab/qos-vm.sh" >&2
	exit 2
fi
nft delete table bridge bgprouter_probe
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

host() { # host NAME PORT ADDR MAC
	ip netns add "$1"
	ip link add "$2" type veth peer name eth0 netns "$1"
	ip link set "$2" up
	ip -n "$1" link set lo up
	ip -n "$1" link set eth0 address "$4"
	ip -n "$1" link set eth0 up
	ip -n "$1" addr add "$3" dev eth0
}
host h1 p1 10.10.0.11/24 02:00:00:00:01:01
host h2 p2 10.10.0.12/24 02:00:00:00:02:01
host h3 p3 10.10.0.13/24 02:00:00:00:03:01
mac() { # mac HOST NEWMAC: send from another address (and forget the router's ARP entry)
	ip -n "$1" link set eth0 address "$2"
	ip neigh flush dev vlan10 2>/dev/null
}
pingr() { ip netns exec "$1" ping -c2 -i0.2 -W1 10.10.0.1; }

cat >/tmp/r.conf <<'EOF'
router-id 10.10.0.1
vlan 10
interface p1
 switchport mode access
 switchport access vlan 10
 switchport port-security maximum 2
 switchport port-security violation restrict
 switchport port-security mac-address 0200.0000.0109
 switchport port-security
interface p2
 switchport mode access
 switchport access vlan 10
 switchport port-security
interface p3
 switchport mode access
 switchport access vlan 10
interface vlan10
 ip address 10.10.0.1 255.255.255.0
EOF
bgprouter -config /tmp/r.conf >/tmp/router.log 2>&1 &
pid=$!
trap 'kill -TERM $pid 2>/dev/null' EXIT
i=0
until cli "show version" >/dev/null 2>&1 || [ $i -gt 30 ]; do sleep 1; i=$((i + 1)); done

echo "== restrict: maximum 2 with one configured address =="
wait_for 20 "nftables table bridge bgprouter_portsec" nft list table bridge bgprouter_portsec
wait_for 20 "h1's first address passes" pingr h1
check "the unsecured port passes" pingr h3
mac h1 02:00:00:00:01:09
check "the configured address passes" pingr h1
mac h1 02:00:00:00:01:02
check "a second learned address exceeds the maximum: dropped" sh -c '! ip netns exec h1 ping -c2 -i0.2 -W1 10.10.0.1'
check "the bridge did not learn it" sh -c '! bridge fdb show br sw0 | grep -qi 02:00:00:00:01:02'
wait_for 5 "show port-security counts the violation" sh -c 'bgprouter cli -c "show port-security" | grep -E "^ +p1 +2 +2 +[1-9][0-9]* +Restrict"'
check "show port-security interface: last source, port still up" sh -c 'o=$(bgprouter cli -c "show port-security interface p1"); echo "$o" | grep -q "Last Source Address *: 0200.0000.0102" && echo "$o" | grep -q "Port Status *: Secure-up"'
check "show port-security address" sh -c 'o=$(bgprouter cli -c "show port-security address"); echo "$o" | grep -Eq "0200.0000.0109 +SecureConfigured +p1" && echo "$o" | grep -Eq "0200.0000.0101 +SecureDynamic +p1"'
check "restrict logs the violation" grep -q 'port-security violation.*interface=p1' /tmp/router.log
check "restrict leaves the port up" sh -c 'ip link show p1 | grep -q "state UP"'
mac h1 02:00:00:00:01:01
check "the learned address still passes" pingr h1

echo "== shutdown: maximum 1 =="
wait_for 10 "h2's first address passes" pingr h2
mac h2 02:00:00:00:02:02
ip netns exec h2 ping -c2 -i0.2 -W1 10.10.0.1 >/dev/null 2>&1
wait_for 5 "a second address err-disables the port" sh -c 'ip link show p2 | grep -q "state DOWN"'
check "show port-security interface p2: secure-shutdown" sh -c 'bgprouter cli -c "show port-security interface p2" | grep -q "Port Status *: Secure-shutdown"'
check "logged" grep -q 'port-security violation, port err-disabled.*interface=p2' /tmp/router.log
check "h1 is not affected" pingr h1
bgprouter cli -c "clear port-security all interface p2" >/dev/null
wait_for 10 "clear port-security brings the port up" sh -c 'ip link show p2 | grep -q "state UP"'
wait_for 10 "and forgot the old address: the new one is learned" pingr h2
check "show port-security after the clear" sh -c 'bgprouter cli -c "show port-security interface p2" | grep -q "Security Violation Count *: 0"'

echo "== link loss forgets learned addresses =="
ip -n h1 link set eth0 down
sleep 3
check "only the configured address is left on p1" sh -c '[ "$(bgprouter cli -c "show port-security address" | grep -c " p1$")" = 1 ]'
# the address first: with the link up, h1's IPv6 would send from the old one, which would
# then take the only free place (rightly)
ip -n h1 link set eth0 address 02:00:00:00:01:03
ip -n h1 link set eth0 up
ip neigh flush dev vlan10
wait_for 10 "a new address is learned after the link returns" pingr h1
cli_addr() { bgprouter cli -c "show port-security address"; }; cli_addr | sed "s/^/    /" # which addresses hold the places

echo "== together with the LAN guard on the same port =="
# the guard (docs/lan-guard.md) sees a frame first, port security what it lets through
violations() { cli "show port-security interface p1" | sed -n 's/^Security Violation Count *: *//p'; }
secure() { cli "show port-security address" | grep -c " p1$"; }
drops() { cli "show first-hop-security statistics" | tr -s ' ' | grep -Eq "p1 vlan 10 [0-9]+ $1"; }
conf "ip dhcp snooping" "ip dhcp snooping vlan 10" "ip arp inspection vlan 10" \
	"ip source binding 0200.0000.0103 vlan 10 10.10.0.11 interface p1" \
	"interface p1" "ip verify source port-security" "interface p2" "ip arp inspection trust" "interface p3" "ip arp inspection trust"
wait_for 10 "the guard is on the port" sh -c 'tc filter show dev p1 ingress | grep -q bgprouter_guard'
check "and port security still is" nft list set bridge bgprouter_portsec s0
ip neigh flush dev vlan10
check "h1 passes both" pingr h1
check "the other ports work" pingr h3
v=$(violations) s=$(secure)
ip -n h1 addr add 10.10.0.77/24 dev eth0
check "a secure address with another IP address: the guard drops it" sh -c '! ip netns exec h1 ping -c2 -i0.2 -W1 -I 10.10.0.77 10.10.0.1'
ip -n h1 addr del 10.10.0.77/24 dev eth0
check "... which is no port security violation" test "$(violations)" = "$v"
mac h1 02:00:00:00:01:09
check "a configured secure address without a binding: the guard drops it" sh -c '! ip netns exec h1 ping -c2 -i0.2 -W1 10.10.0.1'
mac h1 02:00:00:00:01:0a
ip netns exec h1 ping -c2 -i0.2 -W1 10.10.0.1 >/dev/null 2>&1
check "frames the guard drops take no place among the secure addresses" test "$(secure)" = "$s"
# IPv6 is not guarded here: such a frame reaches port security, which refuses the address
ip netns exec h1 ping -6 -c2 -i0.2 -W1 ff02::1%eth0 >/dev/null 2>&1
sleep 1
check "what the guard lets through is still a violation (count $v -> $(violations))" test "$(violations)" -gt "$v"
check "show first-hop-security statistics counts the guard's drops" drops "[a-zA-Z]"
mac h1 02:00:00:00:01:03
check "h1's own address passes again" pingr h1
conf "no ip dhcp snooping" "no ip dhcp snooping vlan 10" "no ip arp inspection vlan 10" \
	"no ip source binding 0200.0000.0103 vlan 10 10.10.0.11 interface p1" \
	"interface p1" "no ip verify source port-security" "interface p2" "no ip arp inspection trust" "interface p3" "no ip arp inspection trust"
wait_for 10 "without the guard, port security stays" sh -c '! tc filter show dev p1 ingress | grep -q bgprouter_guard && nft list set bridge bgprouter_portsec s0'

echo "== live change and removal =="
conf "interface p1" "switchport port-security maximum 3"
wait_for 10 "maximum 3 in the table" sh -c 'nft list set bridge bgprouter_portsec s0 | grep -q "size 3"'
conf "interface p1" "no switchport port-security" "exit" "interface p2" "no switchport port-security"
wait_for 10 "removing it removes the table" sh -c '! nft list table bridge bgprouter_portsec'
ip -n h1 link set eth0 address 02:00:00:00:01:04
ip neigh flush dev vlan10
check "any address passes again" pingr h1

echo "== shutdown =="
kill -TERM "$pid"
wait "$pid"
trap - EXIT
check "no error in the log" sh -c '! grep -E "level=ERROR" /tmp/router.log'
grep -E 'WARN|ERROR' /tmp/router.log | head -20
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]

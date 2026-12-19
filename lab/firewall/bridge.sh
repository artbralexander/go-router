#!/bin/sh
# Runs on a kernel with bridge nftables (the VM image, see vm.sh), with the probe tool
# at $PROBE: port access lists on switch ports filter bridged IPv4, IPv6 and non-IP
# frames; removing them removes table bridge bgprouter.
check() { n=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "  PASS  bridge: $n"; else echo "  FAIL  bridge: $n"; sed 's/^/        /' /tmp/check.out | tail -8; return 1; fi; }
no() { ! "$@"; }
ns() { _n=$1; shift; ip netns exec "$_n" "$@"; }
for h in a b; do
  ip netns add $h
  ip link add p$h type veth peer name eth0 netns $h
  ip link set p$h up
  ns $h ip link set lo up
  ns $h ip link set eth0 up
done
ns a ip addr add 10.10.0.2/24 dev eth0; ns a ip -6 addr add fd10::2/64 dev eth0 nodad
ns b ip addr add 10.10.0.3/24 dev eth0; ns b ip -6 addr add fd10::3/64 dev eth0 nodad
ns a ip link set eth0 address 02:00:00:00:00:0a
cat >/tmp/r.cfg <<'CFG'
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
vlan 10
ip access-list extended PACL
 10 deny tcp any host 10.10.0.3 eq 23
 20 permit ip any any
ipv6 access-list PACL6
 deny tcp any host fd10::3 eq 23
 permit ipv6 any any
mac access-list extended MACL
 10 permit any any 0x806 0x0
interface pa
 switchport mode access
 switchport access vlan 10
 ip access-group PACL in
 ipv6 traffic-filter PACL6 in
 mac access-group MACL in
interface pb
 switchport mode access
 switchport access vlan 10
interface vlan10
 ip address 10.10.0.1/24
end
CFG
bgprouter -config /tmp/r.cfg >/tmp/router.log 2>&1 &
sleep 5
for p in 22 23; do ns b $PROBE tcp-echo :$p >/dev/null 2>&1 & done
sleep 1
cli() { bgprouter cli "$@" 2>&1; }

echo "== port access lists =="
check "table bridge bgprouter is loaded" nft list table bridge bgprouter
check "bridged IPv4 to a permitted port passes" ns a $PROBE echo 10.10.0.3:22 -w 3
check "bridged IPv4 to port 23 is denied" no ns a $PROBE connect 10.10.0.3:23 -w 2
check "bridged IPv6 to a permitted port passes" ns a $PROBE echo [fd10::3]:22 -w 3
check "bridged IPv6 to port 23 is denied" no ns a $PROBE connect [fd10::3]:23 -w 2
check "the other direction has no list (b to a)" ns b ping -c1 -W2 10.10.0.2
check "the router itself is reached through the port" ns a ping -c1 -W2 10.10.0.1
check "show access-lists counts the bridged denies" sh -c 'bgprouter cli -c "show access-lists PACL" | grep -E "10 deny tcp any host 10.10.0.3 eq 23 \([1-9]"'
check "show access-lists lists the MAC list" sh -c 'bgprouter cli -c "show access-lists MACL" | grep -E "Extended MAC access list MACL" && bgprouter cli -c "show access-lists MACL" | grep -E "permit any any 0x806 0x0 \([1-9]"'

echo "== MAC list: ARP must be permitted =="
bgprouter cli -c "configure terminal" -c "mac access-list extended MACL" -c "no 10" -c "10 deny any any 0x806 0x0" -c "20 permit any any" -c end >/tmp/cli.log 2>&1
ns a ip neigh flush all; ns b ip neigh flush all
check "with ARP denied, a cannot resolve b" no ns a ping -c1 -W2 10.10.0.3
check "the ARP deny counted" sh -c 'bgprouter cli -c "show access-lists MACL" | grep -E "10 deny any any 0x806 0x0 \([1-9]"'
bgprouter cli -c "configure terminal" -c "mac access-list extended MACL" -c "no 10" -c "10 deny host 0200.0000.000b any" -c end >/tmp/cli.log 2>&1
ns a ip neigh flush all
check "a deny for another source MAC lets ARP through again" ns a ping -c2 -W2 10.10.0.3 || { nft list table bridge bgprouter; bgprouter cli -c "show access-lists MACL"; tail -5 /tmp/router.log; }

echo "== removing the port lists =="
bgprouter cli -c "configure terminal" -c "interface pa" -c "no ip access-group PACL in" -c "no ipv6 traffic-filter PACL6 in" -c "no mac access-group MACL in" -c end >/tmp/cli.log 2>&1
check "the bridge table is gone" no nft list table bridge bgprouter
check "port 23 is reachable again" ns a $PROBE echo 10.10.0.3:23 -w 3
check "router log: no errors" no grep -E "level=ERROR" /tmp/router.log
echo "BRIDGE DONE"

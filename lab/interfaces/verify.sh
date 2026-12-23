#!/bin/sh
# Interface settings against a real kernel, with hosts in network namespaces: shutdown,
# mac-address, secondary and IPv6 addresses, QinQ and 802.1ad subinterfaces, ip
# unnumbered, proxy ARP and ND, static ARP/ND entries, the ARP/ND tables per VRF, counters
# and link monitoring. Run in an isolated router container (in your private Docker daemon):
#   docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/interfaces/verify.sh
set -u
pass=0
failed=0
ok() { echo "PASS $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; failed=$((failed + 1)); }
# check NAME CMD...: the command must succeed now
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
# wait_for SECONDS NAME CMD...
wait_for() {
  t=$1; n=$2; shift 2
  i=0
  while [ $i -lt "$t" ]; do
    if "$@" >/dev/null 2>&1; then ok "$n"; return; fi
    sleep 1; i=$((i + 1))
  done
  bad "$n"
}
# never NAME CMD...: the command must fail
never() { n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$n"; else ok "$n"; fi; }
cli() { bgprouter cli -c "$1"; }
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli; }
h() { _ns=$1; shift; ip netns exec "$_ns" "$@"; }

sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv4.ip_forward=1 2>/dev/null || true
# hosts: h1 (eth1), h2 (eth2), h3 (eth3, tagged), h4 (eth4, unnumbered), h5 (eth5, vrf red)
for i in 1 2 3 4 5; do
  ip netns add h$i
  ip link add eth$i type veth peer name eth0 netns h$i
  ip netns exec h$i ip link set lo up
  ip netns exec h$i ip link set eth0 up
  ip link set eth$i up
done
h h1 ip addr add 192.168.1.10/24 dev eth0
h h1 ip addr add 192.168.2.10/24 dev eth0
h h1 ip -6 addr add 2001:db8:1::10/64 dev eth0 nodad
h h1 ip -6 addr add 2001:db8:3::10/64 dev eth0 nodad
h h1 ip route add default via 192.168.1.1
h h1 ip -6 route add default via 2001:db8:1::1
# h2 believes h1 is on its own link: only proxy ARP / proxy ND reach it
h h2 ip addr add 10.2.0.10/24 dev eth0
h h2 ip route add 192.168.1.0/24 dev eth0
h h2 ip -6 addr add 2001:db8:2::10/64 dev eth0 nodad
h h2 ip -6 route add 2001:db8:1::/64 dev eth0
h h1 ip route add 10.2.0.0/24 via 192.168.1.1
# h3: QinQ (outer 100 / inner 200 over 802.1Q) and 802.1ad (outer 300 / inner 7)
h h3 ip link add link eth0 name eth0.100 type vlan id 100
h h3 ip link add link eth0.100 name in200 type vlan id 200
h h3 ip link add link eth0 name eth0.300 type vlan protocol 802.1ad id 300
h h3 ip link add link eth0.300 name in7 type vlan id 7
for d in eth0.100 in200 eth0.300 in7; do h h3 ip link set "$d" up; done
h h3 ip addr add 10.1.0.2/30 dev in200
h h3 ip addr add 10.1.0.6/30 dev in7
# h4: unnumbered link, the router's loopback address is the gateway
h h4 ip addr add 10.255.0.4/32 dev eth0
h h4 ip route add 10.255.0.1/32 dev eth0
h h4 ip route add default via 10.255.0.1
h h5 ip addr add 10.9.0.10/24 dev eth0
mac1=$(cat /sys/class/net/eth1/address)

cat >/tmp/r.conf <<'EOC'
router-id 10.255.0.1
ip routing
ipv6 unicast-routing
vrf definition red
!
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
interface eth1
 description to h1
 ip address 192.168.1.1 255.255.255.0
 ip address 192.168.2.1 255.255.255.0 secondary
 ipv6 address 2001:db8:1::1/64
 ipv6 address 2001:db8:3::1/64
interface eth2
 ip address 10.2.0.1 255.255.255.0
 ipv6 address 2001:db8:2::1/64
interface eth3
interface eth4
 ip unnumbered Loopback0
interface eth5
 vrf forwarding red
 ip address 10.9.0.1 255.255.255.0
ip route 10.255.0.4 255.255.255.255 eth4
EOC
bgprouter -config /tmp/r.conf >/tmp/r.log 2>&1 &
pid=$!
wait_for 30 "router API answers" bgprouter cli -c "show version"

echo "== addresses"
wait_for 20 "primary address" h h1 ping -c1 -W1 192.168.1.1
check "secondary address" h h1 ping -c1 -W1 192.168.2.1
wait_for 20 "two IPv6 addresses" sh -c 'ip netns exec h1 ping -c1 -W1 2001:db8:1::1 && ip netns exec h1 ping -c1 -W1 2001:db8:3::1'
check "show ip interface lists the secondary" sh -c 'bgprouter cli -c "show ip interface eth1" | grep -q "Secondary address 192.168.2.1/24"'

echo "== shutdown"
conf "interface eth1" "shutdown" >/dev/null
wait_for 10 "shutdown takes the link down" sh -c '! ip link show eth1 | grep -q "<.*,UP"'
never "no traffic to a shut interface" h h1 ping -c1 -W1 192.168.1.1
check "show interfaces says administratively down" sh -c 'bgprouter cli -c "show interfaces eth1" | grep -q "administratively down"'
check "connected route withdrawn" sh -c '! ip route show 192.168.1.0/24 | grep -q eth1'
check "admin down logged" grep -q "administratively down" /tmp/r.log
conf "interface eth1" "no shutdown" >/dev/null
wait_for 10 "no shutdown brings it back" h h1 ping -c1 -W1 192.168.1.1
check "the address survived" sh -c 'ip addr show eth1 | grep -q 192.168.1.1/24'

echo "== mac-address"
conf "interface eth1" "mac-address 0200.5e10.0001" >/dev/null
wait_for 10 "MAC address set" sh -c '[ "$(cat /sys/class/net/eth1/address)" = 02:00:5e:10:00:01 ]'
h h1 ip neigh flush dev eth0
check "the host learns the new MAC" sh -c 'ip netns exec h1 ping -c1 -W1 192.168.1.1 && ip netns exec h1 ip neigh show 192.168.1.1 | grep -q 02:00:5e:10:00:01'
conf "interface eth1" "no mac-address" >/dev/null
wait_for 10 "no mac-address restores the original" sh -c "[ \"\$(cat /sys/class/net/eth1/address)\" = $mac1 ]"

echo "== QinQ subinterfaces"
conf "interface eth3.100" "encapsulation dot1q 100 second-dot1q 200" "ip address 10.1.0.1 255.255.255.252" \
  "interface eth3.300" "encapsulation dot1ad 300 dot1q 7" "ip address 10.1.0.5 255.255.255.252" >/dev/null
wait_for 15 "802.1Q in 802.1Q" ping -c1 -W1 10.1.0.2
wait_for 15 "802.1Q in 802.1ad" ping -c1 -W1 10.1.0.6
check "outer 802.1ad device" sh -c 'ip -d link show eth3.ad300 | grep -q "vlan protocol 802.1ad id 300"'
check "inner device on the outer one" sh -c 'ip -d link show eth3.100 | grep -q "eth3.100@eth3.q100"'
conf "interface eth3.100" "shutdown" >/dev/null
wait_for 10 "a shut QinQ subinterface stops" sh -c '! ping -c1 -W1 10.1.0.2'
conf "no interface eth3.100" "no interface eth3.300" >/dev/null
wait_for 15 "removing them removes outer and inner devices" sh -c '! ip link show eth3.100 && ! ip link show eth3.q100 && ! ip link show eth3.ad300 && ! ip link show eth3.300'
conf "interface eth3.100" "encapsulation dot1q 100 second-dot1q 200" "ip address 10.1.0.1 255.255.255.252" >/dev/null
wait_for 15 "recreated QinQ subinterface passes traffic" ping -c1 -W1 10.1.0.2

echo "== ip unnumbered"
wait_for 15 "unnumbered link borrows the loopback address" sh -c 'ip addr show eth4 | grep -q "10.255.0.1/32"'
wait_for 15 "host behind an unnumbered link reaches the router" h h4 ping -c1 -W1 10.255.0.1
check "and through it h1" h h4 ping -c1 -W1 192.168.1.10

echo "== proxy ARP and ND"
never "without proxy-arp h2 cannot reach h1" h h2 ping -c1 -W1 192.168.1.10
conf "interface eth2" "ip proxy-arp" "ipv6 nd proxy 2001:db8:1::10" >/dev/null
wait_for 15 "proxy-arp answers for h1" h h2 ping -c1 -W1 192.168.1.10
check "proxy_arp sysctl" sh -c '[ "$(cat /proc/sys/net/ipv4/conf/eth2/proxy_arp)" = 1 ]'
wait_for 15 "proxy ND answers for h1" h h2 ping -c1 -W1 2001:db8:1::10
conf "interface eth2" "no ip proxy-arp" "no ipv6 nd proxy 2001:db8:1::10" >/dev/null
wait_for 10 "no ip proxy-arp turns it off" sh -c '[ "$(cat /proc/sys/net/ipv4/conf/eth2/proxy_arp)" = 0 ] && [ "$(cat /proc/sys/net/ipv6/conf/eth2/proxy_ndp)" = 0 ]'
check "proxy ND entry removed" sh -c '! ip -6 neigh show proxy | grep -q 2001:db8:1::10'

echo "== static neighbors and tables"
conf "arp 192.168.1.99 0011.2233.4455 arpa" "ipv6 neighbor 2001:db8:1::99 eth1 0011.2233.4466" "arp vrf red 10.9.0.99 0011.2233.4477 arpa" >/dev/null
wait_for 10 "static ARP entry" sh -c 'ip neigh show 192.168.1.99 dev eth1 | grep -q "00:11:22:33:44:55 PERMANENT"'
check "static ND entry" sh -c 'ip -6 neigh show 2001:db8:1::99 | grep -q "00:11:22:33:44:66 PERMANENT"'
check "static ARP entry in vrf red" sh -c 'ip neigh show 10.9.0.99 dev eth5 | grep -q PERMANENT'
ping -c1 -W1 192.168.1.10 >/dev/null 2>&1
ip vrf exec red ping -c1 -W1 10.9.0.10 >/dev/null 2>&1
check "show ip arp" sh -c 'bgprouter cli -c "show ip arp" | grep -q "192.168.1.99 .*0011.2233.4455"'
check "show ip arp leaves out vrf red" sh -c '! bgprouter cli -c "show ip arp" | grep -q 10.9.0'
check "show ip arp vrf red" sh -c 'bgprouter cli -c "show ip arp vrf red" | grep -q "10.9.0.10 "'
check "show ipv6 neighbors" sh -c 'bgprouter cli -c "show ipv6 neighbors eth1" | grep -q 2001:db8:1::99'
cli "clear arp-cache interface eth1" >/dev/null
check "clear arp-cache drops learned entries" sh -c '! ip neigh show 192.168.1.10 dev eth1 | grep -qv FAILED'
check "clear arp-cache keeps static entries" sh -c 'ip neigh show 192.168.1.99 dev eth1 | grep -q PERMANENT'
conf "no arp 192.168.1.99 0011.2233.4455 arpa" >/dev/null
wait_for 10 "removing arp removes the entry" sh -c '! ip neigh show 192.168.1.99 dev eth1 | grep -q PERMANENT'

echo "== counters and link monitoring"
h h1 ping -c5 -i0.2 -W1 192.168.1.1 >/dev/null
check "show interfaces counters" sh -c 'bgprouter cli -c "show interfaces counters" | grep -q "^eth1 "'
cli "clear counters eth1" >/dev/null
check "cleared counters start from zero" sh -c 'bgprouter cli -c "show interfaces eth1" | grep -Eq "^ +[0-3] packets input"'
check "and say when" sh -c 'bgprouter cli -c "show interfaces eth1" | grep -q "counters 00:00:0"'
check "veth speed from ethtool" sh -c 'bgprouter cli -c "show interfaces eth1" | grep -q "Mb/s"'
h h1 ip link set eth0 down
wait_for 10 "link down logged" grep -q 'link state changed" interface=eth1 state=down flaps=1' /tmp/r.log
h h1 ip link set eth0 up
wait_for 10 "link up logged" sh -c 'grep "link state changed\" interface=eth1 state=up" /tmp/r.log | grep -q flaps=1'
check "flap counted" sh -c 'bgprouter cli -c "show interfaces eth1" | grep -q "1 link flaps"'
conf "interface eth1" "speed 100" >/dev/null
wait_for 10 "a refused speed is reported" sh -c 'bgprouter cli -c "show interfaces eth1" | grep -q "Not in effect: link settings"'
conf "interface eth1" "no speed" >/dev/null

echo "== port-channel modes"
ip netns add h6
for i in 6 7; do
  ip link add eth$i type veth peer name p$i netns h6
  ip link set eth$i up
done
# a backup member drops what it receives: both ends prefer the same link
h h6 ip link add bond0 type bond mode active-backup miimon 50
h h6 ip link set p6 master bond0
h h6 ip link set p7 master bond0
h h6 ip link set bond0 type bond primary p7
h h6 ip link set bond0 up
h h6 ip addr add 10.6.0.10/24 dev bond0
conf "port-channel 6 mode active-backup" "port-channel 6 primary eth7" "port-channel 6 link-monitor mii 50" \
  "port-channel 6 min-links 1" "interface eth6" "channel-group 6 mode on" "interface eth7" "channel-group 6 mode on" \
  "interface po6" "ip address 10.6.0.1 255.255.255.0" >/dev/null
wait_for 15 "active-backup bond created" grep -q "fault-tolerance (active-backup)" /proc/net/bonding/po6
check "primary member is active" grep -q "Currently Active Slave: eth7" /proc/net/bonding/po6
check "MII interval" grep -q "MII Polling Interval (ms): 50" /proc/net/bonding/po6
check "min_links" sh -c 'ip -d link show po6 | grep -q "min_links 1"'
wait_for 15 "traffic over the bond" h h6 ping -c1 -W1 10.6.0.1
check "show etherchannel detail" sh -c 'bgprouter cli -c "show etherchannel detail" | grep -q "Mode: active-backup"'
check "show etherchannel detail: active member" sh -c 'bgprouter cli -c "show etherchannel detail" | grep -q "Active member: eth7"'
idx=$(cat /sys/class/net/po6/ifindex)
conf "port-channel 6 link-monitor arp 200" "port-channel 6 arp-target 10.6.0.10" >/dev/null
wait_for 15 "ARP monitoring set" grep -q "ARP Polling Interval (ms): 200" /proc/net/bonding/po6
check "ARP target set" grep -q "10.6.0.10" /proc/net/bonding/po6
check "changed in place (same bond)" sh -c "[ \$(cat /sys/class/net/po6/ifindex) = $idx ]"
h h6 ip link set p7 down
wait_for 15 "failover to the other member" grep -q "Currently Active Slave: eth6" /proc/net/bonding/po6
wait_for 15 "traffic after failover" h h6 ping -c1 -W1 10.6.0.1
h h6 ip link set p7 up
conf "no port-channel 6 primary" "no port-channel 6 mode active-backup" >/dev/null
wait_for 15 "back to balance-xor" grep -q "load balancing (xor)" /proc/net/bonding/po6
conf "no interface po6" "interface eth6" "no channel-group 6 mode on" "interface eth7" "no channel-group 6 mode on" \
  "no port-channel 6 link-monitor arp 200" "no port-channel 6 arp-target 10.6.0.10" "no port-channel 6 min-links 1" \
  "no port-channel 6 link-monitor mii 50" "no port-channel 6" >/dev/null
wait_for 15 "bond removed" sh -c '! ip link show po6'

echo "== switch: allowed VLANs, MAC table, snooping"
for i in 7 8; do
  ip netns add h$i
  ip link add eth$((i + 1)) type veth peer name eth0 netns h$i
  ip link set eth$((i + 1)) up
  h h$i ip link set eth0 up
done
# h7 on trunk eth8 (VLAN 10 tagged), h8 on access port eth9 (VLAN 10)
h h7 ip link add link eth0 name eth0.10 type vlan id 10
h h7 ip link set eth0.10 up
h h7 ip addr add 10.10.0.7/24 dev eth0.10
h h8 ip addr add 10.10.0.8/24 dev eth0
mac8=$(h h8 cat /sys/class/net/eth0/address)
conf "vlan 10" "vlan 20" "interface eth9" "switchport access vlan 10" "interface eth8" "switchport mode trunk" \
  "switchport trunk allowed vlan 20" >/dev/null
wait_for 15 "trunk carries VLAN 20" sh -c 'bridge vlan show dev eth8 | grep -qw 20'
never "and not VLAN 10" h h7 ping -c1 -W1 10.10.0.8
conf "interface eth8" "switchport trunk allowed vlan add 10" >/dev/null
wait_for 15 "allowed vlan add" sh -c 'bridge vlan show dev eth8 | grep -qw 10'
wait_for 15 "traffic in the added VLAN" h h7 ping -c1 -W1 10.10.0.8
check "running configuration shows one list" sh -c 'bgprouter cli -c "show running-config" | grep -q "switchport trunk allowed vlan 10,20"'
conf "interface eth8" "switchport trunk allowed vlan remove 20" >/dev/null
wait_for 15 "allowed vlan remove" sh -c '! bridge vlan show dev eth8 | grep -qw 20'
check "learned MAC" sh -c "bridge fdb show br sw0 | grep -q '$mac8'"
check "clear mac address-table dynamic vlan 10" sh -c '[ -z "$(bgprouter cli -c "clear mac address-table dynamic vlan 10" 2>&1)" ]'
check "learned MAC cleared" sh -c "! bridge fdb show br sw0 | grep '$mac8' | grep -qv permanent"
check "snooping on by default" grep -q 1 /sys/class/net/sw0/bridge/multicast_snooping
conf "no ip igmp snooping" >/dev/null
wait_for 15 "no ip igmp snooping" grep -q 0 /sys/class/net/sw0/bridge/multicast_snooping
conf "ip igmp snooping" "ip igmp snooping querier" >/dev/null
wait_for 15 "snooping back on" grep -q 1 /sys/class/net/sw0/bridge/multicast_snooping
wait_for 15 "querier" grep -q 1 /sys/class/net/sw0/bridge/multicast_querier
check "show ip igmp snooping" sh -c 'bgprouter cli -c "show ip igmp snooping" | grep -q "sw0 .*Enabled .*Enabled"'
bridge mdb add dev sw0 port eth9 grp 239.1.1.1 permanent vid 10
check "show ip igmp snooping groups" sh -c 'bgprouter cli -c "show ip igmp snooping groups" | grep -q "239.1.1.1 .*eth9"'

echo "== routed interfaces that are recreated"
# the kernel forgets addresses, VRF and subinterfaces with the device: the router puts them back
plug() { # NAME HOST: a new pair, as a hot-plugged adapter; the router's end stays down
  ip link add "$1" type veth peer name eth0 netns "$2"
  h "$2" ip link set eth0 up
}
for i in 9 10; do ip netns add h$i; plug rt$i h$i; done
conf "vrf definition back" >/dev/null
conf "interface rt9" "ip address 10.90.0.1 255.255.255.0" "ipv6 address 2001:db8:90::1/64" "mtu 1400" \
  "interface rt9.7" "encapsulation dot1q 7" "ip address 10.97.0.1 255.255.255.0" \
  "interface rt10" "vrf forwarding back" "ip address 10.100.0.1 255.255.255.0" "ipv6 address 2001:db8:100::1/64" >/dev/null
conf "ip route 10.99.99.0 255.255.255.0 10.90.0.2" >/dev/null
state() { # what must come back
  for i in rt9 rt9.7 rt10; do
    echo "$i mtu $(cat /sys/class/net/$i/mtu) master $(basename "$(readlink /sys/class/net/$i/master)")" \
      "$(ip -br addr show dev $i scope global | tr -s ' ' | cut -d' ' -f3-)"
  done
  ip route show 10.99.99.0/24
}
wait_for 15 "the route through rt9.7's parent is there" sh -c 'ip link set rt9 up; ip route show 10.99.99.0/24 | grep -q rt9'
wait_for 15 "rt10 is in its VRF" sh -c 'ip addr show dev rt10 | grep -q "master back" && ip addr show dev rt10 | grep -q 10.100.0.1'
sleep 2
state >/tmp/rt.before; others=$(ip -o addr show | grep -v ' rt[0-9]' | sort | cksum)
ip link del rt9; ip link del rt10; plug rt9 h9; plug rt10 h10
back() { state >/tmp/rt.now 2>/dev/null; cmp -s /tmp/rt.before /tmp/rt.now; }
wait_for 15 "addresses, VRF, MTU, subinterface and route are back" back
back || diff /tmp/rt.before /tmp/rt.now
h h9 ip addr add 10.90.0.2/24 dev eth0; h h10 ip addr add 10.100.0.2/24 dev eth0
h h9 ip link add link eth0 name eth0.7 type vlan id 7; h h9 ip addr add 10.97.0.2/24 dev eth0.7; h h9 ip link set eth0.7 up
wait_for 10 "traffic on the interface" h h9 ping -c1 -W1 10.90.0.1
wait_for 10 "on its subinterface" h h9 ping -c1 -W1 10.97.0.1
wait_for 10 "and in the VRF" h h10 ping -c1 -W1 10.100.0.1
check "the other interfaces' addresses did not change" [ "$(ip -o addr show | grep -v ' rt[0-9]' | sort | cksum)" = "$others" ]
check "the log says so" grep -q 'interface is back: set up again.*interface=rt10.*vrf=back' /tmp/r.log
# in somebody else's bridge: left there until the next configuration change
ip link add br-lab type bridge
ip link del rt10; ip link add rt10 master br-lab type veth peer name eth0 netns h10
sleep 7
check "a new rt10 in somebody's bridge stays there" sh -c 'ip link show rt10 | grep -q "master br-lab"'
conf "interface rt9" "description changed" >/dev/null
wait_for 10 "the next configuration change puts it into its VRF" sh -c 'ip addr show dev rt10 | grep -q "master back" && ip addr show dev rt10 | grep -q 10.100.0.1'
# an address removed by hand is not put back between changes, and a shut port stays down
conf "interface rt9" "shutdown" >/dev/null
ip link del rt9; plug rt9 h9
wait_for 10 "a shut interface gets its address back" sh -c 'ip addr show dev rt9 | grep -q 10.90.0.1'
sleep 2
check "and stays down" sh -c '! ip -br link show rt9 | grep -q "[<,]UP[,>]"'
ip link del br-lab

echo "== stop"
kill -TERM "$pid"
wait "$pid"
grep -E 'WARN|ERROR' /tmp/r.log | grep -v 'link settings' | tail -20
echo "passed: $pass  failed: $failed"
[ "$failed" = 0 ]

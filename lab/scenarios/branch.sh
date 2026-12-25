#!/bin/bash
# Scenario C, a branch office: two bgprouters as a VRRP pair on the LAN. r1 (branch.conf)
# is master, with two uplinks in failover (multi-WAN with IP SLA tracking), NAT and zones,
# a GRE tunnel to HQ, QoS and NetFlow on the WAN, SNMP, NTP and syslog. r2 is the backup
# with one uplink of its own.
#
#   h 10.10.0.10, nms 10.10.0.50 --lanbr-- r1 .1 --wan1-- isp1 --\
#     VIP 10.10.0.254, 2001:db8:10::fe      |  \-wan2-- isp2 ----- inet: 203.0.113.10 (server)
#                                           r2 .2 --wan3--------/        203.0.113.123 (NTP)
#                                                                        203.0.113.50 (HQ GRE end,
#                                                                        HQ LAN 10.50.0.1)
# Runs inside a bgplab-qa container: lab/scenarios/run.sh branch.
cd "$(dirname "$0")" || exit 1
. ./lib.sh
rcli() { local n=$1; shift; local a=() l; for l in "$@"; do a+=(-c "$l"); done; nsx "$n" bgprouter cli -a "/run/$n.sock" "${a[@]}" 2>&1; }
vrrp_state() { rcli "$1" "show vrrp brief" | awk -v f="$2" '$2 == 1 && $3 == f {print $8}'; }
is() { [ "$(vrrp_state "$1" "$2")" = "$3" ]; }
# peer NS: the source address the Internet server saw
peer() { nsx "$1" curl --http0.9 -s -m 3 http://203.0.113.10/ | sed -n 's/^peer=//p'; }
export -f nsx rcli vrrp_state is peer   # for the bash -c checks

# ---- topology
ip link add lanbr type bridge; ip link set lanbr up
for n in h nms r1 r2 isp1 isp2 inet; do ip netns add $n; nsx $n ip link set lo up; done
for n in h nms r1 r2; do
  ip link add p-$n type veth peer name eth0 netns $n
  ip link set p-$n master lanbr up; nsx $n ip link set eth0 up
done
nsx h ip addr add 10.10.0.10/24 dev eth0; nsx h ip -6 addr add 2001:db8:10::10/64 dev eth0 nodad
nsx h ip route add default via 10.10.0.254; nsx h ip -6 route add default via 2001:db8:10::fe
nsx nms ip addr add 10.10.0.50/24 dev eth0; nsx nms ip route add default via 10.10.0.254
link() { # link NS1 IF1 ADDR1 NS2 IF2 ADDR2
  ip link add "$2" netns "$1" type veth peer name "$5" netns "$4"
  nsx "$1" ip link set "$2" up; nsx "$4" ip link set "$5" up
  [ -n "$3" ] && nsx "$1" ip addr add "$3" dev "$2"
  [ -n "$6" ] && nsx "$4" ip addr add "$6" dev "$5"
}
link r1 wan1 "" isp1 dn0 192.0.2.1/30
link r1 wan2 "" isp2 dn0 198.51.100.1/30
link r2 wan3 "" inet r2 100.64.0.1/30
link isp1 up0 10.0.1.1/30 inet i1 10.0.1.2/30
link isp2 up0 10.0.2.1/30 inet i2 10.0.2.2/30
nsx isp1 ip -6 addr add 2001:db8:1::1/64 dev dn0 nodad
nsx isp1 ip -6 addr add 2001:db8:91::1/64 dev up0 nodad; nsx inet ip -6 addr add 2001:db8:91::2/64 dev i1 nodad
for n in isp1 isp2 inet r1 r2; do nsx $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0; done
nsx isp1 ip route add default via 10.0.1.2; nsx isp2 ip route add default via 10.0.2.2
nsx isp1 ip -6 route add default via 2001:db8:91::2
nsx isp1 ip route add 10.10.0.0/24 via 192.0.2.2   # only for the negative check (WAN -> LAN)
nsx isp1 ip -6 route add 2001:db8:10::/64 via 2001:db8:1::2
nsx inet sh -c 'ip addr add 203.0.113.10/32 dev lo; ip addr add 203.0.113.123/32 dev lo; ip addr add 203.0.113.50/32 dev lo
  ip -6 addr add 2001:db8:99::10/128 dev lo
  ip route add 192.0.2.0/30 via 10.0.1.1; ip route add 198.51.100.0/30 via 10.0.2.1
  ip -6 route add 2001:db8:1::/64 via 2001:db8:91::1; ip -6 route add 2001:db8:10::/64 via 2001:db8:91::1
  ip tunnel add gre1 mode gre local 203.0.113.50 remote 192.0.2.2
  ip addr add 10.200.0.2/30 dev gre1; ip link set gre1 up
  ip link add hq type dummy; ip addr add 10.50.0.1/24 dev hq; ip link set hq up
  ip route add 10.10.0.0/24 dev gre1'
nsx inet socat -T2 TCP4-LISTEN:80,fork,reuseaddr SYSTEM:'read l; echo peer=$SOCAT_PEERADDR' >/dev/null 2>&1 &
nsx inet socat -T2 TCP4-LISTEN:8080,bind=10.50.0.1,fork,reuseaddr SYSTEM:'read l; echo hq peer=$SOCAT_PEERADDR' >/dev/null 2>&1 &
nsx inet busybox ntpd -n -l >/dev/null 2>&1 &
nsx h socat -T2 TCP4-LISTEN:22,fork,reuseaddr SYSTEM:'echo ssh' >/dev/null 2>&1 &
# the management host: syslog and flow collector
nsx nms socat -u UDP-RECV:514 OPEN:/tmp/syslog.txt,creat,append >/dev/null 2>&1 &
nsx nms tcpdump -n -i eth0 -w /tmp/flows.pcap udp port 2055 >/dev/null 2>&1 &

# ---- the routers
{ echo "api socket /run/r1.sock"; cat branch.conf; } >/tmp/r1.conf
cat >/tmp/r2.conf <<'EOF'
hostname branch2
router-id 10.10.0.2
api socket /run/r2.sock
ip routing
ipv6 unicast-routing
access-list 1 permit 10.10.0.0 0.0.0.255
interface eth0
 ip address 10.10.0.2 255.255.255.0
 ipv6 address 2001:db8:10::2/64
 ip nat inside
 vrrp 1 address-family ipv4
  address 10.10.0.254 primary
  priority 100
  timers advertise 500
 vrrp 1 address-family ipv6
  address 2001:db8:10::fe/64
  priority 100
  timers advertise 500
interface wan3
 ip address 100.64.0.2 255.255.255.252
 ip nat outside
ip nat inside source list 1 interface wan3 overload
ip route 0.0.0.0 0.0.0.0 100.64.0.1
end
EOF
for n in r1 r2; do nsx $n bgprouter -config /tmp/$n.conf >/tmp/$n.log 2>&1 & done

section "start"
wait_for 30 "r1 answers its CLI" rcli r1 "show version"
wait_for 30 "r2 answers its CLI" rcli r2 "show version"
check "no ERROR at start" bash -c '! grep -h level=ERROR /tmp/r1.log /tmp/r2.log | grep -q .'
wait_for 20 "VRRP: r1 is master (IPv4)" is r1 IPv4 MASTER
wait_for 20 "VRRP: r2 is backup (IPv4)" is r2 IPv4 BACKUP
wait_for 20 "VRRP: r1 is master (IPv6)" is r1 IPv6 MASTER
wait_for 60 "multi-WAN: both uplinks healthy" bash -c 'o=$(rcli r1 "show wan uplinks"); echo "$o" | grep ISP1 | grep -q active && echo "$o" | grep ISP2 | grep -q standby'

[ "$HOLD" = start ] && sleep infinity   # HOLD=start keeps the lab up for debugging
section "traffic through the VIP"
wait_for 20 "h reaches the Internet through r1 and ISP1 (NAT to 192.0.2.2)" bash -c '[ "$(peer h)" = 192.0.2.2 ]'
check "IPv6: h reaches the Internet through the VIP" nsx h ping -6 -c 2 -W 2 2001:db8:99::10
wait_for 20 "GRE: h reaches HQ through the tunnel, unNATed" bash -c 'nsx h curl --http0.9 -s -m 3 http://10.50.0.1:8080/ | grep -q "peer=10.10.0.10"'
check "the tunnel carried it (Tunnel0 tx > 0)" bash -c '[ $(nsx r1 cat /sys/class/net/Tunnel0/statistics/tx_packets) -gt 0 ]'
refuse "zones: the WAN cannot open a connection to h" nsx isp1 nc -z -w 2 10.10.0.10 22
check "zones: HQ can (zone-pair HQ-LAN)" nsx inet nc -z -w 2 -s 10.50.0.1 10.10.0.10 22

section "QoS on wan1"
wait_for 20 "an HTB shaper at 20 Mbit/s on wan1" bash -c 'nsx r1 tc class show dev wan1 | grep -q "rate 20Mbit"'
wait_for 20 "show policy-map interface wan1 counts packets" bash -c 'rcli r1 "show policy-map interface wan1" | grep -qiE "packets [1-9]|[1-9][0-9]* packets"'

section "SNMP, NTP, syslog, NetFlow"
if command -v snmpget >/dev/null; then
  wait_for 20 "SNMP: nms reads sysName (community qa-ro, ACL 20)" bash -c 'nsx nms snmpget -v2c -c qa-ro -t 2 -r 0 -Oqv 10.10.0.1 1.3.6.1.2.1.1.5.0 | grep -q branch1'
  refuse "SNMP: h is not in ACL 20 and gets nothing" nsx h snmpget -v2c -c qa-ro -t 2 -r 0 10.10.0.1 1.3.6.1.2.1.1.5.0
  refuse "SNMP: a wrong community gets nothing" nsx nms snmpget -v2c -c wrong -t 2 -r 0 10.10.0.1 1.3.6.1.2.1.1.5.0
else
  skip "SNMP checks" "no snmpget in the image (net-snmp-tools)"
fi
wait_for 40 "NTP: r1 polls 203.0.113.123 (reach not 0)" bash -c 'rcli r1 "show ntp associations" | grep 203.0.113.123 | awk "{for (i=1;i<=NF;i++) if (\$i ~ /^[0-7]+$/ && length(\$i) <= 3) r=\$i} END {exit !(r != \"\" && r != \"0\")}"'
rcli r1 "show ntp associations" | sed 's/^/    /'
nsx h ping -c 3 -W 1 203.0.113.10 >/dev/null
wait_for 60 "NetFlow: the collector receives export packets" bash -c '[ $(nsx nms tcpdump -r /tmp/flows.pcap 2>/dev/null | wc -l) -gt 0 ]'

section "uplink failover (ISP1's upstream fails, its link stays up)"
nsx inet ip link set i1 down
wait_for 20 "multi-WAN: ISP1 down" bash -c 'rcli r1 "show wan uplinks" | grep ISP1 | grep -qi down'
wait_for 20 "h now leaves through ISP2 (NAT to 198.51.100.2)" bash -c '[ "$(peer h)" = 198.51.100.2 ]'
nsx inet ip link set i1 up
# the kernel dropped inet's IPv6 address and routes through i1 with the link, and
# isp1's routes with its carrier
nsx isp1 sh -c 'ip route replace default via 10.0.1.2; ip -6 route replace default via 2001:db8:91::2'
nsx inet sh -c 'ip -6 addr add 2001:db8:91::2/64 dev i1 nodad; ip route replace 192.0.2.0/30 via 10.0.1.1; ip -6 route replace 2001:db8:1::/64 via 2001:db8:91::1; ip -6 route replace 2001:db8:10::/64 via 2001:db8:91::1'
wait_for 30 "ISP1 is back and carries new connections" bash -c '[ "$(peer h)" = 192.0.2.2 ]'
check "syslog: nms received r1's messages" bash -c 'nsx nms grep -q . /tmp/syslog.txt'

section "VRRP failover (r1's LAN link fails)"
nsx r1 ip link set eth0 down
wait_for 15 "r2 becomes master" is r2 IPv4 MASTER
wait_for 20 "h reaches the Internet through r2 (NAT to 100.64.0.2)" bash -c '[ "$(peer h)" = 100.64.0.2 ]'
nsx r1 ip link set eth0 up
wait_for 20 "r1 takes over again (preempt)" is r1 IPv4 MASTER
wait_for 15 "r2 is backup again" is r2 IPv4 BACKUP
wait_for 20 "h is back on r1 and ISP1" bash -c '[ "$(peer h)" = 192.0.2.2 ]'
check "r1 kept its IPv6 LAN address through the link flap" bash -c 'nsx r1 ip -6 addr show dev eth0 | grep -q 2001:db8:10::1/64'
wait_for 10 "IPv6 through the VIP after the failback" nsx h ping -6 -c 2 -W 2 2001:db8:99::10
check "syslog: the VRRP transition was logged to nms" bash -c 'nsx nms grep -qi vrrp /tmp/syslog.txt'

[ "$HOLD" = end ] && sleep infinity
section "logs"
refuse "no ERROR on r1" grep -q level=ERROR /tmp/r1.log
refuse "no ERROR on r2" grep -q level=ERROR /tmp/r2.log
if [ "$fail" != 0 ]; then
  echo "---- r1 log"; grep -E 'level=(WARN|ERROR)' /tmp/r1.log | tail -20 | cut -c1-250
  rcli r1 "show vrrp brief" "show wan uplinks" "show track" | sed 's/^/    /'
  echo "---- syslog received"; head -5 /tmp/syslog.txt 2>/dev/null
fi
summary

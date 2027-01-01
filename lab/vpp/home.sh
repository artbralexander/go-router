#!/bin/bash
# Home-router services on the VPP dataplane: runs inside the bgplab-vpp image
# (lab/vpp/verify.sh home). bgprouter with "dataplane vpp" and AF_PACKET ports:
#   vpp1  LAN with a DHCPv4 pool (kernel mode) and a DHCPv6 reservation   host1
#   vpp2  uplink to the ISP, source of an ipip tunnel (kernel mode)       isp
#   vpp3  LAN with no DHCP: forwarded by VPP; DNS, rate limit, web
#         access class through the linux-cp mirror                        host3
#   vpp4  VRF red, a network DHCPv4 pool with "vrf red"                   host4
#   vpp5  service-policy output (QoS, kernel mode)                        host5
#   vpp6  ip flow monitor (kernel mode)                                   host6
# Then NAT and the zone-based firewall are added live: every port goes to the
# kernel (reason "NAT"), the LAN is translated to the uplink's address, and the
# ISP cannot reach the LAN. Prints PASS/FAIL/SKIP.
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; else echo "  FAIL  $n"; fi; }
wait_for() { s=$1 n=$2; shift 2; i=0; while [ $i -lt "$s" ]; do "$@" >/dev/null 2>&1 && break; sleep 1; i=$((i+1)); done; check "$n" "$@"; }
no() { ! "$@"; }
V="vppctl -s /run/bgprouter/vpp/cli.sock"
cli() { bgprouter cli -c "$1" 2>&1; }
cfg() { local a=(-c "configure terminal") l; for l in "$@"; do a+=(-c "$l"); done; bgprouter cli "${a[@]}" -c end 2>&1; }
nsx() { local n=$1; shift; ip netns exec "$n" "$@"; }
# mode PORT: its line in show dataplane
mode() { cli "show dataplane" | grep "^$1 "; }
export -f cli mode nsx

[ -e /dev/vhost-net ] || mknod /dev/vhost-net c 10 238
sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

mk() { # mk NS N [ADDR GW ADDR6 GW6]
  ip netns add $1
  nsx $1 sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
  ip link add veth$2 type veth peer name eth0 netns $1
  nsx $1 ip link set lo up
  nsx $1 ip link set eth0 address 02:aa:00:00:00:0$2 up
  [ -n "$3" ] && nsx $1 ip addr add $3 dev eth0
  [ -n "$4" ] && nsx $1 ip route add default via $4
  [ -n "$5" ] && nsx $1 ip -6 addr add $5 dev eth0 nodad
  [ -n "$6" ] && nsx $1 ip -6 route add default via $6
  nsx $1 ethtool -K eth0 tx off >/dev/null
  ethtool -K veth$2 tx off >/dev/null
}
mk host1 1
mk isp 2 203.0.113.1/24 "" 2001:db8:f::1/64
mk host3 3 192.168.30.10/24 192.168.30.1 2001:db8:30::10/64 2001:db8:30::1
mk host4 4
mk host5 5 192.168.50.10/24 192.168.50.1
mk host6 6 192.168.60.10/24 192.168.60.1
nsx host3 ip addr add 192.168.30.11/24 dev eth0
# the ISP: an Internet server on its loopback, routes back to the LANs (before NAT),
# and the far end of the ipip tunnel
nsx isp bash -c 'ip addr add 198.51.100.10/32 dev lo
  for n in 10 30 50 60; do ip route add 192.168.$n.0/24 via 203.0.113.2; done
  ip -6 route add 2001:db8:30::/64 via 2001:db8:f::2
  ip tunnel add tun0 mode ipip local 203.0.113.1 remote 203.0.113.2
  ip addr add 10.120.0.2/30 dev tun0; ip link set tun0 up'
# answers with the address it saw, to show NAT
nsx isp socat -T2 TCP4-LISTEN:80,fork,reuseaddr SYSTEM:'echo peer=$SOCAT_PEERADDR' >/dev/null 2>&1 &
nsx host3 socat -T2 TCP4-LISTEN:22,fork,reuseaddr SYSTEM:'echo ssh' >/dev/null 2>&1 &

cat >/tmp/r.cfg <<'CFG'
hostname vpphome
router-id 10.255.0.1
username admin secret qa-secret
ip http server :80
access-list 10 permit 192.168.30.10
ip http access-class 10
!
vrf definition red
!
dataplane vpp
 port vpp1 af-packet veth1
 port vpp2 af-packet veth2
 port vpp3 af-packet veth3
 port vpp4 af-packet veth4
 port vpp5 af-packet veth5
 port vpp6 af-packet veth6
!
ip dns server
ip domain name home
ip host nas 192.168.10.5
ip host nas6 2001:db8:10::5
ip dns rate-limit 5
ip dns listen interface vpp1
ip dns listen interface vpp3
!
policy-map SHAPE
 class class-default
  shape average 10000000
!
flow record R4
 match ipv4 source address
 match ipv4 destination address
 collect counter packets long
flow exporter COLL
 destination 203.0.113.1
 transport udp 2055
flow monitor M4
 record R4
 exporter COLL
!
interface vpp1
 ip address 192.168.10.1/24
 ipv6 address 2001:db8:10::1/64
 ipv6 nd ra
!
interface vpp2
 ip address 203.0.113.2/24
 ipv6 address 2001:db8:f::2/64
!
interface vpp3
 ip address 192.168.30.1/24
 ipv6 address 2001:db8:30::1/64
!
interface vpp4
 vrf forwarding red
 ip address 192.168.40.1/24
!
interface vpp5
 ip address 192.168.50.1/24
 service-policy output SHAPE
!
interface vpp6
 ip address 192.168.60.1/24
 ip flow monitor M4 input
!
interface Tunnel2
 tunnel mode ipip
 tunnel source 203.0.113.2
 tunnel destination 203.0.113.1
 ip address 10.120.0.1/30
!
ip dhcp database /tmp/leases.json
ip dhcp pool vpp1
 address range 192.168.10.100 192.168.10.150
 default-router 192.168.10.1
 dns-server 192.168.10.1
ip dhcp pool red
 vrf red
 network 192.168.40.0 255.255.255.0
 address range 192.168.40.100 192.168.40.150
 default-router 192.168.40.1
!
ipv6 dhcp database /tmp/leases6.json
ipv6 dhcp pool vpp1
 address range 2001:db8:10::100 2001:db8:10::1ff
 address 2001:db8:10::50 client-id 0003.0001.02aa.0000.0001
!
ip route 198.51.100.0 255.255.255.0 203.0.113.1
!
end
CFG
bgprouter -config /tmp/r.cfg >/tmp/router.log 2>&1 &

echo "== VPP home router: start =="
wait_for 90 "VPP runs" bash -c 'bgprouter cli -c "show dataplane" | grep -q "running, pid"'
check "the configuration was accepted (no ERROR)" no grep -q 'level=ERROR' /tmp/router.log
cli "show dataplane" | sed -n '/^Port/,/^$/p' | sed 's/^/    /'

echo "== Port modes (show dataplane names the reason) =="
check "vpp1: kernel, DHCP server" bash -c 'mode vpp1 | grep -q "DHCP server"'
check "vpp4 (VRF red, a network pool): kernel, DHCP server" bash -c 'mode vpp4 | grep -q "DHCP server"'
check "vpp5: kernel, service-policy" bash -c 'mode vpp5 | grep -qi "service-policy\|QoS"'
check "vpp6: kernel, flow monitor" bash -c 'mode vpp6 | grep -qi "flow"'
check "vpp2: kernel, source of a kernel tunnel" bash -c 'mode vpp2 | grep -qi "tunnel"'
check "vpp3: forwarded by VPP" bash -c 'mode vpp3 | grep -q " VPP"'

echo "== DHCP =="
cat >/tmp/udhcpc.sh <<'EOF'
#!/bin/sh
[ "$1" = bound ] || exit 0
ip addr add $ip/${mask:-24} dev $interface
[ -n "$router" ] && ip route replace default via ${router%% *}
echo "$ip dns=$dns router=$router" >/tmp/lease.$(ip netns identify)
EOF
chmod +x /tmp/udhcpc.sh
for ns in host1 host4; do
  nsx $ns timeout 25 busybox udhcpc -i eth0 -n -q -t 6 -T 2 -s /tmp/udhcpc.sh >/tmp/udhcpc.$ns 2>&1
done
check "host1 (vpp1) leased an address in 192.168.10.100-150" grep -q '^192\.168\.10\.1[0-5][0-9] ' /tmp/lease.host1
check "host1 got the router and DNS options" grep -q 'dns=192.168.10.1 router=192.168.10.1' /tmp/lease.host1
check "host4 (VRF red on vpp4) leased from the VRF's pool" grep -q '^192\.168\.40\.1[0-5][0-9] ' /tmp/lease.host4
check "show ip dhcp binding lists both" bash -c 'o=$(cli "show ip dhcp binding"); echo "$o" | grep -q 192.168.10.1 && echo "$o" | grep -q 192.168.40.1'
check "host4 reaches its gateway in VRF red" nsx host4 ping -c 2 -W 2 192.168.40.1
# DHCPv6 with a reservation by DUID-LL 02:aa:00:00:00:01
mkdir -p /var/lib/dhcp
printf 'default-duid "\\000\\003\\000\\001\\002\\252\\000\\000\\000\\001";\n' >/tmp/dhclient6.leases
nsx host1 timeout 25 dhclient -6 -1 -v -lf /tmp/dhclient6.leases -pf /tmp/dhclient6.pid eth0 >/tmp/dhclient6.out 2>&1
check "DHCPv6: host1 got its reserved address 2001:db8:10::50" bash -c 'ip netns exec host1 ip -6 addr show dev eth0 | grep -q 2001:db8:10::50'
check "show ipv6 dhcp binding lists the reservation" bash -c 'cli "show ipv6 dhcp binding" | grep -q 2001:db8:10::50'

echo "== DNS through the mirror of a VPP port =="
check "host3 (VPP port) resolves nas.home" bash -c '[ "$(ip netns exec host3 dig +short +time=2 +tries=1 @192.168.30.1 nas.home)" = 192.168.10.5 ]'
wait_for 20 "IPv6: host3 resolves nas6.home over 2001:db8:30::1" bash -c '[ "$(ip netns exec host3 dig +short +time=2 +tries=1 @2001:db8:30::1 nas6.home AAAA)" = 2001:db8:10::5 ]'
check "host1 (kernel-mode port) resolves nas.home" bash -c '[ "$(ip netns exec host1 dig +short +time=2 +tries=1 @192.168.10.1 nas.home)" = 192.168.10.5 ]'
check "the ISP gets no answer on the uplink (not a listener)" no bash -c 'ip netns exec isp dig +short +time=2 +tries=1 @203.0.113.2 nas.home | grep -q "^[0-9]"'
check "the ISP gets no answer on a LAN address (not a client subnet)" no bash -c 'ip netns exec isp dig +short +time=2 +tries=1 @192.168.30.1 nas.home | grep -q "^[0-9]"'
sleep 2
ok=$(for i in $(seq 1 40); do nsx host3 dig +short +time=1 +tries=1 @192.168.30.1 nas.home & done | grep -c 192.168.10.5; wait)
check "rate limit 5/s: a burst of 40 queries is cut ($ok answered)" [ "$ok" -ge 1 -a "$ok" -lt 30 ]

echo "== Access class on the web UI (through VPP) =="
check "permitted address 192.168.30.10 reaches the web UI" bash -c 'ip netns exec host3 curl -s -o /dev/null -m 3 --interface 192.168.30.10 http://192.168.30.1/'
check "other address 192.168.30.11 is refused" no bash -c 'ip netns exec host3 curl -s -o /dev/null -m 3 --interface 192.168.30.11 http://192.168.30.1/'

echo "== Forwarding: VPP and the kernel fallbacks =="
txc() { $V show interface "$1" | awk '/tx packets/ {n=$3; exit} END {print n+0}'; }
before=$(txc host-veth2)
check "host3 reaches the Internet server (no NAT yet)" bash -c 'ip netns exec host3 curl -s --http0.9 -m 3 http://198.51.100.10/ | grep -q "peer=192.168.30.10"'
check "IPv6: host3 reaches the ISP" nsx host3 ping -6 -c 2 -W 2 2001:db8:f::1
check "host1 (DHCP lease, kernel mode) reaches the server" nsx host1 ping -c 2 -W 2 198.51.100.10
check "host5 through the QoS port" nsx host5 ping -c 2 -W 2 198.51.100.10
check "QoS: the shaper is on vpp5's mirror" bash -c 'tc qdisc show dev vpp5 | grep -q htb'
check "host6 through the flow-monitored port" nsx host6 ping -c 3 -W 2 198.51.100.10
wait_for 20 "flow monitor: the cache counts host6's flow" bash -c 'bgprouter cli -c "show flow monitor M4 cache" | grep -q 192.168.60.10'
check "ipip tunnel: the router reaches the ISP's tunnel end" ping -c 2 -W 2 10.120.0.2
check "the ISP reaches host3 before the firewall (positive control)" bash -c 'ip netns exec isp nc -z -w 2 192.168.30.10 22'

echo "== Application recognition, added live =="
cfg "interface vpp3" "ip nbar protocol-discovery" "exit" >/dev/null
wait_for 60 "vpp3 goes to the kernel, reason application recognition" bash -c 'mode vpp3 | grep -qi "kernel.*application recognition"'
wait_for 20 "host3 still reaches the server" bash -c 'ip netns exec host3 ping -c 1 -W 1 198.51.100.10'
printf 'GET / HTTP/1.1\r\nHost: www.netflix.com\r\n\r\n' | nsx host3 timeout 3 nc 198.51.100.10 80 >/dev/null 2>&1
check "a request to *.netflix.com is counted as netflix" bash -c 'cli "show ip nbar protocol-discovery interface vpp3" | grep -qE "^ netflix +[1-9]"'
cfg "interface vpp3" "no ip nbar protocol-discovery" "exit" >/dev/null
wait_for 60 "without it vpp3 is VPP's again" bash -c 'mode vpp3 | grep -q " VPP"'

echo "== Intrusion detection, added live (no engine in this image: what counts is who gets the packets) =="
cfg "utd engine standard" "threat-inspection" "threat protection" "exit" "exit" "utd" "engine standard" "exit" "exit" "interface vpp3" "utd enable" "exit" >/dev/null
wait_for 60 "vpp3 goes to the kernel, reason intrusion detection" bash -c 'mode vpp3 | grep -qi "kernel.*intrusion detection"'
wait_for 20 "fail open: host3 still reaches the server" bash -c 'ip netns exec host3 ping -c 1 -W 1 198.51.100.10'
check "its packets come to the engine's queue" bash -c 'nft list counters table inet bgprouter_utd | grep -qE "packets [1-9]"'
cfg "interface vpp3" "no utd enable" "exit" "no utd" "no utd engine standard" >/dev/null
wait_for 60 "without it vpp3 is VPP's again" bash -c 'mode vpp3 | grep -q " VPP"'

echo "== NAT and the zone firewall, added live =="
out=$(cfg "zone security LAN" "zone security WAN" \
  "access-list 1 permit 192.168.0.0 0.0.255.255" \
  "interface vpp2" "ip nat outside" "zone-member security WAN" "exit" \
  "interface vpp3" "ip nat inside" "zone-member security LAN" "exit" \
  "ip nat inside source list 1 interface vpp2 overload" \
  "class-map type inspect match-any ANY" "match protocol tcp" "match protocol udp" "match protocol icmp" "exit" \
  "policy-map type inspect ALLOW" "class type inspect ANY" "inspect" "exit" "exit" \
  "zone-pair security LAN-WAN source LAN destination WAN" "service-policy type inspect ALLOW" "exit")
echo "$out" | grep '^%' | sed 's/^/    cli: /'
refused() { echo "$out" | grep '^%' | grep -vq 'differs from the saved'; }
check "accepted" no refused
wait_for 60 "vpp3 goes to the kernel, reason NAT or the zone firewall" bash -c 'mode vpp3 | grep -qi "kernel.*\(NAT\|zone\)"'
wait_for 60 "NAT: host3 reaches the server as 203.0.113.2" bash -c 'ip netns exec host3 curl -s --http0.9 -m 3 http://198.51.100.10/ | grep -q "peer=203.0.113.2"'
check "NAT: the translation is in conntrack" bash -c 'cli "show ip nat translations" | grep -q 192.168.30.10'
check "firewall: the ISP cannot reach host3 any more (zone WAN -> LAN dropped)" no bash -c 'ip netns exec isp nc -z -w 2 192.168.30.10 22'
check "show policy-map type inspect zone-pair lists LAN-WAN" bash -c 'cli "show policy-map type inspect zone-pair" | grep -q LAN-WAN'
check "DNS still answers host3" bash -c '[ "$(ip netns exec host3 dig +short +time=2 +tries=1 @192.168.30.1 nas.home)" = 192.168.10.5 ]'
check "DHCP and the VRF still work: host4 renews" bash -c 'ip netns exec host4 ping -c 1 -W 2 192.168.40.1'

echo "== Logs =="
check "no router errors" no grep -q 'level=ERROR' /tmp/router.log
grep -E 'level=(WARN|ERROR)' /tmp/router.log | head -15 | cut -c1-240 | sed 's/^/    log: /'
if [ -n "$HOLD" ]; then sleep infinity; fi

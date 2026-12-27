#!/bin/bash
# Scenario A: a typical home router, checked with real packets. Runs inside one
# privileged container of the bgplab-qa image (lab/scenarios/run.sh starts it):
# the router runs in the container's own namespace, everything else in network
# namespaces:
#
#   isp    (203.0.113.1, 2001:db8:f::1) dnsmasq: DHCPv4, RA, DNS; kea: DHCPv6-PD
#          from 2001:db8:100::/48 (/56 each); "internet" hosts 198.51.100.10 and
#          2001:db8:ffff::10 on its loopback, TCP 80 answers with the peer address
#   lan1   trusted LAN 192.168.10.0/24, PD subnet 1; web server 192.168.10.50:80
#   lan2   trusted LAN 192.168.20.0/24, PD subnet 2
#   guest  guest LAN 192.168.30.0/24, PD subnet 3: internet only
#
# The router: DHCP client and DHCPv6-PD on the WAN, SLAAC from the ISP's RAs, RAs
# and a DHCP pool on each LAN, DNS forwarder, stateful firewall with input-policy
# drop, masquerade, a port forward (WAN:8080 -> 192.168.10.50:80), guest isolation
# by firewall rules, and the web UI on every address as the management service.
#
# QA_HOME_CONF=home-zones.conf (run.sh home-zones) runs the same checks against the
# same network with an IOS zone-based firewall instead of the rule lines, DNS views
# (the guest LAN gets its own view, without the LAN's local names) and more DHCP
# options; the checks only that variant has are marked [zones].
cd "$(dirname "$0")" || exit 1
. ./lib.sh

ip link set lo up
veth wan0 isp
veth lan1 lan1
veth lan2 lan2
veth guest guest
# ISP side
nsx isp ip link set eth0 name isp0
nsx isp ip addr add 203.0.113.1/24 dev isp0
nsx isp ip -6 addr add 2001:db8:f::1/64 dev isp0 nodad
nsx isp ip addr add 198.51.100.10/32 dev lo
nsx isp ip -6 addr add 2001:db8:ffff::10/128 dev lo
nsx isp sysctl -qw net.ipv6.conf.all.forwarding=1
# as in the VM image (vm/mkimage.sh): the WAN DHCP client reads its OFFER through a UDP
# socket, which reverse-path filtering drops while the WAN has no address and no route
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.conf.wan0.rp_filter=0
# the servers need the link up and a usable link-local address
for i in $(seq 1 30); do
  nsx isp ip -6 addr show dev isp0 scope link | grep -v tentative | grep -q fe80 &&
    ip -6 addr show dev wan0 scope link | grep -v tentative | grep -q fe80 && break
  sleep 0.5
done
cat >/tmp/kea6.json <<'EOF'
{"Dhcp6": {
  "interfaces-config": {"interfaces": ["isp0"]},
  "lease-database": {"type": "memfile", "persist": false},
  "renew-timer": 1000, "rebind-timer": 2000, "preferred-lifetime": 3000, "valid-lifetime": 4000,
  "subnet6": [{"id": 1, "subnet": "2001:db8:f::/64", "interface": "isp0",
    "pd-pools": [{"prefix": "2001:db8:100:100::", "prefix-len": 56, "delegated-len": 56}],
    "option-data": [{"name": "dns-servers", "data": "2001:db8:f::1"}]}],
  "loggers": [{"name": "kea-dhcp6", "output_options": [{"output": "/tmp/kea6.log"}], "severity": "INFO"}]
}}
EOF
cat >/tmp/kea4.json <<'EOF'
{"Dhcp4": {
  "interfaces-config": {"interfaces": ["isp0"]},
  "lease-database": {"type": "memfile", "persist": false},
  "valid-lifetime": 3600,
  "subnet4": [{"id": 1, "subnet": "203.0.113.0/24", "interface": "isp0",
    "pools": [{"pool": "203.0.113.100 - 203.0.113.150"}],
    "option-data": [{"name": "routers", "data": "203.0.113.1"}, {"name": "domain-name-servers", "data": "203.0.113.1"}]}],
  "loggers": [{"name": "kea-dhcp4", "output_options": [{"output": "/tmp/kea4.log"}], "severity": "INFO"}]
}}
EOF
mkdir -p /run/kea /var/lib/kea /var/run/kea
export KEA_PIDFILE_DIR=/tmp KEA_LOCKFILE_DIR=none KEA_LOG_FILE_DIR=/tmp
nsx isp kea-dhcp6 -c /tmp/kea6.json >/tmp/kea6.out 2>&1 &
# DHCPv4 for the WAN comes from kea (an ISP-grade server, which answers a broadcast
# DISCOVER by broadcast); dnsmasq does RA and DNS only. See the DISCOVER check below.
nsx isp kea-dhcp4 -c /tmp/kea4.json >/tmp/kea4.out 2>&1 &
nsx isp dnsmasq --conf-file=/dev/null --keep-in-foreground --log-facility=/tmp/dnsmasq.log \
  --interface=isp0 --bind-interfaces --except-interface=lo --no-resolv --no-hosts \
  --enable-ra --dhcp-range=2001:db8:f::,ra-only,64 --ra-param=isp0,10,1800 \
  --host-record=www.example.net,198.51.100.10,2001:db8:ffff::10 --log-queries &
# the "internet": TCP 80 answers with the address it was reached from
nsx isp socat TCP4-LISTEN:80,bind=198.51.100.10,fork,reuseaddr SYSTEM:'read l; echo peer=$SOCAT_PEERADDR' &
nsx isp socat TCP6-LISTEN:80,bind=[2001:db8:ffff::10],fork,reuseaddr SYSTEM:'read l; echo peer=$SOCAT_PEERADDR' &
# LAN web server behind the port forward, on lan1's static .50
nsx lan1 ip addr add 192.168.10.50/24 dev eth0
nsx lan1 socat TCP-LISTEN:80,fork,reuseaddr SYSTEM:'read l; echo lan1-web peer=$SOCAT_PEERADDR' &
nsx lan1 socat TCP6-LISTEN:80,fork,reuseaddr,ipv6only=1 SYSTEM:'read l; echo lan1-web6' &

cat >/tmp/router.conf <<'EOF'
hostname qa-home
router-id 192.168.10.1
ip http server :80
username admin secret qa-secret
!
ip dns server
ip domain name home
ip host nas 192.168.10.5
!
ip dhcp pool lan1
 address range 192.168.10.100 192.168.10.150
 default-router 192.168.10.1
 dns-server 192.168.10.1
 domain-name home
ip dhcp pool lan2
 address range 192.168.20.100 192.168.20.150
 default-router 192.168.20.1
 dns-server 192.168.20.1
ip dhcp pool guest
 address range 192.168.30.100 192.168.30.150
 default-router 192.168.30.1
 dns-server 192.168.30.1
!
interface wan0
 ip address dhcp hostname qa-home
 ipv6 address autoconfig
 ipv6 dhcp client pd hint ::/56
 ip nat outside
!
interface lan1
 ip address 192.168.10.1 255.255.255.0
 ipv6 address dhcp-pd subnet-id 1
 ipv6 nd ra
 ipv6 nd ra interval 5
 ip nat inside
!
interface lan2
 ip address 192.168.20.1 255.255.255.0
 ipv6 address dhcp-pd subnet-id 2
 ipv6 nd ra
 ipv6 nd ra interval 5
 ip nat inside
!
interface guest
 ip address 192.168.30.1 255.255.255.0
 ipv6 address dhcp-pd subnet-id 3
 ipv6 nd ra
 ipv6 nd ra interval 5
 ip nat inside
!
access-list 1 permit 192.168.0.0 0.0.255.255
ip nat inside source list 1 interface wan0 overload
ip nat inside source static tcp 192.168.10.50 80 interface wan0 8080
ip nat hairpin
!
firewall
 input-policy drop
 forward-policy drop
 rule input accept in guest proto icmpv6 comment guest nd
 rule input accept in guest proto udp dport 67 comment guest dhcp
 rule input accept in guest dst 192.168.30.1/32 proto udp dport 53 comment guest dns
 rule input accept in guest dst 192.168.30.1/32 proto tcp dport 53 comment guest dns
 rule input drop in guest comment guest no management
 rule forward drop in guest out lan1 comment guest isolation
 rule forward drop in guest out lan2 comment guest isolation
 rule forward accept in guest out wan0 comment guest internet
EOF
variant=rules
if [ -n "$QA_HOME_CONF" ]; then cp "$QA_HOME_CONF" /tmp/router.conf; variant=zones; fi
# the router's first DHCPDISCOVER, to check its source address
timeout 60 tcpdump --immediate-mode -ni wan0 -c1 -w /tmp/discover.pcap 'udp dst port 67' >/dev/null 2>&1 &
# tcpdump writes the file header once it captures: start the router only then
for i in $(seq 1 50); do [ -s /tmp/discover.pcap ] && break; sleep 0.2; done
bgprouter -config /tmp/router.conf >/tmp/router.log 2>&1 &
wait_router || { echo "router did not start"; cat /tmp/router.log; exit 1; }

dump() {
  echo "---- router log"; tail -40 /tmp/router.log
  echo "---- show wan"; cli -c "show wan"
  echo "---- nft"; nft list ruleset | head -120
  echo "---- dnsmasq"; grep -v RTR-ADVERT /tmp/dnsmasq.log | tail -20; echo "---- kea"; tail -8 /tmp/kea4.log /tmp/kea6.log
  echo "---- curl v6"; ip netns exec lan1 curl --http0.9 -s -m 4 'http://[2001:db8:ffff::10]/'; ip netns exec lan1 ip -6 addr show eth0
}
trap '[ "$fail" = 0 ] || dump' EXIT

section "WAN: DHCPv4, SLAAC and prefix delegation"
wait_for 40 "WAN DHCPv4 lease bound" sh -c 'bgprouter cli -c "show wan" | grep -q 203.0.113.1[0-5][0-9]'
wait_for 5 "DHCPDISCOVER leaves from 0.0.0.0 (RFC 2131 4.1), not from a LAN address" sh -c "tcpdump -nr /tmp/discover.pcap 2>/dev/null | grep -q ' 0.0.0.0.68 >'"
wan4=$(ip -4 -o addr show dev wan0 | awk '{print $4}' | cut -d/ -f1)
check "WAN address in the ISP's range ($wan4)" sh -c "echo $wan4 | grep -q '^203\.0\.113\.1[0-5][0-9]$'"
wait_for 20 "IPv4 default route via the ISP" sh -c 'ip route show default | grep -q "via 203.0.113.1 dev wan0"'
wait_for 30 "IPv6 default route from the ISP's RA" sh -c 'ip -6 route show default | grep -q "dev wan0"'
wait_for 30 "WAN SLAAC address" sh -c 'ip -6 addr show dev wan0 scope global | grep -q 2001:db8:f:'
wanll=$(ip -6 -o addr show dev wan0 scope link | awk '{print $4}' | cut -d/ -f1)
nsx isp ip -6 route add 2001:db8:100::/48 via "$wanll" dev isp0
wait_for 40 "a /56 is delegated" sh -c 'bgprouter cli -c "show wan" | grep -q "2001:db8:100:100::/56"'
pd=2001:db8:100:100::/56 p48=2001:db8:100:1   # kea's pool holds this one /56
check "lan1 numbered from subnet 1 of $pd" sh -c "ip -6 addr show dev lan1 | grep -q '${p48}01::1/64'"
check "lan2 numbered from subnet 2" sh -c "ip -6 addr show dev lan2 | grep -q '${p48}02::1/64'"
check "guest numbered from subnet 3" sh -c "ip -6 addr show dev guest | grep -q '${p48}03::1/64'"

section "LAN hosts: DHCPv4 and SLAAC"
cat >/tmp/udhcpc.sh <<'EOF'
#!/bin/sh
case "$1" in bound|renew)
  ip addr add "$ip/${mask:-24}" dev "$interface" 2>/dev/null
  ip route replace default via "$router"
  echo "$dns" > "/tmp/dns.$interface.$(ip netns identify)"
  env > "/tmp/env.$interface.$(ip netns identify)" ;;
esac
EOF
chmod +x /tmp/udhcpc.sh
for ns in lan1 lan2 guest; do
  nsx $ns timeout 20 udhcpc -i eth0 -n -q -t 5 -T 2 -O search -O staticroutes -O ntpsrv -x hostname:$ns-pc -s /tmp/udhcpc.sh >/tmp/udhcpc.$ns 2>&1
done
check "lan1 host leased 192.168.10.1xx" sh -c 'ip netns exec lan1 ip -4 addr show eth0 | grep -q "192.168.10.1[0-5][0-9]"'
check "lan2 host leased 192.168.20.1xx" sh -c 'ip netns exec lan2 ip -4 addr show eth0 | grep -q "192.168.20.1[0-5][0-9]"'
check "guest host leased 192.168.30.1xx" sh -c 'ip netns exec guest ip -4 addr show eth0 | grep -q "192.168.30.1[0-5][0-9]"'
check "DHCP offered the router as DNS server" grep -qx 192.168.10.1 /tmp/dns.eth0.lan1
check "show ip dhcp binding lists all three hosts" sh -c '[ "$(bgprouter cli -c "show ip dhcp binding" | grep -cE "192.168.(10|20|30).1[0-5][0-9]")" = 3 ]'
if [ $variant = zones ]; then
  check "[zones] DHCP option 119 domain search" grep -q '^search=.*example.net' /tmp/env.eth0.lan1
  check "[zones] DHCP option 121 classless route" grep -q '^staticroutes=10.99.0.0/16 192.168.10.254' /tmp/env.eth0.lan1
  check "[zones] DHCP option 42 (custom option)" grep -q '^ntpsrv=192.168.10.1' /tmp/env.eth0.lan1
  refuse "[zones] lan2's pool does not hand out lan1's options" grep -q '^staticroutes=' /tmp/env.eth0.lan2
fi
for ns in lan1 lan2 guest; do nsx $ns rdisc6 -1 -w 1500 eth0 >/tmp/rdisc.$ns 2>&1; done
wait_for 30 "lan1 host SLAAC address from ${p48}01::/64" sh -c "ip netns exec lan1 ip -6 addr show eth0 scope global | grep -q '${p48}01:'"
wait_for 30 "lan2 host SLAAC address" sh -c "ip netns exec lan2 ip -6 addr show eth0 scope global | grep -q '${p48}02:'"
wait_for 30 "guest host SLAAC address" sh -c "ip netns exec guest ip -6 addr show eth0 scope global | grep -q '${p48}03:'"
wait_for 20 "lan1 host IPv6 default route via the router" sh -c 'ip netns exec lan1 ip -6 route show default | grep -q fe80::'
check "RA carries an RDNSS" grep -q "Recursive DNS server" /tmp/rdisc.lan1
rdnss=$(awk '/Recursive DNS server/ {print $NF}' /tmp/rdisc.lan1 | head -1)
h1=$(nsx lan1 ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1 | grep -v '\.50$' | head -1)
h1v6=$(nsx lan1 ip -6 -o addr show eth0 scope global | awk '{print $4}' | cut -d/ -f1 | grep -v mngtmp | head -1)
h2=$(nsx lan2 ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1 | head -1)
h2v6=$(nsx lan2 ip -6 -o addr show eth0 scope global | awk '{print $4}' | cut -d/ -f1 | head -1)
echo "  (hosts: lan1 $h1 $h1v6, lan2 $h2 $h2v6, RDNSS $rdnss)"

section "DNS"
dig1() { ip netns exec "$1" dig +short +time=2 +tries=1 "@$2" "$3" "${4:-A}"; }
wait_for 20 "lan1 resolves an internet name through the router" sh -c "ip netns exec lan1 dig +short +time=2 +tries=1 @192.168.10.1 www.example.net | grep -qx 198.51.100.10"
check "AAAA through the router" sh -c "ip netns exec lan1 dig +short +time=2 +tries=1 @192.168.10.1 www.example.net AAAA | grep -qx 2001:db8:ffff::10"
[ $variant = zones ] && check "[zones] guest view: the LAN's ip host name is not visible to the guest" sh -c "ip netns exec guest dig +time=2 +tries=1 @192.168.30.1 nas.home | grep -q NXDOMAIN"
[ $variant = zones ] && check "[zones] guest view answers from its own forwarder (www.example.net)" sh -c "ip netns exec guest dig +short +time=2 +tries=1 @192.168.30.1 www.example.net | grep -qx 198.51.100.10"
check "ip host name (nas.home)" sh -c "ip netns exec lan1 dig +short +time=2 +tries=1 @192.168.10.1 nas.home | grep -qx 192.168.10.5"
check "DHCP client name (lan2-pc.home)" sh -c "ip netns exec lan1 dig +short +time=2 +tries=1 @192.168.10.1 lan2-pc.home | grep -qx $h2"
check "guest resolves through its router address" sh -c "ip netns exec guest dig +short +time=2 +tries=1 @192.168.30.1 www.example.net | grep -qx 198.51.100.10"
# the DNS service binds a delegated address at its next scan, up to 5 s after the prefix
wait_for 15 "the RDNSS address the RA advertises answers DNS ($rdnss)" sh -c "[ -n '$rdnss' ] && ip netns exec lan1 dig +short +time=2 +tries=1 @$rdnss www.example.net | grep -qx 198.51.100.10"
refuse "no open resolver: DNS on the WAN address is closed" sh -c "ip netns exec isp dig +short +time=2 +tries=1 @$wan4 www.example.net | grep -q 198"
refuse "guest cannot query DNS on lan1's router address" sh -c "ip netns exec guest dig +short +time=2 +tries=1 @192.168.10.1 www.example.net | grep -q 198"

section "internet access, NAT and IPv6"
http() { ip netns exec "$1" curl --http0.9 -s -m 4 "${@:2}"; }
check "lan1 reaches the internet over IPv4, masqueraded to $wan4" sh -c "ip netns exec lan1 curl --http0.9 -s -m 4 http://198.51.100.10/ | grep -qx peer=$wan4"
check "lan2 reaches the internet over IPv4" sh -c "ip netns exec lan2 curl --http0.9 -s -m 4 http://198.51.100.10/ | grep -q peer=$wan4"
check "guest reaches the internet over IPv4" sh -c "ip netns exec guest curl --http0.9 -s -m 4 http://198.51.100.10/ | grep -q peer=$wan4"
check "lan1 reaches the internet over IPv6 from its own (untranslated) prefix" sh -c "ip netns exec lan1 curl --http0.9 -s -m 4 'http://[2001:db8:ffff::10]/' | grep -q 'peer=.2001:0db8:0100:0101:'"
check "guest reaches the internet over IPv6" sh -c "ip netns exec guest curl --http0.9 -s -m 4 'http://[2001:db8:ffff::10]/' | grep -q peer="
check "ping internet (IPv4)" ip netns exec lan1 ping -c1 -W2 198.51.100.10
check "ping internet (IPv6)" ip netns exec lan1 ping -6 -c1 -W2 2001:db8:ffff::10
check "lan1 reaches lan2 (IPv4)" ip netns exec lan1 ping -c1 -W2 "$h2"
check "lan1 reaches lan2 (IPv6)" ip netns exec lan1 ping -6 -c1 -W2 "$h2v6"

section "port forward"
check "WAN:8080 reaches the lan1 web server" sh -c "ip netns exec isp curl --http0.9 -s -m 4 http://$wan4:8080/ | grep -q lan1-web"
check "the server sees the real client address" sh -c "ip netns exec isp curl --http0.9 -s -m 4 http://$wan4:8080/ | grep -q 'peer=203.0.113.1$'"
refuse "WAN port 8081 is not forwarded" ip netns exec isp curl --http0.9 -s -m 3 "http://$wan4:8081/"
feature "hairpin: lan2 reaches the port forward on the WAN address" "NAT reflection (hairpin NAT)" \
  sh -c "ip netns exec lan2 curl --http0.9 -s -m 4 http://$wan4:8080/ | grep -q lan1-web"

section "the WAN cannot get in"
refuse "WAN -> router web UI (IPv4)" ip netns exec isp nc -z -w 3 "$wan4" 80
wanv6=$(ip -6 -o addr show dev wan0 scope global | awk '{print $4}' | cut -d/ -f1 | head -1)
refuse "WAN -> router web UI (IPv6 $wanv6)" ip netns exec isp nc -z -w 3 "$wanv6" 80
refuse "WAN -> lan1 host over IPv6 (TCP 80)" ip netns exec isp nc -z -w 3 "$h1v6" 80
refuse "WAN -> lan1 host private address" ip netns exec isp sh -c "ip route add 192.168.10.0/24 via $wan4 2>/dev/null; nc -z -w 3 192.168.10.50 80"
nsx isp ip route del 192.168.10.0/24 2>/dev/null

section "guest isolation"
refuse "guest -> lan1 host (IPv4 TCP)" ip netns exec guest nc -z -w 3 192.168.10.50 80
refuse "guest -> lan1 host (IPv4 ping)" ip netns exec guest ping -c1 -W2 "$h1"
refuse "guest -> lan1 host (IPv6 TCP)" ip netns exec guest nc -z -w 3 "$h1v6" 80
refuse "guest -> lan2 host (IPv6 ping)" ip netns exec guest ping -6 -c1 -W2 "$h2v6"
refuse "guest -> router web UI on its gateway address" ip netns exec guest nc -z -w 3 192.168.30.1 80
refuse "guest -> router web UI on lan1's address" ip netns exec guest nc -z -w 3 192.168.10.1 80
refuse "guest -> router web UI over IPv6" ip netns exec guest nc -z -w 3 "${p48}03::1" 80
refuse "guest -> router web UI on the WAN address" ip netns exec guest nc -z -w 3 "$wan4" 80
check "lan1 -> router web UI (management from the trusted LAN)" ip netns exec lan1 nc -z -w 3 192.168.10.1 80
check "lan1 -> lan2 is not blocked by the guest rules (TCP)" sh -c "ip netns exec lan2 sh -c 'socat TCP-LISTEN:81,reuseaddr SYSTEM:true & sleep 0.5'; ip netns exec lan1 nc -z -w 3 $h2 81"
if [ $variant = zones ]; then
  section "[zones] zone policy"
  refuse "[zones] LAN -> guest: no zone-pair, dropped" ip netns exec lan1 ping -c1 -W2 192.168.30.100
  refuse "[zones] WAN -> router ping is not the policy's business, but WAN -> router TCP is denied" ip netns exec isp nc -z -w 3 "$wan4" 22
  check "[zones] show zone-pair counters exist" sh -c 'bgprouter cli -c "show policy-map type inspect zone-pair GUEST-SELF" | grep -qE "[0-9]+ packets"'
  check "[zones] show firewall explain: guest -> lan1 web is dropped" sh -c 'bgprouter cli -c "show firewall explain in guest out lan1 tcp 192.168.30.100 192.168.10.50 80" 2>&1 | grep -qiE "drop"'
fi

section "router health"
check "no ERROR in the router log" sh -c '! grep "level=ERROR" /tmp/router.log'
check "the router is still running" bgprouter cli -c "show version"
summary

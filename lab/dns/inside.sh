#!/bin/bash
# Runs inside the qa-dns container (lab/dns/verify.sh). Topology:
#
#   isp    203.0.113.1  public upstream (dnsmasq), 203.0.113.53 corp upstream,
#          2001:db8:f::1; dyndns2 HTTP server on 203.0.113.1:8080
#   lan1   192.168.10.0/24, fd00:10::/64 (RA), DHCP pool: the trusted LAN
#   guest  192.168.30.0/24, DHCP pool: must not reach DNS on lan1's address
#   red    192.168.20.0/24 in VRF red; its upstream 192.168.20.53 is in the same LAN
#
# The router: wan0 203.0.113.2/24 (the WAN zone), input-policy drop.
. /sc/lib.sh

ip link set lo up
veth wan0 isp
veth lan1 lan1
veth guest guest
veth red0 red
nsx isp ip addr add 203.0.113.1/24 dev eth0
nsx isp ip addr add 203.0.113.53/24 dev eth0
nsx isp ip -6 addr add 2001:db8:f::1/64 dev eth0 nodad
nsx isp ip route add default via 203.0.113.2
nsx red ip addr add 192.168.20.53/24 dev eth0
nsx red ip addr add 192.168.20.10/24 dev eth0
nsx red ip route add default via 192.168.20.1
nsx lan1 ip addr add 192.168.10.10/24 dev eth0
nsx lan1 ip route add default via 192.168.10.1
nsx lan1 ip -6 addr add fd00:10::10/64 dev eth0 nodad
nsx guest ip addr add 192.168.30.10/24 dev eth0
nsx guest ip route add default via 192.168.30.1
sysctl -qw net.ipv6.conf.lan1.accept_dad=0

big=$(printf 'x%.0s' $(seq 1 200))
txt=()
for i in $(seq 1 20); do txt+=(--txt-record=big.example.net,"$i-$big"); done
nsx isp dnsmasq --conf-file=/dev/null --keep-in-foreground --log-facility=/tmp/public.log \
  --listen-address=203.0.113.1 --listen-address=2001:db8:f::1 --bind-interfaces --no-resolv --no-hosts --log-queries --local-ttl=300 \
  --host-record=www.example.net,198.51.100.10,2001:db8:ffff::10 --host-record=v4only.example.net,198.51.100.20 \
  --local=/example.net/ --host-record=wiki.corp.example,198.51.100.99 --host-record=evil.example.net,10.0.0.1 --host-record=evil.example.net,198.51.100.66 \
  "${txt[@]}" &
nsx isp dnsmasq --conf-file=/dev/null --keep-in-foreground --log-facility=/tmp/corp.log --pid-file=/tmp/corp.pid \
  --listen-address=203.0.113.53 --bind-interfaces --no-resolv --no-hosts --log-queries --local-ttl=300 \
  --host-record=wiki.corp.example,10.1.1.80 &
nsx red dnsmasq --conf-file=/dev/null --keep-in-foreground --log-facility=/tmp/red.log --pid-file=/tmp/red.pid \
  --listen-address=192.168.20.53 --bind-interfaces --no-resolv --no-hosts --log-queries --local-ttl=300 \
  --host-record=www.example.net,198.51.100.80 &
# dyndns2: log the request line, answer "good"
printf '#!/bin/sh\nread -r l\necho "$l" >>/tmp/ddns.log\nprintf "HTTP/1.0 200 OK\\r\\nContent-Type: text/plain\\r\\n\\r\\ngood 203.0.113.2\\r\\n"\n' >/tmp/ddns.sh
chmod +x /tmp/ddns.sh
nsx isp socat TCP-LISTEN:8080,bind=203.0.113.1,fork,reuseaddr EXEC:/tmp/ddns.sh &
echo "10.9.9.9 filehost" >/tmp/hosts.lan

cat >/tmp/router.conf <<'EOF'
hostname qa-dns
router-id 192.168.10.1
vrf definition red
!
interface wan0
 ip address 203.0.113.2 255.255.255.0
 ipv6 address 2001:db8:f::2/64
 ip ddns update hostname home.example.net
 ip ddns update dyn
 ip nat outside
!
interface Loopback0
 ip address 10.53.53.53 255.255.255.255
!
interface lan1
 ip address 192.168.10.1 255.255.255.0
 ipv6 address fd00:10::1/64
 ipv6 nd ra
 ipv6 nd ra interval 5
!
interface guest
 ip address 192.168.30.1 255.255.255.0
!
interface red0
 vrf forwarding red
 ip address 192.168.20.1 255.255.255.0
!
ip dhcp pool lan1
 address range 192.168.10.100 192.168.10.150
 default-router 192.168.10.1
 dns-server 192.168.10.1
ip dhcp pool guest
 address range 192.168.30.100 192.168.30.150
 default-router 192.168.30.1
 dns-server 192.168.30.1
!
ip access-list standard staff
 permit 192.168.10.0 0.0.0.255
!
ip dns server
ip dns listen interface lan1
ip dns listen interface guest
ip dns listen interface red0
ip dns listen interface Loopback0
ip dns rebinding-protection
ip dns rebinding-protection allow corp.example
ip dns dns64 prefix 64:ff9b::/96
ip dns hosts-file /tmp/hosts.lan
ip domain name home
ip name-server 203.0.113.1
ip name-server vrf red 192.168.20.53
ip host nas 192.168.10.5 fd00:10::5
ip host home. mx 10 mail.home
ip host _sip._udp.home srv 10 60 5060 pbx
ip host www cname nas
ip host home. txt v=spf1 mx -all
ip host *.dev 192.168.10.50
ip host vrf red files 192.168.20.7
ip dns name-list 1 permit \.corp\.example$
ip dns view corp
 dns forwarder 203.0.113.53
!
ip dns view-list split
 view corp 10
  restrict name-group 1
  restrict source access-group staff
!
ip dns server view-group split
!
ip ddns update method dyn
 HTTP
  add http://user:pass@203.0.113.1:8080/nic/update?hostname=<h>&myip=<a>
!
firewall
 input-policy drop
!
EOF
bgprouter -config /tmp/router.conf >/tmp/router.log 2>&1 &
wait_router || { echo "router did not start"; cat /tmp/router.log; exit 1; }
dump() {
  echo "---- router log"; tail -40 /tmp/router.log
  echo "---- show dns"; cli -c "show dns"
  echo "---- nft"; nft list ruleset | grep -n 'dport 53'
  echo "---- dns64 debug"; ip netns exec lan1 dig @192.168.10.1 v4only.example.net AAAA; ip netns exec isp dig @203.0.113.1 v4only.example.net AAAA | grep -E 'status|IN'
  echo "---- upstream logs"; tail -15 /tmp/public.log /tmp/corp.log /tmp/red.log
}
trap '[ "$fail" = 0 ] || dump' EXIT
d() { local ns=$1 srv=$2; shift 2; ip netns exec "$ns" dig +time=2 +tries=1 "@$srv" "$@"; }
ds() { d "$@" +short; }

section "Forwarding"
wait_for 20 "lan1 resolves an internet name" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 www.example.net | grep -qx 198.51.100.10"
check "a loopback address (Loopback0) answers queries from the LAN" sh -c "$(declare -f d ds); ds lan1 10.53.53.53 www.example.net | grep -qx 198.51.100.10"
check "AAAA" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 www.example.net AAAA | grep -qx 2001:db8:ffff::10"
check "over TCP" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 www.example.net +tcp | grep -qx 198.51.100.10"
check "a large answer is truncated over UDP without EDNS" sh -c "$(declare -f d); d lan1 192.168.10.1 big.example.net TXT +noedns +ignore | grep -q 'flags:.* tc'"
check "and complete over TCP (fetched upstream over TCP)" sh -c "$(declare -f d ds); [ \$(ds lan1 192.168.10.1 big.example.net TXT +tcp | wc -l) = 20 ]"
check "EDNS answer carries our 1232-byte buffer" sh -c "$(declare -f d); d lan1 192.168.10.1 www.example.net | grep -q 'udp: 1232'"
wait_for 20 "IPv6 query to the RA's RDNSS address" sh -c "$(declare -f d ds); ds lan1 fd00:10::1 www.example.net | grep -qx 198.51.100.10"
wait_for 30 "RA announces fd00:10::1 as RDNSS" sh -c "ip netns exec lan1 rdisc6 -1 -w 3000 eth0 | grep 'Recursive DNS' | grep -q fd00:10::1"
n=$(grep -c 'query\[A\] www.example.net' /tmp/public.log)
ds lan1 192.168.10.1 www.example.net >/dev/null
check "cached: no new upstream query" sh -c "[ \$(grep -c 'query\[A\] www.example.net' /tmp/public.log) = $n ]"

section "Local names"
check "ip host nas.home" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 nas.home | grep -qx 192.168.10.5"
check "single-label nas via the local domain" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 nas | grep -qx 192.168.10.5"
check "MX at the apex" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 home MX | grep -qx '10 mail.home.'"
check "SRV" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 _sip._udp.home SRV | grep -qx '10 60 5060 pbx.home.'"
check "TXT" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 home TXT | grep -q 'v=spf1'"
check "CNAME chased" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 www.home | tail -1 | grep -qx 192.168.10.5"
check "wildcard" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 a.b.dev.home | grep -qx 192.168.10.50"
check "automatic PTR" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 -x 192.168.10.5 | grep -qx nas.home."
check "hosts file" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 filehost.home | grep -qx 10.9.9.9"
check "unknown local name: NXDOMAIN" sh -c "$(declare -f d); d lan1 192.168.10.1 nothing.home | grep -q NXDOMAIN"
nsx lan1 ip addr flush dev eth0 scope global
nsx lan1 timeout 20 udhcpc -i eth0 -n -q -t 5 -T 2 -x hostname:laptop -s /bin/true >/dev/null 2>&1
nsx lan1 ip addr add 192.168.10.10/24 dev eth0
lease=$(cli -c "show ip dhcp binding" | grep -o '192\.168\.10\.1[0-5][0-9]' | head -1)
wait_for 10 "DHCP client name laptop.home ($lease)" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 laptop.home | grep -qx '$lease'"

section "Views, VRF, DNS64, rebinding"
check "split DNS: staff get the corp server's answer" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 wiki.corp.example | grep -qx 10.1.1.80"
check "guest (not staff) gets the public answer" sh -c "$(declare -f d ds); ds guest 192.168.30.1 wiki.corp.example | grep -qx 198.51.100.99"
check "VRF red: its own upstream, through the VRF" sh -c "$(declare -f d ds); ds red 192.168.20.1 www.example.net | grep -qx 198.51.100.80"
check "VRF red: ip host vrf red" sh -c "$(declare -f d ds); ds red 192.168.20.1 files.home | grep -qx 192.168.20.7"
check "the VRF host is not visible in the default VRF" sh -c "$(declare -f d); d lan1 192.168.10.1 files.home | grep -q NXDOMAIN"
check "DNS64 synthesizes AAAA for an IPv4-only name" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 v4only.example.net AAAA | grep -qx 64:ff9b::c633:6414"
check "rebinding protection drops the private address" sh -c "$(declare -f d ds); [ \"\$(ds lan1 192.168.10.1 evil.example.net)\" = 198.51.100.66 ]"

section "Security"
check "WAN client is refused (no open resolver)" sh -c "$(declare -f d); d isp 203.0.113.2 www.example.net | grep -q 'status: REFUSED\|timed out\|no servers'"
refuse "WAN client gets no answer" sh -c "$(declare -f d ds); ds isp 203.0.113.2 www.example.net | grep -q 198"
refuse "guest cannot use lan1's router address" sh -c "$(declare -f d ds); ds guest 192.168.10.1 www.example.net | grep -q 198"
check "guest resolves through its own router address" sh -c "$(declare -f d ds); ds guest 192.168.30.1 www.example.net | grep -qx 198.51.100.10"
check "AXFR refused" sh -c "$(declare -f d); d lan1 192.168.10.1 home AXFR | grep -q 'Transfer failed\|REFUSED'"

section "Show, clear, live reconfiguration"
check "show dns lists the upstream" sh -c 'bgprouter cli -c "show dns" | grep -q 203.0.113.1'
check "show dns cache has www.example.net" sh -c 'bgprouter cli -c "show dns cache" | grep -q www.example.net'
check "show hosts lists nas.home" sh -c 'bgprouter cli -c "show hosts" | grep -q nas.home'
cfg "ip host newbox 192.168.10.77" >/dev/null
wait_for 10 "a new ip host answers" sh -c "$(declare -f d ds); ds lan1 192.168.10.1 newbox.home | grep -qx 192.168.10.77"
check "the cache survived the change" sh -c 'bgprouter cli -c "show dns cache" | grep -q www.example.net'
check "clear dns cache" sh -c 'bgprouter cli -c "clear dns cache" && ! bgprouter cli -c "show dns cache" | grep -q www.example.net'

section "Dynamic DNS"
wait_for 40 "dyndns2 update sent with the WAN address" grep -q 'hostname=home.example.net&myip=203.0.113.2' /tmp/ddns.log
wait_for 10 "show ip ddns update reports it" sh -c 'bgprouter cli -c "show ip ddns update" | grep -q good'
refuse "the password is not shown" sh -c 'bgprouter cli -c "show ip ddns update" | grep -q pass'

summary

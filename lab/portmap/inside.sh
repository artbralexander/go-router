#!/bin/bash
# Runs in the container of verify.sh.
#   h5, h6  hosts on br-lan (10.0.0.0/24, 2001:db8:1::/64), the inside
#   wan     a host outside (203.0.113.9, 2001:db8:9::9)
#   g5      a host of VRF guest (10.1.0.0/24), which has no outside of its own
. /lab/scenarios/lib.sh
T="python3 /lab/portmap/tool.py"
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv6.conf.default.accept_dad=0
ip link set lo up
ip link add br-lan type bridge && ip link set br-lan up
for h in 5 6; do
  veth l$h h$h; ip link set l$h master br-lan
  nsx h$h ip addr add 10.0.0.$h/24 dev eth0; nsx h$h ip route add default via 10.0.0.1
  nsx h$h ip addr add 2001:db8:1::$h/64 dev eth0 nodad; nsx h$h ip route add default via 2001:db8:1::1
done
veth eth0 wan
nsx wan ip addr add 203.0.113.9/24 dev eth0; nsx wan ip addr add 2001:db8:9::9/64 dev eth0 nodad
nsx wan ip route add 2001:db8:1::/64 via 2001:db8:9::2
nsx wan ip route add 10.0.0.0/24 via 203.0.113.2
veth g0 g5; nsx g5 ip addr add 10.1.0.5/24 dev eth0; nsx g5 ip route add default via 10.1.0.1
# VRF two has an inside and an outside of its own, with the addresses of the global table
veth b0 h2; nsx h2 ip addr add 10.0.0.5/24 dev eth0; nsx h2 ip route add default via 10.0.0.1
veth w2 wan2; nsx wan2 ip addr add 198.51.100.9/24 dev eth0
cat >/tmp/r.conf <<'EOC'
router-id 192.0.2.1
vrf definition guest
vrf definition two
!
interface br-lan
 ip address 10.0.0.1/24
 ipv6 address 2001:db8:1::1/64
 ip nat inside
 ip nat port-mapping
interface eth0
 ip address 203.0.113.2/24
 ipv6 address 2001:db8:9::2/64
 ip nat outside
interface g0
 vrf forwarding guest
 ip address 10.1.0.1/24
 ip nat inside
 ip nat port-mapping
!
interface b0
 vrf forwarding two
 ip address 10.0.0.1/24
 ip nat inside
 ip nat port-mapping
interface w2
 vrf forwarding two
 ip address 198.51.100.2/24
 ip nat outside
!
ip access-list standard LAN
 permit 10.0.0.0 0.0.0.255
ip nat inside source list LAN interface eth0 overload
ip nat inside source static tcp 10.0.0.6 80 interface eth0 8080
ip nat port-mapping limit host 4
firewall
 input-policy drop
EOC
start() { bgprouter -config /tmp/r.conf >>/tmp/r.log 2>&1 & pid=$!; wait_router; }
stop() { kill $1 $pid; wait $pid 2>/dev/null; }
maps() { cli -c "show ip nat port-mapping"; }
mapped() { maps | grep -Eq "$1"; }
for h in 5 6; do for p in 80 81 5000 6000 7000; do nsx h$h $T serve 10.0.0.$h $p h$h & done; done
nsx h5 $T serve 2001:db8:1::5 6000 h5 &
out() { nsx wan $T ask "$@"; }          # from outside: answers at all?
outis() { local want=$1; shift; out "$@" | grep -q "^$want "; }
upnpc() { nsx h$1 upnpc "${@:2}" 2>&1; }
soap() { # HOST ACTION BODY [curl options]
  nsx h$1 curl -s -m 5 -H 'Content-Type: text/xml' -H "SOAPAction: \"urn:schemas-upnp-org:service:WANIPConnection:1#$2\"" "${@:4}" --data-binary \
    "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:$2 xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">$3</u:$2></s:Body></s:Envelope>" http://10.0.0.1:2869/ctl/ipc
}
addbody() { echo "<NewRemoteHost></NewRemoteHost><NewExternalPort>$1</NewExternalPort><NewProtocol>TCP</NewProtocol><NewInternalPort>$2</NewInternalPort><NewInternalClient>$3</NewInternalClient><NewEnabled>1</NewEnabled><NewPortMappingDescription>lab</NewPortMappingDescription><NewLeaseDuration>${4:-0}</NewLeaseDuration>"; }
has() { grep -q -- "$1"; }

section "start"
start
check "the router runs" kill -0 $pid; [ $fail = 0 ] || { cat /tmp/r.log; exit 1; }
wait_for 20 "it listens on the inside" sh -c 'bgprouter cli -c "show ip nat port-mapping statistics" | grep -q "br-lan *listening"'
check "the VRF without an outside is idle, with the reason" sh -c 'bgprouter cli -c "show ip nat port-mapping statistics" | grep "g0 " | grep -q "no outside interface"'
refuse "nothing is open before" out tcp 203.0.113.2 5000
refuse "nor over IPv6" out tcp 2001:db8:1::5 6000

section "UPnP with upnpc"
upnpc 5 -s >/tmp/s; check "upnpc finds the gateway and its address" grep -q "ExternalIPAddress = 203.0.113.2" /tmp/s
upnpc 5 -e game -a 10.0.0.5 80 5000 tcp >/tmp/a; check "upnpc opens a port" grep -q "is redirected to internal 10.0.0.5:80" /tmp/a
check "it is listed with its owner" mapped 'tcp +203.0.113.2:5000 +10.0.0.5:80 +upnp +23:59:.* game'
check "connections from outside reach the host" outis h5 tcp 203.0.113.2 5000
check "with the client's address" sh -c "ip netns exec wan $T ask tcp 203.0.113.2 5000 | grep -q '^h5 203.0.113.9 '"
check "upnpc lists it" sh -c "ip netns exec h5 upnpc -l | grep -q '5000->10.0.0.5:80'"
refuse "another host does not see it" sh -c "ip netns exec h6 upnpc -l | grep -q '5000->10.0.0.5:80'"
upnpc 6 -d 5000 tcp >/dev/null; check "nor can it remove it" mapped '203.0.113.2:5000'
upnpc 6 -a 10.0.0.6 80 5000 tcp >/dev/null; check "nor take the port" outis h5 tcp 203.0.113.2 5000
upnpc 5 -a 10.0.0.5 81 5001 udp 120 >/dev/null; check "UDP, with a lease" outis h5 udp 203.0.113.2 5001
check "the lease is the one asked for" mapped '203.0.113.2:5001 .* 00:0[12]:'
upnpc 5 -d 5000 tcp >/dev/null; refuse "upnpc closes the port" out tcp 203.0.113.2 5000

section "refusals"
upnpc 5 -a 10.0.0.6 80 5002 tcp >/dev/null; refuse "another host's address" mapped ':5002 '
soap 5 AddPortMapping "$(addbody 5002 80 10.0.0.6)" >/tmp/x; check "with error 606" grep -q "<errorCode>606<" /tmp/x
upnpc 5 -a 10.0.0.5 80 443 tcp >/dev/null; refuse "a port under 1024" mapped ':443 '
soap 5 AddPortMapping "$(addbody 8080 80 10.0.0.5)" >/tmp/x; check "a port of a static translation" grep -q "<errorCode>718<" /tmp/x
soap 5 AddPortMapping "$(addbody 2869 80 10.0.0.5)" >/tmp/x; check "a port of the router" grep -q "<errorCode>718<" /tmp/x
soap 5 AddPortMapping "$(addbody 5002 80 10.0.0.5)" -H 'Origin: http://evil.example' >/tmp/x; refuse "a request of a web page (Origin)" mapped ':5002 '
soap 5 AddPortMapping "$(addbody 5002 80 10.0.0.5)" -H 'Host: evil.example:2869' >/tmp/x; refuse "a rebound name (Host)" mapped ':5002 '
soap 5 AddPortMapping "<!DOCTYPE a>$(addbody 5002 80 10.0.0.5)" >/tmp/x; refuse "XML with a document type" mapped ':5002 '
refuse "NAT-PMP from outside" nsx wan $T pmp 203.0.113.2 0000
refuse "NAT-PMP from outside to the inside address" nsx wan $T pmp 10.0.0.1 0000
refuse "PCP from outside" nsx wan $T pcp 203.0.113.2 map port=80 outside=5002
refuse "UPnP HTTP from outside" nsx wan curl -s -m 2 http://203.0.113.2:2869/igd.xml
refuse "discovery from outside" nsx wan $T ssdp
refuse "NAT-PMP in the other VRF" nsx g5 $T pmp 10.1.0.1 0000
refuse "discovery in the other VRF" nsx g5 $T ssdp
refuse "UPnP HTTP in the other VRF" nsx g5 curl -s -m 2 http://10.1.0.1:2869/igd.xml
nsx h5 ip addr add 198.51.100.7/32 dev eth0; ip route add 198.51.100.7/32 dev br-lan
refuse "discovery from a source that is not on the subnet" nsx h5 $T ssdp 198.51.100.7
refuse "PCP from a source that is not on the subnet" nsx h5 $T pcp 10.0.0.1 map source=198.51.100.7 port=80
nsx h5 ip addr del 198.51.100.7/32 dev eth0; ip route del 198.51.100.7/32

section "a VRF with an outside of its own"
nsx h2 $T serve 10.0.0.5 80 h2 &
nsx h2 upnpc -a 10.0.0.5 80 5000 tcp >/tmp/a 2>&1; check "its host opens a port of its own outside address" grep -q "external 198.51.100.2:5000" /tmp/a
check "which leads to it" sh -c "ip netns exec wan2 $T ask tcp 198.51.100.2 5000 | grep -q '^h2 198.51.100.9 '"
refuse "and is not open in the global table" out tcp 203.0.113.2 5000
check "the list names the VRF" mapped '198.51.100.2:5000 .*vrf two'
cli -c "clear ip nat port-mapping vrf two" >/dev/null
refuse "closed" nsx wan2 $T ask tcp 198.51.100.2 5000

section "NAT-PMP with libnatpmp"
# natpmpc itself takes the answer but goes no further: 203.0.113.0/24 is no public address to it
lnp() { nsx h6 $T libnatpmp 10.0.0.1 "$@" 2>&1; }
nsx h6 natpmpc -g 10.0.0.1 >/tmp/n 2>&1; check "natpmpc reads the address" grep -q "Public IP address .*203.0.113.2" /tmp/n
lnp address >/tmp/n; check "the library gets the address" grep -qx "address 203.0.113.2" /tmp/n
lnp map udp 6000 6000 300 >/tmp/n; check "it opens a port" grep -qx "udp private 6000 public 6000 life 300" /tmp/n
check "traffic reaches the host" outis h6 udp 203.0.113.2 6000
lnp map tcp 80 80 300 >/tmp/n; p=$(sed -n 's/.* public \([0-9]*\) life 300$/\1/p' /tmp/n)
check "a low port becomes another one" [ "${p:-0}" -ge 1024 ]
check "which works" outis h6 tcp 203.0.113.2 "${p:-1}"
lnp map udp 6000 0 0 >/tmp/n; check "it closes the port" grep -qx "udp private 6000 public 0 life 0" /tmp/n
refuse "the port is closed" out udp 203.0.113.2 6000

section "PCP"
pcp() { nsx h$1 $T pcp 10.0.0.1 "${@:2}"; }
pcp 5 map port=7000 outside=7000 life=600 | tee /tmp/p; check "a mapping" grep -q "^code 0 port 7000 life 600 " /tmp/p
check "traffic reaches the host" outis h5 tcp 203.0.113.2 7000
check "another host's address: ADDRESS_MISMATCH" sh -c "ip netns exec h5 $T pcp 10.0.0.1 map port=81 client=10.0.0.6 | grep -q '^code 12 '"
check "THIRD_PARTY: UNSUPP_OPTION" sh -c "ip netns exec h5 $T pcp 10.0.0.1 map port=81 third=10.0.0.6 | grep -q '^code 5 '"
check "a low port with PREFER_FAILURE: CANNOT_PROVIDE" sh -c "ip netns exec h5 $T pcp 10.0.0.1 map port=81 outside=443 prefer=1 | grep -q '^code 11 '"
check "another nonce: NOT_AUTHORIZED" sh -c "ip netns exec h5 $T pcp 10.0.0.1 map port=7000 nonce=other | grep -q '^code 2 '"
pcp 5 map port=1 >/dev/null; pcp 5 map port=2 >/dev/null
check "over the limit of a host: USER_EX_QUOTA" sh -c "ip netns exec h5 $T pcp 10.0.0.1 map port=3 | grep -q '^code 10 '"
check "deletion" sh -c "ip netns exec h5 $T pcp 10.0.0.1 map port=1 life=0 | grep -q '^code 0 '"
refuse "the mapping is gone" mapped '10.0.0.5:1 '

section "a mapped host leaves by its mapped port"
nsx wan $T serve 203.0.113.9 9999 wan & sleep .5
nsx h5 python3 -c "
import socket
import struct
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('10.0.0.5', 7001)); s.settimeout(2)
import struct
p=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); p.connect(('10.0.0.1',5351)); p.settimeout(2)
p.send(struct.pack('!BBHHHI',0,1,0,7001,7009,60)); p.recv(99)
s.sendto(b'x',('203.0.113.9',9999)); print(s.recv(99).decode())" >/tmp/o 2>&1
check "UDP from the mapped port" grep -q "^wan 203.0.113.2 7009" /tmp/o

section "events and announcements"
cli -c "clear ip nat port-mapping *" >/dev/null
nsx h5 $T events 10.0.0.5 1234 60 >/tmp/ev & nsx h5 $T listen 60 >/tmp/ann & sleep 1
sub() { nsx h$1 curl -s -m 5 -o /dev/null -w '%{http_code}' -X SUBSCRIBE -H "CALLBACK: <$2>" -H 'NT: upnp:event' -H 'TIMEOUT: Second-300' http://10.0.0.1:2869/evt/ipc; }
check "a callback to another host is refused" test "$(sub 5 http://10.0.0.6:80/)" = 412
check "a callback to a name is refused" test "$(sub 5 http://h6.example.com/)" = 412
check "a subscription" test "$(sub 5 http://10.0.0.5:1234/ev)" = 200
wait_for 10 "the first event has the address" grep -q "<ExternalIPAddress>203.0.113.2<" /tmp/ev
upnpc 5 -a 10.0.0.5 80 5000 tcp >/dev/null
wait_for 10 "an event for the new mapping" grep -q "<PortMappingNumberOfEntries>1<" /tmp/ev
e1=$(pcp 5 announce | sed 's/.*epoch //')
cfg "interface eth0" "no ip address 203.0.113.2/24" "ip address 203.0.113.77/24" >/tmp/c 2>&1
wait_for 20 "the mapping moves to the new address" outis h5 tcp 203.0.113.77 5000
wait_for 10 "an event with the new address" grep -q "<ExternalIPAddress>203.0.113.77<" /tmp/ev
wait_for 10 "NAT-PMP announces it" grep -Eq "^00800000........cb00714d$" /tmp/ann
wait_for 10 "PCP announces the new epoch" grep -Eq "^0280000000000000" /tmp/ann
sleep 1; e2=$(pcp 5 announce | sed 's/.*epoch //'); check "the epoch started again ($e1, $e2)" test "$e2" -lt "$e1"
cfg "interface eth0" "no ip address 203.0.113.77/24" "ip address 203.0.113.2/24" >/dev/null 2>&1
wait_for 20 "and back" outis h5 tcp 203.0.113.2 5000

section "reloads and restarts"
nsx wan python3 -c "
import socket,time
s=socket.create_connection(('203.0.113.2',5000),3); print(s.recv(99))" >/dev/null 2>&1
cfg "ip access-list extended X" "permit tcp any any eq 9" "interface eth0" "ip access-group X out" >/dev/null 2>&1
cfg "interface eth0" "no ip access-group X out" >/dev/null 2>&1
check "a mapping survives a reload of the ruleset" outis h5 tcp 203.0.113.2 5000
upnpc 5 -a 10.0.0.5 81 5003 tcp >/dev/null; check "mappings work after it" outis h5 tcp 203.0.113.2 5003
e1=$(pcp 5 announce | sed 's/.*epoch //')
stop -TERM; start
wait_for 20 "a mapping survives a restart of the daemon" outis h5 tcp 203.0.113.2 5000
check "with its owner and lease" mapped 'tcp +203.0.113.2:5000 +10.0.0.5:80 +upnp +23:'
wait_for 20 "clients are answered again" sh -c "ip netns exec h5 $T pcp 10.0.0.1 announce | grep -q '^code 0 '"
e2=$(pcp 5 announce | sed 's/.*epoch //'); check "the epoch went on ($e1, $e2)" test "$e2" -ge "$e1"
stop -KILL; start
wait_for 20 "and a crash" outis h5 tcp 203.0.113.2 5000

section "expiry and clear"
pcp 5 map port=6000 outside=6000 life=5 >/dev/null; check "a short lease" outis h5 tcp 203.0.113.2 6000
wait_for 12 "ends" sh -c "! ip netns exec wan $T ask tcp 203.0.113.2 6000"
pcp 5 map port=6000 outside=6001 life=8 >/dev/null; kill -STOP $pid; sleep 13
refuse "also while the daemon does not run" out tcp 203.0.113.2 6001
kill -CONT $pid; wait_router
cli -c "clear ip nat port-mapping tcp 5003" >/tmp/c; check "clear one port" grep -q "^1 port mappings cleared" /tmp/c
refuse "it is closed" out tcp 203.0.113.2 5003
check "the other is not" outis h5 tcp 203.0.113.2 5000
check "the log says who opened what" grep -q 'port mapping opened.*host=10.0.0.5.*outside_port=5003' /tmp/r.log
check "and what was refused" grep -q 'port mapping refused.*host=10.0.0.5' /tmp/r.log

section "access list"
cfg "ip access-list extended WHO" "permit ip host 10.0.0.6 any" "exit" "ip nat port-mapping access-list WHO" >/dev/null 2>&1
wait_for 5 "a host the list does not permit loses its mappings" sh -c "! bgprouter cli -c 'show ip nat port-mapping' | grep -q 10.0.0.5"
refuse "and the port is closed" out tcp 203.0.113.2 5000
refuse "it does not find the gateway" nsx h5 $T ssdp
check "NAT-PMP says not authorized" sh -c "ip netns exec h5 $T pmp 10.0.0.1 000200000050138800000100 | grep -q '^00820002'"
upnpc 6 -a 10.0.0.6 81 5000 tcp >/dev/null; check "the permitted host opens it" outis h6 tcp 203.0.113.2 5000
cfg "no ip nat port-mapping access-list" >/dev/null 2>&1

section "IPv6 pinholes"
v6="2001:db8:1::1"
refuse "off by default" nsx h5 $T pcp $v6 map port=6000
cfg "ip nat port-mapping ipv6-pinhole" >/dev/null 2>&1
wait_for 15 "PCP over IPv6" sh -c "ip netns exec h5 $T pcp $v6 map port=6000 | grep -q '^code 0 port 6000 '"
check "the port is open" outis h5 tcp 2001:db8:1::5 6000
check "it is listed" mapped '\[2001:db8:1::5\]:6000 +pcp'
check "UPnP describes the pinhole service" sh -c 'ip netns exec h5 curl -s http://10.0.0.1:2869/igd.xml | grep -q WANIPv6FirewallControl'
check "closing it" sh -c "ip netns exec h5 $T pcp $v6 map port=6000 life=0 | grep -q '^code 0 '"
refuse "works" out tcp 2001:db8:1::5 6000
f6() { nsx h5 curl -g -s -m 5 -H 'Content-Type: text/xml' -H "SOAPAction: \"urn:schemas-upnp-org:service:WANIPv6FirewallControl:1#$1\"" --data-binary \
  "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:$1 xmlns:u=\"urn:schemas-upnp-org:service:WANIPv6FirewallControl:1\">$2</u:$1></s:Body></s:Envelope>" "http://[$v6]:2869/ctl/6fc"; }
pin() { echo "<RemoteHost>$1</RemoteHost><RemotePort>0</RemotePort><InternalClient>$2</InternalClient><InternalPort>6000</InternalPort><Protocol>6</Protocol><LeaseTime>600</LeaseTime>"; }
f6 AddPinhole "$(pin 2001:db8:9::8 2001:db8:1::5)" >/tmp/x; check "a UPnP pinhole for one remote host" grep -q "<UniqueID>" /tmp/x
refuse "keeps the others out" out tcp 2001:db8:1::5 6000
nsx wan ip addr add 2001:db8:9::8/64 dev eth0 nodad preferred_lft 0
check "and lets that one in" nsx wan python3 -c "
import socket; s=socket.socket(socket.AF_INET6); s.settimeout(2); s.bind(('2001:db8:9::8',0)); s.connect(('2001:db8:1::5',6000)); assert s.recv(9)"
f6 AddPinhole "$(pin '' 2001:db8:1::6)" >/tmp/x; check "not for another host" grep -q "<errorCode>606<" /tmp/x

section "carrier-grade NAT with port blocks"
cli -c "clear ip nat port-mapping *" >/dev/null
nsx wan ip route add 192.0.2.128/28 via 203.0.113.2
G=192.0.2.128 # one address for everybody: only the ports tell the hosts apart
cfg "no ip nat port-mapping limit host" "ip nat settings mode cgn" "ip nat settings pap limit 120 bpa set-size 256 max-sets 2" \
  "ip nat pool SUBS $G $G prefix-length 24" "no ip nat inside source list LAN interface eth0 overload" "ip nat inside source list LAN pool SUBS overload" >/tmp/c 2>&1
wait_for 20 "NAT-PMP names the pool's address" sh -c "ip netns exec h5 $T libnatpmp 10.0.0.1 address | grep -qx 'address $G'"
block() { cli -c "show ip nat port-blocks inside 10.0.0.$1" | awk '$1 == "10.0.0.'$1'" { split($4, p, "-"); print p[1], p[2]; exit }'; }
nsx h5 $T libnatpmp 10.0.0.1 map tcp 80 5000 600 >/tmp/n; p5=$(sed -n 's/.* public \([0-9]*\) life .*/\1/p' /tmp/n); p5=${p5:-1}
nsx h6 $T libnatpmp 10.0.0.1 map tcp 80 5000 600 >/tmp/n; p6=$(sed -n 's/.* public \([0-9]*\) life .*/\1/p' /tmp/n); p6=${p6:-1}
read -r lo5 hi5 < <(block 5); read -r lo6 hi6 < <(block 6)
check "each host has a block of its own ($lo5-$hi5, $lo6-$hi6)" test "${lo5:-0}" -gt 1023 -a "${lo6:-0}" -gt 1023 -a "$lo5" != "$lo6"
check "the first host's port $p5 is in its block" test "$p5" -ge "$lo5" -a "$p5" -le "$hi5"
check "the second host's port $p6 is in its block" test "$p6" -ge "$lo6" -a "$p6" -le "$hi6"
check "traffic to the first" outis h5 tcp $G "$p5"
check "traffic to the second" outis h6 tcp $G "$p6"
soap 5 AddPortMapping "$(addbody $((lo5 + 20)) 81 10.0.0.5 600)" >/tmp/x; check "UPnP: a port of the host's own block" outis h5 tcp $G $((lo5 + 20))
soap 5 AddPortMapping "$(addbody $((lo6 + 20)) 81 10.0.0.5 600)" >/tmp/x; check "a port of the neighbor's block: error 718" grep -q "<errorCode>718<" /tmp/x
check "PCP: CANNOT_PROVIDE" sh -c "ip netns exec h5 $T pcp 10.0.0.1 map port=81 outside=$((lo6 + 21)) prefer=1 | grep -q '^code 11 '"
soap 5 AddPortMapping "$(addbody 60000 81 10.0.0.5 600)" >/tmp/x; check "a port of nobody's block: error 718" grep -q "<errorCode>718<" /tmp/x
refuse "none of them is open" sh -c "for p in $((lo6 + 20)) $((lo6 + 21)) 60000; do ip netns exec wan $T ask tcp $G \$p && exit 0; done; exit 1"
refuse "and nothing on the router's own address" out tcp 203.0.113.2 "$p5"
nsx h5 python3 -c "
import socket
s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
for i in range(5):
    s.sendto(b'x',('203.0.113.9',9999))
    try: print(s.recv(99).decode()); break
    except OSError: pass" >/tmp/o 2>&1
p=$(awk '{print $3}' /tmp/o); check "the host's other connections use the same block (${p:-none})" test "${p:-0}" -ge "$lo5" -a "${p:-0}" -le "$hi5"
cli -c "clear ip nat translation *" >/dev/null
cli -c "write memory" >/dev/null; check "the configuration is saved" grep -q "pool SUBS overload" /tmp/r.conf
stop -TERM; start
wait_for 20 "a restart: the mapping works" outis h5 tcp $G "$p5"
wait_for 10 "the host has the same block" test "$(block 5)" = "$lo5 $hi5"
stop -KILL; start
wait_for 20 "a crash: the mapping works" outis h6 tcp $G "$p6"
check "the block too" test "$(block 6)" = "$lo6 $hi6"

section "deterministic NAT"
cfg "no ip nat inside source list LAN pool SUBS overload" "no ip nat settings pap" "ip nat inside source deterministic 10.0.0.0/28 pool SUBS" >/tmp/c 2>&1
nsx h5 $T libnatpmp 10.0.0.1 map tcp 80 5000 600 >/tmp/n; p5=$(sed -n 's/.* public \([0-9]*\) life .*/\1/p' /tmp/n); p5=${p5:-1}
read -r lo5 hi5 < <(block 5); read -r lo6 hi6 < <(block 6)
check "the port $p5 is one of the computed ones ($lo5-$hi5)" test "$p5" -ge "${lo5:-99999}" -a "$p5" -le "${hi5:-0}"
check "traffic reaches the host" outis h5 tcp $G "$p5"
soap 5 AddPortMapping "$(addbody $((lo6 + 20)) 81 10.0.0.5 600)" >/tmp/x; check "a port of the neighbor: error 718" grep -q "<errorCode>718<" /tmp/x
cfg "no ip nat inside source deterministic 10.0.0.0/28 pool SUBS" "no ip nat pool SUBS" "no ip nat settings mode cgn" "ip nat inside source list LAN interface eth0 overload" >/tmp/c 2>&1
wait_for 15 "ordinary NAT again: the router's address" sh -c "ip netns exec h5 $T libnatpmp 10.0.0.1 address | grep -qx 'address 203.0.113.2'"
refuse "the old mapping is gone" mapped "$G:"

section "an uplink without an IPv4 address of its own (DS-Lite)"
upnpc 5 -a 10.0.0.5 80 5000 tcp >/dev/null; check "a mapping before" outis h5 tcp 203.0.113.2 5000
cfg "interface Tunnel1" "ip address 192.0.0.2 255.255.255.248" "tunnel mode ds-lite" "tunnel source eth0" "tunnel destination 2001:db8:9::9" exit "ip route 0.0.0.0 0.0.0.0 Tunnel1" >/tmp/c 2>&1
wait_for 20 "NAT-PMP: network failure" sh -c "ip netns exec h5 $T pmp 10.0.0.1 000200000050138800000100 | grep -q '^00820003'"
check "PCP: NETWORK_FAILURE" sh -c "ip netns exec h5 $T pcp 10.0.0.1 map port=81 | grep -q '^code 7 '"
soap 5 AddPortMapping "$(addbody 5002 80 10.0.0.5)" >/tmp/x; check "UPnP: an error with the reason" sh -c 'grep -q "<errorCode>501<" /tmp/x && grep -q "464XLAT or DS-Lite" /tmp/x'
check "the status has the reason" sh -c 'bgprouter cli -c "show ip nat port-mapping statistics" | grep -q "464XLAT or DS-Lite"'
check "so has the log" grep -q "port mapping: requests for IPv4 ports are refused" /tmp/r.log
refuse "the old mapping is gone" out tcp 203.0.113.2 5000
wait_for 10 "IPv6 pinholes work" sh -c "ip netns exec h5 $T pcp $v6 map port=6000 | grep -q '^code 0 port 6000 '"
check "through the uplink below the tunnel" outis h5 tcp 2001:db8:1::5 6000
cfg "no ip route 0.0.0.0 0.0.0.0 Tunnel1" "no interface Tunnel1" >/tmp/c 2>&1
wait_for 20 "without the tunnel ports open again" sh -c "ip netns exec h5 upnpc -a 10.0.0.5 80 5000 tcp | grep -q 'is redirected'"
check "and work" outis h5 tcp 203.0.113.2 5000

section "removal"
cfg "interface br-lan" "no ip nat port-mapping" >/dev/null 2>&1
wait_for 10 "the mappings go with the interface" sh -c "! ip netns exec wan $T ask tcp 203.0.113.2 5000"
refuse "nothing answers" nsx h5 $T pmp 10.0.0.1 0000
check "the static translation still works" outis h6 tcp 203.0.113.2 8080
cfg "interface g0" "no ip nat port-mapping" "interface b0" "no ip nat port-mapping" "exit" "no ip nat port-mapping limit host" "no ip nat port-mapping ipv6-pinhole" >/dev/null 2>&1
refuse "no table is left" nft list table ip bgprouter_portmap
refuse "no state file" test -e /var/lib/bgprouter/port-mappings.json
refuse "no line in the configuration" sh -c 'bgprouter cli -c "show running-config" | grep -q port-mapping'
refuse "no socket" sh -c "ss -lntu | grep -Eq ':(5351|1900|2869) '"
grep -E "level=(ERROR)|panic" /tmp/r.log | head
refuse "no error in the log" grep -Eq " ERROR |panic" /tmp/r.log
if ! summary; then
  echo "--- log"; tail -60 /tmp/r.log; echo "--- config"; cli -c "show running-config" | grep -n "nat"; echo "--- status"; cli -c "show ip nat port-mapping statistics"; nft list ruleset | head -200
  exit 1
fi

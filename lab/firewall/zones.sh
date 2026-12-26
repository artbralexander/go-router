# Runs inside a router container: the zone-based firewall, access-list matches and
# counters, reverse-path and bogon filtering, IPv6 neighbor discovery under a drop
# policy, a guest network that needs NAT but is not trusted, and a running
# connection stopped by a policy change. IPv4 and IPv6, first plain and then with
# every interface in a VRF. Used by verify.sh. $1 is "plain" or "vrf".
mode=$1
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  zones $mode: $n"; else echo "  FAIL  zones $mode: $n"; fi; }
no() { ! "$@"; }
# hosts: in (INSIDE), out (OUTSIDE, the internet), dmz (DMZ), guest (GUEST, NAT)
for h in in out dmz guest; do
  ip netns add $h
  ip link add ${h}0 type veth peer name eth0 netns $h
  ip link set ${h}0 up
  ip netns exec $h ip link set lo up
  ip netns exec $h ip link set eth0 up
done
vrfdef= vrfif=
if [ "$mode" = vrf ]; then vrfdef='vrf definition red'; vrfif=' vrf forwarding red'; fi
cat >/tmp/r.cfg <<CFG
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
$vrfdef
!
interface in0
$vrfif
 ip address 10.1.0.1/24
 ipv6 address fd01::1/64
 zone-member security INSIDE
interface out0
$vrfif
 ip address 20.0.0.1/24
 ipv6 address 2a00:1::1/64
 zone-member security OUTSIDE
interface dmz0
$vrfif
 ip address 10.3.0.1/24
 ipv6 address fd03::1/64
 zone-member security DMZ
interface guest0
$vrfif
 ip address 10.4.0.1/24
 ip nat inside
 zone-member security GUEST
!
zone security INSIDE
zone security OUTSIDE
zone security DMZ
zone security GUEST
object-group network WEB
 host 10.3.0.2
 host fd03::2
ip access-list extended TO-WEB
 10 remark the web server
 20 permit tcp any object-group WEB eq 80
ipv6 access-list TO-WEB6
 permit tcp any object-group WEB eq 80
class-map type inspect match-any ANY
 match protocol tcp
 match protocol udp
 match protocol icmp
class-map type inspect match-any WEB
 match access-group name TO-WEB
 match access-group name TO-WEB6
class-map type inspect match-any PING
 match protocol icmp
policy-map type inspect ALLOW
 class type inspect ANY
  inspect
policy-map type inspect TO-DMZ
 class type inspect WEB
  inspect
 class class-default
  drop
policy-map type inspect TO-SELF
 class type inspect PING
  pass
 class class-default
  drop
zone-pair security IN-OUT source INSIDE destination OUTSIDE
 service-policy type inspect ALLOW
zone-pair security OUT-DMZ source OUTSIDE destination DMZ
 service-policy type inspect TO-DMZ
zone-pair security OUT-SELF source OUTSIDE destination self
 service-policy type inspect TO-SELF
zone-pair security GUEST-OUT source GUEST destination OUTSIDE
 service-policy type inspect ALLOW
zone-pair security GUEST-SELF source GUEST destination self
 service-policy type inspect TO-SELF
access-list 1 permit 10.4.0.0 0.0.0.255
ip nat inside source list 1 interface out0 overload
end
CFG
bgprouter -config /tmp/r.cfg >/tmp/router.log 2>&1 &
sleep 4
addr() { ip netns exec $1 ip addr add $2 dev eth0; ip netns exec $1 ip route add default via $3 2>/dev/null || ip netns exec $1 ip -6 route add default via $3; }
addr in 10.1.0.2/24 10.1.0.1; addr in fd01::2/64 fd01::1
addr out 20.0.0.2/24 20.0.0.1; addr out 2a00:1::2/64 2a00:1::1
addr dmz 10.3.0.2/24 10.3.0.1; addr dmz fd03::2/64 fd03::1
addr guest 10.4.0.2/24 10.4.0.1
sleep 2 # IPv6 duplicate address detection
listen() { ip netns exec $1 sh -c "while true; do echo hi | nc -l -p $2; done" >/dev/null 2>&1 & }
for h in in out dmz; do listen $h 80; listen $h 22; done
listen out 5000
nc -l -p 8080 -e true >/dev/null 2>&1 &   # a service on the router itself
sleep 1
# A listener takes one connection and starts again, so a probe right after another one can be
# refused. A refusal comes at once and is tried again; what the firewall drops times out.
tcp() {
  local i t
  for i in 1 2 3 4 5; do
    t=$(date +%s)
    ip netns exec $1 nc -w 3 -z $2 $3 && return 0
    [ $(($(date +%s) - t)) -lt 2 ] || return 1
    sleep 0.3
  done
  return 1
}
cli() { bgprouter cli "$@" 2>&1; }
cfg() { { bgprouter cli -c "configure terminal" "$@" -c end; } >/tmp/cli.log 2>&1; }

check "inside -> outside, IPv4" tcp in 20.0.0.2 80
check "inside -> outside, IPv6" tcp in 2a00:1::2 80
check "outside -> inside is dropped, IPv4" no tcp out 10.1.0.2 80
check "outside -> inside is dropped, IPv6" no tcp out fd01::2 80
check "outside -> DMZ web server (access list in a class), IPv4" tcp out 10.3.0.2 80
check "outside -> DMZ web server, IPv6" tcp out fd03::2 80
check "outside -> DMZ other port is dropped" no tcp out 10.3.0.2 22
check "DMZ -> inside: no zone-pair, dropped" no tcp dmz 10.1.0.2 80
check "outside -> self: ping passes" ip netns exec out ping -c1 -W2 20.0.0.1
check "outside -> self: a TCP service is dropped" no tcp out 20.0.0.1 8080
check "inside -> self: no zone-pair, allowed" tcp in 10.1.0.1 8080
ip netns exec out ip -6 neigh flush dev eth0
check "outside -> self: IPv6 ping passes after neighbor discovery" ip netns exec out ping -6 -c1 -W2 2a00:1::1
check "outside -> self: IPv6 TCP dropped" no tcp out 2a00:1::1 8080
check "guest (nat inside, in a zone) -> outside, translated" sh -c 'ip netns exec guest nc -w 3 -z 20.0.0.2 80'
check "guest is not trusted: the router's service is dropped" no tcp guest 10.4.0.1 8080
check "guest -> inside: dropped" no tcp guest 10.1.0.2 80
check "zone-pair counters count" sh -c 'bgprouter cli -c "show policy-map type inspect zone-pair OUT-DMZ" | grep -E "^ +[1-9][0-9]* packets"'
bgprouter cli -c "clear zone-pair OUT-DMZ counter" >/dev/null 2>&1
check "clear zone-pair counter" sh -c '! bgprouter cli -c "show policy-map type inspect zone-pair OUT-DMZ" | grep -E "^ +[1-9][0-9]* packets"'
check "explain: outside -> inside drops" sh -c 'bgprouter cli -c "show firewall explain in out0 tcp 20.0.0.2 10.1.0.2 80" | grep -q "Result: DROP"'
check "explain: outside -> DMZ web accepts" sh -c 'bgprouter cli -c "show firewall explain in out0 tcp 20.0.0.2 10.3.0.2 80" | grep -q "Result: ACCEPT"'

# a running connection stops when the policy no longer allows it
ip netns exec out sh -c 'nc -l -p 5001 > /tmp/recv-'$mode >/dev/null 2>&1 &
sleep 1
ip netns exec in sh -c 'while true; do echo x; sleep 0.2; done | nc 20.0.0.2 5001' >/dev/null 2>&1 &
sleep 2
grows() { a=$(wc -c < /tmp/recv-$mode); sleep 2; b=$(wc -c < /tmp/recv-$mode); [ "$b" -gt "$a" ]; }
check "a connection from inside runs" grows
cfg -c "policy-map type inspect ALLOW" -c "class type inspect ANY" -c "no inspect" -c "drop"
check "after the policy change it stops (no conntrack flush)" no grows
cfg -c "policy-map type inspect ALLOW" -c "class type inspect ANY" -c "no drop" -c "inspect"

# access lists: object groups, sequence numbers, TCP flags, TTL, time range, counters
cfg -c "time-range ALWAYS" -c "periodic daily 0:00 to 23:59" \
    -c "ip access-list extended EDGE" -c "10 deny tcp any any eq 22 match-all +syn -ack" \
    -c "20 deny icmp any any ttl lt 5" -c "30 permit ip any any time-range ALWAYS" \
    -c "ipv6 access-list EDGE6" -c "deny tcp any any eq 22" -c "permit ipv6 any any" \
    -c "interface out0" -c "ip access-group EDGE in" -c "ipv6 traffic-filter EDGE6 in"
check "access list: new SSH connections denied by TCP flags" no tcp out 10.3.0.2 22
check "access list: TTL match drops a low-TTL ping" no ip netns exec out ping -c1 -W2 -t 3 20.0.0.1
check "access list: normal ping still passes" ip netns exec out ping -c1 -W2 20.0.0.1
check "access list: time-range entry permits web" tcp out 10.3.0.2 80
check "IPv6 access list denies SSH" no tcp out fd03::2 22
check "show access-lists counts" sh -c 'bgprouter cli -c "show access-lists EDGE" | grep -E "10 deny .*\([1-9][0-9]* match"'
check "show ipv6 access-list counts" sh -c 'bgprouter cli -c "show ipv6 access-list EDGE6" | grep -E "\([1-9][0-9]* match"'
cfg -c "ip access-list extended EDGE" -c "5 remark keeps the counters"
check "counters survive a reload" sh -c 'bgprouter cli -c "show access-lists EDGE" | grep -E "10 deny .*\([1-9][0-9]* match"'
bgprouter cli -c "clear access-list counters EDGE" >/dev/null 2>&1
check "clear access-list counters" sh -c '! bgprouter cli -c "show access-lists EDGE" | grep -E "10 deny .*\([1-9][0-9]* match"'
cfg -c "ip access-list resequence EDGE 100 100" -c "ipv6 access-list resequence EDGE6 1 1"
check "resequence renumbers the list" sh -c 'bgprouter cli -c "show access-lists EDGE" | grep -q "200 deny tcp any any eq 22"'
check "resequence renumbers the IPv6 list" sh -c 'bgprouter cli -c "show running-config" | grep -q "sequence 1 deny tcp any any eq 22"'
check "resequence is not stored" sh -c '! bgprouter cli -c "show running-config" | grep -q resequence'
check "resequenced list: SSH still denied" no tcp out 10.3.0.2 22
check "resequenced list: web still permitted" tcp out 10.3.0.2 80
check "resequenced IPv6 list: SSH still denied" no tcp out fd03::2 22
cfg -c "interface out0" -c "no ip access-group EDGE in" -c "no ipv6 traffic-filter EDGE6 in"

# reverse path and bogons
ip netns exec out ip addr add 10.1.0.99/32 dev eth0
ip netns exec out ip addr add 30.0.0.5/32 dev eth0
cfg -c "interface out0" -c "ip verify unicast source reachable-via rx allow-default"
check "rpf: a legitimate source passes" ip netns exec out ping -c1 -W2 20.0.0.1
check "rpf: an inside source arriving outside is dropped" sh -c 'ip netns exec out ping -I 10.1.0.99 -c1 -W2 10.3.0.2; nft list table ip bgprouter_rpf | grep -E "counter packets [1-9].*verify unicast ip out0"'
cfg -c "interface out0" -c "no ip verify unicast source reachable-via rx allow-default" -c "firewall drop-bogons"
check "bogons: a 10/8 source from outside is dropped" sh -c 'ip netns exec out ping -I 10.1.0.99 -c1 -W2 10.3.0.2; nft list chain inet bgprouter rpf | grep -E "bogon out0" | grep -E "counter packets [1-9]"'
check "bogons: a public source passes" ip netns exec out ping -c1 -W2 20.0.0.1
check "no errors in the router log" sh -c '! grep -E "level=ERROR|ERROR" /tmp/router.log'
grep -E "ERROR|WARN" /tmp/router.log | head -5

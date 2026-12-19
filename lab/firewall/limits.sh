#!/bin/sh
# Runs inside a privileged router container (see verify.sh), with the probe tool of
# lab/fwaccel at $PROBE: per-entry connection and rate limits, IPv6 extension
# headers, a DNS-name object group that follows DNS changes without a ruleset
# reload, the access-list log interval, shadowed entries and the explain command.
check() { n=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "  PASS  limits: $n"; else echo "  FAIL  limits: $n"; sed 's/^/        /' /tmp/check.out | tail -8; fi; }
wait_for() { t=$1 n=$2; shift 2; i=0; while [ $i -lt "$t" ]; do "$@" >/tmp/check.out 2>&1 && { echo "  PASS  limits: $n"; return; }; sleep 1; i=$((i+1)); done; echo "  FAIL  limits: $n"; sed 's/^/        /' /tmp/check.out | tail -8; }
no() { ! "$@"; }
ns() { _n=$1; shift; ip netns exec "$_n" "$@"; }
for h in in out; do
  ip netns add $h
  ip link add ${h}0 type veth peer name eth0 netns $h
  ip link set ${h}0 up
  ns $h ip link set lo up
  ns $h ip link set eth0 up
done
cat >/tmp/r.cfg <<'CFG'
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
ip dns server
ip host web.lab 10.1.0.2
object-group network WEB
 fqdn v4 web.lab
ip access-list logging interval 1000
ip access-list extended FROM-OUT
 10 permit tcp any host 10.1.0.2 eq 22 connection-limit 2 per-source
 20 permit icmp any host 10.1.0.2 echo rate-limit 2 second burst 2 per-source
 30 permit tcp any object-group WEB eq 80
 40 permit tcp any any eq 23
 45 deny tcp any any eq 23 log
 50 deny ip any any log
ipv6 access-list FROM-OUT6
 deny ipv6 any any routing-type 0
 deny ipv6 any any hbh
 deny tcp any any eq 81 dest-option
 permit ipv6 any any
interface in0
 ip address 10.1.0.1/24
 ipv6 address fd01::1/64
interface out0
 ip address 20.0.0.1/24
 ipv6 address 2a00:1::1/64
 ip access-group FROM-OUT in
 ipv6 traffic-filter FROM-OUT6 in
end
CFG
bgprouter -config /tmp/r.cfg >/tmp/router.log 2>&1 &
sleep 4
ns in ip addr add 10.1.0.2/24 dev eth0; ns in ip addr add 10.1.0.3/24 dev eth0; ns in ip route add default via 10.1.0.1
ns in ip -6 addr add fd01::2/64 dev eth0 nodad; ns in ip -6 route add default via fd01::1
ns out ip addr add 20.0.0.2/24 dev eth0; ns out ip addr add 20.0.0.3/24 dev eth0; ns out ip route add default via 20.0.0.1
ns out ip -6 addr add 2a00:1::2/64 dev eth0 nodad; ns out ip -6 route add default via 2a00:1::1
sleep 2
for p in 22 80 23; do ns in nc -lk -p $p -e /bin/cat >/dev/null 2>&1 & done
sleep 1
cli() { bgprouter cli "$@" 2>&1; }
cfg() { bgprouter cli -c "configure terminal" -c "$1" -c end >/tmp/cli.log 2>&1; }  # one line

echo "== connection-limit per source =="
(sleep 40 | ns out nc 10.1.0.2 22 >/dev/null 2>&1) & c1=$!
(sleep 40 | ns out nc 10.1.0.2 22 >/dev/null 2>&1) & c2=$!
sleep 2
check "a third connection from the same source is refused" no ns out $PROBE connect 10.1.0.2:22 -w 2
check "another source has its own budget" ns out nc -w 3 -z -s 20.0.0.3 10.1.0.2 22
check "the per-source set holds the source" sh -c 'nft list set inet bgprouter cls4_FROM_2dOUT_10 | grep -q 20.0.0.2'
pkill -f "sleep 40" ; kill $c1 $c2 2>/dev/null
wait_for 20 "after the connections close, a new one opens" ns out $PROBE connect 10.1.0.2:22 -w 2

echo "== rate-limit per source =="
ns out ping -c 3 -i 0.4 -W 1 10.1.0.2 >/tmp/slow1.out 2>&1
check "slow pings within the rate pass" grep -q " 3 received" /tmp/slow1.out
sleep 2
ns out ping -c 30 -i 0.02 -W 1 10.1.0.2 >/tmp/fast.out 2>&1 & fp=$!
ns out ping -c 4 -i 0.6 -W 1 -I 20.0.0.3 10.1.0.2 >/tmp/slow2.out 2>&1
wait $fp
recv=$(sed -n 's/.* \([0-9]*\) received.*/\1/p' /tmp/fast.out)
check "a flood is cut to the rate and burst ($recv of 30)" [ "${recv:-30}" -le 8 ]
check "the flood did not use another source's budget" grep -q " 4 received" /tmp/slow2.out
check "explain: over the limit falls through to the deny" sh -c 'bgprouter cli -c "show firewall explain in out0 out in0 icmp 20.0.0.2 10.1.0.2 icmp-type 8 over-limit" | grep -q "Result: DROP"'
check "explain: within the limit the entry permits" sh -c 'bgprouter cli -c "show firewall explain in out0 out in0 icmp 20.0.0.2 10.1.0.2 icmp-type 8" | grep -q "within its limit"'

echo "== IPv6 extension headers =="
ns in tcpdump -U -ni eth0 -w /tmp/ext.pcap "ip6 and dst fd01::2 and not icmp6" >/dev/null 2>&1 & td=$!
sleep 2
for h in rt0 hbh rt2; do ns out $PROBE ext6 [fd01::2]:80 -hdr $h; done
ns out $PROBE ext6 [fd01::2]:81 -hdr dst
ns out $PROBE ext6 [fd01::2]:80 -hdr dst
sleep 2; kill $td; sleep 1
got=$(tcpdump -nr /tmp/ext.pcap 2>/dev/null | wc -l)
check "only the routing type 2 and the port-80 destination-options packets pass ($got)" [ "$got" = 2 ]
acl6=$(cli -c "show ipv6 access-list FROM-OUT6")
check "the routing-type 0 entry counted the packet" sh -c "echo '$acl6' | grep -E 'routing-type 0.*\\([1-9]'"
check "the hop-by-hop entry counted it" sh -c "echo '$acl6' | grep -E 'hbh.*\\([1-9]'"
check "the destination-options entry counted only port 81" sh -c "echo '$acl6' | grep -E 'eq 81 dest-option.*\\(1 match'"
check "plain IPv6 still passes" ns out ping -c1 -W2 fd01::2

echo "== DNS names in object groups =="
wait_for 20 "the set holds web.lab's address" sh -c 'nft list set inet bgprouter og4_WEB | grep -q 10.1.0.2'
check "show object-group prints the address" sh -c 'bgprouter cli -c "show object-group WEB" | grep -q "fqdn v4 web.lab (10.1.0.2; ttl"'
check "port 80 on web.lab passes" ns out nc -w 3 -z 10.1.0.2 80
check "port 80 on another inside host is denied" no ns out nc -w 3 -z 10.1.0.3 80
before=$(nft -a list tables | grep 'inet bgprouter ')
cfg "ip host web.lab 10.1.0.3"  # replaces the address, as on IOS
# local records have a TTL of 60 s: the name is looked up again when it runs out
wait_for 90 "the set follows the DNS change" sh -c 'nft list set inet bgprouter og4_WEB | grep -q 10.1.0.3 && ! nft list set inet bgprouter og4_WEB | grep -q 10.1.0.2'
check "the ruleset was not reloaded" [ "$(nft -a list tables | grep 'inet bgprouter ')" = "$before" ]
check "port 80 on the new address passes" ns out nc -w 3 -z 10.1.0.3 80
check "port 80 on the old address is denied" no ns out nc -w 3 -z 10.1.0.2 80
check "the log names the change" grep -q "fqdn addresses changed" /tmp/router.log

echo "== dynamic object groups (add-to-group) =="
check "object-group dynamic and add-to-group entries" sh -c 'bgprouter cli -c "configure terminal" -c "object-group dynamic BAD" -c "description probed 2323" -c "exit" \
  -c "ip access-list extended FROM-OUT" -c "5 deny ip object-group BAD any" -c "7 deny tcp any any eq 2323 add-to-group BAD timeout 120" \
  -c "8 deny tcp any any eq 2324 add-to-group BAD timeout 3" -c end 2>&1 | grep -v "write memory" | grep -q "^%" && exit 1; true'
check "before: 20.0.0.3 reaches port 80" ns out nc -w 3 -z -s 20.0.0.3 10.1.0.3 80
ns out nc -w 2 -z -s 20.0.0.3 10.1.0.2 2323 >/dev/null 2>&1
check "show object-group lists the learned source with its timeout" sh -c 'bgprouter cli -c "show object-group BAD" | tee /dev/stderr | grep -E "^ 20.0.0.3 \(expires in [0-9]+ s of 120\)"'
check "the source is now denied everywhere" no ns out nc -w 3 -z -s 20.0.0.3 10.1.0.3 80
check "another source is not" ns out nc -w 3 -z -s 20.0.0.2 10.1.0.3 80
cfg "ip access-list extended UNRELATED"
check "an unrelated change reloads the ruleset" sh -c 'nft list ruleset | grep -q . && bgprouter cli -c "show running-config" | grep -q "ip access-list extended UNRELATED"'
check "the learned member survived the reload" sh -c 'nft list set inet bgprouter og4_BAD | grep -q 20.0.0.3'
check "and still blocks" no ns out nc -w 3 -z -s 20.0.0.3 10.1.0.3 80
check "clear object-group BAD 20.0.0.3" sh -c 'bgprouter cli -c "clear object-group BAD 20.0.0.3" | grep -q "1 addresses removed"'
check "the source passes again" ns out nc -w 3 -z -s 20.0.0.3 10.1.0.3 80
ns out nc -w 2 -z -s 20.0.0.3 10.1.0.2 2324 >/dev/null 2>&1
check "a short timeout adds the source too" sh -c 'nft list set inet bgprouter og4_BAD | grep -q 20.0.0.3'
wait_for 15 "and it expires by itself" sh -c '! nft list set inet bgprouter og4_BAD | grep -q 20.0.0.3'
check "explain: the add-to-group entry drops port 2323" sh -c 'bgprouter cli -c "show firewall explain in out0 out in0 tcp 20.0.0.3 40000 10.1.0.2 2323" | grep -q "Result: DROP"'
check "removed again" sh -c 'bgprouter cli -c "configure terminal" -c "ip access-list extended FROM-OUT" -c "no 5" -c "no 7" -c "no 8" -c "exit" -c "no object-group dynamic BAD" -c "no ip access-list extended UNRELATED" -c end >/dev/null 2>&1; ! nft list table inet bgprouter | grep -q og4_BAD'

echo "== log interval, shadowed entries =="
check "the log line is rate-limited in its own rule" sh -c 'nft list chain inet bgprouter acl0 | grep -q "limit rate 1/second.* log prefix \"acl FROM-OUT deny: \""'
check "the deny still counts every packet" sh -c 'bgprouter cli -c "show access-lists FROM-OUT" | grep -E "50 deny ip any any log \\([1-9]"'
check "show firewall shadowed names entry 45" sh -c 'bgprouter cli -c "show firewall shadowed" | grep -q "45 deny tcp any any eq 23 log"'
check "the load logged it" grep -q "firewall rule never decides" /tmp/router.log
check "router log: no errors" no grep -E "level=ERROR" /tmp/router.log
echo "LIMITS DONE"

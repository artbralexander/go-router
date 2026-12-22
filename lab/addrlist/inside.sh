#!/bin/bash
# Runs inside the qa-addrlist container (lab/addrlist/verify.sh). Topology:
#
#   wan   203.0.113.0/24   the outside: 203.0.113.1, and as clients 198.51.100.7 (in the
#                          list), 198.51.100.200 (not in it) and 192.0.2.50
#   srv   192.168.10.0/24  the inside: 192.168.10.5 with a TCP service
#   out   192.0.2.128/25   the NAT outside: 192.0.2.130, and 198.51.100.8 (in the list)
#   inn   192.168.20.0/24  the NAT inside: 192.168.20.5
#   mgmt  192.168.99.0/24  VRF mgmt: the list server 192.168.99.2, HTTP 80 and HTTPS 443
. /sc/lib.sh
ip link set lo up
sysctl -qw net.ipv4.ip_forward=1
veth wan0 wan
veth lan1 srv
veth out0 out
veth in0 inn
veth mg0 mgmt
nsx wan ip addr add 203.0.113.1/24 dev eth0
for a in 198.51.100.7 198.51.100.200 192.0.2.50; do nsx wan ip addr add $a/32 dev eth0; done
nsx wan ip route add default via 203.0.113.2
nsx srv ip addr add 192.168.10.5/24 dev eth0
nsx srv ip route add default via 192.168.10.1
nsx out ip addr add 192.0.2.130/25 dev eth0
nsx out ip addr add 198.51.100.8/32 dev eth0
nsx inn ip addr add 192.168.20.5/24 dev eth0
nsx inn ip route add default via 192.168.20.1
nsx mgmt ip addr add 192.168.99.2/24 dev eth0
nsx srv socat TCP-LISTEN:8080,fork,reuseaddr EXEC:cat &
nsx out socat TCP-LISTEN:8081,fork,reuseaddr SYSTEM:'echo $SOCAT_PEERADDR' &

L=/tmp/lists; mkdir -p $L
# 40 networks of which one has the blocked client
{ echo "# feed"; for i in $(seq 1 39); do echo "198.18.$i.0/24 ; net $i"; done; echo "198.51.100.0/25"; } >$L/drop
{ echo "first,last,country"; echo "192.0.2.0,192.0.2.63,AA"; echo "198.51.100.128,198.51.100.255,BB"; } >$L/geo
echo '{"prefixes":[{"ipv4Prefix":"203.0.113.0/28"},{"ipv6Prefix":"2001:db8::/32"}]}' >$L/cloud
cp $L/cloud $L/keyed; echo "key lab-secret" >$L/keyed.mode
listd() { ip netns exec mgmt /al/listd $L /tmp/req.log 192.168.99.2:80 192.168.99.2:443 /tmp/ca.pem 2>>/tmp/listd.log & lpid=$!; }

cat >/tmp/router.conf <<'EOF'
hostname qa-addrlist
router-id 192.0.2.2
vrf definition mgmt
!
crypto pki trustpoint LISTS
!
address-list DROP
 url http://192.168.99.2/drop
 vrf mgmt
 exclude private
!
address-list GEO
 url http://192.168.99.2/geo
 format csv column 1 to 2 where 3 aa
 source-interface mg0
!
object-group network BLOCKED
 address-list DROP
 host 192.0.2.99
!
object-group network ALLOWED
 address-list GEO
!
interface wan0
 ip address 203.0.113.2 255.255.255.0
 ip access-group WAN-IN in
!
interface lan1
 ip address 192.168.10.1 255.255.255.0
!
interface out0
 ip address 192.0.2.129 255.255.255.128
 ip nat outside
!
interface in0
 ip address 192.168.20.1 255.255.255.0
 ip nat inside
!
ip route 0.0.0.0 0.0.0.0 203.0.113.1
ip route 198.51.100.8 255.255.255.255 192.0.2.130
!
interface mg0
 vrf forwarding mgmt
 ip address 192.168.99.1 255.255.255.0
!
ip access-list extended WAN-IN
 deny ip object-group BLOCKED any
 permit tcp object-group ALLOWED any eq 8080
 permit icmp any any
!
ip access-list extended NAT
 deny ip any object-group BLOCKED
 permit ip 192.168.20.0 0.0.0.255 any
!
ip nat inside source list NAT interface out0 overload
!
EOF
router() { bgprouter -config /tmp/router.conf >>/tmp/router.log 2>&1 & rpid=$!; wait_router || { echo "router did not start"; cat /tmp/router.log; exit 1; }; }
router
dump() {
  echo "---- router log"; tail -40 /tmp/router.log
  echo "---- lists"; cli -c "show address-list" -c "show address-list DROP" -c "show object-group"
  echo "---- requests"; tail -20 /tmp/req.log
  echo "---- nft"; nft -t list ruleset | head -120
}
trap '[ "$fail" = 0 ] || dump' EXIT
from() { nsx wan ping -c1 -W1 -I "$1" 192.168.10.5; }
tcp() { nsx wan sh -c "echo hi | nc -N -w 2 -s $1 192.168.10.5 8080 | grep -q hi"; }
al() { cli -c "show address-list $1"; }
state() { cli -c "show address-list" | grep -qE "^$1 +$2"; }
has() { al "$1" | grep -qE "$2"; }
handle() { nft -t -a list table inet bgprouter | sed -n 's/.*set og4_BLOCKED { # handle \([0-9]*\)$/\1/p'; }

section "the server is down: a list that never arrived matches nothing"
check "the list is never loaded" state DROP "never loaded"
check "a deny denies nobody" from 198.51.100.7
refuse "a permit permits nobody" tcp 192.0.2.50
check "the log says so" grep -q "no list was ever loaded: it matches nothing" /tmp/router.log

section "the lists arrive"
listd
wait_for 40 "DROP is loaded without help (back-off)" state DROP ok
cli -c "address-list refresh GEO" >/dev/null
wait_for 20 "GEO is loaded" state GEO ok
refuse "the client in the list is blocked" from 198.51.100.7
check "a client outside the list is not" from 198.51.100.200
check "a permit entry permits the country's client" tcp 192.0.2.50
refuse "and no other country's" tcp 198.51.100.200
check "lookup names the list and the range" sh -c 'bgprouter cli -c "show address-list lookup 198.51.100.7" | grep -q "in address list DROP (198.51.100.0/25)"'
check "DROP was fetched through VRF mgmt from mg0's address" grep -q "^192.168.99.1 drop 200" /tmp/req.log
check "show object-group shows the list" sh -c 'bgprouter cli -c "show object-group BLOCKED" | grep -q "address-list DROP ([0-9]* ranges; last success"'

section "NAT uses the same group"
check "a destination outside the list sees the router's address" sh -c "[ \"\$(ip netns exec inn nc -w 2 192.0.2.130 8081 </dev/null)\" = 192.0.2.129 ]"
nsx out timeout 5 tcpdump -lnc1 -i eth0 icmp and dst 198.51.100.8 >/tmp/exempt.txt 2>/dev/null & p=$!
sleep 1; nsx inn ping -c2 -W1 198.51.100.8 >/dev/null; wait $p
check "a destination in the list, exempted by a deny entry, sees the host's own" grep -q "192.168.20.5 > 198.51.100.8" /tmp/exempt.txt

section "refresh in place"
h=$(handle)
cfg "ip access-list extended WAN-IN" "15 permit udp any any eq 9" >/dev/null
check "a change of the ruleset keeps the set" [ -n "$h" -a "$(handle)" = "$h" ]
refuse "and the client stays blocked" from 198.51.100.7
cli -c "address-list refresh DROP" >/dev/null
wait_for 10 "an unchanged list costs a 304" grep -q "drop 304" /tmp/req.log
sed -i 's,^198.51.100.0/25,198.51.100.0/24,' $L/drop
nsx wan ping -i 0.2 -c 40 -W1 -I 203.0.113.1 192.168.10.5 >/tmp/ping.out & p=$!
cli -c "address-list refresh DROP" >/dev/null
wait_for 10 "the changed list blocks one more client" sh -c '! ip netns exec wan ping -c1 -W1 -I 198.51.100.200 192.168.10.5'
check "the set was changed in place" [ "$(handle)" = "$h" ]
wait $p
check "no other packet was lost" grep -q " 0% packet loss" /tmp/ping.out

section "running connections"
ip netns exec wan socat -u SYSTEM:'while sleep 0.3; do echo x; done' TCP:192.168.10.5:8080,bind=192.0.2.50 2>/tmp/conn.err & c=$!
sleep 1
check "a connection from 192.0.2.50 is open" sh -c 'ip netns exec srv ss -Htn state established | grep -q 192.0.2.50'
rx() { nsx srv ss -Htni state established "dst 192.0.2.50" | grep -o 'bytes_received:[0-9]*'; }
echo "192.0.2.50" >>$L/drop
cli -c "address-list refresh DROP" >/dev/null
wait_for 10 "its address joins the list" sh -c 'bgprouter cli -c "show address-list lookup 192.0.2.50" | grep -q DROP'
a=$(rx); sleep 2; b=$(rx)
check "the open connection is stopped" [ -n "$a" -a "$a" = "$b" ]
kill $c 2>/dev/null
sed -i '$d' $L/drop
cli -c "address-list refresh DROP" >/dev/null
wait_for 10 "and it leaves the list again" sh -c 'bgprouter cli -c "show address-list lookup 192.0.2.50" | grep -q "in no\|GEO" && ! bgprouter cli -c "show address-list lookup 192.0.2.50" | grep -q DROP'

section "what may not replace the list"
bad() { # NAME PATTERN: refresh, wait for the error, the client must stay blocked
  cli -c "address-list refresh DROP" >/dev/null
  wait_for 15 "$1: refused" has DROP "Last error: .*$2"
  check "$1: the list is stale, its last version in use" state DROP stale
  refuse "$1: the client is still blocked" from 198.51.100.7
}
good() { rm -f $L/drop.mode; cp $L/drop.good $L/drop; cli -c "address-list refresh DROP" >/dev/null; wait_for 15 "the good list again" state DROP ok; }
cp $L/drop $L/drop.good
echo 500 >$L/drop.mode; bad "a server error" "HTTP 503"
echo cut >$L/drop.mode; bad "a cut transfer" "reading the list"
echo page >$L/drop.mode; bad "an error page" "are no entries"
good
head -5 $L/drop.good >$L/drop; bad "a much smaller list" "only 4 entries instead of 40"
: >$L/drop; bad "an empty list" "empty"
echo "198.18.1.0/24" >$L/drop
cli -c "address-list refresh DROP force" >/dev/null
wait_for 15 "force takes the small list" has DROP "List in use: 1 entries"
wait_for 5 "the client is free" from 198.51.100.7
good
wait_for 5 "and blocked again" sh -c "! ip netns exec wan ping -c1 -W1 -I 198.51.100.7 192.168.10.5"
{ cat $L/drop.good; echo 0.0.0.0/0; echo 192.168.0.0/16; } >$L/drop
cli -c "address-list refresh DROP" >/dev/null
wait_for 15 "0.0.0.0/0 in the list is ignored with a warning" has DROP "Warning: .*0.0.0.0/0"
check "other clients still pass" from 203.0.113.1
check "exclude private left 192.168.0.0/16 out" sh -c 'bgprouter cli -c "show address-list lookup 192.168.10.5" | grep -q "in no address list"'
good

section "a restart without the server"
kill $lpid; wait $lpid 2>/dev/null
kill $rpid; wait $rpid 2>/dev/null
nft flush ruleset
router
refuse "the client is blocked as soon as the router runs" from 198.51.100.7
check "other clients pass" from 203.0.113.1
check "the list came from the saved copy" has DROP "from the saved copy"
check "the copy is only for root" sh -c '[ "$(stat -c %a /var/lib/bgprouter/lists/address-DROP.list)" = 600 ]'
listd; sleep 1

section "HTTPS and authentication"
cfg "address-list KEYED" "url https://192.168.99.2/keyed" "format json prefixes.ipv4Prefix prefixes.ipv6Prefix" "authentication header X-Api-Key lab-secret" "vrf mgmt" >/dev/null
wait_for 15 "an unknown CA is refused" has KEYED "Last error: .*certificate"
cli -c "crypto pki import LISTS ca url /tmp/ca.pem" >/tmp/import.out 2>&1
cfg "address-list KEYED" "trustpoint LISTS" >/dev/null
wait_for 15 "with the trustpoint and the key the list arrives" state KEYED ok
check "IPv6 prefixes too" sh -c 'bgprouter cli -c "show address-list lookup 2001:db8::1" | grep -q KEYED'
cfg "address-list KEYED" "authentication header X-Api-Key other" >/dev/null
echo "key changed" >$L/keyed.mode
cli -c "address-list refresh KEYED" >/dev/null
wait_for 15 "a wrong key is named" has KEYED "Last error: HTTP 403"
refuse "the key is not in the log" grep -q "lab-secret" /tmp/router.log
refuse "nor in the redacted configuration" sh -c 'bgprouter cli -c "show running-config" | grep -q "X-Api-Key other"'

section "a large list"
awk 'BEGIN{for(i=0;i<300000;i++){x=16777216+i*512; printf "%d.%d.%d.%d/24\n", x/16777216, int(x/65536)%256, int(x/256)%256, x%256}; print "198.51.100.0/25"}' >$L/drop
nsx wan ping -i 0.2 -c 150 -W1 -I 203.0.113.1 192.168.10.5 >/tmp/ping.out & p=$!
t0=$SECONDS
cli -c "address-list refresh DROP" >/dev/null
wait_for 90 "300001 entries are in use" has DROP "List in use: 300001 entries"
wait_for 60 "and in the kernel" sh -c '! ip netns exec wan ping -c1 -W1 -I 198.51.100.7 192.168.10.5 && nft get element inet bgprouter og4_BLOCKED "{ 1.0.0.1 }"'
echo "    fetched, read and loaded after $((SECONDS-t0)) s; router memory $(awk '/VmRSS/{print int($2/1024)}' /proc/$rpid/status) MB"
t0=${EPOCHREALTIME/./}
cfg "ip access-list extended WAN-IN" "16 permit udp any any eq 10" >/dev/null
echo "    a change of the ruleset beside it: $(((${EPOCHREALTIME/./}-t0)/1000)) ms"
check "the ruleset change is loaded" sh -c 'nft -t list table inet bgprouter | grep -q "udp dport 10"'
check "show firewall answers in 5 s" timeout 5 bgprouter cli -c "show firewall"
wait $p
check "no packet of another client was lost" grep -q " 0% packet loss" /tmp/ping.out

section "removal"
check "a list in use cannot be removed" sh -c 'bgprouter cli -c "configure terminal" -c "no address-list DROP" -c end 2>&1 | grep -q "address-list DROP is not configured"'
cfg "object-group network BLOCKED" "no address-list DROP" "exit" "no address-list DROP" >/dev/null
check "without the list the client passes" from 198.51.100.7
check "the configured member is still in the set" nft get element inet bgprouter og4_BLOCKED "{ 192.0.2.99 }"
refuse "the list's members are gone" nft get element inet bgprouter og4_BLOCKED "{ 1.0.0.1 }"
refuse "no error in the log" grep -E "level=ERROR|panic" /tmp/router.log
summary

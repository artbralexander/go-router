#!/bin/bash
# Runs inside the qa-dnsblock container (lab/dnsblock/verify.sh). Topology:
#
#   isp    203.0.113.0/24   upstream DNS 203.0.113.1, list server 203.0.113.80
#   lan1   192.168.10.0/24  clients: 192.168.10.10 (adults), 192.168.10.200 (children)
#   red    192.168.20.0/24  VRF red: client 192.168.20.10, its upstream 192.168.20.53
#
# The router resolves its own names, and so the list server's, with the forwarder itself.
. /sc/lib.sh
ip link set lo up
veth wan0 isp
veth lan1 lan1
veth red0 red
nsx isp ip addr add 203.0.113.1/24 dev eth0
nsx isp ip addr add 203.0.113.80/24 dev eth0
nsx lan1 ip addr add 192.168.10.10/24 dev eth0
nsx lan1 ip addr add 192.168.10.200/24 dev eth0
nsx red ip addr add 192.168.20.10/24 dev eth0
nsx red ip addr add 192.168.20.53/24 dev eth0
echo "nameserver 127.0.0.1" >/etc/resolv.conf

up() { # NAMESPACE ADDRESS LOG
  nsx "$1" dnsmasq --conf-file=/dev/null --keep-in-foreground --log-facility="$3" --pid-file= --listen-address="$2" --bind-interfaces \
    --no-resolv --no-hosts --log-queries --local-ttl=300 --address=/example.net/198.51.100.10 --address=/example.net/2001:db8:ffff::10 \
    --cname=shop.example.net,x.tracker.example.net --host-record=x.tracker.example.net,198.51.100.10 \
    --host-record=lists.example.net,203.0.113.80 &
}
up isp 203.0.113.1 /tmp/isp.log
up red 192.168.20.53 /tmp/red.log

L=/tmp/lists; mkdir -p $L
{ echo "# ads"; for i in $(seq 1 60); do echo "0.0.0.0 h$i.ads.example.net"; done; echo "0.0.0.0 tracker.example.net x.tracker.example.net"; echo "0.0.0.0 nas.home"; echo "0.0.0.0 lists.example.net"; } >$L/ads
{ echo "[Adblock Plus 2.0]"; echo "! games"; echo "||games.example.net^"; echo "@@||chess.games.example.net^"; echo "example.net##.banner"; echo "||video.example.net/x"; } >$L/games
listd() { ip netns exec isp /al/listd $L /tmp/req.log 203.0.113.80:80 203.0.113.80:443 /tmp/ca.pem 2>>/tmp/listd.log & lpid=$!; }

cat >/tmp/router.conf <<'EOF'
hostname qa-dnsblock
router-id 192.168.10.1
vrf definition red
!
interface wan0
 ip address 203.0.113.2 255.255.255.0
!
interface lan1
 ip address 192.168.10.1 255.255.255.0
!
interface red0
 vrf forwarding red
 ip address 192.168.20.1 255.255.255.0
!
ip access-list standard CHILDREN
 permit 192.168.10.128 0.0.0.127
!
ip dns server
ip dns listen 127.0.0.1
ip dns listen interface lan1
ip dns listen interface red0
ip name-server 203.0.113.1
ip name-server vrf red 192.168.20.53
ip domain name home
ip host nas 192.168.10.5
!
ip dns blocklist ADS
 url http://lists.example.net/ads
ip dns blocklist GAMES
 url http://lists.example.net/games
ip dns blocklist GOOD
 domain h7.ads.example.net
!
ip dns filter CHILDREN
 order 10
 restrict source access-group CHILDREN
 block ADS
 block GAMES
 answer null
!
ip dns filter REST
 restrict source vrf default
 block ADS
 allow GOOD
!
EOF
router() { bgprouter -config /tmp/router.conf >>/tmp/router.log 2>&1 & rpid=$!; wait_router || { echo "router did not start"; cat /tmp/router.log; exit 1; }; }
router
dump() {
  echo "---- router log"; tail -40 /tmp/router.log
  echo "---- lists"; cli -c "show ip dns blocklist" -c "show ip dns blocklist ADS" -c "show ip dns filter" -c "show dns"
  echo "---- requests"; tail -20 /tmp/req.log
  echo "---- upstream"; tail -20 /tmp/isp.log
}
trap '[ "$fail" = 0 ] || dump' EXIT
q() { nsx lan1 dig +time=2 +tries=1 -b "$1" @192.168.10.1 "$2" "${@:3}"; }
short() { [ "$(q "$1" "$2" "$3" +short | sort | tr '\n' ' ')" = "$4" ]; } # CLIENT NAME TYPE ANSWERS
nx() { q "$1" "$2" "${3:-A}" | grep -q "status: NXDOMAIN"; }
ok() { short "$1" "$2" A "198.51.100.10 "; }
rq() { nsx red dig +time=2 +tries=1 @192.168.20.1 "$@"; }
state() { cli -c "show ip dns blocklist" | grep -qE "^$1 +$2"; }
has() { cli -c "show ip dns blocklist $1" | grep -qE "$2"; }
look() { cli -c "show ip dns blocklist lookup $1" | grep -qF "$2"; }
adult=192.168.10.10; child=192.168.10.200

section "the list server is down: DNS works and nothing is blocked"
wait_for 20 "the forwarder answers" ok $adult www.example.net
check "a name of the list that never arrived is answered" ok $adult h1.ads.example.net
check "the list is never loaded" state ADS "never loaded"

section "the lists arrive, by a name the forwarder itself resolved"
listd
wait_for 40 "ADS is loaded without help" state ADS ok
cli -c "dns blocklist refresh GAMES" >/dev/null
wait_for 20 "GAMES is loaded" state GAMES ok
check "the formats were found out" sh -c 'bgprouter cli -c "show ip dns blocklist" | grep -qE "^ADS +ok +hosts" && bgprouter cli -c "show ip dns blocklist" | grep -qE "^GAMES +ok +adblock"'
check "a rule that is no name is counted, not guessed at" has GAMES "no entries: 2, first \"example.net##.banner\""

section "answers"
check "a listed name does not exist" nx $adult h1.ads.example.net
check "in any case of letters, for any type" nx $adult H2.Ads.example.NET HTTPS
check "the reason is in the answer (extended error 15)" sh -c 'ip netns exec lan1 dig @192.168.10.1 h1.ads.example.net | grep -qE "EDE: 15 \(Blocked\).*ADS"'
check "the answer says how long to keep it" sh -c 'ip netns exec lan1 dig @192.168.10.1 h1.ads.example.net | grep -qE "^h1.ads.example.net.[[:space:]]+60[[:space:]]+IN[[:space:]]+SOA"'
check "over TCP too" sh -c 'ip netns exec lan1 dig +tcp @192.168.10.1 h1.ads.example.net | grep -q NXDOMAIN'
check "a name below an entry of a hosts file is not listed" ok $adult www.h1.ads.example.net
check "a name on the allow list is answered" ok $adult h7.ads.example.net
check "an alias of a blocked name is blocked" nx $adult shop.example.net
check "and again from the cache" nx $adult shop.example.net
check "a local name in a public list is still answered" short $adult nas.home A "192.168.10.5 "
check "other names are answered" ok $adult www.example.net
q $adult h3.ads.example.net >/dev/null
refuse "a blocked name is not asked upstream" grep -q "query.*h3.ads.example.net" /tmp/isp.log

section "who asks decides"
check "a child gets 0.0.0.0" short $child h1.ads.example.net A "0.0.0.0 "
check "and ::" short $child h1.ads.example.net AAAA ":: "
check "and no other records" sh -c "ip netns exec lan1 dig -b $child @192.168.10.1 h1.ads.example.net TXT | grep -q 'status: NOERROR.*' && [ -z \"\$(ip netns exec lan1 dig +short -b $child @192.168.10.1 h1.ads.example.net TXT)\" ]"
check "games are blocked for children, with the names below" short $child a.games.example.net A "0.0.0.0 "
check "but not the exception of the list" ok $child chess.games.example.net
check "and not for adults" ok $adult games.example.net
check "the allow list is only the adults'" short $child h7.ads.example.net A "0.0.0.0 "
check "VRF red has no filter" sh -c '[ "$(ip netns exec red dig +short @192.168.20.1 h1.ads.example.net)" = 198.51.100.10 ]'
check "the router's own lookups are not filtered" sh -c '[ "$(dig +short @127.0.0.1 h1.ads.example.net)" = 198.51.100.10 ]'
cfg "ip dns filter REST" "router-lookups" >/dev/null
check "with router-lookups they are" sh -c 'dig @127.0.0.1 h1.ads.example.net | grep -q NXDOMAIN'
check "except for the server of the lists" sh -c '[ "$(dig +short @127.0.0.1 lists.example.net)" = 203.0.113.80 ]'
cfg "ip dns filter RED" "restrict source vrf red" "block ADS" "answer address 192.168.20.1" "ttl 120" >/dev/null
check "a filter for VRF red, with an address of our own" sh -c 'ip netns exec red dig @192.168.20.1 h1.ads.example.net | grep -qE "[[:space:]]120[[:space:]]+IN[[:space:]]+A[[:space:]]+192.168.20.1$"'

section "show, lookup, pause"
check "lookup names the list and the entry" look h1.ads.example.net "h1.ads.example.net is in list ADS (entry h1.ads.example.net)"
check "lookup says what each filter does" look h7.ads.example.net "Filter REST: allowed by list GOOD (entry h7.ads.example.net), otherwise blocked by list ADS"
check "lookup of a local name" look nas.home "local name"
check "top names" sh -c 'bgprouter cli -c "show ip dns blocklist top" | grep -q "h1.ads.example.net"'
check "counters" sh -c 'bgprouter cli -c "show ip dns filter CHILDREN" | grep -qE "blocked: [1-9]"'
cli -c "dns blocklist pause 1 filter REST" >/dev/null
check "a pause lets the name through at once" ok $adult h1.ads.example.net
check "for that filter only" short $child h1.ads.example.net A "0.0.0.0 "
check "show says so" sh -c 'bgprouter cli -c "show ip dns blocklist" | grep -q "Filter REST is paused"'
t0=$SECONDS
wait_for 70 "the pause ends by itself" nx $adult h1.ads.example.net
check "after about a minute" [ $((SECONDS-t0)) -ge 45 ]
cli -c "dns blocklist pause 60" >/dev/null
check "a pause of every filter" ok $child h1.ads.example.net
cli -c "dns blocklist resume" >/dev/null
check "resume ends it" short $child h1.ads.example.net A "0.0.0.0 "

section "what may not replace the list"
bad() {
  cli -c "dns blocklist refresh ADS" >/dev/null
  wait_for 15 "$1: refused" has ADS "Last error: .*$2"
  check "$1: the last good list is in use" nx $adult h1.ads.example.net
  check "$1: DNS works" ok $adult www.example.net
}
cp $L/ads $L/ads.good
echo 500 >$L/ads.mode; bad "a server error" "HTTP 503"
echo cut >$L/ads.mode; bad "a cut transfer" "reading the list"
echo page >$L/ads.mode; bad "an error page" "are no entries"
rm $L/ads.mode
head -5 $L/ads.good >$L/ads; bad "a much smaller list" "only 4 entries instead of"
{ cat $L/ads.good; echo "0.0.0.0 new.example.net"; } >$L/ads
cli -c "dns blocklist refresh ADS" >/dev/null
wait_for 15 "a good list again, with a new name" nx $adult new.example.net

section "a restart without the list server"
kill $lpid; wait $lpid 2>/dev/null
kill $rpid; wait $rpid 2>/dev/null
nft flush ruleset
router
wait_for 10 "the first answers come from the saved copy" nx $adult h1.ads.example.net
check "show says where the list is from" has ADS "from the saved copy"
check "other names are answered" ok $adult www.example.net
listd

section "a million names"
awk 'BEGIN{for(i=0;i<1000000;i++) printf "0.0.0.0 t%d-%d.track%d.example.org\n", i, (i*7919)%100003, i%5000}' >$L/big
echo "    $(du -m $L/big | cut -f1) MB; router memory before: $(awk '/VmRSS/{print int($2/1024)}' /proc/$rpid/status) MB"
for i in $(seq 1 400); do echo "s$((i%200)).example.net A"; done >/tmp/names
cfg "ip dns blocklist BIG" "url http://lists.example.net/big" "max-size 128" "exit" "ip dns filter REST" "block BIG" >/dev/null
t0=$SECONDS
( while [ ! -f /tmp/stop ]; do nsx lan1 dig +time=1 +tries=1 +short @192.168.10.1 www.example.net || echo LOST; sleep 0.05; done >/tmp/during ) &
wait_for 120 "the list is in use" has BIG "List in use: 1000000 entries"
echo "    fetched and read after $((SECONDS-t0)) s; router memory $(awk '/VmRSS/{print int($2/1024)}' /proc/$rpid/status) MB, peak $(awk '/VmHWM/{print int($2/1024)}' /proc/$rpid/status) MB"
check "names are blocked" nx $adult t999999-$(( (999999*7919)%100003 )).track4999.example.org
wait_for 30 "the copy is on disk" grep -q "blocklist updated.*name=BIG" /tmp/router.log
touch /tmp/stop; sleep 1.5
refuse "no query was lost meanwhile" grep -q "LOST\|timed out" /tmp/during
nsx lan1 dig -f /tmp/names @192.168.10.1 +short >/dev/null # into the cache
t0=${EPOCHREALTIME/./}; nsx lan1 dig -f /tmp/names @192.168.10.1 +short >/tmp/big.out; t1=${EPOCHREALTIME/./}
echo "    400 cached queries with the filter: $(((t1-t0)/1000)) ms"
cfg "no ip dns filter REST" >/dev/null
t0=${EPOCHREALTIME/./}; nsx lan1 dig -f /tmp/names @192.168.10.1 +short >/tmp/big.out; t1=${EPOCHREALTIME/./}
echo "    and without: $(((t1-t0)/1000)) ms"

section "removal"
check "without the filter the name is answered at once" ok $adult h1.ads.example.net
check "a list in use cannot be removed" sh -c 'bgprouter cli -c "configure terminal" -c "no ip dns blocklist ADS" -c end 2>&1 | grep -q "blocklist ADS is not configured"'
cfg "no ip dns filter CHILDREN" "no ip dns filter RED" "no ip dns blocklist ADS" "no ip dns blocklist GAMES" "no ip dns blocklist GOOD" "no ip dns blocklist BIG" >/dev/null
check "nothing is left in the configuration" sh -c '! bgprouter cli -c "show running-config" | grep -q "blocklist\|dns filter"'
check "DNS works" ok $child h1.ads.example.net
refuse "no error in the log" grep -E "level=ERROR|panic" /tmp/router.log
summary

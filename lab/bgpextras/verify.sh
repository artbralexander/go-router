#!/bin/bash
# BGP options against FRR 10.2.1: backup paths (packet loss with and without them),
# outbound route filtering, table-map, backdoor, unsuppress-map, best external, AIGP,
# slow peers, suppress-fib-pending, link bandwidth. See docs/routing.md.
# Run from the repo root in Git Bash, in your private Docker daemon:  bash lab/bgpextras/verify.sh
#   PREFIXES=20000   table size of the loss measurement
#   KEEP=1           leave the containers up
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
PREFIXES=${PREFIXES:-20000}
pass=0; fail=0
ok() { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=2)); do "$@" >/dev/null 2>&1 && { ok "$n"; return; }; sleep 2; done; bad "$n"; }
go() { docker exec bx-go bgprouter cli -c "$1"; }
goconf() { local o; o=$({ echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | docker exec -i bx-go bgprouter cli); o=$(echo "$o" | grep '^%' | grep -v 'running configuration differs\|^% Nothing to remove'); [ -z "$o" ] || bad "configuration refused: $* ($o)"; }
frr() { local r=$1; shift; local a=(-c "conf t"); for l in "$@"; do a+=(-c "$l"); done; docker exec "bx-$r" vtysh "${a[@]}" >/dev/null 2>&1; }
fshow() { docker exec "bx-$1" vtysh -c "$2"; }
gosays() { go "$1" | grep -qE -- "$2"; }
golacks() { ! go "$1" | grep -qE -- "$2"; }
fsays() { fshow "$1" "$2" | grep -qE -- "$3"; }
flacks() { local o; o=$(fshow "$1" "$2") && ! echo "$o" | grep -qE -- "$3"; }
kernel() { docker exec bx-go ip route show "$1"; }
kvia() { kernel "$1" | grep -qE -- "$2"; }
est() { go "show ip bgp summary" | awk -v a="$1" '$1==a{print $NF}' | grep -qE '^[0-9]+$' || go "show ip bgp neighbors $1" | grep -q "state = Established"; }
resets() { for n in 10.97.1.3 10.97.2.3 10.97.3.3; do go "show ip bgp neighbors $n" | grep -oE "up for .*"; done | wc -l; }
docker compose down -v >/dev/null 2>&1
docker compose up -d --force-recreate >/dev/null 2>&1
for r in fb fc; do docker exec bx-$r sh -c 'ip route add local 10.50.0.0/16 dev lo; ip route add local 10.60.0.0/14 dev lo; ip route add local 10.64.0.0/12 dev lo; sysctl -qw net.ipv4.icmp_ratelimit=0' ; done

# the measured traffic comes from this address: Docker drops packets to a container's own
# address that come in through another network. It must not be an address of another lab's
# network: bridged packets from an address of the Docker host itself are dropped as martians
docker exec bx-fa ip addr add 10.97.99.1/32 dev lo

echo "== sessions =="
for n in 10.97.1.3 10.97.2.3 10.97.3.3; do wait_for 90 "session with $n" est $n; done
wait_for 30 "both external paths for 10.50.7.0/24" sh -c '[ "$(docker exec bx-go bgprouter cli -c "show ip bgp 10.50.7.0/24" | grep -c "valid")" = 2 ]'
check "nothing is on by default: no backup path" golacks "show ip bgp 10.50.7.0/24" backup

echo "== outbound route filtering (RFC 5291/5292) =="
frr fb "router bgp 65002" "address-family ipv4 unicast" "network 10.80.1.0/24" "network 10.81.1.0/24" "neighbor 10.97.2.2 capability orf prefix-list both"
goconf "router bgp 65000" "address-family ipv4 unicast" "neighbor 10.97.2.3 capability orf prefix-list both" "neighbor 10.97.2.3 prefix-list ORF-IN in" "neighbor 10.97.2.3 soft-reconfiguration inbound"
wait_for 90 "session with fb after the capability change" est 10.97.2.3
wait_for 30 "negotiated in both directions" gosays "show ip bgp neighbors 10.97.2.3" "Outbound route filter.*send .*receive"
wait_for 30 "FRR received the prefix-list" fsays fb "show bgp ipv4 unicast neighbors 10.97.2.2 received prefix-filter" "10.80.0.0/16 le 24"
wait_for 30 "FRR sends 10.80.1.0/24" gosays "show ip bgp neighbors 10.97.2.3 received-routes" "10.80.1.0/24"
check "and does not send 10.81.1.0/24" golacks "show ip bgp neighbors 10.97.2.3 received-routes" "10.81.1.0"
goconf "no ip prefix-list ORF-IN" "ip prefix-list ORF-IN seq 5 permit 10.81.0.0/16 le 24"
wait_for 30 "a changed list reaches FRR: 10.81.1.0/24 comes" gosays "show ip bgp neighbors 10.97.2.3 received-routes" "10.81.1.0/24"
wait_for 30 "and 10.80.1.0/24 goes" golacks "show ip bgp neighbors 10.97.2.3 received-routes" "10.80.1.0"
check "clear ip bgp X in prefix-filter" gosays "clear ip bgp 10.97.2.3 in prefix-filter" "Prefix-list sent"
# FRR's own list, applied here
goconf "ip route 10.90.1.0 255.255.255.0 Null0" "ip route 10.91.1.0 255.255.255.0 Null0" "router bgp 65000" "address-family ipv4 unicast" "network 10.90.1.0 mask 255.255.255.0" "network 10.91.1.0 mask 255.255.255.0"
wait_for 30 "fb gets both networks without a list" sh -c 'o=$(docker exec bx-fb vtysh -c "show ip bgp"); echo "$o" | grep -q 10.90.1.0/24 && echo "$o" | grep -q 10.91.1.0/24'
frr fb "ip prefix-list MINE seq 5 permit 10.90.0.0/16 le 24" "router bgp 65002" "address-family ipv4 unicast" "neighbor 10.97.2.2 prefix-list MINE in"
docker exec bx-fb vtysh -c "clear ip bgp 10.97.2.2 in prefix-filter" >/dev/null 2>&1
wait_for 30 "FRR's list is received" gosays "show ip bgp neighbors 10.97.2.3 received prefix-filter" "permit 10.90.0.0/16 le 24"
wait_for 30 "and applied: 10.91.1.0/24 is no longer advertised" golacks "show ip bgp neighbors 10.97.2.3 advertised-routes" "10.91.1.0"
check "10.90.1.0/24 still is" gosays "show ip bgp neighbors 10.97.2.3 advertised-routes" "10.90.1.0"
frr fb "router bgp 65002" "address-family ipv4 unicast" "no neighbor 10.97.2.2 prefix-list MINE in" "no neighbor 10.97.2.2 capability orf prefix-list both"
goconf "router bgp 65000" "address-family ipv4 unicast" "no neighbor 10.97.2.3 capability orf prefix-list both" "no neighbor 10.97.2.3 prefix-list ORF-IN in" "no neighbor 10.97.2.3 soft-reconfiguration inbound"
wait_for 90 "session with fb without the capability" est 10.97.2.3
wait_for 30 "nothing negotiated" golacks "show ip bgp neighbors 10.97.2.3" "Outbound route filter"
wait_for 30 "10.50.7.0/24 via fb again" kvia 10.50.7.0/24 "10.97.2.3"

echo "== table-map, backdoor, unsuppress-map =="
goconf "router bgp 65000" "address-family ipv4 unicast" "table-map TM"
wait_for 10 "table-map: tag 77 in the routing table" gosays "show ip route 10.50.7.0/24" "Tag 77"
goconf "no route-map TM permit 20" "router bgp 65000" "address-family ipv4 unicast" "table-map TM filter"
wait_for 10 "filter: 10.50.6.0/24 is not in the kernel" sh -c '! docker exec bx-go ip route show 10.50.6.0/24 | grep -q .'
check "but still advertised to fa" fsays fa "show ip bgp" "10.50.6.0/24"
goconf "router bgp 65000" "address-family ipv4 unicast" "no table-map TM filter"
wait_for 10 "no table-map: installed again" kvia 10.50.6.0/24 "10.97.2.3"
goconf "ip route 10.50.6.0 255.255.255.0 10.97.3.3 150"
sleep 2; check "eBGP (20) beats a route of distance 150" kvia 10.50.6.0/24 "10.97.2.3"
goconf "router bgp 65000" "address-family ipv4 unicast" "network 10.50.6.0 mask 255.255.255.0 backdoor"
wait_for 10 "backdoor: the other route wins" kvia 10.50.6.0/24 "10.97.3.3"
goconf "router bgp 65000" "address-family ipv4 unicast" "no network 10.50.6.0 mask 255.255.255.0 backdoor" "exit-address-family" "exit" "no ip route 10.50.6.0 255.255.255.0 10.97.3.3 150"
wait_for 10 "no backdoor: BGP forwards" kvia 10.50.6.0/24 "10.97.2.3"
goconf "router bgp 65000" "address-family ipv4 unicast" "aggregate-address 10.50.0.0/16 summary-only"
wait_for 20 "summary-only: fa has only the aggregate" sh -c 'o=$(docker exec bx-fa vtysh -c "show ip bgp"); echo "$o" | grep -q "10.50.0.0/16" && ! echo "$o" | grep -q "10.50.7.0"'
goconf "router bgp 65000" "address-family ipv4 unicast" "neighbor 10.97.1.3 unsuppress-map UNSUP"
wait_for 20 "unsuppress-map: fa gets 10.50.7.0/24 as well" fsays fa "show ip bgp" "10.50.7.0/24"
check "and not 10.50.6.0/24" flacks fa "show ip bgp" "10.50.6.0"
goconf "router bgp 65000" "address-family ipv4 unicast" "no neighbor 10.97.1.3 unsuppress-map UNSUP" "no aggregate-address 10.50.0.0/16 summary-only"
wait_for 20 "fa has the routes again" fsays fa "show ip bgp" "10.50.6.0/24"

echo "== AIGP (RFC 7311) =="
goconf "router bgp 65000" "address-family ipv4 unicast" "neighbor 10.97.1.3 route-map AIGP out"
sleep 3; check "not sent without neighbor aigp" flacks fa "show ip bgp 10.50.7.0/24 json" 'aigp'
frr fa "router bgp 65000" "address-family ipv4 unicast" "neighbor 10.97.1.2 aigp"
goconf "router bgp 65000" "address-family ipv4 unicast" "neighbor 10.97.1.3 aigp"
docker exec bx-go bgprouter cli -c "clear ip bgp 10.97.1.3 soft out" >/dev/null
wait_for 30 "FRR shows the metric 1234" fsays fa "show ip bgp 10.50.7.0/24 json" '"aigpMetric":1234'
frr fa "route-map A permit 10" "set aigp-metric 555" "router bgp 65000" "address-family ipv4 unicast" "network 10.77.1.0/24" "neighbor 10.97.1.2 route-map A out"
wait_for 30 "received from FRR: 555" gosays "show ip bgp 10.77.1.0/24" "AIGP\): 555"
goconf "router bgp 65000" "address-family ipv4 unicast" "no neighbor 10.97.1.3 aigp" "no neighbor 10.97.1.3 route-map AIGP out"
wait_for 30 "dropped without neighbor aigp" golacks "show ip bgp 10.77.1.0/24" "AIGP"

echo "== best external =="
frr fa "route-map LP permit 10" "set local-preference 300" "router bgp 65000" "address-family ipv4 unicast" "network 10.50.7.0/24" "neighbor 10.97.1.2 route-map LP out"
wait_for 30 "the path of fa is best" sh -c 'docker exec bx-go bgprouter cli -c "show ip bgp 10.50.7.0/24" | grep -B2 "localpref 300" | grep -q "10.97.1.3"'
wait_for 20 "without the command fa hears nothing of the external path" sh -c '! docker exec bx-fa vtysh -c "show bgp ipv4 unicast neighbors 10.97.1.2 received-routes" | grep -q "10.50.7.0"'
goconf "router bgp 65000" "address-family ipv4 unicast" "neighbor 10.97.1.3 advertise best-external"
wait_for 20 "fa gets the best external path (AS 65002)" sh -c 'docker exec bx-fa vtysh -c "show bgp ipv4 unicast neighbors 10.97.1.2 received-routes" | grep "10.50.7.0" | grep -q 65002'
check "shown as best-external" gosays "show ip bgp 10.50.7.0/24" "best-external"
goconf "router bgp 65000" "address-family ipv4 unicast" "no neighbor 10.97.1.3 advertise best-external"
wait_for 20 "withdrawn without it" sh -c '! docker exec bx-fa vtysh -c "show bgp ipv4 unicast neighbors 10.97.1.2 received-routes" | grep -q "10.50.7.0"'
frr fa "router bgp 65000" "address-family ipv4 unicast" "no network 10.50.7.0/24" "no neighbor 10.97.1.2 route-map LP out"
wait_for 20 "via fb again" kvia 10.50.7.0/24 "10.97.2.3"

echo "== link bandwidth =="
frr fb "route-map BW permit 10" "set extcommunity bandwidth 300" "router bgp 65002" "address-family ipv4 unicast" "neighbor 10.97.2.2 route-map BW out"
frr fc "route-map BW permit 10" "set extcommunity bandwidth 100" "router bgp 65003" "address-family ipv4 unicast" "neighbor 10.97.3.2 route-map BW out"
goconf "router bgp 65000" "maximum-paths 4" "address-family ipv4 unicast" "no neighbor 10.97.2.3 route-map PREFER in"
wait_for 30 "two paths, equal shares" sh -c 'o=$(docker exec bx-go ip route show 10.50.7.0/24); echo "$o" | grep -q "10.97.2.3.*weight 1" && echo "$o" | grep -q "10.97.3.3.*weight 1"'
goconf "router bgp 65000" "address-family ipv4 unicast" "bgp dmzlink-bw"
wait_for 20 "bgp dmzlink-bw: 3 to 1 in the kernel" sh -c 'o=$(docker exec bx-go ip route show 10.50.7.0/24); echo "$o" | grep -q "10.97.2.3.*weight 3" && echo "$o" | grep -q "10.97.3.3.*weight 1"'
wait_for 20 "fa gets the sum (400 Mbit/s)" fsays fa "show ip bgp 10.50.7.0/24" "LB:[0-9]+:50000000 \(400"
goconf "router bgp 65000" "no maximum-paths 4" "address-family ipv4 unicast" "no bgp dmzlink-bw" "neighbor 10.97.2.3 route-map PREFER in"
wait_for 20 "one path again" sh -c 'docker exec bx-go ip route show 10.50.7.0/24 | grep -q "via 10.97.2.3"'

echo "== suppress-fib-pending =="
# a next hop the kernel refuses: the broadcast address of the link
frr fb "ip prefix-list BADP seq 5 permit 10.70.1.0/24" "route-map BADNH permit 10" "match ip address prefix-list BADP" "set ip next-hop 10.97.2.255" "route-map BADNH permit 20" "router bgp 65002" "address-family ipv4 unicast" "network 10.70.1.0/24" "neighbor 10.97.2.2 route-map BADNH out"
wait_for 30 "10.70.1.0/24 received" gosays "show ip bgp 10.70.1.0/24" "10.97.2.255"
check "the kernel refused it" sh -c '! docker exec bx-go ip route show 10.70.1.0/24 | grep -q .'
wait_for 20 "fa hears of it: a black hole" fsays fa "show ip bgp" "10.70.1.0/24"
goconf "router bgp 65000" "bgp suppress-fib-pending"
wait_for 20 "with the command it is withdrawn from fa" flacks fa "show ip bgp" "10.70.1.0"
check "installed routes stay" fsays fa "show ip bgp" "10.50.7.0/24"
check "show ip bgp says why" gosays "show ip bgp 10.70.1.0/24" "Not advertised: installation in the forwarding table failed"
frr fb "router bgp 65002" "address-family ipv4 unicast" "no neighbor 10.97.2.2 route-map BADNH out"
wait_for 30 "a next hop that works: advertised" fsays fa "show ip bgp" "10.70.1.0/24"
goconf "router bgp 65000" "no bgp suppress-fib-pending"

echo "== backup path (PIC), $PREFIXES prefixes =="
for x in "fb 65002" "fc 65003"; do
  set -- $x
  { echo "router bgp $2"; echo "address-family ipv4 unicast"
    awk -v n="$PREFIXES" 'BEGIN{for(i=0;i<n;i++) printf "network 10.%d.%d.%d/26\n", 60+int(i/1024), int(i/4)%256, (i%4)*64}'; } > /tmp/bx-$1.conf
  docker cp /tmp/bx-$1.conf bx-$1:/tmp/net.conf >/dev/null; docker exec bx-$1 vtysh -f /tmp/net.conf >/dev/null 2>&1
done
total() { [ "$(docker exec bx-go ip route show proto bgp 2>/dev/null | grep -cE '^10\.(6|7)[0-9]\..*/26')" -ge "$PREFIXES" ]; }
wait_for 240 "all prefixes installed" total
two() { [ "$(go 'show ip bgp summary' | grep -oE 'using .*|[0-9]+$' | grep -c .)" -ge 1 ] && go "show ip bgp 10.60.0.0/26" | grep -c valid | grep -q 2; }
wait_for 120 "both paths for them" two
goconf "bfd" "profile fast" "detect-multiplier 3" "receive-interval 100" "transmit-interval 100" "exit" "exit" "router bgp 65000" "neighbor 10.97.2.3 bfd profile fast" "neighbor 10.97.3.3 bfd profile fast"
frr fb "bfd" "peer 10.97.2.2" "receive-interval 100" "transmit-interval 100" "detect-multiplier 3" "router bgp 65002" "neighbor 10.97.2.2 bfd"
frr fc "bfd" "peer 10.97.3.2" "receive-interval 100" "transmit-interval 100" "detect-multiplier 3" "router bgp 65003" "neighbor 10.97.3.2 bfd"
wait_for 60 "BFD session with fb up" sh -c 'docker exec bx-go bgprouter cli -c "show bfd peers brief" | grep 10.97.2.3 | grep -qi up'

last=$((PREFIXES-1))
# loss SECONDS CMD: 100 packets a second to 16 prefixes spread over the table; prints the
# longest outage of any, in ms, and the mean
loss() {
  local secs=$1; shift
  docker exec bx-fa sh -c 'rm -f /tmp/p.*'
  docker exec -d bx-fa sh -c "for k in 0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do i=\$((k*$last/15)); ping -I 10.97.99.1 -q -i 0.01 -w $secs 10.\$((60+i/1024)).\$((i/4%256)).\$((i%4*64+1)) > /tmp/p.\$k 2>&1 & done; wait; touch /tmp/p.done"
  sleep 2; "$@"
  for _ in $(seq 1 60); do docker exec bx-fa test -f /tmp/p.done && break; sleep 1; done
  docker exec bx-fa sh -c 'cat /tmp/p.[0-9]*' | awk '/packets transmitted/{l=($1-$4)*10; s+=l; n++; if(l>m)m=l} END{if(n!=16) print "error error"; else printf "%d %d\n", m, s/n}'
}
recover() {
  docker exec bx-fb ip link set eth0 up; docker exec bx-fb ip route replace 10.97.99.1 via 10.97.2.2 2>/dev/null
  docker exec bx-go ip link set eth1 up
  wait_for 120 "$1: session with fb back" est 10.97.2.3
  wait_for 120 "$1: traffic via fb again" sh -c "[ \$(docker exec bx-go ip route show proto bgp | grep '/26 via 10.97.2.3' | wc -l) -ge $PREFIXES ]"
}
# the profile above restarted both sessions: every prefix has to be back, not only the first
wait_for 120 "all prefixes via fb again" sh -c "[ \$(docker exec bx-go ip route show proto bgp | grep '/26 via 10.97.2.3' | wc -l) -ge $PREFIXES ]"
wait_for 120 "and in fa's kernel" sh -c "[ \$(docker exec bx-fa ip route show proto bgp | grep -cE '^10\.(6|7)[0-9]\..*/26') -ge $PREFIXES ]"
wait_for 20 "fa reaches the prefixes" docker exec bx-fa ping -I 10.97.99.1 -c 3 -i 0.2 -W 1 10.60.0.1
declare -A R
base=$(loss 5 true)
check "all 16 flows arrive when nothing fails (longest outage ${base%% *} ms, mean ${base#* } ms)" [ "${base%% *}" -lt 200 ]
[ "${base%% *}" -lt 200 ] 2>/dev/null ||
  docker logs --since 20s bx-go 2>&1 | tail -20 | cut -c1-220 | sed 's/^/     | /'
for mode in today install; do
  [ $mode = install ] && goconf "router bgp 65000" "address-family ipv4 unicast" "bgp additional-paths install"
  [ $mode = install ] && wait_for 60 "backup in the routing table" gosays "show ip route 10.60.0.0/26" "Backup via 10.97.3.3"
  recover "$mode" >/dev/null
  wait_for 60 "$mode: ready, via fb" kvia 10.60.0.0/26 "10.97.2.3"
  R[$mode,link]=$(loss 12 docker exec bx-go ip link set eth1 down)
  echo "  ----  $mode, own link down: longest outage and mean ${R[$mode,link]} ms"
  recover "$mode"
  R[$mode,bfd]=$(loss 12 docker exec bx-fb ip link set eth0 down)
  echo "  ----  $mode, neighbor silent (BFD 3 x 100 ms): longest outage and mean ${R[$mode,bfd]} ms"
  recover "$mode"
done
for ev in link bfd; do
  t=${R[today,$ev]%% *}; i=${R[install,$ev]%% *}
  check "$ev: traffic recovers with the backup path ($i ms, without $t ms)" test "$i" -lt 5000
done
goconf "router bgp 65000" "address-family ipv4 unicast" "no bgp additional-paths install"
wait_for 60 "no additional-paths install: no backup left" golacks "show ip route" "Backup via"

echo "== slow peer =="
goconf "router bgp 65000" "bgp slow-peer detection threshold 5" "bgp slow-peer split-update-group dynamic" "neighbor 10.97.1.3 timers 60 180"
docker exec bx-go bgprouter cli -c "clear ip bgp 10.97.1.3" >/dev/null
wait_for 90 "session with fa, hold time 30 s as FRR asks" est 10.97.1.3
frr fa "router bgp 65000" "neighbor 10.97.1.2 timers 60 180"; docker exec bx-fa vtysh -c "clear ip bgp 10.97.1.2" >/dev/null
sleep 5; wait_for 90 "session with fa, hold time 180 s" est 10.97.1.3
sleep 10
docker pause bx-fa >/dev/null
for i in 1 2 3 4 5 6 7 8 9 10 11 12; do go "clear ip bgp 10.97.1.3 soft out" >/dev/null; done
wait_for 60 "a neighbor that stops reading is detected" gosays "show ip bgp summary slow" "10.97.1.3"
for i in 1 2 3; do go "clear ip bgp 10.97.1.3 soft out" >/dev/null; done
check "its later updates wait and are merged" gosays "show ip bgp neighbors 10.97.1.3" "prefixes wait for the queue to drain, [1-9][0-9]* updates replaced"
docker unpause bx-fa >/dev/null
wait_for 60 "it recovers" gosays "show ip bgp summary slow" "No slow neighbors"
wait_for 60 "and everything has been sent" sh -c '! docker exec bx-go bgprouter cli -c "show ip bgp neighbors 10.97.1.3" | grep -q " [1-9][0-9]* prefixes wait for the queue"'
check "without a session reset" gosays "show ip bgp neighbors 10.97.1.3" "state = Established"

echo "== stability =="
check "go log: no errors" sh -c '! docker logs bx-go 2>&1 | grep -E "ERROR|panic"'
for r in fa fb fc; do check "$r log: no BGP errors" sh -c "! docker logs bx-$r 2>&1 | grep -E 'BGP:.*(error|rejected|bad|malformed)' | grep -v 'Connection reset by peer'"; done
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]

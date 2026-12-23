#!/bin/sh
# Outside NAT with real packets, in a privileged container (outside.sh) or in the VM image.
# Both sites use 10.0.0.0/24, and a host of each has the address 10.0.0.2.
#
#   h     10.0.0.2 (and .3) behind eth1            seen outside as 198.51.100.2 (.3)
#   red   10.0.0.2 behind eth2, in VRF RED         overloaded on 203.0.113.2
#   out   the other site behind wan0 (203.0.113.1): 10.0.0.2, 10.0.5.9, 10.0.6.2-4,
#         192.0.2.50, .60, .70, .80
#   blue  10.0.9.2 behind eth3, in VRF BLUE
#   outb  behind wanb (203.0.114.1), in VRF BLUE too: 10.0.0.2
#
# Listeners and clients have time limits, and so has the run (LAB_LIMIT seconds).
if [ -z "${OUTSIDE_RUN:-}" ]; then
  OUTSIDE_RUN=1 timeout -s KILL "${LAB_LIMIT:-900}" sh "$0"; rc=$?
  if [ $rc = 137 ]; then
    echo "  FAIL  the lab did not end within ${LAB_LIMIT:-900} s; what still runs:"
    ps -o pid,ppid,time,args | sed 's/^/        /'
    tail -20 /tmp/router.log | sed 's/^/        /'
  fi
  exit $rc
fi
check() { n=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "  PASS  $n"; else echo "  FAIL  $n"; sed 's/^/        /' /tmp/check.out | tail -25; fi; }
no() { ! "$@"; }
ns() { _ns=$1; shift; ip netns exec "$_ns" "$@"; }
cli() { _c=; for _l in "$@"; do set -- "$@" -c "$_l"; shift; done; bgprouter cli "$@"; }
cfg() { bgprouter cli -c "configure terminal" "$@" -c end >/tmp/cli.log 2>&1; cat /tmp/cli.log; ! grep '^%' /tmp/cli.log | grep -qv 'write memory'; }
until_ok() { _t=$1; shift; while ! "$@"; do _t=$((_t - 1)); [ $_t -gt 0 ] || return 1; sleep 1; done; }

sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
ip link set lo up
for l in "h eth1" "red eth2" "blue eth3" "out wan0" "outb wanb"; do
  set -- $l
  ip netns add $1
  ip link add $2 type veth peer name eth0 netns $1
  ip link set $2 up
  ns $1 ip link set lo up
  ns $1 ip link set eth0 up
done
ns h ip addr add 10.0.0.2/24 dev eth0
ns h ip addr add 10.0.0.3/24 dev eth0
ns red ip addr add 10.0.0.2/24 dev eth0
ns blue ip addr add 10.0.9.2/24 dev eth0
ns h ip route add default via 10.0.0.1
ns red ip route add default via 10.0.0.1
ns blue ip route add default via 10.0.9.1
ns out ip addr add 203.0.113.1/24 dev eth0
for a in 10.0.0.2 10.0.5.9 10.0.6.2 10.0.6.3 10.0.6.4 192.0.2.50 192.0.2.60 192.0.2.70 192.0.2.80; do ns out ip addr add $a/32 dev lo; done
ns out ip route add 198.51.100.0/24 via 203.0.113.2
ns outb ip addr add 203.0.114.1/24 dev eth0
ns outb ip addr add 10.0.0.2/32 dev lo
ns outb ip route add 10.0.9.0/24 via 203.0.114.2

# what each host sees: packets by address pair, and ICMP errors that its connection
# tracking accepts as belonging to one of its connections (the quoted packet must be right)
for n in h red blue out outb; do
  ns $n nft -f - <<'NFT'
table ip seen {
  set pairs { type ipv4_addr . ipv4_addr; flags dynamic; size 1000; }
  chain in {
    type filter hook input priority 0;
    update @pairs { ip saddr . ip daddr }
    ct state related icmp type destination-unreachable counter comment "related"
    ct state invalid counter comment "invalid"
  }
  chain out { type filter hook output priority 0; ct state new; }
}
NFT
done
saw() { ns $1 nft list set ip seen pairs | tee /tmp/pairs | grep -q "$2 . $3"; _r=$?; cat /tmp/pairs; return $_r; }
forget() { for _n in h red blue out outb; do ns $_n nft flush set ip seen pairs; done; }
count() { ns $1 nft list chain ip seen in | sed -n "s/.*counter packets \([0-9]*\) .*\"$2\".*/\1/p"; }

serve() { # NS PORT WORD
  while true; do echo $3 | ns $1 timeout 60 nc -l -p $2; done >/dev/null 2>&1 &
}
serve h 80 answer-h; serve red 80 answer-red; serve blue 80 answer-blue
serve out 80 answer-out; serve out 8080 answer-8080; serve outb 80 answer-outb
while true; do echo udp-out | ns out nc -u -l -s 10.0.0.2 -p 53 -w 2; done >/dev/null 2>&1 &
png() { _h=$1; shift; ns $_h ping -c1 -W1 "$@"; }
tcp() { _h=$1 _w=$2; shift 2; ns $_h sh -c "nc -w 3 $* </dev/null" | tee /dev/stderr | grep -qx "$_w"; }
udp() { for _i in 1 2 3; do ns h sh -c 'echo q | nc -u -w 2 172.16.0.2 53' | grep udp-out && return; sleep 1; done; return 1; }

cat >/tmp/r.conf <<'CFG'
hostname nat
router-id 203.0.113.2
vrf definition RED
vrf definition BLUE
!
interface eth1
 ip address 10.0.0.1 255.255.255.0
 ip nat inside
interface eth2
 vrf forwarding RED
 ip address 10.0.0.1 255.255.255.0
 ip nat inside
interface eth3
 vrf forwarding BLUE
 ip address 10.0.9.1 255.255.255.0
 ip nat inside
interface wan0
 ip address 203.0.113.2 255.255.255.0
 ip nat outside
interface wanb
 vrf forwarding BLUE
 ip address 203.0.114.2 255.255.255.0
 ip nat outside
!
ip access-list extended ALL
 permit ip any any
access-list 1 permit 10.0.0.0 0.0.0.255
access-list 7 permit 10.0.6.0 0.0.0.255
ip nat pool SEEN 172.18.0.1 172.18.0.2 prefix-length 24
ip nat inside source static 10.0.0.2 198.51.100.2
ip nat inside source list 1 interface wan0 vrf RED overload
ip nat outside source static 10.0.0.2 172.16.0.2
ip nat outside source static network 10.0.5.0 172.16.5.0 /24
ip nat outside source static 192.0.2.50 172.17.0.50 add-route
ip nat outside source static tcp 192.0.2.60 8080 172.17.0.60 80 add-route
ip nat outside source static 192.0.2.80 10.0.0.200 add-route
ip nat outside source static 192.0.2.70 172.19.0.70 vrf RED add-route
ip nat outside source static 10.0.0.2 172.16.0.2 vrf BLUE match-in-vrf
ip nat outside source list 7 pool SEEN add-route
!
ip route 172.16.0.0 255.255.0.0 203.0.113.1
ip route 192.0.2.0 255.255.255.0 203.0.113.1
ip route 10.0.6.0 255.255.255.0 203.0.113.1
ip route vrf BLUE 172.16.0.0 255.255.0.0 203.0.114.1
CFG
bgprouter -config /tmp/r.conf >/tmp/router.log 2>&1 &
pid=$!

echo "== the same address on both sides =="
check "the inside reaches the outside host by its local address" until_ok 40 png h 172.16.0.2
check "the outside host sees the inside global address" saw out 198.51.100.2 10.0.0.2
check "the inside host sees the outside local address" saw h 172.16.0.2 10.0.0.2
forget
check "the outside reaches the inside host by its global address" png out -I 10.0.0.2 198.51.100.2
check "the inside host sees the outside local address then too" saw h 172.16.0.2 10.0.0.2
check "TCP from the inside" tcp h answer-out 172.16.0.2 80
check "TCP from the outside" tcp out answer-h -s 10.0.0.2 198.51.100.2 80
check "UDP" udp
check "fragments, from the inside" png h -s 4000 172.16.0.2
check "fragments, from the outside" png out -s 4000 -I 10.0.0.2 198.51.100.2
echo q | ns h nc -u -w 1 172.16.0.2 9 >/dev/null 2>&1
check "an ICMP error from the outside belongs to the inside's connection" [ "$(count h related)" -gt 0 ]
echo q | ns out nc -u -w 1 -s 10.0.0.2 198.51.100.2 9 >/dev/null 2>&1
check "one from the inside belongs to the outside's" [ "$(count out related)" -gt 0 ]
check "no host saw an invalid packet" [ "$(count h invalid) $(count out invalid)" = "0 0" ]
check "the router itself reaches the outside local address" ping -c1 -W2 172.16.0.2

echo "== network, port, add-route, proxy ARP =="
check "a host of a translated network" png h 172.16.5.9
check "seen by its local address" saw h 172.16.5.9 10.0.0.2
check "add-route: the route is there" sh -c 'ip route show 172.17.0.50 | grep "via 203.0.113.1 dev wan0"'
check "and in show ip static route" sh -c 'bgprouter cli -c "show ip static route" | grep "172.17.0.50 255.255.255.255"'
check "add-route: the host answers" png h 172.17.0.50
check "a port translation" tcp h answer-8080 172.17.0.60 80
check "another port of that address is not translated" no tcp h answer-out 172.17.0.60 8081
check "a local address inside the LAN's subnet (proxy ARP)" until_ok 5 png h 10.0.0.200
check "the LAN host learned the router's MAC for it" sh -c "ip netns exec h ip neigh show 10.0.0.200 | grep -qi \"\$(cat /sys/class/net/eth1/address)\""

echo "== dynamic translations =="
check "the first packet of a host is dropped" no png out -I 10.0.6.2 198.51.100.2
check "the next one is translated" until_ok 5 png out -I 10.0.6.2 198.51.100.2
check "to the first address of the pool" saw h 172.18.0.1 10.0.0.2
check "the inside reaches it by that address" png h 172.18.0.1
check "a second host gets the next address" until_ok 5 png out -I 10.0.6.3 198.51.100.2
forget
check "a third one finds the pool empty" no until_ok 3 png out -I 10.0.6.4 198.51.100.2
check "and nothing of it came through" no saw h 10.0.6.4 10.0.0.2
stats() { bgprouter cli -c "show ip nat statistics" | tee /dev/stderr | grep -Eq "$1"; }
trans() { bgprouter cli -c "show ip nat translations $2" | tee /dev/stderr | grep -Eq "$1"; }
check "statistics: the pool, its hosts and the miss" stats 'type outside, allocated 2 \(100%\), misses [1-9]'
check "statistics: which host has which address" stats 'outside 10.0.6.2 -> local 172.18.0.1'
check "statistics: connections per statement, inbound and outbound" stats 'ip nat outside source static 10.0.0.2 172.16.0.2 +[1-9][0-9]* +[1-9]'
check "no warning: every local address is routed to the outside" no stats '^Warning'
check "translations: the static statement" trans '^--- +--- +--- +172.16.0.2 +10.0.0.2$'
check "translations: the dynamic one" trans '^--- +--- +--- +172.18.0.2 +10.0.6.3$'
png h 172.16.0.2 >/dev/null
check "translations: a connection with all four addresses" trans '^icmp +198.51.100.2:[0-9]+ +10.0.0.2:[0-9]+ +172.16.0.2:[0-9]+ +10.0.0.2:' "outside 172.16.0.2"
png h 172.17.0.50 >/dev/null
check "clear one outside host's" sh -c 'bgprouter cli -c "clear ip nat translation outside 172.18.0.2 10.0.6.3" | tee /dev/stderr | grep -q "^[1-9]"'
check "its dynamic translation is gone" no trans '10\.0\.6\.3'
check "the other one stays" trans '172.18.0.1 +10.0.6.2$'
check "its route is gone, the other's stays" until_ok 5 sh -c '[ -z "$(ip route show 172.18.0.2)" ] && [ -n "$(ip route show 172.18.0.1)" ]'
check "the third host now gets the address" until_ok 5 png out -I 10.0.6.4 198.51.100.2
check "clear all" cli "clear ip nat translation *"
check "no dynamic translation is left" no trans '172\.18\.0\.'

echo "== VRFs =="
check "vrf RED: the route leads out of the global table" sh -c 'ip route show vrf RED 172.19.0.70 | grep "via 203.0.113.1 dev wan0"'
check "vrf RED reaches the outside host" until_ok 5 png red 172.19.0.70
check "which sees the overloaded address" saw out 203.0.113.2 192.0.2.70
check "vrf RED: TCP" tcp red answer-out 172.19.0.70 80
check "the global table does not know RED's address" no png h 172.19.0.70
check "vrf BLUE match-in-vrf: from the inside" until_ok 5 png blue 172.16.0.2
check "it is BLUE's outside host" saw outb 10.0.9.2 10.0.0.2
# there is no inside translation in BLUE: only a firewall rule lets the outside in
check "vrf BLUE: the outside cannot open connections by itself" no png outb -I 10.0.0.2 10.0.9.2
check "a firewall rule for the outside local address" cfg -c firewall -c "rule forward accept src 172.16.0.2/32 dst 10.0.9.0/24" -c exit
check "vrf BLUE: from the outside" png outb -I 10.0.0.2 10.0.9.2
check "seen by the local address" saw blue 172.16.0.2 10.0.9.2
check "vrf BLUE: TCP both ways" sh -c 'ip netns exec blue sh -c "nc -w 3 172.16.0.2 80 </dev/null" | grep -qx answer-outb && ip netns exec outb sh -c "nc -w 3 -s 10.0.0.2 10.0.9.2 80 </dev/null" | grep -qx answer-blue'
check "a static inside translation needs BLUE's outside interface away" cfg -c "interface wanb" -c "no ip nat outside" -c exit -c "ip nat inside source static 10.0.0.2 198.51.100.3 vrf RED"
check "vrf RED: opened from the outside" until_ok 5 tcp out answer-red -s 192.0.2.70 198.51.100.3 80
check "vrf RED: from the inside with the static address" png red 172.19.0.70
check "which the outside host sees" saw out 198.51.100.3 192.0.2.70

echo "== changes on the running router =="
ns out timeout 30 nc -l -p 7000 </dev/null >/tmp/lines &
sleep 1
( for _i in 1 2 3 4 5 6 7 8 9 10; do echo line; sleep 1; done ) | ns h timeout 20 nc -w 12 172.16.0.2 7000 >/dev/null 2>&1 &
sleep 3
check "add a statement while a connection runs" cfg -c "ip nat outside source static 192.0.2.51 172.17.0.51"
check "a statement without a route is warned about" stats '^Warning: .*172.17.0.51.*global table has no route'
check "remove it" cfg -c "no ip nat outside source static 192.0.2.51 172.17.0.51"
sleep 7
check "the connection went on" [ "$(grep -c line /tmp/lines)" -ge 7 ]
filters() { tc filter show dev wan0 ingress | grep -q bgprouter_onat && tc filter show dev wan0 egress | grep -q bgprouter_onat; }
check "the filters are on the outside interface" filters
tc qdisc del dev wan0 clsact
check "removed by someone else, they come back" until_ok 6 filters
check "and translate" until_ok 5 png h 172.16.0.2
check "write memory and the text" sh -c 'bgprouter cli -c "show running-config" | grep -qx "ip nat outside source static 10.0.0.2 172.16.0.2 vrf BLUE match-in-vrf"'

echo "== removal =="
check "remove outside NAT" cfg -c "no ip nat outside source"
check "nothing is translated" no png h 172.17.0.50
check "the filters are gone" no filters
check "the added routes are gone" sh -c '[ -z "$(ip route show 172.17.0.50)$(ip route show vrf RED 172.19.0.70)" ]'
check "the proxy ARP entry is gone" sh -c '! ip neigh show proxy | grep 10.0.0.200'
check "inside NAT still works" png h 203.0.113.1
check "router log: no errors" sh -c '! grep -E "level=ERROR" /tmp/router.log'
check "statements again" cfg -c "ip nat outside source static 192.0.2.50 172.17.0.50 add-route"
check "work again" until_ok 5 png h 172.17.0.50
kill -TERM $pid; wait $pid
check "a stopped router leaves no filter" no filters

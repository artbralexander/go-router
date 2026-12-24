# Runs inside a router container: IOS-style NAT between an inside and an outside
# host, first plain and then with both interfaces in a VRF. Used by verify.sh.
# $1 is "plain" or "vrf".
mode=$1
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $mode: $n"; else echo "  FAIL  $mode: $n"; fi; }
for side in lan wan; do
  ip netns add $side
  ip link add ${side}0 type veth peer name eth0 netns $side
  ip link set ${side}0 up
  ip netns exec $side ip link set lo up
  ip netns exec $side ip link set eth0 up
done
vrfdef= vrfif=
if [ "$mode" = vrf ]; then vrfdef='vrf definition isp'; vrfif=' vrf forwarding isp'; fi
cat >/tmp/r.cfg <<CFG
router-id 192.0.2.1
ip routing
!
$vrfdef
!
interface lan0
$vrfif
 ip address 10.1.0.1/24
 ip nat inside
!
interface wan0
$vrfif
 ip address 10.2.0.1/24
 ip nat outside
!
end
CFG
bgprouter -config /tmp/r.cfg >/tmp/router.log 2>&1 &
sleep 4
for a in 2 3 4; do ip netns exec lan ip addr add 10.1.0.$a/24 dev eth0; done
ip netns exec lan ip route add default via 10.1.0.1
ip netns exec wan ip addr add 10.2.0.2/24 dev eth0
# the outside host has no route to the inside: only translated packets are answered
cfg() { a=; { bgprouter cli -c "configure terminal" "$@" -c end; } >/tmp/cli.log 2>&1; }
seen() { # seen FROM ADDR: the source address the outside host sees
  ip netns exec wan sh -c 'nft flush ruleset; nft add table ip seen; nft add chain ip seen in "{ type filter hook input priority -10; }"'
  ip netns exec wan nft add rule ip seen in ip saddr "$2" icmp type echo-request counter
  ip netns exec lan ping -I "$1" -c2 -W2 10.2.0.2
  ip netns exec wan nft list table ip seen | grep -q "counter packets [1-9]"
}
reaches() { ip netns exec lan ping -I "$1" -c2 -W2 10.2.0.2; }
no() { ! "$@"; }

check "marking the interfaces translates nothing" no reaches 10.1.0.2
check "and loads no NAT table" no nft list table ip bgprouter_nat
cfg -c "access-list 1 deny 10.1.0.3" -c "access-list 1 permit 10.1.0.0 0.0.0.255" -c "ip nat inside source list 1 interface wan0 overload"
check "overload: translated to the interface address" seen 10.1.0.2 10.2.0.1
check "a denied source is not translated" no reaches 10.1.0.3
cfg -c "no ip nat inside source list 1" -c "ip nat pool PUB 10.2.0.50 10.2.0.51 netmask 255.255.255.0" -c "ip nat inside source list 1 pool PUB overload"
check "pool: translated, and the router answers ARP for it" sh -c 'ip netns exec lan ping -I 10.1.0.2 -c2 -W2 10.2.0.2 && ip netns exec wan ip neigh show | grep -E "10.2.0.5[01] .*lladdr"'
cfg -c "ip nat inside source static 10.1.0.4 10.2.0.60"
check "static one-to-one: outbound uses its global address" seen 10.1.0.4 10.2.0.60
check "static one-to-one: inbound reaches the host" ip netns exec wan ping -c2 -W2 10.2.0.60
ip netns exec lan nc -lk -p 80 -e /bin/cat >/dev/null 2>&1 & # -k: always listening, also right after a probe
sleep 1
cfg -c "ip nat inside source static tcp 10.1.0.2 80 10.2.0.61 8080" -c "ip nat inside source static tcp 10.1.0.2 80 interface wan0 8443"
check "port forward on a global address" ip netns exec wan nc -w 3 -z 10.2.0.61 8080
check "port forward on the interface address" ip netns exec wan nc -w 3 -z 10.2.0.1 8443
check "the inside is otherwise closed" no ip netns exec wan nc -w 3 -z 10.1.0.2 80
kill %1 %2 2>/dev/null

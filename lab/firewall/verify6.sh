#!/bin/bash
# IPv6 through the firewall with both policies "drop": BGP, OSPFv3, BFD, router
# advertisements, DHCPv6, forwarding between the zones, rules and NAT66
# against FRR; then the zones with their interfaces in a VRF.
# Run from the repo root in Git Bash (needs the bgplab-gorouter image):
#   bash lab/firewall/verify6.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2; shift 2; local i; for ((i=0;i<t;i+=3)); do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; sleep 3; done; echo "  FAIL  $n"; fail=$((fail+1)); }
cli() { docker exec fw6-go bgprouter cli "$@"; }
cfg() { local a=(-c "configure terminal") l; for l in "$@"; do a+=(-c "$l"); done; cli "${a[@]}" -c end; }
lan() { docker exec fw6-go ip netns exec lanhost "$@"; }
wan() { docker exec fw6-fa "$@"; }
docker compose -f compose6.yml up -d --force-recreate >/dev/null 2>&1

echo "== routing protocols over IPv6 with input-policy drop =="
wait_for 90 "BGP Established over IPv6" sh -c 'docker exec fw6-fa vtysh -c "show bgp ipv6 summary json" | grep -q "\"state\":\"Established\""'
wait_for 90 "OSPFv3 neighbor Full" sh -c 'docker exec fw6-fa vtysh -c "show ipv6 ospf6 neighbor" | grep -q Full'
wait_for 60 "BFD up" sh -c 'docker exec fw6-fa vtysh -c "show bfd peers" | grep -q "Status: up"'
wait_for 60 "the peer learned the LAN prefix" sh -c 'docker exec fw6-fa ip -6 route show | grep -q 2001:db8:10::/64'

echo "== LAN services =="
wait_for 30 "the LAN host takes its default route from the router advertisement" sh -c 'docker exec fw6-go ip netns exec lanhost ip -6 route show default | grep -q fe80'
docker exec -i fw6-go sh -c 'cat >/tmp/hook; chmod +x /tmp/hook' <<'HOOK'
#!/bin/sh
[ "$1" = bound ] || [ "$1" = renew ] && ip -6 addr replace "$ipv6/64" dev "$interface" nodad
exit 0
HOOK
check "the LAN host gets a DHCPv6 address" lan udhcpc6 -i eth0 -f -n -q -t 5 -T 2 -s /tmp/hook
host=$(lan ip -6 -o addr show dev eth0 scope global | grep -o '2001:db8:10::[0-9a-f]*' | head -1)
check "the address is from the pool" [ -n "$host" ]
check "LAN host reaches the router" lan ping -6 -c2 -W2 2001:db8:10::1

echo "== a port that had no cable at startup =="
check "the router is running and waiting for it" sh -c 'docker logs fw6-go 2>&1 | grep -q "waiting for the interface"'
lan ip link set eth1 up
wait_for 40 "advertisements start once it is plugged in" sh -c 'docker exec fw6-go ip netns exec lanhost ip -6 route show dev eth1 | grep -q "^default via fe80"'

echo "== forwarding between the zones =="
# the host also has an fd00 address from the advertisement, which the WAN has no route to
wait_for 20 "LAN to WAN: ping" lan ping -6 -I "$host" -c1 -W2 fd96:2::3
docker exec -d fw6-go ip netns exec lanhost sh -c 'while true; do echo lan80 | nc -l -p 80; done'
docker exec -d fw6-fa sh -c 'while true; do echo wan80 | nc -l -p 80; done'
sleep 2
check "LAN to WAN: TCP" lan nc -w 3 -z -s "$host" fd96:2::3 80
check "WAN to LAN: TCP is refused" sh -c "! docker exec fw6-fa nc -w 3 -z $host 80"
cfg firewall "rule forward accept in eth0 dst 2001:db8:10::/64 proto tcp dport 80" >/dev/null
check "a forward rule lets it in" wan nc -w 3 -z "$host" 80
check "the rule counted it" sh -c 'docker exec fw6-go nft list table inet bgprouter | grep -E "ip6 daddr 2001:db8:10::/64 tcp dport 80 counter packets [1-9]"'

echo "== NAT66 =="
lan ip -6 addr add fd00:10::5/64 dev eth0 nodad
wan ip -6 route add 2001:db8:66::/64 via fd96:2::2
check "an untranslated private address cannot reach the WAN" sh -c '! docker exec fw6-go ip netns exec lanhost ping -6 -I fd00:10::5 -c1 -W2 fd96:2::3'
cfg "interface eth0" "nat66 outside" "exit" "interface lan0" "nat66 inside" "exit" "nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64" >/dev/null
check "NAT66 translates it" lan ping -6 -I fd00:10::5 -c2 -W2 fd96:2::3
docker exec -d fw6-go ip netns exec lanhost sh -c 'sleep 15 | nc -s fd00:10::5 fd96:2::3 80'
wait_for 12 "the outside sees the translated address" sh -c 'docker exec fw6-fa netstat -tn | grep -q 2001:db8:66::5'
check "inbound to the translated address is refused by the firewall" sh -c '! docker exec fw6-fa nc -w 3 -z 2001:db8:66::5 80'
cfg firewall "rule forward accept in eth0 dst fd00:10::5/128 proto tcp dport 80" >/dev/null
check "a forward rule to the inside address lets it in" wan nc -w 3 -z 2001:db8:66::5 80
check "show firewall includes the IPv6 NAT table" sh -c 'docker exec fw6-go bgprouter cli -c "show firewall" | grep -q "table ip6 bgprouter_nat"'
check "the router did not restart for firewall changes" sh -c '[ "$(docker logs fw6-go 2>&1 | grep -c "router started")" = 1 ]'
cfg "no firewall" "no nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64" "interface eth0" "no nat66 outside" "no ip nat outside" "exit" "interface lan0" "no nat66 inside" "no ip nat inside" "exit" "interface lan1" "no ip nat inside" >/dev/null
check "removing it removes every table" sh -c '! docker exec fw6-go nft list tables | grep -q bgprouter'
check "go-router log: no errors" sh -c '! docker logs fw6-go 2>&1 | grep -E "level=ERROR"'
docker compose -f compose6.yml down >/dev/null 2>&1

echo "== zones whose interfaces are in a VRF =="
vrf=$(docker run -i --rm --network none --cap-add NET_ADMIN --cap-add NET_RAW --cap-add SYS_ADMIN --security-opt apparmor:unconfined \
  --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 --sysctl net.ipv6.conf.all.disable_ipv6=0 \
  --sysctl net.ipv6.conf.default.disable_ipv6=0 --entrypoint sh bgplab-gorouter 2>/dev/null < vrf-inside.sh)
echo "$vrf"
pass=$((pass + $(echo "$vrf" | grep -c '  PASS'))); fail=$((fail + $(echo "$vrf" | grep -c '  FAIL')))
check "the VRF checks ran" [ "$(echo "$vrf" | grep -c 'PASS\|FAIL')" = 6 ]
echo; echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ]

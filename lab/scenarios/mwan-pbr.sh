#!/bin/bash
# Scenario: multi-WAN and policy routing together. Two uplinks with failover (ISP1
# preferred, metric), NAT on each, and a route-map on the LAN that sends one host to
# ISP2 whatever multi-WAN chooses. Policy routing owns mark bits 16-23 and ip rule
# preferences from 500, multi-WAN bits 24-26 and 601-647
# (docs/vyos-parity-progress.md); this checks that each sets only its own bits and
# that both steer real traffic, before, during and after a failover.
#
# Runs inside one privileged container of the bgplab-qa image
# (lab/scenarios/run.sh mwan-pbr). The router runs in network namespace rtr:
#   rtr:lan0 -- h1 (10.10.0.10 follows multi-WAN, 10.10.0.11 is policy routed)
#   rtr:up1  -- isp1 (10.1.0.2)   rtr:up2 -- isp2 (10.2.0.2)
#   both ISPs hold 198.51.100.10, a web server that answers "ispN peer=ADDRESS"
cd "$(dirname "$0")" || exit 1
. ./lib.sh
R="ip netns exec rtr"

for n in rtr h1 isp1 isp2; do ip netns add $n; nsx $n ip link set lo up; done
ip link add lan0 netns rtr type veth peer name eth0 netns h1
ip link add up1 netns rtr type veth peer name eth0 netns isp1
ip link add up2 netns rtr type veth peer name eth0 netns isp2
for n in lan0 up1 up2; do $R ip link set $n up; done
for n in h1 isp1 isp2; do nsx $n ip link set eth0 up; done
$R sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
nsx h1 ip addr add 10.10.0.10/24 dev eth0; nsx h1 ip addr add 10.10.0.11/24 dev eth0
nsx h1 ip route add default via 10.10.0.1
for i in 1 2; do
  nsx isp$i ip addr add 10.$i.0.2/24 dev eth0
  nsx isp$i ip addr add 198.51.100.10/32 dev lo
  nsx isp$i socat -T2 TCP4-LISTEN:80,fork,reuseaddr SYSTEM:"read l; echo isp$i peer=\$SOCAT_PEERADDR" >/dev/null 2>&1 &
done

cat >/tmp/rtr.conf <<'EOF'
hostname mwanpbr
router-id 10.10.0.1
ip routing
interface lan0
 ip address 10.10.0.1 255.255.255.0
 ip nat inside
 ip policy route-map PBR
!
interface up1
 ip address 10.1.0.1 255.255.255.0
 ip nat outside
!
interface up2
 ip address 10.2.0.1 255.255.255.0
 ip nat outside
!
! one list per uplink: a second statement with the same list replaces the first (IOS)
access-list 1 permit 10.10.0.0 0.0.0.255
access-list 2 permit 10.10.0.0 0.0.0.255
ip nat inside source list 1 interface up1 overload
ip nat inside source list 2 interface up2 overload
ip access-list extended H11
 permit ip host 10.10.0.11 any
route-map PBR permit 10
 match ip address H11
 set ip next-hop 10.2.0.2
!
track 1 interface up1 line-protocol
track 2 interface up2 line-protocol
wan uplink ISP1
 interface up1
 ip next-hop 10.1.0.2
 track 1
wan uplink ISP2
 interface up2
 ip next-hop 10.2.0.2
 track 2
 metric 2
EOF
$R bgprouter -config /tmp/rtr.conf >/tmp/router.log 2>&1 &
wait_router
# get SRC: which ISP answers a new connection from SRC, and the address it saw
get() { nsx h1 curl -s --http0.9 -m 3 --interface "$1" http://198.51.100.10/; }
via() { get "$1" | grep -q "^$2 peer=$3\$"; }

section "start"
wait_for 30 "multi-WAN: ISP1 carries the traffic" via 10.10.0.10 isp1 10.1.0.1 ||
  { echo "    got: $(get 10.10.0.10)"; cli -c "show wan uplinks" | sed 's/^/    /'; }
check "policy routing: 10.10.0.11 goes to ISP2, translated to up2's address" via 10.10.0.11 isp2 10.2.0.1
check "a second connection of 10.10.0.11 too" via 10.10.0.11 isp2 10.2.0.1

section "mark bits and rule preferences"
$R nft list ruleset >/tmp/nft.txt
# every mark the router sets keeps the bits it does not own: "meta mark set meta
# mark & MASK | VALUE" (or the ct mark equivalent), never a bare value
grep -E '(meta|ct) mark set' /tmp/nft.txt | sed 's/^[[:space:]]*//' | sort -u | head -12 | sed 's/^/    /'
check "some rule sets a policy-routing mark" grep -q 'mark set .*0x00[0-9a-f][1-9a-f]0000\|mark set .*0x00[1-9a-f][0-9a-f]0000' /tmp/nft.txt
check "no rule overwrites the whole packet mark" sh -c "! grep -E 'meta mark set 0x[0-9a-f]+( |$)' /tmp/nft.txt"
check "no rule overwrites the whole connection mark" sh -c "! grep -E 'ct mark set 0x[0-9a-f]+( |$)' /tmp/nft.txt"
$R ip rule >/tmp/rules.txt; sed 's/^/    /' /tmp/rules.txt
pbr_prefs=$(grep -E 'fwmark 0x[0-9a-f]+/0xff0000' /tmp/rules.txt | cut -d: -f1 | tr -d ' ' | tr '\n' ' ')
mwan_prefs=$(grep -E 'fwmark 0x[0-9a-f]+/0x7000000' /tmp/rules.txt | cut -d: -f1 | tr -d ' ' | tr '\n' ' ')
check "policy-routing rules match only bits 16-23 (preferences: $pbr_prefs)" [ -n "$pbr_prefs" ]
check "multi-WAN rules match only bits 24-26 (preferences: $mwan_prefs)" [ -n "$mwan_prefs" ]
check "policy-routing rules come first (500 + 2n < 601)" sh -c "for p in $pbr_prefs; do [ \$p -ge 500 ] && [ \$p -lt 601 ] || exit 1; done"
check "multi-WAN rules are in 601-647" sh -c "for p in $mwan_prefs; do [ \$p -ge 601 ] && [ \$p -le 647 ] || exit 1; done"
# each owner's mask keeps the other's bits: policy routing's values are in bits
# 16-23 and its masks keep 24-26; multi-WAN's values are in 24-26 and keep 16-23
masks_ok() {
  local m v n=0
  while read -r m v; do
    n=$((n + 1))
    if [ $((v & 0x00ff0000)) != 0 ]; then
      [ $((v & ~0x00ff0000)) = 0 ] && [ $((m & 0x07000000)) = $((0x07000000)) ] || return 1
    elif [ $((v & 0x07000000)) != 0 ]; then
      [ $((v & ~0x07000000)) = 0 ] && [ $((m & 0x00ff0000)) = $((0x00ff0000)) ] || return 1
    fi
  done < <(grep -oE 'mark set (meta|ct) mark & 0x[0-9a-f]+ \| 0x[0-9a-f]+' /tmp/nft.txt | awk '{print $6, $8}')
  [ "$n" -gt 0 ]
}
check "each owner's mark rules keep the other's bits" masks_ok

section "failover: ISP1 fails"
nsx isp1 ip link set eth0 down
wait_for 20 "multi-WAN moves 10.10.0.10 to ISP2" via 10.10.0.10 isp2 10.2.0.1
check "policy routing still sends 10.10.0.11 to ISP2" via 10.10.0.11 isp2 10.2.0.1
check "show wan uplinks: ISP1 down" sh -c "bgprouter cli -c 'show wan uplinks' | grep '^ISP1' | grep -qi down"

section "ISP1 returns, ISP2 fails"
nsx isp1 ip link set eth0 up
wait_for 30 "new connections of 10.10.0.10 go back to ISP1" via 10.10.0.10 isp1 10.1.0.1
nsx isp2 ip link set eth0 down
sleep 3
check "multi-WAN keeps 10.10.0.10 on ISP1" via 10.10.0.10 isp1 10.1.0.1
# the route-map's next hop is gone: IOS falls back to the routing table (and so to
# multi-WAN); a host must not be stranded by a dead policy next hop
wait_for 20 "10.10.0.11 falls back to normal routing through ISP1" via 10.10.0.11 isp1 10.1.0.1
nsx isp2 ip link set eth0 up
wait_for 30 "with ISP2 back, 10.10.0.11 is policy routed to ISP2 again" via 10.10.0.11 isp2 10.2.0.1

check "no ERROR logged" sh -c '! grep -q "level=ERROR" /tmp/router.log'
pkill -x bgprouter
summary

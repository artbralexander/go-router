#!/usr/bin/env bash
# Verifies the lab: Go router <-> FRR over BGP, OSPF and IS-IS, plus
# end-to-end forwarding between FRR loopbacks through the Go router.
# Usage: bash lab/verify.sh [--list] [--section ID[,ID...]] [--verbose] [--out DIR]
#   (run from the repo root after `docker compose up -d --build`, in the worktree's
#   private Docker daemon; `bash lab/test.sh routing` does all of that)
# Every section waits for what it needs, so any of them runs on its own, and the
# sections that change the router (soft, pim, bfd) put it back: a second run on the
# same lab gives the same results. Failures leave diagnostics under lab/out/.
. "$(dirname "$0")/lib.sh"
lab_groups="bgp:control,policy,soft,bgp-features,mcast-bgp,bgp-security,bgp-af forwarding:fib,forwarding,ipv6 evpn:evpn,vrf-red vrf:vrf-red,vrf-blue ospf:ospf,ospf-area,ospf6 igp:isis,ospf,ospf-area,ospf6,stability multicast:mcast-bgp,pim"
lab_begin verify "$@"
lab_require go-router frr-bgp frr-ospf frr-isis frr-evpn
[ -n "$_lab_list" ] || { stall_start frr-bgp; frr_race_check frr-bgp 10.91.1.2 || { stall_stop; exit 2; }; }
vt() { local c=$1; shift; docker exec "$c" vtysh -c "$*"; }

# What to collect when a check of a section fails: only what bears on it.
diag() { # directory, section
  local d=$1 topics frr
  case $2 in
    control|fib|forwarding|ipv6|logs|stability) topics="bgp ospf isis rib kernel"; frr="frr-bgp frr-ospf frr-isis" ;;
    policy|soft|bgp-features|mcast-bgp|bgp-security|bgp-af) topics="bgp rib kernel"; frr=frr-bgp ;;
    evpn) topics="bgp evpn"; frr=frr-evpn ;;
    vrf-red) topics="bgp evpn vrf"; frr=frr-evpn ;;
    vrf-blue) topics="bgp vrf mpls"; frr=frr-bgp ;;
    isis) topics="isis rib kernel"; frr=frr-isis ;;
    ospf|ospf-area|ospf6|options) topics="ospf rib kernel"; frr=frr-ospf ;;
    pim) topics="pim ospf rib"; frr=frr-ospf ;;
    bfd) topics="bfd bgp ospf kernel"; frr="frr-bgp frr-ospf" ;;
    *) topics="bgp rib kernel"; frr= ;;
  esac
  diag_containers "$d"
  diag_gorouter "$d" go-router $topics
  local c; for c in $frr; do diag_frr "$d" "$c"; done
}

# The converged core: the sessions, and each protocol's routes on the other routers.
# The control section checks every line; other sections only wait for them.
core=(
'90~BGP session Established (FRR view)~docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2 json" | grep -q "\"bgpState\":\"Established\""'
'90~OSPF adjacency Full (FRR view)~docker exec frr-ospf vtysh -c "show ip ospf neighbor" | grep -q "10.255.0.1.*Full"'
'90~IS-IS adjacency Up (FRR view)~docker exec frr-isis vtysh -c "show isis neighbor" | grep -q "go-router.*Up"'
'60~FRR-BGP learned 172.16.0.0/24 (AS 65001)~docker exec frr-bgp vtysh -c "show ip bgp 172.16.0.0/24" | grep -q 65001'
'60~FRR-BGP learned OSPF route via BGP~docker exec frr-bgp vtysh -c "show ip bgp" | grep -q "192.168.2.1/32"'
'60~FRR-BGP learned IS-IS route via BGP~docker exec frr-bgp vtysh -c "show ip bgp" | grep -q "192.168.3.0/24"'
'60~FRR-OSPF has E2 route to BGP prefix~docker exec frr-ospf vtysh -c "show ip route 192.168.1.0/24" | grep -q "ospf"'
'60~FRR-OSPF has route to IS-IS prefix~docker exec frr-ospf vtysh -c "show ip route 192.168.3.0/24" | grep -q "ospf"'
'60~FRR-ISIS has route to BGP prefix~docker exec frr-isis vtysh -c "show ip route 192.168.1.0/24" | grep -q "isis"'
'60~FRR-ISIS has route to OSPF prefix~docker exec frr-isis vtysh -c "show ip route 192.168.2.1/32" | grep -q "isis"'
)
# what the control section does not look at, but later sections take for granted
core_more=(
'60~go-router kernel has the BGP, OSPF and IS-IS routes~docker exec go-router ip route | grep -c -E "^192.168.1.0/24 .*proto bgp|^192.168.2.1 .*proto ospf|^192.168.3.0/24 .*proto isis" | grep -qx 3'
'60~go-router applied the import policy~docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -q "localpref"'
)
_core_ok=
need() { # waits for the converged core once per run; a failure is reported once
  [ -n "$_core_ok" ] && return 0
  _core_ok=1
  local e t name cmd
  for e in "${core[@]}" "${core_more[@]}"; do
    t=${e%%~*}; e=${e#*~}; name=${e%%~*}; cmd=${e#*~}
    quiet_wait "$t" sh -c "$cmd" || { _run sh -c "$cmd"; _lab_failed "prerequisite: $name" $? "$t" "$t" sh -c "$cmd"; }
  done
}

if section control "control plane (waiting up to 90s for convergence)"; then
for e in "${core[@]}"; do
  t=${e%%~*}; e=${e#*~}
  wait_for "$t" "${e%%~*}" sh -c "${e#*~}"
done
_core_ok=1
fi

if section policy "BGP communities and route-maps"; then
need
wait_for 30 "FRR sees our export route-map: prepend"       sh -c 'docker exec frr-bgp vtysh -c "show ip bgp 172.16.0.0/24" | grep -q "^  65001 65001"'
wait_for 60 "FRR sees standard communities 65001:100 65001:200" sh -c 'docker exec frr-bgp vtysh -c "show ip bgp 172.16.0.0/24" | grep -q "Community: 65001:100 65001:200"'
check "FRR sees large community 65001:0:1"                  sh -c 'docker exec frr-bgp vtysh -c "show ip bgp 172.16.0.0/24" | grep -q "Large Community: 65001:0:1"'
check "FRR sees extended community SoO:65001:7"             sh -c 'docker exec frr-bgp vtysh -c "show ip bgp 172.16.0.0/24" | grep -q "SoO:65001:7"'
check "route-map only matched LOCAL-NETS (OSPF route not tagged)" sh -c '! docker exec frr-bgp vtysh -c "show ip bgp 192.168.2.1/32" | grep -q "65001:100"'
wait_for 60 "go-router import: community-list match -> local-pref 150" sh -c 'docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -q "localpref 150"'
check "go-router import: communities received and added"    sh -c 'docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -q "Community: 65002:100 65001:2"'
check "go-router import: large community received"          sh -c 'docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -q "Large Community: 65002:1:1"'

fi

if section soft "soft reconfiguration (policy change without session reset)"; then
need
if ! docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -q "localpref 150"; then
  docker exec go-router bgprouter api -X POST -d @/etc/bgprouter/config.json /api/config >/dev/null 2>&1
  wait_for 15 "starting state: the lab policy (localpref 150)" sh -c 'docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -q "localpref 150"'
fi
check "received-routes (pre-policy Adj-RIB-In) lists FRR routes" sh -c 'docker exec go-router bgprouter cli -c "show ip bgp neighbors 10.91.1.3 received-routes" | grep -q "192.168.1.0/24"'
check "advertised-routes shows our prepended route"            sh -c 'docker exec go-router bgprouter cli -c "show ip bgp neighbors 10.91.1.3 advertised-routes" | grep -q "172.16.0.0/24.*65001 65001"'
# FRR derives the epoch from now - uptime, so it jitters by a second: compare with tolerance
up1=$(docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2 json" | grep -o '"bgpTimerUpEstablishedEpoch":[0-9]*' | grep -o '[0-9]*$')
docker exec go-router bgprouter cli -c "configure terminal" -c "route-map FROM-FRR permit 10" -c "set local-preference 175" -c "exit" \
  -c "route-map TO-FRR permit 10" -c "set community 65001:300 additive" -c "end" >/dev/null 2>&1
wait_for 15 "inbound policy change applied from stored routes (localpref 175)" sh -c 'docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -q "localpref 175"'
wait_for 15 "outbound policy change reached FRR (65001:300)" sh -c 'docker exec frr-bgp vtysh -c "show ip bgp 172.16.0.0/24" | grep -q "65001:300"'
up2=$(docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2 json" | grep -o '"bgpTimerUpEstablishedEpoch":[0-9]*' | grep -o '[0-9]*$')
check "BGP session was not reset by the policy change" sh -c "[ -n '$up1' ] && [ -n '$up2' ] && [ \$(( $up2 - $up1 )) -le 2 ] && [ \$(( $up1 - $up2 )) -le 2 ]"
check "clear ip bgp soft in (stored routes)" sh -c 'docker exec go-router bgprouter cli -c "clear ip bgp 10.91.1.3 soft in" | grep -q "sessions kept"'
check "FRR answers route refresh: soft in for the EVPN peer (no stored routes)" sh -c 'docker exec go-router bgprouter cli -c "clear ip bgp 10.91.4.3 soft in" | grep -q "sessions kept"'
# Put the policy back: the lab's startup configuration, posted as a whole. Only the two
# route-maps differ, so nothing but policy may move.
up3=$(docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2 json" | grep -o '"bgpTimerUpEstablishedEpoch":[0-9]*' | grep -o '[0-9]*$')
check "startup configuration applied again (restores the policy)" sh -c 'docker exec go-router bgprouter api -X POST -d @/etc/bgprouter/config.json /api/config | grep -q "\"ok\": *true"'
wait_for 15 "inbound policy restored (localpref 150)" sh -c 'docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -q "localpref 150"'
wait_for 15 "outbound policy restored (FRR no longer sees 65001:300)" sh -c '! docker exec frr-bgp vtysh -c "show ip bgp 172.16.0.0/24" | grep -q "65001:300"'
up4=$(docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2 json" | grep -o '"bgpTimerUpEstablishedEpoch":[0-9]*' | grep -o '[0-9]*$')
check "BGP session was not reset by restoring the configuration" sh -c "[ -n '$up3' ] && [ -n '$up4' ] && [ \$(( $up4 - $up3 )) -le 2 ] && [ \$(( $up3 - $up4 )) -le 2 ]"
check "running configuration equals the startup configuration again" sh -c '! docker exec go-router bgprouter cli -c "show running-config" | grep -q "set local-preference 175"'

fi

if section fib "Go router kernel FIB"; then
need
check "proto bgp route installed"  sh -c 'docker exec go-router ip route | grep -q "192.168.1.0/24 via 10.91.1.3.*proto bgp"'
check "proto ospf route installed" sh -c 'docker exec go-router ip route | grep -q "192.168.2.1 via 10.91.2.3.*proto ospf"'
check "proto isis route installed" sh -c 'docker exec go-router ip route | grep -q "192.168.3.0/24 via 10.91.[35].3.*proto isis"'

fi

if section forwarding "data plane (loopback to loopback through the Go router)"; then
need
check "OSPF side -> BGP side"   docker exec frr-ospf ping -c2 -W1 -I 192.168.2.1 192.168.1.1
check "OSPF side -> IS-IS side" docker exec frr-ospf ping -c2 -W1 -I 192.168.2.1 192.168.3.1
check "IS-IS side -> BGP side"  docker exec frr-isis ping -c2 -W1 -I 192.168.3.1 192.168.1.1
check "BGP side -> Go router"   docker exec frr-bgp  ping -c2 -W1 -I 192.168.1.1 172.16.0.1

fi

if section ipv6 "IPv6 / MP-BGP"; then
need
wait_for 60 "FRR-BGP ipv6 unicast session has prefixes" sh -c 'docker exec frr-bgp vtysh -c "show bgp ipv6 unicast" | grep -q "2001:db8:172::/64"'
wait_for 60 "FRR-BGP learned IS-IS IPv6 prefix via BGP" sh -c 'docker exec frr-bgp vtysh -c "show bgp ipv6 unicast" | grep -q "2001:db8:3::/64"'
wait_for 60 "FRR-ISIS has IPv6 route to BGP prefix"     sh -c 'docker exec frr-isis vtysh -c "show ipv6 route 2001:db8:1::/64" | grep -q isis'
check "go-router kernel: IPv6 bgp route"  sh -c 'docker exec go-router ip -6 route | grep -q "2001:db8:1::/64 via fd00:91:1::3.*proto bgp"'
check "go-router kernel: IPv6 isis route" sh -c 'docker exec go-router ip -6 route | grep -q "2001:db8:3::/64 via fe80::.*proto isis"'
check "ping6 IS-IS side -> BGP side"  docker exec frr-isis ping -6 -c2 -W1 -I 2001:db8:3::1 2001:db8:1::1
check "ping6 BGP side -> Go router"   docker exec frr-bgp  ping -6 -c2 -W1 -I 2001:db8:1::1 2001:db8:172::1

fi

if section evpn "EVPN / VXLAN (VNI 10100)"; then
wait_for 60 "FRR-EVPN l2vpn evpn session Established" sh -c 'docker exec frr-evpn vtysh -c "show bgp l2vpn evpn summary" | grep -q "10.91.4.2.*go-router"'
wait_for 60 "FRR learned go-router IMET (remote VTEP 10.91.4.2)" sh -c 'docker exec frr-evpn vtysh -c "show evpn vni 10100" | grep -q "10.91.4.2"'
wait_for 60 "go-router learned FRR IMET (remote VTEP 10.91.4.3)"  sh -c 'docker exec go-router bgprouter cli -c "show evpn vni" | grep -q "10.91.4.3"'
check "kernel flood entry toward FRR VTEP" sh -c 'docker exec go-router bridge fdb show dev vxlan10100 | grep -q "00:00:00:00:00:00 dst 10.91.4.3"'
wait_for 30 "host1 -> host2 across VXLAN" docker exec go-router ip netns exec host1 ping -c2 -W1 192.168.100.12
wait_for 30 "go-router advertised host1 MAC (type-2) to FRR" sh -c 'docker exec frr-evpn vtysh -c "show evpn mac vni 10100" | grep -q "$(docker exec go-router ip netns exec host1 ip -br link show eth0 | awk "{print \$3}").*remote"'
wait_for 30 "go-router installed host2 MAC from FRR type-2" sh -c 'docker exec go-router bridge fdb show dev vxlan10100 | grep -q "$(docker exec frr-evpn ip netns exec host2 ip -br link show eth0 | awk "{print \$3}") dst 10.91.4.3"'
check "host2 -> host1 across VXLAN" docker exec frr-evpn ip netns exec host2 ping -c2 -W1 192.168.100.11
check "no MAC flapping: host2 MAC not learned as local on go-router" sh -c '! docker exec go-router bgprouter cli -c "show evpn mac" | grep -q "$(docker exec frr-evpn ip netns exec host2 ip -br link show eth0 | awk "{print \$3}").*local"'
# the access port's device goes and comes back (l2_keeper.go); the host keeps its MAC address
docker exec go-router sh -c 'm=$(ip netns exec host1 cat /sys/class/net/eth0/address); a=$(ip -n host1 -4 -o addr show dev eth0 | awk "{print \$4}")
  ip link del h1; ip link add h1 type veth peer name eth0 netns host1 address "$m"; ip link set h1 up; ip -n host1 addr add "$a" dev eth0; ip -n host1 link set eth0 mtu 1450 up' >/dev/null 2>&1
wait_for 15 "access port h1 recreated: back in VNI 10100's bridge" sh -c 'docker exec go-router ip link show h1 | grep -q "master br10100"'
wait_for 30 "host1 -> host2 across VXLAN on the new port" docker exec go-router ip netns exec host1 ping -c2 -W1 192.168.100.12

fi

if section vrf-red "VRF red: EVPN type-5 routes (L3VNI 5000, symmetric IRB)"; then
# lab precondition, not the Go router: FRR 10.2.1 can bind L3VNI 5000 to a second, automatic
# "red" instance when zebra reports the VNI before bgpd reads its config (lab/frr-evpn/setup.sh)
wait_for 30 "lab: FRR-EVPN has one BGP instance for VRF red (no L3VNI startup race)" sh -c 'test "$(docker exec frr-evpn vtysh -c "show bgp vrfs" | grep -c " red ")" = 1'
wait_for 30 "lab: FRR-EVPN has the L3VNI of VRF red" sh -c 'docker exec frr-evpn vtysh -c "show vrf vni" | grep -Eq "^red +5000 .* Up "'
wait_for 60 "FRR imported our type-5 10.200.1.0/24 into vrf red" sh -c 'docker exec frr-evpn vtysh -c "show ip route vrf red 10.200.1.0/24" | grep -q "10.91.4.2"'
wait_for 30 "FRR imported our type-5 2001:db8:200:1::/64 into vrf red" sh -c 'docker exec frr-evpn vtysh -c "show ipv6 route vrf red 2001:db8:200:1::/64" | grep -Eq "10.91.4.2|::ffff:a5b:402"'
wait_for 60 "go-router imported FRR type-5 10.200.2.0/24 (vxlan, vni 5000)" sh -c 'docker exec go-router bgprouter cli -c "show ip route vrf red" | grep -q "10.200.2.0/24.*via 10.91.4.3.* onlink, vni 5000"'
check "go-router kernel: vrf red route via VTEP onlink" sh -c 'docker exec go-router ip route show vrf red | grep -q "10.200.2.0/24 via 10.91.4.3 dev l3br5000.*onlink"'
check "go-router kernel: IPv6 vrf red route via IPv4-mapped VTEP" sh -c 'docker exec go-router ip -6 route show vrf red | grep -q "2001:db8:200:2::/64 via ::ffff:10.91.4.3 dev l3br5000.*onlink"'
check "go-router kernel: router MAC neighbor for FRR VTEP" sh -c 'docker exec go-router ip neigh show dev l3br5000 | grep -q "10.91.4.3 lladdr .*PERMANENT"'
check "VRF red isolated from the default table" sh -c '! docker exec go-router ip route show | grep -q "10.200."'
check "vrf red table: unreachable defaults (IPv4, IPv6)" sh -c 'docker exec go-router ip route show vrf red | grep -q "^unreachable default .*metric 4278198272" && docker exec go-router ip -6 route show vrf red | grep -q "^unreachable default .*metric 4278198272"'
check "vrf red lookups stop in the VRF (no fall-through to main)" sh -c '! docker exec go-router ip route get 192.168.1.1 vrf red && ! docker exec go-router ip -6 route get 2001:db8:1::1 vrf red'
check "host3 (vrf red) cannot reach a global-only address" sh -c 'docker exec go-router ip netns exec host3 ping -c1 -W2 192.168.1.1 | grep -qi unreachable'
wait_for 20 "host3 -> host4 routed across L3VNI 5000" docker exec go-router ip netns exec host3 ping -c2 -W1 10.200.2.10
check "host4 -> host3 routed across L3VNI 5000" docker exec frr-evpn ip netns exec host4 ping -c2 -W1 10.200.1.10
wait_for 20 "ping6 host3 -> host4 across L3VNI 5000" docker exec go-router ip netns exec host3 ping -6 -c2 -W1 2001:db8:200:2::10

fi

if section vrf-blue "VRF blue: MPLS VPNv4/VPNv6 (control plane; the lab kernel has no MPLS forwarding)"; then
need
wait_for 60 "FRR ipv4 vpn: our route RD 65001:1 10.210.1.0/24" sh -c 'docker exec frr-bgp vtysh -c "show bgp ipv4 vpn rd 65001:1" | grep -q "10.210.1.0/24"'
check "FRR ipv4 vpn: our label is 1001" sh -c 'docker exec frr-bgp vtysh -c "show bgp ipv4 vpn rd 65001:1 10.210.1.0/24" | grep -q "Remote label: 1001"'
wait_for 30 "FRR ipv6 vpn: our route RD 65001:1 2001:db8:210:1::/64" sh -c 'docker exec frr-bgp vtysh -c "show bgp ipv6 vpn rd 65001:1" | grep -q "2001:db8:210:1::/64"'
wait_for 30 "FRR imported our VPNv4 route into vrf blue" sh -c 'docker exec frr-bgp vtysh -c "show bgp vrf blue ipv4 unicast" | grep -q "10.210.1.0/24"'
wait_for 30 "FRR imported our VPNv6 route into vrf blue" sh -c 'docker exec frr-bgp vtysh -c "show bgp vrf blue ipv6 unicast" | grep -q "2001:db8:210:1::/64"'
wait_for 60 "go-router ipv4 vpn table has FRR RD 65002:1" sh -c 'docker exec go-router bgprouter cli -c "show bgp ipv4 vpn" | grep -q "Route Distinguisher: 65002:1"'
wait_for 30 "go-router imported FRR VPNv4 into vrf blue (MPLS label)" sh -c 'docker exec go-router bgprouter cli -c "show ip route vrf blue" | grep -q "10.210.2.0/24.*via 10.91.1.3.* (vrf default), label [0-9]"'
wait_for 30 "go-router imported FRR VPNv6 into vrf blue (MPLS label)" sh -c 'docker exec go-router bgprouter cli -c "show ipv6 route vrf blue" | grep -q "2001:db8:210:2::/64.*via .* (vrf default), label [0-9]"'
check "go-router: vrf blue bgp table shows the import source" sh -c 'docker exec go-router bgprouter cli -c "show ip bgp vrf blue 10.210.2.0/24" | grep -q "65002:1"'
check "VRF red did not import blue's VPN routes" sh -c '! docker exec go-router bgprouter cli -c "show ip route vrf red" | grep -q "10.210."'
check "show vrf lists both VRFs" sh -c 'docker exec go-router bgprouter cli -c "show vrf" | grep -q "blue.*65001:1.*1001.*blue0"'
# local leaking with attributes: VRF green (no rd) exports 65000:300, which blue imports; green's
# export map sets communities and prepends; blue's BGP gets the path with them and sends it to FRR
docker exec go-router bgprouter cli -c "configure terminal" -c "route-map LEAK-OUT permit 10" -c "set community 65001:555 additive" \
  -c "set large-community 65001:5:5 additive" -c "set as-path prepend 64999" -c "exit" -c "vrf definition green" -c "route-target export 65000:300" \
  -c "export map LEAK-OUT" -c "exit" -c "ip route vrf green 10.220.1.0 255.255.255.0 Null0" -c "router bgp 65001" -c "address-family ipv4 vrf green" \
  -c "redistribute static" -c "end" >/dev/null 2>&1
wait_for 30 "go-router: green's route leaked into vrf blue's RIB" sh -c 'docker exec go-router bgprouter cli -c "show ip route vrf blue" | grep "10.220.1.0/24" | grep -q "(vrf green)"'
check "go-router: show bgp vrf blue marks the leaked path (@green)" sh -c 'docker exec go-router bgprouter cli -c "show ip bgp vrf blue" | grep "10.220.1.0/24" | grep -q "@green.*64999"'
check "go-router: show vrf leaks blue" sh -c 'docker exec go-router bgprouter cli -c "show vrf leaks blue" | grep -Eq "^blue +10.220.1.0/24 +green +static.*yes +64999"'
wait_for 30 "FRR: leaked route in vrf blue with AS path 65001 64999" sh -c 'docker exec frr-bgp vtysh -c "show bgp vrf blue ipv4 unicast 10.220.1.0/24" | grep -q "65001 64999"'
check "FRR: leaked route keeps the communities set by the export map" sh -c 'docker exec frr-bgp vtysh -c "show bgp vrf blue ipv4 unicast 10.220.1.0/24" | grep -q "Community: 65001:555"'
check "FRR: leaked route keeps the large community" sh -c 'docker exec frr-bgp vtysh -c "show bgp vrf blue ipv4 unicast 10.220.1.0/24" | grep -q "Large Community: 65001:5:5"'
check "FRR: leaked route has origin incomplete (redistributed static in green)" sh -c 'docker exec frr-bgp vtysh -c "show bgp vrf blue ipv4 unicast 10.220.1.0/24" | grep -q "Origin incomplete"'
docker exec go-router bgprouter cli -c "configure terminal" -c "router bgp 65001" -c "no address-family ipv4 vrf green" -c "exit" -c "no ip route vrf green 10.220.1.0 255.255.255.0 Null0" \
  -c "no vrf definition green" -c "no route-map LEAK-OUT" -c "end" >/dev/null 2>&1
wait_for 30 "FRR: leaked route withdrawn when the source VRF goes" sh -c '! docker exec frr-bgp vtysh -c "show bgp vrf blue ipv4 unicast" | grep -q "10.220.1.0/24"'

fi

if section isis "IS-IS levels, broadcast DIS and authentication (vs FRR)"; then
need
wait_for 60 "FRR: Level-2 point-to-point adjacency (MD5 hellos)"   sh -c 'docker exec frr-isis vtysh -c "show isis neighbor" | grep -Eq "go-router +eth0 +2 +Up"'
wait_for 60 "FRR: Level-1 adjacency on the broadcast LAN"          sh -c 'docker exec frr-isis vtysh -c "show isis neighbor" | grep -Eq "go-router +eth1 +1 +Up"'
wait_for 60 "FRR: Level-2 adjacency on the broadcast LAN"          sh -c 'docker exec frr-isis vtysh -c "show isis neighbor" | grep -Eq "go-router +eth1 +2 +Up"'
wait_for 60 "FRR: go-router is the DIS (pseudonode LSP in both levels)" sh -c '[ "$(docker exec frr-isis vtysh -c "show isis database" | grep -c "go-router.02-00")" = 2 ]'
check "FRR: it is not the DIS on either level" sh -c '[ "$(docker exec frr-isis vtysh -c "show isis interface detail" | grep -c "is not DIS")" = 2 ]'
check "go-router: elected DIS on the LAN, both levels" sh -c 'docker exec go-router bgprouter cli -c "show isis interface" | grep -Eq "lan +L1L2 .*L1: go-router.02 \(self\), L2: go-router.02 \(self\)"'
check "go-router: three adjacencies Up (L2 p2p, L1 and L2 LAN)" sh -c '[ "$(docker exec go-router bgprouter cli -c "show isis neighbors" | grep -c " UP ")" = 3 ]'
check "go-router: area and domain authentication active" sh -c '[ "$(docker exec go-router bgprouter cli -c "show isis summary" | grep -c "authentication md5")" = 2 ]'
check "go-router: Level-1 route over the LAN preferred" sh -c 'docker exec go-router ip route | grep -q "192.168.3.0/24 via 10.91.5.3.*proto isis"'
check "go-router: IS-IS database decodes (hostname TLV)" sh -c 'docker exec go-router bgprouter cli -c "show isis database detail" | grep -q "Hostname: frr-isis"'

fi

if section bgp-features "BGP peer-group, default-originate and aggregate (vs FRR)"; then
need
wait_for 60 "FRR received the default route from go-router (default-originate via peer-group)" sh -c 'docker exec frr-bgp vtysh -c "show ip bgp 0.0.0.0/0" | grep -q "^  65001"'
wait_for 60 "FRR received aggregate 192.168.0.0/16 with ATOMIC_AGGREGATE" sh -c 'docker exec frr-bgp vtysh -c "show ip bgp 192.168.0.0/16" | grep -q "atomic-aggregate"'
check "go-router: neighbor inherited maximum-prefix from its peer group" sh -c 'docker exec go-router bgprouter cli -c "show running-config" | grep -q "neighbor UPSTREAM maximum-prefix 5000"'
check "go-router: peer-group membership in the configuration" sh -c 'docker exec go-router bgprouter cli -c "show running-config" | grep -q "neighbor 10.91.1.3 peer-group UPSTREAM"'
check "session timers: keepalive from the peer group negotiated" sh -c 'docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2 json" | grep -q "\"bgpTimerHoldTimeMsecs\":30000"'

check "BGP graceful restart capability exchanged (FRR view)" sh -c 'docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2" | grep -q "Graceful Restart Capability: advertised and received"'
check "BGP End-of-RIB received by FRR" sh -c 'docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2" | grep -q "End-of-RIB received: IPv4 Unicast"'

fi

if section ospf "OSPF authentication and ECMP-capable SPF (vs FRR)"; then
need
check "FRR: OSPF interface uses MD5 authentication" sh -c 'docker exec frr-ospf vtysh -c "show ip ospf interface eth0" | grep -qi "Cryptographic authentication"'
check "FRR: OSPF neighbor Full through MD5 authentication" sh -c 'docker exec frr-ospf vtysh -c "show ip ospf neighbor" | grep -q "Full"'

fi

if section ospf-area "OSPF multi-area: ABR with area 1 (vs FRR)"; then
need
wait_for 60 "FRR: second OSPF adjacency (area 1) Full" sh -c '[ "$(docker exec frr-ospf vtysh -c "show ip ospf neighbor" | grep -c Full)" = 2 ]'
check "go-router: is an area border router" sh -c 'docker exec go-router bgprouter cli -c "show ip ospf" | grep -q "area border"'
wait_for 30 "go-router learned FRR area-1 prefix 192.168.22.1" sh -c 'docker exec go-router ip route | grep -q "192.168.22.1 via 10.91.6.3.*proto ospf"'
check "go-router: area 1 interface listed in area 0.0.0.1" sh -c 'docker exec go-router bgprouter cli -c "show ip ospf interface" | grep -q "Area 0.0.0.1"'
# In FRR's database and not withdrawn: a withdrawn LSA has age 3600, and FRR goes on listing
# it for up to a minute.
export LIVE95='docker exec frr-ospf vtysh -c "show ip ospf database summary 10.95.0.0 adv-router 10.255.0.1" | grep "LS age:" | grep -qv "LS age: 3600"'
wait_for 30 "FRR: our type 3 summary of 10.95.0.0/24 in area 1" sh -c "$LIVE95"
docker exec go-router bgprouter cli -c "configure terminal" -c "ip prefix-list NO-95 seq 5 deny 10.95.0.0/24" -c "ip prefix-list NO-95 seq 10 permit 0.0.0.0/0 le 32" \
  -c "router ospf 1" -c "area 1 filter-list prefix NO-95 in" -c "end" >/dev/null 2>&1
wait_for 30 "FRR: area 1 filter-list prefix in removes our summary of 10.95.0.0/24" sh -c '! sh -c "$LIVE95"'
check "FRR: other summaries from us stay (10.91.2.0/24 into area 1)" sh -c 'docker exec frr-ospf vtysh -c "show ip ospf database summary 10.91.2.0 adv-router 10.255.0.1" | grep -q "Link State ID"'
check "FRR: area 1 adjacency stays Full through the filter change" sh -c '[ "$(docker exec frr-ospf vtysh -c "show ip ospf neighbor" | grep -c Full)" = 2 ]'
docker exec go-router bgprouter cli -c "configure terminal" -c "router ospf 1" -c "no area 0.0.0.1 filter-list prefix NO-95 in" -c "exit" -c "no ip prefix-list NO-95" -c "end" >/dev/null 2>&1
wait_for 30 "FRR: summary back after removing the filter" sh -c "$LIVE95"

fi

if section options "routing protocol options (vs FRR)"; then
need
wait_for 60 "FRR-OSPF: default-information originate always metric-type 1 (E1 default)" sh -c 'docker exec frr-ospf vtysh -c "show ip ospf route" | grep -qE "E1 0\.0\.0\.0/0 "'
wait_for 60 "FRR-OSPF: IS-IS redistributed as E1 with route-map tag 77" sh -c 'docker exec frr-ospf vtysh -c "show ip ospf route" | grep -E "E1 192\.168\.3\.0/24 " | grep -q "tag: 77"'
wait_for 60 "FRR-OSPF: 10.95.0.0/24 from a network statement (passive by default)" sh -c 'docker exec frr-ospf vtysh -c "show ip ospf route" | grep -qE "^N +10\.95\.0\.0/24"'
check "go-router: ms0 is OSPF-passive through passive-interface default" sh -c 'docker exec go-router bgprouter cli -c "show ip ospf interface" | grep -A3 "^ms0" | grep -qi "passive"'
check "go-router: show ip ospf reports the default origination" sh -c 'docker exec go-router bgprouter cli -c "show ip ospf" | grep -q "Originating a default route"'
check "go-router: distance bgp 21 on eBGP routes" sh -c 'docker exec go-router bgprouter cli -c "show ip route 192.168.1.0/24" | grep -q "distance 21"'
check "go-router: show ip bgp regexp ^65002" sh -c 'o=$(docker exec go-router bgprouter cli -c "show ip bgp regexp ^65002"); echo "$o" | grep -q "192.168.1.0/24" || { echo "$o"; exit 1; }'
check "go-router: show ip bgp PREFIX names why the best path won" sh -c 'docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -Eq "best \((First path received|AS Path|Local Pref|Peer Type|Older Path|Router ID|MED|Origin)\)"'
# ms0's cost follows its link speed (a dummy reports 10000 Mbit/s on recent kernels, none on
# older ones, which counts as 10 Mbit/s); FRR adds its own cost 10 toward us
ms0_speed=$(docker exec go-router cat /sys/class/net/ms0/speed 2>/dev/null || echo -1)
case "$ms0_speed" in ''|-*|0) ms0_speed=10 ;; esac
ms0_cost=$((1000000 / ms0_speed)); [ "$ms0_cost" -gt 65535 ] && ms0_cost=65535; [ "$ms0_cost" -lt 1 ] && ms0_cost=1
export AUTOCOST_WANT=$((ms0_cost + 10))
docker exec go-router bgprouter cli -c "configure terminal" -c "router ospf 1" -c "auto-cost reference-bandwidth 1000000" -c "end" >/dev/null 2>&1
wait_for 30 "FRR-OSPF: auto-cost reference-bandwidth 1000000: 10.95.0.0/24 costs $AUTOCOST_WANT (ms0 at $ms0_speed Mbit/s)" sh -c 'docker exec frr-ospf vtysh -c "show ip ospf route" | grep -qE "^N +10\.95\.0\.0/24 +\[$AUTOCOST_WANT\]"'
# the OSPF link is the port with 10.91.2.2: Docker does not attach networks in a fixed order
export OSPF_IF=$(docker exec go-router ip -o -4 addr show | awk '$4 ~ /^10\.91\.2\.2\// {print $2; exit}')
check "go-router: the configured cost of the OSPF link $OSPF_IF (ip ospf cost 10) is kept" sh -c 'docker exec go-router bgprouter cli -c "show ip ospf interface" | grep -A2 "^$OSPF_IF " | grep -q "Cost: 10$"'
docker exec go-router bgprouter cli -c "configure terminal" -c "router ospf 1" -c "no auto-cost reference-bandwidth 1000000" -c "end" >/dev/null 2>&1
wait_for 30 "FRR-OSPF: back to [20] without auto-cost" sh -c 'docker exec frr-ospf vtysh -c "show ip ospf route" | grep -qE "^N +10\.95\.0\.0/24 +\[20\]"'
docker exec go-router bgprouter cli -c "configure terminal" -c "router isis" -c "redistribute bgp metric 500" -c "end" >/dev/null 2>&1
wait_for 30 "FRR-ISIS: redistribute bgp metric 500 (500 + link 10)" sh -c 'docker exec frr-isis vtysh -c "show ip route 192.168.1.0/24" | grep -q "metric 510"'
check "IS-IS adjacency stays Up through the redistribute change" sh -c 'docker exec frr-isis vtysh -c "show isis neighbor" | grep -q "go-router.*Up"'
docker exec go-router bgprouter cli -c "configure terminal" -c "router isis" -c "redistribute bgp" -c "end" >/dev/null 2>&1
wait_for 30 "FRR-ISIS: back to metric 20 without the option" sh -c 'docker exec frr-isis vtysh -c "show ip route 192.168.1.0/24" | grep -q "metric 20"'
export GSHUT_PREF=$(docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -om1 "localpref [0-9]*")
docker exec go-router bgprouter cli -c "configure terminal" -c "router bgp 65001" -c "bgp graceful-shutdown" -c "end" >/dev/null 2>&1
wait_for 20 "FRR: bgp graceful-shutdown marks our routes (GRACEFUL_SHUTDOWN community)" sh -c 'docker exec frr-bgp vtysh -c "show ip bgp 172.16.0.0/24" | grep -q "graceful-shutdown"'
check "go-router: graceful-shutdown sets local preference 0 on eBGP routes in" sh -c 'docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -q "localpref 0"'
docker exec go-router bgprouter cli -c "configure terminal" -c "router bgp 65001" -c "no bgp graceful-shutdown" -c "end" >/dev/null 2>&1
wait_for 20 "FRR: community gone after no bgp graceful-shutdown" sh -c '! docker exec frr-bgp vtysh -c "show ip bgp 172.16.0.0/24" | grep -q "graceful-shutdown"'
wait_for 20 "go-router: local preference back after no bgp graceful-shutdown ($GSHUT_PREF)" sh -c 'case $GSHUT_PREF in ""|"localpref 0") exit 1 ;; esac; docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -qE "$GSHUT_PREF([^0-9]|$)"'

fi

if section nexthops "next hops reached through BGP routes"; then
# frr-bgp announces 198.18.7.0/24 with next hop 192.168.1.1, which only its other BGP
# route 192.168.1.0/24 covers; static routes in the main table and (nexthop-vrf default)
# in VRF red go through the same address, IPv4 and IPv6
docker exec frr-bgp vtysh -c "configure terminal" -c "ip route 198.18.7.0/24 Null0" -c "ip prefix-list REC permit 198.18.7.0/24" \
  -c "route-map TO-GO permit 5" -c "match ip address prefix-list REC" -c "set ip next-hop 192.168.1.1" -c "exit" \
  -c "router bgp 65002" -c "address-family ipv4 unicast" -c "network 198.18.7.0/24" -c "end" >/dev/null 2>&1
docker exec go-router bgprouter cli -c "configure terminal" -c "ip route 198.18.8.0 255.255.255.0 192.168.1.1" \
  -c "ip route vrf red 198.18.9.0 255.255.255.0 192.168.1.1 nexthop-vrf default" \
  -c "ipv6 route vrf red 2001:db8:9::/48 2001:db8:1::1 nexthop-vrf default" -c "end" >/dev/null 2>&1
rec_in() { # the four routes are in the kernel through frr-bgp's address on the link
  docker exec go-router ip route show 198.18.7.0/24 | grep -q "via 10.91.1.3 .*proto bgp" &&
  docker exec go-router ip route show 198.18.8.0/24 | grep -q "via 10.91.1.3 .*proto static" &&
  docker exec go-router ip route show vrf red 198.18.9.0/24 | grep -q "via 10.91.1.3 .*proto static" &&
  docker exec go-router ip -6 route show vrf red 2001:db8:9::/48 | grep -q "via fd00:91:1::3 .*proto static"
}
rec_out() { # and none of them is, whatever default routes there are
  [ -z "$(docker exec go-router sh -c 'ip route show 198.18.7.0/24; ip route show 198.18.8.0/24; ip route show vrf red 198.18.9.0/24')" ]
}
wait_for 60 "BGP over BGP, static over BGP, nexthop-vrf over BGP (IPv4 and IPv6) in the kernel" rec_in
check "go-router: the next hop is still 192.168.1.1 in the BGP table, and accessible" sh -c 'docker exec go-router bgprouter cli -c "show ip bgp 198.18.7.0/24" | grep "192.168.1.1" | grep -vq inaccessible'
docker exec frr-bgp vtysh -c "configure terminal" -c "router bgp 65002" -c "address-family ipv4 unicast" -c "no network 192.168.1.0/24" -c "end" >/dev/null 2>&1
wait_for 30 "the covering BGP route is withdrawn: the routes over it leave the kernel" rec_out
check "go-router: the BGP path is kept as inaccessible" sh -c 'docker exec go-router bgprouter cli -c "show ip bgp 198.18.7.0/24" | grep -q "inaccessible"'
docker exec frr-bgp vtysh -c "configure terminal" -c "router bgp 65002" -c "address-family ipv4 unicast" -c "network 192.168.1.0/24" -c "end" >/dev/null 2>&1
wait_for 30 "the covering BGP route returns: so do they" rec_in
docker exec go-router bgprouter cli -c "configure terminal" -c "no ip route 198.18.8.0 255.255.255.0 192.168.1.1" \
  -c "no ip route vrf red 198.18.9.0 255.255.255.0" -c "no ipv6 route vrf red 2001:db8:9::/48" -c "end" >/dev/null 2>&1
docker exec frr-bgp vtysh -c "configure terminal" -c "router bgp 65002" -c "address-family ipv4 unicast" -c "no network 198.18.7.0/24" -c "end" \
  -c "configure terminal" -c "no route-map TO-GO permit 5" -c "no ip prefix-list REC" -c "no ip route 198.18.7.0/24 Null0" -c "end" >/dev/null 2>&1
wait_for 30 "all of it is gone after the configuration" rec_out
fi

if section ospf6 "OSPFv3 (vs FRR ospf6d)"; then
wait_for 90 "FRR: OSPFv3 neighbor Full" sh -c 'docker exec frr-ospf vtysh -c "show ipv6 ospf6 neighbor" | grep -q "10.255.0.1.*Full"'
wait_for 60 "go-router: OSPFv3 neighbor Full" sh -c 'docker exec go-router bgprouter cli -c "show ipv6 ospf neighbor" | grep -q "10.91.2.3.*FULL"'
wait_for 60 "go-router learned FRR loopback 2001:db8:2::/64 via OSPFv3" sh -c 'docker exec go-router ip -6 route | grep -q "2001:db8:2::/64 via fe80.*proto"'
wait_for 60 "go-router OSPFv3 route in the RIB" sh -c 'docker exec go-router bgprouter cli -c "show ipv6 route ospf" | grep -q "2001:db8:2::/64"'
wait_for 60 "FRR learned an OSPFv3 external route from go-router (redistributed BGP)" sh -c 'docker exec frr-ospf vtysh -c "show ipv6 ospf6 route" | grep -q "E2"'
check "FRR: OSPFv3 database holds go-router's router LSA" sh -c 'docker exec frr-ospf vtysh -c "show ipv6 ospf6 database" | grep -q "10.255.0.1"'
wait_for 60 "FRR: OSPFv3 default route from go-router (default-information originate always)" sh -c 'docker exec frr-ospf vtysh -c "show ipv6 ospf6 route" | grep -q "::/0"'

fi

if section stability "stability"; then
need
# the section before may have changed routes that IS-IS redistributes: that LSP is generated
# within a second and sent again after five if it was lost. What comes later is churn.
sleep 6
s1=$(docker exec frr-isis vtysh -c "show isis database" | awk '/go-router/{print $3}' | tr '\n' ' ')
sleep 10
s2=$(docker exec frr-isis vtysh -c "show isis database" | awk '/go-router/{print $3}' | tr '\n' ' ')
check "IS-IS LSP not churning ($s1 -> $s2)" test "$s1" = "$s2"

fi

if section mcast-bgp "BGP multicast address families (SAFI 2) vs FRR"; then
need
# FRR 10.2 will not originate a locally sourced multicast route in this lab (it marks
# the 0.0.0.0 next hop inaccessible), so only the go-router -> FRR direction is checked.
wait_for 30 "FRR learned go-router's IPv4 multicast route" sh -c 'docker exec frr-bgp vtysh -c "show bgp ipv4 multicast" | grep -q "172.16.50.0/24"'
wait_for 30 "FRR learned go-router's IPv6 multicast route" sh -c 'docker exec frr-bgp vtysh -c "show bgp ipv6 multicast" | grep -q "2001:db8:172:50::/64"'
check "FRR installed the multicast route in its RPF table" sh -c 'docker exec frr-bgp vtysh -c "show ip rpf" | grep -q "172.16.50.0/24"'
check "go-router: multicast session family negotiated" sh -c 'docker exec go-router bgprouter cli -c "show bgp ipv4 multicast summary" | grep -q "10.91.1.3"'
check "multicast routes are not in the unicast table" sh -c '! docker exec frr-bgp vtysh -c "show bgp ipv4 unicast" | grep -q "172.16.50.0/24"'

fi

if section pim "PIM-SM and IGMP (vs FRR pimd)"; then
need
# msrc (10.95.0.100) sits behind the go-router, mrcv (10.96.0.100) behind FRR. Group range
# 239.9/16 has its RP on the go-router; 239.8/16 has its RP on FRR, so the go-router (first-hop
# router) registers the source.
wait_for 60 "go-router: PIM neighbor FRR" sh -c 'docker exec go-router bgprouter cli -c "show ip pim neighbor" | grep -q "10.91.2.3"'
wait_for 30 "FRR: PIM neighbor go-router" sh -c 'docker exec frr-ospf vtysh -c "show ip pim neighbor" | grep -q "10.91.2.2"'
docker exec -i frr-ospf sh -c 'cat > /tmp/recv.py' <<'EOF'
import socket, struct, sys, time
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
for g in ("239.9.9.9", "239.8.8.8"):
    s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton(g) + socket.inet_aton("10.96.0.100"))
cnt = {}
end = time.time() + 150
while time.time() < end:
    s.settimeout(1)
    try:
        d = s.recv(2048)
    except socket.timeout:
        continue
    dst = socket.inet_ntoa(d[16:20])
    if d[20] == 8 and dst.startswith("239."):
        cnt[dst] = cnt.get(dst, 0) + 1
        open("/tmp/mrcv.out", "w").write("".join("%s %d\n" % kv for kv in cnt.items()))
EOF
docker exec frr-ospf sh -c 'pkill -f /tmp/recv.py; rm -f /tmp/mrcv.out' >/dev/null 2>&1
docker exec -d frr-ospf ip netns exec mrcv python3 /tmp/recv.py
sleep 3
wait_for 30 "go-router: IGMP membership from the receiver reaches FRR (FRR sees group)" sh -c 'docker exec frr-ospf vtysh -c "show ip igmp groups" | grep -q "239.9.9.9"'
docker exec -d go-router ip netns exec msrc ping -I 10.95.0.100 -t 8 -c 150 -i 0.5 -q 239.9.9.9
docker exec -d go-router ip netns exec msrc ping -I 10.95.0.100 -t 8 -c 150 -i 0.5 -q 239.8.8.8
rcvd() { docker exec frr-ospf sh -c "grep \"^$1 \" /tmp/mrcv.out" | awk '{exit !($2 >= 4)}'; }
wait_for 90 "receiver behind FRR gets 239.9.9.9 (RP on go-router)" rcvd 239.9.9.9
wait_for 90 "receiver behind FRR gets 239.8.8.8 (RP on FRR: go-router registers the source)" rcvd 239.8.8.8
wait_for 30 "go-router: (S,G) state for 239.9.9.9 in the mroute table" sh -c 'docker exec go-router bgprouter cli -c "show ip mroute" | grep -q "(10.95.0.100, 239.9.9.9)"'
check "go-router: (*,G) for 239.9.9.9 has FRR as a downstream receiver" sh -c 'docker exec go-router bgprouter cli -c "show ip mroute" | grep -A4 "(\*, 239.9.9.9)" | grep -q "Outgoing"'
check "go-router: first-hop router state for 239.8.8.8" sh -c 'docker exec go-router bgprouter cli -c "show ip mroute" | grep -q "(10.95.0.100, 239.8.8.8)"'
check "FRR: (S,G) for 239.9.9.9 in the mroute table" sh -c 'docker exec frr-ospf vtysh -c "show ip mroute" | grep -q "239.9.9.9"'
check "FRR: kernel forwarding entry exists" sh -c 'docker exec frr-ospf sh -c "grep -q . /proc/net/ip_mr_cache"'
check "go-router: kernel multicast forwarding cache is populated" sh -c 'docker exec go-router sh -c "[ \$(wc -l < /proc/net/ip_mr_cache) -gt 1 ]"'
# stop the receiver and the senders, so that a later run starts from nothing
docker exec frr-ospf sh -c 'pkill -f /tmp/recv.py; rm -f /tmp/recv.py /tmp/mrcv.out' >/dev/null 2>&1
docker exec go-router sh -c 'pkill -f "ping -I 10.95.0.100"' >/dev/null 2>&1

fi

if section logs "router and FRR logs"; then
_stall_from=0 # the logs are of the whole run, so a failure is compared with all of its stalls
# Only the known lab warnings may appear (read-only /proc/sys, no kernel MPLS,
# BFD multihop source); anything else at WARN/ERROR, or a panic, is a failure.
check "go-router log: no unexpected WARN/ERROR lines" sh -c '! docker logs go-router 2>&1 | grep -E "level=(WARN|ERROR)" | grep -vE "msg=sysctl|CONFIG_MPLS_ROUTING|bfd multihop needs local-address|bfd down|session down|maximum-prefix|disrupts\" unit=\"?(vrf-device green|vrf green|vrf-leak)"'
check "go-router log: no panic or goroutine dump" sh -c '! docker logs go-router 2>&1 | grep -E "^panic:|goroutine [0-9]+ [[]"'
for c in frr-bgp frr-ospf frr-isis frr-evpn; do
  check "$c log: no crashed daemon or assertion" sh -c "! docker logs $c 2>&1 | grep -iE 'crashed|assert|SIGSEGV|core dumped|restarting'"
done
check "frr-bgp log: no rejected or malformed BGP messages" sh -c '! docker logs frr-bgp 2>&1 | grep -E "BGP:.*(NOTIFICATION|malformed|Attribute|bad )"'

fi

if section bgp-security "BGP TCP MD5 and TTL security (vs FRR)"; then
need
check "FRR: BGP session with MD5 password and ttl-security is Established" sh -c 'docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2" | grep -q "BGP state = Established"'
check "go-router: unsigned TCP connection to FRR's BGP port is refused (MD5 enforced)" sh -c '! docker exec go-router nc -w 3 10.91.1.3 179 </dev/null'
check "go-router: neighbor has ttl-security and password in its configuration" sh -c 'docker exec go-router bgprouter cli -c "show running-config" | grep -q "neighbor 10.91.1.3 ttl-security hops 1"'

fi

if section bfd "BFD (vs FRR bfdd): BGP, OSPFv2 and OSPFv3 clients"; then
need
# GTSM probes both modes. Only the multihop session tracks FRR.
wait_for 60 "go-router: BFD session to frr-bgp (10.91.1.3) is up" sh -c 'docker exec go-router bgprouter cli -c "show bfd peers" | grep -F -A4 "peer 10.91.1.3 multihop " | grep -q "Status: up"'
wait_for 60 "go-router: BFD session to frr-ospf (10.91.2.3) is up (OSPFv2 client)" sh -c 'docker exec go-router bgprouter cli -c "show bfd peers brief" | grep -q "10.91.2.3.*up"'
wait_for 60 "go-router: BFD session to frr-ospf link-local (OSPFv3 client) is up" sh -c 'docker exec go-router bgprouter cli -c "show bfd peers brief" | grep -q "fe80.*up"'
wait_for 60 "FRR: bfdd sees go-router up (frr-bgp)" sh -c 'docker exec frr-bgp vtysh -c "show bfd peers brief" | grep -q "10.91.1.2.*up"'
check "FRR learned go-router's 200 ms timers" sh -c 'docker exec frr-bgp vtysh -c "show bfd peers" | grep -A24 "peer 10.91.1.2 " | grep -A4 "Remote timers" | grep -q "Transmission interval: 200ms"'
check "FRR BGP neighbor reports BFD up (multihop session, as FRR uses with ttl-security)" sh -c 'docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2" | grep -A3 "BFD:" | grep -qi "Status: Up"'
check "go-router counters show traffic both ways" sh -c 'docker exec go-router bgprouter cli -c "show bfd peers counters" | grep "Control packet input" | grep -vq ": 0 packets"'
wait_for 30 "static route with BFD (10.99.0.0/24 via frr-bgp) installed once the session is up" sh -c 'docker exec go-router ip route | grep -q "^10.99.0.0/24 via 10.91.1.3"'
echo "-- peers freeze (docker pause): BFD must beat the BGP hold time (30 s) and OSPF dead interval (40 s)"
docker pause frr-bgp frr-ospf >/dev/null
wait_for 5 "go-router: BFD to frr-bgp down within 5 s" sh -c 'docker exec go-router bgprouter cli -c "show bfd peers" | grep -F -A4 "peer 10.91.1.3 multihop " | grep -q "Status: down"'
check "go-router: BGP session to frr-bgp reset by BFD (not waiting for the hold timer)" sh -c '! docker exec go-router bgprouter cli -c "show bgp neighbors 10.91.1.3" | grep -q "BGP state = Established"'
wait_for 5 "go-router: BFD static route withdrawn while the next hop is frozen" sh -c '! docker exec go-router ip route | grep -q "^10.99.0.0/24"'
wait_for 5 "go-router: OSPF neighbor 10.91.2.3 (backbone) dropped by BFD" sh -c '! docker exec go-router bgprouter cli -c "show ip ospf neighbor" | grep -E " 10\.91\.2\.3 +eth[0-9]+$" | grep -q FULL'
docker unpause frr-bgp frr-ospf >/dev/null
wait_for 90 "BFD static route is back" sh -c 'docker exec go-router ip route | grep -q "^10.99.0.0/24 via 10.91.1.3"'
wait_for 90 "BFD sessions recover" sh -c 'docker exec go-router bgprouter cli -c "show bfd peers" | grep -F -A4 "peer 10.91.1.3 multihop " | grep -q "Status: up"'
wait_for 90 "BGP session recovers" sh -c 'docker exec go-router bgprouter cli -c "show bgp neighbors 10.91.1.3" | grep -q "BGP state = Established"'
wait_for 90 "OSPF neighbor recovers" sh -c 'docker exec go-router bgprouter cli -c "show ip ospf neighbor" | grep -E " 10\.91\.2\.3 +eth[0-9]+$" | grep -q FULL'

fi

if section bgp-af "BGP address-family activation (vs FRR)"; then
need
# lab/gorouter.json predates activation states: it is converted to explicit ones that keep the families
check "go-router: converted configuration writes bgp default ipv4-unicast" sh -c 'docker exec go-router bgprouter cli -c "show running-config" | grep -q "^ bgp default ipv4-unicast$"'
check "go-router: EVPN-only neighbor is deactivated in IPv4 unicast" sh -c 'docker exec go-router bgprouter cli -c "show running-config" | grep -A20 "^ address-family ipv4 unicast" | grep -q "^  no neighbor 10.91.4.3 activate$"'
check "FRR-EVPN: session carries L2VPN EVPN only (no IPv4 unicast)" sh -c '! docker exec frr-evpn vtysh -c "show bgp neighbor 10.91.4.2" | grep -q "IPv4 Unicast: advertised and received"'
check "FRR-BGP: IPv6 unicast negotiated as before the conversion" sh -c 'docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2" | grep -q "IPv6 Unicast: advertised and received"'
echo "-- no neighbor 10.91.1.3 activate in IPv6 unicast (the peer group activates it): session reset, IPv6 routes gone both ways"
docker exec go-router bgprouter cli -c "configure terminal" -c "router bgp 65001" -c "address-family ipv6 unicast" -c "no neighbor 10.91.1.3 activate" -c "end" >/dev/null 2>&1
wait_for 60 "FRR-BGP: IPv6 unicast no longer negotiated, session Established" sh -c 'docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2" | grep -q "BGP state = Established" && ! docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2" | grep -q "IPv6 Unicast: advertised and received"'
wait_for 30 "FRR-BGP: no IPv6 unicast routes from go-router" sh -c '! docker exec frr-bgp vtysh -c "show bgp ipv6 unicast" | grep -q "2001:db8:172::/64"'
wait_for 30 "go-router: no IPv6 unicast routes from FRR" sh -c '! docker exec go-router bgprouter cli -c "show bgp ipv6 unicast" | grep -q "2001:db8:1::/64"'
wait_for 30 "IPv4 unicast still exchanged" sh -c 'docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -q "10.91.1.3"'
check "go-router: deactivation kept in the configuration" sh -c 'docker exec go-router bgprouter cli -c "show running-config" | grep -A12 "^ address-family ipv6 unicast" | grep -q "^  no neighbor 10.91.1.3 activate$"'
check "go-router: neighbor shows configured families without IPv6 unicast" sh -c 'docker exec go-router bgprouter cli -c "show ip bgp neighbors 10.91.1.3" | grep "Address families configured" | grep -v -q "ipv6-unicast"'
check "go-router log: the reset names the family" sh -c 'docker logs go-router 2>&1 | grep "address families changed" | grep -q -- "-ipv6"'
echo "-- and out of IPv4 unicast: the session keeps the VPN and multicast families"
docker exec go-router bgprouter cli -c "configure terminal" -c "router bgp 65001" -c "address-family ipv4 unicast" -c "no neighbor 10.91.1.3 activate" -c "end" >/dev/null 2>&1
wait_for 60 "FRR-BGP: session Established without IPv4 unicast, with VPNv4" sh -c 'o=$(docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2"); echo "$o" | grep -q "BGP state = Established" && ! echo "$o" | grep -q "IPv4 Unicast: advertised and received" && echo "$o" | grep -q "IPv4 VPN: advertised and received"'
wait_for 30 "go-router: no IPv4 unicast routes from FRR" sh -c '! docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -q "10.91.1.3"'
echo "-- activated again"
docker exec go-router bgprouter cli -c "configure terminal" -c "router bgp 65001" -c "address-family ipv4 unicast" -c "neighbor 10.91.1.3 activate" -c "exit-address-family" \
  -c "address-family ipv6 unicast" -c "neighbor 10.91.1.3 activate" -c "end" >/dev/null 2>&1
wait_for 60 "FRR-BGP: IPv4 and IPv6 unicast negotiated again" sh -c 'o=$(docker exec frr-bgp vtysh -c "show bgp neighbor 10.91.1.2"); echo "$o" | grep -q "IPv4 Unicast: advertised and received" && echo "$o" | grep -q "IPv6 Unicast: advertised and received"'
wait_for 60 "routes of both families back" sh -c 'docker exec go-router bgprouter cli -c "show ip bgp 192.168.1.0/24" | grep -q "10.91.1.3" && docker exec frr-bgp vtysh -c "show bgp ipv6 unicast" | grep -q "2001:db8:172::/64"'
check "go-router: no deactivation left" sh -c '! docker exec go-router bgprouter cli -c "show running-config" | grep -q "no neighbor 10.91.1.3 activate"'

fi

lab_end

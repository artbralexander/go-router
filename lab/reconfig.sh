#!/usr/bin/env bash
# Changes the configuration of a converged, forwarding lab and checks what each change
# disturbed: sessions and adjacencies (counters on the FRR side), routes (kernel route
# monitors), traffic (continuous pings), rollback and leaks.
# Usage: bash lab/reconfig.sh
# Run it from the repo root on a fresh lab: `docker compose up -d --build --force-recreate`.
export MSYS_NO_PATHCONV=1
pass=0; fail=0
. "$(dirname "$0")/watch.sh"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"; stall_stop' EXIT
ok() { echo "  PASS  $1"; pass=$((pass+1)); }
no() { echo "  FAIL  $1"; fail=$((fail+1)); stall_report; }
check() { # name, command...
  local name=$1; shift
  if "$@" >/dev/null 2>&1; then ok "$name"; else no "$name"; fi
}
wait_for() { # timeout, name, command...
  local t=$1 name=$2; shift 2
  for ((i=0; i<t; i++)); do "$@" >/dev/null 2>&1 && break; sleep 1; done
  check "$name" "$@"
}
same() { # name, before, after
  if [ "$2" = "$3" ]; then ok "$1"; else no "$1"; diff <(echo "$2") <(echo "$3") | sed 's/^/        /'; fi
}

cli() { docker exec go-router bgprouter cli "$@" 2>&1; }
# refused OUTPUT: a % line that is not one of the two notes a successful session prints
refused() { grep '^ *%' <<<"$1" | grep -qvE 'differs from the saved one|Uncommitted changes discarded'; }
# conf LINE... applies configuration lines in one configure session and fails if any is
# refused (the CLI reports errors on lines starting with %).
conf() {
  local args=(-c "configure terminal") l out
  for l in "$@"; do args+=(-c "$l"); done
  out=$(cli "${args[@]}" -c end)
  if refused "$out"; then echo "$out"; return 1; fi
}
change() { # name, line...
  local name=$1; shift
  local out
  if out=$(conf "$@"); then ok "apply: $name"; else no "apply: $name"; echo "$out" | sed 's/^/        /'; fi
  sleep 1
}

# ---- what must not move -----------------------------------------------------------
frr() { local c=$1; shift; docker exec "$c" vtysh -c "$*"; }
bgp_counters() { # container, peer
  frr "$1" "show bgp neighbor $2 json" | grep -oE '"connections(Established|Dropped)":[0-9]+' | tr '\n' ' '
}
ospf_counters() { # area
  frr frr-ospf "show ip ospf neighbor detail json" | tr -d ' \n' |
    grep -oE '"areaId":"'"$1"'"[^}]*?"stateChangeCounter":[0-9]+' | grep -oE '"stateChangeCounter":[0-9]+'
}
isis_counters() { # interface of frr-isis
  frr frr-isis "show isis neighbor detail" | awk -v want="$1," '
    /Interface:/ { on = ($2 == want); level = $4 } on && /Adjacency flaps:/ { print level, $3 }'
}
bfd_counters() { # container
  frr "$1" "show bfd peers counters json" | grep -oE '"(peer|session-down)":("[^"]*"|[0-9]+)' | paste -sd' ' -
}
# one line per adjacency; a reset changes its line
snapshot() {
  echo "bgp frr-bgp: $(bgp_counters frr-bgp 10.91.1.2)"
  echo "bgp frr-evpn: $(bgp_counters frr-evpn 10.91.4.2)"
  echo "ospf area 0: $(ospf_counters 0.0.0.0)"
  echo "ospf area 1: $(ospf_counters 0.0.0.1)"
  echo "isis p2p: $(isis_counters eth0 | paste -sd' ' -)"
  echo "isis lan: $(isis_counters eth1 | paste -sd' ' -)"
  echo "bfd frr-bgp: $(bfd_counters frr-bgp)"
  echo "bfd frr-ospf: $(bfd_counters frr-ospf)"
}
pim_uptime() {
  frr frr-ospf "show ip pim neighbor json" | grep -oE '"upTime": *"[0-9:]+"' | grep -oE '[0-9]+:[0-9]+:[0-9]+' |
    awk -F: '{print $1*3600+$2*60+$3}'
}

# ---- route monitors and packet capture --------------------------------------------
routers="go-router frr-bgp frr-ospf frr-isis"
monitor_start() {
  for c in $routers; do docker exec -d "$c" sh -c 'exec ip monitor route > /tmp/mon.route'; done
  # new connections to the peers, and the end of those that are up now (the kernel also
  # retransmits the leftovers of attempts given up at boot, which say nothing)
  local ports
  ports=$(docker exec go-router ss -Htn state established | awk '$3 ~ /:179$|:/ && $4 ~ /^10\.91\.[14]\.3:179$/ { n=split($3,a,":"); printf "%s tcp port %s", s, a[n]; s=" or" }')
  docker exec -d go-router sh -c "exec tcpdump -ni any -l '(host 10.91.1.3 or host 10.91.4.3) and ((tcp port 179 and tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn) or (tcp[tcpflags] & (tcp-fin|tcp-rst) != 0 and (${ports:-tcp port 179})))' > /tmp/mon.tcp 2>/dev/null"
  sleep 2
}
monitor_stop() {
  for c in $routers; do docker exec "$c" pkill -f "ip monitor route"; done
  docker exec go-router pkill tcpdump
}
withdrawn() { # container: routes of the lab's protocols that left its kernel table
  docker exec "$1" cat /tmp/mon.route | grep '^Deleted' |
    grep -E '(192\.168\.[123]|172\.16\.0\.|10\.200\.2\.|10\.99\.0\.|2001:db8:1::|2001:db8:2::|2001:db8:3::|2001:db8:172::|2001:db8:200:2::)'
}

# ---- continuous traffic -----------------------------------------------------------
flows="ospf-to-bgp isis-to-bgp evpn-l2 vrf-red"
flow() { # name -> container, command
  case $1 in
    ospf-to-bgp) echo "frr-ospf|ping -q -i 0.1 -I 192.168.2.1 192.168.1.1" ;;
    isis-to-bgp) echo "frr-isis|ping -q -i 0.1 -I 192.168.3.1 192.168.1.1" ;;
    evpn-l2)     echo "go-router|ip netns exec host1 ping -q -i 0.1 192.168.100.12" ;;
    vrf-red)     echo "go-router|ip netns exec host3 ping -q -i 0.1 10.200.2.10" ;;
  esac
}
traffic_start() {
  local f spec
  for f in $flows; do
    spec=$(flow $f)
    docker exec -d "${spec%%|*}" sh -c "${spec#*|} > /tmp/flow.$f 2>&1"
  done
  sleep 2
}
# traffic_stop FLOW...: stops all flows, and fails each named one that lost more than the
# packet still in flight
traffic_stop() {
  local f spec c must=" $* " sent got
  sleep 2
  for c in frr-ospf frr-isis go-router; do docker exec "$c" pkill -INT -x ping; done
  sleep 1
  for f in $flows; do
    spec=$(flow $f); c=${spec%%|*}
    read -r sent got < <(docker exec "$c" cat /tmp/flow.$f |
      awk -F, '/packets transmitted/ { split($1,a," "); split($2,b," "); print a[1], b[1] }')
    echo "  ....  traffic $f: sent ${sent:-?}, lost $(( ${sent:-0} - ${got:-0} ))"
    case $must in *" $f "*)
      if [ -n "$sent" ] && [ "$sent" -gt 20 ] && [ $((sent - got)) -le 1 ]; then ok "no loss: $f"; else no "no loss: $f"; fi ;;
    esac
  done
}

logmark() { docker logs go-router 2>&1 | wc -l; }
disruptions() { # since-line
  docker logs go-router 2>&1 | tail -n +$(($1 + 1)) | grep 'configuration change disrupts' | grep -oE 'unit=("[^"]*"|[^ ]+)' | sort | uniq -c
}
goroutines() { cli -c "show processes" | grep -oE 'Goroutines: [0-9]+' | grep -oE '[0-9]+'; }
fds() { docker exec go-router sh -c 'ls /proc/$(pidof bgprouter)/fd | wc -l'; }
running() { cli -c "show running-config"; }

stall_start frr-bgp
frr_race_check frr-bgp 10.91.1.2 || { stall_stop; exit 2; }
echo "== converged and forwarding =="
wait_for 90 "BGP sessions Established"  sh -c '[ "$(docker exec go-router bgprouter cli -c "show bgp summary" | grep -cE "^10\.91\.(1|4)\.3 .*[0-9]+:[0-9]+:[0-9]+ +[0-9]")" -ge 2 ]'
wait_for 90 "OSPF adjacencies Full"     sh -c '[ "$(docker exec frr-ospf vtysh -c "show ip ospf neighbor" | grep -c "10.255.0.1.*Full")" = 2 ]'
wait_for 90 "IS-IS adjacencies Up"      sh -c '[ "$(docker exec frr-isis vtysh -c "show isis neighbor" | grep -c "go-router.*Up")" = 3 ]'
wait_for 60 "OSPF side -> BGP side"     docker exec frr-ospf ping -c1 -W1 -I 192.168.2.1 192.168.1.1
wait_for 60 "IS-IS side -> BGP side"    docker exec frr-isis ping -c1 -W1 -I 192.168.3.1 192.168.1.1
wait_for 60 "EVPN L2 host1 -> host2"    docker exec go-router ip netns exec host1 ping -c1 -W1 192.168.100.12
wait_for 60 "VRF red host3 -> host4"    docker exec go-router ip netns exec host3 ping -c1 -W1 10.200.2.10
wait_for 60 "BFD sessions up"           sh -c '[ "$(docker exec go-router bgprouter cli -c "show bfd peers brief" | grep -cw up)" -ge 3 ]'
sleep 15

# ---- 1: changes that must not disturb anything ------------------------------------
echo "== changes that must disturb nothing =="
startcfg=$(running)
stall_mark; before=$(snapshot); pim1=$(pim_uptime); mark=$(logmark); t0=$SECONDS
monitor_start; traffic_start

change "hostname" "hostname pe-reconfig"
change "interface description" "interface 10.91.2.2" "description uplink to frr-ospf"

change "static route added" "ip route 10.50.0.0 255.255.255.0 10.91.1.3"
check "static route is in the kernel" sh -c 'docker exec go-router ip route | grep -q "^10.50.0.0/24 via 10.91.1.3"'
change "static route removed" "no ip route 10.50.0.0 255.255.255.0 10.91.1.3"
check "static route left the kernel" sh -c '! docker exec go-router ip route | grep -q "^10.50.0.0/24"'

change "BGP neighbor added" "router bgp 65001" "neighbor 10.91.1.50 remote-as 65050"
check "new neighbor listed" sh -c 'docker exec go-router bgprouter cli -c "show bgp summary" | grep -q "^10.91.1.50"'
change "BGP neighbor removed" "router bgp 65001" "no neighbor 10.91.1.50"
check "removed neighbor gone" sh -c '! docker exec go-router bgprouter cli -c "show bgp summary" | grep -q "^10.91.1.50"'

change "BGP redistribute connected" "router bgp 65001" "address-family ipv4 unicast" "redistribute connected"
wait_for 20 "FRR learned a connected route" sh -c 'docker exec frr-bgp vtysh -c "show ip bgp 10.95.0.0/24" | grep -q 65001'
change "BGP redistribute connected removed" "router bgp 65001" "address-family ipv4 unicast" "no redistribute connected"
wait_for 20 "FRR saw it withdrawn" sh -c '! docker exec frr-bgp vtysh -c "show ip bgp 10.95.0.0/24" | grep -q 65001'

change "route-map" "route-map TO-FRR permit 10" "set community 65001:999 additive"
wait_for 20 "FRR sees the new community" sh -c 'docker exec frr-bgp vtysh -c "show ip bgp 172.16.0.0/24" | grep -q 65001:999'
change "route-map restored" "route-map TO-FRR permit 10" "set community 65001:100 65001:200"

change "OSPF cost" "interface 10.91.2.2" "ip ospf cost 30"
wait_for 20 "go-router reports OSPF cost 30" sh -c 'docker exec go-router bgprouter cli -c "show ip ospf interface" | grep -q "Cost: *30"'
change "OSPF cost restored" "interface 10.91.2.2" "ip ospf cost 10"

change "IS-IS metric" "interface 10.91.3.2" "isis metric 40"
wait_for 20 "go-router reports IS-IS metric 40" sh -c 'docker exec go-router bgprouter cli -c "show isis database detail" | grep -qE "(Metric: *40|metric *40| 40 )"'
change "IS-IS metric restored" "interface 10.91.3.2" "isis metric 10"

change "BFD profile timers" "bfd" "profile lab" "receive-interval 300"
change "BFD profile timers restored" "bfd" "profile lab" "receive-interval 200"

change "DHCP pool added" "ip dhcp pool ms0" "address range 10.95.0.150 10.95.0.199" "default-router 10.95.0.1"
change "DHCP pool changed" "ip dhcp pool ms0" "address range 10.95.0.150 10.95.0.160"
change "DHCP pool removed" "no ip dhcp pool ms0"

change "DNS forwarder added" "ip dns server" "ip name-server 10.91.1.3" "ip dns listen 10.95.0.1"
change "DNS forwarder removed" "no ip dns listen 10.95.0.1" "no ip name-server 10.91.1.3" "no ip dns server"

change "firewall added" "firewall" "input-policy accept" "rule input drop proto tcp dport 23"
check "rules are loaded" sh -c 'docker exec go-router nft list table inet bgprouter | grep -q "dport 23"'
change "firewall rule added" "firewall" "rule input drop proto tcp dport 25"
change "firewall removed" "no firewall"
check "rules are gone" sh -c '! docker exec go-router nft list table inet bgprouter'

change "web UI added" "ip http server 127.0.0.1:8090" "username admin secret lab-web-1"
check "web UI listens" docker exec go-router wget -qO /dev/null http://admin:lab-web-1@127.0.0.1:8090/
check "web UI refuses a wrong password" sh -c '! docker exec go-router wget -qO /dev/null http://admin:wrong@127.0.0.1:8090/'
change "web UI over HTTPS" "ip http secure-server"
check "web UI serves HTTPS" docker exec go-router wget -qO /dev/null --no-check-certificate https://admin:lab-web-1@127.0.0.1:8090/
change "web UI back to HTTP" "no ip http secure-server"
change "web UI removed" "no ip http server" "no username admin"

change "SSH server added" "username lab ssh secret labpassword1" "ip ssh server" "ip ssh port 2222"
change "SSH server removed" "no ip ssh server" "no username lab ssh"

change "GRE tunnel added" "interface Tunnel7" "tunnel mode gre ip" "tunnel source 10.91.1.2" "tunnel destination 10.91.1.3" "ip address 10.77.0.1 255.255.255.0"
check "tunnel exists" docker exec go-router ip link show Tunnel7
# a rebuilt or updated tunnel keeps its address and the routes through it
kept() { # device, address, prefix
  docker exec go-router ip -o -4 addr show dev "$1" | grep -q "$2" && docker exec go-router ip route | grep -q "^$3 "
}
change "static route through the GRE tunnel" "ip route 10.60.0.0 255.255.255.0 10.77.0.2"
change "GRE tunnel rebuilt (TTL)" "interface Tunnel7" "tunnel ttl 32"
check "the rebuilt tunnel has its address and route again" kept Tunnel7 10.77.0.1 10.60.0.0/24
change "static route through the GRE tunnel removed" "no ip route 10.60.0.0 255.255.255.0 10.77.0.2"
change "GRE tunnel removed" "no interface Tunnel7"
check "tunnel is gone" sh -c '! docker exec go-router ip link show Tunnel7'

cli -c "crypto key generate wireguard reconfig" >/dev/null
change "WireGuard interface added" "interface wg7" "ip address 10.78.0.1 255.255.255.0" "wireguard private-key reconfig" "wireguard listen-port 51999"
check "wg7 exists" docker exec go-router ip link show wg7
change "static route through WireGuard" "ip route 10.61.0.0 255.255.255.0 10.78.0.2"
change "WireGuard interface updated (port)" "interface wg7" "wireguard listen-port 51998"
check "the updated device kept its address and route" kept wg7 10.78.0.1 10.61.0.0/24
change "static route through WireGuard removed" "no ip route 10.61.0.0 255.255.255.0 10.78.0.2"
change "static route out of an interface" "ip route 10.62.0.0 255.255.255.0 wg7"
check "interface route is in the kernel" sh -c 'docker exec go-router ip route | grep -q "^10.62.0.0/24 dev wg7"'
change "static route out of an interface removed" "no ip route 10.62.0.0 255.255.255.0 wg7"
check "interface route left the kernel" sh -c '! docker exec go-router ip route | grep -q "^10.62.0.0/24"'
change "WireGuard interface removed" "no interface wg7"
check "wg7 is gone" sh -c '! docker exec go-router ip link show wg7'

change "VRF added" "vrf definition green" "rd 65001:9" "route-target both 65000:9"
check "vrf green listed" sh -c 'docker exec go-router bgprouter cli -c "show vrf" | grep -q "^green"'
change "VRF removed" "no vrf definition green"
check "vrf green gone" sh -c '! docker exec go-router bgprouter cli -c "show vrf" | grep -q "^green"'

traffic_stop $flows
monitor_stop
after=$(snapshot); pim2=$(pim_uptime)
same "no session or adjacency was reset" "$before" "$after"
check "PIM neighbor uptime kept counting" test "$pim2" -ge "$((pim1 + SECONDS - t0 - 5))"
for c in $routers; do
  w=$(withdrawn $c)
  if [ -z "$w" ]; then ok "no route withdrawn on $c"; else no "no route withdrawn on $c"; echo "$w" | head -10 | sed 's/^/        /'; fi
done
flaps=$(docker exec go-router cat /tmp/mon.tcp | grep -v '10\.91\.1\.50')
same "no BGP TCP connection was opened or closed (capture)" "" "$flaps"
d=$(disruptions $mark); echo "  ....  units the log calls disrupted:"; echo "$d" | sed 's/^/        /'
check "no protocol instance was restarted" sh -c '! echo "$1" | grep -qE "unit=\"?(bgp|ospf|ospf6|isis|evpn|pim|bfd|vrf (red|blue))\"?$"' _ "$d"
# the first firewall line turns forwarding on, and says so from then on
plain() { sed '/^hostname /d;/^ip routing$/d;/^ipv6 unicast-routing$/d;/^!$/d' <<<"$1"; }
back=$(running | sed '/^ description uplink/d')
same "running configuration is back to the start" "$(plain "$startcfg")" "$(plain "$back")"
check "running configuration shows the new hostname" sh -c 'docker exec go-router bgprouter cli -c "show running-config" | grep -q "^hostname pe-reconfig"'

# ---- 2: changes that must reset exactly one thing ---------------------------------
echo "== scoped resets =="
line() { grep "^$1:" <<<"$2"; }
scoped() { # name, before, after, lines that may change...
  local name=$1 b=$2 a=$3; shift 3
  local k
  for k in "$@"; do b=$(grep -v "^$k:" <<<"$b"); a=$(grep -v "^$k:" <<<"$a"); done
  same "$name" "$b" "$a"
}

stall_mark; before=$(snapshot); monitor_start; traffic_start
change "password on one BGP neighbor" "router bgp 65001" "neighbor 10.91.4.3 password scoped"
sleep 3
change "password removed again" "router bgp 65001" "no neighbor 10.91.4.3 password"
wait_for 90 "the EVPN session comes back" sh -c 'docker exec frr-evpn vtysh -c "show bgp neighbor 10.91.4.2 json" | grep -q "\"bgpState\":\"Established\""'
sleep 5
traffic_stop ospf-to-bgp isis-to-bgp
monitor_stop
after=$(snapshot)
check "the changed session was reset" sh -c '[ "$1" != "$2" ]' _ "$(line 'bgp frr-evpn' "$before")" "$(line 'bgp frr-evpn' "$after")"
scoped "nothing else was reset" "$before" "$after" "bgp frr-evpn"

# BFD comes, changes and goes while the session stays up, on both sides
stall_mark; before=$(snapshot); monitor_start; traffic_start
evpn_bfd() { docker exec go-router bgprouter cli -c "show bfd peers brief" | grep "10\.91\.4\.3 " | grep -cw "$1"; }
change "BFD with strict mode on a neighbor that has none" "router bgp 65001" "neighbor 10.91.4.3 bfd strict-mode"
sleep 3
check "its BFD session waits for the neighbor" test "$(evpn_bfd up)" = 0
change "BFD removed before it was ever up" "router bgp 65001" "no neighbor 10.91.4.3 bfd"
change "and added again" "router bgp 65001" "neighbor 10.91.4.3 bfd strict-mode"
docker exec frr-evpn vtysh -c "configure terminal" -c "router bgp 65004" -c "neighbor 10.91.4.2 bfd" >/dev/null 2>&1
wait_for 30 "the BFD session comes up once FRR has it too" sh -c '[ "$(docker exec go-router bgprouter cli -c "show bfd peers brief" | grep "10\.91\.4\.3 " | grep -cw up)" = 1 ]'
change "BFD profile on the neighbor" "router bgp 65001" "neighbor 10.91.4.3 bfd strict-mode profile lab"
wait_for 10 "FRR sees the profile's interval" sh -c 'docker exec frr-evpn vtysh -c "show bfd peers json" | tr -d " " | grep -q "\"remote-transmit-interval\":200"'
check "the BFD session is still up" sh -c '[ "$(docker exec go-router bgprouter cli -c "show bfd peers brief" | grep "10\.91\.4\.3 " | grep -cw up)" = 1 ]'
traffic_stop $flows
monitor_stop
after=$(snapshot)
scoped "no session was reset by BFD coming, changing and going" "$before" "$after"
same "no BGP TCP connection was opened or closed (capture)" "" "$(docker exec go-router cat /tmp/mon.tcp | grep -v '10\.91\.1\.50')"
# Removing BFD that is up. FRR 10.2.1 takes the AdminDown we send for a failure, against RFC
# 5882 section 4.2, and resets the session; when it removes its own it says Down, which is
# what a failure looks like. So what is checked is that the end does not come from us.
mark=$(logmark)
change "BFD removed from the neighbor while it is up" "router bgp 65001" "no neighbor 10.91.4.3 bfd"
docker exec frr-evpn vtysh -c "configure terminal" -c "router bgp 65004" -c "no neighbor 10.91.4.2 bfd" >/dev/null 2>&1
sleep 3
check "the BFD session is gone" sh -c '! docker exec go-router bgprouter cli -c "show bfd peers brief" | grep -q "10\.91\.4\.3 "'
ends=$(docker logs go-router 2>&1 | tail -n +$((mark + 1)) | grep 'session down.*peer=10.91.4.3' | grep -v 'received NOTIFICATION: Cease (subcode 9)')
same "we did not end the BGP session (FRR does)" "" "$ends"
wait_for 90 "the EVPN session is up" sh -c 'docker exec frr-evpn vtysh -c "show bgp neighbor 10.91.4.2 json" | grep -q "\"bgpState\":\"Established\""'
sleep 5

stall_mark; before=$(snapshot); traffic_start
change "OSPF interface made passive" "router ospf 1" "passive-interface 10.91.6.2"
sleep 3
change "OSPF interface active again" "router ospf 1" "no passive-interface 10.91.6.2"
wait_for 90 "area 1 adjacency comes back" sh -c '[ "$(docker exec frr-ospf vtysh -c "show ip ospf neighbor" | grep -c "10.255.0.1.*Full")" = 2 ]'
traffic_stop $flows
after=$(snapshot)
scoped "only the area 1 adjacency was reset" "$before" "$after" "ospf area 1"

stall_mark; before=$(snapshot); traffic_start
change "IS-IS LAN circuit made point-to-point" "interface 10.91.5.2" "isis network point-to-point"
sleep 3
change "IS-IS LAN circuit restored" "interface 10.91.5.2" "isis network broadcast"
wait_for 90 "LAN adjacencies come back" sh -c '[ "$(docker exec frr-isis vtysh -c "show isis neighbor" | grep -c "go-router.*Up")" = 3 ]'
traffic_stop ospf-to-bgp evpn-l2 vrf-red
after=$(snapshot)
scoped "only the LAN circuit was reset" "$before" "$after" "isis lan"

stall_mark; before=$(snapshot); traffic_start
change "VNI added (EVPN instance restart)" "l2vpn evpn" "vni 10200" "route-target both 65000:10200"
sleep 5
change "VNI removed" "l2vpn evpn" "no vni 10200"
sleep 10
traffic_stop ospf-to-bgp isis-to-bgp
after=$(snapshot)
scoped "EVPN changes reset no session" "$before" "$after"
wait_for 60 "EVPN L2 forwards again" docker exec go-router ip netns exec host1 ping -c2 -W1 192.168.100.12

# ---- 3: refused and failed changes ------------------------------------------------
echo "== refused and failed changes =="
sleep 5
stall_mark; before=$(snapshot); cfg=$(running); traffic_start
out=$(conf "ip route 10.0.0.0 255.0.0.0 2001:db8::1"); check "invalid static route refused" test -n "$out"
out=$(conf "ip http server 127.0.0.1:179"); rc=$?  # BGP already listens there
check "a listener that cannot start is refused" test $rc -ne 0
echo "$out" | grep '%' | head -3 | sed 's/^/        /'
out=$(cli -c "configure terminal" -c "service commit-mode" -c end)
out=$(cli -c "configure terminal" -c "ip route 10.51.0.0 255.255.255.0 10.91.1.3" -c "abort")
check "commit mode: abort leaves without applying" sh -c 'echo "$1" | grep -q "Uncommitted changes discarded"' _ "$out"
check "aborted route never installed" sh -c '! docker exec go-router ip route | grep -q "^10.51.0.0/24"'
change "commit mode: commit applies" "ip route 10.52.0.0 255.255.255.0 10.91.1.3" "commit"
check "committed route installed" sh -c 'docker exec go-router ip route | grep -q "^10.52.0.0/24"'
change "commit mode off again" "no ip route 10.52.0.0 255.255.255.0 10.91.1.3" "no service commit-mode" "commit"
traffic_stop $flows
after=$(snapshot)
same "failed changes reset nothing" "$before" "$after"
same "running configuration unchanged by failed changes" "$cfg" "$(running)"

# ---- 4: repeated changes ----------------------------------------------------------
echo "== repeated changes =="
round() {
  conf "vrf definition green" "rd 65001:9" "route-target both 65000:9" >/dev/null
  conf "router bgp 65001" "neighbor 10.91.1.50 remote-as 65050" >/dev/null
  conf "ip dns server" "ip name-server 10.91.1.3" "ip dns listen 10.95.0.1" >/dev/null
  conf "interface Tunnel7" "tunnel mode gre ip" "tunnel source 10.91.1.2" "tunnel destination 10.91.1.3" >/dev/null
  conf "ip http server 127.0.0.1:8090" "ip route 10.50.0.0 255.255.255.0 10.91.1.3" >/dev/null
  conf "no vrf definition green" >/dev/null
  conf "router bgp 65001" "no neighbor 10.91.1.50" >/dev/null
  conf "no ip dns listen 10.95.0.1" "no ip name-server 10.91.1.3" "no ip dns server" >/dev/null
  conf "no interface Tunnel7" >/dev/null
  conf "no ip http server" "no ip route 10.50.0.0 255.255.255.0 10.91.1.3" >/dev/null
}
round; sleep 5
g1=$(goroutines); f1=$(fds); l1=$(docker exec go-router ip -o link | wc -l); cfg=$(running)
stall_mark; before=$(snapshot); traffic_start
for i in $(seq 1 20); do round; done
traffic_stop $flows
sleep 10
g2=$(goroutines); f2=$(fds); l2=$(docker exec go-router ip -o link | wc -l)
echo "  ....  200 changes: goroutines $g1 -> $g2, descriptors $f1 -> $f2, links $l1 -> $l2"
check "goroutines do not grow" test "$g2" -le "$((g1 + 5))"
check "file descriptors do not grow" test "$f2" -le "$((f1 + 3))"
check "kernel links do not grow" test "$l2" -le "$l1"
after=$(snapshot)
same "200 changes reset nothing" "$before" "$after"
same "running configuration unchanged by 200 changes" "$cfg" "$(running)"
check "no component failed" sh -c '! docker exec go-router bgprouter cli -c "show processes" | grep -qE "retrying|failed"'
# the web listener that was made to fail above logs its own two errors
check "router logged no other errors or panics" sh -c '! docker logs go-router 2>&1 | grep -E "level=ERROR|panic:|DATA RACE" | grep -vE "component=web|err=\"web:"'

echo
echo "passed: $pass  failed: $fail"
stall_end
[ $fail -eq 0 ]

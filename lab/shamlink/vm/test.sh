#!/bin/sh
# Two sites of one customer in one OSPF area, with a backdoor link between them, on a VPN
# whose routers run bgprouter. Runs in namespaces: in a container (verify.sh) with EVPN type-5
# routes over VXLAN, in the VM (vm.sh) with MPLS. "test.sh evpn" or "test.sh mpls".
#
#            h1--ce1=====backdoor, cost 100=====ce2--h2        ceN: FRR, ospfd and ospf6d
#                 |                              |             area $AREA between ce1, ce2 and
#                pe1-----------p----------------pe2            their PEs, area 5 at site 3
#                              |
#                             pe3--ce3--h3
#
#   loopbacks 10.80.0.N (p: 4)   core 10.80.N.0/24   CE links 10.81.N.0/24 2001:db8:81:N::/64
#   backdoor 10.81.12.0/24 2001:db8:81:12::/64       hosts 10.82.N.10 2001:db8:82:N::10
#   sham link endpoints 10.83.0.N 2001:db8:83::N, Loopback1 in VRF red
MODE=${1:-mpls}
exec 2>&1
[ "$MODE" = mpls ] && { AREA=0; echo "=== INTERAS VM TEST START $(uname -r)"; } || AREA=1
here=$(dirname "$0")
pass=0; fail=0
ok() { echo "  PASS  $1"; pass=$((pass+1)); }
bad() { echo "  FAIL  $1"; fail=$((fail+1)); }
wait_for() { # SECONDS NAME COMMAND
  _end=$(($(date +%s) + $1))
  while :; do
    if eval "$3" >/dev/null 2>&1; then ok "$2"; return 0; fi
    [ $(date +%s) -ge $_end ] && break; sleep 1
  done
  bad "$2"; echo "    command: $3"; eval "$3" 2>&1 | head -12 | sed 's/^/    | /'; diag; return 1
}
check() { wait_for 0 "$1" "$2"; }
ns() { _n=$1; shift; ip netns exec "$_n" "$@"; }
gcli() { ns $1 bgprouter cli -a /run/sl-$1.sock -c "$2"; }
gapi() { ns $1 bgprouter api -a /run/sl-$1.sock "$2"; }
gconf() { _r=$1; shift; { echo "configure terminal"; for _l; do echo "$_l"; done; echo end; } | ns $_r bgprouter cli -a /run/sl-$_r.sock; }
vty() { vtysh -N $1 -c "$2"; }
vconf() { _r=$1; shift; { echo "configure terminal"; for _l; do echo "$_l"; done; } > /tmp/vc.$_r; vtysh -N $_r -f /tmp/vc.$_r; }
diags=0
diag() {
  diags=$((diags+1)); [ $diags -le 3 ] || return 0
  for r in pe1 pe2; do
    for c in "show ip ospf vrf red sham-links" "show ip ospf vrf red neighbor" "show ip route vrf red" "show ipv6 ospf vrf red sham-links" "show ipv6 route vrf red"; do echo "$r: $c"; gcli $r "$c" | grep -vE "^(Codes| {7})|^Gateway|^ *$"; done
    grep -v "neighbor state" /var/log/sl-$r.log | tail -n 6 | cut -c1-240
  done 2>&1 | sed 's/^/    | /'
  vty ce1 "show ip route ospf" | grep '^O' | sed 's/^/    | ce1 /'
}

# ---- topology
link() { # NS_A IF_A NS_B IF_B [MTU]
  ip link add tmpa type veth peer name tmpb
  ip link set tmpa netns $1 name $2; ip link set tmpb netns $3 name $4
  [ -n "$5" ] && { ns $1 ip link set $2 mtu $5; ns $3 ip link set $4 mtu $5; }
  ns $1 ip link set $2 up; ns $3 ip link set $4 up
}
build() {
  for n in p pe1 pe2 pe3 ce1 ce2 ce3 h1 h2 h3; do
    ip netns add $n
    ns $n sysctl -qw net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
    ns $n ip link set lo up
    # every error counts here: a rate limit would hide a loop
    ns $n sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv4.icmp_ratelimit=0 net.ipv4.icmp_errors_use_inbound_ifaddr=1 net.ipv6.icmp.ratelimit=0
    case $n in h*) ;; *) ns $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 ;; esac
  done
  for i in 1 2 3; do
    link pe$i eth1 p eth$i 1600; link pe$i eth2 ce$i eth1; link ce$i eth3 h$i eth0
    ns h$i ip addr add 10.82.$i.10/24 dev eth0; ns h$i ip -6 addr add 2001:db8:82:$i::10/64 dev eth0 nodad
    ns h$i ip route add default via 10.82.$i.1; ns h$i ip -6 route add default via 2001:db8:82:$i::1
  done
  link ce1 eth2 ce2 eth2
}

# ---- configurations
p_cfg() {
  echo "router-id 10.80.0.4"; echo "api socket /run/sl-p.sock"
  echo "interface Loopback0"; echo " ip address 10.80.0.4 255.255.255.255"; echo " ip ospf 1 area 0"
  for i in 1 2 3; do core_if $i 4; done
  echo "router ospf 1"; echo "end"
}
core_if() { # the core link of PE $1, on the PE (last octet = PE) or on p (4, on ethN)
  echo "interface eth$([ $2 = 4 ] && echo $1 || echo 1)"
  echo " ip address 10.80.$1.$2 255.255.255.0"; echo " ip ospf 1 area 0"; echo " ip ospf network point-to-point"
  echo " ip ospf hello-interval 1"; echo " ip ospf dead-interval 4"
  [ $MODE = mpls ] && echo " mpls ip"; return 0
}
# FRR refuses an LSA that comes within 1 s of the last one, so the hold time is above that.
# A long maximum wait makes loops longer: a PE that computes seconds after its CE
throttle() { echo " timers throttle spf 20 100 400"; echo " timers throttle lsa 0 1200 1200"; }
pe_cfg() {
  i=$1 a=$AREA; [ $i = 3 ] && a=5
  echo "router-id 10.80.0.$i"; echo "api socket /run/sl-pe$i.sock"; echo "ip routing"; echo "ipv6 unicast-routing"
  echo "vrf definition red"; echo " rd 65000:$i"; echo " route-target both 65000:1"
  [ $MODE = evpn ] && echo " vni 5000"
  echo "interface Loopback0"; echo " ip address 10.80.0.$i 255.255.255.255"; echo " ip ospf 1 area 0"
  echo "interface Loopback1"; echo " vrf forwarding red"; echo " ip address 10.83.0.$i 255.255.255.255"; echo " ipv6 address 2001:db8:83::$i/128"
  core_if $i $i
  echo "interface eth2"; echo " vrf forwarding red"; echo " ip address 10.81.$i.1 255.255.255.0"; echo " ipv6 address 2001:db8:81:$i::1/64"
  for f in "ip" "ipv6"; do
    echo " $f ospf 10 area $a"; echo " $f ospf network point-to-point"; echo " $f ospf hello-interval 1"; echo " $f ospf dead-interval 4"
  done
  echo "router ospf 1"
  echo "router ospf 10 vrf red"; echo " router-id 10.83.0.$i"; echo " domain-id 192.0.2.1"; echo " redistribute bgp"; throttle
  echo "ipv6 router ospf 10 vrf red"; echo " router-id 10.83.0.$i"; echo " domain-id 192.0.2.1"; echo " redistribute bgp"; throttle
  [ $MODE = evpn ] && { echo "l2vpn evpn"; echo " vtep source 10.80.0.$i"; }
  echo "router bgp 65000"; echo " timers bgp 3 9"; echo " no bgp default ipv4-unicast"
  for j in 1 2 3; do [ $j = $i ] || { echo " neighbor 10.80.0.$j remote-as 65000"; echo " neighbor 10.80.0.$j update-source Loopback0"; }; done
  for f in $([ $MODE = evpn ] && echo "l2vpn/evpn" || echo "vpnv4/unicast vpnv6/unicast"); do
    echo " address-family ${f%/*} ${f#*/}"
    for j in 1 2 3; do [ $j = $i ] || echo "  neighbor 10.80.0.$j activate"; done
    echo " exit-address-family"
  done
  echo " address-family ipv4 vrf red"; echo "  redistribute ospf"; echo "  network 10.83.0.$i mask 255.255.255.255"; echo " exit-address-family"
  echo " address-family ipv6 vrf red"; echo "  redistribute ospf6"; echo "  network 2001:db8:83::$i/128"; echo " exit-address-family"
  echo "end"
}
ce_cfg() {
  i=$1 a=$AREA; [ $i = 3 ] && a=5
  o=$((3 - i))
  echo "hostname ce$i"
  ifc() { # IF ADDR ADDR6 COST p2p|passive
    echo "interface $1"; echo " ip address $2"; echo " ipv6 address $3"
    echo " ip ospf area $a"; echo " ip ospf cost $4"; echo " ipv6 ospf6 area $a"; echo " ipv6 ospf6 cost $4"
    if [ $5 = passive ]; then echo " ip ospf passive"; echo " ipv6 ospf6 passive"; return; fi
    for f in "ip ospf" "ipv6 ospf6"; do echo " $f network point-to-point"; echo " $f hello-interval 1"; echo " $f dead-interval 4"; done
  }
  ifc eth1 10.81.$i.2/24 2001:db8:81:$i::2/64 10 p2p
  ifc eth3 10.82.$i.1/24 2001:db8:82:$i::1/64 10 passive
  [ $i = 3 ] || ifc eth2 10.81.12.$i/24 2001:db8:81:12::$i/64 100 p2p
  if [ $i = 3 ]; then echo "ip route 198.51.100.0/24 blackhole"; echo "ipv6 route 2001:db8:51::/48 blackhole"; fi
  echo "router ospf"; echo " ospf router-id 10.84.0.$i"; [ $i = 3 ] && echo " redistribute static metric 5 metric-type 1"
  echo "router ospf6"; echo " ospf6 router-id 10.84.0.$i"; [ $i = 3 ] && echo " redistribute static metric 5 metric-type 1"
  return 0
}

start_go() { # NAME
  mkdir -p /etc/sl/$1
  [ -f /etc/sl/$1/$1.cfg ] || case $1 in p) p_cfg ;; *) pe_cfg ${1#pe} ;; esac > /etc/sl/$1/$1.cfg
  ip netns exec $1 bgprouter -config /etc/sl/$1/$1.cfg >>/var/log/sl-$1.log 2>&1 </dev/null &
  echo $! > /tmp/sl-$1.pid
}
stop_go() {
  _p=$(cat /tmp/sl-$1.pid); kill $_p 2>/dev/null
  _k=0; while kill -0 $_p 2>/dev/null && [ $_k -lt 30 ]; do sleep 1; _k=$((_k+1)); done
}
start_frr() {
  mkdir -p /etc/frr/$1 /var/run/frr/$1 /var/lib/frr/$1 /lib/frr/$1
  ce_cfg ${1#ce} > /etc/frr/$1/frr.conf; echo "service integrated-vtysh-config" > /etc/frr/$1/vtysh.conf
  chown -R frr:frr /etc/frr/$1 /var/run/frr /var/lib/frr
  for d in mgmtd zebra staticd ospfd ospf6d; do ns $1 /usr/lib/frr/$d -d -N $1 </dev/null >/dev/null 2>&1 || bad "$d starts in $1"; done
  sleep 2; vtysh -N $1 -f /etc/frr/$1/frr.conf >/var/log/vtysh-$1.log 2>&1 || { bad "FRR takes the configuration of $1"; grep -v "^Waiting\|processing failure" /var/log/vtysh-$1.log | head -8; }
}

# ---- what the checks look at
# hop2 FROM ADDR: the second router on the path: a PE (10.81.N.1) or the other CE, over the backdoor
hop2() { ns $1 ping -n -c1 -W1 -t2 $2 | sed -n 's/^From \([0-9a-f:.]*[0-9a-f]\).*/\1/p' | head -1; }
VPN4=10.81.1.1 VPN6=2001:db8:81:1::1 BACK4=10.81.12.2 BACK6=2001:db8:81:12::2
path() { # NAME SECONDS WANT4 WANT6
  wait_for $2 "$1 (IPv4)" "[ \"\$(hop2 h1 10.82.2.10)\" = $3 ]"
  wait_for $2 "$1 (IPv6)" "[ \"\$(hop2 h1 2001:db8:82:2::10)\" = $4 ]"
}
back() { # the same from site 2
  wait_for 20 "and back from site 2 (IPv4)" "[ \"\$(hop2 h2 10.82.1.10)\" = $1 ]"
  wait_for 20 "and back from site 2 (IPv6)" "[ \"\$(hop2 h2 2001:db8:82:1::10)\" = $2 ]"
}
sham4() { gcli $1 "show ip ospf vrf red sham-links"; }
sham6() { gcli $1 "show ipv6 ospf vrf red sham-links"; }
ftype() { # CE PREFIX: FRR's type of an OSPF route: "N" intra-area, "N IA", "N E1", "N E2"
  case $2 in *:*) vty $1 "show ipv6 ospf6 route" | awk -v p=$2 '$3 == p && $1 ~ /^\*/ {print $2; exit}' ;;
  *) vty $1 "show ip ospf route" | awk -v p=$2 '$0 ~ " " p " " {print ($2 ~ /\// ? $1 : $1 " " $2); exit}' ;; esac
}
nbr_up() { [ $(vty $1 "show ip ospf neighbor" | grep -c Full) = $2 ] && [ $(vty $1 "show ipv6 ospf6 neighbor" | grep -c Full) = $2 ]; }
# streams: pings all the time in both families and directions; every answer that is an error
# or comes twice is counted at the end
stream_start() {
  ns h1 ping -D -n -i 0.1 10.82.2.10 > /tmp/st.h1-4 2>&1 & echo $! > /tmp/st.pids
  ns h1 ping -D -n -i 0.1 2001:db8:82:2::10 > /tmp/st.h1-6 2>&1 & echo $! >> /tmp/st.pids
  ns h2 ping -D -n -i 0.1 10.82.1.10 > /tmp/st.h2-4 2>&1 & echo $! >> /tmp/st.pids
  ns h2 ping -D -n -i 0.1 2001:db8:82:1::10 > /tmp/st.h2-6 2>&1 & echo $! >> /tmp/st.pids
}
dups() { cat /tmp/st.h* | grep -c 'DUP!'; }
# While the routers converge, one of them can forward by the new topology and its neighbor
# still by the old one. loops prints how long each such loop held, in packets (0.1 s), and
# when it began.
loops() { for _f in /tmp/st.h*; do sed -nE 's/^\[([0-9]+)\.[0-9]*\].*icmp_seq=([0-9]+).*(Time to live|Hop limit|Time exceeded).*/\2 \1/p' $_f | sort -nu -k1,1 |
  awk 'NR == 1 {p = $1; n = 1; t = $2; next} $1 <= p + 2 {n += $1 - p; p = $1; next} {print n, t; n = 1; p = $1; t = $2} END {if (n) print n, t}'; done | sort -rn; }
worst_loop() { # what the routers did around the longest loop
  _w=$(for _f in /tmp/st.h*; do sed -nE 's/^\[([0-9]+)\.[0-9]*\].*icmp_seq=([0-9]+).*(Time to live|Hop limit|Time exceeded).*/\1 \2/p' $_f |
    awk -v f=$_f 'NR == 1 || $2 > p + 2 {t = $1; b = $2} {p = $2; print p - b + 1, t, $1, f}'; done | sort -rn | head -1)
  set -- $_w; [ -n "$4" ] || return 0
  echo "longest loop: $1 packets in $4"; grep -E 'Time to live|Hop limit|Time exceeded' $4 | grep -F "[$2" | head -4
  _t=$(($2 - 2)); while [ $_t -le $(($3 + 1)) ]; do
    _h=$(date -u -d @$_t +%H:%M:%S); _t=$((_t + 1))
    for r in pe1 pe2 ce1 ce2; do grep -hE "T$_h.* (10\.82\.[12]\.0|2001:db8:82:[12]::/64)" /tmp/mon.$r | cut -c1-150 | sed "s/^/$r /"; done
    for r in pe1 pe2; do grep -hE "T$_h" /var/log/sl-$r.log | grep -vE 'to=(Init|2-Way|ExStart|Exchange|Loading) ' | cut -c1-210 | sed "s/^/$r /"; done
  done | head -80
}
lost() { # the packets h1's stream has lost so far: gaps in the numbers that came back
  sed -n 's/.*bytes from.*icmp_seq=\([0-9]*\).*/\1/p' /tmp/st.$1 | awk 'NR > 1 && $1 > p {n += $1 - p - 1} {p = $1} END {print n + 0}'
}
event() { # NAME: prints what the event since the last call cost
  sleep 1
  for f in h1-4 h1-6; do
    _l=$(lost $f); eval _o=\${lost_$(echo $f | tr - _):-0}; eval lost_$(echo $f | tr - _)=$_l
    echo "  ----  $1: $((_l - _o)) of 10 packets per second lost, $f"
  done
  _b=$(dups); [ "$_b" = "${lastbad:-0}" ] || { bad "$1: no duplicates ($((_b - ${lastbad:-0})) answers)"; grep -h 'DUP!' /tmp/st.h* | tail -3 | sed 's/^/    | /'; }
  lastbad=$_b
}
shams() { # PE... : the sham links of both families
  for r; do
    q=$((3 - ${r#pe}))
    gconf $r "router ospf 10 vrf red" "area $AREA sham-link 10.83.0.${r#pe} 10.83.0.$q cost 5" "area $AREA sham-link 10.83.0.${r#pe} 10.83.0.$q hello-interval 1 dead-interval 4" \
      "ipv6 router ospf 10 vrf red" "area $AREA sham-link 2001:db8:83::${r#pe} 2001:db8:83::$q cost 5" "area $AREA sham-link 2001:db8:83::${r#pe} 2001:db8:83::$q hello-interval 1 dead-interval 4" | grep '%'
  done
}

logs() { # LOGS=DIR (verify.sh) keeps what helps to explain a failure
  [ -n "$LOGS" ] || return 0
  cp /var/log/sl-*.log /tmp/st.* /tmp/mon.* $LOGS/ 2>/dev/null
}
monitor() { for r in pe1 pe2 ce1 ce2; do ns $r ip -ts monitor route > /tmp/mon.$r 2>&1 & echo $! >> /tmp/st.pids; done; }

# ---- run
[ $MODE = mpls ] && {
  rc-service bgprouter stop >/dev/null 2>&1
  for m in mpls_router mpls_iptunnel mpls_gso vrf dummy veth; do modprobe $m 2>/dev/null; done
  [ -x $here/bgprouter ] && cp $here/bgprouter "$(command -v bgprouter)"
  addgroup -S frr 2>/dev/null; addgroup -S frrvty 2>/dev/null; adduser -S -D -H -G frr frr 2>/dev/null; addgroup frr frrvty 2>/dev/null
}
rm -rf /etc/sl; build
for r in p pe1 pe2 pe3; do start_go $r; done
for c in ce1 ce2 ce3; do start_frr $c; done
for r in p pe1 pe2 pe3; do wait_for 60 "$r started" "gcli $r 'show version'" || tail -5 /var/log/sl-$r.log; done

echo "== PE-CE routing, no sham link =="
wait_for 60 "ce1: its PE and ce2 are Full in both versions" "nbr_up ce1 2"
wait_for 60 "ce3: its PE is Full in both versions" "nbr_up ce3 1"
wait_for 90 "h1 reaches h3 over the VPN" "ns h1 ping -c1 -W1 10.82.3.10"
wait_for 60 "h1 reaches h3 over the VPN (IPv6)" "ns h1 ping -c1 -W1 2001:db8:82:3::10"
[ $MODE = mpls ] && check "with labels: pe1's route" "ns pe1 ip route show vrf red 10.82.3.0/24 | grep 'encap mpls'"
[ $MODE = evpn ] && check "over VXLAN: pe1's route" "ns pe1 ip route show vrf red 10.82.3.0/24 | grep 10.80.0.3"
wait_for 30 "ce1: site 3 is inter-area: same domain" "[ \"\$(ftype ce1 10.82.3.0/24)\" = 'N IA' ]"
wait_for 30 "ce1: site 3 is inter-area: same domain (IPv6)" "[ \"\$(ftype ce1 2001:db8:82:3::/64)\" = IE ]"
check "ce1: from a summary with the DN bit, which FRR shows in the options" "vty ce1 'show ip ospf database summary 10.82.3.0' | grep -iE 'Options: 0x8'"
wait_for 30 "ce1: site 3's external keeps its type 1 and tag-free metric" "[ \"\$(ftype ce1 198.51.100.0/24)\" = 'N E1' ]"
wait_for 30 "ce1: the same for IPv6" "[ \"\$(ftype ce1 2001:db8:51::/48)\" = E1 ]"
check "pe2 does not believe pe1's summary that came round by the backdoor" "gapi pe2 '/api/routes?vrf=red' | jq -e '.[] | select(.prefix == \"10.82.3.0/24\" and (.selected // true)) | .protocol == \"bgp\"' || gcli pe2 'show ip route vrf red 10.82.3.0' | grep -i bgp"
gconf pe3 "router ospf 10 vrf red" "domain-id 192.0.2.99" "ipv6 router ospf 10 vrf red" "domain-id 192.0.2.99" >/dev/null
wait_for 40 "pe3 in another domain: site 3 is external at ce1" "[ \"\$(ftype ce1 10.82.3.0/24)\" = 'N E2' ]"
wait_for 40 "pe3 in another domain: site 3 is external at ce1 (IPv6)" "[ \"\$(ftype ce1 2001:db8:82:3::/64)\" = E2 ]"
check "with the VPN route tag 0xD000FDE8" "vty ce1 'show ip ospf database external 10.82.3.0' | grep -E 'Tag: 3489725928'"
gconf pe3 "router ospf 10 vrf red" "domain-id 192.0.2.1" "ipv6 router ospf 10 vrf red" "domain-id 192.0.2.1" >/dev/null
wait_for 40 "back in the domain: inter-area again" "[ \"\$(ftype ce1 10.82.3.0/24)\" = 'N IA' ] && [ \"\$(ftype ce1 2001:db8:82:3::/64)\" = IE ]"
stream_start
monitor
path "without a sham link site 1 and 2 use the backdoor" 30 $BACK4 $BACK6
event "start"

echo "== sham links =="
shams pe1
wait_for 20 "pe1 alone: up, and says what is missing" "sham4 pe1 | grep 'No neighbor' && sham6 pe1 | grep 'No neighbor'"
shams pe2
for r in pe1 pe2; do
  wait_for 40 "$r: OSPF neighbor Full over the sham link" "sham4 $r | grep 'Adjacency State FULL'"
  wait_for 40 "$r: OSPFv3 neighbor Full over the sham link" "sham6 $r | grep 'Adjacency State FULL'"
done
path "with it they use the VPN" 40 $VPN4 $VPN6
back 10.81.2.1 2001:db8:81:2::1
event "sham link configured"
check "ce1: site 2 is intra-area" "[ \"\$(ftype ce1 10.82.2.0/24)\" = N ]"
check "ce1: site 2 is intra-area (IPv6)" "[ \"\$(ftype ce1 2001:db8:82:2::/64)\" = IA ]"
check "ce1: the endpoints are not in OSPF" "! vty ce1 'show ip route 10.83.0.2/32' | grep -i 'via \"ospf\"' && ! vty ce1 'show ipv6 route 2001:db8:83::2/128' | grep -i 'via \"ospf'"
check "ce1: an unnumbered link between the PEs in pe1's router LSA" "vty ce1 'show ip ospf database router 10.83.0.1' | grep -A1 'Neighboring Router ID: 10.83.0.2'"
if [ $MODE = mpls ]; then check "pe1 forwards with the VPN route's labels" "ns pe1 ip route show vrf red 10.82.2.0/24 | grep 'encap mpls' && ns pe1 ip -6 route show vrf red 2001:db8:82:2::/64 | grep 'encap mpls'"
else check "pe1 forwards by the VPN route" "ns pe1 ip route show vrf red 10.82.2.0/24 | grep 'via 10.80.0.2' && ns pe1 ip -6 route show vrf red 2001:db8:82:2::/64 | grep l3br5000"; fi
check "every prefix over the sham link has a VPN route" "! sham4 pe1 | grep 'no VPN route' && ! sham6 pe1 | grep 'no VPN route'"
check "pe1 does not give pe3 what it learned over the sham link" "[ \$(gapi pe3 /api/bgp/rib | jq '[.[] | select(.prefix == \"10.82.2.0/24\" and .next_hop == \"10.80.0.1\")] | length') = 0 ]"
check "ce3 still reaches both sites" "ns h3 ping -c2 -W1 10.82.1.10 && ns h3 ping -c2 -W1 10.82.2.10 && ns h3 ping -c2 -W1 2001:db8:82:2::10"

echo "== options, on the running link =="
gconf pe1 "router ospf 10 vrf red" "area $AREA sham-link 10.83.0.1 10.83.0.2 cost 300" "ipv6 router ospf 10 vrf red" "area $AREA sham-link 2001:db8:83::1 2001:db8:83::2 cost 300" >/dev/null
path "cost 300 at pe1: site 1 prefers the backdoor" 30 $BACK4 $BACK6
event "cost 300"
gconf pe1 "router ospf 10 vrf red" "area $AREA sham-link 10.83.0.1 10.83.0.2 cost 5" "ipv6 router ospf 10 vrf red" "area $AREA sham-link 2001:db8:83::1 2001:db8:83::2 cost 5" >/dev/null
path "cost 5: back on the VPN" 30 $VPN4 $VPN6
event "cost 5"
gconf pe1 "router ospf 10 vrf red" "area $AREA sham-link 10.83.0.1 10.83.0.2 authentication message-digest" "area $AREA sham-link 10.83.0.1 10.83.0.2 message-digest-key 1 md5 shamkey" "ipv6 router ospf 10 vrf red" "area $AREA sham-link 2001:db8:83::1 2001:db8:83::2 authentication key-id 7 hash-algo hmac-sha-256 key shamkey" >/dev/null
wait_for 20 "authentication at one end only: no neighbor" "! sham4 pe1 | grep FULL && ! sham6 pe1 | grep FULL"
path "and traffic takes the backdoor" 20 $BACK4 $BACK6
gconf pe2 "router ospf 10 vrf red" "area $AREA sham-link 10.83.0.2 10.83.0.1 authentication message-digest" "area $AREA sham-link 10.83.0.2 10.83.0.1 message-digest-key 1 md5 shamkey" "ipv6 router ospf 10 vrf red" "area $AREA sham-link 2001:db8:83::2 2001:db8:83::1 authentication key-id 7 hash-algo hmac-sha-256 key shamkey" >/dev/null
wait_for 40 "at both ends: Full" "sham4 pe1 | grep FULL && sham6 pe1 | grep FULL"
event "authentication"
for r in pe1 pe2; do q=$((3 - ${r#pe})); gconf $r "router ospf 10 vrf red" "area $AREA sham-link 10.83.0.${r#pe} 10.83.0.$q ttl-security hops 3" "area $AREA sham-link 10.83.0.${r#pe} 10.83.0.$q bfd" "ipv6 router ospf 10 vrf red" "area $AREA sham-link 2001:db8:83::${r#pe} 2001:db8:83::$q ttl-security hops 3" "area $AREA sham-link 2001:db8:83::${r#pe} 2001:db8:83::$q bfd" >/dev/null; done
wait_for 60 "ttl-security and BFD: Full" "sham4 pe1 | grep FULL && sham6 pe1 | grep FULL && sham4 pe1 | grep 'ttl-security hops 3'"
wait_for 30 "both BFD sessions up" "for a in 10.83.0.2 2001:db8:83::2; do gcli pe1 'show bfd peers' | grep -A8 \"peer \$a \" | grep 'Status: up' || break; done | grep -c up | grep 2"
path "the VPN carries the traffic" 30 $VPN4 $VPN6
event "ttl-security, BFD"

echo "== a sham link of the IPv4 family of router ospfv3 =="
# FRR has no OSPFv3 for IPv4: the site is a loopback of each PE. Same endpoints as the IPv6
# instance's sham link, so only the instance ID tells the packets apart
for r in pe1 pe2; do
  i=${r#pe} q=$((3 - ${r#pe}))
  gconf $r "interface Loopback2" "vrf forwarding red" "ip address 10.85.0.$i 255.255.255.255" "ospfv3 20 ipv4 area 0" \
    "router ospfv3 20" "address-family ipv4 unicast vrf red" "router-id 10.83.0.$i" "domain-id 192.0.2.1" "redistribute bgp" \
    "area 0 sham-link 2001:db8:83::$i 2001:db8:83::$q hello-interval 1 dead-interval 4" \
    "router bgp 65000" "address-family ipv4 vrf red" "redistribute ospf6" | grep '%'
done
wait_for 40 "both ends: Full" "gcli pe1 'show ospfv3 ipv4 vrf red sham-links' | grep 'Adjacency State FULL' && gcli pe2 'show ospfv3 ipv4 vrf red sham-links' | grep 'Adjacency State FULL'"
wait_for 30 "pe1: pe2's IPv4 loopback is reached over it" "gcli pe1 'show ospfv3 ipv4 vrf red sham-links' | grep '^1 prefix.*reached over sham links'"
wait_for 20 "and the VPN carries it" "ns pe1 ip vrf exec red ping -c2 -W1 -I 10.85.0.1 10.85.0.2 || ns pe1 ping -c2 -W1 -I red 10.85.0.2"
check "the IPv6 instance's sham link is not disturbed" "sham6 pe1 | grep FULL"
for r in pe1 pe2; do
  gconf $r "router bgp 65000" "address-family ipv4 vrf red" "no redistribute ospf6" "exit-address-family" "no router ospfv3 20" "no interface Loopback2" | grep '%.*reject'
done
wait_for 20 "taken away: the loopback is unknown again" "! ns pe1 ip route show vrf red | grep 10.85.0.2"
event "OSPFv3 for IPv4"

echo "== failures =="
ns p ip link set eth2 down; ns pe2 ip link set eth1 down
path "pe2 cut off from the core: the backdoor takes over" 60 $BACK4 $BACK6
wait_for 20 "pe1 says why the sham link is down" "sham4 pe1 | grep -E 'is down: .' && sham6 pe1 | grep -E 'is down: .'"
event "core link cut"
ns p ip link set eth2 up; ns pe2 ip link set eth1 up
path "the core link is back: so is the VPN" 90 $VPN4 $VPN6
back 10.81.2.1 2001:db8:81:2::1
event "core link back"
if [ $MODE = mpls ]; then
  gconf pe1 "interface eth1" "no mpls ip" >/dev/null
  path "no labels toward pe2 (LDP off at pe1): the backdoor" 60 $BACK4 $BACK6
  event "LDP off"
  gconf pe1 "interface eth1" "mpls ip" >/dev/null
  path "LDP on: the VPN" 90 $VPN4 $VPN6
  event "LDP on"
fi
ns ce1 ip link set eth2 down
path "the backdoor cut: no change" 20 $VPN4 $VPN6
event "backdoor cut"
ns ce1 ip link set eth2 up; ns ce1 ip -6 addr add 2001:db8:81:12::1/64 dev eth2 nodad 2>/dev/null
wait_for 60 "the backdoor is back" "nbr_up ce1 2"
event "backdoor back"
clear_from=$(date +%s)
gcli pe1 "clear ip ospf vrf red process" >/dev/null
wait_for 60 "clear ip ospf process: Full again" "sham4 pe1 | grep FULL"
path "and the VPN is used" 40 $VPN4 $VPN6
event "clear ip ospf process"
clear_to=$(date +%s)
gcli pe1 "write memory" >/dev/null; stop_go pe1
path "pe1 stopped: the backdoor" 40 $BACK4 $BACK6
event "pe1 stopped"
start_go pe1
wait_for 60 "pe1 starts with its saved configuration" "gcli pe1 'show version'"
wait_for 90 "and its sham links come up" "sham4 pe1 | grep FULL && sham6 pe1 | grep FULL"
path "the VPN is used again" 60 $VPN4 $VPN6
event "pe1 started"
gconf pe2 "firewall" "input-policy drop" >/dev/null
sleep 8
check "pe2 with input-policy drop: the sham links stay Full" "sham4 pe2 | grep FULL && sham6 pe2 | grep FULL"
gconf pe2 "firewall" "input-policy accept" >/dev/null

echo "== taking it away =="
gconf pe1 "router ospf 10 vrf red" "no area $AREA sham-link 10.83.0.1 10.83.0.2" "ipv6 router ospf 10 vrf red" "no area $AREA sham-link 2001:db8:83::1 2001:db8:83::2" >/dev/null
path "without the sham link: the backdoor" 30 $BACK4 $BACK6
event "sham link removed"
shams pe1
gconf pe1 "router ospf 10 vrf red" "area $AREA sham-link 10.83.0.1 10.83.0.2 authentication message-digest" "area $AREA sham-link 10.83.0.1 10.83.0.2 message-digest-key 1 md5 shamkey" "area $AREA sham-link 10.83.0.1 10.83.0.2 ttl-security hops 3" "area $AREA sham-link 10.83.0.1 10.83.0.2 bfd" \
  "ipv6 router ospf 10 vrf red" "area $AREA sham-link 2001:db8:83::1 2001:db8:83::2 authentication key-id 7 hash-algo hmac-sha-256 key shamkey" "area $AREA sham-link 2001:db8:83::1 2001:db8:83::2 ttl-security hops 3" "area $AREA sham-link 2001:db8:83::1 2001:db8:83::2 bfd" >/dev/null
path "configured again: the VPN" 60 $VPN4 $VPN6
event "sham link configured again"
gconf pe1 "no router ospf 10 vrf red" "no ipv6 router ospf 10 vrf red" >/dev/null
gconf pe1 "router bgp 65000" "no address-family ipv4 vrf red" "no address-family ipv6 vrf red" \
  "interface Loopback1" "no vrf forwarding" "interface eth2" "no vrf forwarding" "no vrf definition red" | grep "%.*reject"
path "pe1's VRF deleted: the backdoor" 40 $BACK4 $BACK6
check "nothing of the VRF is left in pe1's kernel" "! ns pe1 ip link show red && ! ns pe1 ip route show table 1001 | grep ."
event "VRF deleted"
kill $(cat /tmp/st.pids) 2>/dev/null; sleep 1; logs
n=$(dups); all=$(loops); l=$(echo "$all" | cut -d' ' -f1 | tr '\n' ' ')
worst=$(echo "$all" | awk -v a=$clear_from -v b=$clear_to '$2 < a || $2 > b {print $1; exit}')
cleared=$(echo "$all" | awk -v a=$clear_from -v b=$clear_to '$2 >= a && $2 <= b {print $1; exit}')
 t=$(cat /tmp/st.h* | grep -c 'bytes from')
[ "$n" = 0 ] && [ "$t" -gt 1000 ] && ok "no duplicate at any time ($t answers)" || bad "no duplicate at any time ($n of $t answers)"
echo "  ----  loops while converging, in packets of 0.1 s: ${l:-none}"
# A cleared process makes each CE change its router LSA twice, and FRR sends the second at the
# earliest 5 s after the first (MinLSInterval): that event alone gets 7 s
[ "${cleared:-0}" -le 70 ] && ok "a cleared process: no loop longer than FRR's 5 s between two LSAs (7 s)" || { bad "a cleared process: no loop longer than FRR's 5 s between two LSAs (7 s)"; worst_loop | sed 's/^/    | /'; }
[ "${worst:-0}" -le 20 ] && ok "otherwise no loop lasts longer than a convergence (2 s)" || { bad "otherwise no loop lasts longer than a convergence (2 s)"; worst_loop | sed 's/^/    | /'; }
e=$(grep -hE 'level=ERROR|panic' /var/log/sl-*.log | sort | uniq -c | head -5); [ -z "$e" ] && ok "no errors in the PEs' logs" || { bad "no errors in the PEs' logs"; echo "$e" | cut -c1-300; }
echo "=== SHAM LINK TEST DONE ($MODE)"
[ $MODE = mpls ] && echo "=== INTERAS VM TEST DONE passed=$pass failed=$fail"
[ $fail = 0 ]

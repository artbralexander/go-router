#!/bin/bash
# LISP sites on one underlay (192.0.2.0/24 and 2001:db8:f::/64), each in a namespace:
#
#   a  bgprouter   .1  EIDs 10.1.0.0/16 2001:db8:a::/48
#   b  bgprouter   .2  EIDs 10.2.0.0/16 2001:db8:b::/48
#   o  OOR         .3  EIDs 10.3.0.0/16 2001:db8:c::/48
#   l  lispers.net .4  EIDs 10.4.0.0/16 2001:db8:d::/48
#   v  VPP         .7  EIDs 10.6.0.0/16 2001:db8:66::/48, the LISP plugin, in its own section
#   m  the map server and resolver at .100: bgprouter, OOR or lispers.net, one at a time
set -u
pass=0
failed=0
ok() { echo "  PASS  $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL  $1"; failed=$((failed + 1)); [ -z "${2:-}" ] || sed 's/^/        | /' <<<"$2" | tail -n 12; }
section() { echo "== $1 =="; }
check() { n=$1; shift; if x=$("$@" 2>&1); then ok "$n"; else bad "$n" "$x"; fi; }
wait_for() {
  t=$((SECONDS + $1)); n=$2; shift 2
  while :; do
    x=$("$@" 2>&1) && { ok "$n"; return; }
    [ $SECONDS -lt $t ] || { bad "$n" "$x"; return; }
    sleep 1
  done
}
h() { local n=$1; shift; ip netns exec "$n" "$@"; }
# c NS LINE...: exec commands on the bgprouter of NS
c() { local n=$1 l a=(); shift; for l in "$@"; do a+=(-c "$l"); done; BGPROUTER_API=/run/$n/api.sock bgprouter cli "${a[@]}"; }
# what the router refuses is shown, also when the caller drops the output
conf() { local n=$1 o; shift; o=$(c "$n" "configure terminal" "$@" end 2>&1); echo "$o"; grep '^ *%' <<<"$o" | grep -v 'differs from the saved' | sed "s/^/        | $n: /" >&2; }
# has NS COMMAND PATTERN...: the output has every pattern
has() { local o p; o=$(c "$1" "$2"); shift 2; for p; do grep -Eq -- "$p" <<<"$o" || { echo "no \"$p\" in:"; echo "$o"; return 1; }; done; }
run() { [ ${#want[@]} = 0 ] || [[ " ${want[*]} " = *" $1 "* ]]; }
want=("$@")

# there is no DNS server: the many sudo calls of lispers.net would each wait for one
sed -i 's/^hosts:.*/hosts: files/' /etc/nsswitch.conf
ip link add u type bridge mcast_snooping 0 && ip link set u up && ip addr add 192.0.2.254/24 dev u && ip -6 addr add 2001:db8:f::fe/64 dev u nodad
site() { # NS HOST EID4 EID6
  ip netns add "$1"; ip link add "u$1" type veth peer name eth0 netns "$1"; ip link set "u$1" master u up
  h "$1" sh -c "ip link set lo up; ip link set eth0 up; ip addr add 192.0.2.$2/24 dev eth0; ip -6 addr add 2001:db8:f::$2/64 dev eth0 nodad
    ip route add default via 192.0.2.254; ip -6 route add default via 2001:db8:f::fe
    sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
    # ask for the gateway with the locator: nobody answers an ARP request that comes from an EID
    sysctl -qw net.ipv4.conf.all.arp_announce=2"
  [ -z "${3:-}" ] || h "$1" sh -c "ip link add host type dummy; ip link set host up; ip addr add $3 dev host; ip -6 addr add $4 dev host nodad"
}
site a 1; site b 2; site o 3 10.3.0.1/16 2001:db8:c::1/48; site l 4 10.4.0.1/16 2001:db8:d::1/48; site m 100

router() { # NS ID; the configuration on stdin
  mkdir -p "/run/$1/var"
  { printf 'hostname %s\nrouter-id 10.255.0.%s\napi socket /run/%s/api.sock\nip routing\nipv6 unicast-routing\n!\n' "$1" "$2" "$1"; cat; } >"/run/$1/startup.conf"
  h "$1" unshare -m sh -c "mkdir -p /var/lib/bgprouter; mount --bind /run/$1/var /var/lib/bgprouter; exec bgprouter -debug -config /run/$1/startup.conf" >"/run/$1/log" 2>&1 &
  # commands are lost until it listens
  for _ in $(seq 60); do c "$1" "show version" >/dev/null 2>&1 && return; sleep 0.5; done
  bad "the router $1 starts" "$(tail -n 5 "/run/$1/log")"
}
xtr() { # EID4 EID6 HASH LOCATOR-LINES
  cat <<X
interface Loopback0
 ip address ${1%.0.0/16}.0.1 255.255.255.255
 ipv6 address ${2%/48}1/128
!
router lisp
 locator-set L
$4
 exit-locator-set
 service ipv4
  itr map-resolver 192.0.2.100
  itr
  etr map-server 192.0.2.100 key labkey hash-function $3
  etr
 exit-service-ipv4
 service ipv6
  itr map-resolver 192.0.2.100
  itr
  etr map-server 192.0.2.100 key labkey hash-function $3
  etr
 exit-service-ipv6
 instance-id 0
  service ipv4
   eid-table default
   database-mapping $1 locator-set L
  exit-service-ipv4
  service ipv6
   eid-table default
   database-mapping $2 locator-set L
  exit-service-ipv6
 exit-instance-id
exit-router-lisp
X
}
oor() { # NS; the configuration on stdin
  mkdir -p "/run/$1"; cat >"/run/$1/oor.conf"
  # -D would send it to the background
  h "$1" unshare -m sh -c "mkdir -p /run/oor; exec oor -d 3 -f /run/$1/oor.conf" >"/run/$1/log" 2>&1 &
}
lispers() { # NS; lisp.config on stdin
  rm -rf "/run/$1"; cp -r /lispers "/run/$1"; mkdir "/run/$1/logs"
  { echo "# lispers.net lisp.config file"; cat; } >"/run/$1/lisp.config" # without this line it ignores the file
  h "$1" unshare -pf --mount-proc sh -c "cd /run/$1; export LISP_ADDR_SELECT=eth0 LISP_PCAP_THREADS=1 LISP_WORKER_THREADS=0 LISP_ECDH_25519=1 LISP_USE_CHACHA=1 LISP_USE_POLY=1 LISP_GEO_ZOOM_LEVEL=10; exec python3 -O ./lisp-core.pyc 8080" >"/run/$1/log" 2>&1 &
}
lispersxtr() { # HASH PROXY-REPLY
  cat <<X
lisp enable {
    itr = yes
    etr = yes
    rtr = no
    map-server = no
    map-resolver = no
    ddt-node = no
}
lisp debug {
    itr = yes
    etr = yes
}
lisp xtr-parameters {
    data-plane-logging = yes
    rloc-probing = no
    data-plane-security = no
    nat-traversal = no
}
lisp map-resolver {
    address = 192.0.2.100
}
lisp map-server {
    address = 192.0.2.100
    authentication-type = $1
    authentication-key = labkey
    proxy-reply = $2
}
lisp database-mapping {
    prefix {
        eid-prefix = 10.4.0.0/16
    }
    prefix {
        eid-prefix = 2001:db8:d::/48
    }
    rloc {
        address = 192.0.2.4
        priority = 1
        weight = 100
    }
}
X
}
oorxtr() {
  cat <<X
debug = 3
map-request-retries = 2
operating-mode = xTR
encapsulation = LISP
rloc-probing {
    rloc-probe-interval = 0
}
map-resolver = { 192.0.2.100 }
map-server {
    address = 192.0.2.100
    key-type = 1
    key = labkey
    proxy-reply = off
}
database-mapping {
    eid-prefix = 10.3.0.0/16
    iid = 0
    ttl = 10
    rloc-iface {
        interface = eth0
        ip_version = 4
        priority = 1
        weight = 100
    }
}
database-mapping {
    eid-prefix = 2001:db8:c::/48
    iid = 0
    ttl = 10
    rloc-iface {
        interface = eth0
        ip_version = 4
        priority = 1
        weight = 100
    }
}
X
}
# notes NS...: what a program said, for the failures
notes() {
  [ "$failed" = 0 ] && return
  for n; do
    echo "        --- $n"; ls "/run/$n/"
    if [ -S "/run/$n/api.sock" ]; then c "$n" "show lisp" "show lisp site" "show lisp statistics"; grep -Ei 'lisp' "/run/$n/log" | grep -v 'http' | tail -n 40; else tail -n 25 "/run/$n/log"; tail -qn 25 "/run/$n"/logs/*.log 2>/dev/null; fi
  done 2>&1 | cut -c1-240 | sed 's/^/        . /'
}
stopm() { notes m; ip netns pids m | xargs -r kill 2>/dev/null; sleep 1; ip netns pids m | xargs -r kill -9 2>/dev/null; rm -rf /run/m; }
# oorsays: after a failure since $before, what OOR's site believes and what it sends instead
oorsays() {
  [ "$failed" = "$before" ] || { grep -aE '10\.1\.0|SMR|Solicit|egative|Map-Re(quest|ply)|expire' /run/o/log | grep -av Map-Register | tail -n 150
    timeout 6 tcpdump -c 20 -lnni u 'host 192.0.2.3 and udp' & h o ping -c3 -W1 -I 10.3.0.1 10.1.0.1; wait $!; } 2>&1 | cut -c1-240 | sed 's/^/        . /'
}
# tunnelled FROM TO SECONDS CMD...: while CMD runs, the underlay carries a LISP data packet
tunnelled() {
  local s=$1 d=$2 t=$3 p o; shift 3
  timeout "$t" tcpdump -c1 -lnni u "src $s and dst $d and udp dst port 4341" >/tmp/cap 2>/dev/null & p=$!
  sleep 0.5; "$@" >/dev/null 2>&1; wait $p; o=$?
  [ $o = 0 ] || { echo "no packet from $s to $d"; return 1; }
}
# ping FROM SOURCE TO: three answers, through the tunnel
png() { h "$1" ping -c3 -i0.2 -W1 -I "$2" "$3"; }
lig() { # NS EID RLOC FROM: the mapping of EID has the locator and came from there
  has "$1" "lig $2" "Mapping information for EID $2 from $4 " "^  $3 .* up "
}

loc_a='  192.0.2.1 priority 1 weight 100
  2001:db8:f::1 priority 2 weight 100'
xtr 10.1.0.0/16 2001:db8:a::/48 sha2 "$loc_a" | router a 1
xtr 10.2.0.0/16 2001:db8:b::/48 hkdf "  2001:db8:f::2 priority 1 weight 100" | router b 2

mapserver() {
  router m 100 <<'X'
router lisp
 service ipv4
  map-server
  map-resolver
 exit-service-ipv4
 service ipv6
  map-server
  map-resolver
 exit-service-ipv6
 site A
  authentication-key labkey
  eid-record 10.1.0.0/16 accept-more-specifics
  eid-record 2001:db8:a::/48
 exit-site
 site B
  authentication-key labkey
  eid-record 10.2.0.0/16
  eid-record 2001:db8:b::/48
 exit-site
 site O
  authentication-key labkey
  eid-record 10.3.0.0/16
  eid-record 2001:db8:c::/48
 exit-site
 site L
  authentication-key labkey
  eid-record 10.4.0.0/16
  eid-record 2001:db8:d::/48
 exit-site
 site V
  authentication-key labkey
  eid-record 10.6.0.0/16
  eid-record 2001:db8:66::/48
 exit-site
exit-router-lisp
X
}

if run freertr; then
  section "The LISP tunnel of freeRtr"
  # freeRtr has the encapsulation only: a tunnel between two fixed addresses. It has its own
  # IP stack, and rawInt carries the frames between eth0 and its UDP ports.
  site f 6; h f ip addr flush dev eth0; h f ip link set eth0 promisc on
  # its socket only hears packets from port 4341; RFC 9300 lets the sender choose the port
  # (nft adjusts the checksum also where 0 says that there is none, so it is set again)
  nft -f - <<'X'
table bridge freertr {
	chain out { type filter hook postrouting priority 0; oifname "uf" ip daddr 192.0.2.6 udp dport 4341 udp sport set 4341 udp checksum set 0; }
}
X
  mkdir -p /run/f
  echo 'int eth1 eth 0200.0000.0006 127.0.0.1 26011 127.0.0.1 26021' >/run/f/hw.txt
  cat >/run/f/sw.txt <<'X'
hostname freertr
vrf def v1
 rd 1:1
 exit
vrf def eid
 rd 1:2
 exit
int eth1
 vrf for v1
 ipv4 addr 192.0.2.6 255.255.255.0
 exit
int tun1
 tunnel vrf v1
 tunnel mode lisp
 tunnel source eth1
 tunnel destination 192.0.2.1
 vrf for eid
 ipv4 addr 10.5.0.1 255.255.0.0
 ipv6 addr 2001:db8:e::1 ffff:ffff:ffff::
 exit
ipv4 route eid 10.1.0.0 255.255.0.0 10.5.0.2
ipv6 route eid 2001:db8:a:: ffff:ffff:ffff:: 2001:db8:e::2
X
  h f sh -c "while :; do /rawInt eth0 26021 127.0.0.1 26011 127.0.0.1 >/dev/null 2>&1 </dev/null; sleep 1; done" &
  h f java -Xmx256m -jar /rtr.jar routers /run/f/hw.txt /run/f/sw.txt >/run/f/log 2>&1 </dev/null &
  conf a "router lisp" "instance-id 0" "service ipv4" "map-cache 10.5.0.0/16 192.0.2.6 priority 1 weight 1" "service ipv6" "map-cache 2001:db8:e::/48 192.0.2.6 priority 1 weight 1" >/dev/null
  wait_for 60 "freeRtr answers through the tunnel: IPv4" png a 10.1.0.1 10.5.0.1
  wait_for 20 "freeRtr answers through the tunnel: IPv6" png a 2001:db8:a::1 2001:db8:e::1
  check "and large packets" h a ping -c3 -i0.2 -W1 -s 1400 -I 10.1.0.1 10.5.0.1
  conf a "router lisp" "instance-id 0" "service ipv4" "no map-cache 10.5.0.0/16" "service ipv6" "no map-cache 2001:db8:e::/48" >/dev/null
  notes f
  ip netns pids f | xargs -r kill -9 2>/dev/null
fi

if run ours; then
  section "bgprouter is the map server and resolver"
  mapserver
  oorxtr | oor o
  lispersxtr sha2 yes | lispers l
  # a may have tried for a while without a map server: it backs off to a minute
  wait_for 90 "a registers with SHA-2" has m "show lisp site A" "10.1.0.0/16 instance" "2001:db8:a::/48 instance" "ETR 192.0.2.1, .*sha2" "192.0.2.1 +1/100" "2001:db8:f::1 +2/100"
  wait_for 90 "b registers with HKDF" has m "show lisp site B" "ETR .*hkdf" "2001:db8:f::2 +1/100"
  wait_for 90 "OOR registers its IPv4 and IPv6 EIDs with SHA-1" has m "show lisp site O" "10.3.0.0/16 .*configured" "2001:db8:c::/48 .*configured" "ETR 192.0.2.3, .*proxy-reply no, sha1" "192.0.2.3 +1/100"
  wait_for 90 "lispers.net registers its IPv4 and IPv6 EIDs with SHA-2" has m "show lisp site L" "ETR 192.0.2.4, .*proxy-reply yes, sha2" "192.0.2.4 +1/100"
  check "no site is without a registration" sh -c "! BGPROUTER_API=/run/m/api.sock bgprouter cli -c 'show lisp site' | grep ' never ' | grep -v '^V '"
  check "a: the map server acknowledged" has a "show lisp" "192.0.2.100, registered, last acknowledged"
  wait_for 20 "a asks for b, which answers over IPv6" lig a 10.2.0.1 2001:db8:f::2 "(2001:db8:f::2|192.0.2.2)"
  wait_for 20 "a asks for an IPv4 EID of OOR, which answers" lig a 10.3.0.1 192.0.2.3 192.0.2.3
  wait_for 20 "a asks for an IPv6 EID of OOR" lig a 2001:db8:c::1 192.0.2.3 192.0.2.3
  wait_for 20 "a asks for an EID of lispers.net: the map server answers for it" lig a 10.4.0.1 192.0.2.4 192.0.2.100
  wait_for 20 "a asks lispers.net itself" has a "lig 10.4.0.1 to 192.0.2.4" "10.4.0.0/16" "192.0.2.4 .* up"
  check "nobody is outside the sites" has a "lig 198.51.100.1" "from 192.0.2.100" "natively-forward"
  before=$failed
  wait_for 40 "OOR finds a and sends through the tunnel" tunnelled 192.0.2.3 192.0.2.1 5 h o ping -c3 -W1 -I 10.3.0.1 10.1.0.1
  oorsays
  wait_for 40 "OOR does the same for IPv6 EIDs" tunnelled 192.0.2.3 192.0.2.1 5 h o ping -c3 -W1 -I 2001:db8:c::1 2001:db8:a::1
  timeout 200 tcpdump -lnni u 'host 192.0.2.4 and udp port 4342' >/tmp/l-ctl 2>/dev/null &
  wait_for 60 "lispers.net finds a and sends through the tunnel" tunnelled 192.0.2.4 192.0.2.1 5 h l ping -c3 -W1 -I 10.4.0.1 10.1.0.1
  wait_for 40 "lispers.net does the same for IPv6 EIDs" tunnelled 192.0.2.4 192.0.2.1 5 h l ping -c3 -W1 -I 2001:db8:d::1 2001:db8:a::1
  [ "$failed" = 0 ] || { tail -n 40 /tmp/l-ctl; grep -a '10\.1\.0\|egative\|filters\|Capturing' /run/l/logs/lisp-itr.log | head -n 60; h l sh -c 'iptables -t raw -S; iptables -t raw -L -vn; ip route get 10.1.0.1 from 10.4.0.1; ip neigh'; } 2>&1 | cut -c1-260 | sed 's/^/        . /'

  section "Packets between bgprouter and the others"
  for x in "OOR 10.3.0.1 2001:db8:c::1" "lispers.net 10.4.0.1 2001:db8:d::1" "bgprouter 10.2.0.1 2001:db8:b::1"; do
    set -- $x
    wait_for 60 "a to $1 and back: IPv4 EIDs" png a 10.1.0.1 "$2"
    wait_for 60 "a to $1 and back: IPv6 EIDs" png a 2001:db8:a::1 "$3"
  done
  check "a uses the kernel" has a "show lisp" "Forwarding: kernel" "lisp0: EID-table default, MTU 1444"
  sleep 12
  check "a counted them" has a "show ip lisp map-cache" "^10.3.0.0/16" "Encapsulated: [0-9]+ packets"
  check "large packets are fragmented or refused before the tunnel" h a ping -c3 -i0.2 -W1 -s 3000 -I 10.1.0.1 10.3.0.1
  check "the path MTU is told" sh -c "ip netns exec a ping -c2 -W1 -M do -s 1440 -I 10.1.0.1 10.2.0.1 2>&1 | grep -Ei 'mtu ?[=:]? ?1444'"
  timeout 6 tcpdump -c2 -lnnXi u 'src 192.0.2.1 and udp dst port 4341' >/tmp/hdr 2>/dev/null & p=$!
  sleep 0.5; png a 10.1.0.1 10.3.0.1 >/dev/null; wait $p
  # IPv4 header, UDP header without a checksum, LISP header without the GPE bits
  check "the header is a LISP header without a checksum" sh -c "grep -A3 '4341: ' /tmp/hdr | grep -Eq '0x0010: +c000 0203 .... 10f5 .... 0000 0000 0000' || { cat /tmp/hdr; false; }"
  h b sh -c 'iperf3 -s -B 10.2.0.1 -1 >/dev/null 2>&1 &'
  for _ in $(seq 20); do h b ss -ltnH | grep -q :5201 && break; sleep 0.5; done
  check "TCP between two bgprouters" h a iperf3 -c 10.2.0.1 -B 10.1.0.1 -t 3 -f m
  check "nobody else's packets come out of the tunnel" has b "show lisp" "Forwarding: kernel"

  section "A proxy for the rest of the world"
  # x is no LISP site: it reaches EIDs through the proxy ITR p, and sites reach it through the proxy ETR p
  site px 5; ip netns add x
  ip link add ux type veth peer name eth0 netns x; ip link set ux netns px; ip -n px link set ux up; ip -n px addr add 198.51.100.1/24 dev ux
  ip -n x link set eth0 up; ip -n x addr add 198.51.100.9/24 dev eth0; ip -n x route add default via 198.51.100.1
  router px 5 <<'X'
router lisp
 instance-id 0
  service ipv4
   eid-table default
   itr map-resolver 192.0.2.100
   proxy-itr 192.0.2.5
   proxy-etr
   map-cache 10.0.0.0/8 map-request
  exit-service-ipv4
 exit-instance-id
exit-router-lisp
X
  conf a "router lisp" "instance-id 0" "service ipv4" "use-petr 192.0.2.5" >/dev/null
  wait_for 30 "the proxy ITR has a route to the EIDs" has px "show ip route" "^l>\* 10.0.0.0/8 .*lisp0"
  h x tcpdump -c3 -lnni eth0 icmp >/tmp/x 2>/dev/null &
  wait_for 60 "x reaches a's EID through the proxies" png x 198.51.100.9 10.1.0.1
  check "a sends to the proxy ETR" tunnelled 192.0.2.1 192.0.2.5 5 png x 198.51.100.9 10.1.0.1
  wait_for 60 "x reaches OOR's EID through the proxy ITR" tunnelled 192.0.2.5 192.0.2.3 5 png x 198.51.100.9 10.3.0.1
  conf a "router lisp" "instance-id 0" "service ipv4" "no use-petr 192.0.2.5" >/dev/null

  section "Changes"
  conf a "router lisp" "loc-reach-algorithm rloc-probing" "instance-id 0" "service ipv4" "map-cache 10.3.0.0/16 192.0.2.3 priority 1 weight 1" "map-cache 10.4.0.0/16 192.0.2.4 priority 1 weight 1" "map-cache 10.99.0.0/16 192.0.2.99 priority 1 weight 1" >/dev/null
  wait_for 90 "OOR answers our RLOC probes" has a "show lisp" "192.0.2.3 up .*rtt"
  wait_for 90 "lispers.net answers our RLOC probes" has a "show lisp" "192.0.2.4 up .*rtt"
  wait_for 240 "a locator that is not there goes down" has a "show lisp" "192.0.2.99 down"

  h a ip addr add 192.0.2.11/24 dev eth0
  conf a "router lisp" "locator-set L" "192.0.2.11 priority 1 weight 100" "192.0.2.1 priority 5 weight 100" >/dev/null
  wait_for 40 "a new locator is registered at once" has m "show lisp site A" "192.0.2.11 +1/100" "192.0.2.1 +5/100"
  wait_for 40 "SMR: OOR asks again and uses the new locator" tunnelled 192.0.2.3 192.0.2.11 5 h o ping -c3 -W1 -I 10.3.0.1 10.1.0.1
  # lispers.net does nothing with an SMR (lisp_process_smr only logs it): not checked
  conf a "router lisp" "locator-set L" "192.0.2.1 priority 1 weight 100" "no 192.0.2.11" >/dev/null
  conf a "router lisp" "instance-id 0" "service ipv4" "no database-mapping 10.1.0.0/16" >/dev/null
  wait_for 20 "a prefix that is gone is withdrawn" has m "show lisp site A" "10.1.0.0/16 instance-id 0 .*" "Not registered"
  conf a "router lisp" "instance-id 0" "service ipv4" "database-mapping 10.1.0.0/16 locator-set L" >/dev/null
  wait_for 20 "and comes back" sh -c "BGPROUTER_API=/run/m/api.sock bgprouter cli -c 'show lisp site' | grep -E ' yes .* 10.1.0.0/16'"
  conf m "router lisp" "site B" "authentication-key other" >/dev/null
  c m "clear lisp site B" >/dev/null
  c b "clear lisp map-cache" >/dev/null
  wait_for 90 "a wrong key is refused" has m "show lisp statistics" "Authentication failures: +[1-9]"
  check "and nothing is registered" has m "show lisp site B" "Not registered"
  conf m "router lisp" "site B" "authentication-key labkey" >/dev/null
  wait_for 90 "the right key is accepted again" has m "show lisp site B" "ETR .*hkdf"
  check "no message was malformed" has m "show lisp statistics" "Malformed messages: +0$"
  stopm
fi

if run vrf; then
  mapserver
  section "An instance in a VRF"
  for x in "a 1 10.7.1 2001:db8:71" "b 2 10.7.2 2001:db8:72"; do
    set -- $x
    conf $1 "vrf definition red" >/dev/null
    ip netns add $1h; ip link add eth0 netns $1h type veth peer name lan netns $1
    sh -c "ip -n $1h link set eth0 up; ip -n $1h addr add $3.9/24 dev eth0; ip -n $1h -6 addr add $4::9/64 dev eth0 nodad; ip -n $1h route add default via $3.1; ip -n $1h -6 route add default via $4::1"
    conf $1 "interface lan" "vrf forwarding red" "ip address $3.1 255.255.255.0" "ipv6 address $4::1/64" "no shutdown" >/dev/null
    conf $1 "router lisp" "instance-id 7" "service ipv4" "eid-table vrf red" "database-mapping $3.0/24 locator-set L" "service ipv6" "eid-table vrf red" "database-mapping $4::/64 locator-set L" >/dev/null
  done
  conf m "router lisp" "site A" "eid-record instance-id 7 10.7.1.0/24" "eid-record instance-id 7 2001:db8:71::/64" >/dev/null
  conf m "router lisp" "site B" "eid-record instance-id 7 10.7.2.0/24" "eid-record instance-id 7 2001:db8:72::/64" >/dev/null
  wait_for 60 "hosts in the VRF reach each other: IPv4" png ah 10.7.1.9 10.7.2.9
  wait_for 60 "hosts in the VRF reach each other: IPv6" png ah 2001:db8:71::9 2001:db8:72::9
  wait_for 20 "the router itself in the VRF" h a ping -c3 -i0.2 -W1 -I red -I 10.7.1.1 10.7.2.9
  check "not from the default table" sh -c "! ip netns exec a ping -c2 -W1 -I 10.1.0.1 10.7.2.9"
  check "the instance is on the wire" tunnelled 2001:db8:f::1 2001:db8:f::2 5 png ah 10.7.1.9 10.7.2.9
  [ "$failed" = 0 ] || { for n in a b; do echo "--- $n"; c $n "show lisp" "show lisp instance-id 7 ipv4 map-cache" "show ip route vrf red"; h $n sh -c 'ip rule; ip route show table 1275068423; ip route show vrf red; ip -6 rule; ip -6 route show table 1275068423; ip -6 route show vrf red; ip -br link; tc filter show dev lisp7 egress'; done; h a timeout 5 tcpdump -lnni any -c 30 'not port 4342' & h a ping -c3 -i0.2 -W1 -I red -I 10.7.1.1 10.7.2.9; wait $!; h a sh -c 'ip route get 10.7.2.9 from 10.7.1.1 oif red; ip route show vrf red table all | head -30; sysctl net.ipv4.ping_group_range net.ipv4.raw_l3mdev_accept; tc -s filter show dev lisp7 egress; ip -s link show lisp7'; } 2>&1 | sed 's/^/        . /'
  conf a "router lisp" "no instance-id 7" >/dev/null
  wait_for 20 "without the instance nothing is left of it" sh -c "! ip netns exec a sh -c 'ip link; ip rule; ip -6 rule' | grep -E 'lisp7|10.7.1|1275068423'"
  conf b "router lisp" "no instance-id 7" >/dev/null
  stopm
fi

if run vpp; then
  mapserver
  section "The LISP plugin of VPP is a site"
  # VPP owns both ports (AF_PACKET), so the kernel of its namespace has no addresses
  site v 7; h v ip addr flush dev eth0; h v sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0 net.ipv6.conf.all.disable_ipv6=1
  ip netns add vh; ip link add lan netns v type veth peer name eth0 netns vh; ip -n v link set lan up
  h vh sh -c "ip link set lo up; ip link set eth0 up; ip addr add 10.6.0.9/16 dev eth0; ip -6 addr add 2001:db8:66::9/48 dev eth0 nodad
    ip route add default via 10.6.0.1; ip -6 route add default via 2001:db8:66::1"
  # veth leaves checksums to hardware that is not there
  for n in v:eth0 v:lan vh:eth0; do ethtool -K "${n#*:}" tx off >/dev/null 2>&1; h "${n%:*}" ethtool -K "${n#*:}" tx off >/dev/null 2>&1; done
  mkdir -p /run/v
  cat >/run/v/startup.conf <<'X'
unix { nodaemon cli-listen /run/v/cli.sock log /run/v/vpp.log exec /run/v/setup.vpp }
api-segment { prefix lisplab }
socksvr { socket-name /run/v/api.sock }
statseg { socket-name /run/v/stats.sock }
buffers { buffers-per-numa 8192 page-size 4k }
plugins { plugin default { disable } plugin af_packet_plugin.so { enable } plugin lisp_plugin.so { enable } }
X
  cat >/run/v/setup.vpp <<'X'
create host-interface name eth0
create host-interface name lan
set interface state host-eth0 up
set interface state host-lan up
set interface ip address host-eth0 192.0.2.7/24
set interface ip address host-lan 10.6.0.1/16
set interface ip address host-lan 2001:db8:66::1/48
lisp enable
lisp locator-set add ls iface host-eth0 p 1 w 1
lisp map-request itr-rlocs add ls
lisp eid-table add eid 10.6.0.0/16 locator-set ls secret-key labkey key-id sha256
lisp eid-table add eid 2001:db8:66::/48 locator-set ls secret-key labkey key-id sha256
lisp map-server add 192.0.2.100
lisp map-resolver add 192.0.2.100
lisp map-register enable
X
  h v vpp -c /run/v/startup.conf >/run/v/log 2>&1 &
  for f in 4 6; do conf a "router lisp" "service ipv$f" "etr map-server 192.0.2.100 key labkey hash-function sha2" >/dev/null; done
  wait_for 90 "a registers" has m "show lisp site A" "ETR 192.0.2.1, .*sha2"
  # VPP 26.10 computes the code over nothing (its plugin sets op->src, the crypto engines read
  # op->auth_src), so no map server can accept its registrations: a gets VPP's site by hand
  wait_for 90 "VPP's registrations, whose code is wrong, are refused" has m "show lisp statistics" "Authentication failures: +[1-9]"
  check "and nothing of them is in the table" sh -c "! BGPROUTER_API=/run/m/api.sock bgprouter cli -c 'show lisp site V' | grep 192.0.2.7"
  conf a "router lisp" "loc-reach-algorithm rloc-probing" "instance-id 0" "service ipv4" "map-cache 10.6.0.0/16 192.0.2.7 priority 1 weight 1" "service ipv6" "map-cache 2001:db8:66::/48 192.0.2.7 priority 1 weight 1" >/dev/null
  timeout 30 tcpdump -lnnvXi u 'udp port 4342 and host 192.0.2.7 and host 192.0.2.1' >/tmp/v-ctl 2>&1 &
  wait_for 90 "VPP answers our RLOC probes" has a "show lisp" "192.0.2.7 up .*rtt"
  wait_for 60 "a to the host behind VPP and back: IPv4 EIDs" png a 10.1.0.1 10.6.0.9
  wait_for 60 "a to the host behind VPP and back: IPv6 EIDs" png a 2001:db8:a::1 2001:db8:66::9
  wait_for 60 "the host behind VPP to a and back: IPv4 EIDs" png vh 10.6.0.9 10.1.0.1
  wait_for 60 "the host behind VPP to a and back: IPv6 EIDs" png vh 2001:db8:66::9 2001:db8:a::1
  check "large packets" h vh ping -c3 -i0.2 -W1 -s 1400 10.1.0.1
  [ "$failed" = 0 ] || { head -n 60 /tmp/v-ctl; c a "show lisp statistics"; grep -v DEBUG /run/a/log | tail -n 15; grep -v "plugin not loaded" /run/v/log | tail -n 20; for l in "show interface" "show lisp status" "show lisp eid-table" "show lisp adjacencies" "show lisp map-resolvers" "show errors"; do echo "vpp# $l"; vppctl -s /run/v/cli.sock $l; done
    timeout 5 tcpdump -c 12 -lnnXi u 'host 192.0.2.7' & png vh 10.6.0.9 10.1.0.1; wait $!; } 2>&1 | cut -c1-200 | sed 's/^/        . /'
  ip netns pids v | xargs -r kill 2>/dev/null
  conf a "router lisp" "no loc-reach-algorithm rloc-probing" "instance-id 0" "service ipv4" "no map-cache 10.6.0.0/16" "service ipv6" "no map-cache 2001:db8:66::/48" >/dev/null
  stopm
fi

if run oor; then
  section "Open Overlay Router is the map server"
  oor m <<'X'
debug = 3
operating-mode = MS
control-iface = eth0
lisp-site {
    eid-prefix = 10.1.0.0/16
    key-type = 1
    key = labkey
    iid = 0
    accept-more-specifics = false
}
lisp-site {
    eid-prefix = 2001:db8:a::/48
    key-type = 1
    key = labkey
    iid = 0
    accept-more-specifics = false
}
lisp-site {
    eid-prefix = 10.3.0.0/16
    key-type = 1
    key = labkey
    iid = 0
    accept-more-specifics = false
}
lisp-site {
    eid-prefix = 10.2.0.0/16
    key-type = 1
    key = labkey
    iid = 0
    accept-more-specifics = false
    proxy-reply = true
}
X
  # OOR's site starts afresh: the map servers of the parts before had no registrations yet when
  # they started, and OOR keeps such an answer (1 minute) for the TTL of the mapping before (a day)
  ip netns pids o | xargs -r kill 2>/dev/null; sleep 1; ip netns pids o | xargs -r kill -9 2>/dev/null
  oorxtr | oor o
  for n in a b; do for f in 4 6; do conf $n "router lisp" "service ipv$f" "etr map-server 192.0.2.100 key labkey hash-function sha1" >/dev/null; done; done
  c a "clear lisp map-cache" >/dev/null
  wait_for 90 "a registers with OOR, which acknowledges" sh -c "sleep 5; BGPROUTER_API=/run/a/api.sock bgprouter cli -c 'show lisp' | grep -E '192.0.2.100, registered, last acknowledged 00:0[01]'"
  wait_for 90 "a finds OOR's site through it" lig a 10.3.0.1 192.0.2.3 192.0.2.3
  wait_for 90 "a finds b: OOR answers for it" lig a 10.2.0.1 2001:db8:f::2 192.0.2.100
  before=$failed
  wait_for 90 "OOR's site finds a through it" tunnelled 192.0.2.3 192.0.2.1 5 h o ping -c3 -W1 -I 10.3.0.1 10.1.0.1
  oorsays
  wait_for 90 "b finds a, which answers a request that OOR forwarded" has b "lig 10.1.0.1" "10.1.0.0/16" "192.0.2.1 .* up"
  stopm
fi

if run lispers; then
  section "lispers.net is the map server and resolver"
  # Any registration with SHA-1 ends its map server process: lisp_concat_auth_data compares b""
  # with "" and swaps the bytes of a string that is not there. OOR has only SHA-1: it stays away.
  [ ! -d /run/o ] || { ip netns pids o | xargs -r kill 2>/dev/null; sleep 1; }
  { cat <<'X'
lisp enable {
    itr = no
    etr = no
    rtr = no
    map-server = yes
    map-resolver = yes
    ddt-node = no
}
lisp debug {
    map-server = yes
    map-resolver = yes
}
X
    i=0; for p in "10.1.0.0/16 2001:db8:a::/48" "10.2.0.0/16 2001:db8:b::/48" "10.3.0.0/16 2001:db8:c::/48" "10.4.0.0/16 2001:db8:d::/48"; do
      i=$((i + 1)); printf 'lisp site {\n    site-name = site%d\n    authentication-key = labkey\n' $i
      for q in $p; do printf '    allowed-prefix {\n        eid-prefix = %s\n    }\n' "$q"; done; echo "}"
    done; } | lispers m
  # its map server has to answer for its site: its ETR sends the answer to the source port of the
  # outer header, which is the one its own map server happened to use, not to that of the request
  [ -d /run/l ] || lispersxtr sha2 yes | lispers l
  for n in a b; do for f in 4 6; do conf $n "router lisp" "service ipv$f" "etr map-server 192.0.2.100 key labkey hash-function sha2" >/dev/null; done; done
  wait_for 90 "a registers with lispers.net (SHA-2), which acknowledges" sh -c "sleep 5; BGPROUTER_API=/run/a/api.sock bgprouter cli -c 'show lisp' | grep -E '192.0.2.100, registered, last acknowledged 00:0[01]'"
  wait_for 90 "b registers too" sh -c "sleep 5; BGPROUTER_API=/run/b/api.sock bgprouter cli -c 'show lisp' | grep -E '192.0.2.100, registered, last acknowledged 00:0[01]'"
  wait_for 90 "a finds lispers.net's site through it" has a "lig 10.4.0.1" "10.4.0.0/16" "192.0.2.4 .* up"
  wait_for 90 "a finds b through it, for IPv6 EIDs" has a "lig 2001:db8:b::1" "2001:db8:b::/48" "2001:db8:f::2 .* up"
  wait_for 90 "b finds a through it" has b "lig 10.1.0.1" "10.1.0.0/16" "192.0.2.1 .* up"
  wait_for 90 "lispers.net's site finds a through it" tunnelled 192.0.2.4 192.0.2.1 5 h l ping -c3 -W1 -I 10.4.0.1 10.1.0.1
  check "it says that nobody is outside the sites" has a "lig 198.51.100.1" "Negative cache entry"
  stopm
fi

notes a b l
section "Taking it back"
conf a "no router lisp" >/dev/null
wait_for 20 "nothing is left in the kernel" sh -c "! ip netns exec a sh -c 'ip link; ip rule; ip -6 rule; nft list tables; tc filter show dev eth0 ingress' | grep -Ei 'lisp|lookup 12750|from 10\\.'"
section "Logs"
for n in a b px; do [ -d /run/$n ] || continue; check "$n: no panic, no error" sh -c "! grep -E 'panic|ERROR|level=WARN.*lisp' /run/$n/log | grep -Ev 'configuration change disrupts|does not answer probes'"; done
echo "passed: $pass  failed: $failed"
if [ -n "${HOLD:-}" ]; then sleep infinity; fi
[ "$failed" = 0 ]

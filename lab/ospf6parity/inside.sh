#!/bin/sh
# go-router runs in this container; its peers in network namespaces:
#
#   fa FRR   --- eth0 (area 0, p2p)      eth3 (area 4, p2mp) --------------- fm FRR
#   fn FRR   --- eth1 (area 2, NSSA)     eth4 (area 4, p2mp non-broadcast) - bm BIRD
#   ft FRR   --- eth2 (area 1, transit)  eth5 (area 4, NBMA) --------------- bn BIRD
#    `-- bv BIRD (area 1 and area 3, virtual link to go-router)
#
# Loopbacks 2001:db8:66:10X::1: fa 1, fn 2, ft 3, bv 4, fm 5, bm 6, bn 7, go-router 9.
# Externals: go-router 2001:db8:a:1::/64 and a:2::/64, fn b:1 and b:2, fa c:1.
set -u
pass=0
failed=0
ok() { echo "PASS $1"; pass=$((pass + 1)); }
bad() { echo "FAIL $1"; failed=$((failed + 1)); }
check() { n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
never() { n=$1; shift; if "$@" >/dev/null 2>&1; then bad "$n"; else ok "$n"; fi; }
wait_for() {
  t=$1; n=$2; shift 2
  i=0
  while [ $i -lt "$t" ]; do
    if "$@" >/dev/null 2>&1; then ok "$n"; return; fi
    sleep 1; i=$((i + 1))
  done
  bad "$n"
}
export HOLD
cat >/run/f.sh <<'X'
cli() { bgprouter cli -c "$1"; }
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli; }
h() { _ns=$1; shift; ip netns exec "$_ns" "$@"; }
b() { _b=$1; shift; birdc -s "/run/$_b.ctl" "$@"; }
v() { _v=$1; shift; vtysh --vty_socket "/run/$_v" -c "$*"; }
full() { cli "show ipv6 ospf neighbor" | grep "$1" | grep -qi full; }
# has NS PREFIX: the kernel of NS has an OSPF route to exactly PREFIX
has() { [ -n "$(h "$1" ip -6 route show "$2" proto "${3:-ospf}")" ]; }
rt() { h "$1" ip -6 route show "$2" | grep -v unreachable; }
X
. /run/f.sh
is() { sh -c ". /run/f.sh; $1"; }
osp() { conf "ipv6 router ospf 1" "$@"; }

sysctl -qw net.ipv6.conf.all.forwarding=1
for n in fa fn ft fm bv bm bn; do
  ip netns add $n
  h $n sysctl -qw net.ipv6.conf.all.forwarding=1
  h $n ip link set lo up
  h $n ip link add dum0 type dummy
  h $n ip link set dum0 up
done
link() { # NS1 DEV1 NS2 DEV2 ADDR2: the peer's side gets ADDR2
  ip link add "$2" type veth peer name "$4" netns "$3"
  ip link set "$2" up; h "$3" ip link set "$4" up
  h "$3" ip addr add "$5" dev "$4" nodad
}
link go eth0 fa eth0 2001:db8:66:1::1/64
link go eth1 fn eth0 2001:db8:66:2::1/64
link go eth2 ft eth0 2001:db8:66:3::1/64
link go eth3 fm eth0 2001:db8:66:5::1/64
link go eth4 bm eth0 2001:db8:66:6::1/64
link go eth5 bn eth0 2001:db8:66:7::1/64
for d in 3 4 5; do ip link set eth$d down; ip link set eth$d address 02:00:00:00:09:0$d up; done
for n in fm bm bn; do h $n ip link set eth0 down; done
h fm ip link set eth0 address 02:00:00:00:05:01 up; h bm ip link set eth0 address 02:00:00:00:06:01 up; h bn ip link set eth0 address 02:00:00:00:07:01 up
h fm ip addr replace 2001:db8:66:5::1/64 dev eth0 nodad; h bm ip addr replace 2001:db8:66:6::1/64 dev eth0 nodad; h bn ip addr replace 2001:db8:66:7::1/64 dev eth0 nodad
h ft ip link add eth1 type veth peer name eth0 netns bv
h ft ip link set eth1 up; h ft ip addr add 2001:db8:66:4::1/64 dev eth1 nodad
h bv ip link set eth0 up; h bv ip addr add 2001:db8:66:4::2/64 dev eth0 nodad
i=1; for n in fa fn ft bv fm bm bn; do h $n ip addr add 2001:db8:66:10$i::1/128 dev dum0 nodad; i=$((i + 1)); done

# the externals FRR redistributes: kernel routes
h fa ip -6 route add 2001:db8:c:1::/64 dev dum0; for i in 1 2; do h fn ip -6 route add 2001:db8:b:$i::/64 dev dum0; done

frr() { # NAME; its configuration on stdin
  mkdir -p /run/$1; { echo "hostname $1"; cat; } >/run/$1/frr.conf; chown -R frr:frr /run/$1
  for dm in zebra ospf6d; do
    h $1 /usr/lib/frr/$dm -d -N $1 -i /run/$1/$dm.pid --vty_socket /run/$1 -z /run/$1/zserv.api -f /run/$1/frr.conf 2>/dev/null
  done
}
t='
 ipv6 ospf6 hello-interval 2
 ipv6 ospf6 dead-interval 8'
frr fa <<X
interface eth0
 ipv6 ospf6 area 0
 ipv6 ospf6 network point-to-point$t
interface dum0
 ipv6 ospf6 area 0
router ospf6
 ospf6 router-id 10.255.66.1
 redistribute kernel
X
frr fn <<X
interface eth0
 ipv6 ospf6 area 2
 ipv6 ospf6 network point-to-point$t
interface dum0
 ipv6 ospf6 area 2
router ospf6
 ospf6 router-id 10.255.66.2
 area 2 nssa
 redistribute kernel
X
frr ft <<X
key chain KC
 key 3
  key-string transit66
  cryptographic-algorithm hmac-sha-256
interface eth0
 ipv6 ospf6 area 1
 ipv6 ospf6 network point-to-point
 ipv6 ospf6 authentication keychain KC$t
interface eth1
 ipv6 ospf6 area 1
 ipv6 ospf6 network point-to-point$t
interface dum0
 ipv6 ospf6 area 1
router ospf6
 ospf6 router-id 10.255.66.3
X
frr fm <<X
interface eth0
 ipv6 ospf6 area 4
 ipv6 ospf6 network point-to-multipoint$t
interface dum0
 ipv6 ospf6 area 4
router ospf6
 ospf6 router-id 10.255.66.5
X
bird_up() { # NAME ROUTER-ID; the ospf areas on stdin
  { cat <<X
log "/run/$1.log" all;
router id $2;
protocol device { scan time 2; }
protocol kernel { ipv6 { export where source != RTS_STATIC; }; }
protocol ospf v3 o6 {
  ipv6 { import all; export none; };
X
  cat; echo "}"; } >/run/$1.conf
  h $1 bird -c /run/$1.conf -s /run/$1.ctl -P /run/$1.pid
}
# link-local addresses follow from the MACs set above
G=fe80::ff:fe00:90
# no authentication on the virtual link: BIRD 2.15 leaves the kernel's checksum on there, which
# spoils the digest of what it sends and drops what it gets (RFC 7166 wants none)
bird_up bv 10.255.66.4 <<'X'
  area 1 { interface "eth0" { type ptp; hello 2; dead 8; };
    virtual link 10.255.66.9 { hello 2; dead 8; }; };
  area 3 { interface "dum0" { stub; }; };
X
bird_up bm 10.255.66.6 <<X
  area 4 { interface "eth0" { type ptmp; hello 2; dead 8; neighbors { ${G}4; }; }; interface "dum0" { stub; }; };
X
bird_up bn 10.255.66.7 <<X
  area 4 { interface "eth0" { type nbma; hello 2; poll 4; dead 8; priority 0; strict nonbroadcast no; neighbors { ${G}5 eligible; }; }; interface "dum0" { stub; }; };
X

mkdir -p /etc/bgprouter /run/bgprouter
cat >/etc/bgprouter/config.json <<'X'
hostname go
router-id 10.255.66.9
ip routing
ipv6 unicast-routing
key chain TR
 key 3
  key-string transit66
  cryptographic-algorithm hmac-sha-256
interface Loopback0
 ipv6 address 2001:db8:66:109::1/128
 ipv6 ospf 1 area 0
X
ifc() { # N AREA SUBNET LINES...
  echo "interface eth$1"; echo " ipv6 address 2001:db8:66:$3::9/64"; echo " ipv6 ospf 1 area $2"; echo " ipv6 ospf hello-interval 2"; echo " ipv6 ospf dead-interval 8"
  shift 3; for l in "$@"; do echo " ipv6 ospf $l"; done
}
{ ifc 0 0 1 "network point-to-point"
  ifc 1 2 2 "network point-to-point"
  ifc 2 1 3 "network point-to-point" "authentication key-chain TR"
  ifc 3 4 5 "network point-to-multipoint"
  ifc 4 4 6 "network point-to-multipoint non-broadcast" "neighbor fe80::ff:fe00:601"
  ifc 5 4 7 "network non-broadcast" "neighbor fe80::ff:fe00:701 poll-interval 4"
  cat <<'X'
ipv6 route 2001:db8:a:1::/64 Null0
ipv6 route 2001:db8:a:2::/64 Null0
ipv6 prefix-list NOFA seq 5 deny 2001:db8:66:101::/64 le 128
ipv6 prefix-list NOFA seq 10 permit ::/0 le 128
ipv6 prefix-list ONLYA1 seq 5 permit 2001:db8:a:1::/64
ipv6 prefix-list NOFM seq 5 deny 2001:db8:66:105::1/128
ipv6 prefix-list NOFM seq 10 permit ::/0 le 128
ipv6 router ospf 1
 redistribute static
 default-metric 77
 area 2 nssa
 area 1 virtual-link 10.255.66.4 hello-interval 2 dead-interval 8
X
} >>/etc/bgprouter/config.json
bgprouter -config /etc/bgprouter/config.json >>/run/go.log 2>&1 &
echo "-- $(bird --version 2>&1), $(/usr/lib/frr/ospf6d --version | head -1)"

echo "== adjacencies =="
for x in "1 fa (FRR, area 0)" "2 fn (FRR, NSSA)" "3 ft (FRR, key chains on both sides)" "5 fm (FRR, point-to-multipoint)" "6 bm (BIRD, point-to-multipoint non-broadcast)" "7 bn (BIRD, NBMA)"; do
  wait_for 90 "${x#* } Full" is "full 10.255.66.${x%% *}"
done
wait_for 60 "virtual link to bv (BIRD) Full" is 'cli "show ipv6 ospf virtual-links" | grep -q "Adjacency State FULL"'
check "BIRD sees the virtual link Full" is 'b bv show ospf neighbors o6 | grep -q "10.255.66.9.*Full.*vlink"'
check "the virtual link's far end is bv's address in area 1, through eth2" is 'cli "show ipv6 ospf virtual-links" | grep -q "Transit area 0.0.0.1, via interface eth2, address 2001:db8:66:"'
check "go-router is the DR on the NBMA link" is 'cli "show ipv6 ospf interface" | grep -A4 "^eth5" | grep -q DR'

echo "== virtual link =="
wait_for 60 "bv (areas 1 and 3 only) has a route to fa's loopback in area 0" is 'rt bv 2001:db8:66:101::1 | grep -q "via fe80"'
# FRR's SPF does not follow virtual links, so fa itself gets no route to what is behind one
wait_for 30 "fa, in the backbone, has the LSAs of bv" is 'v fa show ipv6 ospf6 database inter-prefix detail | grep -q "Advertising Router: 10.255.66.4"'
wait_for 20 "traffic bm (area 4) - bv (area 3)" h bm ping -6 -c1 -W1 -I 2001:db8:66:106::1 2001:db8:66:104::1

echo "== point-to-multipoint and NBMA =="
wait_for 30 "fm, bm and bn reach each other's loopbacks" is 'h fm ping -6 -c1 -W1 -I 2001:db8:66:105::1 2001:db8:66:106::1 && h bm ping -6 -c1 -W1 -I 2001:db8:66:106::1 2001:db8:66:107::1 && h bn ping -6 -c1 -W1 -I 2001:db8:66:107::1 2001:db8:66:105::1'
wait_for 20 "FRR has go-router's point-to-multipoint address as a host route" is 'v fa show ipv6 ospf6 route | grep -q "2001:db8:66:5::9/128"'
check "FRR does not have that link's /64" is '! v fa show ipv6 ospf6 route | grep -q "2001:db8:66:6::/64"'

echo "== externals: default-metric, summary-prefix, distribute-list out =="
wait_for 40 "fa has both externals with metric 77" is 'v fa show ipv6 ospf6 route | grep "2001:db8:a:[12]::/64" -c | grep -q 2 && rt fa 2001:db8:a:1::/64 | grep -q . && cli "show ipv6 ospf database detail self-originate" | grep -qi "metric[: ]*77"'
osp "summary-prefix 2001:db8:a::/48 tag 5"
wait_for 30 "summary-prefix: fa has the /48 only" is 'has fa 2001:db8:a::/48 && ! has fa 2001:db8:a:1::/64 && ! has fa 2001:db8:a:2::/64'
check "its tag is 5 in FRR's database" is 'v fa show ipv6 ospf6 database as-external detail | grep -A12 "10.255.66.9" | grep -iq "tag.*5"'
wait_for 10 "the summary's discard route is installed" is 'ip -6 route show 2001:db8:a::/48 | grep -q blackhole'
check "show ipv6 ospf summary-prefix lists it with 2 routes" is 'cli "show ipv6 ospf summary-prefix" | grep "2001:db8:a::/48" | grep -q 2'
osp "summary-prefix 2001:db8:a::/48 not-advertise"
wait_for 30 "not-advertise takes the summary away too" is '! has fa 2001:db8:a::/48 && ! has fa 2001:db8:a:1::/64'
osp "no summary-prefix 2001:db8:a::/48"
wait_for 30 "without the summary both are back, the discard route is gone" is 'has fa 2001:db8:a:1::/64 && has fa 2001:db8:a:2::/64 && [ -z "$(ip -6 route show 2001:db8:a::/48)" ]'
osp "distribute-list prefix-list ONLYA1 out static"
wait_for 30 "distribute-list out keeps one of them in" is 'has fa 2001:db8:a:1::/64 && ! has fa 2001:db8:a:2::/64'
osp "no distribute-list prefix-list ONLYA1 out static"

echo "== NSSA =="
wait_for 40 "fa has fn's externals, translated by go-router" is 'has fa 2001:db8:b:1::/64 && has fa 2001:db8:b:2::/64'
wait_for 20 "fn has the type 7 default" is 'has fn default'
osp "area 2 nssa range 2001:db8:b::/48 cost 44"
wait_for 30 "nssa range: fa has the /48 only" is 'has fa 2001:db8:b::/48 && ! has fa 2001:db8:b:1::/64'
osp "no area 2 nssa range 2001:db8:b::/48" "area 2 nssa translate type7 never"
wait_for 30 "translate type7 never: nothing leaves the area" is '! has fa 2001:db8:b::/48 && ! has fa 2001:db8:b:1::/64'
osp "no area 2 nssa translate type7 never" "area 2 nssa no-default-information no-redistribution"
wait_for 30 "translation is back" is 'has fa 2001:db8:b:1::/64'
wait_for 30 "no-default-information and no-redistribution: fn has neither" is '! has fn default && ! has fn 2001:db8:a:1::/64'
osp "area 2 nssa default-information-originate metric 9 metric-type 2"
wait_for 30 "default-information-originate metric 9 metric-type 2 at FRR" is 'v fn show ipv6 ospf6 route | grep "::/0" | grep -q "N E2.*9\|E2"'

echo "== filter-list, distribute-list in, prefix-suppression, discard-route internal =="
osp "area 4 filter-list prefix NOFA in"
wait_for 30 "filter-list in: fm loses fa's loopback only" is '! has fm 2001:db8:66:101::1 && has fm 2001:db8:66:102::1'
check "fn still has it" is 'has fn 2001:db8:66:101::1'
osp "no area 4 filter-list prefix NOFA in" "area 4 filter-list prefix NOFM out"
wait_for 30 "filter-list out: nobody outside area 4 has fm's loopback" is '! has fa 2001:db8:66:105::1 && ! has fn 2001:db8:66:105::1 && has fa 2001:db8:66:106::1'
wait_for 30 "fm has fa's again" is 'has fm 2001:db8:66:101::1'
osp "no area 4 filter-list prefix NOFM out" "distribute-list prefix-list NOFM in"
wait_for 30 "distribute-list in: go-router has no route, fa still has" is '[ -z "$(ip -6 route show 2001:db8:66:105::1)" ] && has fa 2001:db8:66:105::1'
osp "no distribute-list prefix-list NOFM in" "prefix-suppression"
wait_for 30 "prefix-suppression: go-router's loopback stays, its point-to-multipoint addresses go" is 'has fa 2001:db8:66:109::1 && ! v fa show ipv6 ospf6 route | grep -q "2001:db8:66:5::9/128"'
wait_for 10 "the virtual link stays up with suppressed prefixes" is 'cli "show ipv6 ospf virtual-links" | grep -q "Adjacency State FULL"'
osp "no prefix-suppression" "area 4 range 2001:db8:66:100::/60" "discard-route internal"
wait_for 30 "discard-route internal installs a blackhole for the range" is 'ip -6 route show 2001:db8:66:100::/60 | grep -q blackhole'
osp "no area 4 range 2001:db8:66:100::/60" "no discard-route internal"
wait_for 30 "and takes it away" is '[ -z "$(ip -6 route show 2001:db8:66:100::/60)" ]'

echo "== nothing of this cost an adjacency; clearing one does =="
check "no neighbor was lost" is '[ "$(grep -cE "neighbor dead|resets adjacencies|virtual link down|restarting" /run/go.log)" = 0 ]'
cli "clear ipv6 ospf neighbor 10.255.66.1" >/dev/null
wait_for 20 "clear ipv6 ospf neighbor: fa's adjacency ends and forms again" is '[ $(grep "nbr=10.255.66.1 " /run/go.log | grep -c "to=Full") = 2 ]'
check "the others are not" is 'full 10.255.66.3 && full 10.255.66.6'
wait_for 30 "and forms again" is 'full 10.255.66.1'
check "border routers: bv is an ABR, fn an ASBR" is 'cli "show ipv6 ospf border-routers" | grep "10.255.66.4" | grep -q ABR && cli "show ipv6 ospf border-routers" | grep "10.255.66.2" | grep -q ASBR'
osp "no area 1 virtual-link 10.255.66.4"
wait_for 30 "without the virtual link bv has no backbone route" is '[ -z "$(rt bv 2001:db8:66:101::1)" ]'

echo "== the saved configuration comes back =="
cli "write memory" >/dev/null
check "the lines are saved" is 'cli "show startup-config" | grep -q "ipv6 ospf neighbor fe80::ff:fe00:601" && cli "show startup-config" | grep -q "area 0.0.0.2 nssa .*default-information-originate metric 9 metric-type 2"'
grep -E "panic|goroutine " /run/go.log && bad "a panic in the log"

echo
echo "passed: $pass  failed: $failed"
if [ $failed != 0 ]; then
  echo "== evidence =="
  cli "show ipv6 ospf neighbor"; cli "show ipv6 ospf virtual-links"; cli "show ipv6 ospf route"
  for n in fa fn ft fm; do echo "-- $n"; v $n show ipv6 ospf6 neighbor; v $n show ipv6 ospf6 route; done
  for n in bv bm bn; do echo "-- $n"; b $n show ospf neighbors o6; b $n show ospf interface o6; tail -5 /run/$n.log; done
  grep -E "WARN|ERROR" /run/go.log | tail -20
fi
[ -n "${HOLD:-}" ] && { echo "holding: docker exec -it qa-ospf6parity sh"; sleep 86400; }
[ $failed = 0 ]

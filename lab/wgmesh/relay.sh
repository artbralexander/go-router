#!/bin/bash
# Two sites behind NAT in the WireGuard mesh: routers with nothing but their configuration
# (docs/wg-mesh.md, "Two sites behind NAT"), kernel tunnels, and traffic that runs while the path
# changes between the relay of an anchor and the direct one.
# Run from the repository root with Git Bash. Requires the standard lab image.
#
#   anchors 1, 2 (172.29.233.11, .12) - the Internet - NAT 3 (.30) - site 3 (192.168.3.10)
#                                                    - NAT 4 (.40) - site 4 (192.168.4.10)
#
# For IPv6 the NATs are firewalls that let only answers in: 2001:db8:233:N::10 is site N.
# VRF red has BFD, blue has none. KEEP=1 leaves the containers up, DEBUG=1 runs the routers with -debug.
. "$(dirname "$0")/../lib.sh"
lab_begin wgmesh-relay "$@"
[ -n "$_lab_list" ] && exit 0
root=$(pwd -W 2>/dev/null || pwd)
tag=bgp-wgrelay-$$-$RANDOM
vol=$tag-files net=$tag-net
nodes=()
cleanup() {
  [ "${KEEP:-0}" = 1 ] && { echo "containers kept: $tag-*"; return; }
  [ ${#nodes[@]} -gt 0 ] && docker rm -f -v "${nodes[@]}" >/dev/null 2>&1
  docker network rm "$net" >/dev/null 2>&1
  docker volume rm "$vol" >/dev/null 2>&1
}
trap 'cleanup; rm -f "$_lab_cap"' EXIT
infra() { echo "INFRASTRUCTURE: $*" >&2; exit 2; }

docker volume create "$vol" >/dev/null || infra "docker does not answer"
docker network create --internal --ipv6 --subnet 172.29.233.0/24 --subnet 2001:db8:233::/48 "$net" >/dev/null || infra "no lab network"
docker run --rm -i -v "$root:/src:ro" -v "$vol:/lab" -v bgprouter-gocache:/root/.cache/go-build -w /src -e CGO_ENABLED=0 golang:1.24 sh -es <<'X' || infra "the router or its keys do not build"
go build -o /lab/router .
r=/lab/router
$r mesh key generate -dir /lab/issuer ed25519 ROOT >/dev/null
root=$($r mesh key show -dir /lab/issuer ROOT)
for i in 1 2 3 4; do
  d=/lab/$i/keys
  role=spoke; [ $i -gt 2 ] || role=anchor
  $r mesh key generate -dir $d ed25519 SIGN >/dev/null
  for k in "" 2; do
    $r mesh key generate -dir $d wireguard WG$k >/dev/null
    $r mesh cert issue -dir /lab/issuer -root ROOT -serial $((i * 10 + ${k:-1})) -site 10.255.7.$i -role $role -asn 420000000$i \
      -wg "$($r mesh key show -dir $d WG$k)" -sign "$($r mesh key show -dir $d SIGN)" -rt 65000:100,65000:200 -valid 720h > /tmp/c
    $r mesh cert import -dir $d SITE$k < /tmp/c
  done
done
for i in 1 2; do
  cat > /lab/$i/router.cfg <<C
hostname anchor$i
router-id 10.255.7.$i
wireguard mesh
 local-identity key WG
 signing key SIGN
 certificate SITE
 site-id 10.255.7.$i
 role anchor
 endpoint advertise ipv4 static 172.29.233.1$i
 trust root-key $root
 relay
!
router bgp 420000000$i
C
done
for i in 3 4; do
  cat > /lab/$i/router.cfg <<C
hostname site$i
router-id 10.255.7.$i
wireguard mesh
 local-identity key WG
 signing key SIGN
 certificate SITE
 site-id 10.255.7.$i
 source-interface eth0
 endpoint advertise ipv4 nat
 anchor 172.29.233.11 port 51820 key $($r mesh key show -dir /lab/1/keys WG)
 anchor 172.29.233.12 port 51820 key $($r mesh key show -dir /lab/2/keys WG)
 trust root-key $root
!
vrf definition red
 rd 10.255.7.$i:100
 route-target both 65000:100
 wireguard-overlay
  listen-port 51901
  tunnel-address 100.64.1.$i/24
!
vrf definition blue
 rd 10.255.7.$i:200
 route-target both 65000:200
 wireguard-overlay
  listen-port 51902
  tunnel-address 100.64.2.$i/24
  no bfd
!
router bgp 420000000$i
 address-family ipv4 vrf red
  network 10.47.$i.1/32
 exit-address-family
 address-family ipv4 vrf blue
  network 10.47.$i.1/32
 exit-address-family
C
done
X

natimage=$(printf 'FROM bgplab-gorouter\nRUN apk add --no-cache -q conntrack-tools\n' | docker build -q -) || infra "no image for the NATs"
for i in 1 2; do
  docker run -d --name "$tag-$i" --network "$net" --ip "172.29.233.1$i" --ip6 "2001:db8:233::1$i" --cap-add NET_ADMIN -v "$vol:/lab:ro" --entrypoint sh bgplab-gorouter -ec '
    [ -d /run/site ] || cp -a "/lab/$1" /run/site
    exec /lab/router -config /run/site/router.cfg $2' sh "$i" "${DEBUG:+-debug}" >/dev/null || infra "anchor $i does not start"
  nodes+=("$tag-$i")
done
for i in 3 4; do
  # The NAT: the same port for every destination; what nobody inside asked for is dropped.
  docker run -d --name "$tag-nat$i" --network "$net" --ip "172.29.233.${i}0" --ip6 "2001:db8:233::${i}0" --cap-add NET_ADMIN \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 --entrypoint sh "$natimage" -ec '
    nft -f - <<X
table ip nat {
  chain post { type nat hook postrouting priority 100; oifname "eth0" masquerade; }
  chain in { type filter hook input priority 0; iifname "eth0" udp dport 1024-65535 drop; }
}
table ip6 fw {
  chain f { type filter hook forward priority 0; iifname "eth0" ct state established,related accept; iifname "eth0" drop; }
}
X
    exec sleep 36000' >/dev/null || infra "NAT $i does not start"
  docker run -d --name "$tag-$i" --network none --cap-add NET_ADMIN --cap-add BPF --cap-add PERFMON --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --sysctl net.ipv4.tcp_l3mdev_accept=1 --sysctl net.ipv4.udp_l3mdev_accept=1 -v "$vol:/lab:ro" --entrypoint sh bgplab-gorouter -ec '
      [ -d /run/site ] || cp -a "/lab/$1" /run/site
      until ip route show default | grep -q eth0; do sleep 0.2; done
      exec /lab/router -config /run/site/router.cfg $2' sh "$i" "${DEBUG:+-debug}" >/dev/null || infra "site $i does not start"
  nodes+=("$tag-nat$i" "$tag-$i")
done
cable() { # site: between it and its NAT
  docker run --rm --network host --pid host --privileged --entrypoint sh bgplab-gorouter -ec '
    ip link add "$4a" type veth peer name "$4b"
    ip link set "$4b" netns "$2" name in0; ip link set "$4a" netns "$1" name eth0
    nsenter -t "$2" -n sh -c "ip addr add 192.168.$3.1/24 dev in0; ip addr add 2001:db8:233:$3::1/64 dev in0 nodad; ip link set in0 up"
    nsenter -t "$1" -n sh -c "ip addr add 192.168.$3.10/24 dev eth0; ip addr add 2001:db8:233:$3::10/64 dev eth0 nodad; ip link set eth0 up
      ip -6 route add default via 2001:db8:233:$3::1; ip route add default via 192.168.$3.1"' \
    sh "$(docker inspect -f '{{.State.Pid}}' "$tag-$1")" "$(docker inspect -f '{{.State.Pid}}' "$tag-nat$1")" "$1" "wr$RANDOM"
}
for i in 3 4; do cable $i || infra "no link to NAT $i"; done

# ---- helpers ----------------------------------------------------------------------
run() { local i=$1; shift; docker exec "$tag-$i" "$@"; }
cli() { local i=$1 a=() x; shift; for x in "$@"; do a+=(-c "$x"); done; run "$i" /lab/router cli "${a[@]}"; }
hush() { local o; o=$("$@" 2>&1); local rc=$?; printf '%s\n' "$o"; return $rc; }
not() { ! "$@"; }
has() { local re=$1 o; shift; o=$("$@" 2>&1); printf '%s\n' "$o"; grep -Eq -- "$re" <<<"$o"; }
hasnt() { local re=$1 o; shift; o=$("$@" 2>&1) || { printf '%s\n' "$o"; return 1; }; printf '%s\n' "$o"; ! grep -Eq -- "$re" <<<"$o"; }
typed() { # site line...: nothing is refused; the reminder to save is no refusal
  local o; o=$(cli "$@" 2>&1) || { printf '%s\n' "$o"; return 1; }
  printf '%s\n' "$o"; ! grep -v 'differs from the saved one' <<<"$o" | grep -q '^%'
}
paths() { cli "$1" 'show wireguard mesh paths'; }
sites() { # vrf...: the customer networks, on the VRF devices
  local i v
  for i in 3 4; do for v in red blue; do
    quiet_wait 30 run $i ip link show $v
    run $i ip addr replace "10.47.$i.1/32" dev $v
  done; done
}
# path of the tunnels between 3 and 4 as metrics have it: one line for each device of each site
state() {
  local i
  for i in 3 4; do cli $i 'show wireguard mesh paths' | awk -v s=$i '
    /^ *wg-/ { d = $1; other = ($0 ~ /site 10\.255\.7\.[34]/) }
    other && /Hole punched:/ { print s, d, "punched" }
    other && /Relayed by anchor/ { print s, d, "relay", $4 }
    other && /No path yet:/ { print s, d, "down" }'; done
}
all() { # PATH: every device of both sites
  local o; o=$(state); printf '%s\n' "$o"; [ "$(grep -c " $1" <<<"$o")" = 4 ] && [ "$(wc -l <<<"$o")" = 4 ]
}
png() { hush run "$1" ping -I "$2" -I "10.47.$1.1" -c "${4:-3}" -i 0.2 -W 2 "10.47.$3.1"; }
traffic() { local v; for v in red blue; do png 3 $v 4 && png 4 $v 3 || return 1; done; }
count() { docker logs "$tag-$1" 2>&1 | grep -cE -- "$2"; } # site regexp
flow_start() { local v; for v in red blue; do
  docker exec -d "$tag-3" sh -c "echo \$\$ > /tmp/flow-$v.pid; exec ping -D -I $v -I 10.47.3.1 -i 0.1 -w 900 10.47.4.1 > /tmp/flow-$v 2>&1"; done; sleep 1; }
# flow_check NAME RED BLUE: the longest silence in each VRF, at most that many seconds
flow_check() {
  local v lost gap got max
  for v in red blue; do
    max=$2; [ $v = red ] || max=$3
    run 3 sh -c "kill -INT \$(cat /tmp/flow-$v.pid); sleep 1" >/dev/null 2>&1
    read -r got lost gap <<<"$(run 3 cat "/tmp/flow-$v" | awk '
      /bytes from/ { t = substr($1, 2) + 0; if (!n) first = t; else if (t - last > gap) gap = t - last; last = t; n++ }
      /packets transmitted/ { sent = $1; total = $0; sub(/.*time /, "", total); total += 0 }
      END { if (!n) { print 0, 0, 999; exit }
        end = first + total / 1000; if (end - last > gap) gap = end - last
        printf "%d %d %.1f\n", n, sent - n, gap }')"
    measure "$1, $v: lost of $((got + lost)) pings" "$lost" pings
    measure "$1, $v: longest silence" "$gap" s
    check "$1, $v: traffic stands still for at most $max s" awk -v g="$gap" -v m="$max" -v n="$got" 'BEGIN { exit !(n > 0 && g <= m) }'
  done
}
between() { # drop|pass: UDP straight between the two NATs
  docker exec "$tag-nat3" sh -c 'nft delete table ip cut; nft delete table ip6 cut' 2>/dev/null
  [ "$1" = pass ] || docker exec "$tag-nat3" nft 'table ip cut { chain f { type filter hook forward priority 0; ip daddr 172.29.233.40 drop; }; chain p { type filter hook prerouting priority -300; ip saddr 172.29.233.40 drop; }; }
    table ip6 cut { chain p { type filter hook prerouting priority -300; ip6 saddr 2001:db8:233:4::/64 drop; ip6 daddr 2001:db8:233:4::/64 drop; }; }'
}
mapping() { # same|changing: how both NATs give out ports; what they know is forgotten
  local i r=masquerade; [ "$1" = same ] || r='masquerade fully-random'
  for i in 3 4; do
    docker exec "$tag-nat$i" sh -c "nft flush chain ip nat post; nft add rule ip nat post oifname eth0 $r; conntrack -F" >/dev/null 2>&1 || infra "NAT $i does not forget its connections"
  done
}
voice() { cli 3 'show policy-map interface eth0' | sed -n '/Class-map: VOICE /,/pkts output/s|.*(pkts output/bytes output) \([0-9]*\)/.*|\1|p' | head -n 1; }
# queue NAME: the uplink's queue follows what is inside of the tunnel (docs/qos.md)
queue() {
  local a b c
  a=$(voice)
  run 3 ping -q -I red -I 10.47.3.1 -Q 0xb8 -c 50 -i 0.02 10.47.4.1 >/dev/null; b=$(voice)
  run 3 ping -q -I red -I 10.47.3.1 -c 50 -i 0.02 10.47.4.1 >/dev/null; c=$(voice)
  echo "  ----  $1: 50 packets of a call, $((b - a)) in the queue VOICE; 50 others, $((c - b))"
  check "$1: a call has its queue" test $((b - a)) -ge 48
  check "$1: other traffic does not get it" test $((c - b)) -le 2
}
diag() {
  local d=$1 i
  for i in 1 2 3 4; do
    diag_gorouter "$d" "$tag-$i" wg nft vrf bgp kernel
    dump "$d/mesh-$i.txt" docker exec "$tag-$i" /lab/router cli -c 'show wireguard mesh' -c 'show wireguard mesh paths' -c 'show wireguard mesh relay'
  done
}

# ---- the checks ----------------------------------------------------------------------
section relay "The relay connects two sites that cannot reach each other"
between drop
sites
wait_for 90 "both VRFs of both sites use a relay" all relay
wait_for 20 "traffic in both VRFs, both ways" traffic
check "a line in the log says so" has 'site connected through a relay.*anchor=10\.255\.7\.[12]' docker logs "$tag-3"
same_anchor() { local o; o=$(state); printf '%s\n' "$o"; [ "$(awk '{ print $2, $4 }' <<<"$o" | sort -u | wc -l)" = 2 ]; } # each tunnel chooses for itself
wait_for 10 "both ends of each tunnel use the same anchor" same_anchor
check "show says who sees what" has 'Relayed by anchor 10\.255\.7\.[12] .*its operator sees how much is sent and when, not what' paths 3
check "the anchor shows its pairs" has '10\.255\.7\.3 port 51901 .*10\.255\.7\.4 port 51901 .*: relaying' cli 1 'show wireguard mesh relay'
check "wg-ctl needs no relay without direct-peering" has 'nothing needs this one' paths 3
wait_for 20 "punching failed, and says why" has 'hole punching failed, staying on the relay.*reason=.*next-try=' docker logs "$tag-3"

section qos "qos pre-classify: classes survive on the relay, and later on the direct path"
check "site 3 shapes its uplink" typed 3 'configure terminal' 'class-map match-any VOICE' 'match dscp ef' 'policy-map LINE' 'class VOICE' 'priority 5000' \
  'policy-map WAN' 'class class-default' 'shape average 50000000' 'service-policy LINE' 'interface eth0' 'service-policy output WAN' 'wireguard mesh' 'qos pre-classify' end
wait_for 20 "the tunnel is classified before encryption" has 'Classified before encryption: .*wg-red' cli 3 'show policy-map interface eth0'
check "the path is still the relay" all relay
queue "relayed"

section punch "Hole punching works at the next attempt, under traffic"
flow_start
between pass
wait_for 90 "every tunnel is direct" all punched
check "one line for each device" test "$(count 3 'hole punching worked')" = 2
sleep 5
flow_check "relay to direct" 1 1
fwd() { local i; for i in 1 2; do cli $i 'show wireguard mesh relay' | sed -n 's/.* pairs, \([0-9]*\) packets.*/\1/p'; done; }
n=$(fwd); traffic >/dev/null; sleep 1
same "packets over the relay while the path is direct" "$n" "$(fwd)"
queue "hole punched"
check "the queues are taken back" typed 3 'configure terminal' 'interface eth0' 'no service-policy output WAN' 'wireguard mesh' 'no qos pre-classify' end
check "the relay says so" has '10\.255\.7\.4 port 51902 .*: direct' cli 1 'show wireguard mesh relay'

section rotate "A site changes its key on a direct path"
flow_start
check "site 4 announces its next key" hush cli 4 'configure terminal' 'wireguard mesh' 'next-identity key WG2' 'next-certificate SITE2' 'rotation-delay 10' end
wait_for 40 "site 4 switches" has 'switching to the next key' docker logs "$tag-4"
sleep 15
flow_check "key rotation" 6 6
check "the configuration follows" typed 4 'configure terminal' 'wireguard mesh' 'local-identity key WG2' 'certificate SITE2' 'no next-certificate' 'no next-identity key' 'no rotation-delay' end 'write memory'
sleep 5
check "the paths are direct as before" all punched
same "direct paths that ended" 0 "$(count 3 'direct path lost')"

section back "The direct path dies"
sleep 20 # for 30 s after a change of keys a silent path gets more time
flow_start
between drop
wait_for 30 "every tunnel is back on the relay" all relay
sleep 5
flow_check "direct to relay" 3 5
check "one line for each device" test "$(count 3 'direct path lost, back on the relay')" = 2
check "BFD was quicker where it runs" has 'direct path lost.*device=wg-red.*reason="BFD is down"' hush sh -c "docker logs $tag-3; docker logs $tag-4"

section anchors "The anchor in use dies"
flow_start
docker kill -s KILL "$tag-1" >/dev/null
other() { local o; o=$(state); printf '%s\n' "$o"; [ "$(grep -c ' relay 10\.255\.7\.2' <<<"$o")" = 4 ]; }
wait_for 40 "every tunnel uses the relay of the other anchor" other
sleep 5
flow_check "the relay dies" 12 15
docker start "$tag-1" >/dev/null
sleep 15
between pass
wait_for 200 "direct again" all punched
flow_start
docker kill -s KILL "$tag-1" >/dev/null
sleep 30
flow_check "an anchor dies while the path is direct" 1 1
check "the path is still direct" all punched
docker start "$tag-1" >/dev/null

section dead "The other site dies"
a=$(count 3 'hole punching (failed|worked)') l=$(count 3 'direct path lost')
flow_start # its line is cut without a word; the anchors withdraw it when their hold time ends
docker exec "$tag-nat4" ip link set in0 down
sleep 100
run 3 sh -c 'kill $(cat /tmp/flow-red.pid /tmp/flow-blue.pid)'
check "one line for each device" test $(($(count 3 'direct path lost') - l)) = 2
same "attempts toward a dead site" "$a" "$(count 3 'hole punching (failed|worked)')"
docker exec "$tag-nat4" ip link set in0 up
wait_for 150 "it comes back, and the path is direct" all punched
wait_for 20 "with traffic" traffic

section symmetric "NATs that give another port per destination"
mapping changing
wait_for 60 "every tunnel is on a relay" all relay
wait_for 30 "traffic" traffic
wait_for 150 "the reason" has 'both NATs give another port per destination' docker logs "$tag-3"
check "the metrics have the path" has 'bgprouter_wg_nat_path\{device="wg-red",site="10\.255\.7\.4",path="relay"\} 1' run 3 sh -c \
  '/lab/router cli -c "configure terminal" -c "wireguard mesh" -c "metrics listen 127.0.0.1:9179" -c end >/dev/null; sleep 3; wget -qO- http://127.0.0.1:9179/metrics'

section ipv6 "Sites with public IPv6 addresses behind firewalls that let only answers in"
mapping same
between pass
for s in 3 4; do # not before: a restart or a link that goes down takes IPv6 addresses and routes away
  docker exec "$tag-nat$s" ip -6 addr replace "2001:db8:233:$s::1/64" dev in0 nodad || infra "NAT $s has no IPv6 address"
  for i in 1 2 nat3 nat4; do
    [ $i = nat$s ] || docker exec "$tag-$i" ip -6 route replace "2001:db8:233:$s::/64" via "2001:db8:233::${s}0" || infra "$i has no IPv6 route to site $s"
  done
done
reach6() { local i; for i in 3 4; do png $i red $((7 - i)) && png $i blue $((7 - i)) || return 1; done; }
via6() { # every tunnel uses the other site's IPv6 address, and is up
  local i v o
  for i in 3 4; do o=$(paths $i); printf '%s\n' "$o"; for v in red blue; do
    grep -Eq "wg-$v site 10\.255\.7\.$((7 - i)) via \[2001:db8:233:$((7 - i))::10\]:5190[12] up" <<<"$o" || return 1; done; done
}
check "nobody outside reaches them" not run 1 ping -c 2 -W 1 2001:db8:233:3::10
check "they reach the Internet" hush run 3 ping -c 2 -W 1 2001:db8:233::11
for i in 3 4; do check "site $i advertises its address" typed $i 'configure terminal' 'wireguard mesh' 'endpoint advertise ipv6 dynamic' end; done
direct6() { via6 && reach6; }
timed "every tunnel is direct over IPv6, with traffic and no help" 60 direct6
check "nothing is relayed or punched" hasnt 'Relayed by|Hole punched' paths 3
# firewalls that do not even let WireGuard's own handshakes meet need the anchor, which "ipv6 nat" asks for
between drop
for i in 1 2; do check "anchor $i has an IPv6 address" typed $i 'configure terminal' 'wireguard mesh' "endpoint advertise ipv6 static 2001:db8:233::1$i" end; done
for i in 3 4; do
  check "site $i advertises none, and calls the anchors over IPv6" typed $i 'configure terminal' 'wireguard mesh' 'endpoint advertise ipv6 nat' \
    'no anchor 172.29.233.11' 'no anchor 172.29.233.12' \
    "anchor 2001:db8:233::11 port 51820 key $(run 1 /lab/router mesh key show -dir /run/site/keys WG)" \
    "anchor 2001:db8:233::12 port 51820 key $(run 2 /lab/router mesh key show -dir /run/site/keys WG)" end
done
wait_for 90 "every tunnel is on a relay" all relay
wait_for 20 "over IPv6" has 'wg-red site 10\.255\.7\.4 via \[2001:db8:233::1[12]\]:52[0-9]+ up' paths 3
wait_for 20 "with traffic" reach6
between pass
wait_for 200 "the firewalls are punched" all punched
check "over IPv6" via6
wait_for 20 "with traffic" reach6

section revoke "An anchor does not relay for a site it does not trust"
for i in 1 2; do check "anchor $i revokes the certificate of site 4" typed $i 'configure terminal' 'wireguard mesh' "trust revoke serial 42" end; done
wait_for 20 "the traffic ends" not png 3 blue 4 2
check "the relay has no pair any more" has ' 0 pairs,' cli 1 'show wireguard mesh relay'
lab_end

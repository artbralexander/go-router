#!/bin/bash
# The small anchor (docs/wg-anchor.md) as its image and under systemd, with real kernel tunnels.
# Run from the repository root with Git Bash or on Linux: bash lab/test.sh anchor.
#
#   anchor 1   the image on a Docker bridge with published ports, as the document says
#   anchor 2   the image in a network of its own
#   anchor 3   a full router
#   issuer     the image with "init -issuer": site 18 joins with a token, and certificates of a minute are renewed
#   relay      the image again, with "relay" and its ports published, for sites 14 and 15 behind NATs
#   site 12, 13   full routers in "the Internet", the bridge labout of the Docker host, which is
#              not a Docker network. Site 12 reaches anchor 1 over IPv4, site 13 over IPv6
#
# The image section needs nothing but Docker and WireGuard in the kernel. The others need the standard lab image.
. "$(dirname "$0")/../lib.sh"
lab_begin anchor "$@"
root=$(pwd -W 2>/dev/null || pwd)
tag=wganchor-$$
img=$tag-image
BIN=anchor/out/bgprouter-linux-$(case $(docker version --format '{{.Server.Arch}}' 2>/dev/null) in arm64) echo arm64 ;; *) echo amd64 ;; esac)
cleanup() {
  [ "${KEEP:-0}" = 1 ] && { echo "containers kept: $tag-*"; return; }
  [ -n "${wired:-}" ] && hostns ip link del labout >/dev/null 2>&1
  docker ps -aq -f "name=$tag-" | xargs -r docker rm -f -v >/dev/null 2>&1
  docker volume ls -q -f "name=$tag-" | xargs -r docker volume rm >/dev/null 2>&1
  docker network ls -q -f "name=$tag-" | xargs -r docker network rm >/dev/null 2>&1
  docker rmi -f "$img" "$tag-vps" >/dev/null 2>&1
}
trap '[ -n "$_lab_list" ] || cleanup; rm -f "$_lab_cap"; stall_stop' EXIT
infra() { echo "INFRASTRUCTURE: $*" >&2; exit 2; }

# ---- helpers ----------------------------------------------------------------------
not() { ! "$@"; }
has() { local re=$1 o; shift; o=$("$@" 2>&1); printf '%s\n' "$o"; grep -Eq -- "$re" <<<"$o"; }
hasnt() { local re=$1 o; shift; o=$("$@" 2>&1); printf '%s\n' "$o"; ! grep -Eq -- "$re" <<<"$o"; }
hush() { "$@" 2>&1; }
logs() { docker logs "$tag-$1" 2>&1; }
cli() { local n=$1 a=() x; shift; for x in "$@"; do a+=(-c "$x"); done; docker exec "$tag-$n" bgprouter cli "${a[@]}" 2>&1; }
hostns() { docker exec "$tag-host" "$@"; }
pid() { docker inspect -f '{{.State.Pid}}' "$tag-$1"; }
ns() { local n=$1; shift; docker exec "$tag-host" nsenter -t "$(pid "$n")" -n "$@"; }
health() { docker inspect -f '{{.State.Health.Status}}' "$tag-$1"; }
mesh() { docker run --rm -i -v "$tag-issuer:/issuer" "$img" mesh "$@"; } # the machine with the root key
# init VOLUME ID ASN ADDRESSES [CERTIFICATE'S LIFETIME [OPTIONS]]: an anchor as in the document, with
# the command that init prints. Sets key, its public WireGuard key, and said, all that init prints.
init() {
  local v=$1 id=$2 asn=$3 at=$4 valid=${5:-8760h} o issue
  shift 4; [ $# -eq 0 ] || shift
  o=$(docker run --rm -v "$tag-$v:/etc/bgprouter" "$img" anchor init -address "$at" -site-id "$id" -asn "$asn" -root-key "$rootkey" "$@" 2>&1) ||
    { printf '%s\n' "$o"; return 1; }
  said=$o
  issue=$(sed -n 's/^ *bgprouter mesh \(cert issue .*\) > anchor.b64$/\1/p' <<<"$o" | sed "s|\./issuer|/issuer|; s/-valid [0-9]*h/-valid $valid/")
  key=$(sed -n 's/^ *anchor .* key \(.*\)$/\1/p' <<<"$o" | head -n 1)
  [ -n "$issue" ] && [ -n "$key" ] || { printf '%s\n' "$o"; return 1; }
  mesh $issue | docker run --rm -i -v "$tag-$v:/etc/bgprouter" "$img" mesh cert import SITE
}
caps=(--cap-drop ALL --cap-add NET_ADMIN)
start() { # NAME VOLUME DOCKER-OPTIONS...
  local n=$1 v=$2; shift 2
  docker run -d --name "$tag-$n" --health-interval 2s "${caps[@]}" -v "$tag-$v:/etc/bgprouter" "$@" "$img" >/dev/null
}
udp_ports() { docker run --rm --network "container:$tag-$1" alpine:3.25 netstat -lnu; }
drop() { docker rm -f "$tag-$1" >/dev/null 2>&1; }

if [ -z "$_lab_list" ]; then
  bash anchor/build.sh image "$img" > "$LAB_OUT/image.log" 2>&1 || { tail -n 20 "$LAB_OUT/image.log"; infra "the image does not build"; }
  docker volume create "$tag-issuer" >/dev/null
  rootkey=$(mesh key generate -dir /issuer ed25519 ROOT) || infra "no root key"
fi
diag() {
  local c
  for c in $(docker ps -a --format '{{.Names}}' -f "name=$tag-"); do
    docker logs --tail 300 "$c" > "$1/$c.log" 2>&1
    dump "$1/$c.txt" docker exec "$c" bgprouter cli -c "show wireguard mesh" -c "show wireguard mesh paths" -c "show bgp summary" -c "show running-config"
    dump "$1/$c.txt" docker inspect "$c"
  done
}

# ---- the image alone ----------------------------------------------------------------
if section image "the image, with only NET_ADMIN"; then
  measure "size of the image" "$(($(docker image inspect -f '{{.Size}}' "$img") / 1000000))" MB
  check "init, certificate" init a1 10.255.9.1 4200000101 192.0.2.1
  check "it starts" start one a1
  wait_for 30 "it is healthy although no site is there" has '^healthy$' health one
  check "it has one capability and no /dev/net/tun" has '^\[ALL\] \[(CAP_)?NET_ADMIN\] \[\] false$' \
    docker inspect -f '{{.HostConfig.CapDrop}} {{.HostConfig.CapAdd}} {{.HostConfig.Devices}} {{.HostConfig.Privileged}}' "$tag-one"
  check "it has no shell" not docker exec "$tag-one" sh -c true
  check "the tunnel has the site ID" has '10\.255\.9\.1/32' docker exec "$tag-one" ip addr show wg-ctl
  check "show wireguard mesh" has '10\.255\.9\.1' cli one "show wireguard mesh"
  check "show bgp summary" has 'No BGP neighbors' cli one "show bgp summary"
  check "show running-config" has 'role anchor' cli one "show running-config"
  check "a line that it does not run is refused" has 'small anchor does not run.*hostname' cli one "configure terminal" "hostname other" end
  check "and is not there" hasnt '^hostname' cli one "show running-config"
  check "a line that it runs is taken and saved" has 'maximum-sites 7' cli one "configure terminal" "wireguard mesh" "enrollment maximum-sites 7" end "write memory" "show startup-config"
  check "without \"relay\" it opens none of the relay's ports" hasnt ':520[0-9][0-9] ' udp_ports one
  check "nor does show say that it relays" has 'relay: not configured' cli one "show wireguard mesh relay"
  check "reload is refused" has 'small anchor' docker exec "$tag-one" bgprouter api -X POST /api/reload
  t0=$SECONDS
  docker stop "$tag-one" >/dev/null # Docker kills after 10 seconds
  check "it stops by itself, without an error" has '^0$' docker inspect -f '{{.State.ExitCode}}' "$tag-one"
  t0=$((SECONDS - t0)); check "within Docker's 10 seconds ($t0)" [ $t0 -lt 10 ]
  drop one

  docker create --name "$tag-bad" "${caps[@]}" -v "$tag-a1:/etc/bgprouter" "$img" >/dev/null
  docker cp "$tag-bad:/etc/bgprouter/config.json" "$LAB_OUT/anchor.cfg" >/dev/null
  { echo "hostname other"; cat "$LAB_OUT/anchor.cfg"; } > "$LAB_OUT/bad.cfg"
  docker cp "$LAB_OUT/bad.cfg" "$tag-bad:/etc/bgprouter/config.json" >/dev/null
  docker start "$tag-bad" >/dev/null
  wait_for 10 "a configuration that it does not run ends it with status 78" has '^exited 78$' docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$tag-bad"
  check "and it names the line" has 'hostname other' logs bad
  drop bad

  check "a certificate for 60 seconds" init a2 10.255.9.2 4200000102 192.0.2.1 60s
  start two a2
  wait_for 30 "healthy with it" has '^healthy$' health two
  wait_for 90 "unhealthy when it has expired" has '^unhealthy$' health two
  check "and says why" has 'certificate' docker exec "$tag-two" bgprouter anchor health
  check "the test command, too" has 'the certificate expired' docker exec "$tag-two" bgprouter anchor test
  drop two

  check "another anchor" init a3 10.255.9.3 4200000103 192.0.2.1
  docker run -d --name "$tag-holder" --network none alpine:3.25 nc -u -l -p 51819 >/dev/null
  start three a3 --network "container:$tag-holder"
  wait_for 30 "unhealthy while another program has the enrollment port" has '^unhealthy$' health three
  check "and says so" has 'enrollment port 51819' docker exec "$tag-three" bgprouter anchor health
  check "the test command names the port and what to do" has 'another program has the UDP port' docker exec "$tag-three" bgprouter anchor test
  drop three; drop holder
fi

# ---- the network of the other sections ------------------------------------------------
site() { # NUMBER ANCHOR-1'S ADDRESS: a site with VRF red and direct sessions
  local n=$1 at=$2 v=$tag-s$1 wg sign x
  docker volume create "$v" >/dev/null
  wg=$(docker run --rm -v "$v:/etc/bgprouter" "$img" mesh key generate wireguard WG)
  sign=$(docker run --rm -v "$v:/etc/bgprouter" "$img" mesh key generate ed25519 SIGN)
  mesh cert issue -dir /issuer -root ROOT -serial "$n" -site "10.255.9.$n" -role spoke -asn "42000001$n" -wg "$wg" -sign "$sign" -rt 65000:100 -valid 24h |
    docker run --rm -i -v "$v:/etc/bgprouter" "$img" mesh cert import SITE >/dev/null || return 1
  cat > "$LAB_OUT/site$n.cfg" <<X
router-id 10.255.9.$n
wireguard mesh
 local-identity key WG
 signing key SIGN
 certificate SITE
 site-id 10.255.9.$n
 source-interface eth0
 endpoint advertise ipv4 dynamic
 endpoint advertise ipv6 dynamic
 keepalive 5
 direct-peering
 anchor $at port 51820 key $key1
 anchor 172.29.240.21 port 51820 key $key2
 anchor 172.29.240.22 port 51820 key $key3
 trust root-key $rootkey
vrf definition red
 rd 10.255.9.$n:100
 route-target both 65000:100
 wireguard-overlay
  listen-port 51901
  tunnel-address 100.64.1.$n/24
interface Loopback1
 vrf forwarding red
 ip address 10.44.$n.1 255.255.255.255
router bgp 42000001$n
 address-family ipv4 vrf red
  network 10.44.$n.0/24
  redistribute connected
 exit-address-family
X
  router "s$n" "s$n" "$LAB_OUT/site$n.cfg"
  plug "s$n" "$n"
}
router() { # NAME VOLUME CONFIG: the full router
  docker create --name "$tag-$1" --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$tag-$2:/etc/bgprouter" \
    --entrypoint bgprouter bgplab-gorouter >/dev/null
  docker cp "$BIN" "$tag-$1:/usr/local/bin/bgprouter" >/dev/null && docker cp "$3" "$tag-$1:/etc/bgprouter/config.json" >/dev/null && docker start "$tag-$1" >/dev/null
}
plug() { # NAME NUMBER: its interface in the Internet
  local p; p=$(pid "$1")
  hostns ip link del "lab$2" 2>/dev/null # the kernel removes that of a stopped container a little later
  hostns ip link add "lab$2" type veth peer name eth0 netns "$p"
  hostns ip link set "lab$2" master labout up
  ns "$1" sysctl -qw net.ipv6.conf.eth0.accept_dad=0
  ns "$1" ip link set lo up
  ns "$1" ip link set eth0 up
  ns "$1" ip addr add "172.29.240.$2/24" dev eth0
  ns "$1" ip -6 addr add "2001:db8:240::$2/64" dev eth0 nodad
  ns "$1" ip route add default via 172.29.240.1
  ns "$1" ip -6 route add default via 2001:db8:240::1
}
internet() {
  [ -n "${wired:-}" ] && return
  docker image inspect bgplab-gorouter >/dev/null 2>&1 || infra "build the lab image first: docker compose build gorouter"
  docker run -d --name "$tag-host" --privileged --network host --pid host --entrypoint sleep bgplab-gorouter infinity >/dev/null || infra "no helper"
  hostns ip link add labout type bridge || infra "no bridge"
  wired=1
  hostns ip addr add 172.29.240.1/24 dev labout
  hostns ip -6 addr add 2001:db8:240::1/64 dev labout nodad
  hostns ip link set labout up
}
published=(-p 51819:51819/udp -p 51820:51820/udp)
topology() {
  [ -n "${topo:-}" ] && return
  topo=1
  internet
  docker network create --ipv6 --subnet 172.29.241.0/24 --subnet 2001:db8:241::/64 "$tag-net" >/dev/null || infra "no Docker network"
  init t1 10.255.9.1 4200000101 172.29.240.1,2001:db8:240::1 >/dev/null || infra "anchor 1"
  key1=$key
  init t2 10.255.9.2 4200000102 172.29.240.21 >/dev/null || infra "anchor 2"
  key2=$key
  init t3 10.255.9.3 4200000103 172.29.240.22 >/dev/null || infra "anchor 3"
  key3=$key
  start anchor1 t1 --network "$tag-net" "${published[@]}" || infra "anchor 1 does not start"
  site 12 172.29.240.1 || infra "site 12"
  site 13 2001:db8:240::1 || infra "site 13"
}
est() { cli "$1" "show bgp summary" | grep -E "^ *10\.255\.9\.$2 " | grep -vE 'Idle|Active|Connect|OpenSent|OpenConfirm' | grep .; }
png() { docker exec "$tag-s12" ping -c 2 -W 2 -I red -I 10.44.12.1 10.44.13.1 2>&1 && docker exec "$tag-s13" ping -c 2 -W 2 -I red -I 10.44.13.1 10.44.12.1 2>&1; }
gone() { not est s12 "$1" && not est s13 "$1"; }
joined() { est s12 "$1" && est s13 "$1"; }

if section join "sites join through the image"; then
  topology
  wait_for 90 "both sites have their session with the anchor" joined 1
  wait_for 60 "the sites have a session with each other" est s12 13
  wait_for 60 "their customer networks reach each other" png
  check "the anchor passes no VPN routes on" hasnt '10\.44\.' cli anchor1 "show bgp ipv4 vpn"
  check "the anchor is healthy" has '^healthy$' health anchor1
  atest() { local c=$1; shift; docker exec "$tag-$c" bgprouter anchor test "$@" 2>&1; }
  check "\"anchor test\" finds nothing wrong, and ends with status 0" atest anchor1
  check "nor about a site" atest anchor1 -site 10.255.9.12
  check "a site that never came: it says so" has 'no enrollment of the site has arrived' atest anchor1 -site 10.255.9.99
  check "and ends with status 1" not atest anchor1 -site 10.255.9.99
fi

# The source address and port matter: limits per source, and what the anchor knows of a site's NAT.
if section source "the anchor sees where a site really is"; then
  topology
  quiet_wait 90 joined 1
  check "enrollment over IPv4 from 172.29.240.12" has 'site enrolled.*10\.255\.9\.12.* from=172\.29\.240\.12' logs anchor1
  check "enrollment over IPv6 from 2001:db8:240::13" has 'site enrolled.*10\.255\.9\.13.* from=\[2001:db8:240::13\]:' logs anchor1
  check "tunnel over IPv4: address and port" has '172\.29\.240\.12:51820' cli anchor1 "show wireguard mesh paths"
  check "tunnel over IPv6: address and port" has '\[?2001:db8:240::13\]?:51820' cli anchor1 "show wireguard mesh paths"
  # an IPv4-only network: Docker's proxy takes the IPv6 packets (docs/wg-anchor.md)
  drop anchor1
  docker network create --subnet 172.29.242.0/24 "$tag-v4only" >/dev/null
  start anchor1 t1 --network "$tag-v4only" "${published[@]}"
  quiet_wait 60 has 'site enrolled|session' logs anchor1
  sleep 20
  echo "  ----  on a network without IPv6, IPv6 sites come from: $(cli anchor1 "show wireguard mesh paths" | grep -E '10\.255\.9\.13' | grep -oE '[0-9a-f.:]+\]?:[0-9]{4,5}' | head -n 1)"
  drop anchor1
  start anchor1 t1 --network "$tag-net" "${published[@]}"
  wait_for 120 "both sites are back on the network with IPv6" joined 1
fi

if section replace "a new container is the same anchor"; then
  topology
  quiet_wait 90 joined 1
  # run alone, the sites have only just joined: without the anchor they can only go on with what they have
  wait_for 90 "the sites have their session with each other" est s12 13
  wait_for 30 "and their networks" png
  id=$(docker inspect -f '{{.Id}}' "$tag-anchor1")
  docker stop "$tag-anchor1" >/dev/null
  wait_for 3 "docker stop tells the sites: both sessions end at once" gone 1
  check "it was not killed" has '^0$' docker inspect -f '{{.State.ExitCode}}' "$tag-anchor1"
  drop anchor1
  check "the sites work without it" png
  start anchor1 t1 --network "$tag-net" "${published[@]}"
  check "it is another container" not [ "$id" = "$(docker inspect -f '{{.Id}}' "$tag-anchor1")" ]
  timed "the sites are back, nothing was changed on them" 60 joined 1
  same "the anchor kept its key" "$key1" "$(docker exec "$tag-anchor1" bgprouter mesh key show WG)"
  check "their networks still reach each other" png
fi

if section pair "several anchors: small ones, and a small and a full one"; then
  topology
  quiet_wait 90 joined 1
  start anchor2 t2 --network none; plug anchor2 21
  wait_for 90 "two small anchors at once" joined 2
  check "both" joined 1
  docker run --rm -v "$tag-t3:/etc/bgprouter" "$img" anchor check >/dev/null
  docker create --name "$tag-copy" -v "$tag-t3:/etc/bgprouter" "$img" >/dev/null; docker cp "$tag-copy:/etc/bgprouter/config.json" "$LAB_OUT/full.cfg" >/dev/null; drop copy
  sed -i '1i hostname full' "$LAB_OUT/full.cfg"
  router anchor3 t3 "$LAB_OUT/full.cfg"; plug anchor3 22
  wait_for 90 "a full router as the third, with the configuration that init wrote" joined 3
  drop anchor1
  wait_for 40 "without the first the others go on" joined 2
  check "the full one, too" joined 3
  drop anchor2
  # a site that starts when only the full one is there, and then only a small one
  docker restart -t 20 "$tag-s13" >/dev/null; plug s13 13
  wait_for 90 "a restarted site joins through the full anchor" est s13 3
  wait_for 90 "and has its networks" png
  start anchor2 t2 --network none; plug anchor2 21
  drop anchor3
  wait_for 90 "a small anchor takes over from the full one" joined 2
  check "their networks still reach each other" png
  start anchor1 t1 --network "$tag-net" "${published[@]}"
fi

# ---- certificates that renew themselves, and a token -------------------------------------
if section issuer "the image as an issuer: a site joins with a token, and certificates of a minute are renewed"; then
  internet
  check "init -issuer, certificate for 60 seconds" init i1 10.255.9.7 4200000107 172.29.240.23 60s -issuer
  isscmd=$(sed -n 's/^ *bgprouter mesh \(issuer issue .*\) > issuer.b64$/\1/p' <<<"$said" | sed 's|\./issuer|/issuer|')
  isskey=${isscmd##* }
  issuer() { mesh $isscmd -valid 1h -lifetime 60s | docker run --rm -i -v "$tag-i1:/etc/bgprouter" "$img" mesh issuer import ISSUER-CERT; }
  check "the issuer, with the command that init printed" issuer
  start issuer i1 --network none; plug issuer 23
  wait_for 30 "it is healthy" has '^healthy$' health issuer
  check "and says what it is" has 'Issuer [0-9]+, key .*prolongs by 1m0s' cli issuer "show wireguard mesh"
  token=$(mesh token create -dir /issuer -root ROOT -issuer "$isskey" -site 10.255.9.18 -asn 4200000118 -rt 65000:100 -anchor "172.29.240.23,$key" -direct-peering)
  check "a token" test "${token%%.*}" = bgpmesh1
  docker volume create "$tag-s18" >/dev/null
  echo "router-id 10.255.9.18" > "$LAB_OUT/site18.cfg"
  router s18 s18 "$LAB_OUT/site18.cfg"; plug s18 18
  quiet_wait 30 cli s18 "show version"
  join() { docker exec -i "$tag-s18" bgprouter mesh join -source-interface eth0 "$@" <<<"$token" 2>&1; }
  check "a router that has nothing but an address joins with one command" has '^Joined as site 10\.255\.9\.18' join -apply
  t0=$SECONDS
  wait_for 60 "it has its session" est s18 7
  check "and the configuration is saved" has 'certificate SITE' cli s18 "show startup-config"
  wait_for 90 "the site's certificate is renewed by itself" has 'our certificate was renewed' logs s18
  wait_for 90 "the anchor's own, too" has 'our certificate was renewed' logs issuer
  t0=$((SECONDS - t0)); [ $t0 -ge 75 ] || sleep $((75 - t0))
  check "after the end of the first certificates the session is there" est s18 7
  check "it was never interrupted" hasnt 'session down' logs s18
  check "the anchor is healthy" has '^healthy$' health issuer
  docker stop "$tag-issuer" >/dev/null; drop issuer
  start issuer i1 --network none; plug issuer 23
  wait_for 90 "a new container of the anchor" est s18 7
  check "the token is not good for other keys, there either" has 'no answer' join -dir /tmp/other
  check "the anchor says why" has 'not-joined' cli issuer "show wireguard mesh"
  check "its test command, too, with what to do" has 'join token: refused: .*the token has been used already' docker exec "$tag-issuer" bgprouter anchor test
  leaks() { { logs s18; logs issuer; cli s18 "show running-config" "show wireguard mesh"; cli issuer "show running-config" "show wireguard mesh"; } | grep -cF "${token:9:40}"; }
  same "the token is in no log and no output" 0 "$(leaks)"
  drop s18; drop issuer
fi

# ---- the relay -----------------------------------------------------------------------
relayports=(-p 52000-52063:52000-52063/udp)
A=14 B=15 relayaddr=172.29.240.1 # the two sites, and where their relay is
natsite() { # NUMBER: a site behind a NAT that is its own router, and the NAT, 172.29.240.4N
  local n=$1 v=$tag-s$1 wg sign
  docker volume create "$v" >/dev/null
  wg=$(docker run --rm -v "$v:/etc/bgprouter" "$img" mesh key generate wireguard WG)
  sign=$(docker run --rm -v "$v:/etc/bgprouter" "$img" mesh key generate ed25519 SIGN)
  mesh cert issue -dir /issuer -root ROOT -serial "$n" -site "10.255.9.$n" -role spoke -asn "42000001$n" -wg "$wg" -sign "$sign" -rt 65000:100 -valid 24h |
    docker run --rm -i -v "$v:/etc/bgprouter" "$img" mesh cert import SITE >/dev/null || return 1
  cat > "$LAB_OUT/site$n.cfg" <<X
router-id 10.255.9.$n
wireguard mesh
 local-identity key WG
 signing key SIGN
 certificate SITE
 site-id 10.255.9.$n
 source-interface eth0
 endpoint advertise ipv4 nat
 direct-peering
 anchor $relayaddr port 51820 key $relaykey
 trust root-key $rootkey
vrf definition red
 rd 10.255.9.$n:100
 route-target both 65000:100
 wireguard-overlay
  listen-port 51901
  tunnel-address 100.64.1.$n/24
interface Loopback1
 vrf forwarding red
 ip address 10.44.$n.1 255.255.255.255
router bgp 42000001$n
 address-family ipv4 vrf red
  redistribute connected
 exit-address-family
X
  docker run -d --name "$tag-nat$n" --privileged --network none --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.disable_ipv6=0 --entrypoint sleep bgplab-gorouter infinity >/dev/null || return 1
  plug "nat$n" "$((n + 30))"
  docker exec "$tag-nat$n" nft 'table ip nat { chain post { type nat hook postrouting priority 100; oifname "eth0" masquerade; }; chain in { type filter hook input priority 0; iifname "eth0" udp dport 1024-65535 drop; }; }' || return 1
  router "s$n" "s$n" "$LAB_OUT/site$n.cfg"
  hostns ip link add "in$n" netns "$(pid "nat$n")" type veth peer name eth0 netns "$(pid "s$n")" || return 1
  ns "nat$n" ip addr add "192.168.$n.1/24" dev "in$n"; ns "nat$n" ip link set "in$n" up
  ns "s$n" ip link set lo up; ns "s$n" ip addr add "192.168.$n.10/24" dev eth0; ns "s$n" ip link set eth0 up
  ns "s$n" ip route add default via "192.168.$n.1"
}
between() { # drop|pass: UDP straight between the two NATs
  ns nat$A nft delete table ip cut 2>/dev/null
  [ "$1" = pass ] || ns nat$A nft "table ip cut { chain p { type filter hook prerouting priority -300; ip saddr 172.29.240.$((B + 30)) drop; ip daddr 172.29.240.$((B + 30)) drop; }; }"
}
tunnels() { # Relayed|Hole punched: wg-ctl and wg-red of both sites
  local s o n=0
  for s in s$A s$B; do o=$(cli $s "show wireguard mesh paths"); printf '%s\n' "$o"; n=$((n + $(grep -cE "^ *$1" <<<"$o"))); done
  [ $n = 4 ]
}
png2() { docker exec "$tag-s$A" ping -c 3 -W 2 -I red -I 10.44.$A.1 10.44.$B.1 2>&1 && docker exec "$tag-s$B" ping -c 3 -W 2 -I red -I 10.44.$B.1 10.44.$A.1 2>&1; }
proxies() { # Docker's proxies of the ports 52000-52063: how many, and their own memory in KB
  hostns sh -c 'n=0 m=0; for d in /proc/[0-9]*; do
    case "$(tr "\0" " " 2>/dev/null < $d/cmdline)" in *docker-proxy*"-host-port 520"[0-6]*) ;; *) continue ;; esac
    x=$(sed -n "s/^Private_[CD][a-z]*: *\([0-9]*\) kB/\1/p" $d/smaps_rollup 2>/dev/null | awk "{s += \$1} END {print s + 0}"); n=$((n + 1)) m=$((m + x)); done; echo $n $m'
}
if section relay "the image as a relay: sites behind NAT, through published ports"; then
  internet
  [ -z "${topo:-}" ] || drop anchor1
  check "init, certificate" init r1 10.255.9.6 4200000106 172.29.240.1
  relaykey=$key
  t0=$SECONDS
  docker run -d --name "$tag-relay" --health-interval 2s "${caps[@]}" -v "$tag-r1:/etc/bgprouter" "${published[@]}" "${relayports[@]}" "$img" >/dev/null || infra "the relay does not start"
  measure "docker run with 66 published UDP ports" $((SECONDS - t0)) s
  read -r n m <<<"$(proxies)"
  measure "Docker's proxies for the relay's 64 ports" "$n" processes
  measure "and their memory" "$((m / 1024))" MB
  check "it has only NET_ADMIN" has '^\[ALL\] \[(CAP_)?NET_ADMIN\] false$' docker inspect -f '{{.HostConfig.CapDrop}} {{.HostConfig.CapAdd}} {{.HostConfig.Privileged}}' "$tag-relay"
  wait_for 30 "it is healthy" has '^healthy$' health relay
  check "no port of the relay is open yet" hasnt ':520[0-9][0-9] ' udp_ports relay
  check "\"relay\", in the running anchor" has 'relay' cli relay "configure terminal" "wireguard mesh" relay end "write memory" "show startup-config"
  wait_for 10 "now they are" has ':52063 ' udp_ports relay
  natsite 14 || infra "site 14"
  natsite 15 || infra "site 15"
  between drop
  wait_for 90 "the tunnels between the sites are relayed" tunnels 'Relayed by anchor 10\.255\.9\.6'
  wait_for 40 "their customer networks reach each other" png2
  check "the relay sees site 14 where it is, behind Docker's port publishing" has 'port 51901 \(172\.29\.240\.44:[0-9]+\)' cli relay "show wireguard mesh relay"
  check "and site 15" has 'port 51901 \(172\.29\.240\.45:[0-9]+\)' cli relay "show wireguard mesh relay"
  check "the anchor itself passes no VPN route on" hasnt '10\.44\.' cli relay "show bgp ipv4 vpn"
  between pass
  wait_for 200 "the tunnels are direct" tunnels 'Hole punched'
  check "traffic" png2
  check "the log of a site says so" has 'hole punching worked.*endpoint=172\.29\.240\.45:' logs s14
  count() { cli relay "show wireguard mesh relay" | sed -n 's/.* pairs, \([0-9]*\) packets.*/\1/p'; }
  sleep 2; n=$(count); png2 >/dev/null
  same "packets over the relay on the direct path" "$n" "$(count)"
  drop relay
  check "without the anchor the direct path goes on" png2
  for x in s14 s15 nat14 nat15; do drop $x; done
  [ -z "${topo:-}" ] || start anchor1 t1 --network "$tag-net" "${published[@]}"
fi

# ---- the host ------------------------------------------------------------------------
# snap NAME FILE: everything of the server that an anchor could touch. Not conf.all.send_redirects: the kernel's
# WireGuard driver turns it off, which has a check of its own
snap() {
  docker exec "$tag-$1" sh -c '
    for t in "link" "-4 addr" "-6 addr"; do echo "== $t"; ip -o $t show | sed -E "s/ (qlen|state) [^ ]+//g; s/valid_lft.*//; s/^[0-9]+: //; s/@if[0-9]+//"; done
    echo "== rules"; ip -4 rule; ip -6 rule
    echo "== routes"; ip -4 route show table all; ip -6 route show table all | sed -E "s/ expires [^ ]+//"
    echo "== nft"; nft list ruleset
    echo "== sysctl"; sysctl -a 2>/dev/null | grep -E "^net\.|ip_forward" | grep -vE "^net\.netfilter|\.stable_secret|^net\.ipv4\.conf\.all\.send_redirects "
    echo "== sockets"; ss -Hlntu | awk "{print \$1, \$5}" | sort
    echo "== files"; find / -xdev \( -path /proc -o -path /sys -o -path /run -o -path /tmp -o -path /etc/bgprouter -o -path /var/log -o -path /var/lib/systemd -o -path /var/tmp \) -prune -o -type f -printf "%p %s %T@ %m\n" | sort
    echo "== names"; hostname; cat /etc/resolv.conf /etc/hosts; date +%Z; ls /run | grep -v "^systemd$\|^log$" | sort' > "$2" 2>&1
}
foreign() { # NAME: what the server had before
  ns "$1" ip link add dummy7 type dummy; ns "$1" ip addr add 198.51.100.1/24 dev dummy7; ns "$1" ip link set dummy7 up
  ns "$1" ip route add 203.0.113.0/24 via 198.51.100.9 proto 196
  ns "$1" ip route add 203.0.113.0/24 via 198.51.100.9 proto bgp metric 50
  ns "$1" ip rule add from 198.51.100.7 lookup 77
  ns "$1" ip link add wg-red type wireguard
  ns "$1" nft 'table inet bgprouter { chain x { type filter hook input priority 0; ip saddr 203.0.113.9 drop; }; }; table inet mine { set s { type ipv4_addr; elements = { 192.0.2.7 }; }; chain x { type filter hook forward priority 0; ip saddr @s drop; }; }'
}
own='wg-ctl|10\.255\.9\.|:518(19|20)$|^bgprouter$' # what the document lists
theirs() { awk '/^table inet bgprouter_wg / {skip = 1} skip {if ($0 == "}") skip = 0; next} {print}' "$1" | grep -vE "$own"; }
others() { # BEFORE WHILE: lines that came or went and are not the anchor's
  diff <(theirs "$1") <(theirs "$2")
}
vps() { # NAME VOLUME: a server with systemd
  docker build -q -t "$tag-vps" lab/anchor > "$LAB_OUT/vps.log" 2>&1 || { tail -n 5 "$LAB_OUT/vps.log"; infra "the server's image does not build"; }
  docker run -d --name "$tag-$1" --privileged --cgroupns private --network none --tmpfs /run --tmpfs /tmp --sysctl net.ipv6.conf.all.disable_ipv6=0 \
    --sysctl net.ipv4.ip_unprivileged_port_start=1024 -v "$tag-$2:/etc/bgprouter" "$tag-vps" >/dev/null || infra "the server does not start"
}
if section systemd "under systemd, and nothing else of the server changes"; then
  internet
  check "init, certificate" init v1 10.255.9.4 4200000104 172.29.240.31
  vps server v1; plug server 31
  if wait_for 60 "systemd runs" has 'running|degraded' docker exec "$tag-server" systemctl is-system-running; then
    docker cp "$BIN" "$tag-server:/usr/local/bin/bgprouter" >/dev/null
    docker cp anchor/bgprouter-anchor.service "$tag-server:/etc/systemd/system/" >/dev/null
    docker exec "$tag-server" chmod 755 /usr/local/bin/bgprouter
    foreign server
    check "the unit has no error" hasnt '.' docker exec "$tag-server" systemd-analyze verify /etc/systemd/system/bgprouter-anchor.service
    docker exec "$tag-server" systemctl daemon-reload
    snap server "$LAB_OUT/before"
    check "systemctl start" hush docker exec "$tag-server" systemctl start bgprouter-anchor
    wait_for 30 "sites can enroll" hush docker exec "$tag-server" bgprouter anchor health
    check "BGP listens on the site ID only" has '^10\.255\.9\.4:179$' docker exec "$tag-server" sh -c "ss -Hlnt | awk '\$4 ~ /:179\$/ {print \$4}'"
    snap server "$LAB_OUT/while"
    check "the comparison sees the anchor's tunnel, socket and table" not diff -q "$LAB_OUT/before" "$LAB_OUT/while"
    { cat "$LAB_OUT/while"; echo "net.ipv4.ip_forward = 7"; } > "$LAB_OUT/tampered"
    check "and would see a kernel parameter behind them" not others "$LAB_OUT/before" "$LAB_OUT/tampered"
    check "beside its own objects nothing has changed" others "$LAB_OUT/before" "$LAB_OUT/while"
    check "systemctl reload" hush docker exec "$tag-server" systemctl reload bgprouter-anchor
    check "systemctl restart" hush docker exec "$tag-server" systemctl restart bgprouter-anchor
    wait_for 30 "sites can enroll after it" hush docker exec "$tag-server" bgprouter anchor health
    check "systemctl stop" hush docker exec "$tag-server" systemctl stop bgprouter-anchor
    check "it ended without an error" has '^inactive$' docker exec "$tag-server" systemctl is-active bgprouter-anchor
    snap server "$LAB_OUT/after"
    check "the server is as before" diff "$LAB_OUT/before" "$LAB_OUT/after"
    # killed: the next start finds its own things and takes them over
    docker exec "$tag-server" systemctl start bgprouter-anchor
    quiet_wait 30 docker exec "$tag-server" bgprouter anchor health
    docker exec "$tag-server" systemctl kill -s KILL bgprouter-anchor
    check "killed, its tunnel is still there" hush ns server ip link show wg-ctl
    wait_for 40 "it is started again and takes over what it left" hush docker exec "$tag-server" bgprouter anchor health
    snap server "$LAB_OUT/while2"
    check "nothing else was touched" others "$LAB_OUT/before" "$LAB_OUT/while2"
    same "it has the same objects as before the kill" "$(grep -E "$own" "$LAB_OUT/while")" "$(grep -E "$own" "$LAB_OUT/while2")"
    docker exec "$tag-server" systemctl stop bgprouter-anchor
    snap server "$LAB_OUT/after2"
    check "and leaves nothing behind then" diff "$LAB_OUT/before" "$LAB_OUT/after2"
    docker exec "$tag-server" sed -i '1i hostname other' /etc/bgprouter/config.json
    docker exec "$tag-server" systemctl start bgprouter-anchor
    wait_for 20 "a refused configuration is not tried again" has 'ExecMainStatus=78' docker exec "$tag-server" sh -c 'sleep 7; systemctl show -p ExecMainStatus,NRestarts,ActiveState bgprouter-anchor | grep -q "NRestarts=0" && systemctl show -p ExecMainStatus bgprouter-anchor'
    check "the journal names the line" has 'hostname other' docker exec "$tag-server" journalctl -u bgprouter-anchor --no-pager
    docker exec "$tag-server" sed -i 1d /etc/bgprouter/config.json
  fi
fi

if section hostnet "the image with the server's network (--network host)"; then
  internet
  check "init, certificate" init h1 10.255.9.5 4200000105 172.29.240.32
  docker run -d --name "$tag-bare" --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv4.ip_unprivileged_port_start=1024 \
    --entrypoint sleep bgplab-gorouter infinity >/dev/null; plug bare 32
  foreign bare
  snap bare "$LAB_OUT/h-before"
  start hn h1 --network "container:$tag-bare"
  wait_for 30 "with NET_ADMIN alone it says that BGP does not listen" has 'bgp|179' docker exec "$tag-hn" bgprouter anchor health
  docker stop -t 20 "$tag-hn" >/dev/null; drop hn
  start hn h1 --network "container:$tag-bare" --cap-add NET_BIND_SERVICE
  wait_for 30 "with NET_BIND_SERVICE it is healthy" has '^healthy$' health hn
  snap bare "$LAB_OUT/h-while"
  check "beside its own objects nothing has changed there" others "$LAB_OUT/h-before" "$LAB_OUT/h-while"
  # as a relay: docs/wg-anchor.md recommends this network for it
  A=16 B=17 relayaddr=172.29.240.32 relaykey=$key
  check "\"relay\", in the running anchor" has 'relay' cli hn "configure terminal" "wireguard mesh" relay end "write memory" "show startup-config"
  wait_for 10 "its ports are open on the server" has ':52063 ' udp_ports bare
  natsite $A || infra "site $A"
  natsite $B || infra "site $B"
  between drop
  wait_for 90 "two sites behind NAT are relayed" tunnels 'Relayed by anchor 10\.255\.9\.5'
  wait_for 40 "their customer networks reach each other" png2
  check "the relay sees where they are" has 'port 51901 \(172\.29\.240\.46:[0-9]+\)' cli hn "show wireguard mesh relay"
  between pass
  wait_for 200 "and then direct" tunnels 'Hole punched'
  check "traffic" png2
  for x in s$A s$B nat$A nat$B; do drop $x; done
  docker stop -t 20 "$tag-hn" >/dev/null; drop hn
  snap bare "$LAB_OUT/h-after"
  check "stopped, the server is as before" diff "$LAB_OUT/h-before" "$LAB_OUT/h-after"
fi

if section redirects "what the kernel does by itself"; then
  # docs/wg-anchor.md says that this is not the anchor's doing
  check "any first WireGuard interface turns conf.all.send_redirects off" has '^1 0$' docker run --rm --privileged --network none --entrypoint sh bgplab-gorouter -c \
    'p=/proc/sys/net/ipv4/conf/all/send_redirects; echo 1 > $p; a=$(cat $p); ip link add wgx type wireguard; ip link set wgx up; echo $a $(cat $p)'
fi

lab_end

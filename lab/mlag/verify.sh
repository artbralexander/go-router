#!/usr/bin/env bash
# Multichassis port-channels (vpc domain) with real frames: a server and an upstream host,
# each with one LACP bond to two routers, and a host on each router alone.
#
#   sa -- eth4  va  eth3 === peer link (po10) === eth3  vb  eth4 -- sb
#               |  \------- eth0: peer-keepalive -------/  |
#   srv ==bond0== eth1 (vpc 1, access VLAN 10) eth1 ==
#   up  ==bond0== eth2 (vpc 2, trunk, native VLAN 10) eth2 ==
#
# It counts every broadcast, multicast and unknown unicast frame at every host (none twice,
# none back, none lost), and what numbered UDP flows lose and get twice while a link, the
# peer link, the keepalive path, a router or a daemon fails and returns. "Nothing twice,
# nothing back" is the rule that must hold everywhere: two routers that both forward to a
# bond show as duplicates, a loop as thousands.
#
# Run from the repo root in your private Docker daemon, after the lab image is built:
#   bash lab/mlag/verify.sh [--section links,peerlink,router,daemon,config,mcast,gateway] [--list]
# KEEP=1 leaves it up; BIN=/path/to/bgprouter runs that static binary instead of the image's.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0; skipped=0
. ../lib.sh
lab_begin mlag "$@"
nodes="va vb srv up sa sb"
IMG=quay.io/frrouting/frr:10.2.1 # the hosts: it has iproute2 and python
probe=$(cd ../evpnmh && pwd)/probe.py
conf=$(mktemp -d) # small files, left to the disposable daemon like those of new_tmp

config() { # NAME OWN PEER PRIORITY
  cat <<X
hostname $1
router-id 10.0.0.$2
vlan 10
interface eth0
 ip address 192.0.2.$2 255.255.255.0
interface eth1
 channel-group 1 mode active
interface eth2
 channel-group 2 mode active
interface eth3
 channel-group 10 mode active
interface eth4
 switchport access vlan 10
interface po1
 switchport access vlan 10
 vpc 1
interface po2
 switchport mode trunk
 switchport trunk native vlan 10
 vpc 2
interface po10
 switchport mode trunk
 vpc peer-link
port-channel 1 lacp rate fast
port-channel 2 lacp rate fast
port-channel 10 lacp rate fast
interface vlan10
 ip address 198.51.100.$2 255.255.255.0
vpc domain 7
 peer-keepalive destination 192.0.2.$3 source 192.0.2.$2 interval 400 timeout 3
 key lab-vpc-key
 role priority $4
 delay restore 5
 auto-recovery reload-delay 60
end
X
}
# nothing may hang: the longest event takes about a minute
x() { local n=$1; shift; timeout -k 5 300 docker exec "vpc-$n" "$@"; }
sh_() { local n=$1; shift; timeout -k 5 300 docker exec "vpc-$n" sh -c "$*"; }
cli() { local n=$1; shift; docker exec "vpc-$n" bgprouter cli -c "$*"; }
has() { local n=$1 re=$2; shift 2; cli "$n" "$*" | tee /dev/stderr | grep -qE -- "$re"; }
hasnt() { local out; out=$(cli "$1" "$3") || return 1; echo "$out"; ! grep -qE -- "$2" <<<"$out"; }
conf_() { local n=$1; { echo "configure terminal"; cat; echo end; } | docker exec -i "vpc-$n" bgprouter cli >/dev/null 2>&1; }
pid() { docker inspect -f '{{.State.Pid}}' "vpc-$1"; }
wire() { # NODE IF NODE IF
  docker exec vpc-wire sh -c "ip link add vpw0 netns $(pid "$1") type veth peer name vpw1 netns $(pid "$3") &&
    nsenter -t $(pid "$1") -n ip link set vpw0 name $2 && nsenter -t $(pid "$3") -n ip link set vpw1 name $4" || echo "wire $* failed"
}
router_() { # NAME: a daemon that ends takes the container along, unless the lab killed it (/hold)
  docker run -d --name "vpc-$1" --hostname "$1" --network none --privileged ${BIN:+-v "$BIN:/usr/local/bin/bgprouter:ro"} \
    -v "$conf/$1.conf:/r.conf:ro" --entrypoint sh bgplab-gorouter -c \
    "until ip link show eth4 >/dev/null 2>&1; do sleep 0.1; done; ip link set lo up
     mkdir -p /var/lib/bgprouter; cp /r.conf /var/lib/bgprouter/r.conf
     trap 'kill -TERM \$p' TERM
     while :; do
       bgprouter -config /var/lib/bgprouter/r.conf & p=\$!
       while :; do wait \$p; e=\$?; kill -0 \$p 2>/dev/null || break; done
       [ -e /hold ] || exit \$e
       while [ -e /hold ]; do sleep 0.1; done
     done" >/dev/null
}
host_() { docker run -d --name "vpc-$1" --hostname "$1" --network none --privileged -v "$probe:/probe.py:ro" --entrypoint sh $IMG -c "exec sleep infinity" >/dev/null; }
down() { local n; for n in $nodes wire; do docker rm -f -v "vpc-$n" >/dev/null 2>&1; done; }
leg() { [ "$1" = va ] && echo a || echo b; }
addr() { case $1 in srv) echo 198.51.100.10 ;; up) echo 198.51.100.20 ;; sa) echo ${ORPHANS:-198.51.100}.11 ;; sb) echo ${ORPHANS:-198.51.100}.12 ;; esac; }
# plug ROUTER [both]: its cables, those between the routers too with "both"
plug() {
  local r=$1 l h; l=$(leg "$r")
  wire "$r" eth1 srv s-$l; wire "$r" eth2 up s-$l
  if [ -n "${2:-}" ]; then wire va eth0 vb eth0; wire va eth3 vb eth3; fi
  wire "$r" eth4 s$l eth0
  for h in srv up; do sh_ $h "ip link set s-$l down; ip link set s-$l master bond0; ip link set s-$l up"; done
  sh_ s$l "ip addr add $(addr s$l)/24 dev eth0; ip link set eth0 up"
}
up() {
  down
  docker run -d --name vpc-wire --privileged --pid host --network host --entrypoint sleep bgplab-gorouter infinity >/dev/null
  config va 1 2 100 > "$conf/va.conf"; config vb 2 1 200 > "$conf/vb.conf"
  local h; for h in srv up sa sb; do host_ $h; done
  for h in srv up; do sh_ $h "ip link add bond0 type bond mode 802.3ad miimon 100 lacp_rate fast xmit_hash_policy layer3+4; ip addr add $(addr $h)/24 dev bond0; ip link set bond0 up"; done
  router_ va; router_ vb
  # vb's daemon starts before its peer link has a port, as with a driver that is late: what
  # it is known by must be the same after a restart all the same
  plug vb; plug va both
  wait_for 90 "both vPCs are up on both routers" ready_
  wait_for 30 "both links of either bond carry traffic" bundled_both
  wait_for 30 "every host reaches every other one" pings
}
legs_up() { cli "$1" "show vpc" | tee /dev/stderr | grep -cE '^[12] +po[12] +up' | grep -qx 2; }
ready_() { legs_up va && legs_up vb && has va '^Session +: up' "show vpc" && hasnt va "closed for frames" "show vpc" && hasnt vb "closed for frames" "show vpc"; }
bundled() { # HOST LINKS: in the bond's aggregate, and the partner collects and distributes
  [ "$(sh_ "$1" 'for s in /sys/class/net/s-*/bonding_slave; do [ "$(cat $s/ad_aggregator_id)" = "$(cat /sys/class/net/bond0/bonding/ad_aggregator)" ] && cat $s/ad_partner_oper_port_state; done 2>/dev/null' | awk 'int($1/16)%4==3' | wc -l)" = "$2" ]
}
bundled_both() { bundled srv 2 && bundled up 2; }
pings() { local a b; for a in srv up sa sb; do for b in srv up sa sb; do [ $a = $b ] || x $a ping -c1 -W1 "$(addr $b)" || return 1; done; done; }
diag() {
  local n
  for n in va vb; do diag_gorouter "$1" vpc-$n l2
    dump "$1/vpc-$n.vpc.txt" docker exec vpc-$n bgprouter cli -c "show vpc" -c "show vpc peer-keepalive" -c "show vpc role" -c "show vpc history"
    dump "$1/vpc-$n.vpc.txt" docker exec vpc-$n sh -c 'bridge fdb; bridge vlan; ip -d link; for p in po1 po2 eth1 eth2 eth3 po10; do for d in ingress egress; do echo "$p $d"; tc filter show dev $p $d; done; done; cat /proc/net/bonding/*'; done
  for n in srv up; do dump "$1/vpc-$n.bond.txt" docker exec vpc-$n cat /proc/net/bonding/bond0; done
}

# ---- measuring --------------------------------------------------------------------
new_tmp() { tmp=$(mktemp -d); }
wire_of() { case $1 in srv|up) echo s-a,s-b ;; *) echo eth0 ;; esac; }
dev_of() { case $1 in srv|up) echo bond0 ;; *) echo eth0 ;; esac; }
finish() { # count|sink PID...
  local h what=$1 end=$((SECONDS + 60)); shift; sleep 1
  # again until they have ended: one that was only starting misses the signal
  while kill -0 "$@" 2>/dev/null && [ $SECONDS -lt $end ]; do
    for h in srv up sa sb; do x $h pkill -TERM -f "probe.py $what"; done
    for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$@" 2>/dev/null || break; sleep 0.1; done
  done
  kill -0 "$@" 2>/dev/null && for h in srv up sa sb; do x $h pkill -KILL -f "probe.py $what"; done
  await 5 "$@"
}
ready() { local f i; for f; do for i in $(seq 100); do grep -q ready "$f" && break; sleep 0.1; done; done; }
# bum NAME FROM DSTMAC [HOSTS]: 300 flooded frames; each of HOSTS (default: all others) gets
# each one exactly once, everyone else none. GROUP=IP: to this multicast group
bum() {
  local name=$1 from=$2 dst=$3 to=${4:-srv up sa sb} h c out= bad= counters=() tag=T$((RANDOM % 1000))
  new_tmp
  for h in srv up sa sb; do : > "$tmp/$h"; x $h python3 /probe.py count "$(wire_of $h)" $tag > "$tmp/$h" 2>&1 & counters+=($!); done
  ready "$tmp"/*
  x "$from" python3 /probe.py send "$(dev_of "$from")" "$dst" $tag 300 200 ${GROUP:-}
  finish count "${counters[@]}"
  for h in srv up sa sb; do
    c=$(grep "^$tag" "$tmp/$h"); out="$out $h: ${c#* };"
    if [ $h = "$from" ] || [[ " $to " != *" $h "* ]]; then [ "$c" = "$tag got=0 dup=0" ] || bad=1; else [ "$c" = "$tag got=300 dup=0" ] || bad=1; fi
  done
  if [ -z "$bad" ]; then ok "$name"; else echo "$out" > "$_lab_cap"; _lab_failed "$name" 1 0 "" counted "$out"; echo "        counted:$out"; fi
}
BC=ff:ff:ff:ff:ff:ff MC=01:00:5e:01:02:03 UU=02:00:00:00:77:77
bums() {
  local h
  for h in srv up sa sb; do bum "$1: broadcast from $h: everyone once, nobody twice, none back" $h $BC; done
  bum "$1: multicast from srv" srv $MC; bum "$1: multicast from sb" sb $MC
  bum "$1: unknown unicast from up" up $UU; bum "$1: unknown unicast from sa" sa $UU
}
all="srv:up:9101 up:srv:9102 srv:sa:9103 sa:srv:9104 srv:sb:9105 sb:srv:9106 sa:sb:9107 sb:sa:9108"
bonds="srv:up:9101 up:srv:9102"
only_a="$bonds srv:sa:9103 sa:srv:9104" only_b="$bonds srv:sb:9105 sb:srv:9106"
pairs=$all
# event NAME LIMIT-MS SECONDS COMMAND...: numbered flows of $pairs, and 200 broadcasts a second
# from srv and from up, while COMMAND runs. No flow is silent for longer than the limit, no
# packet and no broadcast arrives twice, and none comes back to its sender. LOSSY=1: what is
# lost is only measured
event() {
  local name=$1 limit=$2 secs=$3 p a b port h t c r n bad= sinks=() senders=() counters=(); shift 3
  n=$((200 * (secs + 3))); new_tmp
  for p in $pairs; do IFS=: read -r a b port <<<"$p"; : > "$tmp/$port"; x "$b" python3 /probe.py sink "$port" > "$tmp/$port" 2>&1 & sinks+=($!); done
  for h in srv up; do : > "$tmp/$h"; x $h python3 /probe.py count "$(wire_of $h)" SRV UP > "$tmp/$h" 2>&1 & counters+=($!); done
  ready "$tmp"/*
  for p in $pairs; do IFS=: read -r a b port <<<"$p"; x "$a" python3 /probe.py flows "$(addr "$b")" "$port" 16 50 "$secs" & senders+=($!); done
  x srv python3 /probe.py send bond0 $BC SRV $n 200 & senders+=($!)
  x up python3 /probe.py send bond0 $BC UP $n 200 & senders+=($!)
  sleep 3
  "$@"
  await $((secs + 60)) "${senders[@]}"
  finish count "${counters[@]}"; finish sink "${sinks[@]}"
  for p in $pairs; do
    IFS=: read -r a b port <<<"$p"; r=$(grep flows= "$tmp/$port")
    measure "$name, $a to $b" "$(sed -E 's/.*lost=([0-9]+) dup=([0-9]+) .*longest_gap_ms=([0-9]+)/\3 ms, \1 lost, \2 twice/' <<<"$r")" "of $((16 * 50 * secs))"
    [[ "$r" =~ received=([0-9]+)\ lost=([0-9]+) ]] && [ $((BASH_REMATCH[1] + BASH_REMATCH[2])) = $((16 * 50 * secs)) ] || [ -n "${LOSSY:-}" ] || bad="$bad $a>$b(packets missing: $r)"
    [[ "$r" =~ flows=16\  ]] && [[ "$r" =~ dup=0\  ]] && [[ "$r" =~ longest_gap_ms=([0-9]+) ]] && [ "${BASH_REMATCH[1]}" -le "$limit" ] || {
      [ -n "${LOSSY:-}" ] && ! [[ "$r" =~ dup=[1-9] ]] || bad="$bad $a>$b($r)"; }
  done
  for h in srv up; do for t in SRV UP; do
    c=$(grep "^$t " "$tmp/$h"); c=${c:-$t: no answer}
    if [ ${t,,} = $h ]; then [ "$c" = "$t got=0 dup=0" ] || bad="$bad came back to $h: $c;"
    else
      measure "$name, broadcasts at $h" "$(sed -E 's/.*got=([0-9]+) dup=([0-9]+)/\1 \2/' <<<"$c" | { read -r g u; echo "$((n - g)) lost, $u twice"; })" "of $n"
      [[ "$c" =~ got=([0-9]+)\ dup=0$ ]] && [ $((n - BASH_REMATCH[1])) -le $((limit / 5)) ] || [[ -n "${LOSSY:-}" && "$c" =~ dup=0$ ]] || bad="$bad broadcasts at $h: $c;"
    fi
  done; done
  local title="$name: no flow silent for more than $limit ms, nothing twice, nothing back"
  [ -z "${LOSSY:-}" ] || title="$name: nothing twice, nothing back"
  if [ -z "$bad" ]; then ok "$title"; else echo "$bad" > "$_lab_cap"; _lab_failed "$title" 1 0 "" measured "$bad"; echo "        measured:$bad"
    for r in va vb; do echo "        $r:"; { cli $r "show vpc history" || docker logs vpc-$r 2>&1; } 2>&1 | tail -14 | cut -c1-160 | sed 's/^/          /'; done; fi
}
reason() { has "$1" "$2" "show vpc"; }
link_() { sh_ "$1" "ip link set $2 $3"; }
svi() { sh_ "$1" 'ip link show vlan10' | tee /dev/stderr | grep -q '[<,]UP[,>]'; }
svi_down() { ! svi "$1"; }
errors() { ! { docker logs vpc-va; docker logs vpc-vb; } 2>&1 | grep -E "level=ERROR|panic|goroutine "; }
healthy() { # LABEL
  wait_for 90 "$1: both vPCs are up on both routers again" ready_
  wait_for 30 "$1: both links of either bond are in use" bundled_both
}
mac_at() { # HOST DEV PORT ROUTER: where a router has the host's address
  local m; m=$(x "$1" cat "/sys/class/net/$2/address"); sh_ "$4" 'bridge fdb show' | tee /dev/stderr | grep -i "$m" | grep -q "dev $3 "
}

section links "cables to the devices, and the steady state" && {
  up
  check "va is primary, by priority" reason va "Role +: primary"
  check "vb is secondary" reason vb "Role +: secondary"
  one_system() { sh_ srv 'grep -c "system mac address: 02:76:70:63:00:07" /proc/net/bonding/bond0' | grep -qx 2; }
  check "srv sees one LACP system on both links" one_system
  no_vlan() { sh_ va 'bridge vlan show' > "$conf/vlans"; [ -s "$conf/vlans" ] && ! grep 4094 "$conf/vlans"; }
  check "the control VLAN is no VLAN of the switch" no_vlan
  check "eth4 is an orphan port" has va "^eth4" "show vpc orphan-ports"
  bums "steady"
  event "steady" 100 5 true
  for r in va vb; do check "$r has srv's address on the vPC" mac_at srv bond0 po1 $r; done
  check "va has sb's address on the peer link" mac_at sb eth0 po10 va
  event "the cable from srv to va fails" 1000 6 link_ srv s-a down
  bums "srv on vb alone"
  event "the cable from srv to va returns" 300 12 link_ srv s-a up
  healthy "after it"
  event "the cable from srv to vb fails" 1000 6 link_ srv s-b down
  event "the cable from srv to vb returns" 300 12 link_ srv s-b up
  healthy "after it"
  link_ srv s-a down; link_ up s-b down; sleep 2
  bums "srv on vb alone, up on va alone"
  link_ srv s-a up; link_ up s-b up
  healthy "after it"
  bums "all cables back"
  check "no errors in the logs" errors
  [ -n "$KEEP" ] || down
}

section peerlink "the peer link and the keepalive path" && {
  up
  event "the keepalive path fails" 100 8 link_ va eth0 down
  check "show vpc says so" reason va "peer-keepalive path is down"
  event "the keepalive path returns" 100 6 link_ va eth0 up
  pairs=$only_a # sb hangs on the secondary, which gives up its vPCs
  event "the peer link fails" 1500 10 link_ va eth3 down
  check "the secondary has suspended its vPCs, and says why" reason vb "suspended: the peer link is lost and the primary is alive"
  check "its VLAN interface is down" svi_down vb
  check "the primary's is up" svi va
  bum "the peer link is down: broadcast from srv" srv $BC "up sa"
  event "the peer link returns" 300 20 link_ va eth3 up
  pairs=$all
  healthy "after it"
  check "the secondary's VLAN interface is up again" svi vb
  bums "after it"

  echo "-- both paths down: neither router can tell whether the other one lives"
  link_ va eth0 down
  wait_for 10 "the keepalive path is down" reason va "peer-keepalive path is down"
  link_ va eth3 down
  wait_for 40 "va carries on alone" reason va "carries on alone"
  wait_for 40 "vb too" reason vb "carries on alone"
  wait_for 30 "either bond uses both of them" bundled_both
  pairs=$bonds
  event "both carry on alone" 100 5 true
  link_ va eth0 up
  event "both paths return" 1500 25 link_ va eth3 up
  pairs=$all
  healthy "after it"
  bums "after a split"
  check "no errors in the logs" errors
  [ -n "$KEEP" ] || down
}

# the machine goes, and with it its ends of the cables; the kernel may keep the others a while
power_off() {
  local h l; l=$(leg "$1"); docker rm -f -v "vpc-$1" >/dev/null
  for h in srv up; do sh_ $h "ip link del s-$l 2>/dev/null"; done; sh_ s$l 'ip link del eth0 2>/dev/null'
}
stop_() { docker stop -t 20 "vpc-$1" >/dev/null; }
section router "a router stops, or loses its power" && {
  up
  pairs=$only_b
  event "va, the primary, loses its power" 1500 15 power_off va
  wait_for 40 "vb is primary now and carries on alone" reason vb "carries on alone"
  bum "va is gone: broadcast from srv" srv $BC "up sb"
  back() { router_ va; plug va both; }
  event "va returns" 300 40 back
  pairs=$all
  healthy "after it"
  check "vb stays primary" reason vb "Role +: primary"
  bums "after it"
  pairs=$only_a
  event "vb stops as planned" 300 15 stop_ vb
  pairs=$all
  power_off vb
  router_ vb; plug vb both
  healthy "vb is back"
  bums "after it"
  check "no errors in the logs" errors
  [ -n "$KEEP" ] || down
}

kill_() { sh_ "$1" 'touch /hold; pkill -KILL -x bgprouter'; }
free_() { sh_ "$1" 'rm -f /hold'; }
kill_for() { kill_ "$1"; sleep "$2"; free_ "$1"; }
stop_for() { sh_ "$1" 'pkill -STOP -x bgprouter'; sleep "$2"; sh_ "$1" 'pkill -CONT -x bgprouter'; }
dead() { ! sh_ "$1" 'pgrep -x bgprouter'; }
section daemon "a daemon dies or stands still" && {
  up
  event "va's daemon is killed" 100 20 kill_ va
  check "it is dead" dead va
  check "vb does not take va for gone: its kernel answers" reason vb "daemon does not answer, but its kernel does"
  bums "va without its daemon"

  echo "-- the peer's leg returns while this daemon is dead"
  # va's kernel still keeps frames from the peer link out of its leg, and nobody can tell it
  # otherwise: what arrives at vb for srv is lost until va's daemon is back
  pairs="srv:up:9101 srv:sa:9103 sa:srv:9104"
  LOSSY=1 event "the cable from srv to vb fails" 1500 6 link_ srv s-b down
  LOSSY=1 event "it returns" 100 25 link_ srv s-b up
  check "vb keeps the leg closed, and says why" reason vb "^1 +po1 +down .*daemon does not answer, but its kernel does"
  check "srv uses the link to va alone" bundled srv 1
  bum "va without its daemon, vb's leg closed: broadcast from sa" sa $BC "srv up sb"
  LOSSY=1 event "va's daemon starts again" 100 25 free_ va
  pairs=$all
  healthy "after it"
  bums "after it"

  event "va's daemon is killed, started again after 1 s" 100 20 kill_for va 1
  healthy "after it"
  event "vb's daemon is killed, started again after 30 s" 100 45 kill_for vb 30
  healthy "after it"
  event "va's daemon stands still for 2 s, less than the timeout" 100 10 stop_for va 2
  check "the vPCs are up" ready_
  event "va's daemon stands still for 30 s" 100 45 stop_for va 30
  healthy "after it"
  bums "after all of it"

  echo "-- the leg returns while the other daemon stands still"
  link_ srv s-b down; sleep 1
  sh_ va 'pkill -STOP -x bgprouter'
  event "vb's leg returns while va's daemon stands still" 100 25 link_ srv s-b up
  check "vb's leg stays closed" reason vb "^1 +po1 +down"
  event "va's daemon goes on" 300 20 sh_ va 'pkill -CONT -x bgprouter'
  healthy "after it"
  check "no errors in the logs" errors
  [ -n "$KEEP" ] || down
}

section config "changes and a wrong key" && {
  up
  pairs=$bonds
  change_vb() { conf_ vb <<< "$1"; }
  event "vb gets another key" 1500 20 change_vb $'vpc domain 7\nkey another-key'
  check "va says so" has va 'has another .key' "show vpc peer-keepalive"
  event "and the right one again" 300 25 change_vb $'vpc domain 7\nkey lab-vpc-key'
  healthy "after it"
  event "vPC 1 is shut down on vb" 300 10 change_vb $'interface po1\nshutdown'
  event "and brought up again" 300 20 change_vb $'interface po1\nno shutdown'
  healthy "after it"
  pairs=$all
  bums "after it"
  conf_ vb <<< 'vlan 4094'
  check "VLAN 4094 is refused while it is the control VLAN" hasnt vb "^vlan 4094" "show running-config"
  # The cables to vb go first: without a domain, two port-channels to one bond that are
  # joined by a trunk are a loop, as on any pair of switches
  link_ srv s-b down; link_ up s-b down
  conf_ vb <<< 'no vpc domain 7'
  clean() { local s; s=$(sh_ vb 'ip link; for p in po1 po2 po10 eth1 eth2; do for d in ingress egress; do tc filter show dev $p $d; done; done') && ! grep vpc <<<"$s"; }
  wait_for 20 "no vpc domain: no classifier and no device is left" clean
  check "no errors in the logs" errors
  [ -n "$KEEP" ] || down
}
# known N: srv's group is on vPC 1 of the router, as the bridge sees it
known() { sh_ "$1" 'bridge mdb show dev sw0' | tee /dev/stderr | grep -q "port po1 grp 239.1.1.1 .*vid 10"; }
unknown() { ! known "$1"; }
section mcast "both routers know the receivers of a group" && {
  up
  for r in va vb; do conf_ $r <<< 'ip igmp snooping querier'; done
  check "every vPC gets everything at first" reason va "all of it goes to every vPC"
  docker exec -d vpc-srv python3 -c 'import socket,time
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.setsockopt(0,35,socket.inet_aton("239.1.1.1")+socket.inet_aton("198.51.100.10"))
time.sleep(100000)'
  for r in va vb; do wait_for 15 "$r knows the receiver, whichever of them heard it" known $r; done
  # everybody has reported once by then
  for r in va vb; do wait_for 330 "$r stops sending everything to the vPCs" reason $r "to the receivers both routers know"; done
  GROUP=239.1.1.1
  for h in up sa sb; do bum "the group from $h: srv alone gets it" $h 01:00:5e:01:01:01 srv; done
  GROUP=
  bum "broadcast still gets everywhere" sa $BC
  link_ srv s-a down; sleep 3; link_ srv s-a up
  healthy "va's leg to srv went and returned"
  wait_for 10 "va knows the receiver again, without a new report" known va
  GROUP=239.1.1.1
  for h in up sa sb; do bum "after it, the group from $h" $h 01:00:5e:01:01:01 srv; done
  GROUP=
  x srv pkill -f 239.1.1.1
  # a bridge that is not the querier acts on a query for the group only, and va's goes out of
  # the leg: vb forgets the group when its membership ends (docs/vpc.md)
  wait_for 20 "srv leaves, and va, the querier, knows" unknown va
  wait_for 300 "vb knows when the membership has run out" unknown vb
  check "no errors in the logs" errors
  [ -n "$KEEP" ] || down
}

# crossed: how many packets vb sends to va over the peer link while srv sends 4000 to sb, all
# of them to va's MAC address. Its bond gives about half of them to vb
crossed() {
  local n; n=$(x vb cat /sys/class/net/po10/statistics/tx_packets)
  new_tmp; : > "$tmp/s"; x sb python3 /probe.py sink 9111 > "$tmp/s" 2>&1 & local s=$!
  ready "$tmp/s"
  x srv python3 /probe.py flows "$(addr sb)" 9111 16 50 5
  sleep 1; x sb pkill -TERM -f "probe.py sink"; await 20 $s
  crossed=$(($(x vb cat /sys/class/net/po10/statistics/tx_packets) - n))
  measure "to va's MAC address: packets vb gave to va" "$crossed" "of 4000"
  cat "$tmp/s"; grep -q "received=4000 lost=0 dup=0" "$tmp/s"
}
detour() { crossed && [ "$crossed" -gt 500 ]; }
direct() { crossed && [ "$crossed" -lt 200 ]; }
section gateway "peer-gateway and track" && {
  up
  ORPHANS=203.0.113
  i=1; for r in va vb; do
    conf_ $r <<< "vlan 20
interface eth4
switchport access vlan 20
interface vlan20
ip address 203.0.113.$i 255.255.255.0"
    i=$((i + 1)); done
  for h in sa sb; do sh_ $h "ip addr flush dev eth0; ip addr add $(addr $h)/24 dev eth0; ip route add default via 203.0.113.$([ $h = sa ] && echo 1 || echo 2)"; done
  # srv knows va's address for good, like a device that answers to the address a packet came from
  mac=$(x va cat /sys/class/net/vlan10/address)
  sh_ srv "ip route add 203.0.113.0/24 via 198.51.100.1; ip neigh replace 198.51.100.1 lladdr $mac dev bond0 nud permanent"
  wait_for 20 "srv reaches sb by va" x srv ping -c1 -W1 "$(addr sb)"
  check "without peer-gateway vb passes packets for va on" detour
  for r in va vb; do conf_ $r <<< $'vpc domain 7\npeer-gateway'; x $r bgprouter cli -c "write memory" >/dev/null; done # vb starts again below
  wait_for 10 "vb knows va's addresses" reason vb "Peer-gateway +: routes for [1-9]"
  check "with it vb routes them itself" direct
  for a in 198.51.100.1 198.51.100.2; do check "srv reaches the router's own address $a, ten times" x srv ping -c10 -i0.2 -W1 $a; done
  gw() { sh_ "$1" 'for p in eth4 po1 po2 po10; do tc filter show dev $p ingress | grep -q bgpr_vpc_gw && echo $p; done' | xargs; }
  on_ports() { [ "$(gw "$1" | tee /dev/stderr)" = "${2:-}" ]; }
  check "the classifier is on every port but the peer link" on_ports vb "eth4 po1 po2"
  pairs="srv:up:9101 up:srv:9102 srv:sb:9103"
  event "vb's daemon is killed, started again after 3 s" 100 15 kill_for vb 3
  check "it still routes for va" direct
  event "va loses its power: vb routes what is sent to va's address" 1500 15 power_off va
  router_ va; plug va both
  healthy "va is back"
  conf_ vb <<< $'vpc domain 7\nno peer-gateway'
  wait_for 10 "no peer-gateway: the classifier is gone" on_ports vb ""

  echo "-- track"
  pairs=$bonds
  for r in va vb; do sh_ $r 'ip link add eth5 type dummy; ip link set eth5 up'
    conf_ $r <<< $'track 1 interface eth5 line-protocol\nvpc domain 7\ntrack 1'; done
  wait_for 10 "both objects are up" reason va "Track +: 1 up, other router's up"
  event "vb's uplink fails" 1000 10 link_ vb eth5 down
  check "vb leaves the vPCs to va, and says why" reason vb "^1 +po1 +down .*track is down, and the other router carries it"
  event "va's fails too: vb takes them back" 300 20 link_ va eth5 down
  healthy "both uplinks are down"
  event "va's returns" 1000 10 link_ va eth5 up
  check "vb left them again" reason vb "^2 +po2 +down .*track is down"
  event "vb's returns" 300 20 link_ vb eth5 up
  healthy "both uplinks are up"
  check "no errors in the logs" errors
  ORPHANS=; pairs=$all
  [ -n "$KEEP" ] || down
}
lab_end

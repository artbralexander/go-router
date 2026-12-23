#!/bin/bash
# BFD for BGP neighbors in VRFs, against FRR bfdd in real kernels. go-router has three
# links, eth0 in VRF red, eth1 in VRF blue and eth2 in the default table, with the same
# addresses on all three; the three FRR routers have the same addresses too. So nine
# sessions exist, three per table, that only the VRF tells apart:
#   10.96.0.2         eBGP, update-source an interface: single-hop, with the echo function
#   2001:db8:96::2    the same over IPv6 (no echo)
#   10.96.10.2        ebgp-multihop between loopbacks: multihop. The source 10.96.10.1 exists
#                     in the VRFs only (10.96.20.1 in the default table), so a socket outside
#                     the VRF cannot bind it.
# bvf-fa also has a session toward 10.96.20.1, which red does not have: its packets must not
# reach red's session with the same peer.
# The router's firewall drops what the configuration does not need.
#
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image
# is built (docker compose build):  bash lab/bfdvrf/verify.sh
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
pass=0; fail=0
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then echo "  PASS  $n"; pass=$((pass+1)); else echo "  FAIL  $n"; fail=$((fail+1)); fi; }
wait_for() { local t=$1 n=$2 e; shift 2; e=$((SECONDS+t)); while :; do "$@" >/dev/null 2>&1 && { echo "  PASS  $n"; pass=$((pass+1)); return; }; [ $SECONDS -ge $e ] && break; sleep 1; done; echo "  FAIL  $n"; fail=$((fail+1)); }
cli() { docker exec bvf-go bgprouter cli -c "$1"; }
conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | docker exec -i bvf-go bgprouter cli; }
# up VRF: how many of the VRF's sessions are up
up() { cli "show bfd peers brief" | awk -v v="$1" '$4 == "up" && $5 == v' | wc -l; }
ups() { [ "$(up red) $(up blue) $(up default)" = "$1" ]; }
# downs VRF: how often its sessions went down
downs() { cli "show bfd peers counters" | awk -v v="$1" '/^\tpeer/ {in_v = (v == "default") ? !/ vrf / : $0 ~ " vrf " v "( |$)"} /down events/ && in_v {n += $NF} END {print n+0}'; }
bgp_up() { [ "$(cli "show ip bgp${1:+ vrf $1} summary" | grep -c "^10.96")" = 2 ] && ! cli "show ip bgp${1:+ vrf $1} summary" | grep "^10.96" | grep -qE "Active|Idle|Connect"; }
id() { cli "show bfd peers" | awk -v p="$2" -v v="$1" '/^\tpeer/ {hit = ($2 == p) && ((v == "default") ? !/ vrf / : $0 ~ " vrf " v "( |$)")} /\tID:/ && hit {print $2; exit}'; }
export -f cli up downs id bgp_up
docker compose up -d --force-recreate >/dev/null 2>&1

echo "== the same peers in two VRFs and the default table =="
wait_for 90 "three sessions up in red, blue and the default table each" ups "3 3 3"
cli "show bfd peers brief" | sed 's/^/        /'
check "show bfd peers: multihop session in vrf red, no interface" sh -c 'docker exec bvf-go bgprouter cli -c "show bfd peers" | grep -q "peer 10.96.10.2 multihop local-address 10.96.10.1 vrf red$"'
for r in fa fb fc; do
	wait_for 30 "FRR $r: its three sessions are up" sh -c "[ \"\$(docker exec bvf-$r vtysh -c 'show bfd peers brief' | grep -cw up)\" = 3 ]"
done
wait_for 60 "BGP in vrf red is up" bgp_up red
wait_for 30 "BGP in vrf blue is up" bgp_up blue
wait_for 30 "BGP in the default table is up" bgp_up ""
wait_for 30 "echo function active in all three tables" sh -c '[ "$(docker exec bvf-go bgprouter cli -c "show bfd peers" | grep -c "Echo function: active")" = 3 ]'
sleep 5
check "echo packets return in all three tables" sh -c '
	docker exec bvf-go bgprouter cli -c "show bfd peers" | sed -n "s/.*active (\([0-9]*\) sent, \([0-9]*\) returned).*/\2/p" | awk "\$1 > 10 {n++} END {exit n != 3}"'

echo "== one VRF's failure stays there =="
b=$(downs blue); d=$(downs default)
docker pause bvf-fa >/dev/null
wait_for 15 "red's peer frozen: its sessions go down" ups "0 3 3"
wait_for 10 "BGP in red is reset by BFD, not by the hold timer" sh -c '! docker exec bvf-go bgprouter cli -c "show ip bgp vrf red summary" | grep "^10.96" | grep -vE "Active|Idle|Connect|Open"'
sleep 5
check "no session of blue or the default table went down" [ "$(downs blue) $(downs default)" = "$b $d" ]
docker unpause bvf-fa >/dev/null
wait_for 90 "red's sessions return" ups "3 3 3"

echo "== a packet in one VRF does not reach another VRF's session =="
# fb says Down with the discriminators of red's and the default table's sessions. These packets
# say "Path Down" as their reason, which FRR never does, and the router logs the neighbor's
# reason with every change of a session. So a session that changed because of one of them is
# told apart from one that went down in the same seconds because its own neighbor stood still
# (a loaded machine).
send() { # send ROUTER PORT YOUR_DISC
	local h; h=$(printf '%08x' "$3")
	docker exec "bvf-$1" sh -c "echo 255 > /proc/sys/net/ipv4/ip_default_ttl
		printf '\\x25\\x40\\x03\\x18\\x00\\x00\\x00\\x63\\x${h:0:2}\\x${h:2:2}\\x${h:4:2}\\x${h:6:2}\\x00\\x0f\\x42\\x40\\x00\\x0f\\x42\\x40\\x00\\x00\\x00\\x00' | nc -u -w1 $4 10.96.${5:-0}.1 $2"
}
forged() { docker logs bvf-go 2>&1 | grep 'msg="session state"' | grep 'remoteDiag="Path Down"'; }
export -f forged
r=$(downs red); d=$(downs default); ids=
for v in red default; do
	a=$(id $v 10.96.0.2); m=$(id $v 10.96.10.2); ids="$ids ${a:-none} ${m:-none}"
	for i in 1 2 3; do send fb 3784 "${a:-0}"; send fb 4784 "${m:-0}" "-s 10.96.10.2" 10; done
done
check "the four discriminators of red and the default table are known and differ ($ids )" sh -c '[ "$(printf "%s\n" $1 | grep -v none | sort -u | wc -l)" = 4 ]' - "$ids"
check "Down packets from blue with red's and the default table's discriminators: ignored" sh -c '! bash -c forged'
[ "$(downs red) $(downs default)" = "$r $d" ] || {
	echo "        note: sessions of red or the default table went down meanwhile, for their own reasons:"
	docker logs bvf-go 2>&1 | grep 'msg="session state"' | tail -n 12 | sed 's/^/          | /'
}
wait_for 60 "all sessions are up" ups "3 3 3"
send fb 3784 "$(id blue 10.96.0.2)"
check "(the same packet with blue's own discriminator takes blue's session down)" sh -c 'bash -c forged | grep -q "from=Up to=Down"'
wait_for 60 "and it returns" ups "3 3 3"

echo "== interfaces and VRFs that go and return =="
conf "no interface Loopback1" >/dev/null
wait_for 10 "source interface removed: red's multihop session is down" ups "2 3 3"
conf "interface Loopback1" "vrf forwarding red" "ip address 10.96.10.1 255.255.255.255" >/dev/null
wait_for 60 "source interface returned: the session is up" ups "3 3 3"
r=$(downs red)
n=$(docker logs bvf-go 2>&1 | grep -c "cannot open session socket") # red may have logged its missing source above
docker exec bvf-go ip link del blue
wait_for 10 "VRF device blue deleted behind the router: its sessions leave Up or its interface leaves the VRF" sh -c '[ "$(docker exec bvf-go bgprouter cli -c "show bfd peers brief" | awk "\$4 == \"up\" && \$5 == \"blue\"" | wc -l)" -lt 3 ]'
sleep 12
# eth1 is in the default table now, with the addresses eth2 has: only red is independent of it
check "red does not notice" [ "$(up red) $(downs red)" = "3 $r" ]
n=$(($(docker logs bvf-go 2>&1 | grep -c "cannot open session socket") - n))
check "each session logs the missing device once, not every second ($n lines for 3 sessions)" [ "$n" -ge 1 -a "$n" -le 3 ]
docker compose restart go >/dev/null 2>&1
wait_for 90 "after a restart all sessions return" ups "3 3 3"

echo "== a configured peer in a VRF =="
conf "router bgp 65000" "address-family ipv4 vrf red" "no neighbor 10.96.10.2" "exit" "exit" \
	"bfd" "peer 10.96.10.2 multihop local-address 10.96.10.1 vrf red" "minimum-ttl 250" >/dev/null
wait_for 30 "peer ... multihop vrf red: the session is up" ups "3 3 3"
check "running-config has the peer with its vrf" sh -c 'docker exec bvf-go bgprouter cli -c "show running-config" | grep -q "^ peer 10.96.10.2 multihop local-address 10.96.10.1 vrf red"'

check "go-router log: no errors" sh -c '! docker logs bvf-go 2>&1 | grep -E "level=ERROR|panic"'
echo; echo "passed: $pass  failed: $fail"
[ -n "$KEEP" ] || docker compose down -v >/dev/null 2>&1 # KEEP=1 leaves the lab up for debugging
[ "$fail" = 0 ]

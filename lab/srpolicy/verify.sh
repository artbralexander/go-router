#!/bin/bash
# Segment routing policies in BGP (SAFI 73, RFC 9830) with ExaBGP: as the controller that
# sends them, and as a client of the route reflector that reads what comes out of it.
#
#   controller .9 --iBGP-- r1 .2 (route reflector, OSPF with SR) --iBGP-- r2 .4
#                             +--iBGP-- reader .8        +--eBGP-- outside .7 (AS 65009)
#
# Only the control plane: traffic in policies is in lab/sr-forward and lab/te.
#
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image
# is built (docker compose build):  bash lab/srpolicy/verify.sh   KEEP=1 leaves it up
. "$(dirname "$0")/../lib.sh"
lab_begin srpolicy "$@"
cd "$(dirname "$0")" || exit 2
T=$LAB_OUT/out; mkdir -p "$T"
go() { docker exec "srp-$1" bgprouter cli -c "$2"; }
got() { docker exec "srp-$1" cat /tmp/received; }
says() { local want=$1; shift; "$@" | grep -qE -- "$want"; }
lacks() { local want=$1 o; shift; o=$("$@") && [ -n "$o" ] && ! echo "$o" | grep -qE -- "$want"; }
policy() { go "$1" "show segment-routing traffic-eng policy all" | awk -v w="$2" '/^Name:/ {p = index($0, w) > 0} p'; } # policy ROUTER "Color: ..."

if [ -z "$_lab_list" ]; then
docker compose build -q controller >"$T/build" 2>&1 || { cat "$T/build"; echo "INFRASTRUCTURE: cannot build the ExaBGP image"; exit 2; }
docker compose down -v >/dev/null 2>&1
docker compose up -d --force-recreate >"$T/up" 2>&1 || { cat "$T/up"; echo "INFRASTRUCTURE: the containers did not start"; exit 2; }
fi
G="Color: 10 End-point: 10.89.100.4"

section receive "what the controller sends" && {
	wait_for 90 "r1: the family is negotiated" says "ipv4-sr-policy" go r1 "show ip bgp neighbors 10.89.1.9"
	wait_for 60 "r1: the policy is up" says "Status: up" policy r1 "$G"
	check "preference 200 wins over 50" says "Preference 200 .*active" policy r1 "$G"
	check "its name" says "gold-main" policy r1 "$G"
	check "its binding SID" says "Binding SID: 15100" policy r1 "$G"
	check "both segment lists with their weights" bash -c "docker exec srp-r1 bgprouter api /api/segment-routing/policies | tr -d ' \n' | grep -qE '\"weight\":3.*\"weight\":1'"
	wait_for 30 "NO_ADVERTISE without a target: r1 uses it" says "Status: up" policy r1 "Color: 30 End-point: 10.89.100.4"
	check "an SRv6 SID that nothing leads to: down, and says why" says "2001:db8::1, is not reachable" policy r1 "Color: 40 End-point: 10.89.100.4"
	check "r2's policy is not used here" lacks "Color: 20" go r1 "show segment-routing traffic-eng policy all"
	wait_for 30 "the policy with an IPv6 end point is there" says "End-point: 2001:db8:100::4" go r1 "show segment-routing traffic-eng policy all"
}
S="Color: 60 End-point: 2001:db8:100::4"
section srv6 "policies whose segments are SRv6 SIDs (type B)" && {
	wait_for 30 "r1: up" says "Status: up" policy r1 "$S"
	check "over SRv6" says "Data plane: SRv6" policy r1 "$S"
	check "with its lists" says "SIDs: 2001:db8:a4:1::, 2001:db8:a4:77::" policy r1 "$S"
	wait_for 20 "its binding SID" says "Binding SID: 2001:db8:a2:9::" policy r1 "$S"
	check "which is in the kernel, with both lists" bash -c "docker exec srp-r1 ip -6 route show table 1000320 | tr '\n' ' ' | grep -q '2001:db8:a2:9::.*End.B6.Encaps.*2001:db8:a4:77::.*2001:db8:a4:78::'"
	check "labels and SIDs in one list: not used" says "mixes labels and SRv6 SIDs" policy r1 "Color: 61 End-point: 2001:db8:100::4"
	check "a segment of type C: not used" says "segment type 3 is not supported" policy r1 "Color: 62 End-point: 10.89.100.4"
	wait_for 30 "the reader gets it as ExaBGP sent it, behavior and structure included" says '"srv6-binding-sid": "2001:db8:a2:9::".*"type": "B", "sid": "2001:db8:a4:1::".*32.*16.*16.*"sid": "2001:db8:a4:77::".*"color": 60' got reader
	check "the ones r1 cannot use too" bash -c "docker exec srp-reader cat /tmp/received | grep '\"color\": 61' >/dev/null && docker exec srp-reader cat /tmp/received | grep -q '\"color\": 62'"
}
section steer "routes with a colour" && {
	wait_for 30 "colour 10 takes the policy" says "Color 10, segment routing policy bgp_c_10_ep_10.89.100.4$" go r1 "show ip route 198.51.100.0"
	wait_for 30 "colour 40, whose policy is down, takes the IGP's path" says "Color 40, segment routing policy .* is down: IGP path" go r1 "show ip route 203.0.113.0"
	check "and it is in the kernel" says "via 10\.89\.1\.4" docker exec srp-r1 ip route show 203.0.113.0/24
}
section reflect "what r1 passes on" && {
	wait_for 60 "r2: its policy is up" says "Status: up" policy r2 "Color: 20 End-point: 10.89.100.2"
	check "r2: r1's policy is not used" lacks "$G" go r2 "show segment-routing traffic-eng policy all"
	wait_for 30 "r2 has r1's policy in BGP" says "\[1\]\[10\]\[10.89.100.4\]" go r2 "show bgp ipv4 sr-policy"
	check "NO_ADVERTISE stays on r1" lacks "\[30\]" go r2 "show bgp ipv4 sr-policy"
	wait_for 30 "ExaBGP reads the policy as it sent it" says '"extended-community".*target:10.89.0.2:0.*"preference": 200, "binding-sid": \{"type": "mpls", "label": 15100\}.*"weight": 3, "segments": \[\{"type": "A", "label": 16004.*"weight": 1, "segments": \[\{"type": "A", "label": 16002.*"distinguisher": 1, "color": 10, "endpoint": "10.89.100.4"' got reader
	check "with the names" says 'gold-main' got reader
	check "with the priority and the Explicit NULL policy, which r1 does not use" says '"color": 20' got reader
	check "the policy r1 cannot use too" says '"color": 40' got reader
	check "the IPv6 policy" says 'ipv6 sr-policy.*2001:db8:100::4' got reader
	check "but not the one with NO_ADVERTISE" lacks '"color": 30' got reader
	wait_for 30 "another AS gets the routes" says '198.51.100.0/24' got outside
	check "and no policy" lacks 'sr-policy": \{ "[0-9]|distinguisher' got outside
}
section withdraw "the controller goes away" && {
	docker stop -t 2 srp-controller >/dev/null
	wait_for 60 "r1: no policy is left" lacks "Color:" bash -c 'docker exec srp-r1 bgprouter cli -c "show segment-routing traffic-eng policy all" -c "show version"'
	wait_for 30 "r2: nor there" lacks "Color:" bash -c 'docker exec srp-r2 bgprouter cli -c "show segment-routing traffic-eng policy all" -c "show version"'
	wait_for 30 "the reader is told" says 'withdraw.*"color": 10' got reader
	docker start srp-controller >/dev/null
	wait_for 90 "it returns: the policy is up again" says "Status: up" policy r1 "$G"
}
section log "logs" && check "r1 and r2: no errors" bash -c '! { docker logs srp-r1; docker logs srp-r2; } 2>&1 | grep -E "level=ERROR|panic|malformed"'
[ -n "${KEEP:-}$_lab_list" ] || docker compose down -v >/dev/null 2>&1
lab_end

#!/bin/bash
# BGP link state (RFC 9552) against FRR 10.7.1, which also makes such routes, and GoBGP.
#
#            core LAN: OSPF, OSPFv3, IS-IS          eBGP
#   frr .3 ----+---- r1 .2 ------------------------------ gobgp .9 (AS 65009, a controller)
#              +---- r2 .4 (bgprouter)
#                    r1 ---- r2: a second, point-to-point link
#
# r1 distributes OSPF (instance-id 1) and OSPFv3 (2), and reflects link state between frr and
# r2. frr distributes its OSPF and IS-IS databases with instance-id 0. IS-IS (3) comes last,
# without frr: a link of an IS-IS pseudonode has no descriptors, which RFC 9552 (5.2.2) allows,
# and FRR 10.7.1 resets the session over it ("Link NLRI has no Link Descriptor TLVs").
#
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image
# is built (docker compose build):  bash lab/bgpls/verify.sh      KEEP=1 leaves it up
. "$(dirname "$0")/../lib.sh"
lab_begin bgpls "$@"
cd "$(dirname "$0")" || exit 2
T=$LAB_OUT/tables; mkdir -p "$T" # the last tables read, for a look after a failure
go() { docker exec "ls-$1" bgprouter cli -c "$2"; }
goconf() { local r=$1; shift; { echo "configure terminal"; printf '%s\n' "$@"; echo end; } | docker exec -i "ls-$r" bgprouter cli; }
frr() { docker exec ls-frr vtysh -c "$1"; }
frrconf() { local a=(-c "conf t"); for l in "$@"; do a+=(-c "$l"); done; docker exec ls-frr vtysh "${a[@]}"; }
gob() { docker exec ls-gobgp gobgp "$@"; }
says() { local want=$1; shift; "$@" | grep -qE -- "$want"; }
lacks() { local want=$1 o; shift; o=$("$@") && [ -n "$o" ] && ! echo "$o" | grep -qE -- "$want"; }
fetch() { # the tables of all routers
	docker exec ls-r1 bgprouter api /api/bgp/link-state > "$T/r1" && docker exec ls-r2 bgprouter api /api/bgp/link-state > "$T/r2" && frr "show bgp link-state link-state json" > "$T/frr"
}
same() { fetch && python3 ls.py same "$T/r1" "$T/$1" "$2"; }           # same ROUTER INSTANCE
count() { fetch && [ "$(python3 ls.py count "$T/$1" "$2")" "$3" "$4" ]; } # count ROUTER INSTANCE -gt N
attr() { fetch && says "$4" python3 ls.py attr "$T/$1" "$2" "$3"; }      # attr ROUTER NLRI NAME VALUE
ups() { docker exec ls-r1 bgprouter api /api/bgp/neighbors | grep -o '"uptime[^,]*' ; }

if [ -z "$_lab_list" ]; then
docker compose build -q gobgp >"$T/build" 2>&1 || { cat "$T/build"; echo "INFRASTRUCTURE: cannot build the GoBGP image"; exit 2; }
docker compose down -v >/dev/null 2>&1
docker compose up -d --force-recreate >"$T/up" 2>&1 || { cat "$T/up"; echo "INFRASTRUCTURE: the containers did not start"; exit 2; }
fi
O='[N[c65000][a0.0.0.0][r10.88.0.'

section sessions "sessions and capabilities" && {
	wait_for 90 "FRR: the session carries link state" says "Link-State Link-State: advertised and received" frr "show bgp neighbors 10.88.1.2"
	wait_for 60 "GoBGP: the session carries link state" says "ls:.*advertised and received" gob neighbor 10.88.3.2
	wait_for 60 "r1 and r2: link state negotiated" says "Address families negotiated:.*link-state" go r2 "show ip bgp neighbors 10.88.1.2"
}
section ours "what r1 distributes, as FRR and r2 read it" && {
	wait_for 90 "OSPF: r1 has the three routers" says "Routes: 4 nodes" go r1 "show bgp link-state link-state sources"
	for i in 1 2; do
		wait_for 60 "instance $i: FRR has the objects and the values that r1 sent" same frr $i
		wait_for 30 "instance $i: r2 has them too" same r2 $i
	done
	check "FRR ignored nothing" bash -c '! docker logs ls-frr 2>&1 | grep -iE "BGP-LS.*(malformed|invalid|unknown|mismatch)|treat-as-withdraw"'
}
section sr "segment routing (RFC 9085)" && {
	n1="[N[c65000][a0.0.0.0][r10.88.0.2]]"; n3="[N[c65000][a0.0.0.0][r10.88.0.3]]"
	list() { fetch && says "$3" python3 ls.py list "$T/$1" "$2"; } # list ROUTER INSTANCE PATTERN
	wait_for 60 "OSPF: FRR reads r1's global block" attr frr "[V][O][I0x1]$n1" sr_capabilities '^16000-23999$'
	wait_for 30 "and its prefix SID" attr frr "[T][O][I0x1]$n1[P[o0x01][p10.88.100.2/32]]" prefix_sid '^index 2 algorithm 0 flags none$'
	wait_for 60 "FRR's global block, as r1 distributes it" attr r2 "[V][O][I0x1]$n3" sr_capabilities '^16000-19999$'
	wait_for 30 "its local block" attr r2 "[V][O][I0x1]$n3" sr_local_block '^5000-5999$'
	wait_for 30 "its prefix SID" attr r2 "[T][O][I0x1]$n3[P[o0x01][p10.88.100.3/32]]" prefix_sid '^index 3 algorithm 0'
	wait_for 30 "its SIDs for the neighbors on the LAN" list r2 1 '^\[E\]\[O\]\[I0x1\]\[N\[c65000\]\[a0.0.0.0\]\[r10.88.0.3.*adjacency_sid='
	wait_for 30 "r1's adjacency SID on the point-to-point link" attr r2 "[E][O][I0x1]$n1[R[c65000][a0.0.0.0][r10.88.0.4]][L[i10.88.2.2][n10.88.2.4]]" adjacency_sid '^label [0-9]+ weight 0 flags V,L$'
	wait_for 30 "r1's mapping server entry" attr r2 "[T][O][I0x1]$n1[P[p10.88.200.0/32]]" prefix_sid_range '^size 16 flags none: index 200 algorithm 0 flags M$'
	wait_for 30 "FRR made such attributes itself" list r1 0 'sr_capabilities=16000-19999'
	wait_for 30 "GoBGP reads capabilities, algorithms and local block" says 'SRGB Ranges: 16000:24000.*SR Algorithms: \[0\].*SR LocalBlock.*15000:16000' gob global rib -a ls
	# not its prefix SIDs: GoBGP 4.12's CLI prints them only for a prefix that has IGP flags too
	wait_for 30 "and the adjacency SIDs" says 'Adjacency SID: [1-9]' gob global rib -a ls
}
section theirs "FRR's own routes" && {
	wait_for 60 "r1 has FRR's OSPF and IS-IS databases (instance 0)" count r1 0 -gt 10
	wait_for 30 "the same objects and values as in FRR" same frr 0
	wait_for 30 "reflected to r2 unchanged" same r2 0
}
section srv6 "OSPFv3 with SIDs for MPLS and SRv6, and flexible algorithms" && {
	O6="[N[c65000][a0.0.0.0][r10.88.0."
	list6() { fetch && says "$3" python3 ls.py list "$T/$1" "$2"; }
	for x in 1:2 2:4; do
		r=${x%:*} n=${x#*:}
		goconf r$r "segment-routing srv6" "encapsulation source-address 2001:db8:100::$n" "locators" "locator MAIN" "prefix fc00:0:$n::/48 block-len 32 node-len 16 func-bits 16" "exit" "exit" "exit" \
			"interface eth0" "segment-routing srv6" "interface eth1" "segment-routing srv6" "exit" \
			"ipv6 router ospf 1" "segment-routing mpls" "segment-routing srv6 locator MAIN" "exit" >"$T/srv6-r$r" 2>&1
		goconf r$r "segment-routing mpls" "connected-prefix-sid-map" "address-family ipv4 algorithm 128" "10.88.100.$n/32 index 80$n range 1" "exit" "exit" "exit" \
			"router ospf 1" "affinity-map RED bit-position 3" "flex-algo 128" "priority 1$n" "advertise-definition" "affinity" "exclude-any" "name RED" >>"$T/srv6-r$r" 2>&1
	done
	check "the configuration is accepted" bash -c "! grep -hE '^%|rror|nvalid' $T/srv6-r1 $T/srv6-r2 | grep -v 'differs from the saved one'"
	wait_for 60 "OSPFv3: r1's own block and SRv6 capabilities" attr r1 "[V][O3][I0x2]${O6}4]]" srv6_capabilities '^flags none$'
	wait_for 30 "r2's global block" attr r1 "[V][O3][I0x2]${O6}4]]" sr_capabilities '^16000-23999$'
	wait_for 30 "r2's prefix SID" attr r1 "[T][O3][I0x2]${O6}4]][P[o0x01][p2001:db8:100::4/128]]" prefix_sid '^index 104 algorithm 0'
	wait_for 30 "r2's locator" attr r1 "[T][O3][I0x2]${O6}4]][P[o0x01][pfc00:0:4::/48]]" srv6_locator '^algorithm 0 metric 0'
	wait_for 30 "r2's End SID is an object" list6 r1 2 '^\[S\]\[O3\].*r10.88.0.4\]\]\[S\[sfc00:0:4:.*srv6_endpoint_behavior=End.* srv6_sid_structure=block 32 node 16 function 16'
	wait_for 30 "the SID of the adjacency on the point-to-point link" list6 r1 2 '^\[E\]\[O3\].*N.*r10.88.0.4\]\]\[R.*r10.88.0.2\]\].*srv6_endx_sid=fc00:0:4:[0-9a-f:]* behavior End.X'
	wait_for 30 "those for the neighbors on the LAN" list6 r1 2 '^\[E\]\[O3\].*N.*r10.88.0.4.*srv6_lan_endx_sid=fc00:0:4:'
	wait_for 30 "FRR reads all of it, the SIDs too" same frr 2
	check "FRR has the End SID (precondition of the line above)" bash -c "docker exec ls-frr vtysh -c 'show bgp link-state link-state' | grep -q 'fc00:0:4:'"
	wait_for 30 "r2 as well" same r2 2
	wait_for 30 "GoBGP reads the SID" says 'fc00:0:4:' gob global rib -a ls
	wait_for 30 "OSPFv2: r2's definition of algorithm 128" attr r1 "[V][O][I0x1]${O6}4]]" flex_algorithm '^128 metric-type IGP calculation 0 priority 14 exclude-any bits 3$'
	wait_for 30 "and both SIDs of its loopback" list6 r1 1 '^\[T\]\[O\].*r10.88.0.4\]\].*10.88.100.4/32.*prefix_sid=index 804 algorithm 128'
	check "FRR took no offence" bash -c '! docker logs ls-frr 2>&1 | grep -iE "BGP-LS.*(malformed|invalid|mismatch)|treat-as-withdraw"'
	check "show bgp link-state link-state srv6-sid" says 'Displayed [1-9]' go r1 "show bgp link-state link-state srv6-sid"
	for r in r1 r2; do goconf $r "ipv6 router ospf 1" "no segment-routing srv6 locator MAIN" "no segment-routing mpls" "exit" "router ospf 1" "no flex-algo 128" >/dev/null; done
	wait_for 30 "taken back: no SID left at FRR" lacks 'fc00:0:' frr "show bgp link-state link-state"
}
section gobgp "GoBGP over eBGP" && {
	gobcount() { [ "$(gob global rib -a ls | grep -c "$1")" "$2" "$3" ]; }
	wait_for 60 "GoBGP has every route of r1" bash -c 'n=$(docker exec ls-r1 bgprouter cli -c "show bgp link-state link-state" | sed -n "s/^Displayed \([0-9]*\) routes.*/\1/p"); [ "$n" -gt 30 ] && [ "$(docker exec ls-gobgp gobgp global rib -a ls | grep -c "NLRI")" = "$n" ]'
	check "with the AS path of the eBGP hop and this router as the next hop" says "NLRI.* 10.88.3.2 +65000 " gob global rib -a ls
	sid=(srv6sid bgp protocol 2 identifier 9 local-asn 65009 local-bgp-ls-id 0 local-igp-router-id 0000.0000.0009 sids 2001:db8:51d::1 multi-topology-id 2 srv6-endpoint-behavior 30 srv6-flags 0 srv6-algo 0 srv6-structure-lb 48 srv6-structure-ln 16 srv6-structure-fun 16 srv6-structure-arg 0)
	check "GoBGP originates an SRv6 SID (precondition)" gob global rib add -a ls "${sid[@]}"
	wait_for 30 "the SID is kept" says '\[S\]\[L2\]\[I0x9\].*s2001:db8:51d::1\]' go r1 "show bgp link-state link-state"
	wait_for 30 "and passed on: FRR, which knows it, reads the SID" says "2001:db8:51d::1" frr "show bgp link-state link-state json"
	gob global rib del -a ls "${sid[@]}"
	wait_for 30 "withdrawn by GoBGP: gone at FRR too" lacks "2001:db8:51d::1" frr "show bgp link-state link-state json"
}
section changes "changes in the network" && {
	n1="[N[c65000][a0.0.0.0][r10.88.0.2]]"; n2="[a0.0.0.0][r10.88.0.4]]"
	side="[E][O][I0x1]$n1[R[c65000]$n2[L[i10.88.2.2][n10.88.2.4]]"
	wait_for 30 "the link r1-r2 has cost 30 at FRR" attr frr "$side" igp_metric '^30$'
	goconf r1 "interface eth1" "ip ospf cost 77" >/dev/null
	wait_for 30 "cost 77 configured: FRR reads 77" attr frr "$side" igp_metric '^77$'
	docker exec ls-r2 ip link set eth1 down
	wait_for 40 "link r1-r2 down: withdrawn at FRR in every protocol" bash -c "! docker exec ls-frr vtysh -c 'show bgp link-state link-state' | grep -E '^.{0,5}\[E\].*i10.88.2.2'"
	wait_for 30 "FRR still has what r1 has" same frr 1
	docker exec ls-r2 ip link set eth1 up
	wait_for 60 "link up again: the object is back" attr frr "$side" igp_metric '^77$'
	docker pause ls-r2 >/dev/null
	wait_for 60 "r2 silent: its node is withdrawn, although its LSAs stay in the database" bash -c "! docker exec ls-frr vtysh -c 'show bgp link-state link-state' | grep -E '\[V\]\[O\]\[I0x1\].*r10.88.0.4\]'"
	docker unpause ls-r2 >/dev/null
	wait_for 90 "r2 answers again: the node is back" says '\[V\]\[O\]\[I0x1\].*r10.88.0.4\]' frr "show bgp link-state link-state"
}
section redundant "two producers of one domain" && {
	wait_for 60 "r2's session is up" says "^10.88.1.2 .*:[0-9]+ +[1-9][0-9]* " go r2 "show bgp link-state link-state summary"
	goconf r2 "router ospf 1" "distribute link-state instance-id 1 throttle 2" >/dev/null
	own() { docker exec "ls-$1" bgprouter api '/api/bgp/link-state?protocol=ospf' | python3 ls.py own - 1; }
	twice() { local a b; a=$(own r1); b=$(own r2); [ -n "$a" ] && [ "$a" = "$b" ]; }
	wait_for 60 "r1 and r2 make the same objects with the same attributes" twice
	goconf r1 "router ospf 1" "no distribute link-state" >/dev/null
	wait_for 30 "r1 stops: FRR keeps the domain, from r2" bash -c 'docker exec ls-frr vtysh -c "show bgp link-state link-state" | grep -q "\[V\]\[O\]\[I0x1\]"'
	check "the OSPF adjacencies stayed" says "10.88.0.4 .*FULL.* eth0" go r1 "show ip ospf neighbor"
	goconf r2 "router ospf 1" "no distribute link-state" >/dev/null
	wait_for 30 "r2 stops too: the domain is gone at FRR" lacks '\[O\]\[I0x1\]' frr "show bgp link-state link-state"
	goconf r1 "router ospf 1" "distribute link-state instance-id 1 throttle 2" >/dev/null
	wait_for 30 "r1 distributes again" same frr 1
}
section refresh "route refresh and restart" && {
	docker exec ls-gobgp gobgp neighbor 10.88.3.2 softresetin -a ls
	frr "clear bgp link-state link-state 10.88.1.2 soft in" >/dev/null
	sleep 3
	for i in 1 2; do check "after a route refresh FRR has instance $i as before" same frr $i; done
	docker restart ls-r1 >/dev/null
	wait_for 120 "r1 restarted: FRR has its routes again" same frr 1
	wait_for 60 "and GoBGP" bash -c '[ "$(docker exec ls-gobgp gobgp global rib -a ls | grep -c NLRI)" -gt 30 ]'
}
section isis "IS-IS" && {
	goconf r1 "router bgp 65000" "neighbor 10.88.1.3 shutdown" >/dev/null
	wait_for 60 "r1: three routers in the IS-IS level (precondition)" bash -c '[ "$(docker exec ls-r1 bgprouter cli -c "show isis neighbor" | grep -c " UP ")" = 3 ]'
	goconf r1 "router isis" "distribute link-state instance-id 3 throttle 2" >/dev/null
	isisr2() { docker exec ls-r1 bgprouter api /api/bgp/link-state > "$T/r1" && docker exec ls-r2 bgprouter api /api/bgp/link-state > "$T/r2" && python3 ls.py same "$T/r1" "$T/r2" 3; }
	wait_for 60 "r2 has the objects of r1" isisr2
	for o in '\[V\]\[L2\]\[I0x3\]\[N\[c65000\]\[s0000.0000.0003.00\]\]' '\[E\]\[L2\]\[I0x3\].*\[s0000.0000.0003.00\]\]\[R' '\[T\]\[L2\]\[I0x3\].*\[p10.88.100.3/32\]' '\[T\]\[L2\]\[I0x3\].*\[p2001:db8:100::3/128\]'; do
		wait_for 30 "FRR's part of the level: $o" says "$o" go r2 "show bgp link-state link-state"
	done
	i1="[N[c65000][s0000.0000.0002.00]]"; i3="[N[c65000][s0000.0000.0003.00]]"
	attr2() { isisr2 >/dev/null; says "$3" python3 ls.py attr "$T/r2" "$1" "$2"; }
	list2() { isisr2 >/dev/null; says "$1" python3 ls.py list "$T/r2" 3; }
	wait_for 30 "FRR's global block" attr2 "[V][L2][I0x3]$i3" sr_capabilities '^20000-23999 flags I,V$'
	wait_for 30 "FRR's SID, IPv4" attr2 "[T][L2][I0x3]$i3[P[p10.88.100.3/32]]" prefix_sid '^index 3 algorithm 0 flags'
	wait_for 30 "and IPv6" attr2 "[T][L2][I0x3]$i3[P[p2001:db8:100::3/128]]" prefix_sid '^index 103 algorithm 0 flags'
	wait_for 30 "its SIDs for the neighbors on the LAN" list2 '^\[E\]\[L2\]\[I0x3\]\[N\[c65000\]\[s0000.0000.0003.00.*lan_adjacency_sid=label [0-9]+ neighbor 0000.0000.000[24] '
	wait_for 30 "r1's mapping server entry, which claims no route" attr2 "[T][L2][I0x3]$i1[P[p10.88.200.0/32]]" prefix_sid_range '^size 16 flags none: index 200 '
	wait_for 30 "GoBGP reads the nodes and the pseudonode" says "ISIS-L2:3" gob global rib -a ls
	goconf r1 "router isis" "no distribute link-state" "router bgp 65000" "no neighbor 10.88.1.3 shutdown" >/dev/null
	wait_for 90 "no longer distributed, and FRR's session is back" same frr 1
}
section log "logs" && check "r1 and r2: no errors" bash -c '! { docker logs ls-r1; docker logs ls-r2; } 2>&1 | grep -E "level=ERROR|panic|malformed"'
[ -n "${KEEP:-}$_lab_list" ] || docker compose down -v >/dev/null 2>&1
lab_end

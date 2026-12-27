#!/bin/bash
# The scenarios of lab/multicast (see verify.sh). A scenario builds its network of
# namespaces, runs its checks and removes everything. A router's kind is "go" or "frr".
set -u
pass=0 fail=0
ok() { pass=$((pass + 1)); echo "  PASS  $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1"; [ -z "${2:-}" ] || echo "        $2"; }
check() { local n=$1; shift; if "$@" >/dev/null 2>&1; then ok "$n"; else bad "$n"; fi; }
wait_for() {
	local t=$1 n=$2 i; shift 2
	for ((i = 0; i < t; i++)); do "$@" >/dev/null 2>&1 && { ok "$n (${i}s)"; return 0; }; sleep 1; done
	bad "$n"; return 1
}
section() { echo "== $* =="; }

# ---- the network
nodes=() lans=() seen=0
declare -A kind lines extra routes started
node() { # NAME
	ip netns add "$1"; nodes+=("$1")
	ip -n "$1" link set lo up
	ip netns exec "$1" sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv6.conf.all.forwarding=1 net.ipv4.igmp_max_memberships=200
}
host() { node "$1"; ip netns exec "$1" sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0; }
lan() { # NAME: a bridge that floods, so that a sniffer anywhere on it sees everything
	ip link add "br-$1" type bridge mcast_snooping 0; ip link set "br-$1" up; lans+=("br-$1")
}
port() { # NODE IF LAN ADDR...
	local n=$1 i=$2 l=$3 a; shift 3
	ip link add "p-$n-$i" type veth peer name "$i" netns "$n"
	ip link set "p-$n-$i" master "br-$l" up
	for a in "$@"; do ip -n "$n" addr add "$a" dev "$i"; done
	ip -n "$n" link set "$i" up
}
teardown() {
	local n
	for n in "${nodes[@]}"; do
		ip netns pids "$n" | xargs -r kill -9 2>/dev/null
	done
	wait 2>/dev/null
	# the ports first: a namespace that dies takes them along later, not at once
	for n in $(ip -o link show type veth | sed -nE 's/^[0-9]+: (p-[^@]+)@.*/\1/p'); do ip link del "$n"; done
	for n in "${nodes[@]}"; do ip netns del "$n"; done
	for n in "${lans[@]}"; do ip link del "$n"; done
	nodes=() lans=() kind=() lines=() extra=() routes=() started=()
	rm -rf /tmp/rx-* /tmp/mc-sent-* /run/bgp-* /etc/frr/r* /var/run/frr/r*
	sleep 1
}

# ---- routers. lines[NODE.IF] adds interface lines, extra[NODE] global ones, both in the
# router's own syntax; routes[NODE] is "PREFIX NEXTHOP;..."
router() { # NODE KIND IF...
	local n=$1 k=$2 i r; shift 2
	kind[$n]=$k
	mkdir -p "/run/bgp-$n" "/etc/frr/$n" "/var/run/frr/$n"
	if [ "$k" = go ]; then
		{
			echo "router-id ${rid[$n]}"
			echo "api socket /run/bgp-$n/api.sock"
			echo "ip routing"; echo "ip multicast-routing"
			while read -r r; do [ -z "$r" ] || echo "ip route $r"; done <<<"${routes[$n]//;/$'\n'}"
			echo "${extra[$n]:-}"
			for i in "$@"; do printf 'interface %s\n ip pim sparse-mode\n ip pim query-interval 5\n%s\n' "$i" "${lines[$n.$i]:-}"; done
			echo end
		} >"/run/bgp-$n/router.cfg" # a directory of its own: the configuration archive is kept next to it
		ip netns exec "$n" bgprouter -config "/run/bgp-$n/router.cfg" >"/tmp/$n.log" 2>&1 &
	else
		{
			while read -r r; do [ -z "$r" ] || echo "ip route $r"; done <<<"${routes[$n]//;/$'\n'}"
			for i in "$@"; do printf 'interface %s\n ip pim\n ip pim hello 5\n ip igmp\n%s\nexit\n' "$i" "${lines[$n.$i]:-}"; done
			echo "router pim"; echo "${extra[$n]:-}"; echo exit
		} >"/etc/frr/$n/frr.conf"
		touch "/etc/frr/$n/vtysh.conf"; chown -R frr:frr "/etc/frr/$n" "/var/run/frr/$n"
		for r in mgmtd zebra staticd pimd; do
			ip netns exec "$n" "/usr/lib/frr/$r" -d -N "$n" --log "file:/tmp/$n.log" >/dev/null 2>&1
		done
		for ((i = 0; i < 20; i++)); do [ -S "/var/run/frr/$n/pimd.vty" ] && [ -S "/var/run/frr/$n/staticd.vty" ] && break; sleep 0.5; done
		vtysh -N "$n" -b >"/tmp/$n.load" 2>&1
	fi
}
declare -A rid=([r1]=10.255.0.1 [r2]=10.255.0.2 [r3]=10.255.0.3 [r4]=10.255.0.4 [r5]=10.255.0.5)
G() { local n=$1; shift; BGPROUTER_API=/run/bgp-$n/api.sock bgprouter cli -c "$*"; } # show command on a go router
F() { local n=$1; shift; vtysh -N "$n" -c "$*" 2>/dev/null; }
sh_() { local n=$1; shift; if [ "${kind[$n]}" = go ]; then G "$n" "$@"; else F "$n" "$@"; fi; }
has() { local n=$1 re=$2; shift 2; sh_ "$n" "$@" | grep -Eq -- "$re"; } # NODE REGEX COMMAND
nbrs() { [ "$(sh_ "$1" show ip pim neighbor | grep -cE '10\.[0-9]+\.[0-9]+\.[0-9]+')" = "$2" ]; }
stop() { ip netns pids "$1" | xargs -r kill "-$2" 2>/dev/null; }

# ---- streams
send() { ip netns exec "$1" python3 /mc.py send "$3" "$2" "${4:-s}" "${5:-20}" ${6:-} & tx=$!; } # NODE IF GROUP [LABEL [RATE [SOURCE]]]
join() { ip netns exec "$1" python3 /mc.py recv "/tmp/rx-$1-$3${5:-}" "$3" "$2" ${4:-} & rx=$!; } # NODE IF GROUP [SOURCE [TAG]]
leave() { kill "$1" 2>/dev/null; wait "$1" 2>/dev/null; }
got() { wc -l <"/tmp/rx-$1" 2>/dev/null || echo 0; }
more() { local a; a=$(got "$1"); sleep 1; [ "$(got "$1")" -gt $((a + 10)) ]; } # packets arrive now
wire() { ip netns exec "$1" python3 /mc.py wire "$2" "$3" "${4:-4}"; } # NODE IF GROUP [SECONDS]
val() { sed -E "s/.*$2=([0-9]+).*/\1/" <<<"$1"; }
once() { # NAME NODE IF GROUP: the link carries the stream, each packet once
	# lost counts every packet the sender sent meanwhile. Too few packets and lost=0 is
	# therefore a sender that was too slow (sent=, pause=), never a stream that paused.
	# Such a sender (a busy machine) is asked again.
	local o i
	for i in 1 2 3; do
		o=$(wire "$2" "$3" "$4" 5)
		[ "$(val "$o" packets)" -lt 80 ] && [ "$(val "$o" packets)" = "$(val "$o" sent)" ] && [ "$(val "$o" sent)" -gt 0 ] || break
	done
	if [ "$(val "$o" packets)" -ge 80 ] && [ "$(val "$o" dup)" = 0 ] && [ "$(val "$o" lost)" = 0 ]; then ok "$1 ($o)"; else bad "$1" "$o"; fi
}
evidence() { # NODE...: what the routers think, printed after a failure
	local n c
	[ $fail -gt "${seen:=0}" ] || return
	seen=$fail
	for n in "$@"; do
		if [ "${kind[$n]}" = go ]; then set -- "show ip pim bsr-router" "show ip pim rp mapping" "show ip pim assert" "show ip mroute"
		else set -- "show ip pim bsr" "show ip pim rp-info" "show ip pim assert" "show ip pim assert-metric" "show ip pim join" "show ip pim upstream" "show ip mroute"; fi
		for c in "$@"; do echo "    [$n ${kind[$n]}] $c"; sh_ "$n" "$c" 2>&1 | head -40 | sed 's/^/      /'; done
	done
}
never() { local o; o=$(wire "$2" "$3" "$4" 4); if [ "$(val "$o" packets)" = 0 ]; then ok "$1"; else bad "$1" "$o"; fi; }
quiet() { [ "$(val "$(wire "$1" "$2" "$3" 2)" packets)" = 0 ]; }

# A source LAN on r1, a receiver LAN on r3, r2 between them, and a direct link r1-r3 that the
# unicast routes use: r2 is only passed on the way to an RP.
#   hs -- src(10.1.0) -- r1 --- l13 --- r3 -- rcv(10.3.0) -- hr
#                          \-l12- r2 -l23-/
triangle() {
	local l
	for l in src l12 l23 l13 rcv; do lan $l; done
	host hs; host hr; node r1; node r2; node r3
	port hs eth0 src 10.1.0.100/24; ip -n hs route add default via 10.1.0.1
	port hr eth0 rcv 10.3.0.100/24; ip -n hr route add default via 10.3.0.3
	port r1 src src 10.1.0.1/24; port r1 l12 l12 10.12.0.1/24; port r1 l13 l13 10.13.0.1/24
	port r2 l12 l12 10.12.0.2/24; port r2 l23 l23 10.23.0.2/24
	port r3 l23 l23 10.23.0.3/24; port r3 l13 l13 10.13.0.3/24; port r3 rcv rcv 10.3.0.3/24
	for l in 1 2 3; do ip -n r$l addr add 10.255.0.$l/32 dev lo; done
	routes[r1]="10.3.0.0/24 10.13.0.3;10.23.0.0/24 10.12.0.2;10.255.0.2/32 10.12.0.2;10.255.0.3/32 10.13.0.3"
	routes[r2]="10.1.0.0/24 10.12.0.1;10.3.0.0/24 10.23.0.3;10.13.0.0/24 10.12.0.1;10.255.0.1/32 10.12.0.1;10.255.0.3/32 10.23.0.3"
	routes[r3]="10.1.0.0/24 10.13.0.1;10.12.0.0/24 10.23.0.2;10.255.0.1/32 10.13.0.1;10.255.0.2/32 10.23.0.2"
}
tri_start() { # KIND KIND KIND
	router r1 "$1" src l12 l13 lo; router r2 "$2" l12 l23 lo; router r3 "$3" l23 l13 rcv lo
	local n; for n in r1 r2 r3; do wait_for 40 "$n (${kind[$n]}) has two neighbors" nbrs $n 2; done
}
static_rp() { # KIND... : r2 is the RP
	local i=1 k
	for k in "$@"; do
		if [ "$k" = go ]; then extra[r$i]="ip pim rp-address 10.255.0.2"; else extra[r$i]=" rp 10.255.0.2"; fi
		i=$((i + 1))
	done
}

s_rp() {
	local combo g
	for combo in "go frr go" "frr go frr" "go go frr" "frr frr go"; do
		set -- $combo
		section "static RP: first hop $1, RP $2, last hop $3"
		triangle; static_rp "$@"; tri_start "$@"
		g=239.1.1.1
		[ "$combo" = "frr go frr" ] && ip netns exec hr sysctl -qw net.ipv4.conf.all.force_igmp_version=2
		join hr eth0 $g; local r=$rx
		wait_for 30 "the shared tree reaches the RP" has r2 "\*.*$g" show ip mroute
		send hs eth0 $g; local s=$tx
		wait_for 30 "the stream arrives" more hr-$g
		wait_for 30 "it left the path over the RP" quiet r2 l23 $g
		once "each packet once on the receiver's LAN" hr eth0 $g
		check "$3: (S,G) on the shortest path" has r3 "10.1.0.100.*$g" show ip mroute
		leave $r
		wait_for 30 "the last receiver left: the stream stops on the link" quiet r3 l13 $g
		join hr eth0 $g; r=$rx
		wait_for 20 "a late receiver gets the running stream" more hr-$g
		leave $r; leave $s
		g=232.1.1.1
		ip netns exec hr sysctl -qw net.ipv4.conf.all.force_igmp_version=0
		send hs eth0 $g; s=$tx
		join hr eth0 $g 10.1.0.100; r=$rx
		wait_for 30 "SSM: the stream arrives" more hr-$g
		once "SSM: each packet once" hr eth0 $g
		leave $r; leave $s
		# the receiver is there before the source, and the first packets come through the RP
		g=239.1.1.9
		join hr eth0 $g; r=$rx; sleep 3
		send hs eth0 $g; s=$tx; sleep 8; leave $s
		local o; o=$(python3 /mc.py report /tmp/rx-hr-$g)
		if [ "$(val "$o" packets)" -ge 120 ] && [ "$(val "$o" dup)" -le 5 ] && [ "$(val "$o" lost)" -le 20 ]; then
			ok "register and switchover lose and repeat little ($o)"
		else bad "register and switchover lose and repeat little" "$o"; fi
		leave $r
		teardown
	done
}

bsr_lines() { # NODE KIND BSR-PRIORITY(- for none) RP-PRIORITY(0 for none) [HASH-LENGTH, go only]
	if [ "$2" = go ]; then
		[ "$3" = - ] || extra[$1]+="ip pim bsr-candidate lo ${5:-30} $3"$'\n'
		[ "$4" = 0 ] || extra[$1]+="ip pim rp-candidate lo group-list 239.0.0.0/8 priority $4"$'\n'
	else
		[ "$3" = - ] || extra[$1]+=" bsr candidate-bsr priority $3 source address ${rid[$1]}"$'\n'
		[ "$4" = 0 ] || extra[$1]+=" bsr candidate-rp priority $4 source address ${rid[$1]}"$'\n'" bsr candidate-rp group 239.0.0.0/8"$'\n'
	fi
}
is_bsr() { has "$1" "BSR address.*$2|$2" show ip pim $([ "${kind[$1]}" = go ] && echo bsr-router || echo bsr); } # NODE ADDRESS
# FRR's rp-info has the RP it chose, its bsrp-info every candidate the BSR sent
rp_offered() { has "$1" "$2" show ip pim $([ "${kind[$1]}" = go ] && echo "rp mapping" || echo bsrp-info); }
rp_known() { has "$1" "$2" show ip pim $([ "${kind[$1]}" = go ] && echo "rp mapping" || echo rp-info); }
s_bsr() {
	local combo n
	for combo in "go frr go" "frr go frr"; do
		set -- $combo
		section "bootstrap router: r1 $1 (priority 100), r2 $2 (priority 200), candidate RPs r2 and r3 ($3)"
		triangle
		bsr_lines r1 "$1" 100 0; bsr_lines r2 "$2" 200 10; bsr_lines r3 "$3" - 20
		tri_start "$@"
		for n in r1 r2 r3; do wait_for 200 "$n (${kind[$n]}): the BSR is r2" is_bsr $n 10.255.0.2; done
		for n in r1 r2 r3; do wait_for 130 "$n (${kind[$n]}): knows r2 or r3 as RP" rp_known $n "10\.255\.0\.[23]"; done
		# FRR seems to hash the range, not the group: with equal priorities it would pick
		# another RP than RFC 7761 says for some of the groups: see s_hash
		local pids=() gs=() i
		for i in 0 4 8 12 16 20 24 28; do
			gs+=(239.5.5.$i); join hr eth0 239.5.5.$i; pids+=($rx); send hs eth0 239.5.5.$i s 15; pids+=($tx)
		done
		for i in "${gs[@]}"; do wait_for 60 "$i arrives" more hr-$i; done
		local goes=r1; [ "$1" = go ] || goes=r2
		echo "        $(for i in "${gs[@]}"; do G $goes show ip pim rp-hash $i | sed -nE 's/^RP ([^ ]+).*group (.*)/\2->\1/p'; done | tr '\n' ' ')"
		stop r2 9
		for n in r1 r3; do wait_for 220 "r2 died: $n (${kind[$n]}) has r1 as the BSR" is_bsr $n 10.255.0.1; done
		for n in r1 r3; do wait_for 220 "$n: r2 is gone as RP, r3 is there" bash -c "$(declare -f G F sh_ has rp_known); $(declare -p kind); rp_known $n 10.255.0.3 && ! rp_known $n 10.255.0.2"; done
		for i in "${gs[@]}"; do wait_for 60 "$i arrives with the new RP-set" more hr-$i; done
		for i in "${pids[@]}"; do leave $i; done
		join hr eth0 239.5.6.7; n=$rx; send hs eth0 239.5.6.7
		wait_for 30 "a new group works after the failover" more hr-239.5.6.7
		evidence r1 r3
		leave $n; leave $tx
		teardown
	done
}

# Two candidate RPs of equal priority share the groups by hash. If the routers chose
# differently, some groups would not arrive.
s_hash() {
	local combo hash g pids used
	for combo in "go go go 30" "go frr go 0"; do
		set -- $combo; hash=$4
		section "RP hash: BSR r1 $1 with hash length $hash, RPs of equal priority r2 $2 and r3 $3"
		triangle
		bsr_lines r1 "$1" 100 0 $hash; bsr_lines r2 "$2" - 10; bsr_lines r3 "$3" - 10
		tri_start "$1" "$2" "$3"
		for g in 2 3; do for n in r1 r2 r3; do wait_for 100 "$n (${kind[$n]}) knows r$g as RP" rp_offered $n "10\.255\.0\.$g"; done; done
		pids=()
		for g in 0 4 8 12 16 20 24 28; do join hr eth0 239.5.5.$g; pids+=($rx); send hs eth0 239.5.5.$g s 15; pids+=($tx); done
		for g in 0 4 8 12 16 20 24 28; do wait_for 60 "239.5.5.$g arrives" more hr-239.5.5.$g; done
		used=$(for g in 0 4 8 12 16 20 24 28; do G r1 show ip pim rp-hash 239.5.5.$g | sed -nE 's/^RP ([^ ]+).*/\1/p'; done | sort | uniq -c | tr '\n' ' ')
		echo "        groups per RP: $used"
		if [ $hash = 30 ]; then check "both RPs are used" test "$(wc -w <<<"$used")" = 4; else check "one RP is used" test "$(wc -w <<<"$used")" = 2; fi
		evidence r1 r2 r3
		for g in "${pids[@]}"; do leave $g; done
		teardown
	done
}

s_autorp() {
	section "Auto-RP: RP r1 (frr), mapping agent r2 (go), listeners r3 (go)"
	triangle
	extra[r1]=" autorp discovery"$'\n'" autorp announce 10.255.0.1 239.0.0.0/8"$'\n'" autorp announce scope 16 interval 10"
	extra[r2]="ip pim send-rp-discovery lo scope 16 interval 10"
	extra[r3]="ip pim autorp listener"
	tri_start frr go go
	wait_for 90 "r2 heard FRR's announcement" rp_known r2 10.255.0.1
	wait_for 90 "r3 has the mapping" rp_known r3 10.255.0.1
	wait_for 90 "FRR took over the mapping agent's message" rp_known r1 10.255.0.1
	stream_ok 239.1.1.1
	teardown
	section "Auto-RP: RP and mapping agent r2 (go), listener r3 (frr) and r1 (go)"
	triangle
	extra[r1]="ip pim autorp listener"
	extra[r2]="ip pim send-rp-announce lo scope 16 group-list 239.0.0.0/8 interval 10"$'\n'"ip pim send-rp-discovery lo scope 16 interval 10"
	extra[r3]=" autorp discovery"
	tri_start go go frr
	wait_for 90 "FRR learned the RP" rp_known r3 10.255.0.2
	wait_for 60 "r1 learned the RP" rp_known r1 10.255.0.2
	stream_ok 239.1.1.1
	teardown
}
stream_ok() { # GROUP
	join hr eth0 "$1"; local r=$rx; send hs eth0 "$1"; local s=$tx
	wait_for 40 "a stream runs with that RP" more "hr-$1"
	leave $r; leave $s
}

s_anycast() {
	section "anycast RP: r2 and r3 (go) share 10.9.9.9; the source's router r1 and the receiver's r4 are frr"
	local n
	chain4
	for n in r1 r4; do extra[$n]=" rp 10.9.9.9"; done
	for n in r2 r3; do extra[$n]="ip pim rp-address 10.9.9.9"$'\n'"ip pim anycast-rp 10.9.9.9 10.255.0.2"$'\n'"ip pim anycast-rp 10.9.9.9 10.255.0.3"; done
	chain4_start go go
	join hr eth0 239.1.1.1; local r=$rx
	wait_for 30 "the join stays at r3" has r3 "\*, 239.1.1.1" show ip mroute
	send hs eth0 239.1.1.1; local s=$tx
	wait_for 30 "the source registered with r2, the receiver at r3 gets the stream" more hr-239.1.1.1
	once "each packet once" hr eth0 239.1.1.1
	leave $r; leave $s
	teardown
}

# hs - r1 (frr) - r2 - r3 - r4 (frr) - hr: r2 is the nearest RP of the source, r3 the receiver's.
chain4() {
	local l n
	for l in src l12 l23 l34 rcv; do lan $l; done
	host hs; host hr; for n in r1 r2 r3 r4; do node $n; done
	port hs eth0 src 10.1.0.100/24; port hr eth0 rcv 10.3.0.100/24
	port r1 src src 10.1.0.1/24; port r1 l12 l12 10.12.0.1/24
	port r2 l12 l12 10.12.0.2/24; port r2 l23 l23 10.23.0.2/24
	port r3 l23 l23 10.23.0.3/24; port r3 l34 l34 10.34.0.3/24
	port r4 l34 l34 10.34.0.4/24; port r4 rcv rcv 10.3.0.4/24
	for n in 2 3; do ip -n r$n addr add 10.255.0.$n/32 dev lo; ip -n r$n addr add 10.9.9.9/32 dev lo; done
	routes[r1]="0.0.0.0/0 10.12.0.2"; routes[r4]="0.0.0.0/0 10.34.0.3"
	routes[r2]="10.1.0.0/24 10.12.0.1;10.3.0.0/24 10.23.0.3;10.34.0.0/24 10.23.0.3;10.255.0.3/32 10.23.0.3"
	routes[r3]="10.1.0.0/24 10.23.0.2;10.12.0.0/24 10.23.0.2;10.3.0.0/24 10.34.0.4;10.255.0.2/32 10.23.0.2"
}
chain4_start() { # KIND KIND: of r2 and r3
	router r1 frr src l12; router r2 "$1" l12 l23 lo; router r3 "$2" l23 l34 lo; router r4 frr l34 rcv
	wait_for 40 "neighbors" nbrs r2 2; wait_for 40 "neighbors" nbrs r3 2
}

# Two domains, each with its own RP, that learn each other's sources over MSDP; then the same
# RP address on both.
s_msdp() {
	local combo n me peer r s
	for combo in "go go" "go frr" "frr go" "any go go"; do
		chain4
		if [ "${combo%% *}" = any ]; then
			section "MSDP between the members of an anycast RP: r2 and r3 (go) share 10.9.9.9"
			extra[r1]=" rp 10.9.9.9"; extra[r4]=" rp 10.9.9.9"
			for n in 2 3; do extra[r$n]="ip pim rp-address 10.9.9.9
ip msdp peer 10.255.0.$((5 - n)) connect-source lo
ip msdp mesh-group M 10.255.0.$((5 - n))
ip msdp originator-id lo"; done
			set -- go go
		else
			set -- $combo
			section "MSDP between two domains: RP r2 $1 (source), RP r3 $2 (receiver)"
			extra[r1]=" rp 10.255.0.2"; extra[r4]=" rp 10.255.0.3"
			for n in 2 3; do
				me=10.255.0.$n peer=10.255.0.$((5 - n))
				if [ "$1" = go ]; then extra[r$n]="ip pim rp-address $me
ip msdp peer $peer connect-source lo"
				else extra[r$n]=" rp $me
 msdp peer $peer source $me"; fi
				shift
			done
			set -- $combo
		fi
		chain4_start "$1" "$2"
		wait_for 60 "the session is up" msdp_up "$1" "$2"
		join hr eth0 239.1.1.1; r=$rx
		send hs eth0 239.1.1.1; s=$tx
		if [ "$2" = go ]; then wait_for 70 "r3 learned the source" has r3 "10.1.0.100, 239.1.1.1.*RP 10.255.0.2" show ip msdp sa-cache
		else wait_for 70 "r3 learned the source" has r3 "10.1.0.100 *239.1.1.1 *10.255.0.2" show ip msdp sa; fi
		wait_for 40 "the receiver gets the stream" more hr-239.1.1.1
		once "each packet once" hr eth0 239.1.1.1
		leave $s
		# protocol timers in a row: (S,G) state at r1 (210 s), register state at the RP (185 s), SA cache (150 s)
		if [ "$combo" = "go go" ]; then wait_for $((210 + 185 + 150 + 15)) "the source stops: r3 forgets it" bash -c "$(declare -f sh_ has G F); $(declare -p kind); ! has r3 '10.1.0.100, 239.1.1.1' show ip msdp sa-cache"; fi
		evidence r2 r3
		leave $r
		teardown
	done
}
msdp_up() { # KIND KIND of r2 and r3
	if [ "$1" = go ]; then has r2 "10.255.0.3 .* Up " show ip msdp summary; else has r2 "10.255.0.3 .* established " show ip msdp peer; fi || return
	if [ "$2" = go ]; then has r3 "10.255.0.2 .* Up " show ip msdp summary; else has r3 "10.255.0.2 .* established " show ip msdp peer; fi
}

# Two routers from the source LAN to a LAN with two more routers, whose routes to the source
# differ: both upstream routers are asked for the stream.
s_assert() {
	local combo n g far
	local combos=("go frr go go far" "frr go go frr far" "go go frr frr far" "go go go frr near")
	[ -z "${ASSERT:-}" ] || combos=("$ASSERT") # one of your own
	for combo in "${combos[@]}"; do
		set -- $combo; far=; [ "$5" = near ] || far=1
		# near: the source is on the upstream routers' own LAN; far: behind another router. FRR
		# 10.2.1 does not set the SPT bit for a directly connected SSM source, so it neither
		# sends Asserts for it nor stops forwarding when it loses one: "far" with FRR upstream.
		# An FRR router that loses an Assert goes on forwarding until it is pruned, and FRR
		# downstream does not prune it: ASSERT="frr frr frr frr far" shows two copies without
		# any bgprouter, so FRR as r2 (which loses) has our routers downstream here
		section "assert on a shared LAN: upstream r1 $1 and r2 $2, downstream r3 $3 (through r1) and r4 $4 (through r2), source $5"
		lan src; lan mid; lan rcv3; lan rcv4
		host hs; host h3; host h4; host spy; for n in r1 r2 r3 r4; do node $n; done
		if [ $far ]; then
			lan top; node r5
			port hs eth0 top 10.9.0.100/24; port r5 top top 10.9.0.5/24; port r5 src src 10.1.0.5/24
			routes[r5]="10.255.0.1/32 10.1.0.1"; extra[r5]="ip pim rp-address 10.255.0.1"
		else port hs eth0 src 10.1.0.100/24; fi
		local S=10.1.0.100 net=10.1.0.0/24 up=""
		[ -z "$far" ] || S=10.9.0.100 net=10.9.0.0/24 up="$net 10.1.0.5"
		port h3 eth0 rcv3 10.3.0.100/24; port h4 eth0 rcv4 10.4.0.100/24; port spy eth0 mid
		port r1 src src 10.1.0.1/24; port r1 mid mid 10.2.0.1/24
		port r2 src src 10.1.0.2/24; port r2 mid mid 10.2.0.2/24
		port r3 mid mid 10.2.0.3/24; port r3 rcv rcv3 10.3.0.3/24
		port r4 mid mid 10.2.0.4/24; port r4 rcv rcv4 10.4.0.4/24
		ip -n r1 addr add 10.255.0.1/32 dev lo
		routes[r1]="$up"; routes[r2]="10.255.0.1/32 10.1.0.1;$up"
		routes[r3]="$net 10.2.0.1;10.255.0.1/32 10.2.0.1"; routes[r4]="$net 10.2.0.2;10.255.0.1/32 10.2.0.1"
		n=1; for k in $1 $2 $3 $4; do if [ "$k" = go ]; then extra[r$n]="ip pim rp-address 10.255.0.1"; else extra[r$n]=" rp 10.255.0.1"; fi; n=$((n + 1)); done
		[ -z "$far" ] || router r5 go top src
		router r1 "$1" src mid lo; router r2 "$2" src mid; router r3 "$3" mid rcv; router r4 "$4" mid rcv
		wait_for 40 "r3 has three neighbors" nbrs r3 3; wait_for 40 "r4 has three neighbors" nbrs r4 3
		for g in 232.1.1.1 239.1.1.1; do
			src=; [ $g = 239.1.1.1 ] || src=$S
			join h3 eth0 $g $src; local a=$rx; join h4 eth0 $g $src; local b=$rx
			ip netns exec spy python3 /mc.py asserts eth0 15 >/tmp/asserts & local w=$!
			sleep 3; send hs eth0 $g; local s=$tx
			wait_for 30 "$g: both receivers get the stream" bash -c "$(declare -f got more); more h3-$g && more h4-$g"
			sleep 5
			once "$g: the shared LAN carries one copy" spy eth0 $g
			once "$g: r3's receiver" h3 eth0 $g
			once "$g: r4's receiver" h4 eth0 $g
			wait $w; [ $fail -gt "${seen:-0}" ] && sed 's/^/      /' /tmp/asserts
			evidence r1 r2 r3 r4
			[ $g = 232.1.1.1 ] && for n in r1 r2; do [ "${kind[$n]}" = go ] && echo "        $n: $(G $n show ip pim assert | grep $g)"; done
			if [ $g = 232.1.1.1 ]; then leave $a; leave $b; leave $s; fi
		done
		# the winner (r2: equal routes, higher address) goes away
		stop r2 15; sleep 1; ip -n r2 link set mid down
		wait_for 60 "the winner died: r3's receiver still gets the stream" more h3-239.1.1.1
		sleep 5
		once "one copy on the shared LAN, from the other router" spy eth0 239.1.1.1
		leave $a; leave $b; leave $s
		teardown
	done
}

# One go router with the default table and vrf red. Both have the same addresses, groups and
# neighbors; the labels in the packets tell the streams apart.
s_vrf() {
	section "vrf red and the default table with the same addresses: r1 (go) between hosts and frr"
	local t n
	node r1
	for t in d r; do
		lan src$t; lan mid$t; lan rcv$t
		host hs$t; host hr$t
		port hs$t eth0 src$t 10.1.0.100/24; port hr$t eth0 rcv$t 10.3.0.100/24
	done
	node r2; node r3
	port r1 srcd srcd 10.1.0.1/24; port r1 midd midd 10.12.0.1/24
	port r1 srcr srcr; port r1 midr midr # their VRF and addresses come from the configuration
	n=r2; for t in d r; do
		port $n mid mid$t 10.12.0.2/24; port $n rcv rcv$t 10.3.0.2/24
		ip -n $n addr add 10.255.0.2/32 dev lo
		routes[$n]="10.1.0.0/24 10.12.0.1"; extra[$n]=" rp 10.255.0.2 239.1.0.0/16"$'\n'" rp 10.12.0.1 239.2.0.0/16"
		n=r3
	done
	rid[r3]=10.255.0.3
	routes[r1]="10.3.0.0/24 10.12.0.2;10.255.0.2/32 10.12.0.2;vrf red 10.3.0.0/24 10.12.0.2;vrf red 10.255.0.2/32 10.12.0.2"
	extra[r1]="vrf definition red
exit
ip multicast-routing vrf red
ip pim rp-address 10.255.0.2 239.1.0.0/16
ip pim rp-address 10.12.0.1 239.2.0.0/16
ip pim vrf red rp-address 10.255.0.2 239.1.0.0/16
ip pim vrf red rp-address 10.12.0.1 239.2.0.0/16"
	lines[r1.srcr]=" vrf forwarding red"$'\n'" ip address 10.1.0.1 255.255.255.0"
	lines[r1.midr]=" vrf forwarding red"$'\n'" ip address 10.12.0.1 255.255.255.0"
	router r1 go srcd midd srcr midr; router r2 frr mid rcv lo; router r3 frr mid rcv lo
	wait_for 40 "the default instance has its neighbor" sh -c 'BGPROUTER_API=/run/bgp-r1/api.sock bgprouter cli -c "show ip pim neighbor" | grep -q "10.12.0.2.*midd"'
	wait_for 40 "vrf red has its neighbor" sh -c 'BGPROUTER_API=/run/bgp-r1/api.sock bgprouter cli -c "show ip pim vrf red neighbor" | grep -q "10.12.0.2.*midr"'
	local g pids=()
	for g in 239.1.1.1 239.2.1.1; do
		for t in d r; do join hr$t eth0 $g; pids+=($rx); done; sleep 2
		send hsd eth0 $g default; pids+=($tx); send hsr eth0 $g red; pids+=($tx)
		for t in d r; do
			local want=default; [ $t = r ] && want=red
			wait_for 30 "$g: the stream arrives in table $want" more hr$t-$g
			once "$g: each packet once in $want" hr$t eth0 $g
			local o; o=$(python3 /mc.py report /tmp/rx-hr$t-$g)
			if grep -q "from=10.1.0.100:$want$" <<<"$o"; then ok "$g: only the stream of $want ($o)"; else bad "$g: only the stream of $want" "$o"; fi
		done
	done
	# and the other way: frr registers with the RP in the VRF (r1), which decapsulates there
	g=239.2.2.2
	join hsr eth0 $g; pids+=($rx); join hsd eth0 $g; pids+=($rx); sleep 2
	send hrr eth0 $g back; pids+=($tx)
	wait_for 30 "a source behind frr registers with the RP in vrf red" more hsr-$g
	check "and nothing of it is in the default table" test "$(got hsd-$g)" = 0
	check "the kernel has the VRF's own multicast table" sh -c 'ip -n r1 mroute show table all | grep -q "(10.1.0.100,239.1.1.1)"'
	for g in "${pids[@]}"; do leave $g; done
	teardown
}

# Groups without hosts, groups hosts may not have, sources that may not register, and a static
# multicast route, on r2 (the RP) and r3; the first hop is FRR.
s_groups() {
	section "static and joined groups, limits, accept-register, ip mroute: r1 frr, r2 (RP) and r3 go"
	# access lists load a firewall ruleset; this image has no nft, and nothing here is filtered
	command -v nft >/dev/null || { cat >/usr/bin/nft <<-'EOF'; chmod +x /usr/bin/nft; }
		#!/bin/sh
		case " $* " in
		*" list "*) echo "Error: No such file or directory" >&2; exit 1 ;;
		*" -f "*) cat >/dev/null ;;
		esac
	EOF
	triangle
	ip -n hs addr add 10.1.0.66/24 dev eth0
	extra[r1]=" rp 10.255.0.2"
	extra[r2]="ip pim rp-address 10.255.0.2
ip access-list extended REG
 deny ip host 10.1.0.66 any
 permit ip any any
ip pim accept-register list REG"
	extra[r3]="ip pim rp-address 10.255.0.2
ip access-list standard GRP
 deny 239.66.0.0 0.0.255.255
 permit 239.0.0.0 0.255.255.255
 permit 232.0.0.0 0.255.255.255
ip mroute 10.1.0.0 255.255.255.0 10.23.0.2"
	lines[r3.rcv]=" ip igmp static-group 239.3.3.3
 ip igmp static-group 232.3.3.3 source 10.1.0.100
 ip igmp join-group 239.4.4.4
 ip igmp access-group GRP
 ip igmp limit 3"
	tri_start frr go go
	local g pids=()
	for g in 239.3.3.3 232.3.3.3 239.4.4.4 239.66.1.1; do send hs eth0 $g s 20 10.1.0.100; pids+=($tx); done
	for g in 239.3.3.3 232.3.3.3 239.4.4.4; do
		wait_for 30 "$g is on the link without a host asking" bash -c "$(declare -f wire val); [ \$(val \"\$(wire hr eth0 $g 1)\" packets) -ge 10 ]"
		once "$g: each packet once" hr eth0 $g
	done
	check "the router itself is a member of the joined group" sh -c 'ip -n r3 maddr show dev rcv | grep -q 239.4.4.4'
	check "and not of the static one" sh -c '! ip -n r3 maddr show dev rcv | grep -q 239.3.3.3'
	check "show ip rpf names the static route" has r3 "static mroute" show ip rpf 10.1.0.100
	once "the static multicast route leads the stream over r2" r3 l23 232.3.3.3
	never "and not over the direct link" r3 l13 232.3.3.3
	join hr eth0 239.66.1.1; pids+=($rx); sleep 5
	never "a group the access list denies" hr eth0 239.66.1.1
	for g in 1 2 3; do join hr eth0 239.7.7.$g; pids+=($rx); done
	wait_for 10 "three groups are within the limit" has r3 "rcv .* 3/3 " show ip igmp interface
	join hr eth0 239.7.7.4; pids+=($rx); sleep 2
	check "the fourth is refused" bash -c "! BGPROUTER_API=/run/bgp-r3/api.sock bgprouter cli -c 'show ip igmp groups' | grep -q 239.7.7.4"
	send hs eth0 239.7.7.1 good 20 10.1.0.100; pids+=($tx)
	send hs eth0 239.7.7.1 bad 20 10.1.0.66; pids+=($tx)
	wait_for 30 "a source that may register arrives" more hr-239.7.7.1
	sleep 5
	g=$(python3 /mc.py report /tmp/rx-hr-239.7.7.1)
	if grep -q "from=10.1.0.100:good$" <<<"$g"; then ok "the refused one does not ($g)"; else bad "the refused one does not" "$g"; fi
	evidence r1 r2 r3
	for g in "${pids[@]}"; do leave $g; done
	teardown
}

# A provider's router (r1, frr) that knows only hosts on its link, and r2 (go) as IGMP proxy.
s_proxy() {
	section "IGMP proxy: r2 (go) is a host toward r1 (frr), without PIM and RP"
	local l r s
	for l in src wan rcv; do lan $l; done
	host hs; host hr; node r1; node r2
	port hs eth0 src 10.1.0.100/24; port hr eth0 rcv 10.3.0.100/24
	port r1 src src 10.1.0.1/24; port r1 wan wan 10.2.0.1/24
	port r2 wan wan 10.2.0.2/24; port r2 rcv rcv 10.3.0.2/24
	ip -n r1 addr add 10.255.0.1/32 dev lo
	extra[r1]=" rp 10.255.0.1"; routes[r1]=""; routes[r2]="0.0.0.0/0 10.2.0.1"
	lines[r2.wan]=" ip igmp proxy-service"
	lines[r2.rcv]=" ip igmp mroute-proxy wan"
	router r1 frr src wan lo; router r2 go wan rcv
	wait_for 30 "r2 runs on both links" has r2 "rcv " show ip igmp interface
	send hs eth0 239.5.5.5; s=$tx
	join hr eth0 239.5.5.5; r=$rx
	wait_for 30 "the stream reaches the host" more hr-239.5.5.5
	once "each packet once" hr eth0 239.5.5.5
	check "r1 has the membership of r2" has r1 "wan .*239.5.5.5" show ip igmp groups
	check "r2 is no PIM neighbor" bash -c "! vtysh -N r1 -c 'show ip pim neighbor' | grep -q 10.2.0.2"
	check "show ip igmp interface names the group" has r2 "wan is the proxy.*239.5.5.5" show ip igmp interface
	leave $r
	wait_for 30 "the host left: nothing on the provider's link" quiet r2 wan 239.5.5.5
	evidence r1 r2
	leave $s
	teardown
}

# shellcheck source=/dev/null
. /v6.sh
# shellcheck source=/dev/null
. /bidir.sh
[ $# -gt 0 ] || set -- rp bsr hash autorp anycast msdp assert vrf groups proxy rp6 bsr6 embedded6 vrf6 bidir bidir6
for x in "$@"; do "s_$x"; done
echo "passed: $pass  failed: $fail"
[ $fail = 0 ]

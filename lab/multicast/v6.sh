# The IPv6 scenarios of lab/multicast: PIM for IPv6 and MLD against FRR's pim6d. Sourced by
# inside.sh, whose network, streams and checks it uses.

R6() { echo "2001:db8:255::${1#r}"; } # a router's loopback
nbrs6() { [ "$(sh_ "$1" show ipv6 pim neighbor | grep -c 'fe80::')" = "$2" ]; }
router6() { # NODE KIND IF...
	local n=$1 k=$2 i r; shift 2
	kind[$n]=$k
	mkdir -p "/run/bgp-$n" "/etc/frr/$n" "/var/run/frr/$n"
	if [ "$k" = go ]; then
		{
			echo "router-id ${rid[$n]}"
			echo "api socket /run/bgp-$n/api.sock"
			echo "ip routing"; echo "ipv6 multicast-routing"
			while read -r r; do [ -z "$r" ] || echo "ipv6 route $r"; done <<<"${routes[$n]//;/$'\n'}"
			echo "${extra[$n]:-}"
			for i in "$@"; do printf 'interface %s\n ipv6 pim\n ipv6 pim hello-interval 5\n%s\n' "$i" "${lines[$n.$i]:-}"; done
			echo end
		} >"/run/bgp-$n/router.cfg"
		ip netns exec "$n" bgprouter -config "/run/bgp-$n/router.cfg" >"/tmp/$n.log" 2>&1 &
	else
		{
			while read -r r; do [ -z "$r" ] || echo "ipv6 route $r"; done <<<"${routes[$n]//;/$'\n'}"
			# an RP address counts only on a PIM interface
			for i in "$@" lo; do printf 'interface %s\n ipv6 pim\n ipv6 pim hello 5\n ipv6 mld\n%s\nexit\n' "$i" "${lines[$n.$i]:-}"; done
			echo "router pim6"; echo "${extra[$n]:-}"; echo exit
		} >"/etc/frr/$n/frr.conf"
		touch "/etc/frr/$n/vtysh.conf"; chown -R frr:frr "/etc/frr/$n" "/var/run/frr/$n"
		for r in mgmtd zebra staticd pim6d; do
			ip netns exec "$n" "/usr/lib/frr/$r" -d -N "$n" --log "file:/tmp/$n.log" >/dev/null 2>&1
		done
		for ((i = 0; i < 20; i++)); do [ -S "/var/run/frr/$n/pim6d.vty" ] && [ -S "/var/run/frr/$n/staticd.vty" ] && break; sleep 0.5; done
		vtysh -N "$n" -b >"/tmp/$n.load" 2>&1
	fi
}
evidence6() { # NODE...
	local n c
	[ $fail -gt "${seen:=0}" ] || return
	seen=$fail
	for n in "$@"; do
		if [ "${kind[$n]}" = go ]; then set -- "show ipv6 pim neighbor" "show ipv6 pim bsr election" "show ipv6 pim group-map" "show ipv6 mld groups" "show ipv6 mroute"
		else set -- "show ipv6 pim neighbor" "show ipv6 pim bsr" "show ipv6 pim rp-info" "show ipv6 pim join" "show ipv6 pim upstream" "show ipv6 mld joins" "show ipv6 mroute"; fi
		for c in "$@"; do echo "    [$n ${kind[$n]}] $c"; sh_ "$n" "$c" 2>&1 | head -40 | sed 's/^/      /'; done
		tail -5 "/tmp/$n.log" | sed 's/^/      /'
	done
}

# The triangle of inside.sh with IPv6 addresses 2001:db8:LINK::ROUTER.
triangle6() {
	local l
	for l in src l12 l23 l13 rcv; do lan $l; done
	host hs; host hr; node r1; node r2; node r3
	port hs eth0 src; port hr eth0 rcv
	a6 hs eth0 2001:db8:1::100/64; ip -n hs route add default via 2001:db8:1::1
	a6 hr eth0 2001:db8:3::100/64; ip -n hr route add default via 2001:db8:3::3
	port r1 src src; port r1 l12 l12; port r1 l13 l13; port r2 l12 l12; port r2 l23 l23
	port r3 l23 l23; port r3 l13 l13; port r3 rcv rcv
	a6 r1 src 2001:db8:1::1/64; a6 r1 l12 2001:db8:12::1/64; a6 r1 l13 2001:db8:13::1/64
	a6 r2 l12 2001:db8:12::2/64; a6 r2 l23 2001:db8:23::2/64
	a6 r3 l23 2001:db8:23::3/64; a6 r3 l13 2001:db8:13::3/64; a6 r3 rcv 2001:db8:3::3/64
	for l in r1 r2 r3; do a6 $l lo "$(R6 $l)/128"; done
	routes[r1]="2001:db8:3::/64 2001:db8:13::3;2001:db8:23::/64 2001:db8:12::2;$(R6 r2)/128 2001:db8:12::2;$(R6 r3)/128 2001:db8:13::3"
	routes[r2]="2001:db8:1::/64 2001:db8:12::1;2001:db8:3::/64 2001:db8:23::3;2001:db8:13::/64 2001:db8:12::1;$(R6 r1)/128 2001:db8:12::1;$(R6 r3)/128 2001:db8:23::3"
	routes[r3]="2001:db8:1::/64 2001:db8:13::1;2001:db8:12::/64 2001:db8:23::2;$(R6 r1)/128 2001:db8:13::1;$(R6 r2)/128 2001:db8:23::2"
}
a6() { ip -n "$1" addr add "$3" dev "$2" nodad; } # NODE IF ADDRESS
tri6_start() { # KIND KIND KIND
	router6 r1 "$1" src l12 l13; router6 r2 "$2" l12 l23; router6 r3 "$3" l23 l13 rcv
	local n; for n in r1 r2 r3; do wait_for 40 "$n (${kind[$n]}) has two neighbors" nbrs6 $n 2; done
}

s_rp6() {
	local combo g i k
	for combo in "go frr go" "frr go frr" "go go frr" "frr frr go"; do
		set -- $combo
		section "IPv6, static RP: first hop $1, RP $2, last hop $3"
		triangle6
		i=1; for k in "$@"; do
			if [ "$k" = go ]; then extra[r$i]="ipv6 pim rp-address $(R6 r2)"; else extra[r$i]=" rp $(R6 r2)"; fi
			i=$((i + 1))
		done
		tri6_start "$@"
		g=ff1e::1
		# an MLDv1 host, where our router is the querier. Not behind FRR 10.2.1: it ignores the
		# MLDv1 Done of a host that has sent an MLDv2 report before, and keeps the group
		[ "$combo" = "frr frr go" ] && ip netns exec hr sysctl -qw net.ipv6.conf.all.force_mld_version=1
		join hr eth0 $g; local r=$rx
		wait_for 30 "the shared tree reaches the RP" has r2 "\*.*$g" show ipv6 mroute
		send hs eth0 $g; local s=$tx
		wait_for 30 "the stream arrives" more hr-$g
		wait_for 30 "it left the path over the RP" quiet r2 l23 $g
		once "each packet once on the receiver's LAN" hr eth0 $g
		check "$3: (S,G) on the shortest path" has r3 "2001:db8:1::100.*$g" show ipv6 mroute
		leave $r
		wait_for 30 "the last receiver left: the stream stops on the link" quiet r3 l13 $g
		join hr eth0 $g; r=$rx
		wait_for 20 "a late receiver gets the running stream" more hr-$g
		evidence6 r1 r2 r3
		leave $r; leave $s
		g=ff3e::8000:1
		ip netns exec hr sysctl -qw net.ipv6.conf.all.force_mld_version=0
		send hs eth0 $g; s=$tx
		join hr eth0 $g 2001:db8:1::100; r=$rx
		wait_for 30 "SSM: the stream arrives" more hr-$g
		once "SSM: each packet once" hr eth0 $g
		leave $r; leave $s
		evidence6 r1 r2 r3
		teardown
	done
}

s_bsr6() {
	section "IPv6, bootstrap router r2 (go), candidate RP r3 (go), first hop r1 (frr)"
	triangle6
	extra[r2]="ipv6 pim bsr candidate bsr $(R6 r2) priority 100"
	extra[r3]="ipv6 pim bsr candidate rp $(R6 r3) group-list ff1e::/16"
	lines[r3.rcv]=" ipv6 mld join-group ff1e::44"
	tri6_start frr go go
	wait_for 100 "r1 (frr) follows the BSR" has r1 "$(R6 r2)" show ipv6 pim bsr
	wait_for 130 "r1 (frr) has the RP" has r1 "$(R6 r3)" show ipv6 pim rp-info
	wait_for 60 "r2 has the RP" has r2 "$(R6 r3)" show ipv6 pim group-map ff1e::5
	join hr eth0 ff1e::5; local r=$rx; send hs eth0 ff1e::5
	wait_for 30 "the stream arrives" more hr-ff1e::5
	once "each packet once" hr eth0 ff1e::5
	check "join-group: the router is a member" sh -c 'ip -n r3 -6 maddr show dev rcv | grep -q ff1e::44'
	leave $tx; send hs eth0 ff1e::44
	wait_for 30 "and the group is on the link" bash -c "$(declare -f wire val); [ \$(val \"\$(wire hr eth0 ff1e::44 1)\" packets) -ge 10 ]"
	evidence6 r1 r2 r3
	leave $r; leave $tx; teardown
}

# The group names its RP, r2: only r2 is told, and FRR, which gets the RP as a static one.
s_embedded6() {
	local g=ff7e:240:2001:db8:255::77
	section "IPv6, embedded RP $(R6 r2) in $g: r1 frr, r2 and r3 go"
	triangle6
	extra[r1]=" rp $(R6 r2) ff7e:240:2001:db8:255::/80"
	extra[r2]="ipv6 pim rp-address $(R6 r2) ff7e:240:2001:db8:255::/80"
	tri6_start frr go go
	check "r3 takes the RP from the group" has r3 "RP $(R6 r2) \(embedded\)" show ipv6 pim group-map $g
	join hr eth0 $g; local r=$rx; send hs eth0 $g
	wait_for 30 "the stream arrives" more hr-$g
	once "each packet once" hr eth0 $g
	evidence6 r1 r2 r3
	leave $r; leave $tx; teardown
}

# Two routing tables of r1 (go) with the same addresses, FRR behind each.
s_vrf6() {
	section "IPv6, vrf red and the default table with the same addresses: r1 (go) between hosts and frr"
	local t n g pids=() want o
	node r1; node r2; node r3
	for t in d r; do
		lan src$t; lan mid$t; lan rcv$t
		host hs$t; host hr$t
		port hs$t eth0 src$t; port hr$t eth0 rcv$t
		a6 hs$t eth0 2001:db8:1::100/64; a6 hr$t eth0 2001:db8:3::100/64
	done
	port r1 srcd srcd; port r1 midd midd; a6 r1 srcd 2001:db8:1::1/64; a6 r1 midd 2001:db8:12::1/64
	port r1 srcr srcr; port r1 midr midr
	n=r2; for t in d r; do
		port $n mid mid$t; port $n rcv rcv$t
		a6 $n mid 2001:db8:12::2/64; a6 $n rcv 2001:db8:3::2/64; a6 $n lo "$(R6 r2)/128"
		routes[$n]="2001:db8:1::/64 2001:db8:12::1"; extra[$n]=" rp $(R6 r2) ff18::/16"$'\n'" rp 2001:db8:12::1 ff15::/16"
		n=r3
	done
	routes[r1]="2001:db8:3::/64 2001:db8:12::2;$(R6 r2)/128 2001:db8:12::2;vrf red 2001:db8:3::/64 2001:db8:12::2;vrf red $(R6 r2)/128 2001:db8:12::2"
	extra[r1]="vrf definition red
exit
ipv6 multicast-routing vrf red
ipv6 pim rp-address $(R6 r2) ff18::/16
ipv6 pim rp-address 2001:db8:12::1 ff15::/16
ipv6 pim vrf red rp-address $(R6 r2) ff18::/16
ipv6 pim vrf red rp-address 2001:db8:12::1 ff15::/16"
	lines[r1.srcr]=" vrf forwarding red"$'\n'" ipv6 address 2001:db8:1::1/64"
	lines[r1.midr]=" vrf forwarding red"$'\n'" ipv6 address 2001:db8:12::1/64"
	router6 r1 go srcd midd srcr midr; router6 r2 frr mid rcv; router6 r3 frr mid rcv
	wait_for 40 "the default instance has its neighbor" sh -c 'BGPROUTER_API=/run/bgp-r1/api.sock bgprouter cli -c "show ipv6 pim neighbor" | grep -q "fe80.*midd"'
	wait_for 40 "vrf red has its neighbor" sh -c 'BGPROUTER_API=/run/bgp-r1/api.sock bgprouter cli -c "show ipv6 pim vrf red neighbor" | grep -q "fe80.*midr"'
	for g in ff18::1 ff15::1; do
		for t in d r; do join hr$t eth0 $g; pids+=($rx); done; sleep 2
		send hsd eth0 $g default; pids+=($tx); send hsr eth0 $g red; pids+=($tx)
		for t in d r; do
			want=default; [ $t = r ] && want=red
			wait_for 30 "$g: the stream arrives in table $want" more hr$t-$g
			once "$g: each packet once in $want" hr$t eth0 $g
			o=$(python3 /mc.py report /tmp/rx-hr$t-$g)
			if grep -q "from=2001:db8:1::100:$want$" <<<"$o"; then ok "$g: only the stream of $want ($o)"; else bad "$g: only the stream of $want" "$o"; fi
		done
	done
	g=ff15::2
	join hsr eth0 $g; pids+=($rx); join hsd eth0 $g; pids+=($rx); sleep 2
	ip -n hrr route add default via 2001:db8:3::2
	send hrr eth0 $g back; pids+=($tx)
	wait_for 30 "a source behind frr registers with the RP in vrf red" more hsr-$g
	check "and nothing of it is in the default table" test "$(got hsd-$g)" = 0
	evidence6 r1 r2 r3
	for g in "${pids[@]}"; do leave $g; done
	teardown
}

# Bidirectional PIM (RFC 5015). Sourced by inside.sh. FRR has none; the other implementation
# is pimbd, which sends its messages over IPv6 only, so IPv4 runs between bgprouters and
# IPv6 in mixed networks.
#
#   a1 a2 -- h1 -- r1 -- l13 -- r3 -- rpl (the RP address is nobody's; obs listens)
#              \-- r2 -- l23 -/   \-- l34 -- r4 -- h4 -- d1 d2

BG=239.7.7.7 BRP=10.99.0.99 BG6=ff0e::7:7 BRP6=2001:db8:99::99

bidir_net() {
	local l
	for l in h1 l13 l23 rpl l34 h4; do lan $l; done
	for l in a1 a2 d1 d2 obs; do host $l; done
	for l in r1 r2 r3 r4; do node $l; done
	port a1 eth0 h1; port a2 eth0 h1; port d1 eth0 h4; port d2 eth0 h4; port obs eth0 rpl
	port r1 h1 h1; port r1 l13 l13; port r2 h1 h1; port r2 l23 l23
	port r3 l13 l13; port r3 l23 l23; port r3 rpl rpl; port r3 l34 l34; port r4 l34 l34; port r4 h4 h4
}
both_ways() { # GROUP: a stream from each side reaches the other, and hosts beside the source
	local g=$1 f o
	join a2 eth0 "$g"; ra=$rx; join d2 eth0 "$g"; rd=$rx
	sleep "${2:-6}" # IGMP reports, then Joins to the RP's link
	send a1 eth0 "$g" fromA; sa=$tx; send d1 eth0 "$g" fromD; sd=$tx
	wait_for 20 "streams from both sides reach a2" bash -c "grep -q fromA /tmp/rx-a2-$g && grep -q fromD /tmp/rx-a2-$g"
	wait_for 20 "and d2" bash -c "grep -q fromA /tmp/rx-d2-$g && grep -q fromD /tmp/rx-d2-$g"
	sleep 5
	for f in a2 d2; do
		o=$(python3 /mc.py report "/tmp/rx-$f-$g")
		if [ "$(val "$o" lost)" = 0 ] && [ "$(val "$o" dup)" = 0 ] && [ "$(val "$o" packets)" -ge 150 ]; then ok "$f: each packet once ($o)"; else bad "$f: each packet once" "$o"; fi
	done
}
first_ones() { # GROUP: the first packets of the streams were not lost
	local f l
	for f in a2 d2; do for l in fromA fromD; do
		check "$f has the first packet of $l" grep -Eq " $l 0$" "/tmp/rx-$f-$1"
	done; done
}
end_streams() { leave "$ra"; leave "$rd"; leave "$sa"; leave "$sd"; }

s_bidir() {
	local n m
	section "bidirectional PIM, IPv4: a phantom RP on r3's network"
	bidir_net
	for n in "a1 10.1.0.101" "a2 10.1.0.102"; do set -- $n; ip -n "$1" addr add "$2/24" dev eth0; ip -n "$1" route add default via 10.1.0.1; done
	for n in "d1 10.4.0.101" "d2 10.4.0.102"; do set -- $n; ip -n "$1" addr add "$2/24" dev eth0; ip -n "$1" route add default via 10.4.0.4; done
	ip -n obs addr add 10.99.0.50/24 dev eth0
	for n in "r1 h1 10.1.0.1" "r1 l13 10.13.0.1" "r2 h1 10.1.0.2" "r2 l23 10.23.0.2" "r3 l13 10.13.0.3" "r3 l23 10.23.0.3" "r3 rpl 10.99.0.3" "r3 l34 10.34.0.3" \
		"r4 l34 10.34.0.4" "r4 h4 10.4.0.4"; do set -- $n; ip -n "$1" addr add "$3/24" dev "$2"; done
	for n in 1 2 3 4; do ip -n r$n addr add 10.255.0.$n/32 dev lo; done
	routes[r1]="0.0.0.0/0 10.13.0.3"; routes[r2]="0.0.0.0/0 10.23.0.3"; routes[r4]="0.0.0.0/0 10.34.0.3"
	routes[r3]="10.1.0.0/24 10.13.0.1;10.4.0.0/24 10.34.0.4;10.255.0.1/32 10.13.0.1;10.255.0.2/32 10.23.0.2;10.255.0.4/32 10.34.0.4"
	for n in r1 r2 r3 r4; do extra[$n]=$'ip pim bidir-enable\nip pim rp-address 10.255.0.3\nip pim rp-address '"$BRP"$' group-list 239.7.0.0/16 bidir'; done
	router r1 go h1 l13; router r2 go h1 l23; router r3 go l13 l23 rpl l34; router r4 go l34 h4
	for n in "r1 2" "r2 2" "r3 3" "r4 1"; do set -- $n; wait_for 40 "$1 has $2 neighbors" nbrs "$1" "$2"; done
	check "neighbors announce the capability" has r1 " B" show ip pim neighbor
	wait_for 10 "r2 is the forwarder on h1 (equal metrics: higher address)" has r2 "^h1 .*\*10.1.0.2 .*Win" show ip pim interface df
	check "r1 knows it" has r1 "^h1 .*10.1.0.2 .*Lose" show ip pim interface df
	check "no election on the RP's link" has r3 "^rpl .*RP link" show ip pim interface df
	both_ways $BG; first_ones $BG
	check "(*,G) with the way to the RP" has r2 "Bidir-Upstream: l23, RPF nbr 10.23.0.3" show ip mroute
	check "no Registers and no source tree" bash -c "! BGPROUTER_API=/run/bgp-r3/api.sock bgprouter cli -c 'show ip mroute $BG' | grep -E 'flags: .*[TF]'"
	never "r1 forwards nothing" r3 l13 $BG
	evidence r1 r2 r3 r4
	# r2 loses its uplink, and gets it back; then it dies
	ip -n r2 link set l23 down
	wait_for 10 "r2 lost its way to the RP: r1 forwards" has r1 "^h1 .*\*10.1.0.1 .*Win" show ip pim interface df
	wait_for 10 "the stream from h1 runs again" more d2-$BG
	once "on h4, each packet once" d2 eth0 $BG
	ip -n r2 link set l23 up
	wait_for 40 "r2 is back" has r2 "^h1 .*\*10.1.0.2 .*Win" show ip pim interface df
	wait_for 20 "r1 stepped down" has r1 "^h1 .*10.1.0.2 .*Lose" show ip pim interface df
	sleep 3
	once "each packet once again" d2 eth0 $BG
	stop r2 9
	wait_for 40 "r2 died: r1 forwards after the hello holdtime" has r1 "^h1 .*\*10.1.0.1 .*Win" show ip pim interface df
	wait_for 20 "h4 hears h1" bash -c "a=\$(grep -c fromA /tmp/rx-d2-$BG); sleep 1; [ \$(grep -c fromA /tmp/rx-d2-$BG) -gt \$((a + 10)) ]"
	wait_for 90 "h1 hears h4" bash -c "a=\$(grep -c fromD /tmp/rx-a2-$BG); sleep 1; [ \$(grep -c fromD /tmp/rx-a2-$BG) -gt \$((a + 10)) ]"
	end_streams
	evidence r1 r3 r4
	# a source without receivers reaches the RP's link and nothing else
	send a1 eth0 239.7.7.8 lonely; m=$tx
	sleep 3
	once "a source-only branch ends on the RP's link" obs eth0 239.7.7.8
	never "h4 does not get it" d2 eth0 239.7.7.8
	leave $m
	# a sparse mode group beside it
	join d2 eth0 239.1.1.1; m=$rx; sleep 2; send a1 eth0 239.1.1.1; sa=$tx
	wait_for 30 "a sparse mode group works beside it" more d2-239.1.1.1
	check "r1 registered its source" has r1 "10.1.0.101, 239.1.1.1.*flags: .*F" show ip mroute
	leave $m; leave $sa
	evidence r1 r3 r4
	teardown

	section "bidirectional PIM: the RP from the bootstrap router, on r3's loopback"
	bidir_net
	ip -n a1 addr add 10.1.0.101/24 dev eth0; ip -n a2 addr add 10.1.0.102/24 dev eth0
	ip -n d1 addr add 10.4.0.101/24 dev eth0; ip -n d2 addr add 10.4.0.102/24 dev eth0
	for n in "r1 h1 10.1.0.1" "r1 l13 10.13.0.1" "r2 h1 10.1.0.2" "r2 l23 10.23.0.2" "r3 l13 10.13.0.3" "r3 l23 10.23.0.3" "r3 l34 10.34.0.3" "r4 l34 10.34.0.4" "r4 h4 10.4.0.4"; do
		set -- $n; ip -n "$1" addr add "$3/24" dev "$2"
	done
	ip -n r3 addr add 10.255.0.3/32 dev lo
	routes[r1]="0.0.0.0/0 10.13.0.3"; routes[r2]="0.0.0.0/0 10.23.0.3"; routes[r4]="0.0.0.0/0 10.34.0.3"; routes[r3]="10.1.0.0/24 10.13.0.1;10.4.0.0/24 10.34.0.4"
	for n in r1 r2 r4; do extra[$n]="ip pim bidir-enable"; done
	extra[r3]=$'ip pim bidir-enable\nip pim bsr-candidate lo 30 100\nip pim rp-candidate lo group-list 239.7.0.0/16 interval 5 bidir'
	router r1 go h1 l13; router r2 go h1 l23; router r3 go l13 l23 l34 lo; router r4 go l34 h4
	for n in r1 r2 r4; do wait_for 60 "$n learned the bidirectional RP" has $n "239.7.0.0/16, Bidir" show ip pim rp mapping; done
	wait_for 10 "r2 is the forwarder on h1" has r2 "^h1 .*\*10.1.0.2 .*Win" show ip pim interface df
	both_ways $BG; first_ones $BG
	end_streams
	evidence r1 r2 r3 r4
	teardown
}

# ---- pimbd
P() { local n=$1; shift; ip netns exec "$n" pimbc -s "/run/$n.sock" "$@"; }
pimbd6() { # NODE IF...
	local n=$1 i r; shift
	kind[$n]=pimbd
	while read -r r; do [ -z "$r" ] || ip -n "$n" -6 route add ${r% *} via ${r#* }; done <<<"${routes[$n]//;/$'\n'}"
	ip netns exec "$n" pimbd -s "/run/$n.sock" -l "/tmp/$n.log" -L 7 >"/tmp/$n.err" 2>&1 &
	wait_for 30 "$n: pimbd answers" P "$n" rpa list
	for i in "$@"; do check "$n: pimbd runs PIM on $i" P "$n" link set "$i" pim on mld on hello 5; done
	check "$n: pimbd has the RP address" P "$n" rpa add $BRP6 ff0e::/16
}
lladdr() { ip -n "$1" -6 -o addr show dev "$2" scope link | awk '{sub("/.*", "", $4); print $4; exit}'; }
agree6() { # IF GO PIMBD: both name the same forwarder on the link
	local want
	want=$(G "$2" "show ipv6 pim interface df $BRP6" | awk -v i="$1" '$1 == i {sub(/^\*/, "", $3); print $3}')
	[ "$want" = "$(lladdr "$2" "$1")" ] || [ "$want" = "$(lladdr "$3" "$1")" ] || return 1
	# pimbd names no forwarder where it is the one itself
	if [ "$want" = "$(lladdr "$3" "$1")" ]; then want="\"state\":\"WINNER\""; else want="\"df\":\"$want"; fi
	P "$3" rpa list | tr -d ' \n\t' | grep -q "\"iface\":\"$1\",[^}]*$want"
}

s_bidir6() {
	local n combo c
	if ! command -v pimbd >/dev/null; then echo "  SKIP  bidirectional PIM for IPv6 against pimbd: its image could not be built"; return; fi
	for combo in "go pimbd go pimbd" "pimbd go pimbd go"; do
		set -- $combo; local k1=$1 k2=$2 k3=$3 k4=$4
		section "bidirectional PIM, IPv6: r1 $1, r2 $2, r3 $3, r4 $4"
		bidir_net
		for n in "a1 1::101" "a2 1::102"; do set -- $n; a6 "$1" eth0 "2001:db8:$2/64"; ip -n "$1" route add default via 2001:db8:1::1; done
		for n in "d1 4::101" "d2 4::102"; do set -- $n; a6 "$1" eth0 "2001:db8:$2/64"; ip -n "$1" route add default via 2001:db8:4::4; done
		for n in "r1 h1 1::1" "r1 l13 13::1" "r2 h1 1::2" "r2 l23 23::2" "r3 l13 13::3" "r3 l23 23::3" "r3 rpl 99::3" "r3 l34 34::3" "r4 l34 34::4" "r4 h4 4::4"; do
			set -- $n; a6 "$1" "$2" "2001:db8:$3/64"
		done
		routes[r1]="2001:db8:99::/64 2001:db8:13::3;2001:db8:4::/64 2001:db8:13::3"
		routes[r2]="2001:db8:99::/64 2001:db8:23::3;2001:db8:4::/64 2001:db8:23::3"
		routes[r3]="2001:db8:1::/64 2001:db8:13::1;2001:db8:4::/64 2001:db8:34::4"
		routes[r4]="2001:db8:99::/64 2001:db8:34::3;2001:db8:1::/64 2001:db8:34::3"
		sleep 3 # link-local addresses
		for n in "r1 $k1 h1 l13" "r2 $k2 h1 l23" "r3 $k3 l13 l23 rpl l34" "r4 $k4 l34 h4"; do
			set -- $n
			extra[$1]=$'ipv6 pim bidir-enable\nipv6 pim rp-address '"$BRP6"$' bidir'
			if [ "$2" = go ]; then router6 "$1" go "${@:3}"; else pimbd6 "$1" "${@:3}"; fi
		done
		if [ $k1 = go ]; then
			wait_for 40 "r1 and r2 agree about h1" agree6 h1 r1 r2
			wait_for 20 "r3 and r4 agree about l34" agree6 l34 r3 r4
		else
			wait_for 40 "r2 and r1 agree about h1" agree6 h1 r2 r1
			wait_for 20 "r4 and r3 agree about l34" agree6 l34 r4 r3
		fi
		both_ways $BG6 12
		end_streams
		if [ $fail -gt "${seen:-0}" ]; then
			for n in r1 r2 r3 r4; do
				if [ "${kind[$n]}" = go ]; then
					for c in "show ipv6 pim neighbor" "show ipv6 pim interface df" "show ipv6 mroute"; do echo "    [$n go] $c"; G $n "$c" | sed 's/^/      /'; done
					BGPROUTER_API=/run/bgp-$n/api.sock bgprouter api get /api/pim6 2>/dev/null | grep -oE '"(name|df_election_[tr]x)":[^,}]*' | sed 's/^/      /'; grep 'proto=pim6' "/tmp/$n.log" | head -20 | sed 's/^/      /'
				else
					echo "    [$n pimbd]"; P $n rpa list | sed 's/^/      /'; P $n group list | sed 's/^/      /'; grep -iE 'dfe|neigh|dropped|malformed' "/tmp/$n.log" | head -60 | sed 's/^/      /'
				fi
			done
			seen=$fail
		fi
		rm -f /run/r?.sock
		teardown
	done
}

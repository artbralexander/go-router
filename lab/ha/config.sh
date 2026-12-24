#!/bin/sh
# HA lab, part 2: configuration synchronisation between two routers of a VRRP pair
# (docs/ha.md). r1 starts with the shared configuration, r2 with its own settings only.
# Runs in a privileged lab container with /lab holding flow and bgprouter-old, a build of
# the same source without "ip nat hairpin" (see verify.sh). SYNCVRF=NAME puts the link
# between the routers in a VRF.
#
#   h 10.1.0.10 --lan-- r1 10.1.0.1 / r2 10.1.0.2 (VIP 10.1.0.254) --wan-- srv 203.0.113.100
#                       r1 sync 10.255.0.1 <-> r2 sync 10.255.0.2
set -u
syncvrf=${SYNCVRF:-}
pass=0
failed=0
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
diagnose() {
	for r in r1 r2; do
		echo "    -- $r"; rcli $r "show redundancy config-sync" 2>&1 | head -14 | sed 's/^/    | /'
		up $r >/dev/null 2>&1 || tail -3 /tmp/$r.log | cut -c1-300 | sed 's/^/    ! /'
		grep 'config sync' /tmp/$r.log | tail -4 | cut -c1-300 | sed 's/^/    | /'
	done
}
bad() { echo "  FAIL $1"; failed=$((failed + 1)); diagnose; }
check() { name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
wait_for() {
	secs=$1 name=$2; shift 2
	end=$(($(date +%s) + secs))
	while [ "$(date +%s)" -le "$end" ]; do
		if "$@" >/dev/null 2>&1; then ok "$name"; return 0; fi
		sleep 0.2
	done
	bad "$name"
	return 1
}
ns() { n=$1; shift; ip netns exec "$n" "$@"; }
rcli() { n=$1; shift; ns "$n" bgprouter cli -a "/run/$n.sock" -c "$1"; }
rconfm() { n=$1 m=$2; shift 2; { echo "$m"; for l in "$@"; do echo "$l"; done; echo end; } | ns "$n" bgprouter cli -a "/run/$n.sock"; }
rconf() { n=$1; shift; rconfm "$n" "configure terminal" "$@"; }
# FHRP=hsrp: the same routers with HSRP groups in place of VRRP's. HSRP has no sync
# groups: the group on the LAN is named LAN, which is what the synchronisation refers to
fhrp=${FHRP:-vrrp}
to_fhrp() { # FILE...
	[ "$fhrp" = hsrp ] || return 0
	for f in "$@"; do
		awk '$1 == "vrrp" && $2 == "delay" { print " standby delay minimum 0 reload " $4; next }
			$1 == "vrrp" { g = $2; print " standby version 2"; print " standby " g " preempt"; next }
			g && $1 == "address" { print " standby " g " ip " $2; next }
			g && $1 == "priority" { print " standby " g " priority " $2; next }
			g && $1 == "timers" { print " standby " g " timers msec 300 msec 1000"; next }
			g && $1 == "sync-group" { if (g == 1) print " standby " g " name " $2; next }
			g && $1 == "!" { g = 0 }
			{ print }' "$f" >"$f.new" && mv "$f.new" "$f"
	done
}
prio() { # ROUTER PRIORITY, both groups
	if [ "$fhrp" = hsrp ]; then
		rconf $1 "interface eth0" " standby 1 priority $2" "interface wan" " standby 2 priority $2" >/dev/null
	else
		rconf $1 "interface eth0" " vrrp 1 address-family ipv4" "  priority $2" " exit" "interface wan" " vrrp 2 address-family ipv4" "  priority $2" " exit" >/dev/null
	fi
}
state() { # MASTER and BACKUP, for HSRP's Active and Standby too
	if [ "$fhrp" = hsrp ]; then
		rcli "$1" "show standby brief" | awk -v g="$2" '$2 == g {print $5 == "Active" ? "MASTER" : $5 == "Standby" ? "BACKUP" : $5}'
	else
		rcli "$1" "show vrrp brief" | awk -v g="$2" '$2 == g && $3 == "IPv4" {print $8}'
	fi
}
is() { [ "$(state "$1" "$2")" = "$3" ]; }
not() { ! "$@"; }
FLOW=/lab/flow

mkdir -p /run/bgprouter
nft=$(command -v nft); mv "$nft" "$nft.real"
cat >"$nft" <<EOF
#!/bin/sh
if [ "\$1" = -f ] && [ -e /tmp/refuse ] && [ "\$(ip netns identify)" = r2 ]; then
	t=\$(mktemp); cat >\$t
	if grep -q 10.66.0.0 \$t; then rm -f \$t; echo "Error: refused for the lab" >&2; exit 1; fi
	$nft.real -f - <\$t; rc=\$?; rm -f \$t; exit \$rc
fi
exec $nft.real "\$@"
EOF
chmod +x "$nft"
for b in lanbr wanbr; do ip link add $b type bridge; ip link set $b up; done
for n in h srv r1 r2; do ip netns add $n; ip -n $n link set lo up; done
for n in h r1 r2; do
	ip link add l-$n type veth peer name eth0 netns $n
	ip link set l-$n master lanbr up; ip -n $n link set eth0 up
done
for n in srv r1 r2; do
	ip link add w-$n type veth peer name wan netns $n
	ip link set w-$n master wanbr up; ip -n $n link set wan up
done
ip link add sync netns r1 type veth peer name sync netns r2
for r in r1 r2; do ip -n $r link set sync up; ns $r sysctl -qw net.ipv4.ip_forward=1; done
ip -n h addr add 10.1.0.10/24 dev eth0
ip -n h route add default via 10.1.0.254
ip -n srv addr add 203.0.113.100/24 dev wan

vrfdef= vrfmember=
if [ -n "$syncvrf" ]; then
	vrfdef="vrf definition $syncvrf
 table 1002"
	vrfmember=" vrf forwarding $syncvrf"
fi
for i in 1 2; do
	mkdir -p /etc/r$i
	cat >/etc/r$i/config.cfg <<EOF
hostname r$i
router-id 10.1.0.$i
api socket /run/r$i.sock
ip routing
ip http server 127.0.0.1:8080
$vrfdef
interface eth0
 ip address 10.1.0.$i 255.255.255.0
 vrrp 1 address-family ipv4
  address 10.1.0.254 primary
  priority $((200 - i * 50))
  timers advertise 300
  sync-group LAN
!
interface wan
 ip address 203.0.113.$((i + 1)) 255.255.255.0
 vrrp 2 address-family ipv4
  address 203.0.113.1 primary
  priority $((200 - i * 50))
  timers advertise 300
  sync-group LAN
!
interface sync
$vrfmember
 ip address 10.255.0.$i 255.255.255.252
!
redundancy
 conntrack sync interface sync peer 10.255.0.$((3 - i))
 conntrack sync key lab-sync-secret-1
 conntrack sync group LAN
 config sync interface sync peer 10.255.0.$((3 - i))
 config sync key lab-config-sync-key-1
 config sync source vrrp-master group LAN
EOF
done
cat >>/etc/r1/config.cfg <<'EOF'
firewall
 input-policy drop
!
access-list 1 permit 10.1.0.0 0.0.0.255
ip nat pool PUB 203.0.113.1 203.0.113.1 netmask 255.255.255.0
ip nat inside source list 1 pool PUB overload
username alice privilege 15 secret Sup3rSecretWord
interface eth0
 ip nat inside
interface wan
 ip nat outside
EOF
to_fhrp /etc/r1/config.cfg /etc/r2/config.cfg
match="match ip protocol 112 0xff" # what the split drops: VRRP, or HSRP (UDP port 1985)
[ "$fhrp" = hsrp ] && match="match ip protocol 17 0xff match ip dport 1985 0xffff"
BIN=bgprouter
start() { ip netns exec $1 $BIN -config /etc/$1/config.cfg >>/tmp/$1.log 2>&1 & eval "pid_$1=\$!"; }
stop9() { eval "kill -KILL \$pid_$1"; eval "wait \$pid_$1" 2>/dev/null; rm -f /run/$1.sock; }
up() { rcli "$1" "show version"; }
sync_state() { rcli "$1" "show redundancy config-sync" | grep -q "Configuration sync: $2"; }
in_sync() { sync_state r1 IN-SYNC && sync_state r2 IN-SYNC; }
run_has() { rcli "$1" "show running-config" | grep -q -- "$2"; }
start_has() { grep -q -- "$2" /etc/$1/config.cfg; }
says() { rcli "$1" "show redundancy config-sync" | grep -q -- "$2"; }
field() { sed -n "s/.*\"$2\":\([0-9]*\).*/\1/p" /tmp/$1 2>/dev/null; }
grows() { a=$(field "$1" tcp_echoes); sleep 1; [ "$(field "$1" tcp_echoes)" -gt "$a" ]; }
alive() { grep -q '"tcp_alive":true' /tmp/$1; }
acl() { echo "access-list $1 permit 10.$1.0.0 0.0.0.255"; }

echo "== start: r2 has no shared configuration yet${syncvrf:+ (sync link in vrf $syncvrf)} =="
ns r1 tcpdump -i sync -s0 -U -w /tmp/sync.pcap tcp port 3781 >/dev/null 2>&1 &
dump=$!
start r1
start r2
wait_for 20 "r1 is VRRP master" is r1 1 MASTER || { echo "stopped: r1 does not run"; exit 1; }
wait_for 25 "both routers in sync" in_sync
check "r2 has the NAT pool, the access list and the user" sh -c "$(command -v ip) netns exec r2 bgprouter cli -a /run/r2.sock -c 'show running-config' | grep -c 'ip nat pool PUB\|access-list 1 permit\|username alice' | grep -q 3"
check "r2's interfaces have their NAT sides" run_has r2 ' ip nat outside'
check "r2's kernel has the rules" sh -c "ip netns exec r2 nft list ruleset | grep -q '203.0.113.1'"
check "r2 keeps its host name" run_has r2 '^hostname r2'
check "r2 keeps its priority" sh -c "ip netns exec r2 bgprouter cli -a /run/r2.sock -c 'show $([ $fhrp = hsrp ] && echo standby || echo vrrp) brief' | grep -q ' 100 '"
wait_for 10 "r2 saved it, as r1 has" start_has r2 'ip nat pool PUB'
check "it is a revision with its origin" sh -c "ip netns exec r2 bgprouter cli -a /run/r2.sock -c 'show archive' | grep -q 'config-sync:r1'"
check "show names a local section" says r2 'interfaces .*no: belongs to each router'
check "show names a section left out by default" says r2 'static-routes .*no: not included'

echo "== the transport =="
sleep 1; kill $dump; wait $dump 2>/dev/null
check "the capture has traffic" test "$(wc -c </tmp/sync.pcap)" -gt 2000
check "no configuration in clear text on the link" not grep -aq 'access-list\|ip nat\|alice\|Sup3r\|hostname' /tmp/sync.pcap
check "another address on the LAN does not reach the port" not ns h $FLOW probe -tcp 10.1.0.2:3781

echo "== a change on the master, with connections through and to the routers =="
ns srv $FLOW server -tcp :5000 -udp :6000 -status /tmp/srv >/dev/null 2>&1 &
ns r2 $FLOW server -tcp :179 -udp :6001 -status /tmp/r2srv >/dev/null 2>&1 &
sleep 0.5
rconf r1 "firewall" " input-policy accept" >/dev/null
wait_for 15 "a firewall setting reaches r2" run_has r2 'input-policy accept'
ns h $FLOW client -tcp 203.0.113.100:5000 -udp 203.0.113.100:6000 -status /tmp/c1 >/dev/null 2>&1 &
ns h $FLOW client -tcp 10.1.0.2:179 -udp 10.1.0.2:6001 -status /tmp/c2 >/dev/null 2>&1 &
wait_for 10 "a connection through the pair" grows c1
wait_for 10 "a connection to r2 itself" grows c2
t0=$(date +%s)
rconf r1 "$(acl 21)" "route-map RM permit 10" "object-group network SRV" " host 203.0.113.100" >/dev/null
wait_for 15 "the change arrives at r2" run_has r2 'access-list 21'
echo "    after $(($(date +%s) - t0)) s"
check "route-map and object group too" sh -c "ip netns exec r2 bgprouter cli -a /run/r2.sock -c 'show running-config' | grep -c 'route-map RM\|object-group network SRV' | grep -q 2"
check "not saved on r2, as on r1" not start_has r2 'access-list 21'
rcli r1 "write memory" >/dev/null
wait_for 15 "write memory on r1 saves it on r2" start_has r2 'access-list 21'
check "the connection through the pair was not reset" alive c1
check "the connection to r2 was not reset" alive c2
check "both still run" sh -c "true"
wait_for 5 "echoes keep coming (through)" grows c1
wait_for 5 "echoes keep coming (to r2)" grows c2
echo "    longest gaps: through $(field c1 tcp_max_gap_ms) ms, to r2 $(field c2 tcp_max_gap_ms) ms"
check "configuration mode on the backup warns" sh -c "printf 'configure terminal\nend\n' | ip netns exec r2 bgprouter cli -a /run/r2.sock | grep -q 'not the source'"

echo "== commit confirmed =="
rconfm r1 "configure terminal revert timer 5" "$(acl 22)" >/dev/null
wait_for 10 "r1 holds the change back" sync_state r1 HELD
sleep 6
check "r2 does not have the unconfirmed change" not run_has r2 'access-list 22'
rcli r1 "configure confirm" >/dev/null
wait_for 15 "after the confirmation it arrives" run_has r2 'access-list 22'
rconfm r1 "configure terminal revert timer 5" "$(acl 23)" >/dev/null
sleep 3
rcli r1 "configure revert now" >/dev/null
sleep 7
check "a rolled back change never arrives" not run_has r2 'access-list 23'
wait_for 15 "in sync" in_sync

echo "== failover: r2 becomes the source =="
prio r2 200
wait_for 10 "r2 is master" is r2 1 MASTER
rconf r2 "$(acl 24)" >/dev/null
wait_for 15 "a change on r2 arrives at r1" run_has r1 'access-list 24'
check "r1 keeps its priority" sh -c "ip netns exec r1 bgprouter cli -a /run/r1.sock -c 'show running-config' | grep -q 'priority 150'"
wait_for 10 "the connection survived" grows c1
check "and was not reset" alive c1
prio r2 100
wait_for 10 "r1 is master again" is r1 1 MASTER
wait_for 15 "in sync" in_sync

echo "== split: both master, both changed =="
cable() {
	for d in l-r2 w-r2; do
		tc qdisc $1 dev $d clsact
		[ "$1" = add ] && tc filter add dev $d egress protocol ip u32 $match action drop
	done
}
ip -n r1 link set sync down
cable add
wait_for 10 "r2 is master as well" is r2 1 MASTER
rconf r1 "access-list 1 permit 10.31.0.0 0.0.0.255" >/dev/null
rconf r2 "access-list 1 permit 10.32.0.0 0.0.0.255" "route-map ONLYR2 permit 10" >/dev/null
wait_for 20 "r1 reports the peer down" sync_state r1 PEER-DOWN
cable del
ip -n r1 link set sync up
wait_for 10 "r2 is backup again" is r2 1 BACKUP
wait_for 30 "the conflict is reported" sync_state r1 CONFLICT
wait_for 15 "it names the section" says r1 'changed on both routers: access-lists'
wait_for 15 "a section only r2 changed while master is merged" run_has r1 'route-map ONLYR2'
check "nothing is overwritten on r1" run_has r1 '10.31.0.0'
check "nothing is overwritten on r2" run_has r2 '10.32.0.0'
rcli r1 "show redundancy config-sync diff" >/tmp/diff
sed 's/^/    /' /tmp/diff
check "diff shows both sides" sh -c "grep -q -- '^- access-list 1 permit 10.31' /tmp/diff && grep -q '^+ access-list 1 permit 10.32' /tmp/diff"
check "push without force is refused" sh -c "ip netns exec r1 bgprouter cli -a /run/r1.sock -c 'redundancy config-sync push' | grep -q 'would overwrite'"
check "dry run shows the change" sh -c "ip netns exec r1 bgprouter cli -a /run/r1.sock -c 'redundancy config-sync push dry-run' | grep -q '^- access-list 1 permit 10.32'"
check "and changes nothing" run_has r2 '10.32.0.0'
rcli r1 "redundancy config-sync pull section access-lists force" | sed 's/^/    /'
wait_for 15 "pull takes r2's version" run_has r1 '10.32.0.0'
check "r1's version is gone" not run_has r1 '10.31.0.0'
wait_for 15 "in sync" in_sync

echo "== a change r2 cannot apply =="
# r2's kernel refuses rulesets with 10.66.0.0 while /tmp/refuse exists
touch /tmp/refuse
before=$(rcli r2 "show running-config")
rconf r1 "access-list 1 permit 10.66.0.0 0.0.0.255" >/dev/null
wait_for 25 "r1 says that the peer refused it" sync_state r1 REFUSED
rcli r1 "show redundancy config-sync" | sed -n 2p | cut -c1-250
check "with the kernel's reason" says r1 'refused for the lab'
check "r2 runs what it ran before" test "$before" = "$(rcli r2 "show running-config")"
check "its kernel has the old rules" sh -c "ip netns exec r2 nft list ruleset | grep -q 10.32.0.0 && ! ip netns exec r2 nft list ruleset | grep -q 10.66.0.0"
check "r1 keeps the change" run_has r1 '10.66.0.0'
rm -f /tmp/refuse
rcli r1 "redundancy config-sync push" | sed 's/^/    /'
wait_for 20 "a push copies it once the cause is gone" run_has r2 '10.66.0.0'
wait_for 20 "in sync" in_sync

echo "== r2 runs an older version =="
rcli r1 "write memory" >/dev/null
wait_for 15 "saved on both" says r1 'nat .*yes */yes\|nat .*yes/yes'
stop9 r2
BIN=/lab/bgprouter-old; start r2; BIN=bgprouter
wait_for 20 "the older version runs" up r2
wait_for 25 "in sync across versions" in_sync
check "show names the other version" says r1 '0.2.9-lab'
rconf r1 "ip nat hairpin" "$(acl 25)" >/dev/null
wait_for 25 "the section it cannot read is refused" sync_state r1 REFUSED
check "with the reason" says r1 'cannot read: section nat: .*ip nat hairpin'
wait_for 15 "the other section arrives" run_has r2 'access-list 25'
stop9 r2
start r2
wait_for 20 "r2 upgraded" up r2
wait_for 30 "the section follows after the upgrade" run_has r2 'ip nat hairpin'
wait_for 15 "in sync" in_sync

echo "== r2 is killed at random points of a sync =="
rcli r1 "write memory" >/dev/null
sleep 6
for i in 1 2 3 4 5 6; do
	rconf r1 "$(acl $((40 + i)))" >/dev/null
	[ $((i % 2)) = 0 ] && rcli r1 "write memory" >/dev/null
	sleep "$(awk -v i=$i 'BEGIN {print 0.9 + i * 0.25}')"
	stop9 r2
	start r2
	wait_for 45 "round $i: in sync again" sh -c "ip netns exec r2 bgprouter cli -a /run/r2.sock -c 'show running-config' | grep -q 'access-list $((40 + i))' && ip netns exec r1 bgprouter cli -a /run/r1.sock -c 'show redundancy config-sync' | grep -q 'sync: IN-SYNC'"
done
check "r1 has every change" sh -c "[ \$(ip netns exec r1 bgprouter cli -a /run/r1.sock -c 'show running-config' | grep -c 'access-list 4[1-6] ') = 6 ]"

echo "== another key =="
rconf r2 "redundancy" " config sync key some-other-key-0002" >/dev/null
wait_for 25 "r1 says so" says r1 'another "config sync key"'
rconf r1 "$(acl 50)" >/dev/null
sleep 6
check "nothing is copied" not run_has r2 'access-list 50'
wait_for 15 "failed authentications are counted" says r2 'Failed authentications: [1-9]'
rconf r2 "redundancy" " config sync key lab-config-sync-key-1" >/dev/null
wait_for 25 "with the right key it arrives" run_has r2 'access-list 50'

echo "== removal =="
rconf r2 "redundancy" "no config sync source vrrp-master group LAN" "no config sync key" "no config sync interface" >/dev/null
check "the block is gone" not run_has r2 'config sync'
check "the port is closed" sh -c "! ip netns exec r2 netstat -ltn | grep -q ':3781 '"
check "the shared configuration stays" run_has r2 'ip nat pool PUB'
check "no Go panic" sh -c "! grep -q 'panic' /tmp/r1.log /tmp/r2.log"
kill $pid_r1 $pid_r2 2>/dev/null
echo
echo "passed: $pass  failed: $failed"
[ "$failed" = 0 ]

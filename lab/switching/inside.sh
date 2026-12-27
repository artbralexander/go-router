#!/bin/sh
# The switching lab (lab/switching/verify.sh, vm.sh). Two routers, r1 in the main
# namespace and r2 in "sw2", and hosts in namespaces:
#
#   private VLANs, primary 100, isolated 101, communities 102 and 103, r1's vlan100 10.100.0.1:
#     r1: i1 i2 (isolated) c1 c2 (102) d1 (103) s1 (promiscuous)
#     r2: i3 (isolated) c3 (102) s2 (promiscuous, mapped to 102 only)     r1:t1 -- r2:t2 trunk
#   mirroring:  ha --e1 (10.1.1.0/24)  hb --e2 (10.1.2.0/24)  an --m1 (analyzer)
#               co --e3 (10.1.3.0/24, ERSPAN collector); r2 --r2e--r1 e4 (10.1.4.0/24), an2 --m2 of r2
#   storm:      g1 --w1, g2 --w2, VLAN 30
#   CDP, voice: lp --x1 (lldpd, routed), ph --v1 (telephone, access VLAN 10, voice VLAN 20)
#   UDLD:       r1:u1 -- r2:u2
set -u
LAB=${LAB:-/lab}
pass=0
failed=0
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/tmp/check.out 2>&1; then ok "$name"; else bad "$name"; sed 's/^/       /' /tmp/check.out | tail -30; fi; }
check_not() { name=$1; shift; if "$@" >/dev/null 2>&1; then bad "$name"; else ok "$name"; fi; }
wait_for() {
	secs=$1 name=$2; shift 2
	i=0
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/tmp/check.out 2>&1; then ok "$name"; return 0; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"; sed 's/^/       /' /tmp/check.out | tail -30
	return 1
}
r1() { bgprouter cli -c "$1"; }
r2() { ip netns exec sw2 bgprouter cli -a /run/r2/api.sock -c "$1"; }
has() { "$1" "$2" >/tmp/has.out; tr -s ' ' </tmp/has.out | grep -Eq -- "$3" || { cat /tmp/has.out; return 1; }; } # ROUTER COMMAND REGEX
hasnt() { ! has "$@"; }
conf() { # ROUTER LINE...
	r=$1; shift
	{ echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } >/tmp/conf.in
	if [ "$r" = r1 ]; then bgprouter cli; else ip netns exec sw2 bgprouter cli -a /run/r2/api.sock; fi </tmp/conf.in >/tmp/conf.out 2>&1
	if grep '^% ' /tmp/conf.out | grep -qv 'running configuration differs'; then bad "configuration: $*"; cat /tmp/conf.out; fi
}
probe() { ns=$1; shift; ip netns exec "$ns" python3 "$LAB/probe.py" "$@"; }

n=0
port() { # ROUTERNS PORT HOST ADDR [GW]
	n=$((n + 1))
	ip netns add "$3"
	ip -n "$1" link add "$2" type veth peer name eth0 netns "$3"
	ip -n "$1" link set "$2" up
	ip -n "$3" link set lo up
	ip -n "$3" link set eth0 address "02:00:00:00:01:$(printf %02x $n)"
	ip -n "$3" link set eth0 up
	[ "$4" = - ] || ip -n "$3" addr add "$4" dev eth0
	[ -z "${5:-}" ] || ip -n "$3" route add default via "$5"
}
ip netns add sw2
ip netns attach r1ns $$ 2>/dev/null || { mkdir -p /run/netns; touch /run/netns/r1ns; mount --bind /proc/$$/ns/net /run/netns/r1ns; }
ip -n sw2 link set lo up
cable() { ip link add "$1" type veth peer name "$2" netns sw2; ip link set "$1" up; ip -n sw2 link set "$2" up; }
cable t1 t2
cable u1 u2
cable e4 r2e
port r1ns i1 hi1 10.100.0.11/24; port r1ns i2 hi2 10.100.0.12/24
port r1ns c1 hc1 10.100.0.21/24; port r1ns c2 hc2 10.100.0.22/24
port r1ns d1 hd1 10.100.0.31/24; port r1ns s1 hs1 10.100.0.41/24
port sw2 i3 hi3 10.100.0.13/24; port sw2 c3 hc3 10.100.0.23/24; port sw2 s2 hs2 10.100.0.42/24
port r1ns e1 ha 10.1.1.2/24 10.1.1.1; port r1ns e2 hb 10.1.2.2/24 10.1.2.1
port r1ns m1 an -; port r1ns e3 co 10.1.3.2/24 10.1.3.1; port sw2 m2 an2 -
port r1ns w1 g1 -; port r1ns w2 g2 -
port r1ns x1 lp 10.1.5.2/24; port r1ns v1 ph -

pvlans='vlan 100
 private-vlan primary
 private-vlan association 101-103
vlan 101
 private-vlan isolated
vlan 102
 private-vlan community
vlan 103
 private-vlan community'
pvhost() { printf 'interface %s\n switchport mode private-vlan host\n switchport private-vlan host-association 100 %s\n' "$1" "$2"; }
cat >/tmp/r1.conf <<X
hostname r1
router-id 10.255.0.1
$pvlans
vlan 10
vlan 20
vlan 30
$(pvhost i1 101)
$(pvhost i2 101)
$(pvhost c1 102)
$(pvhost c2 102)
$(pvhost d1 103)
interface s1
 switchport mode private-vlan promiscuous
 switchport private-vlan mapping 100 101-103
interface t1
 switchport mode trunk
interface vlan100
 ip address 10.100.0.1 255.255.255.0
 private-vlan mapping 101-102
interface e1
 ip address 10.1.1.1 255.255.255.0
interface e2
 ip address 10.1.2.1 255.255.255.0
interface e3
 ip address 10.1.3.1 255.255.255.0
interface e4
 ip address 10.1.4.1 255.255.255.0
interface x1
 ip address 10.1.5.1 255.255.255.0
interface w1
 switchport mode access
 switchport access vlan 30
interface w2
 switchport mode access
 switchport access vlan 30
interface v1
 switchport mode access
 switchport access vlan 10
 switchport voice vlan 20
end
X
cat >/tmp/r2.conf <<X
hostname r2
router-id 10.255.0.2
api socket /run/r2/api.sock
$pvlans
$(pvhost i3 101)
$(pvhost c3 102)
interface s2
 switchport mode private-vlan promiscuous
 switchport private-vlan mapping 100 102
interface t2
 switchport mode trunk
interface r2e
 ip address 10.1.4.2 255.255.255.0
end
X
bgprouter -config /tmp/r1.conf >/tmp/r1.log 2>&1 &
r1pid=$!
ip netns exec sw2 bgprouter -config /tmp/r2.conf >/tmp/r2.log 2>&1 &
wait_for 30 "r1 runs" has r1 "show version" bgprouter || { tail -20 /tmp/r1.log; exit 2; }
wait_for 30 "r2 runs" has r2 "show version" bgprouter || { tail -20 /tmp/r2.log; exit 2; }

ping4() { ip netns exec "$1" ping -c1 -W1 "$2"; }
noping() { ! ping4 "$@"; }
listeners=""
listen() { # NS...
	for h in "$@"; do
		probe "$h" listen eth0 "/tmp/seen.$h" >/tmp/listen.$h.log 2>&1 &
		listeners="$listeners $!"
		i=0; while ! grep -q ready "/tmp/seen.$h" 2>/dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
	done
}
seen() { grep -q "^$2 ${3:-0}$" "/tmp/seen.$1"; } # NS MARKER [VLAN]

echo "== private VLANs =="
wait_for 20 "every port of r1 is active" sh -c 'bgprouter cli -c "show vlan private-vlan" | grep -c " active" | grep -qx 7'
wait_for 20 "r2's too" sh -c 'ip netns exec sw2 bgprouter cli -a /run/r2/api.sock -c "show vlan private-vlan" | grep -c " active" | grep -qx 4'
wait_for 20 "the trunk forwards" ping4 hi1 10.100.0.41
listen hi1 hi2 hc1 hc2 hd1 hs1 hi3 hc3 hs2
reach() { # FROM "WHO SHOULD SEE IT"
	probe "$1" send eth0 ff:ff:ff:ff:ff:ff "from-$1"
	sleep 0.5
	got=""
	for h in hi1 hi2 hc1 hc2 hd1 hs1 hi3 hc3 hs2; do seen $h "from-$1" && got="$got $h"; done
	if [ "$got" = " $2" ]; then ok "$1 reaches: $2"; else bad "$1 reaches: $2 (reached:$got)"; fi
}
reach hi1 "hs1"
reach hi3 "hs1"
reach hc1 "hc2 hs1 hc3 hs2"
reach hc3 "hc1 hc2 hs1 hs2"
reach hd1 "hs1"
reach hs1 "hi1 hi2 hc1 hc2 hd1 hi3 hc3 hs2"
reach hs2 "hi1 hi2 hc1 hc2 hd1 hs1 hc3"
conf r1 "policy-map INQ" "class class-default" "shape average 100000000" "fair-queue" exit exit "interface i1" "service-policy input INQ" "interface c1" "service-policy input INQ" "interface s1" "service-policy input INQ" "interface t1" "service-policy input INQ"
sleep 3
echo "  ---- the same with queues for received traffic on i1, c1, s1 and the trunk"
reach hi1 "hs1"
reach hc1 "hc2 hs1 hc3 hs2"
reach hs1 "hi1 hi2 hc1 hc2 hd1 hi3 hc3 hs2"
reach hc3 "hc1 hc2 hs1 hs2"
reach hs2 "hi1 hi2 hc1 hc2 hd1 hs1 hc3"
check "their frames went through the queues" sh -c 'for p in i1 c1 s1 t1; do tc -s qdisc show dev ifb-$p | grep -A1 " root " | grep -Eq "Sent [1-9]" || exit 1; done'
conf r1 "interface i1" "no service-policy input INQ" "interface c1" "no service-policy input INQ" "interface s1" "no service-policy input INQ" "interface t1" "no service-policy input INQ" "no policy-map INQ"
check "an isolated host reaches the gateway" ping4 hi1 10.100.0.1
check "... from the other switch" ping4 hi3 10.100.0.1
check "a community host reaches its community across the trunk" ping4 hc1 10.100.0.23
check "a host whose VLAN the gateway is not mapped to does not" noping hd1 10.100.0.1
conf r1 "interface vlan100" " private-vlan mapping 101-103"
wait_for 5 "... until it is" ping4 hd1 10.100.0.1
check "isolated hosts do not reach each other, also with unicast" noping hi1 10.100.0.12
# the known address: learned by the bridge, so the frame is forwarded, not flooded
probe hi2 send eth0 "$(ip netns exec hi1 cat /sys/class/net/eth0/address)" uni-i2
probe hc2 send eth0 "$(ip netns exec hc1 cat /sys/class/net/eth0/address)" uni-c2
sleep 0.5
check_not "unicast between isolated ports is dropped" seen hi1 uni-i2
check "unicast in a community passes" seen hc1 uni-c2
ip netns exec sw2 timeout 60 tcpdump -Uni t2 -w /tmp/trunk.pcap ether proto 0x88b5 or vlan 2>/tmp/trunk.err & dump=$!
for i in $(seq 100); do grep -q 'listening on' /tmp/trunk.err && break; sleep 0.1; done
probe hc1 send eth0 ff:ff:ff:ff:ff:ff tag-c1; probe hi1 send eth0 ff:ff:ff:ff:ff:ff tag-i1; probe hs1 send eth0 ff:ff:ff:ff:ff:ff tag-s1
trunk_tags() { tshark -r /tmp/trunk.pcap -T fields -e vlan.id 2>/dev/null | sort -u | tr '\n' ' '; }
trunk_tagged() { trunk_tags | grep -q '100 101 102'; }
wait_for 15 "tags on the trunk: 102, 101 and the primary's 100" trunk_tagged
trunk_tagged || { echo "  ---- tags: $(trunk_tags)"; cat /tmp/trunk.err; }
kill $dump 2>/dev/null
check "the drops are counted" sh -c 'bgprouter cli -c "show vlan private-vlan" | grep -E "^i1 .*active +[1-9]"'

echo "== port mirroring =="
listen an
conf r1 "monitor session 1 source interface e1" "monitor session 1 destination interface m1"
wait_for 5 "session 1 is up" has r1 "show monitor session 1" "Operation : up"
capture() { # NS FILE SECONDS FILTER...
	ns=$1 f=$2 s=$3; shift 3
	ip netns exec "$ns" timeout "$s" tcpdump -Uni eth0 -w "$f" "$@" >/dev/null 2>&1 &
	sleep 1
}
count() { tshark -r "$1" -Y "$2" 2>/dev/null | wc -l; }
capture an /tmp/an.pcap 5
ip netns exec ha ping -c5 -i0.2 10.1.2.2 >/dev/null
sleep 3
check "the analyzer has each echo request and reply once" sh -c "[ $(count /tmp/an.pcap 'icmp.type==8') = 5 ] && [ $(count /tmp/an.pcap 'icmp.type==0') = 5 ]"
probe an send eth0 ff:ff:ff:ff:ff:ff from-an
check "what the analyzer sends is dropped" has r1 "show monitor session 1 detail" "Dropped on m1 : [1-9]"
conf r1 "no monitor session 1" "monitor session 2 source interface t1 tx" "monitor session 2 filter vlan 102" "monitor session 2 destination interface m1 encapsulation replicate"
wait_for 5 "session 2 is up" has r1 "show monitor session 2" "Operation : up"
probe hc1 send eth0 ff:ff:ff:ff:ff:ff mir-c1; probe hi1 send eth0 ff:ff:ff:ff:ff:ff mir-i1
sleep 0.5
check "a trunk's copy has its tag" seen an mir-c1 102
check_not "a VLAN outside the filter is not copied" seen an mir-i1 101
conf r1 "no monitor session 2" "monitor session 3 source vlan 30 rx" "monitor session 3 destination interface m1"
wait_for 5 "session 3 is up" has r1 "show monitor session 3" "Operation : up"
probe g1 send eth0 ff:ff:ff:ff:ff:ff vlan30
sleep 0.5
check "VLAN 30 is copied, without a tag" seen an vlan30
conf r1 "no monitor session 3"

echo "== ERSPAN =="
for t in 2 3; do
	conf r1 "monitor session 4 type erspan-source" " source interface e1" " no shutdown" " destination" "  erspan-id 101" "  ip address 10.1.3.2" "  origin ip address 10.1.3.1" "  ip ttl 33" "  ip dscp 8"
	[ $t = 3 ] && conf r1 "monitor session 4 type erspan-source" " header-type 3"
	wait_for 5 "type $t: the session is up" has r1 "show monitor session 4" "Operation : up"
	capture co /tmp/er$t.pcap 5 proto gre
	ip netns exec ha ping -c5 -i0.2 10.1.2.2 >/dev/null
	sleep 3
	check "type $t: tshark finds 5 requests and 5 replies inside, ID 101" sh -c "[ $(count /tmp/er$t.pcap 'erspan.spanid==101 && icmp.type==8') = 5 ] && [ $(count /tmp/er$t.pcap 'erspan.spanid==101 && icmp.type==0') = 5 ]"
	check "type $t: version, TTL and DSCP" sh -c "tshark -r /tmp/er$t.pcap -Y icmp -T fields -e erspan.version -e ip.ttl -e ip.dsfield.dscp 2>/dev/null | head -1 | tee /dev/stderr | grep -Eq '^$((t - 1))[[:space:]]33,[0-9]+[[:space:]]8,'"
done
capture co /tmp/big.pcap 5
ip netns exec ha ping -c2 -i0.2 -s 1472 10.1.2.2 >/dev/null
sleep 3
check "a full-size frame arrives in fragments" sh -c "[ $(count /tmp/big.pcap 'ip.flags.mf==1') -ge 2 ]"
conf r1 "monitor session 4 type erspan-source" " destination" "  mtu 100"
capture co /tmp/cut.pcap 5 proto gre
ip netns exec ha ping -c2 -i0.2 -s 1400 10.1.2.2 >/dev/null
sleep 3
check "with mtu 100 it is cut" sh -c "[ $(count /tmp/cut.pcap 'erspan && frame.len<200') -ge 4 ] && [ $(count /tmp/cut.pcap 'frame.len>=200') = 0 ]"
# to the other router, which sends the copies out of m2
conf r1 "no monitor session 4" "monitor session 5 type erspan-source" " source interface e1 rx" " no shutdown" " destination" "  erspan-id 7" "  ip address 10.1.4.2" "  origin ip address 10.1.4.1"
conf r2 "monitor session 9 type erspan-destination" " destination interface m2" " no shutdown" " source" "  erspan-id 7" "  ip address 10.1.4.2"
wait_for 5 "r2's destination session is up" has r2 "show monitor session 9" "Operation : up"
capture an2 /tmp/an2.pcap 5 icmp
ip netns exec ha ping -c5 -i0.2 10.1.2.2 >/dev/null
sleep 3
check "r2's analyzer has the 5 requests" sh -c "[ $(count /tmp/an2.pcap 'icmp.type==8') = 5 ] && [ $(count /tmp/an2.pcap 'icmp.type==0') = 0 ]"
conf r1 "no monitor session 5"
conf r2 "no monitor session 9"
check_not "the ERSPAN device is gone" ip link show span5

echo "== storm control =="
listen g2
conf r1 "interface w1" " storm-control broadcast level pps 100 50"
sleep 1
probe g1 send eth0 ff:ff:ff:ff:ff:ff calm 40 0 40
sleep 0.5
check "40 frames a second pass" test "$(grep -c '^calm ' /tmp/seen.g2)" = 40
probe g1 send eth0 ff:ff:ff:ff:ff:ff storm 3000 0 1000
sleep 0.5
got=$(grep -c '^storm ' /tmp/seen.g2)
echo "  ---- $got of 3000 at 1000 a second passed"
check "a storm is cut to the threshold" test "$got" -ge 90 -a "$got" -le 210
probe g1 send eth0 02:00:00:00:01:99 unicast 500 0 1000
sleep 0.5
check "unicast is not limited" test "$(grep -c '^unicast ' /tmp/seen.g2)" = 500
check "show storm-control counts the drops" has r1 "show storm-control w1 broadcast" "w1 .* 2[0-9]{3}$"
sleep 2
probe g1 send eth0 ff:ff:ff:ff:ff:ff after 10 0 20
sleep 0.5
check "the port forwards again after the storm" test "$(grep -c '^after ' /tmp/seen.g2)" = 10
conf r1 "interface w1" " storm-control action shutdown" "errdisable recovery cause storm-control" "errdisable recovery interval 30"
probe g1 send eth0 ff:ff:ff:ff:ff:ff storm2 1000 0 1000 2>/dev/null # ends when the port goes down
wait_for 5 "action shutdown takes the port down" sh -c 'ip link show w1 | grep -q "state DOWN"'
check "show interfaces status err-disabled" has r1 "show interfaces status err-disabled" "w1 .*err-disabled storm-control"
wait_for 35 "it comes back after the recovery interval" sh -c 'ip link show w1 | grep -q "state UP"'
conf r1 "interface w1" " no storm-control action shutdown" " no storm-control broadcast level"

echo "== CDP against lldpd =="
# the VM image has the package without what its scripts make: the user and the directory
grep -q '^lldpd:' /etc/group || addgroup -S lldpd
grep -q '^lldpd:' /etc/passwd || adduser -S -D -H -h /run/lldpd -G lldpd lldpd
mkdir -p /run/lldpd && chown lldpd:lldpd /run/lldpd
ip netns exec lp lldpd -cc -M 4 -u /tmp/lp.sock -S "lldpd host" >/tmp/lp.log 2>&1 || cat /tmp/lp.log
conf r1 "cdp run" "cdp timer 5"
conf r2 "cdp run"
wait_for 40 "r1 sees lldpd" has r1 "show cdp neighbors x1 detail" "Port ID \(outgoing port\): eth0"
wait_for 40 "lldpd sees r1" sh -c "ip netns exec lp lldpcli -u /tmp/lp.sock show neighbors protocol cdpv2 | tee /tmp/lldpcli.out | grep -Eq 'SysName: +r1' && grep -Eq 'PortDescr: +x1|PortID: +ifname x1' /tmp/lldpcli.out"
check "... with its address and capability" sh -c "grep -q 'MgmtIP: *10.1.5.1' /tmp/lldpcli.out && grep -Eq 'Capability: +Router, on' /tmp/lldpcli.out"
wait_for 20 "r1 and r2 see each other on the trunk" sh -c 'bgprouter cli -c "show cdp neighbors t1" | grep -q "^r2 "'
check "the frames are not bridged: r1 has one neighbor on t1" sh -c '[ $(bgprouter cli -c "show cdp neighbors t1" | grep -c "^r2 \|^lp") = 1 ]'
ip netns exec lp timeout 12 tcpdump -Uni eth0 -w /tmp/cdp.pcap ether dst 01:00:0c:cc:cc:cc >/dev/null 2>&1
check "tshark: checksum good, no malformed TLV" sh -c "tshark -r /tmp/cdp.pcap -Y 'cdp && eth.src!=$(ip netns exec lp cat /sys/class/net/eth0/address)' -T fields -e cdp.deviceid -e cdp.checksum.status -e _ws.malformed -e _ws.expert.message 2>/dev/null | tee /tmp/ts.out | grep -Eq '^r1[[:space:]]+1[[:space:]]*$'"
conf r1 "interface t1" " switchport trunk native vlan 9"
wait_for 10 "a native VLAN mismatch is logged" grep -q "CDP: the ends of the link disagree.*native VLAN" /tmp/r1.log
conf r1 "interface t1" " no switchport trunk native vlan"
ip netns exec lp timeout 4 tcpdump -Uni eth0 -w /tmp/bye.pcap ether dst 01:00:0c:cc:cc:cc >/dev/null 2>&1 &
sleep 1
conf r1 "interface x1" " no cdp enable"
sleep 4
check "no cdp enable says goodbye (holdtime 0)" sh -c "tshark -r /tmp/bye.pcap -Y cdp -T fields -e cdp.deviceid -e cdp.ttl 2>/dev/null | tee /dev/stderr | grep -Eq '^r1[[:space:]]+0$'"

echo "== voice VLAN =="
check "a telephone asks and gets VLAN 20 at once" sh -c "ip netns exec ph python3 $LAB/probe.py phone eth0 | tee /dev/stderr | grep -qx 'voice 20'"
check "the port carries VLAN 20 tagged" sh -c "bridge vlan show dev v1 | grep -Eq '^ +20\$|^v1 +20\$'"
conf r1 "interface vlan20" " ip address 10.20.0.1/24"
ip -n ph link add link eth0 name eth0.20 type vlan id 20
ip -n ph addr add 10.20.0.2/24 dev eth0.20
ip -n ph link set eth0.20 up
wait_for 10 "tagged traffic of the telephone reaches VLAN 20" ping4 ph 10.20.0.1
conf r1 "lldp run"
ip netns exec ph lldpd -M 3 -u /tmp/ph.sock >/tmp/ph.log 2>&1 || cat /tmp/ph.log
wait_for 40 "LLDP-MED: lldpd learns the voice policy" sh -c "ip netns exec ph lldpcli -u /tmp/ph.sock show neighbors details | tee /tmp/med.out | grep -A20 'LLDP-MED' | grep -Eq 'VLAN( id)?: *20' || { cat /tmp/med.out; exit 1; }"
check "... with priority 5 and DSCP 46" sh -c "grep -Eqi '(Priority|PCP): *(Voice|5)' /tmp/med.out && grep -q 'DSCP Value: *46' /tmp/med.out"
check "r1 knows the endpoint's class" has r1 "show lldp neighbors detail" "Device type: Class III"

echo "== UDLD =="
conf r1 "udld message time 7" "interface u1" " udld port"
conf r2 "udld message time 7" "interface u2" " udld port"
wait_for 15 "the link is bidirectional" has r1 "show udld u1" "bidirectional state: Bidirectional"
check "each end knows the other" has r2 "show udld neighbors" "u2 r1 .* u1 Bidirectional"
ip netns exec sw2 timeout 10 tcpdump -Uni u2 -w /tmp/udld.pcap ether dst 01:00:0c:cc:cc:cc >/dev/null 2>&1
check "tcpdump understands the messages" sh -c "tcpdump -vr /tmp/udld.pcap 2>/dev/null | grep -A9 'UDLDv1, Code Probe' | grep -q 'Device Name TLV.*r[12]'"
# r2's transmitter fails, and the light stays on
ip netns exec sw2 sh -c 'tc qdisc add dev u2 clsact 2>/dev/null; tc filter add dev u2 egress prio 65000 protocol all matchall action drop' || bad "cannot cut the fibre"
wait_for 60 "normal mode: r2 is told that r1 does not hear it, and shuts its port" sh -c 'ip netns exec sw2 bgprouter cli -a /run/r2/api.sock -c "show interfaces status err-disabled" | grep -Eq "^u2 .*udld"'
check "show udld names the reason" has r2 "show udld u2" "bidirectional state: Unidirectional"
ip netns exec sw2 tc filter del dev u2 egress prio 65000
r2 "udld reset" >/dev/null
wait_for 25 "udld reset brings it back" has r2 "show udld u2" "bidirectional state: Bidirectional"
conf r1 "interface u1" " udld port aggressive"
conf r2 "interface u2" " no udld port"
sleep 30
check "aggressive mode: a neighbor that stops UDLD in order is no failure" hasnt r1 "show interfaces status err-disabled" "^u1 "

echo "== several features on one port, restart, clean removal =="
conf r1 "monitor session 1 source interface t1" "monitor session 1 destination interface m1" "interface t1" " storm-control broadcast level pps 100000" " udld port"
wait_for 5 "four classifiers on the trunk's ingress" sh -c '[ $(tc filter show dev t1 ingress | grep -c "bgpr_") = 4 ]'
probe hc1 send eth0 ff:ff:ff:ff:ff:ff all-c1
sleep 0.5
check "private VLANs work with the others there" sh -c "grep -q '^all-c1 ' /tmp/seen.hc3 && ! grep -q '^all-c1 ' /tmp/seen.hi3"
check "the mirror has the frame" sh -c "grep -q '^all-c1 ' /tmp/seen.an"
r1 "write memory" >/dev/null 2>&1
kill -9 $r1pid; sleep 1
probe hi1 send eth0 ff:ff:ff:ff:ff:ff dead-i1; probe hc1 send eth0 ff:ff:ff:ff:ff:ff dead-c1
sleep 0.5
check "after a crash private VLANs stay in force" sh -c "grep -q '^dead-c1 ' /tmp/seen.hc2 && ! grep -q '^dead-i1 ' /tmp/seen.hi2 && ! grep -q '^dead-i1 ' /tmp/seen.hc3"
bgprouter -config /tmp/r1.conf >>/tmp/r1.log 2>&1 &
r1pid=$!
wait_for 30 "r1 runs again" sh -c 'bgprouter cli -c "show vlan private-vlan" | grep -c " active" | grep -qx 7'
wait_for 10 "one program of each kind on the trunk" sh -c '[ $(tc filter show dev t1 ingress | grep -c "bgpr_") = 4 ]'
probe hi1 send eth0 ff:ff:ff:ff:ff:ff again-i1; probe hc1 send eth0 ff:ff:ff:ff:ff:ff again-c1
sleep 0.5
check "and works" sh -c "grep -q '^again-c1 ' /tmp/seen.hc3 && ! grep -q '^again-i1 ' /tmp/seen.hi2"
conf r1 "no monitor session 1" "no cdp run" "interface t1" " no storm-control broadcast level" " no udld port" "interface u1" " no udld port" "interface vlan100" " no private-vlan mapping"
for p in i1 i2 c1 c2 d1; do conf r1 "interface $p" " no switchport private-vlan host-association" " no switchport mode"; done
conf r1 "interface s1" " no switchport private-vlan mapping" " no switchport mode" "vlan 100" " no private-vlan association" " no private-vlan primary" "vlan 101" " no private-vlan isolated" "vlan 102" " no private-vlan community" "vlan 103" " no private-vlan community"
left() { for d in $(ls /sys/class/net); do tc filter show dev "$d" ingress 2>/dev/null; tc filter show dev "$d" egress 2>/dev/null; done | grep -o 'bgpr_[a-z0-9_]*' | sort -u; }
wait_for 10 "no classifier is left" sh -c "$(command -v true); [ -z \"\$(for d in \$(ls /sys/class/net); do tc filter show dev \$d ingress; tc filter show dev \$d egress; done 2>/dev/null | grep bgpr_)\" ]"
left
if grep -E "panic|not (fully )?in effect|ERROR" /tmp/r1.log /tmp/r2.log; then bad "the logs have no error"; else ok "the logs have no error"; fi

kill $listeners 2>/dev/null
echo "passed: $pass  failed: $failed"
[ "$failed" = 0 ]

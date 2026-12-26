#!/bin/sh
# L2TPv3 pseudowires with real packets: signalled between two bgprouters, and static
# against the Linux kernel's "ip l2tp". It needs a kernel with l2tp_eth, which the WSL2
# kernel of Docker Desktop lacks, so it runs in the VM image, in a private Docker daemon:
#   SCRIPT=l2tp.sh bash lab/qos-vm.sh        (bash lab/test.sh vmkernel:l2tp)
#
#   ce1 --p1-- [r1] --e0-- [core] --e0-- [r2] --p1-- ce2       p1: xconnect
#   ce3 --p2--  |            |            |  --p2-- ce4       p2.30, p2.40: vc type vlan
#   ce5 --p4--  |           lx            |  --p4-- ce6       p4: bridge domain with a VFI
#          p3 --+--- manual, to lx        |                  pw-ether1 on both ends
#               +------- e1, vrf red -----+                  p5: xconnect in the VRF
# Loopback0: r1 192.0.2.1, r2 192.0.2.2; lx is 192.0.2.3.
set -u
modprobe l2tp_eth 2>/dev/null; modprobe l2tp_ip 2>/dev/null; modprobe l2tp_netlink 2>/dev/null
if ! ip l2tp show tunnel >/dev/null 2>&1; then
	echo "l2tp.sh: this kernel has no L2TPv3; run SCRIPT=l2tp.sh bash lab/qos-vm.sh" >&2
	exit 2
fi
pass=0
failed=0
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; failed=$((failed + 1)); }
check() { name=$1; shift; if "$@" >/tmp/check.out 2>&1; then ok "$name"; else bad "$name"; sed 's/^/    | /' /tmp/check.out | tail -15; fi; }
wait_for() {
	secs=$1 name=$2; shift 2
	i=0
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/tmp/check.out 2>&1; then ok "$name ($i s)"; return 0; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"; sed 's/^/    | /' /tmp/check.out | tail -15
}
cli() { r=$1; shift; bgprouter cli -a "/run/$r/api.sock" "$@"; }
conf() { r=$1; shift; { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | cli "$r" >/tmp/conf.out 2>&1; grep -E '^%|rror' /tmp/conf.out; }
detail() { cli "$1" -c "show l2vpn atom vc detail" | awk -v id="$2" '/^Local interface/ {on = index($0, "pseudowire " id " ")} on'; }
up() { detail "$1" "$2" | grep -q "VC status: up"; }
both() { up r1 "$1" && up r2 "${2:-$1}"; }
says() { detail "$1" "$2" | grep "Down reason" | grep -q "$3"; }
ns() { n=$1; shift; ip netns exec "$n" "$@"; }
pingn() { n=$1; shift; ns "$n" ping -c3 -i0.2 -W1 "$@"; }
sniff() { # sniff NS IF SECS FILTER...: what passes, decoded
	n=$1 i=$2 s=$3; shift 3
	ns "$n" timeout "$s" tcpdump -nvvxx -i "$i" "$@" 2>/dev/null
}

for n in r1 r2 core lx ce1 ce2 ce3 ce4 ce5 ce6 ce7 ce8 evil; do ip netns add $n; ip -n $n link set lo up; done
link() { # link NS IF NS IF
	ip link add "$2" netns "$1" type veth peer name "$4" netns "$3"
	ip -n "$1" link set "$2" up; ip -n "$3" link set "$4" up
}
link r1 e0 core c1; link r2 e0 core c2; link lx e0 core c3; link evil e0 core c4
link r1 e1 r2 e1
link ce1 eth0 r1 p1; link ce2 eth0 r2 p1
link ce3 eth0 r1 p2; link ce4 eth0 r2 p2
link ce5 eth0 r1 p4; link ce6 eth0 r2 p4
link ce7 eth0 r1 p5; link ce8 eth0 r2 p5
ip link add p3 netns r1 type veth peer name m3 netns r1; ip -n r1 link set m3 netns ce7 2>/dev/null; ip -n ce7 link set m3 up; ip -n r1 link set p3 up
for i in 1 2 3 4; do ip -n core addr add 10.0.$i.254/24 dev c$i; done
ns core sysctl -qw net.ipv4.ip_forward=1
ip -n core route add 192.0.2.1 via 10.0.1.1; ip -n core route add 192.0.2.2 via 10.0.2.1; ip -n core route add 192.0.2.3 via 10.0.3.1
ip -n lx addr add 10.0.3.1/24 dev e0; ip -n lx addr add 192.0.2.3/32 dev lo; ip -n lx route add default via 10.0.3.254 src 192.0.2.3
ip -n evil addr add 10.0.4.1/24 dev e0; ip -n evil route add default via 10.0.4.254
ip -n ce1 addr add 10.10.1.1/24 dev eth0; ip -n ce2 addr add 10.10.1.2/24 dev eth0
ip -n ce1 addr add 2001:db8:1::1/64 dev eth0 nodad; ip -n ce2 addr add 2001:db8:1::2/64 dev eth0 nodad
ip -n ce3 link add link eth0 name v30 type vlan id 30; ip -n ce3 link set v30 up; ip -n ce3 addr add 10.10.2.1/24 dev v30
ip -n ce4 link add link eth0 name v40 type vlan id 40; ip -n ce4 link set v40 up; ip -n ce4 addr add 10.10.2.2/24 dev v40
ip -n ce5 addr add 10.10.4.1/24 dev eth0; ip -n ce6 addr add 10.10.4.2/24 dev eth0
ip -n ce7 addr add 10.10.5.1/24 dev eth0; ip -n ce8 addr add 10.10.5.2/24 dev eth0
ip -n ce7 addr add 10.10.3.1/24 dev m3

router() { # router NAME N PEER VLAN
	mkdir -p "/run/$1"
	cat >"/tmp/$1.conf" <<X
hostname $1
router-id 192.0.2.$2
api socket /run/$1/api.sock
vrf definition red
exit
l2tp-class CORE
 digest secret labdigest hash sha
 password labhidden
 hidden
 cookie size 8
 hello 5
 retransmit retries 5
 retransmit timeout max 2
pseudowire-class SITES
 encapsulation l2tpv3
 protocol l2tpv3 CORE
 ip local interface Loopback0
 ip tos value 160
 ip ttl 77
pseudowire-class TAGGED
 encapsulation l2tpv3
 protocol l2tpv3 CORE
 ip local interface Loopback0
 vc type vlan
 sequencing both
pseudowire-class RED
 encapsulation l2tpv3
 ip local interface e1
interface Loopback0
 ip address 192.0.2.$2 255.255.255.255
interface e0
 ip address 10.0.$2.1 255.255.255.0
interface e1
 vrf forwarding red
 ip address 10.1.1.$2 255.255.255.0
interface p1
 xconnect 192.0.2.$3 100 encapsulation l2tpv3 pw-class SITES
interface p2.$4
 encapsulation dot1q $4
 xconnect 192.0.2.$3 101 encapsulation l2tpv3 pw-class TAGGED
interface p5
 xconnect 10.1.1.$3 105 encapsulation l2tpv3 pw-class RED
interface pw-ether1
 ip address 10.10.6.$2 255.255.255.0
 xconnect 192.0.2.$3 106 encapsulation l2tpv3 pw-class SITES
l2vpn vfi context V
 vpn id 7
 member 192.0.2.$3 encapsulation l2tpv3 pw-class SITES
bridge-domain 7
 member p4
 member vfi V
ip route 0.0.0.0 0.0.0.0 10.0.$2.254
X
}
router r1 1 2 30
router r2 2 1 40
start() { ip netns exec "$1" bgprouter -config "/tmp/$1.conf" >>"/tmp/$1.log" 2>&1 & eval "$1_pid=\$!"; }
start r1; start r2
trap 'kill $r1_pid $r2_pid 2>/dev/null' EXIT

echo "== signalled pseudowires between two bgprouters =="
wait_for 40 "xconnect up on both ends" both xc:p1
wait_for 20 "VLAN pseudowire up" both xc:p2.30 xc:p2.40
wait_for 20 "VFI member up" both vfi:V:192.0.2.2 vfi:V:192.0.2.1
wait_for 20 "pw-ether up" both xc:pw-ether1
wait_for 20 "xconnect in VRF red up" both xc:p5
check "xconnect: IPv4" pingn ce1 10.10.1.2
check "xconnect: IPv6" pingn ce1 2001:db8:1::2
check "xconnect: full-size frames, fragmented in the core" pingn ce1 -s 1472 -M do 10.10.1.2
check "VLAN pseudowire: tag 30 here, 40 there" pingn ce3 10.10.2.2
check "bridge domain across the VFI" pingn ce5 10.10.4.2
check "pw-ether: router to router" pingn r1 10.10.6.2
check "VRF: xconnect across vrf red" pingn ce7 10.10.5.2
check "1000 frames, none lost" sh -c 'ip netns exec ce1 ping -q -f -c1000 -s 1000 10.10.1.2 | grep " 0% packet loss"'
check "one control connection to the peer, with digest and hidden AVPs" sh -c 'bgprouter cli -a /run/r1/api.sock -c "show l2tp tunnel all" | grep -A8 "remote address 192.0.2.2" | grep "digest enabled, hidden AVPs enabled"'
check "show l2tp session: 5 sessions up" sh -c 'bgprouter cli -a /run/r1/api.sock -c "show l2tp session" | grep "L2TP sessions: 5, 5 up"'
check "cookies of 8 bytes both ways" sh -c 'bgprouter cli -a /run/r1/api.sock -c "show l2tp session all" | grep -c "Cookie: local 8 bytes, remote 8 bytes" | grep 4'
# "ip l2tp" prints the cookie of the session before for a session without one, so look at
# the wire: a ping is 98 bytes of Ethernet, 4 of session ID and the cookie
wirelen() { # wirelen CORE-IF|e1 NS CE ADDRESS LENGTH
	ns "$2" timeout 5 tcpdump -nc4 -i "$1" "ip proto 115 and ip[2:2] = $(($5 + 20))" >/tmp/wirelen 2>/dev/null & s=$!
	sleep 1; pingn "$3" "$4" >/dev/null; wait $s; grep -q "ip-proto-115 $5" /tmp/wirelen
}
check "a class with cookies: 8 bytes of them on the wire" wirelen c1 core ce1 10.10.1.2 110
check "a class without: none on the wire" wirelen e1 r1 ce7 10.10.5.2 102
check "counters count" sh -c 'bgprouter cli -a /run/r1/api.sock -c "show l2vpn atom vc detail" | grep -A30 "pseudowire xc:p1 " | grep -E "receive [1-9][0-9]{3,}, send [1-9][0-9]{3,}"'

echo "== on the wire =="
sniff core c1 4 ip proto 115 >/tmp/wire & s=$!
sleep 1; pingn ce1 10.10.1.2 >/dev/null; pingn ce3 10.10.2.2 >/dev/null; wait $s
check "outer header: ToS 0xa0 and TTL 77" grep -E "tos 0xa0, ttl 77" /tmp/wire
check "the VLAN pseudowire carries the sender's tag" sh -c 'grep -E "8100 001e|8100 0028" /tmp/wire || tr -d "\n" </tmp/wire | grep -E "8100[ 	0-9a-fx:]{0,14}00(1e|28)"'
check "control messages: ToS 0xc0" sh -c 'grep "tos 0xc0" /tmp/wire || (timeout 8 ip netns exec core tcpdump -nvc1 -i c1 "ip proto 115 and ip[1] = 0xc0" 2>/dev/null | grep "tos 0xc0")'

echo "== path MTU =="
conf r1 "pseudowire-class SITES" "ip pmtu"; conf r2 "pseudowire-class SITES" "ip pmtu"
wait_for 20 "up again with ip pmtu" both xc:p1
ip -n core link set c2 mtu 1300; ip -n r2 link set e0 mtu 1300
# more than once: the first can meet the session on its way to the new setting
wait_for 10 "the router learned the path MTU" sh -c 'ip netns exec ce1 ping -c1 -W1 -s 1400 10.10.1.2 >/dev/null 2>&1; ip -n r1 route get 192.0.2.2 from 192.0.2.1 | grep "mtu 1300"'
sniff core c1 4 "ip proto 115 and src 192.0.2.1" >/tmp/wire & s=$!
sleep 1; check "full-size frames still pass" pingn ce1 -s 1472 -M do 10.10.1.2; wait $s
check "whole packets have the DF bit" grep -E "flags \[DF\]" /tmp/wire
check "large ones leave r1 in fragments that fit" sh -c 'grep -E "flags \[(\+|\+, DF|DF, \+)\]" /tmp/wire && ! grep -E "length (130[1-9]|13[1-9][0-9]|1[4-9][0-9][0-9])\)" /tmp/wire'
ip -n core link set c2 mtu 1500; ip -n r2 link set e0 mtu 1500

echo "== failures =="
ip -n ce1 link set eth0 down
wait_for 10 "circuit down at r1: r2 is told" says r2 xc:p1 "remote attachment circuit down"
check "the others stay up" both xc:pw-ether1
ip -n ce1 link set eth0 up; ip -n ce1 addr replace 2001:db8:1::1/64 dev eth0 nodad
wait_for 10 "and up again" both xc:p1
kill -9 $r2_pid; wait $r2_pid 2>/dev/null
check "r2 killed: its kernel sessions are gone with it" sh -c 'sleep 1; ! ip netns exec r2 ip l2tp show session | grep -q "Session [0-9]"'
wait_for 40 "r1 notices" says r1 xc:p1 "no control connection"
start r2
wait_for 60 "r2 is back" both xc:p1
wait_for 5 "traffic again" pingn ce1 10.10.1.2
wait_for 20 "and in the bridge domain" pingn ce5 10.10.4.2
kill -TERM $r2_pid; wait $r2_pid 2>/dev/null
wait_for 3 "a planned stop is told at once" says r1 xc:p1 "no control connection"
start r2
wait_for 60 "back" both xc:p1
cli r1 -c "clear l2tp all" >/dev/null
wait_for 30 "clear l2tp all: up again" both xc:p1
conf r2 "l2tp-class CORE" "no digest secret labdigest hash sha" "digest secret other hash sha"
wait_for 60 "another secret: down with the reason" says r1 xc:p1 "digest does not match"
conf r1 "l2tp-class CORE" "digest secret other hash sha"
wait_for 90 "a second digest at r1 brings it up" both xc:p1
conf r2 "interface p1" "xconnect 192.0.2.1 100 encapsulation l2tpv3 pw-class SITES mtu 1400"
wait_for 10 "MTU mismatch: down with the reason" says r1 xc:p1 "MTU mismatch"
conf r2 "interface p1" "xconnect 192.0.2.1 100 encapsulation l2tpv3 pw-class SITES"
wait_for 80 "and up when they agree" both xc:p1

echo "== manual session with ip l2tp =="
conf r1 "pseudowire-class STATIC" "encapsulation l2tpv3" "protocol none" "ip local interface Loopback0" "exit" \
	"interface p3" "xconnect 192.0.2.3 102 encapsulation l2tpv3 manual pw-class STATIC" "l2tp id 101 201" "l2tp cookie local 8 1 2" "l2tp cookie remote 8 3 4"
lxsess() { # lxsess SESSION-OPTIONS...
	ip -n lx l2tp del tunnel tunnel_id 1 2>/dev/null; sleep 1
	ip -n lx l2tp add tunnel tunnel_id 1 peer_tunnel_id 1 encap ip local 192.0.2.3 remote 192.0.2.1
	ip -n lx l2tp add session name l2 tunnel_id 1 session_id 201 peer_session_id 101 "$@"
	# the MAC stays the same, so that no old ARP entry decides a check; the kernel drops
	# received frames larger than the MTU of the l2tp device, which is below 1500 by default
	ip -n lx link set l2 address 02:00:00:00:03:02 mtu 1500 up; ip -n lx addr add 10.10.3.2/24 dev l2
}
lxsess cookie 0000000200000001 peer_cookie 0000000400000003 l2spec_type none
wait_for 10 "up without signalling" up r1 xc:p3
wait_for 5 "traffic with the Linux peer" pingn ce7 10.10.3.2
check "full-size frames" pingn ce7 -s 1472 10.10.3.2
lxsess cookie 0000000200000009 peer_cookie 0000000400000003 l2spec_type none
check "a wrong cookie: nothing passes" sh -c '! ip netns exec ce7 ping -c3 -i0.2 -W1 10.10.3.2'
conf r1 "pseudowire-class STATIC" "sequencing both"
lxsess cookie 0000000200000001 peer_cookie 0000000400000003 l2spec_type default seq both
wait_for 10 "with sequence numbers and the default sublayer" pingn ce7 10.10.3.2
conf r1 "pseudowire-class STATIC" "no sequencing"
# the same session and cookies from an address that is no peer
ip -n lx l2tp del tunnel tunnel_id 1
ip -n evil l2tp add tunnel tunnel_id 1 peer_tunnel_id 1 encap ip local 10.0.4.1 remote 192.0.2.1
ip -n evil l2tp add session name l2 tunnel_id 1 session_id 201 peer_session_id 101 cookie 0000000200000001 l2spec_type none
ip -n evil link set l2 up; ip -n evil addr add 10.10.3.9/24 dev l2
ns ce7 timeout 4 tcpdump -nc1 -i m3 arp and ether src "$(ns evil cat /sys/class/net/l2/address)" >/tmp/evil 2>/dev/null & s=$!
sleep 1; ns evil ping -c2 -W1 10.10.3.1 >/dev/null 2>&1; wait $s
check "right IDs from another address: dropped" sh -c '! grep -q ARP /tmp/evil && ip netns exec r1 nft list table ip bgprouter_l2tp | grep -E "counter packets [1-9].*not an L2TPv3 peer"'

echo "== removal =="
conf r1 "interface p1" "no xconnect" "exit" "interface p3" "no xconnect"
wait_for 10 "the peer hears it" says r2 xc:p1 "no such circuit\|no session\|closed by the peer"
check "the others are not touched" sh -c 'ip netns exec r1 ping -c2 -W1 10.10.6.2'
conf r1 "interface p2.30" "no xconnect" "exit" "interface p5" "no xconnect" "exit" "no interface pw-ether1" "no bridge-domain 7" "no l2vpn vfi context V"
wait_for 10 "no session left in the kernel" sh -c '! ip netns exec r1 ip l2tp show session | grep -q "Session [0-9]"'
check "no tunnel, device or table left" sh -c '! ip netns exec r1 ip l2tp show tunnel | grep -q Tunnel && ! ip -n r1 link show | grep -E "l2pw|l2bd|pw-ether" && ! ip netns exec r1 nft list table ip bgprouter_l2tp'
kill -TERM $r2_pid; wait $r2_pid 2>/dev/null
check "a stopped router leaves nothing" sh -c '! ip netns exec r2 ip l2tp show session | grep -q "Session [0-9]" && ! ip -n r2 link show | grep -E "l2pw|l2bd" && ! ip netns exec r2 nft list table ip bgprouter_l2tp'
kill -TERM $r1_pid; wait $r1_pid 2>/dev/null
trap - EXIT
check "no secret in the logs" sh -c '! grep -E "labdigest|labhidden|other hash" /tmp/r1.log /tmp/r2.log'
check "no error in the logs" sh -c '! grep -E "level=ERROR|panic" /tmp/r1.log /tmp/r2.log'
grep -hE 'WARN|ERROR' /tmp/r1.log /tmp/r2.log | sort | uniq -c | head -20
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ]

#!/bin/sh
# Port access control with real peers, on a real kernel bridge. Runs in an isolated router
# container (lab/dot1x/verify.sh) and in the VM image (lab/dot1x/vm.sh).
#
#   router: bgprouter; vlan10 10.10.0.1/24, vlan20 10.20.0.1/24, vlan30 (voice)
#           10.30.0.1/24, vlan99 (guest) 10.99.0.1/24; input-policy drop
#   srv --s0  10.9.0.2, in VRF mgmt: FreeRADIUS, radclient
#   h1 --p1   802.1X (wpa_supplicant): EAP-TLS, PEAP, MD5
#   h2 --p2   vlan 10, not controlled        h7 --p7   vlan 20, not controlled
#   h3 --p3   MAB, guest and critical VLAN   h4 --p4   multi-auth, multi-domain; h4b behind it
#   r9 --p9   a second bgprouter that logs in itself (dot1x pae supplicant)
#   h5 --p5   a routed port, MAB             h6 --p6, h8 --p8   bridge group 3, p6 controlled
# A host has an address in every VLAN: the gateway that answers tells where its port is.
set -u
pass=0
failed=0
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; failed=$((failed + 1)); evidence; }
evidence() {
	{ tail -${LOGLINES:-12} /tmp/router.log; tail -3 /tmp/rad/radius.log; cli "show authentication sessions details"; cli "show dot1x all"; } 2>&1 | grep -v '^$' | sed 's/^/     | /' | head -${EVIDENCE:-80}
}
check() { name=$1; shift; if "$@" >/dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
check_not() { name=$1; shift; if "$@" >/dev/null 2>&1; then bad "$name"; else ok "$name"; fi; }
wait_for() {
	secs=$1 name=$2; shift 2
	i=0
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/dev/null 2>&1; then ok "$name"; return 0; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"
}
cli() { bgprouter cli -c "$1"; }
has() { cli "$1" | tr -s ' ' | grep -Eq -- "$2"; } # COMMAND REGEX
hasnt() { ! has "$1" "$2"; }
conf() {
	{ echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli >/tmp/conf.out 2>&1
	if grep '^% ' /tmp/conf.out | grep -qv 'running configuration differs'; then bad "configuration: $*"; cat /tmp/conf.out; fi
}
mac() { echo "02:00:00:00:00:$1"; }
# a port comes back with its own address, as an adapter does: the switch, and with it every
# gateway, has the lowest address of its ports, and hosts would have to learn a new one
portmac() { echo "02:00:00:00:02:0${1#?}"; }
plug() { # NS PORT MAC
	ip netns add "$1"
	ip link add "$2" address "$(portmac "$2")" type veth peer name eth0 netns "$1"
	ip -n "$1" link set lo up
	ip -n "$1" link set eth0 address "$3"
	ip -n "$1" link set eth0 up
}
addrs() { # NS DEV HOST: an address in every VLAN
	for v in 10 20 99; do ip -n "$1" addr add "10.$v.0.$3/24" dev "$2"; done
}
ping1() { ip netns exec "$1" ping -c1 -W1 "$2"; }
vlan_is() { ping1 "$1" "10.$2.0.1"; }    # HOST VLAN
nowhere() { for v in 10 20 99; do vlan_is "$1" $v && return 1; done; return 0; }

plug srv s0 "$(mac 90)"
plug h1 p1 "$(mac 11)"
plug h2 p2 "$(mac 12)"
plug h3 p3 "$(mac 13)"
plug h4 p4 "$(mac 14)"
plug h5 p5 "$(mac 15)"
plug h6 p6 "$(mac 16)"
plug h7 p7 "$(mac 17)"
plug h8 p8 "$(mac 18)"
plug r9 p9 "$(mac 19)"
ip link set p5 up # the router turns on only the ports it puts into a switch
ip -n srv addr add 10.9.0.2/24 dev eth0
for n in 1 2 3 4; do addrs h$n eth0 1$n; done
ip -n h5 addr add 10.50.0.2/24 dev eth0
ip -n h5 route add default via 10.50.0.1
ip -n h6 addr add 10.40.0.16/24 dev eth0
ip -n h7 addr add 10.20.0.17/24 dev eth0
ip -n h8 addr add 10.40.0.18/24 dev eth0
ip -n h8 addr add 10.40.0.19/24 dev eth0
ip netns add h4b
ip -n h4 link add mv1 link eth0 type macvlan mode bridge
ip -n h4 link set mv1 netns h4b
ip -n h4b link set mv1 address "$(mac 44)"
ip -n h4b link set mv1 up
addrs h4b mv1 44

# ---------------------------------------------------------------- FreeRADIUS
R=/tmp/rad
mkdir -p $R/run $R/acct
cp /etc/raddb/dictionary $R/ 2>/dev/null || : >$R/dictionary
cd $R || exit 2
{
	openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=lab CA" -keyout ca.key -out ca.pem
	for n in server laptop edge; do
		openssl req -newkey rsa:2048 -nodes -subj "/CN=$n" -keyout $n.key -out $n.csr
		openssl x509 -req -in $n.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -out $n.pem
	done
} >/tmp/openssl.log 2>&1
cat >users <<'X'
alice	Cleartext-Password := "wonderland"
	Tunnel-Type = VLAN, Tunnel-Medium-Type = IEEE-802, Tunnel-Private-Group-Id = "20"
bob	Cleartext-Password := "builder"
router9	Cleartext-Password := "up link"
anonymous	User-Name == "anonymous"
	Tunnel-Type = VLAN, Tunnel-Medium-Type = IEEE-802, Tunnel-Private-Group-Id = "20"
carol	Cleartext-Password := "nowhere"
	Tunnel-Type = VLAN, Tunnel-Medium-Type = IEEE-802, Tunnel-Private-Group-Id = "77"
laptop	Cleartext-Password := "unused"
	Tunnel-Type = VLAN, Tunnel-Medium-Type = IEEE-802, Tunnel-Private-Group-Id = "servers"
020000000013	Cleartext-Password := "020000000013"
	Filter-Id = "NOH2"
020000000014	Cleartext-Password := "020000000014"
	Cisco-AVPair = "ip:inacl#20=permit ip any any", Cisco-AVPair += "ip:inacl#10=deny ip any host 10.10.0.12"
020000000015	Cleartext-Password := "020000000015"
	Filter-Id = "ICMPONLY"
020000000016	Cleartext-Password := "020000000016"
	Cisco-AVPair = "ACS:CiscoSecure-Defined-ACL=#ACSACL#-IP-NOT19-1"
DEFAULT	User-Name == "#ACSACL#-IP-NOT19-1", Cisco-AVPair == "aaa:event=acl-download", Auth-Type := Accept
	Cisco-AVPair = "ip:inacl#1=remark all but one", Cisco-AVPair += "ip:inacl#2=deny ip any host 10.40.0.19", Cisco-AVPair += "ip:inacl#3=permit ip any any"
DEFAULT	User-Name == "#ACSACL#-IP-NOH7-1", Auth-Type := Accept
	Cisco-AVPair = "ip:inacl#1=deny ip any host 10.20.0.17", Cisco-AVPair += "ip:inacl#2=permit ip any any"
0200000000aa	Cleartext-Password := "0200000000aa"
	Cisco-AVPair = "device-traffic-class=voice"
X
cat >radiusd.conf <<'X'
prefix = /usr
name = radiusd
raddbdir = /tmp/rad
libdir = /usr/lib/freeradius
logdir = /tmp/rad
run_dir = /tmp/rad/run
pidfile = /tmp/rad/radiusd.pid
max_request_time = 30
cleanup_delay = 5
max_requests = 4096
log {
	destination = files
	file = /tmp/rad/radius.log
	auth = yes
}
security {
	max_attributes = 200
	reject_delay = 0
	status_server = yes
}
client router {
	ipaddr = 10.9.0.1
	secret = radkey
	require_message_authenticator = yes
}
thread pool {
	start_servers = 4
	max_servers = 8
	min_spare_servers = 2
	max_spare_servers = 4
	max_requests_per_server = 0
}
modules {
	files {
		filename = /tmp/rad/users
	}
	pap {
	}
	mschap {
	}
	detail {
		filename = /tmp/rad/acct/detail
		permissions = 0600
	}
	eap {
		default_eap_type = peap
		timer_expire = 60
		md5 {
		}
		mschapv2 {
		}
		tls-config common {
			private_key_file = /tmp/rad/server.key
			certificate_file = /tmp/rad/server.pem
			ca_file = /tmp/rad/ca.pem
			tls_min_version = "1.2"
			tls_max_version = "1.3"
			fragment_size = 1000
		}
		tls {
			tls = common
		}
		peap {
			tls = common
			default_eap_type = mschapv2
			virtual_server = inner
		}
	}
}
server default {
	listen {
		type = auth
		ipaddr = 10.9.0.2
		port = 1812
	}
	listen {
		type = acct
		ipaddr = 10.9.0.2
		port = 1813
	}
	authorize {
		eap
		files
		pap
	}
	authenticate {
		eap
		Auth-Type PAP {
			pap
		}
	}
	accounting {
		detail
	}
}
server inner {
	authorize {
		mschap
		eap
		files
	}
	authenticate {
		eap
		Auth-Type MS-CHAP {
			mschap
		}
	}
}
X
radius() { ip netns exec srv radiusd -f -d $R >>/tmp/radiusd.out 2>&1 & rad=$!; }
radius
sleep 2
kill -0 $rad 2>/dev/null || { echo "INFRASTRUCTURE: FreeRADIUS does not start"; cat /tmp/radiusd.out radius.log; exit 2; }

# ---------------------------------------------------------------- the hosts
sup() { # EAP-METHOD USER PASSWORD: h1 logs in with it
	unsup
	{
		echo "ctrl_interface=/tmp/ctrl"
		echo "ap_scan=0"
		echo "network={"
		echo " key_mgmt=IEEE8021X"
		echo " eapol_flags=0"
		echo " eap=$1"
		echo " identity=\"$2\""
		case $1 in
		TLS) printf ' ca_cert="%s/ca.pem"\n client_cert="%s/%s.pem"\n private_key="%s/%s.key"\n' $R $R "$2" $R "$2" ;;
		PEAP) printf ' ca_cert="%s/ca.pem"\n phase2="auth=MSCHAPV2"\n password="%s"\n' $R "$3" ;;
		*) echo " password=\"$3\"" ;;
		esac
		echo "}"
	} >/tmp/sup.conf
	ip netns exec h1 wpa_supplicant -Dwired -ieth0 -c/tmp/sup.conf >>/tmp/sup.log 2>&1 &
	sup=$!
	# it takes a link down again on exit that was down when it started
	for i in 1 2 3 4 5 6 7 8 9 10; do wpa ping 2>/dev/null | grep -q PONG && break; sleep 0.5; done
}
sup=
unsup() { [ -z "$sup" ] || { kill "$sup"; wait "$sup"; } 2>/dev/null; sup=; }
wpa() { ip netns exec h1 wpa_cli -p /tmp/ctrl -i eth0 "$@"; }
coa() { # KIND KEY ATTRIBUTES: an answer of the router
	printf '%s\n' "$3" | ip netns exec srv radclient -d /etc/raddb -x -t 2 -r 1 10.9.0.1:3799 "$1" "$2" 2>&1
}
acct() { grep -c -- "$1" $R/acct/detail 2>/dev/null || true; }

cat >/tmp/r.conf <<'X'
router-id 10.10.0.1
vrf definition mgmt
aaa new-model
radius server R1
 address ipv4 10.9.0.2
 key radkey
 timeout 1
 retransmit 1
aaa group server radius RADS
 server name R1
 ip vrf forwarding mgmt
aaa authentication dot1x default group RADS
aaa authorization network default group RADS
aaa accounting dot1x default start-stop group RADS
aaa accounting update newinfo
aaa server radius dynamic-author
 client 10.9.0.2 vrf mgmt server-key coakey
 port 3799
dot1x system-auth-control
firewall
 input-policy drop
ip access-list extended NOH2
 deny ip any host 10.10.0.12
 permit ip any any
ip access-list extended ICMPONLY
 permit icmp any any
ip dhcp pool vlan10
 address range 10.10.0.100 10.10.0.120
bridge 3 protocol ieee
vlan 10
vlan 20
 name servers
vlan 30
vlan 99
interface s0
 vrf forwarding mgmt
 ip address 10.9.0.1 255.255.255.0
interface p1
 switchport mode access
 switchport access vlan 10
 authentication port-control auto
 dot1x pae authenticator
 dot1x timeout tx-period 2
 dot1x timeout quiet-period 5
 authentication timer restart 5
interface p2
 switchport mode access
 switchport access vlan 10
interface p7
 switchport mode access
 switchport access vlan 20
interface p3
 switchport mode access
 switchport access vlan 10
 authentication port-control auto
 authentication violation restrict
 authentication event no-response action authorize vlan 99
 authentication event server dead action authorize vlan 99
 authentication event server alive action reinitialize
 authentication timer restart 5
 dot1x pae authenticator
 dot1x timeout tx-period 1
 dot1x max-reauth-req 1
 mab
interface p4
 switchport mode access
 switchport access vlan 10
 authentication port-control auto
 authentication host-mode multi-auth
 authentication timer restart 5
 mab
interface p5
 ip address 10.50.0.1 255.255.255.0
 authentication port-control auto
 mab
interface p6
 bridge-group 3
 authentication port-control auto
 mab
interface p8
 bridge-group 3
interface vlan10
 ip address 10.10.0.1 255.255.255.0
interface vlan20
 ip address 10.20.0.1 255.255.255.0
interface vlan30
 ip address 10.30.0.1 255.255.255.0
interface vlan99
 ip address 10.99.0.1 255.255.255.0
X
# while /tmp/nofwd exists the router's nft refuses fwd, as on a kernel without nft_fwd_netdev
mkdir -p /tmp/shim
cat >/tmp/shim/nft <<X
#!/bin/sh
[ -e /tmp/nofwd ] && [ "\$*" = "-f -" ] || exec $(command -v nft) "\$@"
in=\$(mktemp); cat >\$in
if grep -q 'fwd to' \$in; then echo "Error: Could not process rule: No such file or directory" >&2; rm \$in; exit 1; fi
$(command -v nft) -f \$in; rc=\$?; rm \$in; exit \$rc
X
chmod +x /tmp/shim/nft
start() {
	PATH=/tmp/shim:$PATH bgprouter -config /tmp/r.conf >>/tmp/router.log 2>&1 &
	pid=$!
	i=0
	until cli "show version" >/dev/null 2>&1 || [ $i -gt 30 ]; do sleep 1; i=$((i + 1)); done
}
trap 'kill $pid $rad $sup ${r9:-} 2>/dev/null; [ "$failed" = 0 ] || { echo "--- router log"; grep -E "WARN|ERROR" /tmp/router.log | tail -40; echo "--- supplicant"; tail -20 /tmp/sup.log; }' EXIT
# h4 and h4b say nothing before their section
ip -n h4 link set eth0 down
start

echo "== closed =="
wait_for 30 "the uncontrolled host works" vlan_is h2 10
check "802.1X is on, nothing is missing" sh -c '! bgprouter cli -c "show dot1x" | grep -q "^%"; bgprouter cli -c "show dot1x" | grep -q "Sysauthcontrol *Enabled"'
ip netns exec h2 timeout 8 tcpdump -lnei eth0 ether src "$(mac 11)" or ether proto 0x888e >/tmp/leak 2>/dev/null &
ip netns exec h1 timeout 8 tcpdump -lnei eth0 >/tmp/leak1 2>/dev/null &
sleep 1
check "a host that does not log in reaches nothing" nowhere h1
check_not "... not even its neighbor" ping1 h1 10.10.0.12
ping1 h2 10.10.0.11 >/dev/null 2>&1
ip netns exec h2 ping -c1 -W1 -b 10.10.0.255 >/dev/null 2>&1
sleep 5
sed -i "/^$/d" /tmp/leak /tmp/leak1 # tcpdump prints an empty line when it is ended
check "its neighbor hears nothing of it, and no EAPOL" test ! -s /tmp/leak
sed "s/^/  ---- the neighbor heard: /" /tmp/leak | head -5
check "it hears identity requests" grep -q "0x888e\|EAPOL" /tmp/leak1
check_not "... and nothing else" sh -c "grep -v '02:00:00:00:00:11 >' /tmp/leak1 | grep -qv '888e\|EAPOL'"
grep -v '888e\|EAPOL' /tmp/leak1 | grep -v '02:00:00:00:00:11 >' | sed "s/^/  ---- it heard: /" | head -5
conf "cdp run" "lldp run"
ip netns exec h1 timeout 40 tcpdump -lnc1 -i eth0 ether proto 0x88cc >/tmp/lldp1 2>/dev/null &
lp=$!
ip netns exec h1 timeout 70 tcpdump -lnc1 -i eth0 ether dst 01:00:0c:cc:cc:cc >/tmp/cdp1 2>/dev/null
wait $lp
check "with lldp run it hears LLDP on the closed port" test -s /tmp/lldp1
check "with cdp run it hears CDP" test -s /tmp/cdp1
check "... and is still shut out" nowhere h1
conf "no cdp run" "no lldp run"
check_not "the switch did not learn its address" sh -c "bridge fdb show dev p1 | grep -q $(mac 11)"

echo "== 802.1X =="
sup TLS laptop
wait_for 20 "EAP-TLS: the port opens" ping1 h1 10.20.0.17
check "... in the VLAN the server names by name" vlan_is h1 20
check_not "... and in no other" vlan_is h1 10
check "the supplicant agrees" sh -c "ip netns exec h1 wpa_cli -p /tmp/ctrl -i eth0 status | grep -q 'EAP state=SUCCESS'"
check "show authentication sessions" has "show authentication sessions" "p1 0200.0000.0011 dot1x DATA Auth "
check "... with user and VLAN" sh -c "bgprouter cli -c 'show authentication sessions mac 0200.0000.0011 details' | tr -s ' ' | grep -A9 'User-Name: laptop' | grep -q 'VLAN: 20'"
check "running-config still has the configured VLAN" sh -c "bgprouter cli -c 'show running-config' | grep -A3 '^interface p1' | grep -q 'access vlan 10'"
wait_for 5 "accounting: a start record" test "$(acct 'Acct-Status-Type = Start')" -ge 1
wpa logoff >/dev/null
wait_for 5 "logoff closes the port" nowhere h1
wait_for 5 "... with a stop record that has the traffic" sh -c "grep -A12 'Acct-Status-Type = Stop' $R/acct/detail | grep -q 'laptop'; grep -A25 'Acct-Status-Type = Stop' $R/acct/detail | grep -Eq 'Acct-Input-Packets = [1-9]'"
sup PEAP alice wonderland
wait_for 20 "PEAP: the port opens in VLAN 20" vlan_is h1 20
sup PEAP alice wrong
ip -n h1 link set eth0 down; sleep 1; ip -n h1 link set eth0 up
check "a new link closes the port" nowhere h1
sleep 8
check "a wrong password stays out" nowhere h1
# the host is refused again every 6 s; while it tries, the session says Running
wait_for 12 "... and the reason shows" has "show authentication sessions interface p1 details" "Refused because: rejected by the server|Authc Failed"
sup MD5 carol nowhere
wait_for 25 "a VLAN that does not exist refuses the host" grep -q "authorization failed.*user=carol.*77" /tmp/router.log
check "... and it stays out" nowhere h1
sup MD5 bob builder
wait_for 25 "MD5, no VLAN from the server: the port's own" vlan_is h1 10
check_not "... not VLAN 20" vlan_is h1 20

echo "== another host on the port =="
ip -n h1 link add mv1 link eth0 type macvlan mode bridge
ip -n h1 link set mv1 address "$(mac 66)"
conf "interface p1" "authentication violation restrict"
wait_for 25 "after a changed setting the host logs in again" vlan_is h1 10
ip netns add h1b; ip -n h1 link set mv1 netns h1b; ip -n h1b link set mv1 up; addrs h1b mv1 66
check "a second host does not get in with the first" nowhere h1b
wait_for 5 "... and is logged" grep -q "security violation, host refused.*0200.0000.0066" /tmp/router.log
check "... the first one stays" vlan_is h1 10

echo "== MAC authentication bypass =="
wait_for 30 "a known MAC address gets in, in VLAN 10" vlan_is h3 10
check "Filter-Id: the list lets the rest through" ping1 h3 10.10.0.1
check_not "... and stops what it names" ping1 h3 10.10.0.12
ip -n h3 link set eth0 down; ip -n h3 link set eth0 address "$(mac 73)"; ip -n h3 link set eth0 up
wait_for 40 "an unknown one lands in the guest VLAN" vlan_is h3 99
check_not "... only there" vlan_is h3 10
check "... which shows" has "show authentication sessions interface p3" "0200.0000.0073 .*Auth \(guest\)"
ip -n h3 link set eth0 down; ip -n h3 link set eth0 address "$(mac 13)"; ip -n h3 link set eth0 up
wait_for 30 "the known one again" vlan_is h3 10

echo "== an open port with an access list for hosts that are not logged in =="
conf "ip access-list extended PRE" "permit icmp any host 10.10.0.12" "interface p3" "authentication open" "ip access-group PRE in"
wait_for 40 "a host with a list from the server is held to that one only" vlan_is h3 10
check_not "... which still stops what it names" ping1 h3 10.10.0.12
conf "ip access-list extended OTHER" "permit ip any any"
check "... also after the firewall is loaded again" vlan_is h3 10
ip -n h3 link set eth0 down; ip -n h3 link set eth0 address "$(mac 73)"; ip -n h3 link set eth0 up
wait_for 40 "a host without one is in the guest VLAN" has "show authentication sessions interface p3" "0200.0000.0073 .*Auth \(guest\)"
check_not "... and held to the port's list" vlan_is h3 99
check "... which counts it" sh -c "nft list table bridge bgprouter | grep 'bridge ip PRE implicit deny' | grep -Eq 'packets [1-9]'"
conf "interface p3" "no ip access-group PRE in"
wait_for 40 "without the list it gets through" vlan_is h3 99
conf "interface p3" "no authentication open" "no ip access-list extended PRE" "no ip access-list extended OTHER"
ip -n h3 link set eth0 down; ip -n h3 link set eth0 address "$(mac 13)"; ip -n h3 link set eth0 up
wait_for 40 "a closed port again" vlan_is h3 10
check_not "no set of hosts is left" sh -c "nft list ruleset | grep -q dot1x4"

echo "== many hosts on a port, access list entries from the server =="
ip -n h4 link set eth0 up
wait_for 30 "the known host gets in" vlan_is h4 10
check_not "ip:inacl entries, in the order of their numbers" ping1 h4 10.10.0.12
check_not "the unknown one behind the same port does not" vlan_is h4b 10
check "both are listed" sh -c "bgprouter cli -c 'show authentication sessions interface p4' | grep -c '0200.0000.00[14]4' | grep -qx 2"

echo "== access lists from the server next to queues for received traffic =="
# received packets leave the port for their queues and come back behind its ingress hook:
# the list must have seen them before, whichever of the two was there first
conf "class-map match-any IQ" "match dscp ef" "policy-map INQ" "class IQ" "bandwidth 1000" "class class-default" "fair-queue"
queued_in() { tc -s qdisc show dev "ifb-$1" 2>/dev/null | grep -A1 ' root ' | grep -Eq 'Sent [1-9]'; }
conf "interface p4" "service-policy input INQ"
wait_for 20 "the queues came after the login" sh -c 'ip link show ifb-p4'
wait_for 20 "the host still gets through" vlan_is h4 10
wait_for 5 "... through the queues" queued_in p4
check_not "... and its list still stops what it names" ping1 h4 10.10.0.12
ip -n h4 link set eth0 down; sleep 1; ip -n h4 link set eth0 up
wait_for 30 "the login came after the queues" vlan_is h4 10
check_not "... the list stops what it names" ping1 h4 10.10.0.12
conf "interface p4" "no service-policy input INQ"
wait_for 20 "the queues are gone" sh -c '! ip link show ifb-p4'
check "the host still gets through" vlan_is h4 10
check_not "... held to its list" ping1 h4 10.10.0.12
# a kernel without nftables' fwd (the wrapper refuses it): no queues, but the list holds
touch /tmp/nofwd
conf "interface p4" "service-policy input INQ"
wait_for 20 "a kernel that cannot do both: show gives the reason" sh -c 'bgprouter cli -c "show policy-map interface p4" | tee /dev/stderr | grep -q "queues not in place:.*access control need.*nft_fwd_netdev"'
check_not "... no queues, no redirect" sh -c 'ip link show ifb-p4 || tc filter show dev p4 ingress | grep mirred'
check "... the other rules are loaded" nft list table inet bgprouter_qos
check "... the host gets through" vlan_is h4 10
check_not "... held to its list" ping1 h4 10.10.0.12
rm /tmp/nofwd
wait_for 30 "with fwd the queues come by themselves" sh -c 'tc class show dev ifb-p4 | grep -q "4246:100 "'
check_not "... and the list holds" ping1 h4 10.10.0.12
conf "interface p4" "no service-policy input INQ"
conf "no policy-map INQ" "no class-map match-any IQ"

echo "== a phone and a PC =="
ip -n h4 link add voice link eth0 type vlan id 30
ip -n h4 link set voice address "$(mac aa)"
ip -n h4 link set voice up
ip -n h4 addr add 10.30.0.14/24 dev voice
conf "interface p4" "switchport voice vlan 30" "authentication host-mode multi-domain" "authentication violation restrict"
ip -n h4b link set mv1 down
wait_for 40 "the phone works in the voice VLAN" ping1 h4 10.30.0.1
wait_for 30 "the PC in the data VLAN" vlan_is h4 10
check "domains" sh -c "bgprouter cli -c 'show authentication sessions interface p4' | tr -s ' ' | grep -q '0200.0000.00aa mab VOICE Auth'"
ip -n h4 link set voice address "$(mac 14)"
check_not "the PC does not get into the voice VLAN" ping1 h4 10.30.0.1
ip -n h4 link set voice down

echo "== a routed port and a bridge group =="
wait_for 20 "routed port: the known host gets in" ping1 h5 10.50.0.1
check "its list lets ping through to other networks" ping1 h5 10.10.0.1
ip netns exec h5 sh -c 'echo x | nc -w1 10.50.0.1 22' >/dev/null 2>&1
wait_for 3 "... and counts what it drops" sh -c "nft list table netdev bgprouter_dot1x | grep 'ICMPONLY implicit deny' | grep -Eq 'packets [1-9]'"
ip -n h5 link set eth0 down; ip -n h5 link set eth0 address "$(mac 75)"; ip -n h5 link set eth0 up
sleep 3
check_not "an unknown one does not" ping1 h5 10.50.0.1
# a second router behind the closed port wants the group's address
conf "interface p5" "standby 1 ip 10.50.0.254" "standby 1 preempt" "authentication violation restrict" # it has two MAC addresses
cat >/tmp/r2.conf <<'X'
router-id 10.50.0.3
api socket /tmp/r2.sock
interface eth0
 ip address 10.50.0.3 255.255.255.0
 standby 1 ip 10.50.0.254
 standby 1 priority 200
 standby 1 preempt
X
ip netns exec h5 unshare -m sh -c 'mount -t tmpfs t /run; mount -t tmpfs t /var/lib; exec bgprouter -config /tmp/r2.conf' >/tmp/r2.log 2>&1 &
r2=$!
active() { bgprouter cli ${2:-} -c "show standby brief" | awk '$2 == 1 {print $5}' | grep -qix "$1"; }
wait_for 40 "HSRP: the other router thinks it is active" active Active "-a /tmp/r2.sock"
wait_for 45 "... and so does this one" active Active
sleep 5
check "... which hears nothing of a better one on a closed port" active Active
conf "interface p5" "no authentication port-control"
wait_for 60 "... but does on an open one" active Standby
kill $r2; wait $r2 2>/dev/null
conf "interface p5" "no standby 1" "no authentication violation" "authentication port-control auto"
wait_for 20 "bridge group: the known host gets in" ping1 h6 10.40.0.18
check_not "... with a downloadable access list, which refuses one address" ping1 h6 10.40.0.19
check "... and is shown by its name" has "show authentication sessions interface p6 details" 'ACSACL#-IP-NOT19-1 .downloaded'
ip -n h6 link set eth0 down; ip -n h6 link set eth0 address "$(mac 76)"; ip -n h6 link set eth0 up
sleep 3
check_not "an unknown one does not" ping1 h6 10.40.0.18

echo "== an interface that goes away and comes back =="
# the new device has no programs yet: nothing may cross before it is closed
renew() { # NS PORT MAC
	ip link del "$2"
	ip link add "$2" address "$(portmac "$2")" type veth peer name eth0 netns "$1"
	ip -n "$1" link set eth0 address "$3"
	ip -n "$1" link set eth0 up
}
ip netns exec h8 timeout 60 tcpdump -lnei eth0 ether src "$(mac 76)" >/tmp/leak6 2>/dev/null &
dump=$!
sleep 1
for i in 1 2 3 4 5; do
	renew h6 p6 "$(mac 76)"
	ip -n h6 addr add 10.40.0.16/24 dev eth0
	ip netns exec h6 sh -c 'for n in $(seq 40); do ping -c1 -W1 -w1 -b 10.40.0.255 >/dev/null 2>&1 & sleep 0.1; done; wait'
done
kill $dump; wait $dump 2>/dev/null
sed -i "/^$/d" /tmp/leak6
check "bridge group: a host without access never gets a frame across" test ! -s /tmp/leak6
head -3 /tmp/leak6 | sed "s/^/  ---- it got across: /"
check "... although the port is up again" sh -c "ip link show p6 | grep -q 'state UP'"
renew h6 p6 "$(mac 16)"
ip -n h6 addr add 10.40.0.16/24 dev eth0
wait_for 20 "the known host gets in on the new device" ping1 h6 10.40.0.18
renew h5 p5 "$(mac 15)"
ip -n h5 addr add 10.50.0.2/24 dev eth0
ip -n h5 route add default via 10.50.0.1
wait_for 30 "routed port: the same" ping1 h5 10.50.0.1
renew h3 p3 "$(mac 13)"
addrs h3 eth0 13
ip -n h5 link set eth0 down; ip -n h5 link set eth0 address "$(mac 75)"; ip -n h5 link set eth0 up # the stranger again
wait_for 40 "switch port: the same, in its VLAN" vlan_is h3 10
check "... all under control" sh -c "for p in p3 p5 p6; do tc filter show dev \$p ingress | grep -q bgprouter_1x || exit 1; done"

echo "== CoA and Disconnect (radclient) =="
h1id='Calling-Station-Id = "02-00-00-00-00-11"'
check "a new VLAN" sh -c "[ -n \"$(coa coa coakey "$h1id
Tunnel-Type = VLAN
Tunnel-Medium-Type = IEEE-802
Tunnel-Private-Group-Id = \"20\"" | grep -o 'CoA-ACK' | head -1)\" ]"
check "... takes effect at once" vlan_is h1 20
check_not "... and the old one ends" vlan_is h1 10
out=$(coa coa coakey "$h1id
Tunnel-Type = VLAN
Tunnel-Medium-Type = IEEE-802
Tunnel-Private-Group-Id = \"77\"")
check "a VLAN that does not exist is refused" sh -c "echo '$out' | grep -q CoA-NAK"
check "... and changes nothing" vlan_is h1 20
check "before a new access list the host reaches h7" ping1 h1 10.20.0.17
out=$(coa coa coakey "$h1id
Cisco-AVPair = \"ACS:CiscoSecure-Defined-ACL=#ACSACL#-IP-NOH7-1\"")
check "a downloadable access list is accepted" sh -c "echo '$out' | grep -q CoA-ACK"
check_not "... and in force" ping1 h1 10.20.0.17
check "... with the rest open" vlan_is h1 20
out=$(coa coa coakey "$h1id
Cisco-AVPair = \"ACS:CiscoSecure-Defined-ACL=#ACSACL#-IP-NONE-1\"")
check "one that the server does not have is refused" sh -c "echo '$out' | grep -q CoA-NAK"
check_not "... and the one before stays" ping1 h1 10.20.0.17
out=$(coa disconnect coakey 'Calling-Station-Id = "02-00-00-00-00-99"')
check "an unknown host: no session" sh -c "echo '$out' | grep -q 'Session-Context-Not-Found\|Error-Cause = 503'"
out=$(coa disconnect wrongkey "$h1id")
check_not "a wrong key gets no answer" sh -c "echo '$out' | grep -q 'Received Disconnect'"
check "... and ends nothing" vlan_is h1 20
unsup
out=$(coa disconnect coakey "$h1id")
check "Disconnect is accepted" sh -c "echo '$out' | grep -q Disconnect-ACK"
check "... and closes the port" nowhere h1
wait_for 5 "... with the reason in the stop record" grep -q "Acct-Terminate-Cause = Admin-Reset" $R/acct/detail
sup MD5 alice wonderland
wait_for 30 "the host logs in again" vlan_is h1 20
n=$(grep -c "Login OK.*alice" $R/radius.log)
out=$(coa coa coakey "$h1id
Cisco-AVPair = \"subscriber:command=reauthenticate\"")
check "reauthenticate is accepted" sh -c "echo '$out' | grep -q CoA-ACK"
wait_for 10 "... the host logs in anew" sh -c "[ \$(grep -c 'Login OK.*alice' $R/radius.log) -gt $n ]"
check "... and never lost its access" vlan_is h1 20
changes=$(cat /sys/class/net/p1/carrier_changes)
out=$(coa coa coakey "$h1id
Cisco-AVPair = \"subscriber:command=bounce-host-port\"")
check "bounce-host-port is accepted" sh -c "echo '$out' | grep -q CoA-ACK"
wait_for 40 "... the link went down and up, and the host logged in" sh -c "[ \$(cat /sys/class/net/p1/carrier_changes) -ge $((changes + 2)) ] && ip netns exec h1 ping -c1 -W1 10.20.0.1"

echo "== periodic re-authentication =="
n=$(grep -c "Login OK.*alice" $R/radius.log)
conf "interface p1" "authentication periodic" "authentication timer reauthenticate 5"
wait_for 30 "the host is back" vlan_is h1 20
ip netns exec h1 ping -i 0.1 -c 150 10.20.0.17 >/tmp/reauth.ping 2>&1
check "it logs in every 5 seconds" sh -c "[ \$(grep -c 'Login OK.*alice' $R/radius.log) -ge $((n + 3)) ]"
echo "  ---- $(grep loss /tmp/reauth.ping)"
check "... without losing a packet" grep -q " 0% packet loss" /tmp/reauth.ping
conf "interface p1" "no authentication periodic" "no authentication timer reauthenticate"
wait_for 30 "the host is back" vlan_is h1 20

echo "== the router dies, and starts again =="
cli "write memory" >/dev/null 2>&1
id=$(cli "show authentication sessions interface p1 details" | grep "Common Session ID")
n=$(grep -c "Login OK.*alice" $R/radius.log)
ip netns exec h1 ping -i 0.1 -c 200 10.20.0.17 >/tmp/crash.ping 2>&1 &
pinger=$!
sleep 1
kill -KILL $pid; wait $pid 2>/dev/null
check "a crash: the authorized host keeps working" ping1 h1 10.20.0.17
check "... a stranger still does not get in" nowhere h1b
check_not "... nor on the routed port" ping1 h5 10.50.0.1
start
wait $pinger
echo "  ---- $(grep loss /tmp/crash.ping)"
check "crash and start cost it no packet" grep -q " 0% packet loss" /tmp/crash.ping
check "the session goes on" test "$(cli "show authentication sessions interface p1 details" | grep "Common Session ID")" = "$id"
check "... without a new login" test "$(grep -c "Login OK.*alice" $R/radius.log)" = "$n"
check "the MAB host's access list is there again" sh -c "nft list table netdev bgprouter_dot1x | grep -q $(mac 13)"
check_not "... and holds" ping1 h3 10.10.0.12
ip netns exec h1 ping -i 0.1 -c 200 10.20.0.17 >/tmp/stop.ping 2>&1 &
pinger=$!
sleep 1
kill -TERM $pid; wait $pid 2>/dev/null
check "stopped: a stranger does not get in" nowhere h1b
start
wait $pinger
echo "  ---- $(grep loss /tmp/stop.ping)"
check "an orderly restart costs it no packet" grep -q " 0% packet loss" /tmp/stop.ping
kill -KILL $pid; wait $pid 2>/dev/null
unsup
ip -n h1 link set eth0 down; ip -n h1 link set eth0 up; sleep 1
start
check "a link that changed while the router was away: the session is over" nowhere h1
sup MD5 alice wonderland
wait_for 30 "the host logs in" vlan_is h1 20
kill -KILL $pid; wait $pid 2>/dev/null
echo "  ---- the router stays away for 125 s"
sleep 100
check "after 100 s the host still works" ping1 h1 10.20.0.17
sleep 25
check_not "after 125 s the port has closed by itself" ping1 h1 10.20.0.17
check_not "... the others too" ping1 h3 10.10.0.1
start
wait_for 10 "the start opens it again" vlan_is h1 20

echo "== no RADIUS server =="
kill $rad; wait $rad 2>/dev/null
check "who is in stays in" vlan_is h1 20
ip -n h3 link set eth0 down; ip -n h3 link set eth0 up
wait_for 40 "a new host lands in the critical VLAN" vlan_is h3 99
check "... which shows" has "show authentication sessions interface p3" "Auth \(critical\)"
ip -n h4 link set eth0 down; ip -n h4 link set eth0 up
sleep 6
check "without that setting it stays out" nowhere h4
radius
wait_for 60 "the server is back: the host is authenticated and moves to VLAN 10" vlan_is h3 10
wait_for 30 "the other one gets in too" vlan_is h4 10

echo "== with DHCP snooping and ARP inspection =="
conf "ip dhcp snooping" "ip dhcp snooping vlan 10" "ip arp inspection vlan 10"
cat >/tmp/dhcp.sh <<'X'
#!/bin/sh
case $1 in
deconfig) ip addr flush dev "$interface" scope global ;;
bound | renew) ip addr replace "$ip/${mask:-24}" dev "$interface" ;;
esac
X
chmod +x /tmp/dhcp.sh
lease() { ip netns exec "$1" udhcpc -i eth0 -n -q -f -t 5 -T 1 -s /tmp/dhcp.sh; }
conf "interface p3" "no authentication event no-response action authorize vlan" "no authentication event server dead action authorize"
ip -n h3 link set eth0 down; ip -n h3 link set eth0 address "$(mac 73)"; ip -n h3 link set eth0 up
check_not "a host that is not authorized gets no lease" lease h3
check "... and leaves no binding" hasnt "show ip dhcp snooping binding" "0200.0000.0073|02:00:00:00:00:73"
ip -n h3 link set eth0 down; ip -n h3 link set eth0 address "$(mac 13)"; ip -n h3 link set eth0 up
wait_for 40 "an authorized one gets a lease" lease h3
wait_for 5 "... and a binding" has "show ip dhcp snooping binding" "10\.10\.0\.1[0-9][0-9] .*p3"
check "... which the host uses" sh -c "ip -n h3 addr show dev eth0 | grep -q '10\.10\.0\.1[0-9][0-9]/'"
check "... and works" ping1 h3 10.10.0.1
ip -n h3 addr add 10.10.0.50/24 dev eth0
check_not "... from no other address" ip netns exec h3 ping -c1 -W1 -I 10.10.0.50 10.10.0.1
if nft add table bridge probe 2>/dev/null; then
	nft delete table bridge probe
	conf "interface p3" "switchport port-security" "switchport port-security violation restrict"
	wait_for 30 "port security on top: the host works" ping1 h3 10.10.0.1
	wait_for 5 "... and is the secure address" has "show port-security address" "0200.0000.0013"
	conf "interface p3" "no switchport port-security violation" "no switchport port-security"
else
	echo "  SKIP port security: this kernel has no nftables bridge family (lab/dot1x/vm.sh has)"
fi
conf "no ip dhcp snooping" "no ip dhcp snooping vlan 10" "no ip arp inspection vlan 10"

echo "== a private VLAN port =="
conf "vlan 100" "private-vlan primary" "private-vlan association 101" "vlan 101" "private-vlan isolated" \
	"interface vlan100" "ip address 10.100.0.1 255.255.255.0" "private-vlan mapping 101" \
	"interface p7" "no switchport access vlan" "switchport mode private-vlan host" "switchport private-vlan host-association 100 101" \
	"interface p3" "no switchport access vlan" "switchport mode private-vlan host" "switchport private-vlan host-association 100 101"
ip -n h3 addr add 10.100.0.13/24 dev eth0
ip -n h7 addr add 10.100.0.17/24 dev eth0
wait_for 20 "the uncontrolled port reaches the gateway" ping1 h7 10.100.0.1
wait_for 40 "the authorized host too" ping1 h3 10.100.0.1
check_not "... but not its isolated neighbor" ping1 h3 10.100.0.17
ip -n h3 link set eth0 down; ip -n h3 link set eth0 address "$(mac 73)"; ip -n h3 link set eth0 up
sleep 4
check_not "a host that is not authorized reaches nobody" ping1 h3 10.100.0.1
ip -n h3 link set eth0 down; ip -n h3 link set eth0 address "$(mac 13)"; ip -n h3 link set eth0 up
wait_for 40 "the authorized one is back" ping1 h3 10.100.0.1
conf "interface p3" "no switchport private-vlan host-association" "switchport mode access" "switchport access vlan 10" \
	"interface p7" "no switchport private-vlan host-association" "switchport mode access" "switchport access vlan 20"
wait_for 40 "an access port again: the host is in VLAN 10" vlan_is h3 10

echo "== the router logs in itself =="
cat ca.pem edge.pem edge.key >edge-bundle.pem
conf "interface p9" "switchport mode access" "switchport access vlan 10" "dot1x pae authenticator" "dot1x timeout tx-period 5" \
	"dot1x timeout quiet-period 5" "authentication timer restart 5" "authentication port-control auto"
cat >/tmp/r9.conf <<'X'
router-id 192.0.2.9
api socket /tmp/r9.sock
crypto pki trustpoint UPLINK
 enrollment terminal
dot1x credentials PEAP
 username router9
 password up link
 anonymous-id anonymous
dot1x credentials CERT
 username edge
eap profile PEAP
 method peap
 pki-trustpoint UPLINK
eap profile CERT
 method tls
 pki-trustpoint UPLINK
interface eth0
 ip address 10.10.0.39 255.255.255.0
 ip address 10.20.0.39 255.255.255.0 secondary
 dot1x pae supplicant
 dot1x credentials PEAP
 dot1x supplicant eap profile PEAP
 dot1x timeout start-period 3
 dot1x timeout held-period 5
X
r9start() {
	ip netns exec r9 unshare -m sh -c 'mount -t tmpfs t /run; mkdir -p /tmp/r9lib; mount --bind /tmp/r9lib /var/lib; exec bgprouter -config /tmp/r9.conf' >>/tmp/r9.log 2>&1 &
	r9=$!
	i=0
	until bgprouter cli -a /tmp/r9.sock -c "show version" >/dev/null 2>&1 || [ $i -gt 30 ]; do sleep 1; i=$((i + 1)); done
}
r9conf() { { echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli -a /tmp/r9.sock >/tmp/conf.out 2>&1; if grep '^% ' /tmp/conf.out | grep -qv 'running configuration differs'; then bad "configuration: $*"; cat /tmp/conf.out; fi; }
r9has() { bgprouter cli -a /tmp/r9.sock -c "show dot1x supplicant" | tr -s ' ' | grep -Eq -- "$1"; }
: >/tmp/r9.log
r9start
wait_for 15 "without a CA it does not trust the server" r9has "Problem = trustpoint UPLINK has no CA"
check "... and stays out" nowhere r9
bgprouter cli -a /tmp/r9.sock -c "crypto pki import UPLINK pem url $R/edge-bundle.pem" -c "write memory" >/tmp/import.out 2>&1
wait_for 30 "PEAP: it gets in, in the VLAN the server names" vlan_is r9 20
check "... in no other" sh -c "! ip netns exec r9 ping -c1 -W1 10.10.0.1"
check "show dot1x supplicant" r9has "State = authenticated"
check "... with the server it talked to" r9has "Server certificate = CN=server"
check "the switch side shows the name outside of the tunnel" has "show authentication sessions interface p9 details" "User-Name: (anonymous|router9)"
check_not "the password is in no log and not in show running-config" sh -c "grep -q 'up link' /tmp/r9.log || bgprouter cli -a /tmp/r9.sock -c 'show running-config' | grep -q 'up link'"
r9conf "interface eth0" "dot1x credentials CERT" "dot1x supplicant eap profile CERT"
wait_for 30 "EAP-TLS with its certificate: the port's own VLAN" vlan_is r9 10
check "... over TLS 1.3" r9has "TLS = TLS 1.3"
bgprouter cli -a /tmp/r9.sock -c "write memory" >/dev/null 2>&1
ip netns exec r9 ping -i 0.2 10.10.0.1 >/tmp/r9.ping 2>&1 & pg=$!
kill -TERM $r9; wait $r9 2>/dev/null; r9start
wait_for 20 "after a restart it logs in again" r9has "State = authenticated"
kill -INT $pg; wait $pg 2>/dev/null
check "the port stayed open while it restarted" has "show authentication sessions interface p9" "0200.0000.0019 dot1x DATA Auth"
tail -3 /tmp/r9.ping | sed "s/^/  ---- /"
ip link set p9 down; sleep 2; ip link set p9 up
wait_for 40 "a new link: it logs in again" vlan_is r9 10
r9conf "dot1x credentials PEAP" "password wrong" "interface eth0" "dot1x credentials PEAP" "dot1x supplicant eap profile PEAP"
wait_for 40 "a wrong password: the reason shows" r9has "Problem = .*(wrong password|refused)"
wait_for 10 "... and the port closes" nowhere r9
r9conf "dot1x credentials PEAP" "password up link"
wait_for 40 "the right one again" vlan_is r9 20
r9conf "interface eth0" "no dot1x pae supplicant"
wait_for 5 "without the command it logs off" nowhere r9
check_not "no panic" grep -q panic /tmp/r9.log
grep -E "WARN|ERROR" /tmp/r9.log | tail -8 | sed "s/^/  ---- /"
kill $r9; wait $r9 2>/dev/null
conf "interface p9" "no authentication port-control" "no dot1x pae authenticator"

echo "== critical VLAN for hosts that are in =="
conf "interface p1" "authentication event server dead action reinitialize vlan 99" "authentication event server dead action authorize vlan 99" "authentication event server alive action reinitialize" \
	"authentication critical recovery delay 1500"
wait_for 30 "the host is in" vlan_is h1 20
kill $rad; wait $rad 2>/dev/null
cli "dot1x re-authenticate interface p1" >/dev/null
wait_for 40 "no server answers: it is moved to the critical VLAN" vlan_is h1 99
radius
wait_for 90 "a server is back: it logs in again" vlan_is h1 20
conf "no authentication critical recovery delay" "interface p1" "no authentication event server dead action reinitialize vlan" "no authentication event server dead action authorize" "no authentication event server alive action reinitialize"
wait_for 40 "as before" vlan_is h1 20

echo "== err-disabled =="
conf "interface p1" "no authentication violation"
wait_for 30 "the host is back" vlan_is h1 20
ip netns exec h1b ping -c1 -W1 10.10.0.1 >/dev/null 2>&1
wait_for 5 "a second host takes the port down" sh -c "ip link show p1 | grep -q 'state DOWN'"
check "... which shows" has "show dot1x interface p1" "err-disabled since .*0200.0000.0066"
check "... in show interfaces status err-disabled too" has "show interfaces status err-disabled" "p1 .*security-violation"
ip -n h1b link set mv1 down
cli "write memory" >/dev/null 2>&1
kill -KILL $pid; wait $pid 2>/dev/null; start
check "a restart does not bring it back" sh -c "ip link show p1 | grep -q 'state DOWN'"
cli "clear authentication sessions interface p1" | sed "s/^/  ---- /"
wait_for 30 "clear authentication sessions does" vlan_is h1 20
down1() { ip link show p1 | grep -q 'state DOWN'; }
again() { ip -n h1b link set mv1 up; ip netns exec h1b ping -c1 -W1 10.10.0.1 >/dev/null 2>&1; wait_for 5 "down once more" down1; ip -n h1b link set mv1 down; }
again
cli "clear errdisable interface p1" | sed "s/^/  ---- /"
wait_for 30 "clear errdisable brings it back" vlan_is h1 20
conf "errdisable recovery cause security-violation" "errdisable recovery interval 30"
again
check "it is on the timer" has "show errdisable recovery" "p1 security-violation [1-3]"
wait_for 70 "errdisable recovery brings it back" vlan_is h1 20
conf "no errdisable recovery cause security-violation" "no errdisable recovery interval"

echo "== taking it away =="
conf "interface p3" "authentication port-control force-unauthorized"
check "force-unauthorized: nobody" nowhere h3
conf "interface p3" "no authentication port-control"
wait_for 10 "open again without port-control" vlan_is h3 10
check "... the list of the server is gone" ping1 h3 10.10.0.12
conf "no dot1x system-auth-control" "interface p4" "no authentication port-control" "interface p5" "no authentication port-control" "interface p6" "no authentication port-control"
wait_for 10 "without system-auth-control the 802.1X port is open, as on IOS" vlan_is h1 10
wait_for 5 "... with a warning" has "show dot1x" "p1: open, because 802.1X is off"
check "every host works" sh -c "ip netns exec h6 ping -c1 -W1 10.40.0.18 && ip netns exec h5 ping -c1 -W1 10.50.0.1"
check_not "no program is left on a port" sh -c "for p in p1 p3 p4 p5 p6; do tc filter show dev \$p ingress; tc filter show dev \$p egress; done | grep -q bgprouter_1x"
check_not "no table is left" sh -c "nft list tables | grep -q dot1x"
check "no session file is left" test ! -e /run/bgprouter/dot1x-sessions.json
check_not "no panic, nothing left uncontrolled" grep -E "panic|cannot be controlled|not under control" /tmp/router.log
echo "passed: $pass  failed: $failed"
[ "$failed" = 0 ]

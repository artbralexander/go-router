#!/bin/sh
# Subscriber sessions with real hosts and FreeRADIUS, in an isolated router container
# (lab/subscriber/verify.sh).
#
#   router: bgprouter; input-policy accept: only the sessions keep strangers out
#   srv --s0     10.9.0.2: FreeRADIUS, radclient, iperf3
#   sw  --p1     an access switch (a bridge); p1 is 10.20.0.1/24, 2001:db8:20::1/64,
#                l2-connected, DHCP and first packet
#        d1      DHCP                             u1, u2  fixed addresses .11 and .12
#        x1      refused by the server            fl      invents hosts
#   sw3 --p3     10.22.0.1/24, l2-connected, DHCP only: d3 (DHCP), u3 (a fixed address)
#   cpe --p2     10.21.0.1/24, routed: r1 and r2 (10.77.0.11, .12) behind the router cpe
#   many --p4    10.64.0.1/16 (section scale)
set -u
pass=0
failed=0
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; failed=$((failed + 1)); evidence; }
evidence() {
	[ "$failed" -le 8 ] || return
	{ grep subscribers /tmp/router.log | tail -${LOGLINES:-10}; tail -3 /tmp/rad/radius.log; nft list flowtables; cli "show subscriber session detail"; cli "show subscriber session"; } 2>&1 | grep -v '^$' | sed 's/^/     | /' | head -${EVIDENCE:-90}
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
conf() {
	{ echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } | bgprouter cli >/tmp/conf.out 2>&1
	if grep '^% ' /tmp/conf.out | grep -qv 'running configuration differs'; then bad "configuration: $*"; cat /tmp/conf.out; fi
}
start() {
	bgprouter -config /tmp/r.conf >>/tmp/router.log 2>&1 &
	pid=$!
	i=0
	until cli "show version" >/dev/null 2>&1 || [ $i -gt 30 ]; do sleep 1; i=$((i + 1)); done
}
on() { ip netns exec "$@"; }
ping1() { on "$1" ping -c1 -W1 "$2"; }
cold() { ip -n "$1" neigh flush all; ip -n "$1" -6 neigh flush all; } >/dev/null 2>&1
session() { has "show subscriber session" "^IP $1 "; } # INTERFACE HOST ...
nosession() { ! session "$1"; }
detail() { cli "show subscriber session identifier mac-address $1"; }
acct() { awk -v RS= "/Acct-Status-Type = $1/ && /$2/" /tmp/rad/acct/detail 2>/dev/null; } # KIND TEXT
nacct() { acct "$1" "$2" | grep -c Acct-Status-Type; }
coa() { # KIND ATTRIBUTES
	printf '%s\n' "$2" | on srv radclient -d /etc/raddb -x -t 3 -r 1 10.9.0.1:3799 "$1" coakey 2>&1
}
# kbit HOST [-R]: what a host gets through in 3 s after a start of 2
kbit() { h_=$1; shift; on "$h_" iperf3 -c 10.9.0.2 -t 3 -O 2 -f k "$@" 2>&1 | awk '/receiver/ {for (i = 2; i <= NF; i++) if ($i ~ /bits/) print int($(i-1))}'; }
speed() { # NAME LOW HIGH HOST [-R]
	n_=$1 lo_=$2 hi_=$3; shift 3
	k_=$(kbit "$@"); k_=${k_:-0}
	[ "$k_" -ge "$lo_" ] && [ "$k_" -le "$hi_" ] && ok "$n_: $k_ kbit/s" || bad "$n_: $k_ kbit/s, not $lo_ to $hi_"
}

for n in srv sw sw3 cpe r1 r2 many; do ip netns add $n; ip -n $n link set lo up; done
port() { ip link add "$1" type veth peer name "$3" netns "$2"; ip -n "$2" link set "$3" up; } # PORT NS DEV
port s0 srv eth0
ip link set s0 up # the router turns on the ports that it closes
port p1 sw uplink
port p3 sw3 uplink
port p2 cpe wan
port p4 many eth0
on many sysctl -qw net.ipv6.conf.eth0.disable_ipv6=1
for n in sw sw3; do
	ip -n $n link add dev swbr type bridge
	on $n sysctl -qw net.ipv6.conf.swbr.disable_ipv6=1
	ip -n $n link set dev swbr up; ip -n $n link set dev uplink master swbr
done
host() { # NS SWITCH MAC [ADDRESS GATEWAY]
	ip netns add "$1"; ip -n "$1" link set lo up
	ip -n "$2" link add "$1" type veth peer name eth0 netns "$1"
	ip -n "$2" link set dev "$1" up master swbr
	ip -n "$1" link set eth0 address "02:00:00:00:00:$3" up
	[ -z "${4:-}" ] || { ip -n "$1" addr add "$4/24" dev eth0; ip -n "$1" route add default via "$5"; }
}
host d1 sw 01
host u1 sw 11 10.20.0.11 10.20.0.1
host u2 sw 12 10.20.0.12 10.20.0.1
host x1 sw 66 10.20.0.66 10.20.0.1
host fl sw 99
on fl sysctl -qw net.ipv6.conf.eth0.disable_ipv6=1
host d3 sw3 03
host u3 sw3 13 10.22.0.13 10.22.0.1
ip -n srv addr add 10.9.0.2/24 dev eth0
ip -n srv route add default via 10.9.0.1
ip -n cpe addr add 10.21.0.2/24 dev wan; ip -n cpe route add default via 10.21.0.1
on cpe sysctl -qw net.ipv4.ip_forward=1
for n in 1 2; do
	ip -n cpe link add l$n type veth peer name eth0 netns r$n; ip -n cpe link set l$n up; ip -n r$n link set eth0 up
	ip -n cpe addr add 10.77.0.$((n * 4 - 3 + 128))/30 dev l$n
	ip -n r$n addr add 10.77.0.$((n * 4 - 2 + 128))/30 dev eth0; ip -n r$n route add default via 10.77.0.$((n * 4 - 3 + 128))
done
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

# ---------------------------------------------------------------- FreeRADIUS
R=/tmp/rad
mkdir -p $R/run $R/acct
cd $R || exit 2
cp /etc/raddb/dictionary $R/ 2>/dev/null || : >$R/dictionary
cat >users <<'X'
0200.0000.0001	Cleartext-Password := "lanpass"
	Framed-IP-Address = 10.20.0.77, Class = "homes"
0200.0000.0011	Cleartext-Password := "lanpass"
	WISPr-Bandwidth-Max-Down = 8000000, WISPr-Bandwidth-Max-Up = 4000000
0200.0000.0012	Cleartext-Password := "lanpass"
	Filter-Id = "NOWEB", Cisco-AVPair = "ip:sub-qos-policy-out=GOLD"
0200.0000.0003	Cleartext-Password := "lanpass"
	Session-Timeout = 25
10.77.0.130	Cleartext-Password := "cisco"
	Idle-Timeout = 10
DEFAULT	User-Name =~ "^0210[.]", Cleartext-Password := "lanpass"
	WISPr-Bandwidth-Max-Down = 20000000, WISPr-Bandwidth-Max-Up = 20000000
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
cleanup_delay = 2
max_requests = 16384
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
	detail {
		filename = /tmp/rad/acct/detail
		permissions = 0600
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
		files
		pap
	}
	authenticate {
		Auth-Type PAP {
			pap
		}
	}
	accounting {
		detail
	}
}
X
# not with on(): $! must be the server, not a shell around it
radius() { ip netns exec srv radiusd -f -d $R >>/tmp/radiusd.out 2>&1 & rad=$!; }
radius
sleep 2
kill -0 $rad 2>/dev/null || { echo "INFRASTRUCTURE: FreeRADIUS does not start"; cat /tmp/radiusd.out radius.log; exit 2; }
on srv iperf3 -s >/dev/null 2>&1 &
ipf=$!

cat >/tmp/r.conf <<'X'
router-id 10.9.0.1
aaa new-model
radius server R1
 address ipv4 10.9.0.2
 key radkey
 timeout 1
 retransmit 1
aaa group server radius RADS
 server name R1
aaa authorization network AUTHOR group RADS
aaa accounting network default start-stop group RADS
aaa accounting update periodic 1
aaa server radius dynamic-author
 client 10.9.0.2 server-key coakey
 port 3799
policy-map type control HOMES
 class type control always event session-start
  10 authorize aaa list AUTHOR password lanpass identifier mac-address
policy-map type control BEHIND
 class type control always event session-start
  10 authorize aaa list AUTHOR identifier source-ip-address
policy-map GOLD
 class class-default
  shape average 12000000
ip access-list extended NOWEB
 deny icmp any host 10.9.0.2
 permit ip any any
ip dhcp pool LAN20
 network 10.20.0.0 255.255.255.0
 address range 10.20.0.100 10.20.0.150
 default-router 10.20.0.1
 lease 0 1 0
ip dhcp pool LAN22
 network 10.22.0.0 255.255.255.0
 address range 10.22.0.100 10.22.0.150
 default-router 10.22.0.1
ip route 10.77.0.0 255.255.0.0 10.21.0.2
firewall
 forward-policy accept
 acceleration flowtable
interface s0
 ip address 10.9.0.1 255.255.255.0
 firewall acceleration flowtable
interface p1
 ip address 10.20.0.1 255.255.255.0
 ipv6 address 2001:db8:20::1/64
 firewall acceleration flowtable
 service-policy type control HOMES
 ip subscriber l2-connected
  initiator dhcp
  initiator unclassified mac-address
interface p3
 ip address 10.22.0.1 255.255.255.0
 service-policy type control HOMES
 ip subscriber l2-connected
  initiator dhcp
interface p2
 ip address 10.21.0.1 255.255.255.0
 service-policy type control BEHIND
 ip subscriber routed
  initiator unclassified ip-address
interface p4
 ip address 10.64.0.1 255.255.0.0
 service-policy type control HOMES
 ip subscriber l2-connected
  initiator unclassified mac-address
X
cat >/tmp/dhcp.sh <<'X'
#!/bin/sh
case $1 in
bound|renew) ip addr flush dev "$interface" scope global; ip addr add "$ip/24" dev "$interface"; ip route replace default via "$router"; echo "$ip" >"/tmp/ip.$interface.$NS" ;;
deconfig) ip addr flush dev "$interface" scope global; rm -f "/tmp/ip.$interface.$NS" ;;
esac
X
chmod +x /tmp/dhcp.sh
dhcp() { on "$1" env NS="$1" udhcpc -i eth0 -f -R -t 30 -T 1 -A 2 -s /tmp/dhcp.sh >"/tmp/udhcpc.$1" 2>&1 & }
trap 'kill $pid $rad $ipf 2>/dev/null; [ "$failed" = 0 ] || { echo "--- router log"; grep -E "WARN|ERROR|panic" /tmp/router.log | tail -40; }; echo "passed: $pass  failed: $failed"' EXIT

# ---------------------------------------------------------------- many sessions, measured
if [ "${1:-}" = scale ]; then
	COUNT=${COUNT:-5000}
	start
	cat /sys/class/net/p4/address >/tmp/gwmac
	rss() { awk '/VmRSS/ {print int($2 / 1024)}' /proc/$pid/status; }
	cpu() { awk '{print $14 + $15}' /proc/$pid/stat; }
	echo "== $COUNT sessions =="
	echo "  ---- $(nproc) processors, kernel $(uname -r); the daemon has $(rss) MB before"
	c0=$(cpu)
	on many python3 /lab/hosts.py many eth0 "$COUNT" 300 | tee /tmp/many | sed 's/^/  ---- /'
	check "every host is in" grep -qx "missing 0" /tmp/many
	[ "$failed" = 0 ] || exit 1 # nothing to measure
	n=$(cli "show subscriber session" | grep -c '^IP *p4 ')
	check "the router has $COUNT sessions ($n)" test "$n" = "$COUNT"
	echo "  ---- the daemon has $(rss) MB, and used $(($(cpu) - c0)) hundredths of a second of processor time"
	wait_for 90 "a start record for each" sh -c "[ \$(grep -c 'Acct-Status-Type = Start' $R/acct/detail) = $COUNT ]"
	wait_for 60 "a queue for each" sh -c "[ \$(tc class show dev p4 | grep -c 'class htb 4242:') -ge $COUNT ]"
	c0=$(cpu); sleep 30
	echo "  ---- at rest it uses $((($(cpu) - c0) / 30)) % of a processor, records of the first minute included"
	rx() { cat /sys/class/net/s0/statistics/tx_packets; }
	for z in 22 1400; do
		a=$(rx); on many python3 /lab/hosts.py talk eth0 "$COUNT" 10 $z >/tmp/talk; b=$(rx)
		echo "  ---- packets of $((z + 42)) octets from all hosts, one sender: $(cat /tmp/talk); $(((b - a) / 10)) per second forwarded"
	done
	kill -KILL $pid; wait $pid 2>/dev/null
	t0=$(cut -d. -f1 /proc/uptime); start
	n=$(cli "show subscriber session" | grep -c '^IP *p4 ')
	check "after a crash all sessions are taken over ($n, $(($(cut -d. -f1 /proc/uptime) - t0)) s)" test "$n" = "$COUNT"
	t0=$(cut -d. -f1 /proc/uptime); cli "clear subscriber session all" >/dev/null
	check "all are ended at once ($(($(cut -d. -f1 /proc/uptime) - t0)) s)" sh -c "! bgprouter cli -c 'show subscriber session' | grep -q '^IP '"
	t0=$(cut -d. -f1 /proc/uptime)
	wait_for 120 "a stop record for each" sh -c "[ \$(grep -c 'Acct-Status-Type = Stop' $R/acct/detail) = $COUNT ]"
	echo "  ---- the stop records took $(($(cut -d. -f1 /proc/uptime) - t0)) s"
	[ "$failed" = 0 ]; exit
fi

start
echo "== closed =="
wait_for 20 "after the first start the server is told that nothing is left (Accounting-On)" sh -c "grep -q 'Acct-Status-Type = Accounting-On' $R/acct/detail"
check "show subscriber interface: closed" has "show subscriber interface" "p1: ip subscriber l2-connected, closed to every host"
on x1 timeout 12 tcpdump -lnei eth0 ether src "$(cat /sys/class/net/p1/address)" >/tmp/silence 2>/dev/null &
tp=$!
sleep 1
check_not "a host that the server refuses gets nowhere" ping1 x1 10.9.0.2
check_not "... nor to the router itself" ping1 x1 10.20.0.1
wait_for 5 "... it is listed with the reason" has "show subscriber session" "0200.0000.0066: refused by the RADIUS server"
n=$(grep -c "Login incorrect.*0066" $R/radius.log)
for i in 1 2 3; do ping1 x1 10.20.0.1 >/dev/null 2>&1; done
check "... and the server is not asked again at once" test "$(grep -c "Login incorrect.*0066" $R/radius.log)" = "$n"
wait $tp
check_not "the router says nothing to it" grep -q "> 02:00:00:00:00:66" /tmp/silence

echo "== hosts with a fixed address: the first packet =="
cold u1
on u1 ping -i 0.2 -c 10 -W 1 10.20.0.1 >/tmp/first.ping 2>&1
echo "  ---- $(grep -m1 'bytes from' /tmp/first.ping); $(grep loss /tmp/first.ping)"
check "the first try gets in, without waiting for the host's next question" sh -c "grep -m1 'bytes from' /tmp/first.ping | grep -Eq 'icmp_seq=[1-5] ' && [ \$(grep -c 'bytes from' /tmp/first.ping) -ge 6 ]"
check "it reaches the rest of the network" ping1 u1 10.9.0.2
check "show subscriber session" session "p1 0200.0000.0011 0200.0000.0011 10.20.0.11"
wait_for 5 "a start record with address and MAC address" sh -c "awk -v RS= '/Status-Type = Start/ && /0200.0000.0011/ && /Framed-IP-Address = 10.20.0.11/' $R/acct/detail | grep -q ."
ip -n u1 addr add 2001:db8:20::11/64 dev eth0
wait_for 5 "its IPv6 address works too" ping1 u1 2001:db8:20::1
cold u1
check "... with neighbor discovery from nothing" ping1 u1 2001:db8:20::1
check "it is one session" sh -c "bgprouter cli -c 'show subscriber session' | grep -c 0200.0000.0011 | grep -qx 1"

echo "== an address belongs to the session that has it =="
wait_for 10 "the second host is in" ping1 u2 10.20.0.1
ip -n u2 addr add 10.20.0.11/24 dev eth0
on u2 ping -c2 -W1 -I 10.20.0.11 10.20.0.1 >/tmp/steal 2>&1
check_not "another session does not get in with that address" grep -q "bytes from" /tmp/steal
check "... the first one keeps it" ping1 u1 10.20.0.1
wait_for 3 "... and the attempt shows" sh -c "bgprouter cli -c 'show subscriber session identifier mac-address 0200.0000.0012' | grep -q '10.20.0.11/32 belongs to the session of 0200.0000.0011'"
ip -n u2 addr del 10.20.0.11/24 dev eth0

echo "== DHCP =="
dhcp d1
wait_for 20 "the host gets the address that the server says" grep -qx 10.20.0.77 /tmp/ip.eth0.d1
wait_for 5 "... and gets through" ping1 d1 10.9.0.2
check "... at the first try: one login" test "$(grep -c 'Login OK.*0200.0000.0001' $R/radius.log)" = 1
wait_for 5 "Class is in the record" sh -c "awk -v RS= '/Status-Type = Start/ && /0200.0000.0001/' $R/acct/detail | grep -Eq 'Class = (0x686f6d6573|\"homes\")'"
check_not "where only DHCP begins a session a fixed address does not" ping1 u3 10.22.0.1
dhcp d3
wait_for 20 "... and a DHCP client does" ping1 d3 10.22.0.1
wait_for 40 "Session-Timeout ends it" grep -q "session ends.*0200.0000.0003.*reason" /tmp/router.log
wait_for 5 "... and the record says why" sh -c "awk -v RS= '/Status-Type = Stop/ && /0200.0000.0003/' $R/acct/detail | grep -q 'Terminate-Cause = Session-Timeout'"
on d1 kill -USR2 "$(ip netns pids d1 | while read -r p; do grep -qa '^udhcpc' /proc/$p/cmdline && echo $p; done | head -1)"
wait_for 10 "a release ends the session" nosession "p1 0200.0000.0001"
wait_for 5 "... as the user's wish" sh -c "awk -v RS= '/Status-Type = Stop/ && /0200.0000.0001/' $R/acct/detail | grep -q 'Terminate-Cause = User-Request'"

echo "== speed and access list =="
speed "to the host, 8 Mbit/s" 6300 8200 u1 -R
speed "from the host, 4 Mbit/s" 2300 4200 u1
check "... queued and policed" sh -c "bgprouter cli -c 'show subscriber session identifier mac-address 0200.0000.0011' | tr -s ' ' | grep -Eq 'to host: .*8000000 bit/s, queued'"
speed "policy GOLD, 12 Mbit/s" 9800 12300 u2 -R
check_not "Filter-Id: the list stops what it names" ping1 u2 10.9.0.2
check "... and lets the rest through" ping1 u2 10.20.0.1
check "... only for this session" ping1 u1 10.9.0.2
check "the flowtable has the connections of the port" sh -c "nft list flowtables | grep -q 'p1'"
conf "policy-map GOLD" "class class-default" "shape average 6000000"
sleep 2
speed "a changed policy-map changes the session, 6 Mbit/s" 4700 6200 u2 -R

echo "== queues for received traffic on the port =="
conf "class-map match-any IQ" "match dscp ef" "policy-map INQ" "class IQ" "bandwidth 1000" "class class-default" "fair-queue" exit exit "interface p1" "service-policy input INQ"
wait_for 20 "they are there" sh -c 'tc class show dev ifb-p1 | grep -q "4246:100 "'
check "a session goes on" ping1 u1 10.9.0.2
on u1 ping -Q 0xb8 -c10 -i0.1 -W1 10.9.0.2 >/dev/null 2>&1
check "its packets take the queue of their class" sh -c 'tc -s class show dev ifb-p1 | grep -A1 "4246:100 " | tee /dev/stderr | grep -Eq "Sent [0-9]+ bytes 1[0-9] pkt"'
check_not "a refused host still gets nowhere" ping1 x1 10.20.0.1
check_not "the list of a session still stops what it names" ping1 u2 10.9.0.2
check "... and only that" ping1 u2 10.20.0.1
speed "what the host sends is still policed, 4 Mbit/s" 2300 4200 u1
conf "interface p1" "no service-policy input INQ" "no policy-map INQ" "no class-map match-any IQ"
check "without the queues" ping1 u1 10.9.0.2

echo "== the server changes a session =="
coa coa 'User-Name = "0200.0000.0011"
WISPr-Bandwidth-Max-Down = 16000000' >/tmp/coa.out
check "CoA with another speed" grep -q CoA-ACK /tmp/coa.out
sleep 1
speed "... 16 Mbit/s" 13000 16400 u1 -R
coa coa 'User-Name = "0200.0000.0011"
Filter-Id = "MISSING"' >/tmp/coa.out
check "CoA with an unknown list is refused" grep -q CoA-NAK /tmp/coa.out
check "... and changes nothing" ping1 u1 10.9.0.2
id=$(acct Start 0200.0000.0012 | sed -n 's/.*Acct-Session-Id = "\(.*\)"/\1/p' | tail -1)
coa disconnect "Acct-Session-Id = \"$id\"" >/tmp/coa.out
check "Disconnect by session ID" grep -q Disconnect-ACK /tmp/coa.out
wait_for 5 "... a stop record: Admin-Reset" sh -c "awk -v RS= '/Status-Type = Stop/ && /$id/' $R/acct/detail | grep -q 'Terminate-Cause = Admin-Reset'"
check "... with what the host sent and got" sh -c "awk -v RS= '/Status-Type = Stop/ && /$id/' $R/acct/detail | grep -Eq 'Acct-Output-Octets = [0-9]{6}'"
wait_for 15 "it may come again" ping1 u2 10.20.0.1

echo "== hosts behind a router =="
wait_for 8 "a known address gets in" ping1 r1 10.9.0.2
check "... as a session of its own" session "p2 10.77.0.130 10.77.0.130 10.77.0.130"
check_not "its neighbor does not" ping1 r2 10.9.0.2
check_not "... nor the router in front of them" ping1 cpe 10.21.0.1
wait_for 30 "Idle-Timeout ends it" nosession "p2 10.77.0.130"
wait_for 5 "... and the record says why" sh -c "awk -v RS= '/Status-Type = Stop/ && /10.77.0.130/' $R/acct/detail | grep -q 'Terminate-Cause = Idle-Timeout'"
wait_for 8 "the next packet begins another one" ping1 r1 10.9.0.2

echo "== a flood of invented hosts beside real logins =="
ping1 u1 10.9.0.2 >/dev/null 2>&1
cli "clear subscriber session identifier mac-address 0200.0000.0012" >/dev/null
lines=$(wc -l </tmp/router.log) before=$(grep -c "Login" $R/radius.log)
on fl python3 /lab/hosts.py flood eth0 25 5000 >/tmp/flood &
fp=$!
sleep 3
on u1 ping -i 0.2 -c 60 10.9.0.2 >/tmp/flood.ping 2>&1 &
pp=$!
t0=$(date +%s)
cold u2
i=0; while [ $i -lt 20 ] && ! ping1 u2 10.20.0.1 >/dev/null 2>&1; do i=$((i + 1)); done
echo "  ---- the host got in after $(($(date +%s) - t0)) s"
check "a real host gets in during the flood" ping1 u2 10.20.0.1
dhcp d1
wait_for 15 "... a DHCP client too" ping1 d1 10.20.0.1
wait $pp $fp
echo "  ---- $(cat /tmp/flood) packets; $(grep loss /tmp/flood.ping); the server was asked $(($(grep -c "Login" $R/radius.log) - before)) times"
check "who is in loses nothing" grep -q " 0% packet loss" /tmp/flood.ping
check "the log has few lines about it" test $(($(wc -l </tmp/router.log) - lines)) -lt 120
check "none of them got in" sh -c "! bgprouter cli -c 'show subscriber session' | grep -Eq '^IP +p1 +06'"
check "the server was not flooded" test $(($(grep -c "Login" $R/radius.log) - before)) -lt 5000

echo "== the router dies, and starts again =="
sid=$(detail 0200.0000.0011 | sed -n 's/^Session \([^ ]*\).*/\1/p')
n=$(grep -c "Login OK.*0200.0000.0011" $R/radius.log) boots=$(grep -c "Accounting-On" $R/acct/detail)
on u1 ping -i 0.1 -c 150 10.9.0.2 >/tmp/crash.ping 2>&1 &
pp=$!
sleep 1
kill -KILL $pid; wait $pid 2>/dev/null
check_not "a stranger does not get in meanwhile" ping1 x1 10.20.0.1
start
wait $pp
echo "  ---- $(grep loss /tmp/crash.ping)"
check "a crash costs a session no packet" grep -q " 0% packet loss" /tmp/crash.ping
check "it is the same session, without a new login" sh -c "[ '$sid' = \"\$(bgprouter cli -c 'show subscriber session identifier mac-address 0200.0000.0011' | sed -n 's/^Session \([^ ]*\).*/\1/p')\" ] && [ $n = \$(grep -c 'Login OK.*0200.0000.0011' $R/radius.log) ]"
check "no other Accounting-On: the system did not start" test "$(grep -c "Accounting-On" $R/acct/detail)" = "$boots"
on u1 ping -i 0.1 -c 150 10.9.0.2 >/tmp/stop.ping 2>&1 &
pp=$!
sleep 1
kill -TERM $pid; wait $pid 2>/dev/null
start
wait $pp
echo "  ---- $(grep loss /tmp/stop.ping)"
check "an orderly restart costs it no packet" grep -q " 0% packet loss" /tmp/stop.ping
speed "its speed is still there" 13000 16400 u1 -R
kill -KILL $pid; wait $pid 2>/dev/null
echo "  ---- the router stays away for 125 s"
on u1 ping -i 1 -c 90 10.9.0.2 >/tmp/away.ping 2>&1
check "after 90 s the session still works" ping1 u1 10.9.0.2
sleep 35
check_not "after 125 s the port has closed by itself" ping1 u1 10.9.0.2
start
wait_for 10 "the start opens it again" ping1 u1 10.9.0.2

echo "== the server is away =="
kill $rad; wait $rad 2>/dev/null
check "sessions go on" ping1 u1 10.9.0.2
cli "clear subscriber session identifier mac-address 0200.0000.0012" >/dev/null
check_not "a new host waits outside" ping1 u2 10.20.0.1
radius
wait_for 40 "with the server back it gets in" ping1 u2 10.20.0.1
wait_for 60 "the stop record comes late" sh -c "awk -v RS= '/Status-Type = Stop/ && /0200.0000.0012/' $R/acct/detail | grep -c Status-Type | grep -Eq '[3-9]'"

echo "== the end =="
conf "interface p1" "no ip subscriber l2-connected"
wait_for 5 "without ip subscriber everybody gets through" ping1 x1 10.20.0.1
check "no program is left on the port" sh -c "! tc filter show dev p1 ingress | grep -q ipoe"
check "the others stay closed" has "show subscriber interface" "p2: ip subscriber routed, closed"
conf "interface p1" "ip subscriber l2-connected" "initiator dhcp"
check_not "closed at once, for hosts that use it too" ping1 x1 10.20.0.1
conf "interface p1" "no ip subscriber l2-connected" "interface p2" "no ip subscriber routed" "interface p3" "no ip subscriber l2-connected" "interface p4" "no ip subscriber l2-connected"
sleep 1
check "nothing is left in the kernel" sh -c "! nft list tables | grep -q bgprouter_ipoe && ! tc qdisc show | grep -q 'htb 4242:'"
check_not "no panic, no error in the log" grep -Eq "panic|level=ERROR" /tmp/router.log
[ "$failed" = 0 ]

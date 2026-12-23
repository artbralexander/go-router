#!/bin/sh
# SNMP, traps, NetFlow v9/IPFIX export and the metrics endpoint on a real kernel.
# Build the collector, then run the lab in an isolated router container:
#   docker run --rm -v "$PWD/lab/monitoring:/m" -w /m -e CGO_ENABLED=0 golang:1.24-alpine go build -o collector collector.go
#   docker run --rm --privileged -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-gorouter /lab/monitoring.sh
# It installs net-snmp-tools as the test client (apk, needs network access).
set -eu
apk add -q --no-cache net-snmp-tools net-snmp >/dev/null

# mgr (192.0.2.2 and .3) polls, receives traps and collects flows; far is a host across the router
ip netns add mgr
ip netns add far
ip link add lan type veth peer name m0 netns mgr
ip link add wan type veth peer name f0 netns far
ip link add spare type veth peer name sparepeer
for n in mgr far; do ip -n $n link set lo up; done
ip -n mgr addr add 192.0.2.2/24 dev m0
ip -n mgr addr add 192.0.2.3/24 dev m0
ip -n mgr link set m0 up
ip -n mgr route add default via 192.0.2.1
ip -n far addr add 198.51.100.2/24 dev f0
ip -n far link set f0 up
ip -n far route add default via 198.51.100.1
ip link set sparepeer up
ip link add cust type veth peer name custpeer
ip link set custpeer up
for i in lan wan spare cust; do ip link set $i up; done

ENGINE=80001f8804626770726f75746572
cat >/tmp/base.conf <<EOC
hostname labmon
router-id 192.0.2.1
access-list 10 permit 192.0.2.0 0.0.0.255
interface lan
 ip address 192.0.2.1 255.255.255.0
 vrrp 5 address-family ipv4
  address 192.0.2.254 primary
interface wan
 ip address 198.51.100.1 255.255.255.0
vrf definition blue
interface spare
 ip address 203.0.113.1 255.255.255.0
interface cust
 vrf forwarding blue
 ip address 198.18.0.1 255.255.255.0
router bgp 65000
 neighbor 192.0.2.9 remote-as 65001
ip http server 192.0.2.1:8080
username prom privilege 1 secret scrape-me
EOC
cat >/tmp/monpart.conf <<EOC
ip http metrics
snmp-server engineID local $ENGINE
snmp-server community labcomm ro 10
snmp-server group OPS v3 priv access 10
snmp-server user alice OPS v3 auth sha alicepass1 priv aes 128 aliceprivpw
snmp-server user carol OPS v3 auth sha-256 carolpass1 priv aes 128 carolpriv1
snmp-server user dave OPS v3 auth sha-512 davepass12 priv aes 128 davepriv12
snmp-server view NOIF internet included
snmp-server view NOIF interfaces excluded
snmp-server view NOIF ifXEntry excluded
snmp-server view LANONLY ifEntry.*.LANIDX included
snmp-server view ALIAS ifAlias included
snmp-server view ALL iso included
vrf definition blue
 snmp context cust-blue
snmp-server context cust-blue
snmp-server community noif view NOIF ro 10
snmp-server community lanonly view LANONLY ro 10
snmp-server community rwcomm rw 10
snmp-server community aliasrw view ALIAS rw 10
snmp-server community bluecomm rw 10
snmp mib community-map bluecomm context cust-blue
snmp-server group ADM v3 priv read ALL write ALL access 10
snmp-server group ADM v3 priv context cust-blue read ALL write ALL
snmp-server user erin ADM v3 auth sha-256 erinpass12 priv aes 128 erinpriv12
snmp-server location lab rack
snmp-server contact noc@example.net
snmp-server enable traps snmp linkdown linkup coldstart
snmp-server enable traps bgp
snmp-server enable traps vrrp
snmp-server inform retries 2 timeout 2
snmp-server host 192.0.2.2 traps version 2c trapcomm
snmp-server host 192.0.2.3 traps version 3 priv alice
snmp-server host 192.0.2.2 informs version 2c infcomm udp-port 1162
snmp-server host 192.0.2.3 informs version 3 priv carol udp-port 1162
flow record R4
 match ipv4 source address
 match ipv4 destination address
 match ipv4 protocol
 match transport source-port
 match transport destination-port
 collect interface input
 collect interface output
 collect counter bytes long
 collect counter packets long
flow exporter V9
 destination 192.0.2.2
 transport udp 2055
flow exporter FIX
 destination 192.0.2.2
 transport udp 2056
 export-protocol ipfix
flow monitor M
 record R4
 exporter V9
 exporter FIX
interface lan
 ip flow monitor M input
 ip flow monitor M output
interface wan
 ip flow monitor M output
EOC
sed -i "s/LANIDX/$(cat /sys/class/net/lan/ifindex)/" /tmp/monpart.conf
cat /tmp/base.conf /tmp/monpart.conf >/tmp/mon.conf

# trap receiver: v2c community and the v3 user, with the router's engine ID
cat >/tmp/snmptrapd.conf <<EOC
disableAuthorization yes
authCommunity log trapcomm
authCommunity log infcomm
createUser -e 0x$ENGINE alice SHA alicepass1 AES aliceprivpw
createUser carol SHA-256 carolpass1 AES carolpriv1
EOC
# informs: carol is created with snmptrapd's own engine ID (the receiver is authoritative)
ip netns exec mgr snmptrapd -f -n -Lf /tmp/traps.log -C -c /tmp/snmptrapd.conf udp:162 udp:1162 &
traps=$!
ip netns exec mgr /lab/monitoring/collector -listen 192.0.2.2:2055 >/tmp/v9.log 2>&1 &
c1=$!
ip netns exec mgr /lab/monitoring/collector -listen 192.0.2.2:2056 >/tmp/ipfix.log 2>&1 &
c2=$!
sleep 1

bgprouter -config /tmp/mon.conf >/tmp/router.log 2>&1 &
pid=$!
cleanup() { kill "$pid" "$traps" "$c1" "$c2" 2>/dev/null || true; }
trap cleanup EXIT
passed=0
fail() {
	echo "FAIL: $1"
	echo "--- router log"; tail -30 /tmp/router.log
	exit 1
}
ok() { echo "PASS: $1"; passed=$((passed + 1)); }
cli() { bgprouter cli -c "$1"; }
mgr() { ip netns exec mgr "$@"; }
for i in $(seq 30); do mgr snmpget -v2c -c labcomm -t1 -r0 192.0.2.1 1.3.6.1.2.1.1.5.0 >/dev/null 2>&1 && break; sleep 1; done

# --- SNMP v2c
out=$(mgr snmpget -v2c -c labcomm -On 192.0.2.1 1.3.6.1.2.1.1.5.0 1.3.6.1.2.1.1.6.0 2>&1 || true)
echo "$out" | grep -Eq 'STRING: "?labmon' && echo "$out" | grep -q 'lab rack' && ok "v2c get sysName and sysLocation" || fail "v2c get: $out"
out=$(mgr snmpwalk -v2c -c labcomm -On 192.0.2.1 1.3.6.1.2.1.2.2.1.2 2>&1 || true)
echo "$out" | grep -Eq 'STRING: "?lan"?$' && echo "$out" | grep -Eq 'STRING: "?wan"?$' && ok "walk ifDescr" || fail "ifDescr: $out"
lanidx=$(cat /sys/class/net/lan/ifindex)
out=$(mgr snmpbulkwalk -v2c -c labcomm -On 192.0.2.1 1.3.6.1.2.1.31.1.1.1.6 2>&1 || true)
echo "$out" | grep -q "\.6\.$lanidx = Counter64" && ok "bulkwalk ifHCInOctets" || fail "ifHCInOctets: $out"
out=$(mgr snmpwalk -v1 -c labcomm -On 192.0.2.1 1.3.6.1.2.1.4.20.1.1 2>&1 || true)
echo "$out" | grep -q 198.51.100.1 && ok "v1 walk ipAdEntAddr" || fail "ipAddrTable: $out"
out=$(mgr snmpget -v2c -c labcomm -On 192.0.2.1 1.3.6.1.2.1.15.3.1.2.192.0.2.9 2>&1 || true)
echo "$out" | grep -q 'INTEGER: [1-6]' && ok "bgpPeerState" || fail "bgpPeerState: $out"
if mgr snmpget -v2c -c wrong -t1 -r0 192.0.2.1 1.3.6.1.2.1.1.5.0 >/dev/null 2>&1; then fail "a wrong community got an answer"; fi
ok "wrong community gets no answer"
if ip netns exec far snmpget -v2c -c labcomm -t1 -r0 198.51.100.1 1.3.6.1.2.1.1.5.0 >/dev/null 2>&1; then fail "access-list 10 did not drop far"; fi
ok "access list drops other sources"

# --- SNMP v3
out=$(mgr snmpget -v3 -l authPriv -u alice -a SHA -A alicepass1 -x AES -X aliceprivpw -On 192.0.2.1 1.3.6.1.2.1.1.5.0 2>&1 || true)
echo "$out" | grep -Eq 'STRING: "?labmon' && ok "v3 authPriv get" || fail "v3: $out"
out=$(mgr snmpget -v3 -l authPriv -u alice -a SHA -A wrongpass1 -x AES -X aliceprivpw -t1 -r0 192.0.2.1 1.3.6.1.2.1.1.5.0 2>&1 || true)
echo "$out" | grep -qi 'authentication failure' && ok "v3 wrong password rejected" || fail "v3 wrong password: $out"
out=$(mgr snmpget -v3 -l authNoPriv -u alice -a SHA -A alicepass1 -t1 -r0 192.0.2.1 1.3.6.1.2.1.1.5.0 2>&1 || true)
echo "$out" | grep -Eq 'STRING: "?labmon' && fail "group priv answered authNoPriv: $out"
ok "v3 below the group's level refused"
out=$(mgr snmpget -v3 -l authPriv -u carol -a SHA-256 -A carolpass1 -x AES -X carolpriv1 -On 192.0.2.1 1.3.6.1.2.1.1.5.0 2>&1 || true)
echo "$out" | grep -Eq 'STRING: "?labmon' && ok "v3 HMAC-SHA-256 (RFC 7860) authPriv get" || fail "v3 SHA-256: $out"
out=$(mgr snmpget -v3 -l authPriv -u dave -a SHA-512 -A davepass12 -x AES -X davepriv12 -On 192.0.2.1 1.3.6.1.2.1.1.5.0 2>&1 || true)
echo "$out" | grep -Eq 'STRING: "?labmon' && ok "v3 HMAC-SHA-512 authPriv get" || fail "v3 SHA-512: $out"
out=$(mgr snmpget -v3 -l authPriv -u carol -a SHA-256 -A wrongpass1 -x AES -X carolpriv1 -t1 -r0 192.0.2.1 1.3.6.1.2.1.1.5.0 2>&1 || true)
echo "$out" | grep -qi 'authentication failure' && ok "v3 SHA-256 wrong password rejected" || fail "v3 SHA-256 wrong password: $out"

# --- views, contexts, SET and the VACM MIB, with net-snmp as the manager
R=192.0.2.1
spareidx=$(cat /sys/class/net/spare/ifindex)
custidx=$(cat /sys/class/net/cust/ifindex)
erin() { cmd=$1; shift; mgr "$cmd" -v3 -l authPriv -u erin -a SHA-256 -A erinpass12 -x AES -X erinpriv12 -On "$@" 2>&1 || true; }
v2() { cmd=$1; comm=$2; shift 2; mgr "$cmd" -v2c -c "$comm" -On "$R" "$@" 2>&1 || true; }
out=$(v2 snmpwalk noif 1.3.6.1.2.1)
echo "$out" | grep -q '\.1\.3\.6\.1\.2\.1\.1\.5\.0' && ! echo "$out" | grep -Eq '\.1\.3\.6\.1\.2\.1\.(2|31)\.' && ok "view NOIF: a walk steps over the excluded subtrees" || fail "view NOIF: $out"
out=$(v2 snmpget noif 1.3.6.1.2.1.2.2.1.2.$lanidx)
echo "$out" | grep -qi 'no such object' && ok "a hidden object does not exist" || fail "hidden object: $out"
out=$(v2 snmpwalk lanonly 1.3.6.1.2.1.2.2.1)
echo "$out" | grep -q "\.$lanidx = " && ! echo "$out" | grep -q "\.$spareidx = " && ok "wildcard view: one interface's row" || fail "view LANONLY: $out"
out=$(v2 snmpwalk labcomm 1.3.6.1.6.3.16)
echo "$out" | grep -qi 'no such\|no more' && ok "the VACM MIB is hidden without a view" || fail "VACM through labcomm: $out"
out=$(erin snmpwalk $R 1.3.6.1.6.3.16)
echo "$out" | grep -q 'cust-blue' && echo "$out" | grep -Eq 'STRING: "?ADM' && ! echo "$out" | grep -q 'rwcomm\|labcomm' && ok "snmpwalk of the VACM MIB shows groups, not communities" || fail "VACM MIB: $out"
out=$(v2 snmpwalk bluecomm 1.3.6.1.2.1.2.2.1.2)
echo "$out" | grep -q "\.$custidx = " && ! echo "$out" | grep -q "\.$lanidx = " && ok "community mapped to the VRF's context" || fail "context by community: $out"
out=$(erin snmpwalk -n cust-blue $R 1.3.6.1.2.1.4.20.1.1)
echo "$out" | grep -q '198\.18\.0\.1' && ! echo "$out" | grep -q '192\.0\.2\.1' && ok "SNMPv3 context of the VRF" || fail "context by name: $out"
out=$(erin snmpget -n nowhere $R 1.3.6.1.2.1.1.5.0)
echo "$out" | grep -qi 'unknown context\|bad context' && ok "an unknown context is reported as such" || fail "unknown context: $out"

out=$(v2 snmpset labcomm 1.3.6.1.2.1.1.4.0 s evil)
echo "$out" | grep -qi 'noAccess\|no access' && ok "SET with a read-only community refused" || fail "ro set: $out"
out=$(erin snmpset $R 1.3.6.1.2.1.1.4.0 s 'ops@example.net' 1.3.6.1.2.1.31.1.1.1.18.$spareidx s 'spare port' 1.3.6.1.2.1.2.2.1.7.$spareidx i 2)
sleep 1
cli "show running-config" >/tmp/run.txt
grep -q '^snmp-server contact ops@example.net' /tmp/run.txt && grep -q '^ description spare port' /tmp/run.txt && grep -q '^ shutdown' /tmp/run.txt && ok "snmpset of contact, ifAlias and ifAdminStatus is in the running configuration" || fail "set: $out $(cat /tmp/run.txt)"
ip link show spare | grep -q 'state DOWN' && ! ip link show spare | grep -q '[<,]UP[,>]' && ok "ifAdminStatus down reached the kernel" || fail "spare is still up: $(ip link show spare)"
cli "show archive" | grep -q 'snmp:erin' && ok "the archive names the SNMP user" || fail "archive: $(cli 'show archive')"
grep -q 'ops@example.net' /tmp/mon.conf && fail "a SET was saved"
ok "a SET is not saved"
out=$(erin snmpset $R 1.3.6.1.2.1.2.2.1.7.$spareidx i 1)
sleep 1
ip link show spare | grep -q '[<,]UP[,>]' && ok "ifAdminStatus up" || fail "spare stayed down: $out"
out=$(erin snmpset $R 1.3.6.1.2.1.1.4.0 s 'x
username evil privilege 15 secret evilevil1')
echo "$out" | grep -qi 'wrongValue' && ! cli "show running-config" | grep -q evil && ok "a line break cannot smuggle a command in" || fail "injection: $out"
out=$(v2 snmpset aliasrw 1.3.6.1.2.1.2.2.1.7.$spareidx i 2)
echo "$out" | grep -qi 'noAccess\|no access' && ok "SET outside the write view refused" || fail "write view: $out"
out=$(v2 snmpset bluecomm 1.3.6.1.2.1.2.2.1.7.$lanidx i 2)
echo "$out" | grep -qi 'noCreation' && ok "a VRF's manager cannot touch another VRF's interface" || fail "blue sets lan: $out"
out=$(v2 snmpset rwcomm 1.3.6.1.2.1.4.1.0 i 2)
echo "$out" | grep -qi 'notWritable' && ok "other objects are not writable" || fail "ipForwarding: $out"
out=$(v2 snmpset rwcomm 1.3.6.1.2.1.1.5.0 s labmon 1.3.6.1.2.1.2.2.1.7.$spareidx i 7)
echo "$out" | grep -qi 'wrongValue' && ok "one bad value refuses the whole request" || fail "bad value: $out"
cli "show snmp view"; cli "show snmp group"; cli "show snmp context"

# --- traps: coldStart at start, linkDown/linkUp in both versions
ip link set spare down
sleep 3
ip link set spare up
sleep 3
grep -q 'coldStart\|1.3.6.1.6.3.1.1.5.1' /tmp/traps.log && ok "coldStart trap" || { cat /tmp/traps.log; fail "no coldStart"; }
[ "$(grep -c 'linkDown\|1.3.6.1.6.3.1.1.5.3' /tmp/traps.log)" -ge 2 ] && ok "linkDown traps (v2c and v3)" || { cat /tmp/traps.log; fail "linkDown traps"; }
grep -q 'linkUp\|1.3.6.1.6.3.1.1.5.4' /tmp/traps.log && ok "linkUp trap" || { cat /tmp/traps.log; fail "linkUp"; }
# informs: v2c and v3 (engine discovery, SHA-256 + AES) acknowledged by snmptrapd
for i in $(seq 15); do cli "show snmp" | grep -Eq '([4-9]|[1-9][0-9]+) acknowledged' && break; sleep 1; done
out=$(cli "show snmp")
echo "$out" | grep -E 'informs sent' | grep -Eq ' 0 failed' && echo "$out" | grep -Eq '([4-9]|[1-9][0-9]+) acknowledged' && ok "informs v2c and v3 acknowledged" || { echo "$out"; cat /tmp/traps.log; fail "informs"; }
grep -q 'infcomm\|UDP: \[192.0.2.1\]:[0-9]*->\[192.0.2.2\]:1162' /tmp/traps.log && ok "snmptrapd logged the v2c inform" || { cat /tmp/traps.log; fail "no inform in the trap log"; }
# VRRP: the group becomes master alone on the link: vrrpv3NewMaster
for i in $(seq 15); do grep -q -E '(1.3.6.1.2.1|mib-2).207\.0\.1([^.0-9]|$)' /tmp/traps.log && break; sleep 1; done
grep -q -E '(1.3.6.1.2.1|mib-2).207\.0\.1([^.0-9]|$)' /tmp/traps.log && grep -q -E '(1.3.6.1.2.1|mib-2).207.1.1.1.1.3.'"$(cat /sys/class/net/lan/ifindex)"'.5.1 = Hex-STRING: C0 00 02 01' /tmp/traps.log && ok "vrrpv3NewMaster trap with the master address" || { cat /tmp/traps.log; cli "show vrrp brief"; fail "no VRRP trap"; }
cli "show snmp"

# --- flow export
cli "show flow monitor" | grep -q 'M' || fail "show flow monitor"
nft list table inet bgprouter_flow >/dev/null || fail "no nft table bgprouter_flow"
ip netns exec far nc -l -p 5001 >/dev/null &
ncl=$!
sleep 1
head -c 20000 /dev/zero | mgr nc -w 2 198.51.100.2 5001 || true
mgr ping -c3 -W1 198.51.100.2 >/dev/null || fail "no forwarding mgr -> far"
kill $ncl 2>/dev/null || true
cli "show flow monitor M cache"
cli "clear conntrack all" >/dev/null
sleep 3
farIdx=$(cat /sys/class/net/wan/ifindex)
for f in /tmp/v9.log:9 /tmp/ipfix.log:10; do
	log=${f%%:*}; ver=${f##*:}
	grep -q "^template version=$ver" "$log" || { cat "$log"; fail "no v$ver template"; }
	grep "^flow version=$ver src=192.0.2.2 dst=198.51.100.2 proto=6 .* in=$lanidx out=$farIdx" "$log" | grep -qv 'bytes=0 ' ||
		{ cat "$log"; fail "no TCP flow record in version $ver"; }
	grep -q "^flow version=$ver src=192.0.2.2 dst=198.51.100.2 proto=1 " "$log" || { cat "$log"; fail "no ICMP record in version $ver"; }
	ok "flow records in version $ver"
done
cli "show flow exporter statistics"

# --- metrics
out=$(mgr wget -qO- http://prom:scrape-me@192.0.2.1:8080/metrics)
echo "$out" | grep -q 'bgprouter_interface_receive_bytes_total{interface="lan"}' && ok "metrics scrape" || fail "metrics: $(echo "$out" | head)"
echo "$out" | grep -q 'bgprouter_bgp_neighbor_state{' || fail "no BGP metrics"
if mgr wget -qO- http://192.0.2.1:8080/metrics >/dev/null 2>&1; then fail "metrics without a password"; fi
ok "metrics need a login"

# --- removal: everything goes away
cp /tmp/base.conf /tmp/mon.conf
kill -HUP "$pid"
sleep 6
nft list table inet bgprouter_flow >/dev/null 2>&1 && fail "nft table left behind"
if mgr snmpget -v2c -c labcomm -t1 -r0 192.0.2.1 1.3.6.1.2.1.1.5.0 >/dev/null 2>&1; then fail "the agent still answers"; fi
code=$(mgr wget -S -qO- http://prom:scrape-me@192.0.2.1:8080/metrics 2>&1 | grep -o 'HTTP/1.1 [0-9]*' | tail -1 || true)
case "$code" in *404*) ok "removal: no flow table, no agent, metrics 404" ;; *) fail "metrics after removal: $code" ;; esac

# --- a receiver alone, as on IOS: traps go out, the query port stays closed
udp161() { cat /proc/net/udp /proc/net/udp6 | awk '{print $2}' | grep -q ':00A1$'; }
seen=$(grep -c 'coldStart\|1.3.6.1.6.3.1.1.5.1' /tmp/traps.log)
{ cat /tmp/base.conf; echo 'snmp-server host 192.0.2.2 traps version 2c trapcomm'; echo 'snmp-server enable traps snmp coldstart'; } >/tmp/mon.conf
kill -HUP "$pid"
for i in $(seq 20); do [ "$(grep -c 'coldStart\|1.3.6.1.6.3.1.1.5.1' /tmp/traps.log)" -gt "$seen" ] && break; sleep 1; done
[ "$(grep -c 'coldStart\|1.3.6.1.6.3.1.1.5.1' /tmp/traps.log)" -gt "$seen" ] && ok "a trap without snmp-server community" || { cli "show snmp"; fail "no trap without a community"; }
cli "show snmp" | grep -q 'Notifications only' || fail "show snmp does not say notifications only"
udp161 && fail "UDP 161 is open without a community"
if mgr snmpget -v2c -c trapcomm -t1 -r0 192.0.2.1 1.3.6.1.2.1.1.5.0 >/dev/null 2>&1; then fail "the receiver's community reads the router"; fi
ok "its port is closed"
echo 'snmp-server community labcomm ro 10' >>/tmp/mon.conf
kill -HUP "$pid"
for i in $(seq 20); do udp161 && break; sleep 1; done
mgr snmpget -v2c -c labcomm -t2 -r2 192.0.2.1 1.3.6.1.2.1.1.5.0 >/dev/null && ok "a community opens it" || fail "no answer after adding a community"
grep -E 'ERROR|panic' /tmp/router.log && fail "errors in the router log"
echo "passed: $passed  failed: 0"

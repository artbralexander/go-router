#!/bin/sh
# The MACsec lab (lab/macsec/verify.sh, vm.sh). Routers r1 (main namespace) and r2 (ns2):
#
#   r1:e1 --[wire]-- r2:e1   routed, 10.1.1.0/24, OSPF, subinterface VLAN 30 10.1.30.0/24;
#                            "wire" is a bridge that sees what is on the cable
#   r1:t1 ---------- r2:t1   trunk, VLANs 10 and 20;  ha --r1:a1, hb --r2:b1 in VLAN 10;
#                            vlan20: r1 10.20.0.1, r2 10.20.0.2
#   r1:c1,c2 ------- r2:c1,c2 port-channel 1 (LACP), 10.1.5.0/24, MACsec on each member
#   r1:w1 ---------- wp      wpa_supplicant, 10.1.3.0/24
#   r1:s1 ---------- sh      should-secure, 10.1.4.0/24
#   r1:l1 ---------- lh      802.1X: wpa_supplicant logs in at FreeRADIUS; VLAN 40, 10.40.0.0/24
#   r1:rs ---------- srv     FreeRADIUS, 10.9.0.2
set -u
pass=0
failed=0
ok() { echo "  PASS $1"; pass=$((pass + 1)); }
bad() { echo "  FAIL $1"; failed=$((failed + 1)); }
evidence() { sed 's/^/       /' /tmp/check.out | tail -40; }
check() { name=$1; shift; if "$@" >/tmp/check.out 2>&1; then ok "$name"; else bad "$name"; evidence; fi; }
check_not() { name=$1; shift; if "$@" >/tmp/check.out 2>&1; then bad "$name"; evidence; else ok "$name"; fi; }
wait_for() {
	secs=$1 name=$2; shift 2
	i=0
	while [ "$i" -lt "$secs" ]; do
		if "$@" >/tmp/check.out 2>&1; then ok "$name"; return 0; fi
		sleep 1; i=$((i + 1))
	done
	bad "$name"; evidence
	return 1
}
r1() { bgprouter cli -c "$1"; }
r2() { ip netns exec ns2 bgprouter cli -a /run/r2/api.sock -c "$1"; }
has() { "$1" "$2" >/tmp/has.out; tr -s ' ' </tmp/has.out | grep -Eq -- "$3" || { cat /tmp/has.out; return 1; }; } # ROUTER COMMAND REGEX
hasnt() { ! has "$@"; }
conf() { # ROUTER LINE...
	r=$1; shift
	{ echo "configure terminal"; for l in "$@"; do echo "$l"; done; echo end; } >/tmp/conf.in
	if [ "$r" = r1 ]; then bgprouter cli; else ip netns exec ns2 bgprouter cli -a /run/r2/api.sock; fi </tmp/conf.in >/tmp/conf.out 2>&1
	if grep '^% ' /tmp/conf.out | grep -qv 'running configuration differs'; then bad "configuration: $*"; cat /tmp/conf.out; fi
}
secured() { has "$1" "show macsec interface $2" "^$2: Secured"; }
closed() { has "$1" "show macsec interface $2" "^$2: Not secured, closed"; }
field() { "$1" "show macsec interface $2" | sed -n "s/^ *$3 *: //p"; }
keyid() { field "$1" "$2" "Traffic key" | sed 's/.*id \([^,]*\),.*/\1/'; }
plain_in() { field r1 e1 Refused | sed 's/.*, \([0-9]*\) unencrypted/\1/'; }
png() { ping -c2 -i0.3 -W1 "$@"; }
nsping() { ns=$1; shift; ip netns exec "$ns" ping -c2 -i0.3 -W1 "$@"; }

ip link add mscheck type dummy
if ! ip link add link mscheck mscheck1 type macsec 2>/tmp/probe; then
	echo "SKIP: this kernel has no MACsec ($(cat /tmp/probe)); run lab/macsec/vm.sh"
	exit 77
fi
ip link del mscheck

ip netns add ns2
ip netns add wire
ip -n ns2 link set lo up
cable() { ip link add "$1" type veth peer name "$2" netns "$3"; ip link set "$1" up; ip -n "$3" link set "$2" up; } # DEV PEER NS
cable e1 x1 wire
ip -n wire link add x2 type veth peer name e1 netns ns2
ip -n ns2 link set e1 up
ip -n wire link add tap0 type bridge group_fwd_mask 8 mcast_snooping 0 # 802.1X's group address passes
for d in x1 x2; do ip -n wire link set $d master tap0 up; done
ip -n wire link set tap0 up
[ "$(ip -n wire -o link show master tap0 | wc -l)" = 2 ] || { echo "INFRASTRUCTURE: the cable between the routers could not be made"; exit 2; }
cable t1 t1 ns2
cable c1 c1 ns2
cable c2 c2 ns2
host() { # NS PORT [ROUTER'S NS]
	ip netns add "$1"
	ip -n "$1" link set lo up
	cable "$2" eth0 "$1"
	if [ -n "${3:-}" ]; then ip link set "$2" netns "$3"; ip -n "$3" link set "$2" up; fi
}
host ha a1
host hb b1 ns2
host wp w1
host sh s1
host lh l1
host srv rs
ip -n srv addr add 10.9.0.2/24 dev eth0
ip -n ha addr add 10.10.0.11/24 dev eth0
ip -n hb addr add 10.10.0.12/24 dev eth0
ip -n sh addr add 10.1.4.2/24 dev eth0
K1=00112233445566778899aabbccddeeff
K2=ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100
K3=0f0e0d0c0b0a09080706050403020100

common() { # PRIORITY
	cat <<X
key chain WAN macsec
 key 1000
  key-string $K1
key chain BACKUP macsec
 key beef
  cryptographic-algorithm aes-256-cmac
  key-string $K2
key chain HOST macsec
 key a1b2c3
  key-string $K3
mka policy FAST
 macsec-cipher-suite gcm-aes-256
 key-server priority $1
 sak-rekey interval 30
vlan 10
vlan 20
interface t1
 switchport mode trunk
 mka pre-shared-key key-chain WAN
 macsec
interface c1
 channel-group 1 mode active
 mka pre-shared-key key-chain WAN
 macsec
interface c2
 channel-group 1 mode active
 mka pre-shared-key key-chain WAN
 macsec
router ospf 1
 network 10.1.1.0 0.0.0.255 area 0
X
}
{ cat <<X; common 5; cat <<Y; } >/tmp/r1.conf
hostname r1
router-id 10.255.0.1
mka policy HOST
 key-server priority 5
 sak-rekey interval 30
aaa new-model
radius server R1
 address ipv4 10.9.0.2
 key radkey
 timeout 1
aaa authentication dot1x default group radius
aaa authorization network default group radius
dot1x system-auth-control
vlan 40
X
interface e1
 ip address 10.1.1.1 255.255.255.0
 mka policy FAST
 mka pre-shared-key key-chain WAN fallback-key-chain BACKUP
 macsec
interface po1
 ip address 10.1.5.1 255.255.255.0
interface e1.30
 encapsulation dot1q 30
 ip address 10.1.30.1 255.255.255.0
interface a1
 switchport mode access
 switchport access vlan 10
interface vlan20
 ip address 10.20.0.1 255.255.255.0
interface w1
 ip address 10.1.3.1 255.255.255.0
 mka policy HOST
 mka pre-shared-key key-chain HOST
 macsec
interface rs
 ip address 10.9.0.1 255.255.255.0
interface vlan40
 ip address 10.40.0.1 255.255.255.0
interface l1
 switchport mode access
 switchport access vlan 40
 authentication port-control auto
 authentication timer restart 5
 dot1x pae authenticator
 dot1x timeout tx-period 2
 dot1x timeout quiet-period 5
 macsec
interface s1
 ip address 10.1.4.1 255.255.255.0
 mka pre-shared-key key-chain HOST
 macsec access-control should-secure
 macsec
end
Y
{ cat <<X; common 50; cat <<Y; } >/tmp/r2.conf
hostname r2
router-id 10.255.0.2
api socket /run/r2/api.sock
X
interface e1
 ip address 10.1.1.2 255.255.255.0
 mka policy FAST
 mka pre-shared-key key-chain WAN fallback-key-chain BACKUP
 macsec
interface po1
 ip address 10.1.5.2 255.255.255.0
interface e1.30
 encapsulation dot1q 30
 ip address 10.1.30.2 255.255.255.0
interface b1
 switchport mode access
 switchport access vlan 10
interface vlan20
 ip address 10.20.0.2 255.255.255.0
end
Y
mkdir -p /run/r2 /tmp/wpa
# what is on the cable and is neither MACsec nor EAPOL, from before the routers start; the
# lab's own namespaces send nothing there themselves
ip netns exec wire sh -c 'for d in x1 x2 tap0; do echo 1 >/proc/sys/net/ipv6/conf/$d/disable_ipv6; done'
ip netns exec wire tcpdump -Uni x1 -w /tmp/clear.pcap 'not ether proto 0x88e5 and not ether proto 0x888e' 2>/tmp/tcpdump.log &
sleep 1
start1() { bgprouter -config /tmp/r1.conf >>/tmp/r1.log 2>&1 & echo $! >/tmp/r1.pid; }
start2() { ip netns exec ns2 bgprouter -config /tmp/r2.conf >>/tmp/r2.log 2>&1 & echo $! >/tmp/r2.pid; }
start1; start2
wait_for 30 "r1 runs" has r1 "show version" bgprouter || { tail -20 /tmp/r1.log; exit 2; }
wait_for 30 "r2 runs" has r2 "show version" bgprouter || { tail -20 /tmp/r2.log; exit 2; }
clear_frames() { sleep 1; tcpdump -nr /tmp/clear.pcap >/tmp/clear.txt 2>/dev/null; wc -l </tmp/clear.txt; }
# a veth sends before the router has it: router solicitations of the kernel, from before
# the ports were closed, are the baseline
secured_since() { [ "$(clear_frames)" = "$1" ] || { tail -20 /tmp/clear.txt; return 1; }; }

echo "== a routed link between two routers =="
ip netns exec wire timeout 40 tcpdump -Uni any -w /tmp/eapol.pcap ether proto 0x888e 2>/dev/null &
wait_for 30 "the link is secured" secured r1 e1 || {
	# all that follows needs this link: say why, and stop
	for r in r1 r2; do
		echo "--- $r"
		$r "show macsec interface e1"; $r "show mka sessions detail"; $r "show mka statistics"
		grep -Ei 'mka|macsec|WARN|ERROR' /tmp/$r.log | head -60
	done
	echo "--- the cable"
	ip -n wire -s -d link show type bridge; ip netns exec wire bridge -d link show
	tcpdump -enr /tmp/eapol.pcap 2>/dev/null | head -40
	ip -d link show e1; ip -s link show mo-e1; tc filter show dev e1 ingress; tc filter show dev e1 egress
	echo "passed: $pass  failed: $failed"
	exit 1
}
c0=$(clear_frames)
wait_for 10 "on the other side as well" secured r2 e1
check "with the cipher of the policy" has r1 "show macsec interface e1" 'Cipher : GCM-AES-256'
check "the lower priority is the key server" has r1 "show mka sessions interface e1" 'e1 pre-shared Secured YES'
check "and the other is not" has r2 "show mka sessions interface e1" 'e1 pre-shared Secured NO'
check "the peer is shown in detail" has r1 "show mka sessions detail" 'live, priority 50'
wait_for 10 "ping" png 10.1.1.2
check "packets as large as the link allows pass unfragmented" png -s 1440 -M do 10.1.1.2
check "the port receives full frames all the same" [ "$(cat /sys/class/net/e1/mtu)" = 1500 ]
check_not "a larger packet is not sent" png -s 1441 -M do 10.1.1.2
check "the attached subnet has the smaller MTU" sh -c "ip route show 10.1.1.0/24 | grep 'mtu 1468'"
check "and IPv6 on the port" [ "$(cat /proc/sys/net/ipv6/conf/e1/mtu)" = 1468 ]
check "large packets pass in fragments" png -s 4000 10.1.1.2
check "a VLAN subinterface on the port" png 10.1.30.2
wait_for 60 "OSPF: multicast passes" has r1 "show ip ospf neighbor" '10.255.0.2.*FULL'
conf r2 "interface Loopback9" "ip address 10.99.0.2 255.255.255.255" "router ospf 1" "network 10.99.0.0 0.0.0.255 area 0"
wait_for 30 "a route from OSPF has it too" sh -c "ip route show 10.99.0.2 | grep 'mtu 1468'"
check "and carries large packets" png -s 4000 10.99.0.2
check "nothing readable is on the cable" secured_since "$c0"
check "the counters count" has r1 "show macsec interface e1" 'Received : [1-9][0-9]* packets ok'

echo "== queues for received traffic on a secured port =="
conf r1 "class-map match-any IQ" "match dscp ef" "policy-map INQ" "class IQ" "bandwidth 1000" "class class-default" "fair-queue" exit exit "interface e1" "service-policy input INQ"
wait_for 20 "the queues are there" sh -c 'tc class show dev ifb-e1 | grep -q "4246:100 "'
wait_for 10 "traffic passes" png 10.1.1.2
check "large packets too" png -s 4000 10.1.1.2
ip netns exec ns2 ping -Q 0xb8 -c10 -i0.1 -W1 10.1.1.1 >/dev/null 2>&1
check "decrypted packets take the queue of their class" sh -c 'tc -s class show dev ifb-e1 | grep -A1 "4246:100 " | tee /dev/stderr | grep -Eq "Sent [0-9]+ bytes 1[0-9] pkt"'
check "the port is still secured" secured r1 e1
conf r1 "interface e1" "no service-policy input INQ" "no policy-map INQ" "no class-map match-any IQ"
wait_for 10 "traffic passes without them" png 10.1.1.2

echo "== intruders =="
cat >/tmp/raw.py <<'P'
import socket, sys, time
# raw.py DEV capture FILE | send FILE | plain DSTMAC
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind((sys.argv[1], 0))
if sys.argv[2] == "capture":  # an encrypted frame that arrives at DEV
    s.settimeout(10)
    end = time.time() + 10
    while time.time() < end:  # EAPOL arrives all the time
        f, a = s.recvfrom(9000)
        if f[12:14] == b"\x88\xe5" and a[2] != 4:
            open(sys.argv[3], "wb").write(f)
            break
elif sys.argv[2] == "send":  # five times as it was, and once with a changed octet
    f = open(sys.argv[3], "rb").read()
    for i in range(5):
        s.send(f)
    s.send(f[:-1] + bytes([f[-1] ^ 1]))
else:  # echo requests from the neighbor's address
    def ck(b):
        n = sum(int.from_bytes(b[i:i + 2], "big") for i in range(0, len(b), 2))
        while n >> 16:
            n = (n & 0xffff) + (n >> 16)
        return (~n & 0xffff).to_bytes(2, "big")
    ip = bytes.fromhex("4500001c0000000040010000" "0a010102" "0a010101")
    ip = ip[:10] + ck(ip) + ip[12:]
    icmp = bytes.fromhex("0800" "0000" "00070001")
    icmp = icmp[:2] + ck(icmp) + icmp[4:]
    f = bytes.fromhex(sys.argv[3].replace(":", "")) + b"\x02\0\0\0\0\x99\x08\0" + ip + icmp + bytes(18)
    for i in range(5):
        s.send(f)
P
echos() { awk '/^Icmp:/ {if (!h) {h = 1; for (i = 1; i <= NF; i++) if ($i == "InEchos") c = i} else print $c}' /proc/net/snmp; }
M1=$(cat /sys/class/net/e1/address)
before=$(plain_in) e0=$(echos)
ip netns exec wire python3 /tmp/raw.py x1 plain "$M1"
sleep 1
after=$(plain_in) e1=$(echos)
check "unencrypted packets from the cable are refused and counted ($before, $after)" [ "$after" -ge $((before + 5)) ]
check "and never reach the router ($e0, $e1 echo requests)" [ "$e0" = "$e1" ]
(sleep 1; ip netns exec ns2 ping -c3 -i0.3 -W1 10.1.1.1 >/dev/null) &
ip netns exec wire python3 /tmp/raw.py x2 capture /tmp/frame # from r2
sleep 2
ip netns exec wire python3 /tmp/raw.py x1 send /tmp/frame
sleep 1
check "a recorded frame sent again is refused" has r1 "show macsec interface e1" 'Refused : [0-9]+ not valid, ([5-9]|[1-9][0-9]+) replayed'

echo "== traffic keys change without loss =="
key=$(keyid r1 e1)
ping -i0.02 -c2500 -W1 10.1.1.2 >/tmp/flood.out 2>&1
check "50 s of pings through a rekey every 30 s: $(grep loss /tmp/flood.out)" grep -q ' 0% packet loss' /tmp/flood.out
check "the key is another one" [ "$key" != "$(keyid r1 e1)" ]

echo "== a new key by its lifetime =="
from=$(LC_ALL=C date -u -d '+25 seconds' '+%H:%M:%S %-d %B %Y')
for r in r1 r2; do conf $r "key chain WAN macsec" "key 2000" "key-string $K3" "lifetime $from infinite"; done
ping -i0.05 -c900 -W1 10.1.1.2 >/tmp/flood.out 2>&1
check "the new key takes over: $(grep loss /tmp/flood.out)" grep -q ' 0% packet loss' /tmp/flood.out
check "it is in use" has r1 "show mka sessions interface e1" 'Secured .* 2000'
check "the old one stands by" has r1 "show mka sessions interface e1" 'Standby .* 1000'

echo "== the fallback key =="
conf r2 "key chain WAN macsec" "key 1000" "key-string ${K1#??}00" "key 2000" "key-string ${K1#??}00"
wait_for 30 "with different keys the fallback is used" has r1 "show mka sessions interface e1" 'fallback Secured .* beef'
wait_for 5 "traffic passes" png 10.1.1.2
check "wrong keys are counted" has r1 "show mka statistics" '[1-9][0-9]* bad integrity check'
conf r2 "key chain WAN macsec" "key 1000" "key-string $K1" "key 2000" "key-string $K3"
wait_for 30 "and the first key again when it works" has r1 "show mka sessions interface e1" 'pre-shared Secured .* 2000'
wait_for 5 "traffic passes" png 10.1.1.2

echo "== a trunk between two switches =="
wait_for 20 "the trunk is secured" secured r1 t1
check "the default cipher" has r1 "show macsec interface t1" 'Cipher : GCM-AES-128'
wait_for 40 "hosts in VLAN 10 reach each other" nsping ha 10.10.0.12
check "with packets of full size" nsping ha -s 1472 -M do 10.10.0.12
wait_for 10 "the routers' VLAN interfaces" png 10.20.0.2

echo "== a port-channel =="
wait_for 20 "both members are secured" sh -c 'bgprouter cli -c "show macsec summary" | grep -Ec "^c[12] +Secured" | grep -q 2'
wait_for 60 "LACP goes through it, and traffic" png 10.1.5.2
wait_for 15 "with packets of full size" png -s 1472 -M do 10.1.5.2
ip link set c1 down
wait_for 15 "one member is enough" png 10.1.5.2
ip link set c1 up

echo "== wpa_supplicant =="
wpastop() { if [ -f /tmp/wpa/pid ]; then kill "$(cat /tmp/wpa/pid)"; sleep 1; rm -f /tmp/wpa/pid; fi; }
wpa() { # NAME PRIORITY CAK [NS ADDR]: wpa_supplicant, the address on its MACsec device
	ns=${4:-wp}
	wpastop
	cat >/tmp/wpa/$1.conf <<X
eapol_version=3
ap_scan=0
network={
	key_mgmt=NONE
	eapol_flags=0
	macsec_policy=1
	macsec_replay_protect=1
	macsec_replay_window=0
	mka_cak=$3
	mka_ckn=a1b2c3
	mka_priority=$2
}
X
	ip netns exec "$ns" wpa_supplicant -B -t -P /tmp/wpa/pid -i eth0 -D macsec_linux -c "/tmp/wpa/$1.conf" -f "/tmp/wpa/$1.log" >/tmp/wpa/start 2>&1 || cat /tmp/wpa/start
	i=0
	while [ $i -lt 40 ] && ! ip -n "$ns" link show macsec0 >/dev/null 2>&1; do sleep 0.5; i=$((i + 1)); done
	ip -n "$ns" addr add "${5:-10.1.3.2/24}" dev macsec0
	ip -n "$ns" link set macsec0 up
}
wpa server 1 $K3
wait_for 30 "wpa_supplicant is the key server" has r1 "show mka sessions interface w1" 'Secured NO'
wait_for 10 "traffic" png 10.1.3.2
check "the other way, unfragmented" nsping wp -s 1440 -M do 10.1.3.1
wpa client 200 $K3
wait_for 30 "the router is the key server" has r1 "show mka sessions interface w1" 'Secured YES'
wait_for 10 "traffic" png 10.1.3.2 || { ip -n wp -s -d link show macsec0; ip -n wp macsec show; r1 "show macsec interface w1"; tail -60 /tmp/wpa/client.log; }
key=$(keyid r1 w1)
ping -i0.05 -c800 -W1 10.1.3.2 >/tmp/flood.out 2>&1
check "40 s through a new traffic key: $(grep loss /tmp/flood.out)" grep -q ' 0% packet loss' /tmp/flood.out
check "the key is another one" [ "$key" != "$(keyid r1 w1)" ]
wpa wrong 200 $K1
wait_for 20 "with a wrong key the port closes" closed r1 w1
check_not "and nothing passes" png 10.1.3.2
wpastop
ip -n wp link del macsec0 2>/dev/null
ip -n wp addr add 10.1.3.2/24 dev eth0
check_not "a host without MACsec is refused" nsping wp 10.1.3.1

echo "== should-secure =="
wait_for 10 "a host without MACsec is served" nsping sh 10.1.4.1
check "and shown as open" has r1 "show macsec interface s1" '^s1: Not secured, open'
ip -n sh addr del 10.1.4.2/24 dev eth0
wpa should 200 $K3 sh 10.1.4.2/24
wait_for 30 "once the host has MACsec, the link is secured" secured r1 s1
wait_for 10 "traffic" png 10.1.4.2
refused() { field r1 "$1" Refused | sed 's/.*, \([0-9]*\) unencrypted/\1/'; }
before=$(refused s1) e0=$(echos)
ip netns exec sh python3 /tmp/raw.py eth0 plain "$(cat /sys/class/net/s1/address)" # around the MACsec device
sleep 1
after=$(refused s1) e1=$(echos)
check "unencrypted packets are refused now ($before, $after)" [ "$after" -ge $((before + 5)) ]
check "and never reach the router ($e0, $e1 echo requests)" [ "$e0" = "$e1" ]

echo "== keys from 802.1X =="
wpastop
R=/tmp/rad
mkdir -p $R/run
printf '$INCLUDE /usr/share/freeradius/dictionary\n' >$R/dictionary
printf 'alice Cleartext-Password := "wonderland"\n' >$R/users
cp "${LAB:-/lab}/radiusd.conf" $R/
(
	cd $R || exit
	openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=lab CA" -keyout ca.key -out ca.pem
	for n in server laptop; do
		openssl req -newkey rsa:2048 -nodes -subj "/CN=$n" -keyout $n.key -out $n.csr
		openssl x509 -req -in $n.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 30 -out $n.pem
	done
) >/tmp/openssl.log 2>&1
ip netns exec srv freeradius -f -d $R >/tmp/radiusd.out 2>&1 &
rad=$!
sleep 2
kill -0 $rad 2>/dev/null || { echo "INFRASTRUCTURE: FreeRADIUS does not start"; cat /tmp/radiusd.out $R/radius.log; exit 2; }
login() { # NAME METHOD-LINES: a host that logs in and wants MACsec
	wpastop
	{
		printf 'ctrl_interface=/tmp/wpa/ctrl\neapol_version=3\nap_scan=0\nnetwork={\n key_mgmt=IEEE8021X\n eapol_flags=0\n macsec_policy=1\n ca_cert="%s/ca.pem"\n' $R
		printf '%s\n}\n' "$2"
	} >"/tmp/wpa/$1.conf"
	ip netns exec lh wpa_supplicant -B -t -P /tmp/wpa/pid -i eth0 -D macsec_linux -c "/tmp/wpa/$1.conf" -f "/tmp/wpa/$1.log" >/tmp/wpa/start 2>&1 || cat /tmp/wpa/start
}
# wpa_supplicant makes its device again with each login, without the address
(while sleep 0.2; do ip -n lh addr replace 10.40.0.9/24 dev macsec0 && ip -n lh link set macsec0 up; done) >/dev/null 2>&1 &
ip -n lh addr add 10.40.0.8/24 dev eth0
check_not "before a login nothing passes" nsping lh 10.40.0.1
check "and the port says what it waits for" has r1 "show macsec interface l1" 'Problem : no host has logged in with 802.1X'
ip -n lh addr del 10.40.0.8/24 dev eth0
login tls " eap=TLS
 identity=\"laptop\"
 client_cert=\"$R/laptop.pem\"
 private_key=\"$R/laptop.key\""
wait_for 30 "a login with EAP-TLS secures the link" secured r1 l1
check "with the key of the login, and the router as key server" has r1 "show mka sessions interface l1" 'l1 802.1X Secured YES'
check "the session shows it" has r1 "show authentication sessions interface l1 details" 'MACsec: key from this login'
wait_for 10 "traffic" nsping lh 10.40.0.1
# wpa_supplicant cannot change to the key of another login while the one before works; the
# router must notice and stay with that one
ip netns exec lh ping -i0.05 -c1500 -W1 10.40.0.1 >/tmp/flood.out 2>&1 &
flood=$!
sleep 2
for i in 1 2 3; do r1 "dot1x re-authenticate interface l1" >/dev/null; sleep $((i * 10)); done
check "the logins made keys" [ "$(grep -c 'host authorized.*interface=l1' /tmp/r1.log)" -ge 4 ]
wait $flood
check "three more logins: $(grep loss /tmp/flood.out)" grep -q ' 0% packet loss' /tmp/flood.out
check "the link is secured" secured r1 l1
check_not "and the host was not asked for more logins" grep -q 'does not use the key.*interface=l1' /tmp/r1.log
key=$(keyid r1 l1)
login peap " eap=PEAP
 identity=\"alice\"
 password=\"wonderland\"
 phase2=\"auth=MSCHAPV2\""
wait_for 40 "PEAP as well" secured r1 l1
wait_for 20 "traffic" nsping lh 10.40.0.1
check "with another key" [ "$key" != "$(keyid r1 l1)" ]
r1 "clear authentication sessions interface l1" >/dev/null
sleep 1
wait_for 60 "the host logs in again" secured r1 l1 || {
	grep dot1x /tmp/r1.log | tail -15
	r1 "show authentication sessions interface l1 details"
	tail -60 /tmp/wpa/peap.log
}

echo "== restarts =="
c0=$(clear_frames)
kill "$(cat /tmp/r2.pid)"; sleep 3
check "a stopped router leaves its port closed" sh -c "tc -n ns2 filter show dev e1 ingress | grep -q bgprouter_ms_in"
start2
wait_for 40 "secured after r2 restarts" secured r2 e1
wait_for 20 "traffic" png 10.1.1.2
kill -9 "$(cat /tmp/r1.pid)"; sleep 1
start1
wait_for 40 "secured after r1 crashed" secured r1 e1
wait_for 20 "traffic" png 10.1.1.2
wait_for 60 "the trunk too" nsping ha 10.10.0.12
wait_for 60 "the host with 802.1X logged in again for a key" secured r1 l1
wait_for 20 "and has traffic" nsping lh 10.40.0.1
ip link set e1 down; sleep 2; ip link set e1 up
wait_for 30 "after the link was down" png 10.1.1.2
r1 "clear mka sessions interface e1" >/dev/null
sleep 1
wait_for 30 "after clear mka sessions" png 10.1.1.2
check "nothing readable was on the cable in all of this" secured_since "$c0"

echo "== taking it away =="
conf r1 "interface e1" "no macsec"
check_not "one side alone is refused" png 10.1.1.2
conf r2 "interface e1" "no macsec"
wait_for 10 "without MACsec on both sides, plain traffic" png -s 1472 -M do 10.1.1.2
check_not "no devices are left" sh -c "ip link show ms-e1 || ip link show mo-e1"
check_not "no classifiers either" sh -c "{ tc filter show dev e1 ingress; tc filter show dev e1 egress; } | grep bgprouter_ms"
check "the MTUs are back" sh -c '[ "$(cat /sys/class/net/e1/mtu) $(cat /proc/sys/net/ipv6/conf/e1/mtu) $(cat /sys/class/net/e1.30/mtu)" = "1500 1500 1500" ] && ! ip route show 10.1.1.0/24 | grep mtu'
for l in /tmp/r1.log /tmp/r2.log; do check_not "no panic in $l" grep -E 'panic|goroutine ' $l; done
echo
echo "passed: $pass  failed: $failed"
if [ "$failed" -ne 0 ]; then grep -i macsec /tmp/r1.log | tail -40; echo ---; grep -i macsec /tmp/r2.log | tail -20; fi
[ "$failed" -eq 0 ]

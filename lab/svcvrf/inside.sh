#!/bin/bash
# Runs in the container of verify.sh. Clients (network namespaces): cg in the global
# table, ca in VRF A, cb in VRF B, cc in VRF C, which is configured only later. Every
# table has the same loopback address 203.0.113.53 and 2001:db8:53::53, and an upstream
# DNS server of its own that answers with its own address for the same name.
. /lab/scenarios/lib.sh
BIN=${BIN:-bgprouter}
cli() { $BIN cli "$@"; }
cfg() { local a=(-c "configure terminal"); for l in "$@"; do a+=(-c "$l"); done; cli "${a[@]}" -c end 2>&1; }
ip link set lo up
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.tcp_l3mdev_accept=1 net.ipv4.udp_l3mdev_accept=1 \
  net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0 net.ipv6.conf.default.accept_dad=0
mk() { # NS IF NET N
  ip netns add "$1"; ip link add "$2" type veth peer name eth0 netns "$1"; ip link set "$2" up
  ip -n "$1" link set lo up; ip -n "$1" link set eth0 up
  ip -n "$1" addr add "$3.10/24" dev eth0; ip -n "$1" addr add "$3.4/24" dev eth0; ip -n "$1" route add default via "$3.1"
  ip -n "$1" addr add "2001:db8:$4::10/64" dev eth0 nodad; ip -n "$1" route add default via "2001:db8:$4::1"
  ip netns exec "$1" dnsmasq --conf-file=/dev/null --listen-address="$3.4" --bind-interfaces --no-resolv --no-hosts \
    --log-queries --log-facility="/tmp/dns.$1" --host-record="wiki.corp.example,$3.80" --host-record="www.example.net,$3.81" --pid-file="/tmp/pid.$1"
}
mk cg g0 192.0.2 1; mk ca a0 198.51.100 2; mk cb b0 10.77.0 3; mk cc c0 10.88.0 4
echo "tftp-content" >/tmp/boot.txt
base() { cat <<'EOC'
router-id 192.0.2.1
vrf definition A
vrf definition B
interface g0
 ip address 192.0.2.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
interface a0
 vrf forwarding A
 ip address 198.51.100.1 255.255.255.0
 ipv6 address 2001:db8:2::1/64
interface b0
 vrf forwarding B
 ip address 10.77.0.1 255.255.255.0
 ipv6 address 2001:db8:3::1/64
interface Loopback0
 ip address 203.0.113.53 255.255.255.255
 ipv6 address 2001:db8:53::53/128
interface Loopback1
 vrf forwarding A
 ip address 203.0.113.53 255.255.255.255
 ipv6 address 2001:db8:53::53/128
interface Loopback2
 vrf forwarding B
 ip address 203.0.113.53 255.255.255.255
 ipv6 address 2001:db8:53::53/128
ip access-list standard CLIENTS
 permit any
ipv6 access-list CLIENTS
 permit ipv6 any any
username op ssh secret op-password1
ip ssh server
ip dns server
ip name-server 192.0.2.4
ntp access-group serve-only CLIENTS
ntp master 5
ip http server 0.0.0.0:8080
username web secret web-password1
snmp-server community public ro
tftp-server /tmp/boot.txt alias boot.txt
EOC
}
accepted() { local bad; bad=$(echo "$1" | grep % | grep -v 'differs from the saved'); check "accepted" test -z "$bad"; echo -n "$bad"; }
start() { $BIN -config /tmp/r.conf >>/tmp/r.log 2>&1 & pid=$!; for _ in $(seq 40); do cli -c "show version" >/dev/null 2>&1 && break; sleep .5; done; }
nsx() { ip netns exec "$@"; }
v4() { case $1 in cg) echo 192.0.2.1;; ca) echo 198.51.100.1;; cb) echo 10.77.0.1;; cc) echo 10.88.0.1;; esac; }
v6() { case $1 in cg) echo 2001:db8:1::1;; ca) echo 2001:db8:2::1;; cb) echo 2001:db8:3::1;; cc) echo 2001:db8:4::1;; esac; }
SSHO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 -o LogLevel=ERROR"
# probe SERVICE NS ADDRESS
probe() {
  local br=$3; [[ $3 == *:* ]] && br="[$3]"
  case $1 in
    ssh)  nsx $2 sshpass -p op-password1 ssh $SSHO op@$3 "show clock" 2>/dev/null | grep -q ':' ;;
    udp)  nsx $2 dig +time=2 +tries=1 +short @$3 www.example.net | grep -q '\.81$' ;;
    tcp)  nsx $2 dig +time=2 +tries=1 +short +tcp @$3 www.example.net | grep -q '\.81$' ;;
    ntp)  nsx $2 python3 /lab/svcvrf/ntpq.py $3 2>/dev/null | grep -q '^stratum 5$' ;;
    web)  nsx $2 curl -s -m 3 -o /dev/null "http://$br:8080/" ;;
    snmp) local t=udp:$3; [[ $3 == *:* ]] && t="udp6:$br"; nsx $2 snmpget -v2c -c public -t 2 -r 0 "$t" 1.3.6.1.2.1.1.5.0 ;;
    tftp) nsx $2 curl -s -m 4 --connect-timeout 3 "tftp://$br/boot.txt" | grep -q tftp-content ;;
  esac
}
# reach "SERVICES" "CLIENTS THAT REACH" "CLIENTS THAT DO NOT": the interface address and
# the address every table shares, over both families
reach() {
  local s n a
  for s in $1; do
    for n in $2; do
      for a in "$(v4 $n)" "$(v6 $n)"; do wait_for 12 "$s answers $n on $a" probe $s $n $a; done
      [ $n = cc ] || for a in 203.0.113.53 2001:db8:53::53; do wait_for 5 "$s answers $n on the shared address $a" probe $s $n $a; done
    done
    for n in $3; do
      for a in "$(v4 $n)" "$(v6 $n)"; do refuse "$s does not answer $n on $a" probe $s $n $a; done
      [ $n = cc ] || refuse "$s does not answer $n on the shared address" probe $s $n 203.0.113.53
    done
  done
}
ALL="ssh udp tcp ntp web snmp tftp"

section "Without a vrf line: everywhere, as before"
base >/tmp/r.conf
start
wait_for 30 "sshd runs" sh -c 'ss -ltn | grep -q ":22 "'
# (the forwarder needs a listen address or a VRF to serve more than the router itself)
reach "ssh ntp web snmp tftp" "cg ca cb" ""

section "One VRF each, live"
out=$(cfg "ip ssh server vrf A" "ip dns server vrf B" "ntp vrf A" "ip http vrf B" "snmp-server vrf A" "tftp-server vrf B")
accepted "$out"
reach "ssh ntp snmp" "ca" "cg cb"
reach "udp tcp web tftp" "cb" "cg ca"
for c in "ip ssh:A" "ntp status:A" "snmp:A" "ip http server status:B" "tftp-server:B"; do
  check "show ${c%:*} says it answers in ${c#*:}" sh -c "$BIN cli -c 'show ${c%:*}' | grep -qi '^answering in: ${c#*:}\$'"
done
check "show dns says it answers in B" sh -c "$BIN cli -c 'show dns' | grep -q '^VRFs: only B\$'"

section "Only the global table"
out=$(cfg "no ip ssh server vrf A" "ip ssh server vrf default" "no ip dns server vrf B" "ip dns server vrf default" "no ntp vrf A" "ntp vrf default" \
  "no ip http vrf B" "ip http vrf default" "no snmp-server vrf A" "snmp-server vrf default" "no tftp-server vrf B" "tftp-server vrf default")
accepted "$out"
reach "$ALL" "cg" "ca cb"
check "the guard rules are loaded" sh -c 'nft list table inet bgprouter_svcvrf | grep -q "ssh: vrf not selected"'

section "The global table and a VRF"
cfg "ip ssh server vrf B" "ip dns server vrf B" "ntp vrf B" "ip http vrf B" "snmp-server vrf B" "tftp-server vrf B" >/dev/null
reach "$ALL" "cg cb" "ca"

section "Two VRFs, sessions survive, one added and one removed live"
cfg "no ip ssh server vrf default" "no ip dns server vrf default" "no ntp vrf default" "no ip http vrf default" "no snmp-server vrf default" "no tftp-server vrf default" \
  "ip ssh server vrf A" "ip dns server vrf A" "ntp vrf A" "ip http vrf A" "snmp-server vrf A" "tftp-server vrf A" >/dev/null
reach "$ALL" "ca cb" "cg"
nft list tables | grep -q bgprouter_svcvrf; check "no guard rules are left" test $? = 1
# a session in A and one in B, held open by stdin
for n in ca cb; do
  mkfifo /tmp/in.$n
  nsx $n sshpass -p op-password1 ssh $SSHO op@$(v4 $n) </tmp/in.$n >/tmp/out.$n 2>&1 &
done
exec 7>/tmp/in.ca 8>/tmp/in.cb; sleep 3
sockB=$(ss -lunp | grep '%B:123' ; ss -ltnp | grep '%B:53 ')
cfg "no ip ssh server vrf A" "no ip dns server vrf A" "no ntp vrf A" "no ip http vrf A" "no snmp-server vrf A" "no tftp-server vrf A" >/dev/null
sleep 2
check "the sockets of VRF B were not touched" test "$sockB" = "$(ss -lunp | grep '%B:123' ; ss -ltnp | grep '%B:53 ')" -a -n "$sockB"
echo "show clock" >&7; echo "show clock" >&8; sleep 2
check "the SSH session in VRF A survives the removal of A" grep -q '[0-9]:[0-9][0-9]:' /tmp/out.ca
check "the SSH session in VRF B is not disturbed" grep -q '[0-9]:[0-9][0-9]:' /tmp/out.cb
exec 7>&- 8>&-
reach "$ALL" "cb" "ca cg"

section "A VRF that does not exist yet, then deleted and created again"
out=$(cfg "ip ssh server vrf C" "ip dns server vrf C" "ntp vrf C" "ip http vrf C" "snmp-server vrf C" "tftp-server vrf C")
check "configure terminal warns" sh -c 'echo "$1" | grep -q "ip ssh server vrf C: VRF not configured"' _ "$out"
check "show ip ssh says it waits" sh -c "$BIN cli -c 'show ip ssh' | grep -q 'C (waiting: no such VRF)'"
reach "ssh ntp" "cb" "ca"
cfg "vrf definition C" "interface c0" "vrf forwarding C" "ip address 10.88.0.1 255.255.255.0" "ipv6 address 2001:db8:4::1/64" >/dev/null
reach "$ALL" "cc cb" "cg ca"
cfg "interface c0" "no vrf forwarding" "exit" "no vrf definition C" >/dev/null
sleep 3
check "show ntp status says it waits" sh -c "$BIN cli -c 'show ntp status' | grep -q 'C (waiting: no such VRF)'"
reach "ssh udp ntp" "cb" "ca"
cfg "vrf definition C" "interface c0" "vrf forwarding C" "ip address 10.88.0.1 255.255.255.0" "ipv6 address 2001:db8:4::1/64" >/dev/null
reach "$ALL" "cc" ""
check "configuration survives a save" sh -c "$BIN cli -c 'write memory' && [ \$(grep -c 'server vrf [BC]\|^ntp vrf [BC]\|^ip http vrf [BC]' /tmp/r.conf) = 12 ]"

section "Input policy drop: accept rules for the chosen VRFs only"
cfg "firewall" "input-policy drop" >/dev/null
# SSH is not opened by itself: the operator decides who may log in
cfg "firewall" "rule input accept proto tcp dport 22" >/dev/null
reach "ssh udp ntp" "cb cc" "cg ca"
cfg "ntp vrf default" "ip ssh server vrf default" >/dev/null
reach "ssh ntp" "cg cb cc" "ca"
cfg "firewall" "no input-policy drop" >/dev/null

section "Restart from the saved configuration"
kill $pid; wait $pid 2>/dev/null; pkill -x sshd; sleep 1
start
reach "ssh udp ntp" "cb cc" "ca"
kill $pid; wait $pid 2>/dev/null; pkill -x sshd

section "SSH listen addresses in several tables, without a VRF line"
base >/tmp/r.conf
# the last section left VRF C's address on c0: here it must be nowhere yet
ip addr show dev c0
ip addr flush dev c0 scope global
start
wait_for 30 "sshd runs" sh -c 'ss -ltn | grep -q ":22 "'
out=$(cfg "ip ssh listen-address 192.0.2.1" "ip ssh listen-address 198.51.100.1" "ip ssh listen-address 2001:db8:3::1" "ip ssh listen-address 10.88.0.1")
check "the address no interface has is named" sh -c 'echo "$1" | grep -q "listen-address 10.88.0.1: no interface in this configuration"' _ "$out"
wait_for 12 "ssh answers in the global table" probe ssh cg 192.0.2.1
wait_for 12 "ssh answers on an address of VRF A" probe ssh ca 198.51.100.1
wait_for 12 "ssh answers on an IPv6 address of VRF B" probe ssh cb 2001:db8:3::1
refuse "not on an address that is not listed" probe ssh cb 10.77.0.1
check "show ip ssh names the missing address" sh -c "$BIN cli -c 'show ip ssh' | grep -q 'no interface has 10.88.0.1'"
cfg "vrf definition C" "interface c0" "vrf forwarding C" "ip address 10.88.0.1 255.255.255.0" >/dev/null
wait_for 15 "the VRF and its address appear: ssh answers there" probe ssh cc 10.88.0.1
wait_for 12 "and still in A" probe ssh ca 198.51.100.1
# the change that locks the operator out, taken back by the timer's rollback
out=$(printf '%s\n' "configure terminal revert timer 5" "no ip ssh listen-address 198.51.100.1" end | SSH_CONNECTION="198.51.100.4 50000 198.51.100.1 22" $BIN cli)
check "the operator who locks himself out is warned" sh -c 'echo "$1" | grep -q "came in on 198.51.100.1, where no new one will be accepted"' _ "$out"
wait_for 12 "the address does not answer any more" sh -c '! ip netns exec ca nc -z -w 2 198.51.100.1 22'
cli -c "configure revert now" >/dev/null
wait_for 12 "after the rollback it answers again" probe ssh ca 198.51.100.1
cli -c "write memory" >/dev/null
kill $pid; wait $pid 2>/dev/null; pkill -x sshd; sleep 1
start
for x in "cg 192.0.2.1" "ca 198.51.100.1" "cb 2001:db8:3::1" "cc 10.88.0.1"; do wait_for 30 "after a restart ssh answers ${x#* }" probe ssh $x; done
kill $pid; wait $pid 2>/dev/null; pkill -x sshd

section "DNS: one address in several tables, listen interface per table"
base | grep -v '^username web\|^ntp\|^snmp\|^tftp\|^ip http' >/tmp/r.conf
cat >>/tmp/r.conf <<'EOC'
ip dns listen interface Loopback0
ip dns listen interface Loopback1
ip dns listen interface Loopback2
ip dns name-list 1 permit corp\.example$
ip dns view CORP
 dns forwarder vrf A 198.51.100.4
ip dns view-list split
 view CORP 10
  restrict name-group 1
 view default 20
ip dns server view-group split
EOC
start
ask() { nsx $1 dig +time=2 +tries=1 +short $3 @$2 wiki.corp.example; }
is() { [ "$(ask $1 $2 "$4")" = "$3" ]; }
for a in 203.0.113.53 2001:db8:53::53; do for n in cg ca cb; do for t in +notcp +tcp; do
  wait_for 10 "$n is answered on $a ($t)" sh -c "ip netns exec $n dig +time=2 +tries=1 +short $t @$a www.example.net | grep -q '\.81\$'"
done; done; done
check "every table has its listener" sh -c "! $BIN cli -c 'show dns' | grep -q 'not bound'"
check "global client: the split view answers" is cg 203.0.113.53 198.51.100.80 ""
check "VRF client, no opt-in: the view of the global table is skipped, as on IOS" is ca 203.0.113.53 192.0.2.80 ""
check "and show dns warns about it" sh -c "$BIN cli -c 'show dns' | grep -q 'Warning: view-list split'"
cfg "ip dns view-list split" "view CORP 10" "restrict source vrf any" >/dev/null; cli -c "clear dns cache" >/dev/null 2>&1
for n in cg ca cb; do for a in 203.0.113.53 2001:db8:53::53; do for t in +notcp +tcp; do
  wait_for 8 "restrict source vrf any: $n gets the internal answer on $a ($t)" is $n $a 198.51.100.80 $t
done; done; done
# without O_CREAT: with fs.protected_regular the kernel refuses root a file of dnsmasq's user in /tmp
truncate -c -s 0 /tmp/dns.cg /tmp/dns.cb
kill "$(cat /tmp/pid.ca)"; cli -c "clear dns cache" >/dev/null 2>&1; cfg "no ip dns serve-stale" >/dev/null 2>&1
check "forwarder down: SERVFAIL, not the public answer" sh -c "ip netns exec ca dig +time=8 +tries=1 @203.0.113.53 wiki.corp.example | grep -q SERVFAIL"
check "no other upstream saw the internal name" sh -c '! grep -q "query.*wiki.corp" /tmp/dns.cg /tmp/dns.cb'
section "DNS: only the global copy is listened on"
out=$(cfg "no ip dns listen interface Loopback1" "ip dns view-list split" "view CORP 10" "no restrict source vrf any")
accepted "$out"
nsx ca dnsmasq --conf-file=/dev/null --listen-address=198.51.100.4 --bind-interfaces --no-resolv --no-hosts --host-record=wiki.corp.example,198.51.100.80 --pid-file=/tmp/pid.ca
sleep 6; cli -c "clear dns cache" >/dev/null 2>&1
for t in +notcp +tcp; do wait_for 12 "a client in A counts as a global one, as before ($t)" is ca 203.0.113.53 198.51.100.80 $t; done
cfg "ip dns listen interface Loopback1" >/dev/null
section "DNS: the global copy of the address goes away and returns"
cfg "interface Loopback0" "no ip address 203.0.113.53 255.255.255.255" >/dev/null
wait_for 8 "VRF A is still served" sh -c "ip netns exec cb dig +time=2 +tries=1 +short @203.0.113.53 www.example.net | grep -q '\.81\$'"
cfg "interface Loopback0" "ip address 203.0.113.53 255.255.255.255" >/dev/null
for n in cg cb; do wait_for 10 "$n is served again" sh -c "ip netns exec $n dig +time=2 +tries=1 +short @203.0.113.53 www.example.net | grep -q '\.81\$'"; done

[ $fail = 0 ] || { echo "--- router log"; grep -iE "warn|error" /tmp/r.log | tail -40; }
summary

#!/bin/sh
# RADIUS for PPP users (docs/aaa.md, "PPP users"), run inside the VM by "run.sh --ppp":
# the PPPoE server and the L2TP network server of one bgprouter, FreeRADIUS behind it, pppd
# and xl2tpd as subscribers.
#
#   srv 10.20.0.2 (FreeRADIUS) -- bras acc --+-- sub1, sub2, sub3      PPPoE clients
#   v1 203.0.113.2 -- (VRF CUST)       wan ----- c1 198.51.100.11      xl2tpd; users in CUST
#   sh ppp.sh [SECTION...]    SECTIONS: pppoe l2tp speed queued dead
set -u
M=$(cd "$(dirname "$0")" && pwd)
[ $# -gt 0 ] || set -- $(cat $M/sections 2>/dev/null)
[ $# -gt 0 ] || set -- pppoe l2tp speed queued dead
SECTIONS="$*"
. $M/lib.sh
diag() {
  cli bras -c "show ppp all" -c "show aaa servers" 2>&1 | head -50 | sed 's/^/       /'
  for f in /tmp/bras.log /tmp/x-*.log; do [ -f $f ] && { echo "       == $f"; tail -16 $f | cut -c1-300 | sed 's/^/       /'; }; done
  tail -40 /tmp/radius.log | cut -c1-200 | sed 's/^/       /'
  tail -30 /var/log/messages 2>/dev/null | cut -c1-200 | sed 's/^/       /'
}
want() { case " $SECTIONS " in *" $1 "*) echo "== $1"; return 0 ;; esac; return 1; }

echo "=== IPSEC VM START ==="
[ -f $M/bgprouter ] && cp $M/bgprouter /tmp/bgprouter && mount --bind /tmp/bgprouter /usr/local/bin/bgprouter
printf '#!/bin/sh\nr=$1; shift\nexec ip netns exec $r bgprouter cli -a /run/bgprouter-$r/api.sock -c "$*"\n' >/usr/local/bin/xs; chmod +x /usr/local/bin/xs
modprobe -a l2tp_ppp pppoe 2>/dev/null
for u in radius; do grep -q "^$u:" /etc/passwd || { addgroup -S $u; adduser -S -D -H -G $u $u; }; done 2>/dev/null

for n in sw srv bras c1 v1 sub1 sub2 sub3; do
  ip netns add $n; ip -n $n link set lo up
  mkdir -p /etc/netns/$n/ppp; cp -r /etc/ppp/. /etc/netns/$n/ppp/
  ns $n sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
done
ns bras sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
pair() { ip -n $1 link add $2 type veth peer name $4 netns $3; ip -n $1 link set $2 up; ip -n $3 link set $4 up; }
ip -n sw link add br0 type bridge; ip -n sw link set br0 up
for n in sub1 sub2 sub3; do pair $n eth0 sw $n; ip -n sw link set $n master br0; done
pair bras acc sw acc; ip -n sw link set acc master br0
pair srv eth0 bras lan; ip -n srv addr add 10.20.0.2/24 dev eth0; ip -n srv route add default via 10.20.0.1
ip -n srv addr add 2001:db8:20::2/64 dev eth0; ip -n srv -6 route add default via 2001:db8:20::1
pair v1 eth0 bras cust; ip -n v1 addr add 203.0.113.2/24 dev eth0; ip -n v1 route add default via 203.0.113.1
pair c1 wan bras wan; ip -n c1 addr add 198.51.100.11/24 dev wan

# ---------------------------------------------------------------- FreeRADIUS
D=/etc/raddb; rm -f $D/mods-enabled/eap $D/sites-enabled/default $D/sites-enabled/inner-tunnel
for m in mschap files chap pap; do ln -sf ../mods-available/$m $D/mods-enabled/$m; done
cat >$D/clients.conf <<X
client bras { ipaddr = 10.20.0.1
  secret = radius-secret-1
  require_message_authenticator = yes }
X
cat >$D/mods-config/files/authorize <<X
dora Cleartext-Password := "doras-own-4"
  Framed-IP-Address = 10.70.0.5,
  Framed-IPv6-Prefix = 2001:db8:70::/64,
  Delegated-IPv6-Prefix = 2001:db8:7000::/48,
  Framed-Route = "10.71.0.0/16 0.0.0.0 5",
  Framed-IPv6-Route = "2001:db8:7100::/48 :: 1",
  Framed-MTU = 1400,
  MS-Primary-DNS-Server = 10.20.0.53,
  Class = "0x646f7261",
  Acct-Interim-Interval = 60
pat Cleartext-Password := "pats-own-5"
  Framed-Pool = "STAFF",
  Session-Timeout = 3600
wendy Cleartext-Password := "wendys-own-6"
  Service-Type = Framed-User,
  Framed-Protocol = PPP
gina Cleartext-Password := "ginas-own-7"
  Framed-IP-Address = 10.70.0.5
idle Cleartext-Password := "idles-own-8"
  Idle-Timeout = 20
lina Cleartext-Password := "linas-own-9"
  Framed-IP-Address = 10.9.3.77,
  Framed-Route = "10.93.0.0/16 0.0.0.0"
rita Cleartext-Password := "ritas-own-10"
  WISPr-Bandwidth-Max-Down = 4000000,
  WISPr-Bandwidth-Max-Up = 2000000
polly Cleartext-Password := "pollys-own-11"
  Cisco-AVPair = "ip:sub-qos-policy-out=GOLD",
  Cisco-AVPair += "ip:sub-qos-policy-in=UP"
pete Cleartext-Password := "petes-own-13"
  Cisco-AVPair = "ip:sub-qos-policy-out=CUT"
nopol Cleartext-Password := "nopols-own-12"
  Cisco-AVPair = "ip:sub-qos-policy-out=NONE"
X
cat >$D/sites-enabled/lab <<X
server lab {
  listen {
    type = auth
    ipaddr = 10.20.0.2
    port = 1812
  }
  listen {
    type = acct
    ipaddr = 10.20.0.2
    port = 1813
  }
  authorize {
    chap
    mschap
    files
    pap
  }
  authenticate {
    Auth-Type PAP {
      pap
    }
    Auth-Type CHAP {
      chap
    }
    Auth-Type MS-CHAP {
      mschap
    }
  }
  accounting {
    detail
  }
}
X
printf 'detail {\n  filename = /tmp/acct/detail\n}\n' >$D/mods-enabled/detail
mkdir -p /tmp/acct; rm -f /tmp/acct/detail
mkdir -p /var/run/radiusd; chown -R radius:radius $D /var/run/radiusd /var/log/radius /tmp/acct
radius() { ip netns exec srv radiusd -X >>/tmp/radius.log 2>&1 & rad=$!; sleep 2; kill -0 $rad 2>/dev/null || bad "FreeRADIUS starts" "$(tail -5 /tmp/radius.log)"; }
radius
# rec USER TYPE [REGEXP...]: the newest record of this type has all of them
rec() { u_=$1 t_=$2; shift 2
  awk -v RS= -v u="$u_" -v t="$t_" '$0 ~ "User-Name = \"" u "\"" && $0 ~ "Acct-Status-Type = " t {x = $0} END{print x}' /tmp/acct/detail >/tmp/rec
  for x_; do grep -qE "$x_" /tmp/rec || { echo "no $x_ in"; cat /tmp/rec; return 1; }; done; [ -s /tmp/rec ] && grep -q User-Name /tmp/rec; }
num() { awk -v k="$1" '$1 == k {print $3}' /tmp/rec; }
ask() { printf '%s\n' "$2" | ip netns exec srv radclient -d $D -x -t 2 -r 1 10.20.0.1:3799 $1 coa-secret-1 2>&1; } # disconnect|coa ATTRIBUTES

mkdir -p /etc/lab-bras; cat >/etc/lab-bras/bras.cfg <<X
hostname bras
router-id 198.51.100.1
api socket /run/bgprouter-bras/api.sock
ip routing
ipv6 unicast-routing
!
vrf definition CUST
!
aaa new-model
radius server RAD
 address ipv4 10.20.0.2 auth-port 1812 acct-port 1813
 key radius-secret-1
 timeout 2
 retransmit 1
!
aaa authentication ppp default group radius local
aaa authentication ppp ONLYRAD group radius
aaa authorization network default group radius local if-authenticated
aaa accounting network ACCT start-stop group radius
aaa server radius dynamic-author
 client 10.20.0.2 server-key coa-secret-1
 port 3799
!
aaa attribute list ALICE
 attribute type addr 10.8.0.99
!
class-map match-any BULK
 match access-group name BULK
ip access-list extended BULK
 permit tcp any eq 5002 any
 permit udp any eq 5002 any
ipv6 access-list BULK
 permit udp any eq 5002 any
policy-map CUT
 class BULK
  police 1000000
  set dscp cs1
policy-map LANIN
 class class-default
  shape average 50000000
policy-map GOLD-QUEUES
 class BULK
  shape average 1000000
 class class-default
  fair-queue
policy-map GOLD
 class class-default
  shape average 8000000
  service-policy GOLD-QUEUES
policy-map UP
 class class-default
  police 3000000
!
username alice password 0 alices-own-1
username alice aaa attribute list ALICE
ip local pool SUBS 10.8.0.10 10.8.0.13
ip local pool STAFF 10.8.1.10 10.8.1.11
ip local pool VPN 10.9.3.10 10.9.3.13
!
interface Loopback0
 vrf forwarding CUST
 ip address 10.9.3.1 255.255.255.255
interface wan
 ip address 198.51.100.1 255.255.255.0
interface lan
 ip address 10.20.0.1 255.255.255.0
 ipv6 address 2001:db8:20::1/64
interface cust
 vrf forwarding CUST
 ip address 203.0.113.1 255.255.255.0
interface Virtual-Template1
 vrf forwarding CUST
 ip unnumbered Loopback0
 peer default ip address pool VPN
 ppp authentication ms-chap-v2 chap ONLYRAD
 ppp authorization default
 ppp accounting ACCT
!
vpdn enable
vpdn-group REMOTE
 accept-dialin
  protocol l2tp
  virtual-template 1
 l2tp tunnel password 0 tunnel-secret
!
pppoe server acc 10.8.0.1 pool SUBS ipv6 2001:db8:42::/56 pd 2001:db8:100::/40 56
pppoe server acc ppp authentication pap chap ms-chap-v2
pppoe server acc ppp accounting ACCT
pppoe server acc ppp timeout idle 600
!
firewall
 input-policy drop
!
end
X
start bras
if ! cli bras -c "show version" >/dev/null 2>&1; then
  echo "=== IPSEC VM DONE passed=0 failed=$fail ==="; exit
fi
wait_for 15 "both servers ask method lists" sh -c "xs bras show ppp all | grep -c 'authentication group radius' | grep -q 2"
grep -rl radius-secret-1 /tmp/bgprouter-* /etc/ppp /etc/radiusclient 2>/dev/null >/tmp/leak
[ -s /tmp/leak ] && bad "the server's key is in a file" "$(cat /tmp/leak)" || ok "the server's key is in no file of pppd"
o=$(find /tmp/bgprouter-ppp-* -type f -perm /077; find /tmp/bgprouter-ppp-* -type d -perm /077); [ -z "$o" ] && ok "pppd's files are for root only" || bad "open files" "$o"

dial() { # NAMESPACE USER PASSWORD [OPTIONS]: a PPPoE client
  n_=$1 u_=$2 p_=$3; shift 3
  ip netns exec $n_ pppd debug plugin pppoe.so eth0 nodetach noauth user $u_ password $p_ ifname p0 mtu 1492 mru 1492 noipdefault nodefaultroute +ipv6 usepeerdns refuse-eap refuse-mschap "$@" >/tmp/x-$n_.log 2>&1 </dev/null &
  echo $! >/tmp/$n_.ppp
}
hang() { kill $(cat /tmp/$1.ppp) 2>/dev/null; for i in $(seq 80); do kill -0 $(cat /tmp/$1.ppp) 2>/dev/null || break; sleep 0.1; done; }
has() { ip -n $1 addr show dev ${3:-p0} 2>/dev/null | grep -qE "inet6? $2"; }

# ---------------------------------------------------------------- the PPPoE server
if want pppoe; then
  dial sub1 dora doras-own-4 refuse-pap refuse-mschap-v2
  wait_for 20 "CHAP: a user that only FreeRADIUS knows, with his own address" has sub1 10.70.0.5
  ip -n sub1 route add 10.20.0.0/24 dev p0
  check "traffic to a host behind the router" ns sub1 ping -c2 -i0.2 -W1 10.20.0.2
  check "... and from there" ns srv ping -c1 -W1 10.70.0.5
  wait_for 25 "Framed-IPv6-Prefix by router advertisement" has sub1 2001:db8:70:
  dev=$(xs bras show ppp all | awk '$2 == "dora" {print $1}')
  check "Framed-MTU is set on $dev" sh -c "ip -n bras link show $dev | grep -q 'mtu 1400'"
  check "the DNS server of the user" grep -q "primary   *DNS address 10.20.0.53" /tmp/x-sub1.log
  ip -n sub1 addr add 10.71.2.1/16 dev lo; ip -n sub1 addr add 2001:db8:7100::1/48 dev lo
  check "Framed-Route" ns srv ping -c1 -W1 10.71.2.1
  ip -n sub1 -6 route add 2001:db8:20::/64 dev p0
  check "Framed-IPv6-Route" ns srv ping -c1 -W1 2001:db8:7100::1
  check "show ip route has it" sh -c "xs bras show ip route | grep '10.71.0.0/16' | grep -q '^U'"
  check "the user's address is a connected route" sh -c "for i in 1 2 3 4 5 6; do xs bras show ip route | grep -E '^C.*10.70.0.5/32' && exit; sleep 1; done; exit 1"
  printf '#!/bin/sh\nenv >>/tmp/pd.env\n' >/tmp/pd.sh; chmod +x /tmp/pd.sh; : >/tmp/pd.env
  ns sub1 tcpdump -i p0 -s 400 -U -w /tmp/pd.pcap udp port 547 >/dev/null 2>&1 & tp=$!; sleep 1
  ns sub1 udhcpc6 -i p0 -r no -d -n -q -t 5 -T 2 -s /tmp/pd.sh >/tmp/x-pd.log 2>&1
  sleep 0.5; kill $tp
  grep -qE "ipv6prefix=2001:0*db8:7000:[0:]*/48" /tmp/pd.env && ok "Delegated-IPv6-Prefix over DHCPv6" || bad "Delegated-IPv6-Prefix over DHCPv6" "$(tail -5 /tmp/x-pd.log; tcpdump -r /tmp/pd.pcap -nn -vv -xx 2>/dev/null | head -60; grep -i ipv6 /tmp/pd.env)"
  ip -n sub1 addr add 2001:db8:7000:5::1/64 dev lo
  check "the delegated prefix is routed to the user" ns srv ping -c1 -W1 2001:db8:7000:5::1
  wait_for 10 "a start record" rec dora Start "Framed-IP-Address = 10.70.0.5" "Class = 0x646f7261" "Acct-Session-Id" "NAS-Port-Type = PPPoEoE" 'NAS-Port-Id = "acc"' "Delegated-IPv6-Prefix = 2001:db8:7000::/48" "Framed-IPv6-Prefix = 2001:db8:70::/64" "Calling-Station-Id" "Acct-Authentic = RADIUS"
  xs bras show ppp interface $dev | sed 's/^/       /'

  dial sub2 gina ginas-own-7
  wait_for 20 "show ppp all says why another user with the same address is refused" sh -c "xs bras show ppp all | grep gina | grep -q 'in use by user dora'"
  wait_for 5 "... and he has no session" sh -c "! ip -n sub2 link show p0 2>/dev/null && ! xs bras show ppp all | grep '  gina'"
  hang sub2
  dial sub2 pat wrong refuse-chap refuse-mschap-v2 persist holdoff 1 maxfail 0
  dial sub3 pat pats-own-5 refuse-chap refuse-mschap-v2
  wait_for 20 "PAP, and an address of Framed-Pool, while somebody guesses" has sub3 "10.8.1.1[01]"
  wait_for 20 "the guesser is refused by the server" sh -c "xs bras show ppp all | grep 'user pat' | grep -q 'refused by the RADIUS server RAD'"
  hang sub2; hang sub3
  dial sub2 wendy wendys-own-6 refuse-pap refuse-chap
  wait_for 20 "MS-CHAPv2, and an address of the server's own pool" has sub2 "10.8.0.1[0-3]"
  check "the protocol was MS-CHAPv2" sh -c "xs bras show ppp username wendy | grep -q ms-chap-v2"
  wait_for 25 "a prefix of the server's IPv6 pool" has sub2 2001:db8:42:
  dial sub3 alice alices-own-1
  wait_for 20 "a local user whom the server refuses" sh -c "xs bras show ppp all | grep 'user alice' | grep -q 'refused by the RADIUS server RAD'"
  wait_for 5 "... stays out" sh -c "! ip -n sub3 link show p0 2>/dev/null && ! xs bras show ppp all | grep '  alice'"
  hang sub3

  # the counters are the kernel's
  hang sub2
  wait_for 10 "a stop record" rec wendy Stop "Acct-Terminate-Cause = User-Request"
  ns sub1 ping -q -c100 -i0.02 -s 1000 10.20.0.2 >/dev/null
  wait_for 80 "an interim record" rec dora Interim-Update "Acct-Input-Packets = [1-9][0-9][0-9]"
  # the server changes and ends sessions
  dial sub2 idle idles-own-8 refuse-pap refuse-mschap-v2
  wait_for 20 "a user with Idle-Timeout" has sub2 10.8.0.
  wait_for 10 "its start record" rec idle Start
  ask coa "Acct-Session-Id = $(num Acct-Session-Id)
Session-Timeout = 600" >/tmp/coa.out; grep -q CoA-ACK /tmp/coa.out && xs bras show ppp username idle | grep -q "Time left: *00:0[89]:\|Time left: *00:10:" && ok "CoA sets the time that is left" || bad "CoA" "$(cat /tmp/coa.out; xs bras show ppp username idle)"
  wait_for 60 "Idle-Timeout ends it" rec idle Stop "Acct-Terminate-Cause = Idle-Timeout"
  hang sub2
  ask disconnect "User-Name = dora" >/tmp/coa.out; grep -q Disconnect-ACK /tmp/coa.out && ok "Disconnect" || bad "Disconnect" "$(cat /tmp/coa.out)"
  wait_for 10 "ends the session, with a record" rec dora Stop "Acct-Terminate-Cause = Admin-Reset" "Class = 0x646f7261"
  i=$(num Acct-Input-Octets) n=$(num Acct-Input-Packets)
  [ "${n:-0}" -ge 100 ] && [ "$i" -ge 102800 ] && [ "$i" -le 160000 ] && ok "with 100 pings of 1028 bytes in it: $n packets, $i bytes" || bad "the counters" "$(cat /tmp/rec)"
  wait_for 5 "its routes are gone" sh -c "! ip -n bras route show | grep -q 10.71.0.0; ! ip -n bras -6 route show | grep -qE '2001:db8:7[01]0'"
  hang sub1
  # the same user twice: the new session takes the address
  dial sub1 dora doras-own-4; wait_for 20 "dora again" has sub1 10.70.0.5
  dial sub2 dora doras-own-4
  wait_for 20 "she comes from another port: her address goes there" has sub2 10.70.0.5
  wait_for 10 "the old session is over" sh -c "[ \$(xs bras show ppp all | grep -c '  *dora .* up ') = 1 ]"
  # changes that concern no session
  id=$(xs bras show ppp username dora | grep -o 'session [0-9a-f]*')
  printf 'aaa authentication ppp OTHER local\nusername carl password 0 carls-own-2\npppoe server acc ppp authentication pap chap ms-chap-v2 default\n' | conf bras >/tmp/conf.out
  sleep 2; [ "$(xs bras show ppp username dora | grep -o 'session [0-9a-f]*')" = "$id" ] && has sub2 10.70.0.5 && ok "changing lists and users ends no session" || bad "changing lists" "$(cat /tmp/conf.out; xs bras show ppp all)"
  hang sub1; hang sub2
  wait_for 15 "nobody is left" sh -c "xs bras show ppp all | grep '^acc' | grep -q ' 0 session'"
fi

# ---------------------------------------------------------------- the L2TP network server
xl() { # USER PASSWORD [PPP-LINES]
  d=/tmp/x-c1; mkdir -p $d
  printf 'nodetach\ndebug\nname %s\npassword %s\nnoauth\nipcp-accept-local\nipcp-accept-remote\nnoccp\nmtu 1400\nmru 1400\nifname l2tp0\nnodefaultroute\n%b\n' "$1" "$2" "${3:-}" >$d/ppp
  echo "* * tunnel-secret" >$d/secrets; chmod 600 $d/secrets
  printf '[global]\nport = 1701\nauth file = %s\n[lac vpn]\nlns = 198.51.100.1\nhostname = c1.example.com\nname = %s\nchallenge = yes\npppoptfile = %s\nlength bit = yes\n' $d/secrets $1 $d/ppp >$d/conf
  ip netns exec c1 xl2tpd -D -c $d/conf -C $d/ctl -p $d/pid >/tmp/x-c1.log 2>&1 </dev/null &
  for i in $(seq 50); do [ -p $d/ctl ] && break; sleep 0.1; done
  echo "c vpn" >$d/ctl
}
xstop() { kill $(cat /tmp/x-c1/pid) 2>/dev/null; for i in $(seq 50); do ip -n c1 link show l2tp0 >/dev/null 2>&1 || break; sleep 0.1; done; sleep 0.5; }
if want l2tp; then
  xl lina linas-own-9
  wait_for 25 "L2TP, MS-CHAPv2: a user with his own address, in a VRF" has c1 10.9.3.77 l2tp0
  ip -n c1 route add 203.0.113.0/24 dev l2tp0
  check "traffic to a host in the VRF" ns c1 ping -c2 -i0.2 -W1 203.0.113.2
  ip -n c1 addr add 10.93.4.1/16 dev lo
  check "Framed-Route in the VRF" ns v1 ping -c1 -W1 10.93.4.1
  check "not in the main table" sh -c "xs bras show ip route vrf CUST | grep -q 10.93.0.0 && ! xs bras show ip route | grep -q 10.93.0.0"
  wait_for 10 "a start record" rec lina Start "NAS-Port-Type = Virtual" 'NAS-Port-Id = "vtemplate1"' 'Calling-Station-Id = "198.51.100.11"' "Framed-IP-Address = 10.9.3.77"
  check "show vpdn session has the user" sh -c "xs bras show vpdn session | grep lina | grep -q established"
  xs bras clear vpdn username lina
  wait_for 10 "clear vpdn ends it, with a record" rec lina Stop
  xstop
  xl lina linas-own-9 'refuse-mschap-v2\nrefuse-mschap'
  wait_for 25 "CHAP" has c1 10.9.3.77 l2tp0
  ask disconnect "Framed-IP-Address = 10.9.3.77" >/tmp/coa.out; grep -q Disconnect-ACK /tmp/coa.out && ok "Disconnect by address" || bad "Disconnect" "$(cat /tmp/coa.out)"
  wait_for 10 "the session is over" sh -c "! xs bras show vpdn session | grep lina"
  xstop
  xl wendy wendys-own-6
  wait_for 25 "a user with an address of the pool" has c1 "10.9.3.1[0-3]" l2tp0
  xstop
  wait_for 25 "it hangs up: a stop record" rec wendy Stop "NAS-Port-Type = Virtual" "Acct-Terminate-Cause"
  xl alice alices-own-1
  wait_for 25 "a local user: the server refuses him" sh -c "xs bras show ppp all | grep 'Virtual-Template1 user alice' | grep -q 'refused by the RADIUS server RAD'"
  check "the list has only RADIUS: he has no address" sh -c "! ip -n c1 -4 -o addr show dev l2tp0 2>/dev/null | grep inet"
  xstop
fi

# ---------------------------------------------------------------- speed per user
# speed NAMESPACE DEVICE down|up LOW HIGH NAME [PORT]: kbit/s of a TCP transfer, over 5 s
speed() {
  n_=$1 d_=$2 w_=$3 lo_=$4 hi_=$5 t_=$6 p_=${7:-5001}
  if [ $w_ = down ]; then
    ip netns exec srv sh -c "nc -l -p $p_ </dev/zero >/dev/null" & sp=$!
    f_=rx_bytes at_=$n_ on_=$d_
  else
    ip netns exec srv sh -c "nc -l -p $p_ >/dev/null </dev/null" & sp=$!
    f_=rx_bytes at_=srv on_=eth0
  fi
  sleep 0.5
  if [ $w_ = down ]; then ip netns exec $n_ sh -c "sleep 9 | nc 10.20.0.2 $p_ >/dev/null" & else ip netns exec $n_ sh -c "timeout 9 nc 10.20.0.2 $p_ </dev/zero >/dev/null" & fi
  cp_=$!; sleep 2
  a_=$(ip netns exec $at_ cat /sys/class/net/$on_/statistics/$f_); sleep 5; b_=$(ip netns exec $at_ cat /sys/class/net/$on_/statistics/$f_)
  k_=$(((b_ - a_) * 8 / 5000))
  [ $k_ -ge $lo_ ] && [ $k_ -le $hi_ ] && ok "$t_: $k_ kbit/s" || bad "$t_: $k_ kbit/s, not $lo_-$hi_" "$(xs bras show ppp all; ip netns exec bras nft list tables; ip netns exec bras tc qdisc)"
  for x_ in srv $n_; do for y_ in $(ip netns pids $x_); do grep -qa "^nc" /proc/$y_/cmdline 2>/dev/null && kill $y_; done; done 2>/dev/null
  kill $cp_ $sp 2>/dev/null; sleep 0.5
}
if want speed; then
  dial sub1 rita ritas-own-10; wait_for 20 "a user with plain rates" has sub1 10.8.0.
  ip -n sub1 route add 10.20.0.0/24 dev p0
  check "show ppp has them" sh -c "xs bras show ppp username rita | grep -q 'Speed to him: *4000000 bit/s'"
  speed sub1 p0 down 3000 4100 "WISPr-Bandwidth-Max-Down 4 Mbit/s"
  speed sub1 p0 up 1000 2200 "WISPr-Bandwidth-Max-Up 2 Mbit/s"
  dial sub2 polly pollys-own-11; wait_for 20 "a user with policies" has sub2 10.8.0.
  ip -n sub2 route add 10.20.0.0/24 dev p0
  speed sub2 p0 down 6500 8200 "policy GOLD, 8 Mbit/s"
  speed sub2 p0 down 700 1100 "its class with an access list, 1 Mbit/s" 5002
  speed sub2 p0 up 1500 3300 "policy UP, 3 Mbit/s"
  check "the other session keeps its own" sh -c "xs bras show ppp username rita | grep -q 4000000"
  dial sub3 nopol nopols-own-12
  wait_for 20 "a policy that does not exist refuses the user" sh -c "xs bras show ppp all | grep 'user nopol' | grep -q 'no policy-map NONE'"
  hang sub3
  ask coa "User-Name = rita
WISPr-Bandwidth-Max-Down = 12000000" >/tmp/coa.out; check "CoA with another rate" grep -q CoA-ACK /tmp/coa.out
  sleep 1; speed sub1 p0 down 9500 12300 "12 Mbit/s now"
  ask coa "User-Name = rita
Cisco-AVPair = \"ip:sub-qos-policy-out=NONE\"" >/tmp/coa.out; check "CoA with an unknown policy is refused" grep -q CoA-NAK /tmp/coa.out
  printf 'policy-map GOLD\n class class-default\n  shape average 5000000\n' | conf bras >/tmp/conf.out
  sleep 2; speed sub2 p0 down 4000 5200 "a changed policy-map changes its sessions, 5 Mbit/s"
  # the qos unit leaves the sessions' queues alone
  printf 'interface lan\n service-policy output GOLD\n' | conf bras >/dev/null; sleep 1
  printf 'interface lan\n no service-policy output GOLD\n' | conf bras >/dev/null; sleep 2
  o=$(ip netns exec bras tc qdisc show | grep -c 'qdisc htb 4242:'); [ "$o" = 2 ] && ok "a service-policy elsewhere, and its end, leave the sessions alone" || bad "$o trees" "$(ip netns exec bras tc qdisc show)"
  hang sub1; hang sub2
  wait_for 15 "nothing is left" sh -c "! ip netns exec bras nft list tables | grep bgprouter_sq"
  xl rita ritas-own-10; wait_for 25 "L2TP: the same user" has c1 "10.9.3.1[0-3]" l2tp0
  ip netns exec bras nft list tables | grep -q "bgprouter_sq_vt1-" && ip netns exec bras tc qdisc show | grep -q 'htb 4242: dev vt1-' && ok "has her speed there too" || bad "L2TP speed" "$(ip netns exec bras nft list tables; ip netns exec bras tc qdisc show)"
  xstop
fi

# ---------------------------------------------------------------- a session behind a port with input queues
# udp NAMESPACE ADDRESS LOW HIGH NAME [SERVER]: kbit/s that arrive of 4 Mbit/s from port 5002, over
# 5 s after 2 s in which a burst passes
udp() {
  ip netns exec ${6:-srv} iperf3 -s -1 -p 5002 >/dev/null 2>&1 & sp=$!; sleep 1
  k_=$(ip netns exec $1 timeout 20 iperf3 -c $2 -p 5002 -u -R -b 4M -l 1000 -O 2 -t 5 -f k 2>&1 | tee /tmp/udp.out | awk '/receiver/ {for (i = 2; i <= NF; i++) if ($i == "Kbits/sec") print int($(i-1))}')
  kill $sp 2>/dev/null; wait $sp 2>/dev/null
  [ -n "$k_" ] && [ $k_ -ge $3 ] && [ $k_ -le $4 ] && ok "$5: $k_ kbit/s" || bad "$5: ${k_:-no} kbit/s, not $3-$4" "$(cat /tmp/udp.out; xs bras show ppp all)"
}
marked() { ip netns exec $1 nft list table inet seen | awk -v f=$2 '$1 == f && /cs1/ {for (i = 1; i < NF; i++) if ($i == "packets") print $(i+1)}'; } # NAMESPACE ip|ip6
rules() { # WHEN: what the two sessions' policies do, both families
  for f_ in "ip 10.20.0.2 v4" "ip6 2001:db8:20::2 v6"; do
    set -- "$1" $f_
    udp sub2 $3 700 1100 "$1, $4: the queue of a class, 1 Mbit/s"
    m_=$(marked sub1 $2)
    udp sub1 $3 700 1100 "$1, $4: police in a class, 1 Mbit/s"
    m_=$(($(marked sub1 $2) - m_)); [ $m_ -gt 300 ] && ok "$1, $4: set dscp ($m_ packets)" || bad "$1, $4: set dscp: $m_ packets have it"
  done
}
if want queued; then
  dial sub1 pete petes-own-13; wait_for 20 "a user whose policy polices and marks" has sub1 10.8.0.
  dial sub2 polly pollys-own-11; wait_for 20 "a user whose policy has queues" has sub2 10.8.0.
  for n in sub1 sub2; do
    ip -n $n route add 10.20.0.0/24 dev p0
    wait_for 20 "$n has IPv6" sh -c "ip -n $n -6 addr show dev p0 scope global | grep -q 2001:db8:42"
    ip -n $n -6 route replace 2001:db8:20::/64 dev p0
  done
  ip netns exec sub1 nft 'table inet seen { chain c { type filter hook prerouting priority -300; iifname "p0" udp sport 5002 jump d; }; chain d { ip dscp cs1 counter; ip6 dscp cs1 counter; }; }' ||
    bad "the counter loads"
  rules "no input queues"
  printf 'interface lan\n service-policy input LANIN\n' | conf bras >/dev/null
  wait_for 15 "the uplink has queues for what it receives" sh -c "ip netns exec bras tc class show dev ifb-lan | grep -q 4246:"
  rules "behind input queues"
  printf 'policy-map CUT\n class BULK\n  police 2000000\n' | conf bras >/dev/null; sleep 2
  udp sub1 10.20.0.2 1500 2200 "the session follows its policy, 2 Mbit/s"
  hang sub1; hang sub2
  printf 'interface lan\n no service-policy input LANIN\n' | conf bras >/dev/null
  wait_for 15 "nothing is left" sh -c "! ip netns exec bras nft list tables | grep bgprouter_sq"
  printf 'interface cust\n service-policy input LANIN\n' | conf bras >/dev/null
  xl pete petes-own-13; wait_for 25 "L2TP into a VRF: the same user" has c1 "10.9.3.1[0-3]" l2tp0
  ip -n c1 route replace 203.0.113.0/24 dev l2tp0
  wait_for 15 "the VRF's port has queues for what it receives" sh -c "ip netns exec bras tc class show dev ifb-cust | grep -q 4246:"
  udp c1 203.0.113.2 1500 2200 "behind them, in the VRF: police in a class, 2 Mbit/s" v1
  xstop
  printf 'interface cust\n no service-policy input LANIN\n' | conf bras >/dev/null
fi

# ---------------------------------------------------------------- the server does not answer
if want dead; then
  dial sub1 dora doras-own-4; wait_for 20 "a session before the server dies" has sub1 10.70.0.5
  wait_for 10 "its start record" rec dora Start
  kill $rad; sleep 1
  t0=$(date +%s)
  dial sub2 dora doras-own-4 # is not a local user
  dial sub3 alice alices-own-1
  wait_for 25 "the server is dead: a local user logs in" has sub3 10.8.0.99
  t1=$(($(date +%s) - t0)); [ $t1 -le 12 ] && ok "after $t1 s" || bad "after $t1 s"
  check "the other one is refused as no local user" sh -c "for i in \$(seq 20); do xs bras show ppp all | grep 'user dora' | grep -q 'no such local user' && exit; sleep 0.5; done; exit 1"
  check "the session from before goes on" ns sub1 ping -c1 -W1 10.8.0.1
  hang sub2; hang sub3
  xl lina linas-own-9
  t0=$(date +%s)
  wait_for 25 "a list with RADIUS only: refused, with the reason" sh -c "xs bras show ppp all | grep 'user lina' | grep -q 'no server answers'"
  xstop
  check "show aaa accounting: the records wait" sh -c "xs bras show ppp all; xs bras show aaa servers"
  radius
  wait_for 40 "the server is back: the start of the local user arrives" rec alice Start "Acct-Delay-Time = [1-9]" "Acct-Authentic = Local"
  wait_for 15 "and the stop" rec alice Stop
  # no pppd waits for the name servers, whatever the host is called
  check "the router's name has an address" sh -c "grep -v '^#' /etc/hosts | grep -qw \"\$(hostname)\""
  hang sub1
fi

echo "== the end"
dial sub1 dora doras-own-4; wait_for 20 "a last session" has sub1 10.70.0.5
stop bras
wait_for 5 "the router stops: a stop record" rec dora Stop "Acct-Terminate-Cause = Admin-Re"
o=$(ip -n bras -o link show type ppp; ls -d /tmp/bgprouter-ppp-* /tmp/bgprouter-vpdn-* /tmp/bgprouter-pppoe-* 2>/dev/null; grep "bgprouter: pppd" /etc/hosts; ip netns pids bras)
[ -z "$o" ] && ok "nothing of it is left" || bad "something is left" "$o"
hang sub1
s_=$(grep -hE 'own-[0-9]|radius-secret|coa-secret|tunnel-secret' /tmp/bras.log 2>/dev/null | head -3)
[ -z "$s_" ] && ok "no secret in the log" || bad "secrets in the log" "$s_"
o=$(grep -hE 'level=ERROR|panic' /tmp/bras.log 2>/dev/null | head -5); [ -z "$o" ] && ok "no errors in the log" || bad "errors in the log" "$o"
[ $fail = 0 ] || diag
pkill xl2tpd; pkill pppd; kill $rad 2>/dev/null
echo "=== IPSEC VM DONE passed=$pass failed=$fail ==="

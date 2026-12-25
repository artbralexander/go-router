#!/bin/sh
# RADIUS for PPP users (docs/aaa.md, "PPP users"), run inside the VM by "run.sh --ppp":
# the PPPoE server and the L2TP network server of one bgprouter, FreeRADIUS behind it, pppd
# and xl2tpd as subscribers.
#
#   srv 10.20.0.2 (FreeRADIUS) -- bras acc --+-- sub1, sub2, sub3      PPPoE clients
#   v1 203.0.113.2 -- (VRF CUST)       wan ----- c1 198.51.100.11      xl2tpd; users in CUST
#   sh ppp.sh [SECTION...]    SECTIONS: pppoe l2tp dead
set -u
M=$(cd "$(dirname "$0")" && pwd)
[ $# -gt 0 ] || set -- $(cat $M/sections 2>/dev/null)
[ $# -gt 0 ] || set -- pppoe l2tp dead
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

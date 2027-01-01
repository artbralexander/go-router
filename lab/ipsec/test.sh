#!/bin/sh
# The IPsec checks, run inside the VM by run.sh. Network namespaces:
#
#   host1 -- r1 (bgprouter) -- inet -- ss (strongSwan, LAN 10.2.0.1)
#            10.1.0.0/24         \---- r2 (bgprouter, LAN 10.3.0.1)
#
# inet routes between 192.0.2.0/24 (r1), 198.51.100.0/24 (ss) and 203.0.113.0/24 (r2),
# and records everything on r1's link for the whole run: at the end the recording may
# hold no packet of the inner networks.
#   sh test.sh [SECTION...]    SECTIONS: basic suites mtu nat rekey failures change cert vrf stop live
set -u
M=$(cd "$(dirname "$0")" && pwd)
[ $# -gt 0 ] || set -- $(cat $M/sections 2>/dev/null)
[ $# -gt 0 ] || set -- basic suites mtu nat rekey failures change cert vrf stop live
. $M/lib.sh
diag() { cli r1 -c "show crypto session" 2>&1 | sed 's/^/       /'; grep -E 'proto=(ikev2|ipsec)' /tmp/r1.log | tail -4 | cut -c1-300 | sed 's/^/       /'; tail -4 /tmp/charon.log | sed 's/^/       /'; }
ping1() { ns host1 ping -c1 -W1 ${2:-} $1; }   # through r1
spis() { cli r1 -c "show crypto ipsec sa" | grep -o 'inbound spi.*'; }
up() { cli r1 -c "show crypto session" | grep -q "Session status: UP$"; }

echo "=== IPSEC VM START ==="
[ -f $M/bgprouter ] && cp $M/bgprouter /tmp/bgprouter && mount --bind /tmp/bgprouter /usr/local/bin/bgprouter
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1

# ---------------------------------------------------------------- topology
for n in host1 r1 inet ss r2; do ip netns add $n; ns $n sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0; ip -n $n link set lo up; done
link() { ip -n $1 link add $2 type veth peer name $4 netns $3; ip -n $1 link set $2 up; ip -n $3 link set $4 up; }
link host1 eth0 r1 lan; link r1 wan inet r1; link ss wan inet ss; link r2 wan inet r2
adr() { ip -n $1 addr add $3 dev $2; }
adr host1 eth0 10.1.0.2/24; adr host1 eth0 2001:db8:1::2/64
ip -n host1 route add default via 10.1.0.1; ip -n host1 -6 route add default via 2001:db8:1::1
adr inet r1 192.0.2.254/24; adr inet r1 2001:db8:a::fe/64
adr inet ss 198.51.100.254/24; adr inet ss 2001:db8:b::fe/64
adr inet r2 203.0.113.254/24; adr inet r2 2001:db8:c::fe/64
adr ss wan 198.51.100.1/24; adr ss wan 2001:db8:b::1/64
ip -n ss route add default via 198.51.100.254; ip -n ss -6 route add default via 2001:db8:b::fe
ip -n ss link add lan type dummy; ip -n ss link set lan up; adr ss lan 10.2.0.1/24; adr ss lan 2001:db8:2::1/64
ip -n ss link add ipsec0 type xfrm if_id 7 && ok "the kernel has XFRM interfaces" || bad "the kernel has XFRM interfaces"
ip -n ss link set ipsec0 mtu 1400 up; adr ss ipsec0 10.0.0.2/30; adr ss ipsec0 2001:db8:ff::2/64
ip -n ss route add 10.1.0.0/24 dev ipsec0; ip -n ss -6 route add 2001:db8:1::/64 dev ipsec0
ns inet tcpdump -i r1 -s 160 -U -w /tmp/wan.pcap >/dev/null 2>&1 &
pcap=$!

# ---------------------------------------------------------------- the routers
r1cfg() { # OUTER(4|6) then extra profile lines on stdin
  if [ $1 = 6 ]; then src=2001:db8:a::1 dst=2001:db8:b::1; else src=192.0.2.1 dst=198.51.100.1; fi
  cat <<X
hostname r1
router-id 192.0.2.1
api socket /run/bgprouter-r1/api.sock
ip routing
ipv6 unicast-routing
!
crypto ikev2 keyring KEYS
 peer ss
  address $dst
  pre-shared-key lab-key-0123456789-abcdef
!
crypto ikev2 profile SS
 match identity remote address $dst
 authentication local pre-share
 authentication remote pre-share
 keyring local KEYS
 dpd 10 2 periodic
!
crypto ipsec transform-set GCM256 esp-gcm 256
!
crypto ipsec transform-set GCM128 esp-gcm 128
!
crypto ipsec transform-set CBC256 esp-aes 256 esp-sha256-hmac
!
crypto ipsec transform-set CBC128 esp-aes 128 esp-sha512-hmac
!
crypto ipsec transform-set CBC384 esp-aes 256 esp-sha384-hmac
!
crypto ipsec profile SS
 set transform-set GCM256 GCM128 CBC256 CBC128 CBC384
 set ikev2-profile SS
!
interface wan
 ip address 192.0.2.1 255.255.255.0
 ipv6 address 2001:db8:a::1/64
!
interface lan
 ip address 10.1.0.1 255.255.255.0
 ipv6 address 2001:db8:1::1/64
!
interface Tunnel1
 ip address 10.0.0.1 255.255.255.252
 ipv6 address 2001:db8:ff::1/64
 tunnel source $src
 tunnel destination $dst
 tunnel mode ipsec ipv$1
 tunnel protection ipsec profile SS
!
ip route 0.0.0.0 0.0.0.0 192.0.2.254
ip route 10.2.0.0 255.255.255.0 Tunnel1
ipv6 route ::/0 2001:db8:a::fe
ipv6 route 2001:db8:2::/64 Tunnel1
!
firewall
 input-policy drop
!
end
X
}
halt() { # stop r1 for good, if it runs
  if [ -f /tmp/r1.pid ] && kill -0 $(cat /tmp/r1.pid) 2>/dev/null; then touch /run/bgprouter-r1/api.sock.full-stop; stop r1; fi
}
fresh() { # start r1 from nothing with the configuration on stdin
  halt
  if pgrep charon >/dev/null; then down; ssconf; fi # while r1 is stopped: else it may connect to strongSwan's previous configuration
  rm -rf /etc/lab-r1; mkdir -p /etc/lab-r1; cat >/etc/lab-r1/r1.cfg; start r1
}

# ---------------------------------------------------------------- strongSwan
mkdir -p /etc/swanctl/x509 /etc/swanctl/x509ca /etc/swanctl/private /etc/swanctl/conf.d
cat >/etc/strongswan.conf <<X
charon {
  install_routes = no
  user = root
  group = root
  retransmit_tries = 3
  retransmit_timeout = 1.0
  load_modular = yes
  plugins { include strongswan.d/charon/*.conf }
  filelog { log { path = /tmp/charon.log
      default = 1
      ike = 1
      cfg = 1
      flush_line = yes } }
}
include strongswan.d/*.conf
X
ssstart() { rm -f /var/run/charon.pid /var/run/charon.vici; ns ss $(ls /usr/lib/strongswan/charon /usr/libexec/ipsec/charon 2>/dev/null | head -1) >/dev/null 2>&1 & 
  for i in $(seq 50); do [ -S /var/run/charon.vici ] && swanctl --stats >/dev/null 2>&1 && return; sleep 0.1; done; bad "strongSwan starts" "$(tail -5 /tmp/charon.log)"; }
ssstop() { pkill ${1:--TERM} charon; for i in $(seq 50); do pgrep charon >/dev/null || break; sleep 0.1; done; ip -n ss xfrm state flush; ip -n ss xfrm policy flush; }
IKEP=aes256gcm16-prfsha384-ecp384 ESPP=aes256gcm16 OUT4=1 SSX= SSC= AUTH=
ssconf() { # writes the configuration from the variables and loads it
  if [ $OUT4 = 1 ]; then l=198.51.100.1 r=192.0.2.1; else l=2001:db8:b::1 r=2001:db8:a::1; fi
  a=${AUTH:-"local { auth = psk
      id = ${LID:-$l} }
    remote { auth = psk
      id = ${RID:-$r} }"}
  cat >/etc/swanctl/swanctl.conf <<X
connections { r1 { version = 2
    local_addrs = $l
    remote_addrs = ${RADDR:-$r}
    proposals = $IKEP
    $SSX
    $a
    children { net { local_ts = 0.0.0.0/0,::/0
        remote_ts = 0.0.0.0/0,::/0
        if_id_in = 7
        if_id_out = 7
        esp_proposals = $ESPP
        $SSC } } } }
secrets { ike-1 { secret = "${KEY:-lab-key-0123456789-abcdef}" } }
X
  swanctl --load-all --clear >/dev/null 2>/tmp/swanctl.err || bad "strongSwan takes its configuration" "$(cat /tmp/swanctl.err)"
}
init() { swanctl --initiate --child net --timeout 10; }
ssup() { swanctl --list-sas | grep -q 'net: .*INSTALLED'; }
has() { swanctl --list-sas | grep -qi -- "$1"; }
down() { swanctl --terminate --ike r1 --force >/dev/null 2>&1; }

want() { case " $SECTIONS " in *" $1 "*) echo "== $1"; return 0 ;; esac; return 1; }
SECTIONS="$*"
passive="crypto ipsec profile SS
 responder-only"

ssstart

if want basic; then
  r1cfg 4 | fresh
  ssconf
  wait_for 10 "bgprouter initiates: tunnel up" up
  check "strongSwan sees one IKE SA with ESP" ssup
  check "IPv4 through the tunnel" ping1 10.2.0.1
  check "IPv6 through the tunnel" ping1 2001:db8:2::1
  check "from the far side" ns ss ping -c1 -W1 -I 10.2.0.1 10.1.0.2
  check "show crypto ikev2 sa" sh -c "ip netns exec r1 bgprouter cli -a /run/bgprouter-r1/api.sock -c 'show crypto ikev2 sa' | grep -E 'Tunnel1.*198.51.100.1:500.*READY.*initiator'"
  check "show crypto ipsec sa counts packets" sh -c "ip netns exec r1 bgprouter cli -a /run/bgprouter-r1/api.sock -c 'show crypto ipsec sa' | grep -E 'pkts encaps: [1-9]'"
  check "the kernel's replay window is set" sh -c "ip -n r1 xfrm state | grep -q 'replay_window 1024'"
  printf '%s\n' "$passive" | conf r1 >/dev/null
  ssstop; ssstart; ssconf
  check "strongSwan initiates" init
  wait_for 5 "tunnel up, bgprouter as responder" up
  check "IPv4 through the tunnel" ping1 10.2.0.1
  check "it says responder" sh -c "ip netns exec r1 bgprouter cli -a /run/bgprouter-r1/api.sock -c 'show crypto ikev2 sa' | grep -q responder"
  cli r1 -c "clear crypto session" >/dev/null
  wait_for 5 "clear crypto session deletes it at the peer" sh -c "! swanctl --list-sas | grep -q ESTABLISHED"
fi

# ---------------------------------------------------------------- every algorithm
if want suites; then
  r1cfg 4 >/tmp/suites.cfg
  # the MODP groups are not in the built-in proposals
  sed 's/^crypto ikev2 keyring KEYS/crypto ikev2 proposal ALL\n encryption aes-gcm-256 aes-gcm-128 aes-cbc-256 aes-cbc-128\n integrity sha512 sha384 sha256\n prf sha512 sha384 sha256\n group 20 31 19 21 16 15 14\n!\ncrypto ikev2 policy ALL\n proposal ALL\n!\n&/' /tmp/suites.cfg | fresh
  n=0 bad_=0
  tryone() { # ROLE: with the proposals in IKEP and ESPP
    n=$((n + 1)); down
    ssconf
    if [ $1 = strongSwan ]; then init >/tmp/init.out 2>&1; else cli r1 -c "clear crypto session" >/dev/null; fi
    for i in $(seq 60); do ssup && ping1 10.2.0.1 >/dev/null 2>&1 && return; sleep 0.1; done
    bad_=$((bad_ + 1)); echo "       $1 initiates: IKE $IKEP ESP $ESPP"; diag
  }
  esps="aes256gcm16 aes128gcm16 aes256-sha256 aes128-sha512 aes256-sha384 aes256gcm16-ecp256 aes256-sha256-modp3072"
  for role in strongSwan bgprouter; do
    if [ $role = strongSwan ]; then printf '%s\n' "$passive" | conf r1 >/dev/null; else printf 'crypto ipsec profile SS\nno responder-only\n' | conf r1 >/dev/null; fi
    k=0
    for enc in aes256gcm16 aes128gcm16 aes256 aes128; do for h in 256 384 512; do for g in modp2048 modp3072 modp4096 ecp256 ecp384 ecp521 x25519; do
      case $enc in *gcm*) IKEP=$enc-prfsha$h-$g ;; *) IKEP=$enc-sha$h-$g ;; esac
      ESPP=$(echo $esps | cut -d' ' -f$((k % 7 + 1))); k=$((k + 1))
      tryone $role
    done; done; done
  done
  [ $bad_ = 0 ] && ok "$n tunnels, all encryption, hash and group combinations in both roles" || bad "$bad_ of $n algorithm combinations failed"
  for r in initiator responder; do
    d=$(grep 'ike sa up' /tmp/r1.log | grep "role=$r" | grep -o 'suite=[^ ]*' | sort -u | wc -l)
    [ $d = 84 ] && ok "84 different suites as $r" || bad "$d different suites as $r, not 84"
  done
  IKEP=aes256gcm16-prfsha384-ecp384 ESPP=aes256gcm16-esn
  { sed 's/^crypto ipsec transform-set GCM256 .*/&\n esn/' /tmp/suites.cfg; } | fresh
  wait_for 10 "extended sequence numbers" sh -c "ip netns exec host1 ping -c1 -W1 10.2.0.1 && ip -n r1 xfrm state | grep -q 'flag.*esn'"
  ESPP=aes256gcm16
  IKEP=aes256-sha1-modp1024; ssconf; down
  if init >/tmp/init.out 2>&1; then bad "SHA-1 and MODP 1024 are refused"; else ok "SHA-1 and MODP 1024 are refused"; fi
  IKEP=aes256gcm16-prfsha256-modp2048; ssconf; down
  if init >/tmp/init.out 2>&1; then bad "MODP 2048 is refused without a proposal that names it"; else ok "MODP 2048 is refused without a proposal that names it"; fi
  IKEP=aes256gcm16-prfsha256-x25519; ssconf; down
  init >/tmp/init.out 2>&1 # fails when bgprouter was faster: the tunnel and its group decide
  wait_for 15 "the built-in proposals take x25519" sh -c "swanctl --list-sas | grep -q CURVE_25519 && swanctl --list-sas | grep -q 'net: .*INSTALLED'"
  IKEP=aes256gcm16-prfsha384-ecp384
fi

if want mtu; then
  r1cfg 4 | fresh
  wait_for 10 "tunnel up" up
  m=$(ip -n r1 -o link show Tunnel1 | grep -o 'mtu [0-9]*' | cut -d' ' -f2)
  # the largest overhead on offer is that of CBC with SHA-512, in UDP: 1500-20-8-8-16-32, in blocks of 16, less 2
  [ "$m" = 1406 ] && ok "the tunnel's MTU follows from the ciphers: $m" || bad "the tunnel's MTU: $m"
  ip -n ss link set ipsec0 mtu $m
  check "a packet of that size passes unfragmented" ns host1 ping -M do -c1 -W1 -s $((m - 28)) 10.2.0.1
  check "a larger one is answered with that MTU" sh -c "ip netns exec host1 ping -M do -c2 -W1 -s 1472 10.2.0.1 2>&1 | grep -Eq 'mtu ?= ?$m'"
  check "without DF it is fragmented inside the tunnel" ns host1 ping -M dont -c1 -W1 -s 1472 10.2.0.1
  check "IPv6 as well" ns host1 ping -M do -c1 -W1 -s $((m - 48)) 2001:db8:2::1
  check "no outer packet is longer than 1500 or a fragment" sh -c "[ \$(tcpdump -r /tmp/wan.pcap -n 'esp and (greater 1515 or ip[6:2] & 0x3fff != 0)' 2>/dev/null | wc -l) = 0 ]"
  ns ss iperf3 -s -1 >/dev/null 2>&1 &
  sleep 0.5
  s=$(ns host1 iperf3 -c 10.2.0.1 -t 5 2>&1 | awk '/receiver/ {print $7, $8}')
  case $s in [1-9]*) ok "TCP through the tunnel: $s" ;; *) bad "TCP through the tunnel: $s" ;; esac
  # a smaller outer MTU, as on a link with its own encapsulation
  ip -n r1 link set wan mtu 1480
  wait_for 10 "the tunnel follows the MTU of its outer interface" sh -c "ip -n r1 link show Tunnel1 | grep -q 'mtu 1390'"
  ip -n r1 link set wan mtu 1500
  check "the outer DF bit is copied" sh -c "ip netns exec inet timeout 5 tcpdump -c1 -ni r1 'esp and src 192.0.2.1 and ip[6] & 0x40 != 0' >/tmp/df.out 2>&1 & sleep 1; ip netns exec host1 ping -M do -c2 -i0.5 -W1 10.2.0.1; wait; grep -q ESP /tmp/df.out"
  printf 'interface Tunnel1\nno tunnel path-mtu-discovery\n' | conf r1 >/dev/null
  wait_for 10 "tunnel up again" up
  check "no tunnel path-mtu-discovery clears it" sh -c "ip netns exec inet timeout 5 tcpdump -c1 -ni r1 'esp and src 192.0.2.1 and ip[6] & 0x40 = 0' >/tmp/df.out 2>&1 & sleep 1; ip netns exec host1 ping -M do -c2 -i0.5 -W1 10.2.0.1; wait; grep -q ESP /tmp/df.out"
fi

if want nat; then
  # r1 behind a NAT: strongSwan sees 198.51.100.77
  r1cfg 4 | sed 's/^ authentication local pre-share/ identity local fqdn r1.example.com\n&/' >/tmp/nat.cfg
  # nothing may be running yet: a connection that begins before the rule is not translated
  halt; down
  ip -n inet addr add 198.51.100.77/24 dev ss
  ns inet nft 'add table ip n; add chain ip n post { type nat hook postrouting priority 100; }; add rule ip n post oifname "ss" ip saddr 192.0.2.1 meta l4proto udp snat to 198.51.100.77:20000-30000'
  RADDR=%any RID=r1.example.com; down; ssconf; ns inet conntrack -F >/dev/null 2>&1
  fresh </tmp/nat.cfg
  wait_for 10 "tunnel up from behind a NAT" up
  check "traffic both ways" ping1 10.2.0.1
  check "the NAT is detected, ESP goes in UDP" sh -c "ip netns exec r1 bgprouter cli -a /run/bgprouter-r1/api.sock -c 'show crypto ikev2 sa detailed' | grep -q 'NAT: this router'; ip -n r1 xfrm state | grep -q 'type espinudp sport 4500 dport 4500'"
  # the NAT forgets: a new port, found by our next packets
  ns inet nft flush ruleset; ns inet nft 'add table ip n; add chain ip n post { type nat hook postrouting priority 100; }; add rule ip n post oifname "ss" ip saddr 192.0.2.1 meta l4proto udp snat to 198.51.100.77:30001-40000'
  ns inet conntrack -F >/dev/null 2>&1
  sleep 1
  wait_for 40 "still up with another port of the NAT" sh -c "ip netns exec host1 ping -c1 -W1 10.2.0.1"
  check "strongSwan sees the new port" sh -c "swanctl --list-sas | grep -E 'remote .*198.51.100.77.(3[0-9]|40)[0-9]{3}'"
  ns inet nft flush ruleset
  # the peer behind a NAT: it connects from another address than the tunnel's destination
  RADDR= RID=192.0.2.1 LID=ss.example.com
  r1cfg 4 | sed 's/198.51.100.1$/192.0.2.99/; s/^ match identity remote.*/ match identity remote fqdn ss.example.com/' >/tmp/nat2.cfg
  ip -n inet addr add 192.0.2.99/24 dev r1
  ns inet nft 'add table ip n; add chain ip n post { type nat hook postrouting priority 100; }; add rule ip n post oifname "r1" ip saddr 198.51.100.1 meta l4proto udp snat to 192.0.2.99:20000-30000'
  halt; ns inet conntrack -F >/dev/null 2>&1
  { cat /tmp/nat2.cfg | sed 's/^end$//'; printf '%s\nend\n' "$passive"; } | fresh
  down; ssconf
  check "strongSwan connects from behind a NAT" init
  wait_for 5 "tunnel up" up
  check "traffic both ways" ping1 10.2.0.1
  check "the peer's NAT is detected" sh -c "ip netns exec r1 bgprouter cli -a /run/bgprouter-r1/api.sock -c 'show crypto ikev2 sa detailed' | grep -q 'NAT: the peer'"
  halt # while the address it says goodbye to is there
  ns inet nft flush ruleset; ip -n inet addr del 192.0.2.99/24 dev r1; ip -n inet addr del 198.51.100.77/24 dev ss
  RID= LID=
fi

if want rekey; then
  outerr() { ns $1 awk '/XfrmOut(NoStates|StateInvalid)/{n += $2} END{print n + 0}' /proc/net/xfrm_stat; }
  # pings every 20 ms: bgprouter may lose none. strongSwan deletes its old outbound SA at
  # once, which can lose a packet (docs/ipsec.md, Design); its kernel counts those exactly.
  loss() { # SECONDS NAME
    a1=$(outerr r1) a2=$(outerr ss)
    o=$(ns host1 ping -i 0.02 -w $1 10.2.0.1 | grep -v ' bytes from ')
    a1=$(($(outerr r1) - a1)) a2=$(($(outerr ss) - a2))
    lost=$(echo "$o" | awk '/packets transmitted/{print $1 - $4}')
    if [ $a1 = 0 ] && [ "${lost:-none}" = 0 ]; then ok "$2: $(echo "$o" | grep -o '^[0-9]* packets.*loss')"
    elif [ $a1 = 0 ] && [ "${lost:-none}" = $a2 ]; then ok "$2: none lost by bgprouter, $a2 by strongSwan's kernel"
    else bad "$2" "$o
dropped for want of an SA: r1 $a1, strongSwan $a2"; fi
  }
  # with room before strongSwan's hard expiry, which would delete the SA instead
  SSX="rekey_time = 9s
    over_time = 60s" SSC="rekey_time = 5s
        life_time = 60s"; ESPP=aes256gcm16-ecp256
  { r1cfg 4 | sed 's/^end$//'; printf '%s\nend\n' "$passive"; } | fresh; check "tunnel up" init
  a=$(spis)
  loss 40 "strongSwan rekeys ESP every 5 s and IKE every 9 s under traffic"
  [ "$a" != "$(spis)" ] && ok "the SPIs changed" || bad "the SPIs changed"
  # strongSwan's times are random, down to a rekeying every second. What may be there is the
  # current pair and what was replaced lately: inbound SAs stay 5 s, outbound ones 1 s.
  states=$(ip -n r1 xfrm state); t=$(date +%s)
  late() { awk -v t="$(date -u -d @$((t - $1)) +%FT%T)" '/msg="ipsec sa up"/ { sub(/^time=/, "", $1); n += $1 >= t } END { print n + 1 }' /tmp/r1.log; }
  ins=$(echo "$states" | grep -c '^src 198.51.100.1 ') outs=$(echo "$states" | grep -c '^src 192.0.2.1 ')
  [ $ins -le $(late 6) ] && [ $outs -le $(late 2) ] && ok "no SAs pile up ($ins in, $outs out)" || bad "no SAs pile up" "$ins in, $outs out, may be $(late 6) and $(late 2)
$(echo "$states" | grep -A1 ^src; swanctl --list-sas; grep -E 'sa (up|deleted)|rekey|ike sa' /tmp/r1.log | tail -60)"
  SSX="rekey_time = 0" SSC="rekey_time = 0"; ESPP=aes256gcm16-ecp384
  r1cfg 4 | sed 's/^ dpd.*/&\n lifetime 120/; s/^ set ikev2-profile SS/&\n set pfs group20\n set security-association lifetime seconds 120/' | fresh
  wait_for 10 "tunnel up" up
  a=$(spis)
  loss 150 "bgprouter rekeys ESP and IKE with lifetimes of 120 s under traffic"
  [ "$a" != "$(spis)" ] && ok "the SPIs changed" || bad "the SPIs changed"
  grep -q 'ike sa rekeyed' /tmp/r1.log && ok "the IKE SA was rekeyed" || bad "the IKE SA was rekeyed"
  # both at once, over and over
  SSX="rekey_time = 60s
    rand_time = 0" SSC="rekey_time = 55s
        rand_time = 0"; down; ssconf
  wait_for 10 "tunnel up" up
  loss 130 "both ends rekey under traffic"
  SSX= SSC= ESPP=aes256gcm16
fi

if want failures; then
  r1cfg 4 | fresh
  wait_for 10 "tunnel up" up
  ssstop -KILL; ssstart; ssconf
  wait_for 40 "the peer was killed and started again: tunnel back" sh -c "swanctl --list-sas | grep -q INSTALLED && ip netns exec host1 ping -c1 -W1 10.2.0.1"
  ssstop -KILL
  if ping1 10.2.0.1 >/dev/null; then bad "no traffic without a peer"; else ok "no traffic without a peer"; fi
  wait_for 40 "a dead peer is noticed" sh -c "! ip netns exec r1 bgprouter cli -a /run/bgprouter-r1/api.sock -c 'show crypto session' | grep -q 'status: UP'"
  ns host1 ping -q -c20 -i0.1 -W1 10.2.0.1 >/dev/null # what is sent now must not leave in clear: checked at the end
  check "the host is told: unreachable" sh -c "ip netns exec host1 ping -c2 -W1 10.2.0.1 | grep -qi unreachable"
  check "no SAs are left in the kernel" sh -c "[ -z \"\$(ip -n r1 xfrm state)\" ]"
  KEY=another-key; ssstart; ssconf
  wait_for 40 "a wrong key is refused, and show crypto session says so" sh -c "ip netns exec r1 bgprouter cli -a /run/bgprouter-r1/api.sock -c 'show crypto session' | grep -q 'Last error:.*AUTHENTICATION_FAILED'"
  if init >/dev/null 2>&1 || ssup; then bad "no tunnel with a wrong key"; else ok "no tunnel with a wrong key"; fi
  KEY=; ssconf
  cli r1 -c "clear crypto session" >/dev/null
  wait_for 40 "with the right key it comes back" up
fi

if want change; then
  r1cfg 4 | fresh
  wait_for 10 "tunnel up" up
  a=$(spis)
  printf 'interface lan\ndescription something else\nexit\nip route 10.99.0.0 255.255.0.0 Tunnel1\ncrypto ikev2 keyring OTHER\npeer x\naddress 203.0.113.9\npre-shared-key unrelated-key-000000000\nexit\nexit\nrouter bgp 65001\nneighbor 10.0.0.2 remote-as 65002\n' | conf r1 >/tmp/conf.out
  check "unrelated changes went in" sh -c "ip -n r1 route | grep -q '10.99.0.0/16 dev Tunnel1'"
  [ "$a" = "$(spis)" ] && ok "unrelated changes leave the SAs alone" || bad "unrelated changes leave the SAs alone" "$a / $(spis)"
  printf 'interface wan\nshutdown\n' | conf r1 >/dev/null; sleep 1; printf 'interface wan\nno shutdown\n' | conf r1 >/dev/null
  wait_for 30 "the outside link went down and came back" ping1 10.2.0.1
  check "the running configuration hides the key" sh -c "! ip netns exec r1 bgprouter cli -a /run/bgprouter-r1/api.sock -c 'show running-config' | grep -q lab-key"
  printf 'no router bgp 65001\n' | conf r1 >/dev/null
  # a default route is there all the time: these must not take it (the recording tells)
  pinging -i 0.02 10.2.0.1; pinging -i 0.02 2001:db8:2::1; pinging -i 0.02 10.0.0.2
  # the kernel limits its answers to one host (in two places), and these pings use them up
  sysctl -qw net.ipv4.route.error_cost=0; ns r1 sysctl -qw net.ipv4.icmp_ratelimit=0
  printf 'interface Tunnel1\nshutdown\n' | conf r1 >/dev/null
  check "shut down, its destinations are refused" sh -c "ip netns exec host1 ping -c2 -W1 10.2.0.1 | grep -qi unreachable"
  wait_for 5 "shutdown deletes the SAs, at the peer too" sh -c "[ -z \"\$(ip -n r1 xfrm state)\" ] && ! swanctl --list-sas | grep -q ESTABLISHED"
  printf 'interface Tunnel1\nno shutdown\n' | conf r1 >/dev/null
  wait_for 15 "no shutdown brings it back" ping1 10.2.0.1
  quiet # removing a tunnel gives up its protection (docs/ipsec.md)
  printf 'no interface Tunnel1\n' | conf r1 >/dev/null
  check "no interface Tunnel1 leaves nothing in the kernel" sh -c "ip -n r1 xfrm state | grep ^src; ip -n r1 xfrm policy; ip -n r1 link show type xfrm; ip -n r1 route show proto 171; [ -z \"\$(ip -n r1 xfrm state; ip -n r1 xfrm policy; ip -n r1 link show type xfrm; ip -n r1 route show proto 171)\" ]"
fi

if want cert; then
  P=/tmp/pki; rm -rf $P; mkdir -p $P; pk() { ns ss pki "$@"; }
  pk --gen --type ecdsa --size 256 --outform pem >$P/ca.key
  pk --self --ca --lifetime 3650 --in $P/ca.key --type ecdsa --dn "CN=Lab CA" --outform pem >$P/ca.pem
  for k in ecdsa rsa; do
    s=384; [ $k = rsa ] && s=2048
    for e in r1 ss; do
      pk --gen --type $k --size $s --outform pem >$P/$e-$k.key
      pk --pub --in $P/$e-$k.key --type $k | pk --issue --cacert $P/ca.pem --cakey $P/ca.key --dn "CN=$e.example.com" --san $e.example.com --lifetime 365 --outform pem >$P/$e-$k.pem
    done
  done
  cp $P/ca.pem /etc/swanctl/x509ca/
  for k in "ecdsa rsa" "rsa ecdsa"; do
    set -- $k; mine=$1 theirs=$2
    rm -f /etc/swanctl/x509/* /etc/swanctl/private/* /etc/swanctl/ecdsa/* /etc/swanctl/rsa/*
    cp $P/ss-$theirs.pem /etc/swanctl/x509/ss.pem; cp $P/ss-$theirs.key /etc/swanctl/private/ss.key
    AUTH="local { auth = pubkey
      certs = ss.pem
      id = ss.example.com }
    remote { auth = pubkey
      cacerts = ca.pem
      id = r1.example.com }"
    s() { case $1 in rsa) echo rsa-sig ;; *) echo ecdsa-sig ;; esac; }
    r1cfg 4 | sed "s/^ match identity remote.*/ match identity remote fqdn ss.example.com/; s/^ authentication local.*/ identity local fqdn r1.example.com\n authentication local $(s $mine)/; s/^ authentication remote.*/ authentication remote $(s $theirs)/; s/^ keyring local.*/ pki trustpoint LAB/; s/^crypto ikev2 keyring/crypto pki trustpoint LAB\n!\n&/" | fresh
    cat $P/r1-$mine.pem $P/ca.pem $P/r1-$mine.key >/tmp/r1chain.pem
    cli r1 -c "crypto pki import LAB pem url /tmp/r1chain.pem" >/tmp/import.out 2>&1
    down; ssconf
    wait_for 25 "certificates: ours $mine, strongSwan's $theirs" ping1 10.2.0.1 || cat /tmp/import.out
    down; cli r1 -c "clear crypto session" >/dev/null
    check "and strongSwan initiates" init
  done
  AUTH=
fi

if want vrf; then
  # two bgprouters: IPv6 outside in a front-door VRF, IPv4 and IPv6 inside in another, BGP in the tunnel
  rcfg() { cat <<X
hostname $1
router-id $2
api socket /run/bgprouter-$1/api.sock
ip routing
ipv6 unicast-routing
!
vrf definition OUT
!
vrf definition IN
!
crypto ikev2 keyring K
 peer any
  address ::/0
  pre-shared-key two-routers-one-key-4711
!
crypto ikev2 profile P
 match identity remote address $5
 authentication local pre-share
 authentication remote pre-share
 keyring local K
!
crypto ipsec profile P
 set ikev2-profile P
!
interface wan
 vrf forwarding OUT
 ipv6 address $4/64
!
interface lan
 vrf forwarding IN
 ip address 10.$3.0.1 255.255.255.0
 ipv6 address 2001:db8:$3::1/64
!
interface Tunnel1
 vrf forwarding IN
 ip address 10.0.13.$3 255.255.255.0
 ipv6 address 2001:db8:13::$3/64
 tunnel source wan
 tunnel destination $5
 tunnel mode ipsec ipv6
 tunnel vrf OUT
 tunnel protection ipsec profile P
!
ipv6 route vrf OUT ::/0 $6
!
router bgp 6500$3
 address-family ipv4 vrf IN
  neighbor 10.0.13.$7 remote-as 6500$7
  network 10.$3.0.0/24
!
firewall
 input-policy drop
!
end
X
  }
  ip -n r2 link add lan type dummy; ip -n r2 link set lan up
  ssstop
  rcfg r1 192.0.2.1 1 2001:db8:a::1 2001:db8:c::1 2001:db8:a::fe 3 | fresh
  mkdir -p /etc/lab-r2; rcfg r2 203.0.113.1 3 2001:db8:c::1 2001:db8:a::1 2001:db8:c::fe 1 >/etc/lab-r2/r2.cfg; start r2
  wait_for 20 "bgprouter to bgprouter over IPv6, front-door VRF" up
  wait_for 60 "BGP inside the tunnel, inside VRF" sh -c "ip -n r1 route show vrf IN | grep -q '10.3.0.0/24.*Tunnel1'"
  check "traffic between the VRFs" ping1 10.3.0.1
  check "the tunnel is in the inside VRF, its outside in the other" sh -c "ip netns exec r1 bgprouter cli -a /run/bgprouter-r1/api.sock -c 'show crypto session' | grep -q 'fvrf/ivrf: OUT/IN'"
  wait_for 10 "both ends agree on one SA pair" sh -c "[ \$(ip -n r1 xfrm state | grep -c ^src) = 2 ] && [ \$(ip -n r2 xfrm state | grep -c ^src) = 2 ]"
  pinging -i 0.05 10.3.0.1
  stop r1; sleep 2
  check "stopped for a restart: VRF and tunnel stay, without SAs" sh -c "ip -n r1 link show Tunnel1 && ip -n r1 link show IN && [ -z \"\$(ip -n r1 xfrm state)\" ]"
  start r1
  wait_for 60 "r1 restarted: traffic is back" ping1 10.3.0.1
  quiet # the next configuration has no tunnel to 10.3.0.1
  touch /run/bgprouter-r2/api.sock.full-stop; stop r2
  ssstart
fi

told() { # WHAT: strongSwan was told, and does not wait for its liveness check (from line $mk of its log)
  wait_for 3 "$1 tells the peer" sh -c "tail -n +$mk /tmp/charon.log | grep -q 'received DELETE for IKE_SA'"; }
if want stop; then
  # an extra route would take the traffic out in clear if anything let go
  r1cfg 4 | fresh
  wait_for 10 "tunnel up" up
  pinging -i 0.02 10.2.0.1; pinging -i 0.02 2001:db8:2::1
  for how in TERM KILL; do
    mk=$(($(wc -l </tmp/charon.log) + 1))
    stop r1 -$how
    if [ $how = TERM ]; then told "a restart"; fi
    ip -n r1 route replace default via 192.0.2.254 metric 500; ip -n r1 -6 route replace default via 2001:db8:a::fe metric 5000
    sleep 3
    if [ $how = TERM ]; then
      check "stopped for a restart: the tunnel stays, the SAs are gone" sh -c "ip -n r1 link show Tunnel1 && [ -z \"\$(ip -n r1 xfrm state)\" ]"
      check "guard routes stand in" sh -c "ip -n r1 route | grep -q 'unreachable 10.2.0.0/24' && ip -n r1 -6 route | grep -q 'unreachable 2001:db8:2::/64'"
    fi
    start r1
    wait_for 40 "SIG$how and start: traffic is back" ping1 10.2.0.1
    check "nothing of the old run is left" sh -c "[ \$(ip -n r1 xfrm state | grep -c ^src) = 2 ]"
    ip -n r1 route del default metric 500; ip -n r1 -6 route del default metric 5000
  done
  quiet
  mk=$(($(wc -l </tmp/charon.log) + 1))
  touch /run/bgprouter-r1/api.sock.full-stop; stop r1
  told "a full stop"
  left=$(ip -n r1 xfrm state; ip -n r1 xfrm policy; ip -n r1 link show type xfrm; ip -n r1 route show proto 171; ip -n r1 -6 route show proto 171)
  [ -z "$left" ] && ok "a full stop leaves no SA, policy, interface or guard" || bad "a full stop leaves no SA, policy, interface or guard" "$left"
fi

if want live; then
  r1cfg 4 | fresh; ssconf
  wait_for 20 "tunnel up" up
  est() { grep -c 'IKE_SA r1\[.*established' /tmp/charon.log; }
  e1=$(est)
  flow IPv4 "ns host1" "" 10.2.0.1; flow IPv6 "ns host1" "" 2001:db8:2::1; flow from-the-peer "ns ss" "-I 10.2.0.1" 10.1.0.2
  upgrade r1
  check "the handover's file is gone" sh -c "! ls /run/bgprouter-r1/ | grep -q handover"
  check "strongSwan rekeys ESP with the new process" swanctl --rekey --child net
  sleep 1; check "traffic" ping1 10.2.0.1
  check "and IKE" swanctl --rekey --ike r1
  sleep 1; check "traffic" ping1 10.2.0.1
  accepted r1
  # in the middle of exchanges: the peer rekeys all the time
  touch /tmp/rekey; (while [ -f /tmp/rekey ]; do swanctl --rekey --child net; sleep 0.2; done) >/dev/null 2>&1 &
  upgrade r1 rekeying
  sleep 2; rm /tmp/rekey; sleep 2
  check "traffic after an upgrade among rekeyings" ping1 10.2.0.1
  sleep 25 # liveness checks
  check "and later" ping1 10.2.0.1
  cli r1 -c "show crypto session" | grep -q 'Session status: UP$' && ok "the session is up" || bad "the session is up"
  accepted r1
  mk=$(($(wc -l </tmp/charon.log) + 1))
  cli r1 -c "clear crypto session" >/dev/null
  told "clear crypto session of the new process"
  wait_for 10 "a new session" ping1 10.2.0.1
  # killed half way: as after a crash
  pinging -i 0.02 10.2.0.1
  n=$(grep -c 'live upgrade: handing over' /tmp/r1.log)
  cli r1 -c "reload live" >/dev/null 2>&1 &
  for i in $(seq 200); do [ $(grep -c 'live upgrade: handing over' /tmp/r1.log) -gt $n ] && break; sleep 0.05; done
  kill -KILL $(cat /tmp/r1.pid); sleep 2; start r1
  wait_for 40 "killed in the middle of a live upgrade: traffic is back" ping1 10.2.0.1
  check "no file with keys is left" sh -c "! ls /run/bgprouter-r1/ | grep -q handover"
  quiet; halt
fi

echo "== the recording of r1's outside link"
sleep 1; kill $pcap; sleep 1
total=$(tcpdump -r /tmp/wan.pcap -n esp or udp port 4500 2>/dev/null | wc -l)
[ $total -ge 8 ] && ok "$total ESP packets were recorded" || bad "only $total ESP packets were recorded"
clear=$(tcpdump -r /tmp/wan.pcap -n 'not (esp or arp or udp port 500 or udp port 4500 or (ip6 protochain 58) or (icmp[0] = 3 and icmp[1] = 3 and host 198.51.100.1))' 2>/dev/null)
inner=$(tcpdump -r /tmp/wan.pcap -n 'net 10.0.0.0/8 or net 2001:db8:1::/64 or net 2001:db8:2::/64 or net 2001:db8:ff::/64' 2>/dev/null)
[ -z "$inner" ] && ok "no packet of the inner networks went out in clear" || bad "packets went out in clear" "$(echo "$inner" | wc -l) packets: $(echo "$inner" | head -5)"
[ -z "$clear" ] && ok "nothing but IKE, ESP, ARP, ICMPv6 and the two ends' \"port unreachable\" was on the link" || bad "something else was on the link" "$(echo "$clear" | wc -l) packets: $(echo "$clear" | head -5)"
grep -E 'level=ERROR|panic' /tmp/r1.log /tmp/r2.log 2>/dev/null | head -5 | grep . && bad "errors in the log" || ok "no errors in the log"
stopall() { for r in r1 r2; do [ -f /tmp/$r.pid ] && kill -9 $(cat /tmp/$r.pid); done; pkill charon; } 2>/dev/null
stopall
echo "=== IPSEC VM DONE passed=$pass failed=$fail ==="

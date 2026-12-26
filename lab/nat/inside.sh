#!/bin/sh
# Runs inside one privileged router container (see verify.sh): NAT and connection
# tracking against real endpoints in network namespaces.
#
#   srv, cli  inside hosts 10.1.0.2 and 10.1.0.3 (fd00:10::2) on bridge lan0
#   wan       outside host 10.2.0.2 (2001:db8:2::2, also 10.2.0.3) behind wan0
#   isp2      second uplink 10.4.0.2 behind wan1, holding 198.51.100.7
check() { n=$1; shift; if "$@" >/tmp/check.out 2>&1; then echo "  PASS  $n"; else echo "  FAIL  $n"; sed 's/^/        /' /tmp/check.out | tail -15; fi; }
no() { ! "$@"; }
ns() { _ns=$1; shift; ip netns exec "$_ns" "$@"; }

ip link add lan0 type bridge
ip link set lan0 up
for h in srv cli; do
  ip netns add $h
  ip link add ${h}p type veth peer name eth0 netns $h
  ip link set ${h}p master lan0 up
  ns $h ip link set lo up
  ns $h ip link set eth0 up
done
for side in wan isp2; do
  ip netns add $side
  ip link add ${side}x type veth peer name eth0 netns $side
  ns $side ip link set lo up
  ns $side ip link set eth0 up
done
ip link set wanx name wan0
ip link set isp2x name wan1
ip link set wan0 up
ip link set wan1 up

cat >/tmp/r.cfg <<'CFG'
router-id 192.0.2.1
ip routing
ipv6 unicast-routing
!
interface lan0
 ip address 10.1.0.1/24
 ipv6 address fd00:10::1/64
 ip nat inside
 nat66 inside
!
interface wan0
 ip address 10.2.0.1/24
 ipv6 address 2001:db8:2::1/64
 ip nat outside
 nat66 outside
!
interface wan1
 ip address 10.4.0.1/24
 ip nat outside
!
ip route 198.51.100.0 255.255.255.0 10.4.0.2
!
end
CFG
bgprouter -config /tmp/r.cfg >/tmp/router.log 2>&1 &
sleep 4
ns srv ip addr add 10.1.0.2/24 dev eth0
ns srv ip -6 addr add fd00:10::2/64 dev eth0 nodad
ns cli ip addr add 10.1.0.3/24 dev eth0
for h in srv cli; do ns $h ip route add default via 10.1.0.1; done
ns srv ip -6 route add default via fd00:10::1
ns wan ip addr add 10.2.0.2/24 dev eth0
ns wan ip addr add 10.2.0.3/24 dev eth0
ns wan ip -6 addr add 2001:db8:2::2/64 dev eth0 nodad
ns wan ip -6 route add 2001:db8:66::/64 via 2001:db8:2::1
# untranslated packets must reach the input hook, where seen() counts them
for h in wan isp2; do ns $h sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.eth0.rp_filter=0; done
ns isp2 ip addr add 10.4.0.2/24 dev eth0
ns isp2 ip addr add 198.51.100.7/32 dev lo
sleep 2

# the CLI's reminder to "write memory" is not an error
cfg() { bgprouter cli -c "configure terminal" "$@" -c end >/tmp/cli.log 2>&1; cat /tmp/cli.log; ! grep '^%' /tmp/cli.log | grep -qv 'write memory'; }
cli() { bgprouter cli -c "$*"; }
# seen NS SRCADDR CMD...: run CMD, then check that NS received an echo request from SRCADDR
seen() {
  ns=$1 src=$2; shift 2
  fam=ip; proto=icmp; type=echo-request
  case $src in *:*) fam=ip6; proto=icmpv6;; esac
  ns $ns sh -c "nft flush ruleset; nft add table $fam seen; nft add chain $fam seen in '{ type filter hook input priority -10; }'"
  ns $ns nft add rule $fam seen in $fam saddr "$src" $proto type $type counter
  "$@"
  ns $ns nft list table $fam seen | grep -q "counter packets [1-9]"
}

echo "== translation =="
check "configuration loads" cfg -c "access-list 1 permit 10.1.0.0 0.0.0.255" -c "access-list 2 permit 10.1.0.0 0.0.0.255" \
  -c "ip nat inside source list 1 interface wan0 overload" -c "ip nat inside source list 2 interface wan1 overload"
check "overload on wan0: the outside sees the interface address" seen wan 10.2.0.1 ns srv ping -c2 -W2 10.2.0.2
check "multi-WAN: through wan1 the address of wan1" seen isp2 10.4.0.1 ns srv ping -c2 -W2 198.51.100.7
check "show ip nat translations lists the ping" sh -c 'bgprouter cli -c "show ip nat translations icmp" | grep -E "^icmp +10.2.0.1:[0-9]+ +10.1.0.2:"'
check "show ip nat statistics counts per statement" sh -c 'bgprouter cli -c "show ip nat statistics" | grep -E "list 1 interface wan0 overload +0 +[1-9]"'

echo "== exemptions and extended lists =="
check "extended list with an object group" cfg -c "object-group network NONAT" -c "host 10.2.0.3" -c "exit" \
  -c "ip access-list extended 101" -c "deny ip any object-group NONAT" -c "permit icmp 10.1.0.0 0.0.0.255 any" -c "exit" \
  -c "no ip nat inside source list 1 interface wan0 overload" -c "ip nat inside source list 101 interface wan0 overload"
check "a denied destination is not translated" seen wan 10.1.0.2 ns srv ping -c1 -W1 10.2.0.3
check "a permitted one is" seen wan 10.2.0.1 ns srv ping -c2 -W2 10.2.0.2
check "the exemption is counted" sh -c 'bgprouter cli -c "show ip nat statistics" | grep -E "list 101 interface wan0 overload +0 +[1-9][0-9]* +0 +[1-9]"'
check "back to a standard list" cfg -c "no ip nat inside source list 101 interface wan0 overload" -c "ip nat inside source list 1 interface wan0 overload"

echo "== VyOS-style source rules (nat source rule) =="
check "rules load" cfg -c "nat source rule 5" -c "outbound-interface name wan0" -c "destination address 10.2.0.3" -c "exclude" -c "exit" \
  -c "nat source rule 10" -c "outbound-interface wan0" -c "source address 10.1.0.3" -c "protocol all" -c "translation address 10.2.0.9" -c "exit"
check "rule 10: its fixed address, ahead of the IOS statement" seen wan 10.2.0.9 ns cli ping -c1 -W1 10.2.0.2
check "a host no rule names still uses the IOS statement" seen wan 10.2.0.1 ns srv ping -c2 -W2 10.2.0.2
check "rule 5 excludes: untranslated, and no later statement either" seen wan 10.1.0.2 ns srv ping -c1 -W1 10.2.0.3
check "show ip nat statistics counts the rules" sh -c 'o=$(bgprouter cli -c "show ip nat statistics"); echo "$o"; echo "$o" | grep -E "nat source rule 10 \(translation address 10.2.0.9\) +0 +[1-9]" && echo "$o" | grep -E "nat source rule 5 \(exclude\) +0 +0 +0 +[1-9]"'
check "masquerade with no ip nat inside anywhere" cfg -c "interface lan0" -c "no ip nat inside" -c "exit" \
  -c "nat source rule 10" -c "source address 10.1.0.0/24" -c "translation address masquerade" -c "exit"
check "the rule translates on its own" seen wan 10.2.0.1 ns srv ping -c2 -W2 10.2.0.2
check "disable" cfg -c "nat source rule 10" -c "disable" -c "exit"
check "a disabled rule translates nothing" seen wan 10.1.0.2 ns srv ping -c1 -W1 10.2.0.2
check "rules removed, ip nat inside back" cfg -c "no nat source rule 5" -c "no nat source rule 10" -c "interface lan0" -c "ip nat inside" -c "exit"
check "no rule left in the ruleset" sh -c '! nft list table ip bgprouter_nat | grep -q "rule 10"'
check "the IOS statement translates again" seen wan 10.2.0.1 ns srv ping -c2 -W2 10.2.0.2

echo "== port forwards, ranges and hairpin =="
ns srv sh -c 'while true; do echo web | nc -l -p 443; done' >/dev/null 2>&1 &
ns srv sh -c 'for p in 60003 60009; do (while true; do nc -u -l -p $p >>/tmp/udp.$p; done) & done' >/dev/null 2>&1
check "forward and range" cfg -c "ip nat inside source static tcp 10.1.0.2 443 interface wan0 8443" \
  -c "ip nat inside source static udp 10.1.0.2 60000 interface wan0 60000 range 60010"
check "forward reaches the server from the outside" sh -c 'ip netns exec wan nc -w 3 10.2.0.1 8443 </dev/null | grep -q web'
check "a port in the range reaches the server" sh -c 'echo r1 | ip netns exec wan nc -u -w 1 10.2.0.1 60003; sleep 1; ip netns exec srv grep -q r1 /tmp/udp.60003'
check "and another one" sh -c 'echo r2 | ip netns exec wan nc -u -w 1 10.2.0.1 60009; sleep 1; ip netns exec srv grep -q r2 /tmp/udp.60009'
check "port outside the range is not forwarded" no sh -c 'ip netns exec wan nc -w 2 -z 10.2.0.1 444'
check "no hairpin until configured" no sh -c 'ip netns exec cli nc -w 2 10.2.0.1 8443 </dev/null | grep -q web'
check "ip nat hairpin" cfg -c "ip nat hairpin"
check "hairpin: the inside client reaches the forward by the outside address" sh -c 'ip netns exec cli nc -w 3 10.2.0.1 8443 </dev/null | grep -q web'
check "hairpin is counted" sh -c 'bgprouter cli -c "show ip nat statistics" | grep -E "interface wan0 8443 +[0-9]+ +[0-9]+ +[1-9]"'
check "the router's own inside address is not hairpinned" no sh -c 'ip netns exec cli nc -w 2 10.1.0.1 8443 </dev/null | grep -q web'

echo "== NAT66 =="
check "nat66 prefix" cfg -c "nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64"
check "the outside sees the translated prefix" seen wan 2001:db8:66::2 ns srv ping -6 -c2 -W2 2001:db8:2::2
check "show nat66 translations" sh -c 'bgprouter cli -c "show nat66 translations" | grep -q "2001:db8:66::2"'

echo "== NPTv6, checksum-neutral (RFC 6296) =="
# fd00:10::2 maps to 2001:db8:66:0:cef1::2: the first interface-identifier word
# carries the adjustment (npt.go; TestNPTv6RFCExample checks the RFC's own example)
M=2001:db8:66:0:cef1::2
csumerr() { ns $1 awk '$1=="Icmp6InCsumErrors"||$1=="Udp6InCsumErrors"{s+=$2} END{print s+0}' /proc/net/snmp6; }
# send with complete checksums (no offload), so that the receiver verifies them
for h in srv wan; do
  ns $h tc qdisc add dev eth0 clsact 2>/dev/null
  ns $h tc filter add dev eth0 egress protocol ipv6 matchall action csum ip6h tcp udp icmp 2>/dev/null || echo "  (no act_csum: TCP checksums are verified only by ICMPv6 and the kernel's own checks)"
done
e_srv=$(csumerr srv); e_wan=$(csumerr wan)
bgprouter cli -c "clear nat66 translation *" >/dev/null
check "nat66 prefix ... checksum-neutral replaces the stateful statement" cfg -c "no nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64" \
  -c "nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64 checksum-neutral"
check "the translator is on wan0 both ways" sh -c 'tc filter show dev wan0 ingress | grep -q bgprouter_npt && tc filter show dev wan0 egress | grep -q bgprouter_npt'
check "nftables has no NAT66 rule any more" sh -c '! nft list ruleset | grep -q "ip6 prefix to"'
check "outbound ping: the outside sees $M" seen wan $M ns srv ping -6 -c2 -W2 2001:db8:2::2
check "outbound TCP to the outside" sh -c 'ip netns exec wan sh -c "nc -l -p 7100 >/tmp/npt.out" & sleep 1; echo npt-out | ip netns exec srv nc -w 2 2001:db8:2::2 7100; sleep 1; grep -q npt-out /tmp/npt.out'
check "nothing tracked as translated (stateless)" sh -c '! bgprouter cli -c "show nat66 translations" | grep -q "cef1"'
check "inbound ping to the mapped address reaches the inside host" seen srv 2001:db8:2::2 ns wan ping -6 -c2 -W2 $M
check "inbound TCP to the mapped address, permitted by the inside address" cfg -c "firewall" -c "rule forward accept in wan0 dst fd00:10::2/128 proto tcp dport 8080" -c "exit"
ns srv sh -c 'while true; do echo npt-in | nc -l -p 8080; done' >/dev/null 2>&1 &
sleep 1
check "the outside host connects to $M port 8080" sh -c "ip netns exec wan nc -w 3 $M 8080 </dev/null | grep -q npt-in"
check "no checksum errors at the receivers" sh -c "[ \$(ip netns exec srv awk '\$1==\"Icmp6InCsumErrors\"||\$1==\"Udp6InCsumErrors\"{s+=\$2} END{print s+0}' /proc/net/snmp6) = $e_srv ] && [ \$(ip netns exec wan awk '\$1==\"Icmp6InCsumErrors\"||\$1==\"Udp6InCsumErrors\"{s+=\$2} END{print s+0}' /proc/net/snmp6) = $e_wan ] && ! ip netns exec wan nstat -az TcpInCsumErrors 2>/dev/null | grep -E 'TcpInCsumErrors +[1-9]'"
check "show ip nat statistics counts packets both ways" sh -c 'bgprouter cli -c "show ip nat statistics" | tee /dev/stderr | grep -E "checksum-neutral +[1-9][0-9]* +[1-9]"'
check "running-config has it" sh -c 'bgprouter cli -c "show running-config" | grep -qx "nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64 checksum-neutral"'
check "queues for received traffic on the same port" cfg -c "class-map match-any IQ" -c "match dscp ef" -c "policy-map INQ" -c "class IQ" -c "bandwidth 1000" -c "class class-default" -c "fair-queue" -c "interface wan0" -c "service-policy input INQ" -c "exit"
sleep 3
check "... the translator still works inbound" seen srv 2001:db8:2::2 ns wan ping -6 -Q 0xb8 -c5 -i0.2 -W2 $M
check "... behind it the packets take the queue of their class" sh -c 'tc -s class show dev ifb-wan0 | grep -A1 "4246:100 " | tee /dev/stderr | grep -Eq "Sent [0-9]+ bytes ([5-9]|1[0-9]) pkt"'
check "... and outbound" seen wan $M ns srv ping -6 -c2 -W2 2001:db8:2::2
check "without them again" cfg -c "interface wan0" -c "no service-policy input INQ" -c "no policy-map INQ" -c "no class-map match-any IQ"
check "a translator removed behind the router's back is attached again" sh -c 'tc qdisc del dev wan0 clsact; sleep 5; tc filter show dev wan0 ingress | grep -q bgprouter_npt && tc filter show dev wan0 egress | grep -q bgprouter_npt'
check "back to the stateful statement" cfg -c "no nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64 checksum-neutral" \
  -c "nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64" -c "firewall" -c "no rule forward accept in wan0 dst fd00:10::2/128 proto tcp dport 8080" -c "exit"
check "the translator is gone from wan0" sh -c '! tc filter show dev wan0 ingress | grep -q bgprouter_npt && ! tc filter show dev wan0 egress | grep -q bgprouter_npt'
check "stateful NAT66 again" seen wan 2001:db8:66::2 ns srv ping -6 -c2 -W2 2001:db8:2::2
for h in srv wan; do ns $h tc qdisc del dev eth0 clsact 2>/dev/null; done

echo "== NAT pool allocation options =="
check "list 1 through a pool with persistent and fully-random" cfg -c "no ip nat inside source list 1 interface wan0 overload" \
  -c "ip nat pool RND 10.2.0.50 10.2.0.51 prefix-length 24 persistent fully-random" -c "ip nat inside source list 1 pool RND overload"
check "the snat statement carries the flags" sh -c 'nft list table ip bgprouter_nat | grep -Eq "snat to 10.2.0.50(-10.2.0.51|/31) (persistent,fully-random|fully-random,persistent)"'
ns wan sh -c 'nc -u -l -p 9999 >/dev/null' >/dev/null 2>&1 &
for p in 5555 5556 5557; do echo x | ns srv nc -u -p $p -w1 10.2.0.2 9999 >/dev/null 2>&1; done
check "UDP flows are translated into the pool" sh -c "pooltr() { bgprouter cli -c 'show ip nat translations udp' | awk '\$1==\"udp\" && \$3 ~ /^10.1.0.2:555[567]\$/ {print \$2}'; }; pooltr; [ \$(pooltr | grep -c '^10.2.0.5[01]:') = 3 ]"
check "persistent: one pool address for all of them" sh -c "[ \$(bgprouter cli -c 'show ip nat translations udp' | awk '\$3 ~ /^10.1.0.2:555[567]\$/ {split(\$2,a,\":\"); print a[1]}' | sort -u | wc -l) = 1 ]"
check "fully-random: the source ports were not kept" sh -c "! bgprouter cli -c 'show ip nat translations udp' | awk '\$3 ~ /^10.1.0.2:555[567]\$/' | grep -E ':(5555|5556|5557) +10.1.0.2'"
check "back to the interface statement" cfg -c "no ip nat inside source list 1 pool RND overload" -c "no ip nat pool RND 10.2.0.50 10.2.0.51 prefix-length 24 persistent fully-random" \
  -c "ip nat inside source list 1 interface wan0 overload"
check "the pool is gone" sh -c '! nft list table ip bgprouter_nat | grep -q "10.2.0.50"'

echo "== one-to-one pool (without overload) =="
check "list 1 through a pool of one address without overload" cfg -c "no ip nat inside source list 1 interface wan0 overload" \
  -c "ip nat pool ONE 10.2.0.60 10.2.0.60 prefix-length 24" -c "ip nat inside source list 1 pool ONE"
check "the pool's chain translates through the router's map" sh -c 'nft list table ip bgprouter_nat | grep -q "snat to ip saddr map @np0"'
check "the first host gets the pool address" seen wan 10.2.0.60 ns srv ping -c3 -W2 10.2.0.2
check "show ip nat statistics shows the binding" sh -c 'bgprouter cli -c "show ip nat statistics" | tee /dev/stderr | grep -q "10.1.0.2 -> 10.2.0.60"'
seen wan 10.2.0.60 ns cli ping -c2 -W1 10.2.0.2; r=$?
check "a second host is not translated while the address is taken" [ "$r" != 0 ]
seen wan 10.1.0.3 ns cli ping -c2 -W1 10.2.0.2; r=$?
check "and nothing leaks untranslated" [ "$r" != 0 ]
check "the misses are counted" sh -c 'bgprouter cli -c "show ip nat statistics" | grep -Eq "misses [1-9]"'
check "clear ip nat translation * frees the address" sh -c 'bgprouter cli -c "clear ip nat translation *" | grep -q "translations cleared"'
check "now the second host gets it" seen wan 10.2.0.60 ns cli ping -c3 -W2 10.2.0.2
check "the binding moved" sh -c 'bgprouter cli -c "show ip nat statistics" | grep -q "10.1.0.3 -> 10.2.0.60"'
cfg -c "access-list 9 permit 10.9.0.0 0.0.0.255" >/dev/null
check "a reload of the ruleset keeps the binding" sh -c 'nft list map ip bgprouter_nat np0 | grep -q "10.1.0.3 : 10.2.0.60"'
check "the bound host keeps working after the reload" seen wan 10.2.0.60 ns cli ping -c2 -W2 10.2.0.2
check "back to the interface statement" cfg -c "no ip nat inside source list 1 pool ONE" -c "no ip nat pool ONE 10.2.0.60 10.2.0.60 prefix-length 24" \
  -c "no access-list 9 permit 10.9.0.0 0.0.0.255" -c "ip nat inside source list 1 interface wan0 overload"
check "the pool's chain is gone" sh -c '! nft list table ip bgprouter_nat | grep -q np0'
check "the interface statement works again" seen wan 10.2.0.1 ns cli ping -c2 -W2 10.2.0.2

echo "== conntrack exclusion (notrack) =="
ns wan sh -c "nft add table ip udpseen; nft add chain ip udpseen in '{ type filter hook input priority -10; }'; nft add rule ip udpseen in udp dport 7777 ip saddr 10.1.0.2 counter; nft add rule ip udpseen in udp dport 7778 ip saddr 10.2.0.1 counter"
udpseen() { ns wan nft list table ip udpseen | grep "dport $1" | grep -q "counter packets [1-9]"; }
check "ip conntrack exclude access-list NOTRACK" cfg -c "ip access-list extended NOTRACK" -c "permit udp any any eq 7777" -c "permit udp any eq 7777 any" -c "exit" \
  -c "ip conntrack exclude access-list NOTRACK"
echo a | ns srv nc -u -p 4000 -w1 10.2.0.2 7777 >/dev/null 2>&1
echo b | ns srv nc -u -p 4001 -w1 10.2.0.2 7778 >/dev/null 2>&1
check "an excluded flow leaves untracked, so untranslated" udpseen 7777
check "it has no conntrack entry" sh -c '! bgprouter cli -c "show conntrack port 7777" | grep -q "10.1.0.2"'
check "another flow is tracked and translated" udpseen 7778
check "show conntrack exclude counts the entry" sh -c 'bgprouter cli -c "show conntrack exclude" | tee /dev/stderr | grep -E "10 permit udp any any eq 7777 \([1-9][0-9]* matches?, not tracked\)"'
check "no ip conntrack exclude" cfg -c "no ip conntrack exclude access-list NOTRACK"
check "the chains are gone" sh -c '! nft list table inet bgprouter | grep -q ct_exclude'
echo c | ns srv nc -u -p 4002 -w1 10.2.0.2 7777 >/dev/null 2>&1
check "the flow is tracked again" sh -c 'bgprouter cli -c "show conntrack port 7777" | grep -q "10.1.0.2"'

echo "== connections survive unrelated changes =="
ns wan sh -c 'nc -l -p 7000 >/tmp/recv' &
sleep 1
ns srv sh -c '(echo first; sleep 10; echo second) | nc 10.2.0.2 7000' &
sleep 2
id1=$(bgprouter cli -c "show conntrack port 7000 detail" | grep -o 'id [0-9]*' | head -1)
check "a NAT'd TCP connection is tracked" [ -n "$id1" ]
check "an unrelated firewall and NAT change" cfg -c "firewall" -c "rule input accept proto tcp dport 2222" -c "exit" \
  -c "ip nat inside source static tcp 10.1.0.2 22 interface wan0 2222" -c "ip nat translation icmp-timeout 15"
check "an interface description" cfg -c "interface wan1" -c "description second uplink"
sleep 9
check "the connection carried on through the reloads" sh -c 'ip netns exec wan grep -q second /tmp/recv'
check "same conntrack entry" sh -c "bgprouter cli -c 'show conntrack port 7000 detail' | grep -q '$id1'"

echo "== conntrack inspection and clearing =="
ns srv ping -c1 -W1 10.2.0.2 >/dev/null
check "show conntrack with filters" sh -c 'bgprouter cli -c "show conntrack protocol icmp address 10.2.0.2" | grep -q "10.1.0.2"'
check "show conntrack statistics" sh -c 'bgprouter cli -c "show conntrack statistics" | grep -q "Connections: [1-9]"'
check "clear ip nat translation inside" sh -c 'bgprouter cli -c "clear ip nat translation inside 10.2.0.1 10.1.0.2" | grep -q "[1-9][0-9]* translations cleared"'
# what the host has through wan1 (inside global 10.4.0.1) stays
check "nothing left for that pair" sh -c '! bgprouter cli -c "show ip nat translations inside 10.1.0.2" | grep -E "10.2.0.1:[0-9]+ +10.1.0.2:"'
ns srv ping -c1 -W1 10.2.0.2 >/dev/null
check "clear ip nat translation *" sh -c 'bgprouter cli -c "clear ip nat translation *" | grep -q "translations cleared"'
check "clear conntrack needs a filter" sh -c 'bgprouter cli -c "clear conntrack" 2>&1 | grep -q "Incomplete\|%"'
check "clear conntrack protocol icmp" sh -c 'bgprouter cli -c "clear conntrack protocol icmp" | grep -q "connections cleared"'

echo "== timeouts =="
orig=$(cat /proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream)
check "ip nat translation udp-timeout" cfg -c "ip nat translation udp-timeout 77"
check "the kernel has it" [ "$(cat /proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream)" = 77 ]
check "the router shows it" sh -c 'bgprouter cli -c "show conntrack statistics" | grep -E "udp-timeout +nf_conntrack_udp_timeout_stream +77 +77"'
check "no ip nat translation udp-timeout" cfg -c "no ip nat translation udp-timeout"
check "the original value is back" [ "$(cat /proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream)" = "$orig" ]
check "running-config round trip" sh -c 'bgprouter cli -c "show running-config" | grep -q "ip nat translation icmp-timeout 15"'

echo "== policy NAT with a route-map =="
check "route-map NAT replaces list 1 on wan0" cfg -c "ip access-list extended TO-W3" -c "permit ip any host 10.2.0.3" -c "exit" \
  -c "route-map PNAT deny 10" -c "match ip address TO-W3" -c "exit" \
  -c "route-map PNAT permit 20" -c "match ip address 1" -c "match interface wan0" -c "exit" \
  -c "no ip nat inside source list 1 interface wan0 overload" -c "ip nat inside source route-map PNAT interface wan0 overload"
check "the deny entry leaves 10.2.0.3 untranslated" seen wan 10.1.0.2 ns srv ping -c1 -W1 10.2.0.3
check "the permit entry translates the rest" seen wan 10.2.0.1 ns srv ping -c2 -W2 10.2.0.2
check "a route-map change applies in place" cfg -c "route-map PNAT permit 10" -c "exit" -c "no route-map PNAT deny 10"
check "now 10.2.0.3 is translated too" seen wan 10.2.0.1 ns srv ping -c2 -W2 10.2.0.3
check "the statement is counted" sh -c 'bgprouter cli -c "show ip nat statistics" | grep -E "route-map PNAT interface wan0 overload +0 +[1-9]"'
check "back to list 1" cfg -c "no ip nat inside source route-map PNAT interface wan0 overload" -c "ip nat inside source list 1 interface wan0 overload"

echo "== active FTP through NAT (conntrack helper) =="
# srv sends PORT for its port 50000 to a fake FTP server on wan, which connects back
# to the address and port the command names
ftp_try() {
  rm -f /tmp/ftp.cmd /tmp/ftp.data /tmp/ftp.expect
  ip netns exec wan nc -l -p 21 >/tmp/ftp.cmd & s=$!
  ip netns exec srv nc -l -p 50000 >/tmp/ftp.data & d=$!
  sleep 1
  ns srv sh -c "(printf 'USER x\r\n'; sleep 0.5; printf 'PORT 10,1,0,2,195,80\r\n'; sleep 3) | nc -w 4 10.2.0.2 21" >/dev/null 2>&1 &
  for _i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do grep -q PORT /tmp/ftp.cmd && break; sleep 0.5; done
  sleep 0.5
  bgprouter cli -c "show conntrack helpers" >/tmp/ftp.expect
  set -- $(tr -d '\r' </tmp/ftp.cmd | sed -n 's/^PORT //p' | tr ',' ' ')
  [ $# = 6 ] || { kill $s $d 2>/dev/null; echo "the PORT command did not arrive: nothing was tested"; return 2; }
  echo "PORT names $1.$2.$3.$4 port $(( $5 * 256 + $6 ))"
  echo data | ns wan nc -w 2 $1.$2.$3.$4 $(( $5 * 256 + $6 ))
  sleep 1; kill $s $d 2>/dev/null; wait $s $d 2>/dev/null
  grep -q data /tmp/ftp.data
}
ftp_fails() { ftp_try; [ $? = 1 ]; } # tried, and no data came
check "without a helper the PORT command keeps the inside address" ftp_fails
check "ip nat service ftp" cfg -c "ip nat service ftp"
if [ -d /sys/module/nf_nat_ftp ] || modprobe nf_nat_ftp 2>/dev/null; then
  check "with it the server connects back through the translation" ftp_try
else
  # the WSL2 lab kernel has nf_nat_ftp as a module that a container cannot load;
  # the conntrack part still expects the data connection
  ftp_try >/dev/null 2>&1
  echo "  SKIP  the translated data connection: nf_nat_ftp is not loaded in this kernel"
  check "the router says the NAT part is missing" grep -q "no (nf_nat_ftp not loaded)" /tmp/ftp.expect
fi
check "the helper expected the data connection" sh -c 'cat /tmp/ftp.expect; grep -E "Expected connections: [1-9]" /tmp/ftp.expect'
check "show conntrack helpers counts the FTP connection" sh -c 'bgprouter cli -c "show conntrack helpers" | tee /dev/stderr | grep -E "^ftp +ftp +tcp +21 +[1-9]"'
check "no ip nat service ftp" cfg -c "no ip nat service ftp"
check "the helper is gone" sh -c '! nft list ruleset | grep -q "ct helper"'

echo "== VRFs with the same inside subnet =="
# hred and hblue are both 10.9.0.2, in VRFs red and blue, behind the one wan0
for v in red blue; do
  ip netns add h$v
  ip link add ${v}0 type veth peer name eth0 netns h$v
  ip link set ${v}0 up
  ns h$v ip link set lo up
  ns h$v ip link set eth0 up
  ns h$v ip addr add 10.9.0.2/24 dev eth0
  ns h$v ip route add default via 10.9.0.1
done
check "two VRFs, one inside subnet, vrf on the statements" cfg -c "vrf definition red" -c "exit" -c "vrf definition blue" -c "exit" \
  -c "interface red0" -c "vrf forwarding red" -c "ip address 10.9.0.1 255.255.255.0" -c "ip nat inside" -c "exit" \
  -c "interface blue0" -c "vrf forwarding blue" -c "ip address 10.9.0.1 255.255.255.0" -c "ip nat inside" -c "exit" \
  -c "ip route vrf red 0.0.0.0 0.0.0.0 wan0 10.2.0.2 nexthop-vrf default" \
  -c "ip route vrf blue 0.0.0.0 0.0.0.0 wan0 10.2.0.2 nexthop-vrf default" \
  -c "access-list 3 permit 10.9.0.0 0.0.0.255" \
  -c "ip nat inside source list 3 interface wan0 vrf red overload" -c "ip nat inside source list 3 interface wan0 vrf blue overload" \
  -c "ip nat inside source static tcp 10.9.0.2 80 interface wan0 8080 vrf red" \
  -c "ip nat inside source static tcp 10.9.0.2 80 interface wan0 8081 vrf blue"
sleep 3
check "one ip rule per VRF sends translated packets to its table" sh -c 'ip rule show pref 990; [ "$(ip rule show pref 990 | grep -c lookup)" = 2 ]'
check "red reaches the outside, translated" seen wan 10.2.0.1 ns hred ping -c2 -W2 10.2.0.2
check "blue too" seen wan 10.2.0.1 ns hblue ping -c2 -W2 10.2.0.2
# the same tuple from both hosts at once; wan0's host must not answer with port unreachable
ns wan sh -c "nft add table ip quiet; nft add chain ip quiet out '{ type filter hook output priority 0; }'; nft add rule ip quiet out icmp type destination-unreachable drop"
# (each sends twice: when both first packets choose the same outside port at the same instant, the
# kernel drops one of them, about 1 pair in 700: docs/nat.md)
for v in red blue; do ns h$v sh -c "(echo $v; sleep 1; echo $v; sleep 7) | nc -u -p 5000 10.2.0.2 9000 >/tmp/$v.udp" & done
two() { bgprouter cli -c "show conntrack port 9000 detail"; bgprouter cli -c "show conntrack vrf red port 9000" | grep -q "^1 connections" && bgprouter cli -c "show conntrack vrf blue port 9000" | grep -q "^1 connections"; }
for i in 1 2 3 4 5 6 7 8 9 10; do two >/dev/null && break; sleep 0.5; done
check "identical tuples in two VRFs are two connections" two
gport() { bgprouter cli -c "show ip nat translations vrf $1" | awk '$1=="udp" && $3=="10.9.0.2:5000" {n=split($2,a,":"); print a[n]}'; }
pr=$(gport red); pb=$(gport blue)
check "with different outside ports ($pr, $pb)" sh -c "[ -n '$pr' ] && [ -n '$pb' ] && [ '$pr' != '$pb' ]"
echo back-red | ns wan nc -u -p 9000 -w1 10.2.0.1 "$pr"
echo back-blue | ns wan nc -u -p 9000 -w1 10.2.0.1 "$pb"
sleep 1
check "a reply reaches the red host" grep -q back-red /tmp/red.udp
check "the other one the blue host" grep -q back-blue /tmp/blue.udp
for v in red blue; do ns h$v sh -c "while true; do echo $v | nc -l -p 80; done" >/dev/null 2>&1 & done
sleep 1
check "a static translation into red" sh -c 'ip netns exec wan nc -w 3 10.2.0.1 8080 </dev/null | grep -qx red'
check "one into blue, to the same inside address" sh -c 'ip netns exec wan nc -w 3 10.2.0.1 8081 </dev/null | grep -qx blue'
check "show ip nat translations vrf red" sh -c 'bgprouter cli -c "show ip nat translations vrf red verbose" | tee /dev/stderr | grep -q "vrf red"'
check "lists only red's translations" sh -c '! bgprouter cli -c "show ip nat translations vrf red" | grep -q ":8081"'
check "clear ip nat translation vrf blue" sh -c 'bgprouter cli -c "clear ip nat translation vrf blue" | grep -q "[1-9][0-9]* translations cleared"'
check "red's connections are left" sh -c 'bgprouter cli -c "show conntrack vrf red" | grep -q "^[1-9][0-9]* connections"'
check "the global inside still translates" seen wan 10.2.0.1 ns srv ping -c1 -W2 10.2.0.2

echo "== TFTP server =="
mkdir -p /srv/tftp && head -c 300000 /dev/urandom >/srv/tftp/boot.img && echo "hostname phone" >/srv/tftp/phone.cfg
cp /srv/tftp/phone.cfg /srv/tftp/other.cfg
check "tftp-server lines" cfg -c "access-list 3 permit 10.9.9.0 0.0.0.255" -c "tftp-server /srv/tftp/boot.img" \
  -c "tftp-server /srv/tftp/phone.cfg alias spa.cfg 1" -c "tftp-server /srv/tftp/other.cfg 3"
tget() { _h=$1 _a=$2 _f=$3; shift 3; rm -f /tmp/tftp.got; ns $_h sh -c "cd /tmp && busybox-extras tftp $* -g -r $_f -l /tmp/tftp.got $_a"; }
for i in 1 2 3 4 5 6 7 8 9 10; do tget srv 10.1.0.1 boot.img >/dev/null 2>&1 && break; sleep 0.5; done
check "an inside host reads a file by its base name" cmp /srv/tftp/boot.img /tmp/tftp.got
check "with a large block size" sh -c "rm -f /tmp/tftp.got; ip netns exec srv busybox-extras tftp -b 1400 -g -r /srv/tftp/boot.img -l /tmp/tftp.got 10.1.0.1 && cmp /srv/tftp/boot.img /tmp/tftp.got"
check "over IPv6" sh -c "rm -f /tmp/tftp.got; ip netns exec srv busybox-extras tftp -g -r boot.img -l /tmp/tftp.got fd00:10::1 && cmp /srv/tftp/boot.img /tmp/tftp.got"
check "the alias, permitted by access list 1" sh -c "rm -f /tmp/tftp.got; ip netns exec srv busybox-extras tftp -g -r spa.cfg -l /tmp/tftp.got 10.1.0.1 && grep -q phone /tmp/tftp.got"
check "a client the access list does not permit is refused" sh -c "ip netns exec srv busybox-extras tftp -g -r other.cfg -l /tmp/tftp.no 10.1.0.1 2>&1 | grep -qi 'access violation'"
check "an unpublished name is not found" sh -c "ip netns exec srv busybox-extras tftp -g -r /etc/passwd -l /tmp/tftp.no 10.1.0.1 2>&1 | grep -qi 'not found'"
check "a write is refused" sh -c "ip netns exec srv busybox-extras tftp -p -l /srv/tftp/phone.cfg -r x 10.1.0.1 2>&1 | grep -qi 'read-only'"
check "show tftp-server counts" sh -c 'bgprouter cli -c "show tftp-server" | tee /dev/stderr | grep -E "served [4-9], denied [2-9], not found [1-9]"'
check "the running configuration" sh -c 'bgprouter cli -c "show running-config" | grep -qx "tftp-server /srv/tftp/phone.cfg alias spa.cfg 1"'
check "no tftp-server: nothing listens on port 69" sh -c 'bgprouter cli -c "configure terminal" -c "no tftp-server /srv/tftp/boot.img" -c "no tftp-server /srv/tftp/phone.cfg" -c "no tftp-server /srv/tftp/other.cfg" -c "no access-list 3" -c end >/dev/null; sleep 1; ! netstat -lnu 2>/dev/null | grep -q ":69 "'

echo "== removal =="
check "remove all NAT" cfg -c "no ip nat hairpin" -c "no ip nat inside source" -c "no nat66 prefix" -c "no ip nat translation"
check "no translation is left" no seen wan 10.2.0.1 ns srv ping -c1 -W1 10.2.0.2
check "the VRF rules are gone" sh -c '[ -z "$(ip rule show pref 990)" ]'
check "the timeouts are restored" [ "$(cat /proc/sys/net/netfilter/nf_conntrack_icmp_timeout)" != 15 ]
check "router log: no errors" sh -c '! grep -E "level=ERROR" /tmp/router.log'

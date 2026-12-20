#!/bin/sh
# Checks shared by the scenarios: IGP and LDP inside each AS, customer traffic between
# the CEs with the overlapping prefixes, and the label stack inside each AS.

# igp_ldp_up: each AS converges on its own; the PE has a labelled path to its ASBR
igp_ldp_up() {
  wait_for 90 "AS 64500: PE1 has an LDP path to ASBR1's loopback" "ns pe1 ip route show 10.64.0.3 | grep -q 'encap mpls'"
  wait_for 90 "AS 64501: PE2 has an LDP path to ASBR2's loopback" "ns pe2 ip route show 10.65.0.3 | grep -q 'encap mpls'"
  wait_for 30 "AS 64500: ASBR1 has an LDP path to PE1's loopback" "ns asbr1 ip route show 10.64.0.1 | grep -q 'encap mpls'"
  wait_for 30 "AS 64501: ASBR2 has an LDP path to PE2's loopback" "ns asbr2 ip route show 10.65.0.1 | grep -q 'encap mpls'"
}

# reach FROM ADDR NAME [6]: FROM reaches ADDR, and the CE that answers is NAME (the
# overlapping prefixes exist in both VRFs, so a leak would reach the other CE)
reach() {
  f=$1 a=$2 want=$3 six=${4:-}
  if [ "$six" = 6 ]; then
    # FRR may still be converging (after a failover or reset): install what it computed
    # on every try, not once
    wait_for 60 "$f -> $want ($a, IPv6)" "for _r in \$ROUTERS; do frr6 \$_r >/dev/null; done; ns $f ping -6 -c2 -W2 $a && [ \"\$(who $f $a)\" = $want ]"
  else
    wait_for 60 "$f -> $want ($a)" "ns $f ping -c2 -W2 $a && [ \"\$(who $f $a)\" = $want ]"
  fi
}

ces_listen() { for c in $CES; do ce_listen $c; done; }

# traffic_matrix: both VRFs, both families, both directions
traffic_matrix() {
  reach a1 192.168.20.10 a2; reach b1 192.168.20.10 b2
  reach a2 192.168.10.10 a1; reach b2 192.168.10.10 b1
  reach a1 fd00:20::10 a2 6; reach b1 fd00:20::10 b2 6
  reach a2 fd00:10::10 a1 6; reach b2 fd00:10::10 b1 6
}

# no_leak: a red CE reaches nothing of blue (the blue inter-AS link is in neither table of red)
no_leak() {
  check "red has no route into blue's inter-AS subnet" "! ns a1 ping -c1 -W1 10.66.200.2"
}

# pe_stack PE VRF PREFIX [-6]: the labels PE pushes for a VPN prefix
pe_stack() { labels_of "$(vrfroute $1 $2 $3 ${4:-})"; }

# stack_check NAME "NS/IF..." FROM DST WANT: the echo requests FROM sends to DST carry
# exactly the label stack WANT ("-": no label) on the captured links
stack_check() {
  capture "$2" "" "ns $3 ping -c3 -i0.3 -W2 $4" > /tmp/stk.txt
  got=$(stacks /tmp/stk.txt "$4:" | tr '\n' ' ' | sed 's/ $//')
  if [ "$got" = "$5" ]; then ok "$1: $got"; else bad "$1: want $5, got '$got'"; grep -E 'echo request' /tmp/stk.txt | head -4 | cut -c1-300 | sed 's/^/    /'; fi
}

# count_requests "NS/IF..." FROM DST N: exactly N echo requests cross the links (no loop)
no_loop() {
  capture "$1" "" "ns $2 ping -c3 -i0.3 -W2 $3" > /tmp/loop.txt
  n=$(grep -E 'echo request' /tmp/loop.txt | grep -cF -- "> $3:")
  if [ "$n" = 3 ]; then ok "no forwarding loop: 3 requests sent, 3 seen on $1"; else bad "loop check on $1: 3 requests sent, $n seen"; fi
}

# labels_settled ROUTER: the number of incoming labels a router has, for orphan checks
label_count() { mpls_labels $1 | wc -l; }

# swap NS LABEL: what router NS does with an incoming label: the outgoing stack
# ("30", "17/30"), "pop" for a penultimate-hop pop, "vrf" for a VPN label that ends
# in a VRF, "" when the label is unknown
swap() {
  _r=$(ns $1 ip -f mpls route show $2 2>/dev/null | head -3)
  [ -z "$_r" ] && return
  case $_r in
  *" as to "*) echo "$_r" | sed -n 's/.* as to \([0-9/]*\) .*/\1/p' | head -1 ;;
  *"dev red"*|*"dev blue"*|*vrf*) echo vrf ;;
  *) echo pop ;;
  esac
}
# out_dev NS LABEL: the interface a label route leaves by
out_dev() { ns $1 ip -f mpls route show $2 | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1; }
# first LABELS / rest LABELS
first() { echo ${1%%/*}; }
rest() { case $1 in */*) echo ${1#*/} ;; *) echo "" ;; esac; }
# join A B: "A/B", leaving out empty parts
join() { if [ -z "$1" ]; then echo "$2"; elif [ -z "$2" ]; then echo "$1"; else echo "$1/$2"; fi; }

# vpn_withdraw: a red prefix added on PE2 reaches PE1 and goes away again, leaving no
# label behind on the routers that carried it (ROUTERS_LABELS: routers whose label
# tables must return to their size)
vpn_withdraw() {
  if [ "$(impl pe2)" != go ]; then skp "route withdrawal from PE2" "PE2 is FRR"; return; fi
  for r in $ROUTERS; do [ "$(impl $r)" = go ] && eval n0_$r=$(label_count $r); done
  gconf pe2 "interface Loopback10" "vrf forwarding red" "ip address 172.20.0.1 255.255.255.255" "ipv6 address 2001:db8:172::1/128" >/dev/null
  wait_for 60 "a new red prefix on PE2 reaches PE1's vrf red" "[ -n \"\$(pe_stack pe1 red 172.20.0.1)\" ]"
  wait_for 30 "IPv6 too" "[ -n \"\$(pe_stack pe1 red 2001:db8:172::1 -6)\" ]"
  wait_for 30 "a1 reaches it" "ns a1 ping -c2 -W2 172.20.0.1"
  check "blue does not get it" "[ -z \"\$(vrfroute pe1 blue 172.20.0.1)\" ]"
  gconf pe2 "no interface Loopback10" >/dev/null
  wait_for 60 "withdrawn on PE1" "[ -z \"\$(vrfroute pe1 red 172.20.0.1)\" ] && [ -z \"\$(vrfroute pe1 red 2001:db8:172::1 -6)\" ]"
  for r in $ROUTERS; do
    [ "$(impl $r)" = go ] || continue
    eval n0=\$n0_$r
    wait_for 30 "$r: label table back to $n0 entries after the withdrawal" "[ \$(label_count $r) = $n0 ]"
  done
}

# restart_check ROUTER...: stop each bgprouter cleanly (no stale state), start it again,
# traffic recovers and the label table returns to its size
restart_check() {
  for r; do
    [ "$(impl $r)" = go ] || continue
    n0=$(label_count $r)
    stop_router $r
    check "$r: stop leaves no MPLS or protocol routes" "[ -z \"\$(stale $r)\" ] || { stale $r; false; }"
    check "a1 cannot reach a2 while $r is down" "! ns a1 ping -c1 -W1 192.168.20.10"
    start_router $r
    wait_for 60 "$r restarted" "go_started $r"
    reach a1 192.168.20.10 a2; reach b2 fd00:10::10 b1 6
    wait_for 30 "$r: label table back to $n0 entries (no orphans)" "[ \$(label_count $r) = $n0 ]"
  done
}

no_dup_labels() {
  for r in $ROUTERS; do
    [ "$(impl $r)" = go ] || continue
    dup=$(mpls_labels $r | uniq -d)
    check "$r: no duplicate incoming labels" "[ -z \"$dup\" ]"
  done
}

# reverse_check NS/IF: traffic from PE2's side toward PE1's CEs (IPv4 and IPv6, both
# VRFs) arrives at PE1 on NS/IF with one label, PE1's VPN label, which PE1 pops into a VRF
# (the transport label was popped one hop earlier)
reverse_check() {
  _if=$1
  for t in "a2 192.168.10.10 red" "b2 192.168.10.10 blue" "a2 fd00:10::10 red" "b2 fd00:10::10 blue"; do
    set -- $t
    capture "$_if" "" "ns $1 ping -c3 -i0.3 -W2 $2" > /tmp/rev.txt
    got=$(stacks /tmp/rev.txt "$2:")
    if echo "$got" | grep -qE '^[0-9]+$' && [ "$(swap pe1 $got)" = vrf ]; then
      ok "reverse $1 -> $2 ($3) arrives at PE1 with its VPN label $got alone"
    else
      bad "reverse $1 -> $2 ($3) on $_if: want one label that PE1 pops into a VRF, got '$got'"
    fi
  done
}

# frr6 ROUTER: FRR 10.2 computes 6VPE routes (IPv6 VPN prefix, IPv4-mapped next hop) but
# zebra cannot program them into Linux ("rejected"), so on an FRR router the label stack
# FRR computed is installed by hand, as in lab/mpls. The checks then test the labels FRR
# chose. A limitation of FRR, not of the scenario: it is reported as a note.
frr6() {
  _fr=$1
  [ "$(impl $_fr)" = frr ] || return 0
  # The BGP route's resolved path, whether or not it is selected: once installed by
  # hand, zebra prefers the kernel route (K>*), and the BGP route's labels can change
  # after a reset or failover.
  for _fv in red blue; do
    vtysh -N $_fr -c "show ipv6 route vrf $_fv" | while read -r _fl_line; do
      case $_fl_line in B*) _fp=$(echo "$_fl_line" | awk '{print $2}') ;; [A-Z]*) _fp= ;; esac
      [ -n "$_fp" ] || continue
      set -- $(echo "$_fl_line" | sed -nE 's/.*via ([0-9.]+), ([a-z0-9.]+).*label ([0-9/]+|implicit-null[0-9/]*),.*/\1 \2 \3/p')
      [ $# = 3 ] || continue
      _fl=${3#implicit-null/}
      ns $_fr ip -6 route replace $_fp vrf $_fv encap mpls $_fl via inet $1 dev $2 2>/dev/null || ns $_fr ip -6 route replace $_fp vrf $_fv encap mpls $_fl via ::ffff:$1 dev $2 onlink
      note "FRR $_fr: 6VPE route $_fp in $_fv installed by hand (labels $_fl via $1 $2)"
      _fp=
    done
  done
}

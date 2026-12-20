#!/bin/sh
# Helpers shared by the inter-AS scenarios. Runs inside the VM (busybox sh).
#
# Results: every check prints PASS, FAIL or SKIP with the scenario name in front, and
# the totals go to $RESULTS so that test.sh can print the matrix at the end.

RESULTS=${RESULTS:-/tmp/interas-results}
SCEN=${SCEN:-?}
pass=0; fail=0; skip=0
ok() { echo "PASS [$SCEN] $1"; echo "PASS|$SCEN|$1" >>$RESULTS; pass=$((pass+1)); }
bad() { echo "FAIL [$SCEN] $1"; echo "FAIL|$SCEN|$1" >>$RESULTS; fail=$((fail+1)); }
skp() { echo "SKIP [$SCEN] $1 ($2)"; echo "SKIP|$SCEN|$1 ($2)" >>$RESULTS; skip=$((skip+1)); }
# wait_for SECONDS NAME COMMAND: retry COMMAND (a shell string) until it succeeds
wait_for() {
  _wt=$1 _wn=$2 _wc=$3; _wend=$(($(date +%s) + _wt))
  while :; do
    if eval "$_wc" >/dev/null 2>&1; then ok "$_wn"; return 0; fi
    [ $(date +%s) -ge $_wend ] && break; sleep 1
  done
  bad "$_wn"; echo "    command: $_wc"; eval "$_wc" 2>&1 | head -20 | sed 's/^/    /'
  return 1
}
# check NAME COMMAND: state that must hold now
check() { wait_for 0 "$1" "$2"; }
note() { echo "    $*"; }

ns() { _n=$1; shift; ip netns exec "$_n" "$@"; }
# go-router instances: one network namespace and one API socket each
gcli() { _n=$1; shift; for _l in "$@"; do ip netns exec "$_n" bgprouter cli -a /run/ia-$_n.sock -c "$_l"; done; }
gapi() { ip netns exec "$1" bgprouter api -a /run/ia-$1.sock "$2"; }
# grib NS FAMILY [VRF]: the BGP table as JSON lines "prefix rd labels next_hop as_path ext_communities best"
grib() {
  _q=/api/bgp/rib; [ -n "${3:-}" ] && _q="$_q?vrf=$3"
  gapi $1 $_q | jq -r --arg f "$2" '.[] | select(.family == $f) | [.prefix, (.rd // "-"), (.labels // "-"), .next_hop, (if .as_path == "" then "-" else .as_path end), (.ext_communities // "-"), (if .best then "best" else "-" end)] | join("|")'
}
# gpeer NS ADDR [VRF]: the BGP state of a neighbor
gpeer() {
  _q=/api/bgp/neighbors; [ -n "${3:-}" ] && _q="$_q?vrf=$3"
  gapi $1 $_q | jq -r --arg a "$2" '.[] | select(.address == $a) | .state'
}
gconf() { _n=$1; shift; { echo "configure terminal"; for _l in "$@"; do echo "$_l"; done; echo end; } | ip netns exec "$_n" bgprouter cli -a /run/ia-$_n.sock; }
# FRR instances: vtysh -N
vty() { _n=$1; shift; vtysh -N "$_n" -c "$*"; }
vconf() { _n=$1; shift; _a="-c 'configure terminal'"; for _l in "$@"; do _a="$_a -c '$_l'"; done; eval vtysh -N "$_n" $_a; }

# impl ROUTER: go or frr
impl() { eval echo \${IMPL_$1:-go}; }

# vrfroute NS VRF PREFIX [-6]: the kernel route of PREFIX in VRF on router NS
vrfroute() { if [ "${4:-}" = -6 ]; then ns $1 ip -6 route show vrf $2 $3; else ns $1 ip route show vrf $2 $3; fi; }
# labels_of ROUTE-TEXT: the label stack of an "encap mpls A/B" route, "" if none
labels_of() { echo "$1" | sed -n 's/.*encap mpls *\([0-9/]*\).*/\1/p' | head -1; }

# capture "NS/IF ..." FILTER COMMAND: capture on each interface while COMMAND runs, then
# print each packet as one line (tcpdump -v puts the MPLS stack and the payload on
# separate lines). -e shows VLAN tags.
capture() {
  _pids=
  for _i in $1; do
    timeout 60 ip netns exec ${_i%/*} tcpdump -lenv -i ${_i#*/} $2 >/tmp/cap.${_i%/*}.${_i#*/} 2>/dev/null & _pids="$_pids $!"
  done
  sleep 2; eval "$3" >/dev/null 2>&1; sleep 2
  kill -TERM $_pids 2>/dev/null; wait $_pids 2>/dev/null
  for _i in $1; do cat /tmp/cap.${_i%/*}.${_i#*/}; done |
    awk '/^[0-9][0-9]:[0-9][0-9]/ {if (l) print l; l=$0; next} {l=l " " $0} END {if (l) print l}'
}
# stacks FILE [DST]: the MPLS label stacks of the echo requests (to DST) in a capture,
# one per line, "-" for an unlabelled packet: "16/1000", "17/24/1000", "-"
stacks() {
  grep -E 'echo request' "$1" | grep -F -- "> ${2:-}" | awk '{
    s=""; line=$0
    while (match(line, /\(label [0-9]+/)) { v=substr(line, RSTART+7, RLENGTH-7); s = (s == "" ? v : s "/" v); line=substr(line, RSTART+RLENGTH) }
    print (s == "" ? "-" : s) }' | sort -u
}
# vlans FILE: the 802.1Q tags of the echo requests in a capture
vlans() { grep -E 'echo request' "$1" | grep -F -- "> ${2:-}" | sed -n 's/.*vlan \([0-9]*\).*/\1/p' | sort -u | tr '\n' ' '; }

# echo server on a CE: answers every TCP connection on port 7007 with the CE's name, so
# a check can tell which of two CEs with the same address it reached
ce_listen() {
  [ -f /tmp/ce-$1.pid ] && kill -0 $(cat /tmp/ce-$1.pid) 2>/dev/null && return
  ip netns exec $1 sh -c "while :; do echo $1 | nc -l -p 7007 >/dev/null 2>&1 || sleep 1; done" >/dev/null 2>&1 </dev/null &
  echo $! > /tmp/ce-$1.pid
}
# who FROM ADDR: the name of the CE that answered (busybox nc listens on IPv4 and IPv6)
who() { ns $1 sh -c "echo | timeout 5 nc $2 7007" 2>/dev/null | head -1; }

# stale NS: MPLS routes or labelled routes that a stopped router left in namespace NS
stale() {
  { ns $1 ip -f mpls route show; ns $1 ip route show table all | grep -E 'encap mpls|proto (bgp|ospf|isis|ldp)'; ns $1 ip -6 route show table all | grep -E 'encap mpls|proto (bgp|ospf|isis|ldp)'; } 2>/dev/null
}

# mpls_labels NS: the incoming labels in a router's label table
mpls_labels() { ns $1 ip -f mpls route show | awk '$1 ~ /^[0-9]+$/ {print $1}' | sort -n; }

# totals for the scenario
finish() { echo "== [$SCEN] passed=$pass failed=$fail skipped=$skip"; }

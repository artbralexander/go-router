#!/bin/sh
# Runs inside the VM: the inter-AS scenarios named in /mnt/scenarios, one after the other,
# each on a fresh topology. A scenario is a script name, optionally with routers replaced
# by FRR: "optionA", "optionB@asbr2=frr", "optionA@asbr2=frr,p2=frr,pe2=frr".
# Prints PASS/FAIL/SKIP lines, a result matrix and "INTERAS VM TEST DONE".
here=$(dirname "$0")
exec 2>&1
cd $here
. ./lib.sh; . ./topo.sh; . ./cfg.sh; . ./routers.sh; . ./common.sh
[ -f $here/ldp-bgp-lines ] && LDP_BGP_LINES=$(cat $here/ldp-bgp-lines)

echo "=== INTERAS VM TEST START $(uname -r)"
rc-service bgprouter stop >/dev/null 2>&1; pkill -x bgprouter 2>/dev/null; pkill -x tcpdump 2>/dev/null
teardown_topo 2>/dev/null
for m in mpls_router mpls_iptunnel mpls_gso vrf dummy veth 8021q; do modprobe $m 2>/dev/null; done
# the binary under test replaces the image's (/usr/local/bin comes first in PATH)
if [ -x $here/bgprouter ]; then cp $here/bgprouter "$(command -v bgprouter)"; fi
echo "bgprouter under test: $(command -v bgprouter) sha256 $(sha256sum "$(command -v bgprouter)" | cut -c1-16)"
rm -f $RESULTS
total_p=0; total_f=0; total_s=0
for spec in $(cat $here/scenarios); do
  name=${spec%%@*}
  SCEN=$spec
  case $name in optionA) SC=A ;; optionB) SC=B ;; optionC) SC=C ;; bgponly) SC=O ;; *) SC=? ;; esac
  for r in $ROUTERS; do eval IMPL_$r=go; done
  case $spec in *@*) for kv in $(echo ${spec#*@} | tr , ' '); do eval IMPL_${kv%=*}=${kv#*=}; done ;; esac
  echo
  echo "=== SCENARIO $spec ($(for r in $ROUTERS; do printf '%s=%s ' $r $(impl $r); done))"
  if [ ! -f $here/$name.sh ]; then bad "no scenario $name"; continue; fi
  pass=0; fail=0; skip=0
  build_topo
  rm -f /var/log/ia-*.log /var/log/frr-*.log
  if start_all; then
    . ./$name.sh
  else
    skp "the scenario's checks" "a router did not start"
  fi
  echo "== [$SCEN] stop"
  e=$(log_errors)
  if [ -z "$e" ]; then ok "no unexpected warnings or errors in the bgprouter logs"; else bad "warnings or errors in the bgprouter logs"; echo "$e" | sed 's/^/    /'; fi
  stop_all
  mkdir -p /tmp/logs/$name; cp /var/log/ia-*.log /var/log/frr-*.log /etc/ia/*/*.cfg /tmp/logs/$name/ 2>/dev/null
  teardown_topo
  finish
  total_p=$((total_p+pass)); total_f=$((total_f+fail)); total_s=$((total_s+skip))
done
echo
echo "=== RESULT MATRIX"
for spec in $(cat $here/scenarios); do
  p=$(grep -c "^PASS|$spec|" $RESULTS); f=$(grep -c "^FAIL|$spec|" $RESULTS); s=$(grep -c "^SKIP|$spec|" $RESULTS)
  printf '%-40s passed %3d  failed %3d  skipped %3d\n' "$spec" $p $f $s
done
echo "=== FAILED CHECKS"
grep '^FAIL|' $RESULTS | cut -d'|' -f2- | sed 's/|/: /'
echo "=== INTERAS VM TEST DONE passed=$total_p failed=$total_f skipped=$total_s"

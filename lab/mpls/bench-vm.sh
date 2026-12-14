#!/bin/sh
# Runs inside the MPLS test VM (run.sh --bench): the dataplane equivalence tests of
# the MPLS backends against the kernel's MPLS forwarding, then the benchmark (quick,
# unless a file "full" lies beside this script, as hyperv-bench.ps1 puts it).
here=$(dirname "$0")
echo "=== MPLS VM TEST START $(uname -r) bench"
modprobe mpls_router; modprobe mpls_iptunnel; modprobe vrf
cd /tmp
pass=0 fail=0
for t in TestMPLSKernel TestMPLSDataplane; do
  if MPLS_DATAPLANE=1 $here/bgprouter.test -test.count=1 -test.v -test.timeout 30m -test.run "$t" 2>&1 | tee /tmp/$t.out | grep -E '^(=== RUN|--- |    mpls_)|^(ok|FAIL|PASS)'; then :; fi
  if grep -q '^PASS' /tmp/$t.out && ! grep -q -- '--- FAIL' /tmp/$t.out; then pass=$((pass+1)); echo "PASS $t"; else fail=$((fail+1)); echo "FAIL $t"; fi
done
[ -f $here/nobench ] && { echo "=== MPLS VM TEST DONE passed=$pass failed=$fail"; exit; }
quick=1; [ -f $here/full ] && quick=
MPLS_DATAPLANE=1 MPLS_BENCH=1 MPLS_BENCH_QUICK=$quick MPLS_BENCH_OUT=/tmp/bench.md \
  $here/bgprouter.test -test.count=1 -test.v -test.timeout 60m -test.run TestMPLSBench > /tmp/bench.out 2>&1
if [ -s /tmp/bench.md ]; then pass=$((pass+1)); echo "PASS TestMPLSBench"; else fail=$((fail+1)); echo "FAIL TestMPLSBench"; tail -30 /tmp/bench.out; fi
echo "=== BENCH REPORT START"
cat /tmp/bench.md
echo "=== BENCH REPORT END"
echo "=== MPLS VM TEST DONE passed=$pass failed=$fail"

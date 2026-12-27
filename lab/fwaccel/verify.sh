#!/bin/bash
# Firewall acceleration lab in a container (Docker Desktop's kernel: XDP, but no
# nf_flow_table, so the flowtable backend is checked as "refused by the kernel").
# Builds the probe tool, then runs accel.sh in a privileged container from the
# bgplab-gorouter image. For the flowtable itself use vm.sh. From the repo root:
#   docker compose build && bash lab/fwaccel/verify.sh [--bench|--hooks]
# --hooks: which features the flowtable would carry packets past (hooks.sh; needs a kernel
# with nf_flow_table)
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
command -v cygpath >/dev/null && { here=$(cygpath -m "$here"); root=$(cygpath -m "$root"); }
docker run --rm -v "$root:/src" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
  go build -trimpath -o lab/fwaccel/probe.bin ./lab/fwaccel/probe || exit 2
if [ "${1:-}" = --bench ]; then   # the benchmarks instead (bench.sh); BENCH_SIZES, BENCH_SECS
  docker run --rm --privileged -v "$here:/lab:ro" -e PROBE=/lab/probe.bin \
    -e BENCH_SIZES="${BENCH_SIZES:-10 100 1000 10000}" -e BENCH_SECS="${BENCH_SECS:-5}" -e BENCH_QUEUES="${BENCH_QUEUES:-4}" \
    --entrypoint sh bgplab-gorouter /lab/bench.sh
  exit
fi
if [ "${1:-}" = --hooks ]; then
  docker run --rm --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$here:/lab:ro" -e PROBE=/lab/probe.bin \
    --entrypoint sh bgplab-gorouter /lab/hooks.sh 2>&1 | tee /tmp/fwhooks.out
  grep -q 'FWACCEL HOOKS DONE passed=[0-9]* failed=0' /tmp/fwhooks.out
  exit
fi
docker run --rm --privileged -v "$here:/lab:ro" -e PROBE=/lab/probe.bin -e FLOWTABLE="${FLOWTABLE:-auto}" \
  --entrypoint sh bgplab-gorouter /lab/accel.sh 2>&1 | tee /tmp/fwaccel.out
grep -q 'FWACCEL TEST DONE passed=[0-9]* failed=0' /tmp/fwaccel.out

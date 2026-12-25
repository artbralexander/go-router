#!/usr/bin/env bash
# Kernel truth: plays configuration changes against the real router in network namespaces
# and compares the kernel after every step with a fresh boot of the same configuration.
# See docs/operations.md ("Kernel truth").
#
#   bash lab/kernel/run.sh                       every file of lab/kernel/sequences
#   bash lab/kernel/run.sh --sequence NAME       one of them
#   bash lab/kernel/run.sh --iter 20 [--seed N]  random sequences, seeds N, N+1, ...
#        --steps N       operations in a random sequence (default 15)
#        --areas a,b     address, vrf, route, service, protocol, vrfsvc, tunnel, overlay,
#                        crypto (default: vrf and another)
#        --parallel N    routers at a time (default 4)
#
#   KTRUTH_SRC=DIR takes the router from another source tree (a branch), the checks from here.
#
# One privileged container with no network, in the worktree's private Docker daemon
# (AGENTS.md); inside a container already, the daemon in reach is used.
# Exit status: 0, 1 the kernel differs, 2 infrastructure.
set -u
export MSYS_NO_PATHCONV=1
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root" || exit 2
infra() { echo "INFRASTRUCTURE: $*" >&2; exit 2; }
seed= iter= steps=15 areas= seq= parallel=4
while [ $# -gt 0 ]; do
  case $1 in
    --seed) seed=$2; shift ;;
    --iter) iter=$2; shift ;;
    --steps) steps=$2; shift ;;
    --areas) areas=$2; shift ;;
    --sequence) seq=$2; shift ;;
    --parallel) parallel=$2; shift ;;
    *) sed -n '2,20p' "${BASH_SOURCE[0]}"; exit 3 ;;
  esac
  shift
done
run=TestKernelTruthSequences${seq:+/^$seq\$}
[ -n "$iter$seed" ] && run=TestKernelTruthRandom
: "${seed:=$(( $(date +%s) % 1000000 ))}"
[ "$run" = TestKernelTruthRandom ] && echo "seed $seed"

if [ -f /.dockerenv ]; then dind=; else
  dind=$(basename "$root")-dind
  docker exec "$dind" docker info >/dev/null 2>&1 || infra "no private Docker daemon $dind (bash lab/test.sh kernel creates it)"
  bash lab/images.sh load "$dind" || exit 2
fi
in_dind() { if [ -n "$dind" ]; then docker exec -i "$dind" "$@"; else "$@"; fi; }

work=/kernel-truth-$$-$(date +%s) tmp= # one per run: two may share a daemon
trap '[ -z "$tmp" ] || rm -rf "$tmp"; in_dind rm -rf "$work"' EXIT
in_dind sh -c "mkdir -p $work/sequences" || infra "cannot write to the daemon's container"
if command -v go >/dev/null 2>&1; then
  tmp=$(mktemp -d)
  out=$tmp; command -v cygpath >/dev/null 2>&1 && out=$(cygpath -m "$tmp")
  export GOOS=linux CGO_ENABLED=0
  ( cd "${KTRUTH_SRC:-.}" && go build -o "$out/bgprouter" . ) && go test -c -o "$out/ktruth.test" . || { echo "FAIL  the router does not build"; exit 1; }
  tar c -C "$tmp" bgprouter ktruth.test | in_dind tar x -C $work && in_dind chmod 755 $work/bgprouter $work/ktruth.test || infra "cannot copy the binaries"
else
  in_dind docker run --rm -v "$root:/src:ro" -v $work:/out -v bgplab-gocache:/root/.cache -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
    sh -c 'go build -buildvcs=false -o /out/bgprouter . && go test -c -o /out/ktruth.test .' || { echo "FAIL  the router does not build"; exit 1; }
fi
tar c -C lab/kernel/sequences . | in_dind tar x -C $work/sequences || infra "cannot copy the sequences"
in_dind docker image inspect bgplab-runtime >/dev/null 2>&1 ||
  awk '/^FROM /{on = ($NF == "runtime")} on' Dockerfile | in_dind docker build -q --target runtime -t bgplab-runtime - >/dev/null || infra "cannot build bgplab-runtime (bash lab/images.sh fill $dind)"

in_dind docker run --rm --privileged --network none --tmpfs /kt --tmpfs /run -v $work:/t:ro -w /tmp \
  --sysctl net.ipv4.ip_forward=0 \
  -e KTRUTH_BIN=/t/bgprouter -e KTRUTH_SEQUENCES=/t/sequences -e KTRUTH_SEED="$seed" -e KTRUTH_ITER="${iter:-1}" \
  -e KTRUTH_STEPS="$steps" -e KTRUTH_AREAS="$areas" -e KTRUTH_REDUCE="${KTRUTH_REDUCE:-60}" \
  bgplab-runtime /t/ktruth.test -test.run "$run" -test.v -test.count=1 -test.parallel "$parallel" -test.timeout 60m > "${KTRUTH_LOG:-/tmp/ktruth-$$.log}" 2>&1
rc=$?
log=${KTRUTH_LOG:-/tmp/ktruth-$$.log}
cat "$log"
grep -q INFRASTRUCTURE "$log" && rc=2
[ $rc -gt 2 ] && infra "the container ended with status $rc"
[ -n "${KTRUTH_LOG:-}" ] || rm -f "$log"
exit $rc

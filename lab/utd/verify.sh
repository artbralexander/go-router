#!/bin/bash
# Intrusion detection (docs/intrusion-detection.md) with the real Suricata and signatures
# written for this lab. They look for harmless words in web addresses. No network.
# Run from the repository root in the worktree's private Docker daemon:
#   bash lab/utd/verify.sh            the checks
#   bash lab/utd/verify.sh bench      throughput, latency and memory as well
set -eu
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
[ -n "${SKIP_BUILD:-}" ] || docker build -q $(bash lab/images.sh arg runtime) -t bgplab-gorouter . >/dev/null
docker build -q -t bgplab-utd -f lab/utd/Dockerfile vm >/dev/null
exec docker run --rm --privileged --network none --memory 1500m --sysctl net.ipv6.conf.all.disable_ipv6=0 -e "BENCH=${1:-}" \
  -v "$PWD/lab:/lab:ro" bgplab-utd bash /lab/utd/inside.sh

#!/bin/bash
# Firewall acceleration lab in a container (Docker Desktop's kernel: XDP, but no
# nf_flow_table, so the flowtable backend is checked as "refused by the kernel").
# Builds the probe tool, then runs accel.sh in a privileged container from the
# bgplab-gorouter image. For the flowtable itself use vm.sh. From the repo root:
#   docker compose build && bash lab/fwaccel/verify.sh
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
command -v cygpath >/dev/null && { here=$(cygpath -m "$here"); root=$(cygpath -m "$root"); }
docker run --rm -v "$root:/src" -w /src -e CGO_ENABLED=0 golang:1.24-alpine \
  go build -trimpath -o lab/fwaccel/probe.bin ./lab/fwaccel/probe || exit 2
docker run --rm --privileged -v "$here:/lab:ro" -e PROBE=/lab/probe.bin -e FLOWTABLE="${FLOWTABLE:-auto}" \
  --entrypoint sh bgplab-gorouter /lab/accel.sh 2>&1 | tee /tmp/fwaccel.out
grep -q 'FWACCEL TEST DONE passed=[0-9]* failed=0' /tmp/fwaccel.out

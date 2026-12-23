#!/bin/bash
# History graphs (docs/monitoring.md, "History"): what is recorded against what really
# went through the kernel, real failures, restarts and a damaged file. No network.
# Run from the repository root in the worktree's private Docker daemon:
#   bash lab/history/verify.sh
set -eu
export MSYS_NO_PATHCONV=1
[ -n "${SKIP_BUILD:-}" ] || docker build -q -t bgplab-gorouter . >/dev/null
docker build -q -t bgplab-history lab/history >/dev/null
exec docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" bgplab-history bash /lab/history/inside.sh

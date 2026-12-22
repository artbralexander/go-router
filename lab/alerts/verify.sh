#!/bin/bash
# Alerts by webhook and e-mail (docs/monitoring.md, "Alerts") with real failures, FRR as
# the neighbor and Postfix as the mail server. No network: nothing leaves the container.
# Run from the repository root in the worktree's private Docker daemon:
#   bash lab/alerts/verify.sh
set -eu
export MSYS_NO_PATHCONV=1
[ -n "${SKIP_BUILD:-}" ] || docker build -q -t bgplab-gorouter . >/dev/null
docker build -q -t bgplab-alerts lab/alerts >/dev/null
exec docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" bgplab-alerts bash /lab/alerts/inside.sh

#!/bin/bash
# RESTCONF and model-driven telemetry against independent clients: curl and Python for the
# protocol, libyang and pyang for the models, Telegraf as the gRPC collector.
# Run from the repository root in the worktree's private Docker daemon:
#   bash lab/restconf/verify.sh
set -eu
export MSYS_NO_PATHCONV=1
docker build -q $(bash lab/images.sh arg runtime) -t bgplab-gorouter . >/dev/null
docker build -q -f lab/restconf/Dockerfile -t bgplab-restconf lab/restconf >/dev/null
exec docker run --rm --privileged --network none -v "$PWD/lab:/lab:ro" \
	--entrypoint sh bgplab-restconf /lab/restconf/inside.sh

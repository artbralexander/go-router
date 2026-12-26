#!/bin/bash
# Subscriber sessions (ip subscriber) in one disposable router container with FreeRADIUS and
# hosts in network namespaces (lab/subscriber/inside.sh). Needs the lab image (docker
# compose build gorouter). Run it in your private Docker daemon (AGENTS.md).
#   bash lab/subscriber/verify.sh [scale]    scale: 5000 sessions, measured
set -u
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.." || exit 2
docker build -q -f lab/subscriber/Dockerfile -t bgplab-subscriber lab/subscriber >/dev/null || exit 2
exec docker run -i --rm --network none --privileged --tmpfs /run --tmpfs /tmp:exec --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$PWD/lab/subscriber":/lab:ro \
	--entrypoint sh bgplab-subscriber /lab/inside.sh "$@"

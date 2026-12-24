#!/bin/bash
# Port access control lab in one disposable router container: wpa_supplicant and hosts
# known by their MAC address on controlled ports, FreeRADIUS as the server
# (lab/dot1x/inside.sh). Needs the lab image (docker compose build gorouter).
# Run it in your private Docker daemon (AGENTS.md). lab/dot1x/vm.sh runs the same in the
# VM image, where port security is there too.
set -u
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.." || exit 2
docker build -q -f lab/dot1x/Dockerfile -t bgplab-dot1x lab/dot1x >/dev/null || exit 2
# /run is in memory on a real system; /tmp has the logs, whose writer must not wait for a
# busy disk either
exec docker run -i --rm --network none --privileged --tmpfs /run --tmpfs /tmp:exec --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$PWD/lab/dot1x":/lab:ro \
	--entrypoint sh bgplab-dot1x /lab/inside.sh

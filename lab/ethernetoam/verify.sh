#!/bin/bash
# Ethernet OAM lab: connectivity fault management between three routers and with
# dot1ag-utils (cfm.sh), Y.1731 performance measurement (y1731.sh),
# link OAM (oam.sh), ring protection (erps.sh). Each script runs in one disposable container.
#   verify.sh [SCRIPT...]     default: all of them
# Needs the lab image (docker compose build gorouter). Run it in your private Docker
# daemon (AGENTS.md).
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.." || exit 2
docker build -q -t bgplab-ethernetoam lab/ethernetoam >/dev/null || exit 2
rc=0
for s in ${*:-cfm y1731 oam erps}; do
	docker run -i --rm --network none --privileged --sysctl net.ipv6.conf.all.disable_ipv6=0 \
		--sysctl net.ipv4.ip_forward=1 -v "$PWD/lab/ethernetoam":/lab:ro --entrypoint sh bgplab-ethernetoam "/lab/$s.sh" || rc=1
done
exit $rc

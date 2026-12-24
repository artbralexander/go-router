#!/bin/bash
# Switching lab in one disposable container: port mirroring and ERSPAN, storm control,
# private VLANs over a trunk between two routers, CDP, UDLD, voice VLAN
# (lab/switching/inside.sh). lldpd is the other CDP and LLDP-MED implementation; tshark
# decodes ERSPAN, CDP and UDLD. Needs the lab image (docker compose build gorouter).
# Run it in your private Docker daemon (AGENTS.md). lab/switching/vm.sh runs the same on
# the kernel of the VM image.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.." || exit 2
docker build -q -t bgplab-switching lab/switching >/dev/null || exit 2
exec docker run -i --rm --network none --privileged --sysctl net.ipv6.conf.all.disable_ipv6=0 \
	--sysctl net.ipv4.ip_forward=1 -v "$PWD/lab/switching":/lab:ro --entrypoint sh bgplab-switching /lab/inside.sh

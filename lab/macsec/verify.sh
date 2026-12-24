#!/bin/bash
# MACsec lab in one disposable container (lab/macsec/inside.sh): two routers and
# wpa_supplicant, the other implementation of MACsec Key Agreement, on real MACsec devices.
# Needs the lab image (docker compose build gorouter). Exit status 77: this kernel has no
# MACsec (WSL2); lab/macsec/vm.sh runs the same on the kernel of the VM image.
# Run it in your private Docker daemon (AGENTS.md).
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.." || exit 2
docker build -q -t bgplab-macsec lab/macsec >/dev/null || exit 2
exec docker run -i --rm --network none --privileged --tmpfs /run --tmpfs /tmp:exec --sysctl net.ipv6.conf.all.disable_ipv6=0 \
	--sysctl net.ipv4.ip_forward=1 -v "$PWD/lab/macsec":/lab:ro --entrypoint sh bgplab-macsec /lab/inside.sh

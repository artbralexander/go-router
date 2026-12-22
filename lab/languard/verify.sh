#!/bin/bash
# LAN guard lab in one disposable router container: rogue DHCP servers, ARP and address
# spoofing, rogue RAs and a DHCP flood against DHCP snooping, ARP inspection, source guard
# and the IPv6 guards (lab/languard/inside.sh). Needs the lab image (docker compose build
# gorouter) and golang:1.24-alpine to build the attacker.
# Run it in your private Docker daemon (AGENTS.md). lab/languard/vm.sh runs the same in
# the VM image.
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.." || exit 2
image=${IMAGE:-bgplab-gorouter}
tool=lab/languard/attack.bin
docker run --rm -v "$PWD":/w -w /w -e CGO_ENABLED=0 golang:1.24-alpine go build -buildvcs=false -o $tool ./lab/languard/attack || exit 2
docker run -i --rm --network none --privileged --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$PWD/lab/languard":/lab:ro \
	-e ATTACK=/lab/attack.bin --entrypoint sh "$image" /lab/inside.sh
rc=$?
rm -f $tool
exit $rc

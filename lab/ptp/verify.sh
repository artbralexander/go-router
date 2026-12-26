#!/bin/bash
# PTP with real packets against linuxptp's ptp4l (lab/ptp/inside.sh). Run from the repository
# root in the worktree's private Docker daemon:
#   bash lab/ptp/verify.sh
# All containers of a machine share its system clock, so nothing here may set it: this lab
# checks messages, states and measurements. lab/ptp/vm.sh sets clocks, in virtual machines.
set -eu
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
[ -n "${SKIP_BUILD:-}" ] || docker build -q $(bash lab/images.sh arg runtime) -t bgplab-gorouter . >/dev/null
docker build -q -t bgplab-ptp lab/ptp >/dev/null
# the lab runs without CAP_SYS_TIME: whatever goes wrong, the machine's clock is safe
exec docker run --rm --privileged --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$PWD/lab:/lab:ro" \
	--entrypoint setpriv bgplab-ptp --bounding-set=-sys_time --inh-caps=-sys_time sh /lab/ptp/inside.sh

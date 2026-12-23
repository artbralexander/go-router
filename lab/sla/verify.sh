#!/bin/bash
# IP SLA between two bgprouters in one disposable container: every operation over IPv4 and
# IPv6, in a VRF, with counted packet loss in each direction, signed control messages, the
# responder behind a firewall that drops, reactions with their trap, applet and trigger
# (lab/sla/inside.sh). It installs net-snmp (apk) to receive the trap and skips that check
# without a network. Run from the repository root in the worktree's private Docker daemon:
#   bash lab/sla/verify.sh
set -eu
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")/../.."
[ -n "${SKIP_BUILD:-}" ] || docker build -q $(bash lab/images.sh arg runtime) -t bgplab-gorouter . >/dev/null
exec docker run --rm --privileged --sysctl net.ipv6.conf.all.disable_ipv6=0 -v "$PWD/lab:/lab:ro" \
	--entrypoint sh "${IMAGE:-bgplab-gorouter}" /lab/sla/inside.sh

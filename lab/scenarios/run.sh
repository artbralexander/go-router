#!/bin/bash
# QA scenarios: whole-router behaviour checked with real packets. See
# docs/operations.md ("QA scenarios"). Run from the repo root, in your private
# Docker daemon (AGENTS.md), after the lab image is built:
#
#   docker compose build gorouter
#   bash lab/scenarios/run.sh [home|home-zones|vrf|branch|recovery|lifecycle|restart|mwan-pbr|pd-chain|fw-replace|dnssec-fwd|vrf-leak-bgp|vrf-tables|vlan-vxlan|live-upgrade|mgmt-aaa|equiv-home|equiv-vrf|equiv-branch|all]
#
# Each scenario prints PASS, FAIL or SKIP per check (SKIP names a feature the router
# does not have yet) and a summary; the exit status is non-zero on any FAIL.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
image=${QA_IMAGE:-bgplab-qa}
docker build -q $(bash "$dir/../images.sh" arg tools) -t "$image" "$dir" >/dev/null || { echo "cannot build $image (is bgplab-gorouter built?)"; exit 2; }

# one privileged container per scenario, without Docker networking: the endpoints
# are network namespaces inside it
# inside NAME SCRIPT [ARGS...]; docker run options in $opts
inside() {
  local name=$1 script=$2; shift 2
  docker rm -f "$name" >/dev/null 2>&1
  docker run --rm --name "$name" --privileged --network none -v "$dir:/sc:ro" $opts "$image" bash "/sc/$script" "$@"
  local rc=$?
  docker image prune -f >/dev/null 2>&1
  return $rc
}
opts=

rc=0
for s in "${@:-all}"; do
  case $s in
    home|a) inside qa-home home.sh || rc=1 ;;
    home-zones|a2) opts="-e QA_HOME_CONF=home-zones.conf" inside qa-home2 home.sh || rc=1 ;;
    vrf|b) inside qa-vrf vrf.sh || rc=1 ;;
    equiv-home) inside qa-eq1 equiv.sh home-zones.conf || rc=1 ;;
    equiv-vrf) inside qa-eq2 equiv.sh vrf.conf || rc=1 ;;
    branch|c) inside qa-branch branch.sh || rc=1 ;;
    equiv-branch) inside qa-eq3 equiv.sh branch.conf || rc=1 ;;
    recovery|d) QA_IMAGE=$image bash "$dir/recovery.sh" || rc=1 ;;
    lifecycle|e) inside qa-life lifecycle.sh || rc=1 ;;
    restart) inside qa-restart restart.sh || rc=1 ;;
    mwan-pbr) inside qa-mwanpbr mwan-pbr.sh || rc=1 ;;
    pd-chain) inside qa-pdchain pd-chain.sh || rc=1 ;;
    fw-replace) inside qa-fwrepl fw-replace.sh || rc=1 ;;
    vrf-tables) inside qa-vrftab vrf-tables.sh || rc=1 ;;
    vlan-vxlan) inside qa-vlanvx vlan-vxlan.sh || rc=1 ;;
    live-upgrade) opts="-e MODES -e STRICT" inside qa-liveup live-upgrade.sh || rc=1 ;;
    mgmt-aaa) docker build -q -t bgplab-qa-aaa -f "$dir/aaa.Dockerfile" "$dir" >/dev/null && image=bgplab-qa-aaa inside qa-mgmtaaa mgmt-aaa.sh || rc=1 ;;
    dnssec-fwd) docker build -q -t bgplab-dnssec "$dir/../dnssec" >/dev/null && image=bgplab-dnssec inside qa-dnsfwd dnssec-fwd.sh || rc=1 ;;
    vrf-leak-bgp) docker build -q -t bgplab-gr "$dir/../gr" >/dev/null && image=bgplab-gr inside qa-leak vrf-leak-bgp.sh || rc=1 ;;
    all) "$0" home home-zones vrf branch recovery lifecycle restart mwan-pbr pd-chain fw-replace dnssec-fwd vrf-leak-bgp vrf-tables vlan-vxlan live-upgrade mgmt-aaa equiv-home equiv-vrf equiv-branch || rc=1 ;;
    *) echo "unknown scenario $s"; exit 2 ;;
  esac
done
exit $rc

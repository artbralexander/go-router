#!/bin/bash
# QA scenarios: whole-router behaviour checked with real packets. See
# docs/operations.md ("QA scenarios"). Run from the repo root, in your private
# Docker daemon (AGENTS.md), after the lab image is built:
#
#   docker compose build gorouter
#   bash lab/scenarios/run.sh [home|recovery|lifecycle|all]
#
# Each scenario prints PASS, FAIL or SKIP per check (SKIP names a feature the router
# does not have yet) and a summary; the exit status is non-zero on any FAIL.
export MSYS_NO_PATHCONV=1
dir=$(cd "$(dirname "$0")" && pwd)
image=${QA_IMAGE:-bgplab-qa}
docker build -q -t "$image" "$dir" >/dev/null || { echo "cannot build $image (is bgplab-gorouter built?)"; exit 2; }

# one privileged container per scenario, without Docker networking: the endpoints
# are network namespaces inside it
inside() {
  local name=$1 script=$2; shift 2
  docker rm -f "$name" >/dev/null 2>&1
  docker run --rm --name "$name" --privileged --network none -v "$dir:/sc:ro" "$@" "$image" bash "/sc/$script"
}

rc=0
for s in "${@:-all}"; do
  case $s in
    home|a) inside qa-home home.sh || rc=1 ;;
    recovery|d) QA_IMAGE=$image bash "$dir/recovery.sh" || rc=1 ;;
    lifecycle|e) inside qa-life lifecycle.sh || rc=1 ;;
    all) "$0" home recovery lifecycle || rc=1 ;;
    *) echo "unknown scenario $s"; exit 2 ;;
  esac
done
exit $rc

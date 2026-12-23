#!/bin/bash
# The Ansible collection (ansible/) with a real ansible-core against bgprouter, over SSH
# and over HTTPS: check mode, diffs, idempotence, confirmed changes, users, locks.
# Run from the repository root in the worktree's private Docker daemon:
#   bash lab/automation/verify.sh
set -eu
export MSYS_NO_PATHCONV=1
docker build -q $(bash lab/images.sh arg runtime) -t bgplab-gorouter . >/dev/null
docker build -q -f lab/automation/Dockerfile -t bgplab-automation lab/automation >/dev/null
exec docker run --rm --privileged -v "$PWD/lab:/lab:ro" \
	-v "$PWD/ansible:/collections/ansible_collections/bgprouter/router:ro" \
	--entrypoint sh bgplab-automation /lab/automation/inside.sh

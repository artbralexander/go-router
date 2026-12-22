#!/bin/bash
# AAA lab: RADIUS (FreeRADIUS) and TACACS+ for the web UI and SSH CLI sessions, the
# management VRF for sshd, fallback to local users, lockout, show users / clear line.
# Run from the repository root in the worktree's private Docker daemon:
#   bash lab/aaa/verify.sh
set -eu
export MSYS_NO_PATHCONV=1
docker build -q $(bash lab/images.sh arg runtime) -t bgplab-gorouter . >/dev/null
docker build -q -f lab/aaa/Dockerfile -t bgplab-aaa . >/dev/null
exec docker run --rm --privileged -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-aaa /lab/aaa/inside.sh

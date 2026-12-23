#!/bin/bash
# AAA lab: RADIUS (FreeRADIUS) and TACACS+ for the web UI and SSH CLI sessions, the
# management VRF for sshd, fallback to local users, lockout, show users / clear line.
# Run from the repository root in the worktree's private Docker daemon:
#   bash lab/aaa/verify.sh
set -eu
export MSYS_NO_PATHCONV=1
# the build runs the unit tests: say which one failed
log=$(mktemp)
docker build --progress=plain $(bash lab/images.sh arg runtime) -t bgplab-gorouter . >"$log" 2>&1 || { grep -E -A15 -- '--- FAIL|^#[0-9]+ [0-9.]+ (panic|FAIL)|ERROR' "$log" | tail -80; exit 1; }
docker build -q -f lab/aaa/Dockerfile -t bgplab-aaa . >/dev/null
exec docker run --rm --privileged -v "$PWD/lab:/lab:ro" --entrypoint sh bgplab-aaa /lab/aaa/inside.sh

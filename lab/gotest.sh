#!/usr/bin/env bash
# "go test ARGS" for this worktree: bash lab/gotest.sh -count=1 -run 'VRF|VPN' .
# On Windows it runs in a Linux container. Each run of "go test" on Windows itself is a new
# program that listens on the network, and Windows asks the user for permission every time.
# Elsewhere it is plain go test.
set -eu
cd "$(dirname "$0")/.."
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) ;; *) exec go test "$@" ;; esac
export MSYS_NO_PATHCONV=1
env=(); while IFS= read -r v; do env+=(-e "$v"); done < <(compgen -e | grep -E '^(LAB_|BGP|MPLS_|KEYS_)' || true)
# the cache makes the second run fast; docker volume rm bgprouter-gocache frees it
exec docker run --rm "${env[@]}" -v "$(pwd -W):/src" -v bgprouter-gocache:/root/.cache/go-build -w /src golang:1.24 go test "$@"

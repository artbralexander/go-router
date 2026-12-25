#!/bin/bash
# Multicast routing against FRR 10.2.1 (pimd, pim6d), with real streams. Every router, host and link is a
# network namespace in one container; inside.sh has the scenarios.
#
# Run from the repo root in Git Bash, in your private Docker daemon, after the lab image is
# built (docker compose build gorouter):  bash lab/multicast/verify.sh [SCENARIO...]
#   scenarios: rp bsr hash autorp anycast msdp assert vrf groups proxy rp6 bsr6 embedded6 vrf6 bidir bidir6 (default: all)
# KEEP=1 leaves the container for debugging. BGPROUTER_BIN: test this Linux binary instead of
# the one in the lab image.
set -u
export MSYS_NO_PATHCONV=1
cd "$(dirname "$0")" || exit 1
c=${LAB_PREFIX:-bgprouter-multicast-lab}
frr=${FRR_IMAGE:-quay.io/frrouting/frr:10.2.1}
docker rm -f "$c" >/dev/null 2>&1
[ -n "${KEEP:-}" ] || trap 'docker rm -f "$c" >/dev/null 2>&1' EXIT
docker run -d --name "$c" --privileged --network none --entrypoint sleep "$frr" infinity >/dev/null || exit 2
if [ -n "${BGPROUTER_BIN:-}" ]; then
	docker cp "$BGPROUTER_BIN" "$c:/usr/local/bin/bgprouter" >/dev/null || exit 2
else
	docker run --rm --entrypoint cat bgplab-gorouter /usr/local/bin/bgprouter | docker exec -i "$c" sh -c 'cat > /usr/local/bin/bgprouter' || exit 2
fi
for f in inside.sh v6.sh bidir.sh mc.py; do docker exec -i "$c" sh -c "cat > /$f" < "$f"; done
# bidirectional PIM is tested against pimbd; without internet that scenario is skipped
if [[ " ${*:-bidir6} " = *" bidir6 "* ]]; then
	if docker build -q --build-arg FRR="$frr" -t bgplab-pimbd - <pimbd/Dockerfile >/dev/null 2>/tmp/pimbd-build.$$; then
		docker run --rm --entrypoint tar bgplab-pimbd c -C /out . | docker exec -i "$c" tar x -C /
	else
		echo "pimbd was not built: $(tail -2 /tmp/pimbd-build.$$)"
	fi
	rm -f /tmp/pimbd-build.$$
fi
docker exec "$c" chmod +x /usr/local/bin/bgprouter
docker exec -e ASSERT="${ASSERT:-}" "$c" bash /inside.sh "$@"

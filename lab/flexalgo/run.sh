#!/bin/bash
# Flexible algorithms with traffic, in the VM image, whose kernel forwards MPLS. It uses the
# VM of lab/interas/run.sh and takes its options (--keep, --src DIR, --shell).
# Run it in your private Docker daemon, from a copy of this repository:
#   bash lab/flexalgo/run.sh
here=$(cd "$(dirname "$0")" && pwd)
SCRIPTS="$here/vm" WORK=${WORK:-$here/../../vm/stage/interas} exec bash "$here/../interas/run.sh" "$@" flexalgo

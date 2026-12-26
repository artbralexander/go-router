#!/bin/bash
# TI-LFA and microloop avoidance with traffic, against FRR, in the VM image, whose kernel
# forwards MPLS. It uses the VM of lab/interas/run.sh and takes its options (--keep,
# --src DIR, --shell); "isis" or "ospf" runs that part only, "repeat=N" has the failures with
# microloop avoidance N times. Run it in your private Docker
# daemon, from a copy of this repository:
#   bash lab/tilfa/run.sh
here=$(cd "$(dirname "$0")" && pwd)
SCRIPTS="$here/vm" WORK=${WORK:-$here/../../vm/stage/interas} exec bash "$here/../interas/run.sh" "$@" tilfa

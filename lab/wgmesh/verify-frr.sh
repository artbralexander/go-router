#!/bin/bash
# The WireGuard mesh lab with every discovery session relayed by an FRR route server.
# Run from the repository root with Git Bash.
FRR=1 exec bash "$(dirname "$0")/verify.sh"

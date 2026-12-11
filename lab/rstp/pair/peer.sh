#!/bin/sh
# Runs on VM b after the check: its own view.
exec > /dev/ttyS0 2>&1
echo "--- b"; bgprouter cli -c "show spanning-tree"
blk=0
for p in eth1 eth2; do [ "$(cat /sys/class/net/$p/brport/state)" = 4 ] && blk=$((blk+1)); done
if [ "$blk" = 1 ]; then echo "PASS b blocks exactly one trunk port"; else echo "FAIL b blocks $blk trunk ports"; fi
if grep -i 'WARN' /tmp/r.log; then echo "FAIL warnings in b's log"; else echo "PASS no warnings in b's log"; fi
echo "=== PEER CHECK DONE"

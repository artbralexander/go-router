# Sourced in the VM: stop the stock service, and use the binary on the data disk if there is one.
rc-service bgprouter stop >/dev/null 2>&1; pkill bgprouter; sleep 1
if [ -f /mnt/bgprouter ]; then
  p=$(command -v bgprouter); cp /mnt/bgprouter "$p.new" && chmod 755 "$p.new" && mv "$p.new" "$p"
fi

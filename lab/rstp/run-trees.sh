#!/bin/bash
# MSTP and Rapid PVST+ on the kernel of the VM image: two VMs joined by two links (a loop)
# and a third for control. VM a drives both (trees/pair.sh): load sharing by VLAN, failover,
# regions, native VLAN mismatch, guards, live changes of mode. Then VM a alone faces mstpd,
# another implementation of MSTP, on a second bridge (trees/mstpd.sh).
# Run it in your private Docker daemon (AGENTS.md): bash lab/rstp/run-trees.sh [image]
set -eu
. "$(dirname "$0")/lib.sh"
img=${1:-$root/vm/out/bgprouter.raw}
work=$root/vm/stage/rstptrees.$$; mkdir -p "$work/files"
trap 'rm -rf "$work"' EXIT
cp "$here"/trees/*.sh "$work/files/"
# mstpd is packaged in Debian testing, not in Alpine: the programs with their libraries
docker run --rm -v "$work/files:/o" debian:testing-slim sh -c '
  apt-get -qq update >/dev/null 2>&1 && apt-get -qq install -y --no-install-recommends mstpd >/dev/null 2>&1 || exit 1
  mkdir -p /o/peer && cd / || exit 1
  for p in $(command -v mstpd) $(command -v mstpctl); do
    for f in $p $(ldd $p | grep -o "/[^ ]*"); do mkdir -p /o/peer/$(dirname $f); cp -L $f /o/peer/$f; done
    ln -sf $p /o/peer/$(basename $p)
  done
  dpkg-query -W -f "\${Version}" mstpd > /o/peer/version' || { echo "INFRASTRUCTURE: cannot get mstpd from Debian testing" >&2; exit 2; }
cat > "$work/trees.exp" <<'X'
set timeout 1500
proc boot {q} {
  global spawn_id
  eval spawn $q
  set id $spawn_id
  expect "login:" { send "linux\r" }
  expect "assword:" { send "bgprouter\r" }
  expect "# "
  send "mkdir -p /mnt && mount /dev/sdb /mnt\r"
  expect "# "
  return $id
}
set common "qemu-system-x86_64 $env(ACCEL) -m 768 -nographic -drive file=/vm/bgprouter.raw,format=raw,snapshot=on -drive file=/work/data.img,format=raw,if=ide,index=1,snapshot=on -nic none -serial mon:stdio"
proc nics {side how} {
  set out ""
  foreach n {1 2 3} { append out " -netdev socket,id=l$n,$how=127.0.0.1:510$n -device e1000,netdev=l$n,mac=52:54:00:$side:00:0$n" }
  return $out
}
set A [boot "$common [nics aa listen]"]
set B [boot "$common [nics bb connect]"]
send -i $B "sh /mnt/setup.sh b\r"
expect -i $B "SETUP DONE b"
send -i $A "sh /mnt/setup.sh a && sh /mnt/pair.sh && sh /mnt/mstpd.sh\r"
expect -i $A {
  -re {TREES DONE passed=[0-9]+ failed=[0-9]+} {}
  timeout { puts "\nTIMEOUT"; exit 2 }
}
# the disks are snapshots: nothing to shut down. Expect's own exit has hung here.
exec kill -9 [exp_pid -i $A] [exp_pid -i $B]
exec kill -9 [pid]
X
data_disk "$work"
qemu_expect "$work" "$img" trees.exp "$work/out.txt"
tr -d '\r' < "$work/out.txt" | sed -n '/=== TREES START/,/TREES DONE/p'
grep -q 'TREES DONE passed=[0-9]* failed=0' "$work/out.txt"

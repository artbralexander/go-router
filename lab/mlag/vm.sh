#!/bin/bash
# Spanning tree with a vPC domain, on the kernel of the VM image: user-space spanning tree needs
# the bridge in the first network namespace, so every router is a VM of its own.
#
#   h10,h20 -- a === pl (peer link), ka (keepalive) === b -- h10,h20
#              | \_ x                             x _/ |
#         leg  |   \xa                         xb/     | leg
#              la ------------- d (po1) ------------- lb
#
# d is a third bgprouter: a bundle to both routers, and a cable to each beside it, so there
# are loops for the spanning tree to cut. Everything is driven from d (vm/drive.sh), over
# two control cables. Counts every flooded frame at every host.
# Run it in your private Docker daemon (AGENTS.md): bash lab/mlag/vm.sh [image]
#   MODES="rstp mst rapid-pvst"   which spanning trees
#   PART=switch REPEAT=5          only the peer link's failure with peer-switch, five times
#   PART=legs REPEAT=5            only the cables of the legs, with a trace of when it was silent and why
#   PART=daemon REPEAT=5         only the restarts of a daemon
set -eu
dir=$(cd "$(dirname "$0")" && pwd)
. "$dir/../rstp/lib.sh"
img=${1:-$root/vm/out/bgprouter.raw}
work=$root/vm/stage/vpcstp.$$; mkdir -p "$work/files"
cp "$dir"/vm/*.sh "$work/files/"
echo "MODES='${MODES:-rstp mst rapid-pvst}' PART=${PART:-all} REPEAT=${REPEAT:-1}" > "$work/files/modes"
cat > "$work/vpc.exp" <<'X'
set timeout 2700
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
# no e1000: while its driver brings a link up, the kernel's network lock is held for 2 s
proc nics {side args} {
  set out ""
  foreach {n how} $args { append out " -netdev socket,id=l$n,$how=127.0.0.1:520$n -device virtio-net-pci,netdev=l$n,mac=52:54:00:$side:00:0$n,speed=1000,duplex=full" }
  return $out
}
set A [boot "$common [nics aa 1 listen 2 listen 3 listen 5 listen 7 listen]"]
set B [boot "$common [nics bb 1 connect 2 connect 4 listen 6 listen 8 listen]"]
set D [boot "$common [nics dd 3 connect 4 connect 5 connect 6 connect 7 connect 8 connect]"]
send -i $A "sh /mnt/setup.sh a\r"
send -i $B "sh /mnt/setup.sh b\r"
expect -i $A "SETUP DONE a"
expect -i $B "SETUP DONE b"
send -i $D "sh /mnt/setup.sh d && sh /mnt/drive.sh\r"
expect {
  -i $D -re {VPC DONE passed=[0-9]+ failed=[0-9]+} {}
  timeout { puts "\nTIMEOUT"; exit 2 }
}
foreach i "$A $B $D" { send -i $i "poweroff\r" }
sleep 2
X
data_disk "$work"
qemu_expect "$work" "$img" vpc.exp "$work/out.txt"
tr -d '\r' < "$work/out.txt" | sed -n '/=== VPC START/,/VPC DONE/p'
grep -q 'VPC DONE passed=[0-9]* failed=0' "$work/out.txt"

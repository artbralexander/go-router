#!/bin/bash
# Boots vm/out/bgprouter.raw under QEMU in a container and runs test.sh inside the VM, which
# is a real kernel (a container cannot run user-space spanning tree: the kernel starts
# /sbin/bridge-stp in the host's namespace). Run from Git Bash: bash lab/rstp/run.sh
set -eu
. "$(dirname "$0")/lib.sh"
work=$root/vm/stage/rstpvm.$$; mkdir -p "$work/files"
cp "$here"/dut.cfg "$here"/sw2.cfg "$here"/test.sh "$work/files/"
img=${1:-$root/vm/out/bgprouter.raw}
cat > "$work/expect.exp" <<'X'
set timeout 900
eval spawn qemu-system-x86_64 $env(ACCEL) -m 768 -nographic -drive file=/vm/bgprouter.raw,format=raw,snapshot=on -drive file=/work/data.img,format=raw,if=ide,index=1,snapshot=on -nic user,model=e1000 -serial mon:stdio
expect "login:" { send "linux\r" }
expect "assword:" { send "bgprouter\r" }
expect "# " { send "mkdir -p /mnt && mount /dev/sdb /mnt && sh /mnt/test.sh\r" }
expect {
  "RSTP VM TEST DONE*\n" {}
  timeout { puts "\nTIMEOUT"; exit 2 }
}
send "poweroff\r"
sleep 2
X
data_disk "$work"
qemu_expect "$work" "$img" expect.exp "$work/out.txt"
tr -d '\r' < "$work/out.txt" | sed -n '/=== RSTP VM TEST START/,$p'
rm -rf "$work"

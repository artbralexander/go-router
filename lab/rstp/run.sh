#!/bin/bash
# Boots vm/out/bgprouter.raw under QEMU in a container and runs test.sh inside the VM, which
# is a real kernel (a container cannot run user-space spanning tree: the kernel starts
# /sbin/bridge-stp in the host's namespace). Run from Git Bash: bash lab/rstp/run.sh
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$root/vm/stage/rstpvm.$$; mkdir -p "$work/files"
cp "$here"/dut.cfg "$here"/sw2.cfg "$here"/test.sh "$work/files/"
img=${1:-$root/vm/out/bgprouter.raw}
cat > "$work/expect.exp" <<'X'
set timeout 900
spawn qemu-system-x86_64 -m 768 -nographic -drive file=/vm/bgprouter.raw,format=raw,snapshot=on -drive file=/work/data.img,format=raw,if=ide,index=1,snapshot=on -nic user,model=e1000 -serial mon:stdio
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
docker run --rm -v "$work:/work" alpine:3.21 sh -c 'apk add -q e2fsprogs >/dev/null && truncate -s 16M /work/data.img && mkfs.ext4 -q -F -d /work/files /work/data.img'
docker run --rm -v "$work:/work" -v "$img:/vm/bgprouter.raw:ro" alpine:3.21 sh -c "apk add -q qemu-system-x86_64 expect >/dev/null && expect /work/expect.exp" > "$work/out.txt" 2>&1 || true
tr -d '\r' < "$work/out.txt" | sed -n '/=== RSTP VM TEST START/,$p'
rm -rf "$work"

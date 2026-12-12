#!/bin/bash
# Boots vm/out/bgprouter.raw under QEMU in a container and runs vm-test.sh inside it.
# Run from Git Bash after bash vm/build.sh: bash lab/wgmesh/vm-boot.sh
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$root/vm/stage/wgvm.$$; mkdir -p "$work/files"
cp "$here"/vm-test.sh "$work/files/test.sh"
img=${1:-$root/vm/out/bgprouter.raw}
cat > "$work/expect.exp" <<'X'
set timeout 600
spawn qemu-system-x86_64 -m 768 -nographic -drive file=/vm/bgprouter.raw,format=raw,snapshot=on -drive file=/work/data.img,format=raw,if=ide,index=1,snapshot=on -nic user,model=e1000 -serial mon:stdio
expect "login:" { send "linux\r" }
expect "assword:" { send "bgprouter\r" }
expect "# " { send "mkdir -p /mnt && mount /dev/sdb /mnt && sh /mnt/test.sh\r" }
expect {
  "WG VM TEST DONE*\n" {}
  timeout { puts "\nTIMEOUT"; exit 2 }
}
send "poweroff\r"
sleep 2
X
docker run --rm -v "$work:/work" alpine:3.21 sh -c 'apk add -q e2fsprogs >/dev/null && truncate -s 16M /work/data.img && mkfs.ext4 -q -F -d /work/files /work/data.img'
docker run --rm -v "$work:/work" -v "$img:/vm/bgprouter.raw:ro" alpine:3.21 sh -c "apk add -q qemu-system-x86_64 expect >/dev/null && expect /work/expect.exp" > "$work/out.txt" 2>&1 || true
tr -d '\r' < "$work/out.txt" | sed -n '/=== WG VM TEST START/,$p' | tee "$work/result.txt"
rm_work() { rm -rf "$work"; }
grep -q 'RESULT PASS' "$work/result.txt" && { rm_work; exit 0; }
echo "boot output kept in $work/out.txt"; exit 1

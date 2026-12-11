#!/bin/bash
# Two VMs, each running bgprouter RSTP in its own kernel, joined by two QEMU socket links
# (a loop). Checks RSTP against RSTP on real kernels, including a silent link failure.
# Run from Git Bash: bash lab/rstp/run-pair.sh
set -eu
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
work=$root/vm/stage/rstppair.$$; mkdir -p "$work/files"
cp "$here"/pair/* "$work/files/"
img=${1:-$root/vm/out/bgprouter.raw}
cat > "$work/pair.exp" <<'X'
set timeout 600
log_user 1
proc boot {name q} {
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
set common "-m 640 -nographic -drive file=/vm/bgprouter.raw,format=raw,snapshot=on -drive file=/work/data.img,format=raw,if=ide,index=1,snapshot=on -nic user,model=e1000 -serial mon:stdio"
set A [boot a "qemu-system-x86_64 $common -netdev socket,id=l1,listen=127.0.0.1:5101 -device e1000,netdev=l1,mac=52:54:00:aa:00:01 -netdev socket,id=l2,listen=127.0.0.1:5102 -device e1000,netdev=l2,mac=52:54:00:aa:00:02"]
set B [boot b "qemu-system-x86_64 $common -netdev socket,id=l1,connect=127.0.0.1:5101 -device e1000,netdev=l1,mac=52:54:00:bb:00:01 -netdev socket,id=l2,connect=127.0.0.1:5102 -device e1000,netdev=l2,mac=52:54:00:bb:00:02"]
send -i $A "sh /mnt/setup.sh a\r"
send -i $B "sh /mnt/setup.sh b\r"
expect -i $A "SETUP DONE a"
expect -i $B "SETUP DONE b"
sleep 3
send -i $A "sh /mnt/check.sh\r"
expect -i $A "PAIR CHECK DONE*\n"
send -i $B "sh /mnt/peer.sh\r"
expect -i $B "PEER CHECK DONE*\n"
send -i $A "poweroff\r"
send -i $B "poweroff\r"
sleep 2
X
docker run --rm -v "$work:/work" alpine:3.21 sh -c 'apk add -q e2fsprogs >/dev/null && truncate -s 16M /work/data.img && mkfs.ext4 -q -F -d /work/files /work/data.img'
docker run --rm -v "$work:/work" -v "$img:/vm/bgprouter.raw:ro" alpine:3.21 sh -c "apk add -q qemu-system-x86_64 expect >/dev/null && expect /work/pair.exp" > "$work/out.txt" 2>&1 || true
tr -d '\r' < "$work/out.txt" | grep -E '^(PASS|FAIL|first ping|failover|---|===|sw0|  |Interface|[a-z0-9]+ +(Desg|Root|Altn|Dis)|time=)' || true
rm -rf "$work"

# Sourced by run.sh, run-pair.sh and run-trees.sh: the VM's options and data disk.
#   BGPROUTER=FILE   test this Linux binary instead of the one in the image
#   KEEP=DIR         write the whole console output there
export MSYS_NO_PATHCONV=1
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
command -v cygpath >/dev/null && { here=$(cygpath -m "$here"); root=$(cygpath -m "$root"); }
kvm=; accel=
[ -e /dev/kvm ] && { kvm="--device /dev/kvm"; accel="-enable-kvm"; }

# data_disk DIR: DIR/data.img with the files in DIR/files, and the binary under test
data_disk() {
  [ -z "${BGPROUTER:-}" ] || cp "$BGPROUTER" "$1/files/bgprouter"
  cp "$here/new-binary.sh" "$1/files/"
  docker run --rm -v "$1:/work" alpine:3.21 sh -c 'apk add -q e2fsprogs >/dev/null && truncate -s 128M /work/data.img && mkfs.ext4 -q -F -d /work/files /work/data.img'
}
# qemu_expect DIR IMAGE SCRIPT OUTPUT: runs the expect script, DIR as /work (not as process 1,
# which cannot kill itself)
qemu_expect() {
  docker run --rm $kvm -e ACCEL="$accel" -v "$1:/work" -v "$2:/vm/bgprouter.raw:ro" alpine:3.21 \
    sh -c "apk add -q qemu-system-x86_64 expect >/dev/null && expect /work/$3; true" > "$4" 2>&1 || true
  [ -z "${KEEP:-}" ] || { mkdir -p "$KEEP"; tr -d '\r' < "$4" > "$KEEP/$(basename "$1").txt"; }
}

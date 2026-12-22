#!/usr/bin/env bash
# lab/slot.sh CMD...: runs a heavy job (a lab, an image build, the whole Go suite) when one
# of the machine's shared slots is free. Worktrees keep their containers apart, but not the
# CPU: too many labs at once make timing checks fail that have nothing wrong with them.
#
# LAB_SLOTS      how many jobs run at a time (default: a quarter of the CPUs, at least 1; 0: no queue)
# LAB_WEIGHT     how many slots this job takes (default 1), for a lab that others must not starve
# LAB_SLOT_DIR   where the slots are (default ~/.cache/bgplab/slots); the same for everybody
#
# A job started by a job that holds a slot runs in the same slot. The exit status is CMD's.
set -u
[ $# -gt 0 ] || { sed -n '2,11p' "${BASH_SOURCE[0]}"; exit 3; }
n=${LAB_SLOTS:-$(( ($(nproc 2>/dev/null || echo 4) + 3) / 4 ))}
if [ "$n" = 0 ] || [ -n "${LAB_SLOT_HELD:-}" ]; then LAB_SLOT_HELD=1 exec "$@"; fi
dir=${LAB_SLOT_DIR:-${BGPLAB_CACHE:-$HOME/.cache/bgplab}/slots}
mkdir -p "$dir/queue" || { echo "INFRASTRUCTURE: cannot write $dir" >&2; exit 2; }
w=${LAB_WEIGHT:-1}; [ "$w" -le "$n" ] || w=$n
slot= told= mine=()
# first come, first served: a ticket each, touched while its owner waits
ticket=$dir/queue/$(date +%s%N)-$$
trap 'rm -rf "$ticket" "${mine[@]}"' EXIT
trap 'exit 130' INT TERM
while [ -z "$slot" ]; do
  : > "$ticket"
  [ ${#mine[@]} -eq 0 ] || touch "${mine[@]}"
  find "$dir/queue" -type f -mmin +2 -exec rm -f {} + 2>/dev/null
  first=$(ls "$dir/queue" | sort -n | head -1)
  if [ "$first" != "${ticket##*/}" ] && [ -e "$dir/queue/$first" ]; then
    [ -n "$told" ] || { echo "waiting for one of $n lab slots, behind $(($(ls "$dir/queue" | wc -l) - 1)) others" >&2; told=1; }
    sleep 2; continue
  fi
  for i in $(seq "$n"); do
    s=$dir/$i
    # the owner touches its slot every 20 s: one untouched for 3 minutes was killed
    if [ -d "$s" ] && [ -n "$(find "$s" -maxdepth 0 -mmin +3)" ]; then
      mv "$s" "$dir/dead.$i.$$" 2>/dev/null && rm -rf "$dir/dead.$i.$$"
    fi
    if mkdir "$s" 2>/dev/null; then
      mine+=("$s"); echo "$$ $PWD $*" > "$s/owner"
      [ ${#mine[@]} -ge "$w" ] && { slot=$s; break; }
    fi
  done
  [ -n "$slot" ] && break
  [ -n "$told" ] || { echo "waiting for one of $n lab slots:" >&2; cat "$dir"/*/owner >&2 2>/dev/null; told=1; }
  sleep 5
done
rm -f "$ticket"
( while kill -0 $$ 2>/dev/null && [ -d "$slot" ]; do touch "${mine[@]}"; sleep 20; done ) >/dev/null 2>&1 &
beat=$!
trap 'kill $beat 2>/dev/null; rm -rf "${mine[@]}"' EXIT
trap 'exit 130' INT TERM
LAB_SLOT_HELD=1 "$@"

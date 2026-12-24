#!/bin/bash
# The L2TPv3 control messages of bgprouter read by Wireshark's dissector, an independent
# implementation, which also computes the message digests (MD5 and SHA-1). The
# sessions with another implementation are in lab/l2tp-freertr.sh.
# Run it in your private Docker daemon: bash lab/l2tp-decode.sh
set -eu
export MSYS_NO_PATHCONV=1
root=$(cd "$(dirname "$0")/.." && pwd)
out=$(mktemp -d); trap 'rm -rf "$out"' EXIT
for h in md5 sha; do
  docker run --rm -v "$root:/src:ro" -v "$out:/out" -w /src -e CGO_ENABLED=0 -e LAB_L2TP_PCAP=/out/$h.pcap -e LAB_L2TP_HASH="${h#md5}" golang:1.24-alpine \
    go test -count=1 -run TestL2TP3Capture . >"$out/go.log" 2>&1 || { cat "$out/go.log"; exit 2; }
done
docker run --rm -i -v "$out:/out" alpine:3.21 sh -s <<'Y'
apk add -q tshark >/dev/null || exit 2
pass=0 failed=0
check() { c=$1; shift; if "$@" >/tmp/o 2>&1; then echo "  PASS $c"; pass=$((pass+1)); else echo "  FAIL $c"; sed 's/^/    | /' /tmp/o | tail -20; failed=$((failed+1)); fi; }
for h in md5 sha; do
  tshark -r /out/$h.pcap -o l2tp.shared_secret:labdigest -V >/tmp/$h.txt 2>/tmp/err
  tshark -r /out/$h.pcap -o l2tp.shared_secret:wrong -V >/tmp/$h.bad 2>/dev/null
  n=$(tshark -r /out/$h.pcap 2>/dev/null | wc -l)
  # the dissector says nothing about a correct digest: with another secret it must object to each
  d=$(grep -c 'AVP Type: Message Digest' /tmp/$h.txt); w=$(grep -ci 'incorrect' /tmp/$h.txt); b=$(grep -ci 'incorrect' /tmp/$h.bad)
  echo "$h: $n packets, $d digests, $w incorrect, $b complaints with another secret"
  check "$h: every digest is correct" [ "$n" -gt 10 -a "$w" -eq 0 -a "$d" -eq "$n" ]
  check "$h: with another secret they are not" [ "$b" -ge "$n" ]
  # it names the MTU AVP (RFC 4667) but does not decode its value
  grep -v 'Vendor-Specific AVP data' /tmp/$h.txt >/tmp/$h.known
  check "$h: nothing malformed" sh -c "! grep -iE 'malformed|unknown|vendor-specific' /tmp/$h.known"
  check "$h: the MTU AVP is the only one not decoded" [ "$(grep -c '^ *Vendor-Specific AVP data' /tmp/$h.txt)" -eq "$(grep -c 'AVP Type: Interface Maximum' /tmp/$h.txt)" ]
  for m in Start_Control_Request Start_Control_Reply Start_Control_Connected Incoming_Call_Request Incoming_Call_Reply Incoming_Call_Connected Set_Link_Info Call_Disconnect_Notification Hello Stop_Control Explicit; do
    check "$h: $m" grep -qi "$(echo $m | tr _ .)" /tmp/$h.txt
  done
done
echo "passed: $pass  failed: $failed"
[ "$failed" -eq 0 ] || { grep -iE 'digest|message type' /tmp/md5.txt | sort | uniq -c | head -40; exit 1; }
Y

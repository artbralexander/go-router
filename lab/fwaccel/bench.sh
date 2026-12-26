#!/bin/sh
# Benchmarks of the firewall backends with identical rulesets and traffic: nftables,
# nftables with the flowtable, and XDP in native and in generic mode.
# Same topology as accel.sh: lan and wan namespaces routed by bgprouter, the inbound
# list on wan0. Traffic goes from wan to lan through the list; the permitted traffic
# matches the last entry, so nftables walks the whole list for it. For each backend
# and list size (10, 100, 1000, 10000 entries) it measures:
#   gbps      TCP throughput, 4 connections, 5 s (established connections)
#   pps_N     UDP packets/s received for N-byte frames (64, 512, 1500), permitted
#   drop_pps  UDP packets/s the sender pushes into a denied flow; drop_cpu: % of all
#             CPUs busy meanwhile (sender, router and kernel together)
#   cps       new TCP connections per second
#   rtt       UDP round trip p50/p99 in microseconds
# Prints "RESULT backend=B entries=N metric=M value=V" lines and the environment.
#   BENCH_SIZES="10 100" BENCH_SECS=5 to shorten a run; PROBE=path of the probe tool
PROBE=${PROBE:-probe}
SIZES=${BENCH_SIZES:-10 100 1000 10000}
SECS=${BENCH_SECS:-5}
QUEUES=${BENCH_QUEUES:-4}
inns() { ns=$1; shift; ip netns exec "$ns" "$@"; }
cli() { bgprouter cli "$@"; }
cfg() { a=; for l in "$@"; do a="$a -c \"$l\""; done; eval bgprouter cli -c \"configure terminal\" $a -c end >/tmp/cli.log 2>&1; }

echo "=== FWACCEL BENCH START ==="
echo "kernel: $(uname -r)"
echo "cpus: $(grep -c ^processor /proc/cpuinfo) x $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ *//')"
echo "memory: $(awk '/MemTotal/ {print int($2/1024) " MiB"}' /proc/meminfo)"
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 2>/dev/null

FT=no
ip link add fttest0 type veth peer name fttest1
if nft -f - >/dev/null 2>&1 <<EOF
table inet fttest {
  flowtable f {
    hook ingress priority filter
    devices = { fttest0 }
  }
}
EOF
then FT=yes; nft delete table inet fttest; fi
ip link del fttest0
echo "flowtable in kernel: $FT"
echo "veth queues: $QUEUES"

for side in lan wan; do
  ip netns add $side
  # QUEUES receive queues per veth (default 4): native XDP on a veth polls each queue
  # in NAPI, so with one queue every packet is handled by one CPU
  ip link add ${side}0 numtxqueues $QUEUES numrxqueues $QUEUES type veth peer name eth0 netns $side numtxqueues $QUEUES numrxqueues $QUEUES
  ip link set ${side}0 up
  inns $side ip link set lo up
  inns $side ip link set eth0 up
done
inns lan ip addr add 10.1.0.2/24 dev eth0
inns lan ip route add default via 10.1.0.1
inns wan ip addr add 10.2.0.2/24 dev eth0
inns wan ip route add 10.1.0.0/24 via 10.2.0.1
inns lan $PROBE tcp-sink :80 >/dev/null 2>&1 &
inns lan $PROBE udp-echo :7 >/dev/null 2>&1 &

# an inbound list of N entries: N-3 that match nothing the benchmark sends, then the
# permits the benchmark's traffic needs; everything else hits the implicit deny
acl() {
  n=$1
  echo "ip access-list extended WAN-IN"
  awk -v n=$((n-3)) 'BEGIN { for (i = 0; i < n; i++) printf " deny tcp host 198.18.%d.%d any eq %d\n", int(i/250)%250, i%250+1, 1024+i%60000 }'
  echo " permit tcp any host 10.1.0.2 eq 80"
  echo " permit tcp host 10.1.0.2 eq 80 any"
  echo " permit udp any host 10.1.0.2"
}

start() {
  n=$1
  { echo "router-id 192.0.2.1"; echo "ip routing"; acl $n
    printf 'interface lan0\n ip address 10.1.0.1/24\n firewall acceleration flowtable\n'
    printf 'interface wan0\n ip address 10.2.0.1/24\n ip access-group WAN-IN in\n firewall acceleration flowtable\n firewall acceleration xdp\n'
    printf 'firewall\nend\n'; } > /tmp/b.cfg
  pkill -x bgprouter; sleep 1
  bgprouter -config /tmp/b.cfg >/tmp/router.log 2>&1 &
  i=0; while [ $i -lt 60 ] && ! cli -c "show version" >/dev/null 2>&1; do sleep 1; i=$((i+1)); done
}

backend() {
  case $1 in
    nft) cfg firewall "no acceleration flowtable" "no acceleration xdp" ;;
    flowtable) cfg firewall "acceleration flowtable" "no acceleration xdp" ;;
    xdp) cfg firewall "no acceleration flowtable" "acceleration xdp" "interface wan0" "firewall acceleration xdp" ;;
    xdpgeneric) cfg firewall "no acceleration flowtable" "acceleration xdp" "interface wan0" "firewall acceleration xdp generic" ;;
  esac
  # measure only once the router reports exactly this backend (a reload with
  # thousands of entries takes a while in an emulated VM)
  case $1 in
    nft) want='^Active backends: nftables$' ;;
    flowtable) want='^Active backends: nftables, flowtable \(software\)$' ;;
    xdp) want='^Active backends: nftables, xdp \(1 interface' ;;
    xdpgeneric) want='^Active backends: nftables, xdp \(1 interface' ;;
  esac
  i=0
  while [ $i -lt 120 ]; do
    if cli -c "show firewall acceleration" 2>/dev/null | grep -Eq "$want"; then
      if [ $1 != xdpgeneric ] || cli -c "show firewall acceleration interfaces" | grep -Eq '^wan0 .* generic '; then
        if [ $1 != xdp ] || cli -c "show firewall acceleration interfaces" | grep -Eq '^wan0 .* native '; then
          sleep 2
          echo "  $(cli -c "show firewall acceleration" | head -1)"
          return 0
        fi
      fi
    fi
    sleep 1; i=$((i+1))
  done
  echo "  backend $1 did not become active: $(cli -c "show firewall acceleration" | head -1)"
  { echo "cli:"; cat /tmp/cli.log; echo "running:"; cli -c "show running-config" | sed -n '/^firewall/,$p'
    echo "log:"; grep -Ev "level=INFO msg=\"(router started|firewall applied)" /tmp/router.log | tail -8 | cut -c1-240; } | sed 's/^/    /'
  return 1
}

busy() { awk '/^cpu / {print $2+$3+$4+$7+$8, $2+$3+$4+$5+$6+$7+$8}' /proc/stat; }
res() { echo "RESULT backend=$1 entries=$2 metric=$3 value=$4"; }

for n in $SIZES; do
  start $n
  for b in nft flowtable xdp xdpgeneric; do
    if [ $b = flowtable ] && [ $FT = no ]; then
      res $b $n unsupported 1
      continue
    fi
    if ! backend $b; then
      res $b $n error 1
      continue
    fi
    v=$(inns wan $PROBE stream 10.1.0.2:80 -t ${SECS}s -p 4 | awk '{print $2}')
    res $b $n gbps "$v"
    for frame in 64 512 1500; do
      size=$((frame - 42))
      inns lan $PROBE count :9 -t $((SECS+1))s > /tmp/count &
      cnt=$!
      sleep 0.5
      inns wan $PROBE flood 10.1.0.2:9 -t ${SECS}s -size $size -p 4 >/dev/null
      wait $cnt
      res $b $n pps_$frame "$(awk '{print $2}' /tmp/count)"
    done
    set -- $(busy)
    b0=$1 t0=$2
    # 10.1.0.3 is permitted by nothing: the implicit deny, after every entry
    v=$(inns wan $PROBE flood 10.1.0.3:5353 -t ${SECS}s -size 18 -p 4 | awk '{print $2}')
    set -- $(busy)
    res $b $n drop_pps "$v"
    res $b $n drop_cpu "$(awk -v b=$(( $1 - b0 )) -v t=$(( $2 - t0 )) 'BEGIN { printf "%.1f", 100*b/t }')"
    v=$(inns wan $PROBE cps 10.1.0.2:80 -t ${SECS}s -p 4 | awk '{print $2}')
    res $b $n cps "$v"
    v=$(inns wan $PROBE rtt 10.1.0.2:7 -n 2000 -w 1s -lost 20)
    res $b $n rtt_p50_us "$(echo "$v" | awk '{print $4}')"
    res $b $n rtt_p99_us "$(echo "$v" | awk '{print $6}')"
    if [ $b = xdp ] || [ $b = xdpgeneric ]; then
      cli -c "show firewall acceleration programs" | head -1 | sed 's/^/  /'
      cli -c "show firewall acceleration statistics" | sed -n '2p' | sed 's/^/  /'
    fi
  done
done
pkill -x bgprouter
echo "=== FWACCEL BENCH DONE ==="

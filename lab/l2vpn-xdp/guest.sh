#!/bin/sh
# Runs in both machines of lab/l2vpn-xdp; the MAC address of the core interface tells which
# one this is. Machine 2 measures and gives the orders, machine 1 answers.
export PATH=$PATH:/usr/sbin:/sbin
cd /tmp; cp /mnt/l2vpn.test /mnt/*.sh .; chmod +x l2vpn.test
rc-service bgprouter stop >/dev/null 2>&1; sleep 1
core=$(basename "$(dirname "$(grep -l '^52:54:00:00:00:0[12]$' /sys/class/net/*/address | head -1)")")
me=$(sed 's/.*://;s/^0//' /sys/class/net/$core/address)
nft flush ruleset 2>/dev/null
sysctl -qw net.ipv6.conf.all.disable_ipv6=1 net.core.netdev_max_backlog=10000
ethtool -L $core combined 4
uname -r
busy() { awk '/^cpu /{print $2+$3+$4+$7+$8+$9}' /proc/stat; } # jiffies of all CPUs not idle
csum() { ip netns exec ce awk '/^Tcp: [0-9]/{print $NF} ' /proc/net/snmp; } # InCsumErrors
run() { # mode gro
  mkfifo in.$$ 2>/dev/null
  L2VPN_PEER=$me L2VPN_CORE=$core L2VPN_MODE=$1 L2VPN_GRO=$2 ./l2vpn.test -test.run TestL2VPNVirtioPeer -test.v -test.timeout 0 < in.$$ > out.$$ 2>&1 &
  pid=$!
  exec 3> in.$$
  n=0; until grep -q "READY" out.$$; do sleep 0.2; n=$((n+1)); [ $n -gt 60 ] && { cat out.$$; echo "NOT READY"; break; }; done
}
stop() { [ $me = 1 ] || echo end >&3; wait $pid; exec 3>&-; grep -E '^\s*l2vpn|FAIL|panic|SENT|HOOKS' out.$$ | sed "s/^/$m /"; rm -f in.$$ out.$$; ip link set $core xdp off 2>/dev/null; }
[ -f /mnt/env ] && . /mnt/env
udp() { ip netns exec ce awk '/^Udp: [0-9]/{print $3, $4+$8}' /proc/net/snmp; } # NoPorts, errors
echo "=== GUEST $me on $core"
for round in ${ROUNDS:-1 2 3}; do
  for m in ${MODES:-none:off generic:off generic:on native:on auto:off tc:off tc:on}; do
    mode=${m%:*} gro=${m#*:}
    run $mode $gro
    ip netns exec ce iperf3 -s -D >/dev/null 2>&1
    iperf3 -s -D >/dev/null 2>&1
    # meet the other machine: it answers a ping through the pseudowire when it is there
    n=0; until ip netns exec ce ping -c1 -W1 192.0.2.$((3-me)) >/dev/null 2>&1; do [ $mode = none ] && ping -c1 -W1 10.77.0.$((3-me)) >/dev/null 2>&1 && break; n=$((n+1)); [ $n -gt 90 ] && { echo "RESULT $m: the other machine does not answer"; break; }; done
    if [ $me = 2 ]; then
      sleep 2
      u0=$(udp); echo partial >&3; sleep 1; u1=$(udp)
      [ $mode = none ] || echo "RESULT $m round $round: 100 frames with an unfinished inner checksum: $((${u1% *}-${u0% *})) good, $((${u1#* }-${u0#* })) bad"
      # ordinary traffic of the router on the same port, which comes with offloads
      b0=$(busy); c0=$(awk '/^Tcp: [0-9]/{print $NF}' /proc/net/snmp)
      r=$(iperf3 -c 10.77.0.1 -R -t 5 -f m 2>&1 | awk '/receiver/{for(i=1;i<=NF;i++) if($i=="Mbits/sec") print $(i-1)}')
      echo "RESULT $m round $round: plain IP, TCP 1 flow received ${r:-none} Mbit/s, CPU $(( ($(busy)-b0)/5 ))% of one, bad checksums $(( $(awk '/^Tcp: [0-9]/{print $NF}' /proc/net/snmp)-c0 ))"
      [ $mode = none ] || for flows in 1 8; do
        b0=$(busy); c0=$(csum)
        r=$(ip netns exec ce iperf3 -c 192.0.2.1 -R -P $flows -t 5 -f m 2>&1 | awk '/receiver/{l=$0} END{print l}' | awk '{for(i=1;i<=NF;i++) if($i=="Mbits/sec") print $(i-1)}')
        echo "RESULT $m round $round: TCP $flows flow(s) received ${r:-none} Mbit/s, CPU $(( ($(busy)-b0)/5 ))% of one, bad checksums $(( $(csum)-c0 ))"
      done
      echo flood >&3; sleep 1; b0=$(busy); echo count >&3; sleep 0.2; n0=$(awk '/^COUNT/{x=$2} END{print x}' out.$$)
      sleep 2; echo count >&3; b1=$(busy); sleep 0.2; n1=$(awk '/^COUNT/{x=$2} END{print x}' out.$$)
      echo "RESULT $m round $round: 64 bytes received $(( (n1-n0)/2200 )) kframes/s, CPU $(( (b1-b0)*10/22 ))% of one"
      sleep 4
    fi
    stop; pkill iperf3
    sleep 2
  done
done
echo "=== GUEST DONE"

#!/bin/sh
# Runs inside the VM (started by vm-boot.sh): checks that the image has what the WireGuard mesh needs.
echo "=== WG VM TEST START"
fail=0
ok() { echo "PASS $1"; }
bad() { echo "FAIL $1"; fail=1; }
uname -r
lsmod | grep -q '^wireguard' && ok "wireguard module loaded at boot" || bad "wireguard module not loaded"
ip link add wgvmtest type wireguard && ip link del wgvmtest && ok "wireguard link create/delete" || bad "wireguard link"
rc-service bgprouter status | grep -q started && ok "bgprouter service started" || bad "bgprouter not started"
for i in 1 2 3 4 5 6 7 8 9 10; do bgprouter cli -c "show version" >/dev/null 2>&1 && break; sleep 1; done
bgprouter cli -c "show wireguard mesh" 2>&1 | tee /tmp/mesh.out
grep -q "WireGuard mesh local advertisement" /tmp/mesh.out && ok "show wireguard mesh" || bad "show wireguard mesh"
bgprouter cli -c "show wireguard mesh paths" >/dev/null 2>&1 && ok "show wireguard mesh paths" || bad "show wireguard mesh paths"
pub=$(bgprouter mesh key generate -dir /tmp/keys wireguard site) && [ -n "$pub" ] && ok "mesh key generate ($pub)" || bad "mesh key generate"
[ "$(stat -c %a /tmp/keys/site)" = 600 ] && ok "key file mode 0600" || bad "key file mode"
nft --version >/dev/null 2>&1 && ok "nft present" || bad "nft missing"
sysctl net.ipv4.tcp_l3mdev_accept net.ipv4.udp_l3mdev_accept | grep -c '= 1' | grep -q 2 && ok "l3mdev sysctls" || bad "l3mdev sysctls"
# a new router: ports are up, nothing has an address until it is configured, no bond0
[ -z "$(ip -4 addr show dev eth0)" ] && ok "no IPv4 address on eth0" || bad "eth0 has an address"
ip link show eth0 | grep -q '[<,]UP[,>]' && ok "eth0 is up" || bad "eth0 is down"
ip link show bond0 >/dev/null 2>&1 && bad "bond0 exists" || ok "no bond0"
pidof udhcpc >/dev/null && bad "OS DHCP client running" || ok "no OS DHCP client"
waitaddr() { for i in $(seq 20); do ip -4 addr show dev eth0 | grep -q "$1" && return 0; sleep 1; done; return 1; }
cfg() { bgprouter cli -c "configure terminal" -c "interface Gi0/0/0" -c "$1" -c end >/dev/null 2>&1; }
cfg "ip address 192.0.2.1 255.255.255.0"
waitaddr 192.0.2.1/24 && ok "static address applied" || bad "static address"
cfg "no ip address"
cfg "ip address dhcp"
waitaddr 10.0.2. && ok "ip address dhcp gets a lease" || bad "ip address dhcp"
# PPPoE: kernel support, the CHAP file, and a dial interface configured from the CLI
modprobe pppoe && [ -c /dev/ppp ] && ok "PPPoE kernel support" || bad "no PPPoE in this kernel"
[ "$(stat -c %a /etc/ppp/chap-secrets)" = 600 ] && ok "chap-secrets present, mode 0600" || bad "chap-secrets"
bgprouter cli -c "configure terminal" -c "interface dial0" -c "source interface Gi0/0/0" -c "ppp chap hostname vmtest" -c end >/tmp/ppp.out 2>&1
sleep 5
cat /tmp/ppp.out
bgprouter cli -c "show pppoe" | tee /tmp/pppoe.out
grep -q "client running=true" /tmp/pppoe.out && ok "PPPoE client starts" || { bad "PPPoE client"; tail -20 /var/log/bgprouter.log; }
# a change that cannot start is refused, and the daemon carries on without it
cfg2() { bgprouter cli -c "configure terminal" -c "$@" -c end >/tmp/fail.out 2>&1; cat /tmp/fail.out; }
cfg2 "no interface dial0"
mv /etc/ppp/chap-secrets /tmp/chap-secrets
cfg2 "interface dial1" -c "source interface Gi0/0/0" -c "ppp chap hostname vmtest"
grep -q "Configuration rejected: pppoe" /tmp/fail.out && ok "failed start reported" || bad "failed start not reported"
bgprouter cli -c "show running-config" >/tmp/run.out 2>&1
grep -q "router-id" /tmp/run.out && ! grep -q dial1 /tmp/run.out && ok "router still runs the previous configuration" || { bad "router after failed start"; cat /tmp/run.out; }
mv /tmp/chap-secrets /etc/ppp/chap-secrets
# 'mpls ip' while the router ID is on no interface: LDP waits, the router keeps running
cfg2 "interface Gi0/0/0" -c "mpls ip"
sleep 3
bgprouter cli -c "show mpls ldp discovery" | tee /tmp/ldp.out
grep -q "LDP is not running: cannot use transport address" /tmp/ldp.out && ok "LDP waits for its address" || { bad "LDP with no address"; tail -20 /var/log/bgprouter.log; }
cfg2 "interface lo" -c "ip address 10.255.255.1 255.255.255.255"
sleep 3
bgprouter cli -c "show mpls ldp discovery" | tee /tmp/ldp.out
grep -q "Local LDP Identifier" /tmp/ldp.out && ! grep -q "not running" /tmp/ldp.out && ok "LDP starts once lo has the address" || bad "LDP did not start"
[ $fail = 0 ] && echo "RESULT PASS" || echo "RESULT FAIL"
echo "WG VM TEST DONE"

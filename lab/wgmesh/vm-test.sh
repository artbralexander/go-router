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
[ $fail = 0 ] && echo "RESULT PASS" || echo "RESULT FAIL"
echo "WG VM TEST DONE"

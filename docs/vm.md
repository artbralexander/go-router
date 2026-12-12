# Virtual machine image

`vm/` builds a bootable disk image of bgprouter on Alpine Linux (kernel `linux-lts`, which has PPPoE; `linux-virt` does not,
OpenRC, iproute2, nftables). The router runs as the `bgprouter` service.

## Build

```sh
bash vm/build.sh        # Git Bash, needs Docker
```

The script takes the binary from the `bgplab-gorouter` image (building it if absent) and
assembles the disk in a privileged Alpine container: an MBR disk with a 128 MiB FAT16 boot
partition (syslinux) and an ext4 root, with the Hyper-V drivers (`hv_vmbus`, `hv_storvsc`,
`hv_netvsc`) in the initramfs. Output, in `vm/out/`:

| File | Use |
|---|---|
| `bgprouter.vhdx` | Hyper-V generation 1 |
| `bgprouter.qcow2` | QEMU/KVM (`-drive file=bgprouter.qcow2`) |
| `bgprouter.raw` | any hypervisor, or `dd` to a disk |

## Hyper-V

From PowerShell (the script asks for elevation; `-ExtraNics N` adds private-switch adapters, `-Replace` recreates an existing VM, `-NoStart` leaves it off):

```powershell
.\vm\make-vm.ps1                 # elevates itself, generation 1, 2 vCPU, 1 GiB, "Default Switch", starts it
vmconnect localhost bgprouter
```

Add more network adapters in Hyper-V for routed interfaces (`GigabitEthernet0/0/N` is the
kernel's `ethN`). Physical ports are brought up at boot with no IPv4 address: nothing gets an
address until the router configuration says so. For an uplink that uses DHCP:

```
configure terminal
 interface GigabitEthernet0/0/0
  ip address dhcp
end
write memory
```

Until a port has an address, manage the router from the VM console. An adapter added while the
router is running comes up after a reboot or `rc-service bgprouter restart`.

## PPPoE passwords

The image ships an empty `/etc/ppp/chap-secrets` (root, mode 0600). There is no router command
for the password: log in as `linux` and add one line per client, using the name given to
`ppp chap hostname`:

```
echo 'alice@example.net * secret *' >> /etc/ppp/chap-secrets
```

## First boot

- Login `root`, password `bgprouter`: the login shell is the router CLI (`vm/routershell`),
  and leaving it logs out. Login `linux` (same password, uid 0) gives an ordinary Linux
  shell; change both passwords with `passwd` there.
- The default configuration (`/etc/bgprouter/config.json`)
  only sets the router id `10.255.255.1`.
- Logs go to `/var/log/bgprouter.log` (`show logging` in the CLI). `rc-service bgprouter restart` restarts the daemon.
- IPv4/IPv6 forwarding and the VRF L3 master sysctls are enabled in `/etc/sysctl.d/90-router.conf`;
  `vrf`, `vxlan`, `bridge`, `nf_tables` and `wireguard` load at boot.
- After a rebuild, `bash lab/wgmesh/vm-boot.sh` boots `vm/out/bgprouter.raw` under QEMU in a container
  and checks the WireGuard module, the daemon, the mesh CLI and the key tool
  (it prints `RESULT PASS`). It also checks that no port has an address until one is configured.

## SSH

OpenSSH is installed but off. Turn it on from the CLI:

```
configure terminal
 ip ssh server
 username admin ssh secret MyPassword
end
write memory
```

The daemon creates the Linux account (login shell: the router CLI), writes `sshd_config`
and restarts `sshd`. See [configuration.md](configuration.md#ssh-server).

## Layer 2 on the VM

The kernel modules `bridge`, `8021q` and `bonding` load at boot, so VLANs, trunks, bridge
groups, spanning tree and LACP port-channels work on additional Hyper-V network adapters
(`make-vm.ps1 -ExtraNics N`, which turns on MAC address spoofing). See [layer2.md](layer2.md).
In Hyper-V, set the adapters' VLAN mode to **Trunk** (`Set-VMNetworkAdapterVlan -Trunk -AllowedVlanIdList 1-4094 -NativeVlanId 0`)
if you want the VM to see tagged frames.

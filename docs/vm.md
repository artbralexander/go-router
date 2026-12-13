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

### Two linked VMs

```powershell
.\vm\make-vm.ps1 -Pair            # bgprouter-1 and bgprouter-2
```

Each VM has `eth0` (`GigabitEthernet0/0/0`) on `-Switch` and `eth1` (`GigabitEthernet0/0/1`)
on the private switch `bgprouter-link`. The script prints the commands that address the link.

### Capturing the link between a pair

Inside either VM, log in as `linux` and capture on `eth1`:

```sh
tcpdump -ni eth1
tcpdump -ni eth1 -w /tmp/link.pcap    # save for Wireshark
```

To capture with Wireshark on the Windows host (it needs Npcap), create the pair with
`-Capture`, then open `vEthernet (bgprouter-link)`:

```powershell
.\vm\make-vm.ps1 -Pair -Capture
```

A private switch gives the host no adapter, so `-Capture` makes the switch Internal and
mirrors `eth1` of `bgprouter-1` to the host. It also unbinds everything except Npcap from the
host adapter, so that Windows does not send DHCP or discovery traffic onto the link. The
link is then less isolated than a private one: the host is attached to it. If you install
Npcap after creating the pair, check that it is enabled on the adapter.

Running `-Pair` again without `-Capture` makes the switch private again. Like any second run
it needs `-Replace`, which erases both VMs' disks, so save their configurations first.

| Symptom | Cause |
|---|---|
| DHCP, or UDP port 3702, from a `169.254.x.x` address | Windows itself: the host adapter still has its IP bindings (see `Get-NetAdapterBinding`) |
| Nothing from the VMs in Wireshark | Ping across the link while capturing; if `tcpdump` in a VM sees it, the mirroring is off (`Get-VMNetworkAdapter -VMName bgprouter-1 -Name eth1` shows `PortMirroringMode`) |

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

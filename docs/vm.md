# Virtual machine image

`vm/` builds a bootable disk image of bgprouter on Alpine Linux (kernel `linux-lts`, which has PPPoE; `linux-virt` does not,
OpenRC, iproute2, nftables). The router runs as the `bgprouter` service.

## Build

```sh
bash vm/build.sh        # Git Bash, needs Docker
```

The script takes the binary from the `bgplab-gorouter` image (building it if absent) and
assembles the images in a privileged Alpine container.

The upgrade package is signed with the Ed25519 private key `vm/keys/upgrade.pem`
(`UPGRADE_KEY=FILE` names another). The first build creates it and says so; keep it and
use it for every later build, because each image trusts the key it was built with and
[installs only packages signed with it](upgrades.md#security). The file is not in git.
`lab/install/vm.sh` needs the same key to sign its test packages. The disk is an MBR disk with three
partitions: a 512 MiB FAT32 boot partition, which is also the router's `flash:`, and two
640 MiB ext4 system slots for [upgrades](upgrades.md). The initramfs has drivers for
SATA/AHCI, NVMe, USB storage, eMMC, virtio and Hyper-V. Output, in `vm/out/`:

| File | Use |
|---|---|
| `bgprouter.vhdx` | Hyper-V generation 1 |
| `bgprouter.qcow2` | QEMU/KVM (`-drive file=bgprouter.qcow2`) |
| `bgprouter.raw` | any hypervisor, or `dd` to a disk |
| `bgprouter.upg` | [upgrades](upgrades.md) a running router |
| `bgprouter.iso` | [installs on hardware](#install-on-hardware) from a USB stick or DVD |

The disk images boot by BIOS only. The ISO, and a disk installed from it, boot by BIOS
or UEFI.

## Install on hardware

`bgprouter.iso` boots a live copy of the router from a USB stick or a CD/DVD. The router
does not start in it and no disk is touched until you run the install command. The machine
needs an x86_64 CPU, 1 GiB of RAM and a disk of at least 2 GB.

### Write the stick

The same file works as a disk image for a stick and as a disc image for a DVD.

- **Linux:** find the stick with `lsblk`, then write to the whole device, not a partition.
  This erases it:

  ```sh
  sudo dd if=bgprouter.iso of=/dev/sdX bs=4M conv=fsync status=progress
  ```

- **Windows:** use [Rufus](https://rufus.ie) and choose **DD image mode** when it asks, or
  use balenaEtcher. In Rufus's ISO mode the stick is rearranged and does not boot on BIOS.

### Firmware settings

- **Secure Boot must be off.** The boot loader is not signed.
- BIOS (legacy/CSM) and UEFI both work. Choose the stick or drive in the boot menu.
- Set the SATA controller to **AHCI**, not RAID, or the disk may not be found.

### Install

At the console (screen or serial port, 115200 baud), log in as `linux` (password
`bgprouter`) and run:

```
# bgprouter system install

Disks:
  NAME            SIZE  BUS      MODEL
  sda         240.1 GB  sata     Samsung SSD 870

Disk to install to (empty to cancel): sda

EVERYTHING on this disk will be erased:
  sda         240.1 GB  sata     Samsung SSD 870
Type sda to continue: sda
Checking the system image...
...
Installed version 1.0-abc1234 on sda (240.1 GB).
Remove the USB stick or CD/DVD, then type "reboot".
```

| Command | What it does |
|---|---|
| `bgprouter system install` | Lists the disks and asks which to use. |
| `bgprouter system install sda` | Uses `sda`, after you type its name to confirm. |
| `bgprouter system install sda --yes` | No questions, for scripts. |

The disk the live system booted from, a disk with a mounted file system, active swap or
RAID/LVM membership, a read-only disk, a disk with 4096-byte sectors ("4Kn") and a disk
under 2 GB are refused, with the reason.
**Everything on the chosen disk is erased**, including other operating systems.

The disk gets the same layout as the VM images, except that the two system slots share the
whole disk after the boot partition (up to 2 TB in total). There is no separate data
partition: the configuration lives in the running slot and follows the router through
[upgrades](upgrades.md). The disk boots by BIOS and by UEFI, and names its partitions by
UUID, so it does not matter which device name it gets later.

**Configuration.** The installed router starts with the live system's
`/etc/bgprouter/config.json`. To install a prepared one, edit or copy it there before
installing. Passwords changed with `passwd` in the live system are carried over too.

Every file is read back and checked before the boot loaders are written. If anything fails,
or you press Ctrl-C, the message names the step and the disk is left unbootable; run the
command again.

### After the first boot

1. Remove the stick or disc and `reboot`.
2. Log in as `root` for the router CLI (password `bgprouter`), then change both passwords
   with `passwd` from the `linux` login.
3. Configure the interfaces: see [First boot](#first-boot). `show interfaces` lists the
   ports the router found.

Upgrade it like any router VM, with [`install`](upgrades.md) from the CLI.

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

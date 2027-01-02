# Upgrading the router VM

The VM image can be upgraded from the CLI, from a web server or from a file on a USB stick
or virtual DVD. The configuration, keys, leases and console passwords come along.

To upgrade without an outage, or to fix the running kernel, see [live-upgrade.md](live-upgrade.md).

It works on the VM images and on machines
[installed from the ISO](vm.md#install-on-hardware).

This works on routers installed from an image built by this version or later. An older VM
has a single system partition and must be **reinstalled once**: save its configuration
(`show running-config`), recreate the VM (`.\vm\make-vm.ps1 -Replace` on Hyper-V, which
erases the old disk) and paste the configuration back.

## How it works

The disk holds a boot partition, which is also the router's `flash:`, and two system
slots, `a` and `b`. The VM images boot with syslinux. A disk installed from the ISO also
has GRUB for UEFI: on a UEFI machine the one-time boot and the default are set for GRUB,
on a BIOS machine for syslinux. Its boot menu names each slot by file system UUID, so
`install` keeps a slot's UUID, and refuses an image older than the installer, which could
not boot there.

1. `install` writes the new image into the slot that is **not** running. The running
   system is not touched.
2. `reload` boots the new slot **once, on trial**. On that boot it copies the
   configuration from the slot you came from.
3. If the router comes up and reports no problem, the new slot becomes the default. If it
   does not within about four minutes, it reboots into the old version, and `show boot`
   says so. A kernel that panics reboots by itself after ten seconds, and one that cannot be
   loaded is skipped, also into the old version.

Until the `reload`, the new version only waits. You can change your mind:

- `install SOURCE` replaces it with another image. The one that waits is given up only after the
  new image and its signature have been checked.
- `install previous` cancels it: the next `reload` starts the running version again. The image stays
  in its slot, and a second `install previous` has it boot after all.

During the trial boot itself the router refuses both, because the other slot is what it returns to:
wait until `show boot` no longer says `on trial`. They are also refused while `reload live` is on
trial, and when the running slot is not the default. If the bootloader rejects a one-time boot, the
router clears the new trial and migration markers and retains the previous failure report.

**When the power fails** during any of this, the router starts a complete system: the running version,
or the one that waited, on trial. The boot loader forgets a slot before it is written, and hears of
it again only when it is complete. In the worst case `show boot` says that a version which you had
just cancelled did not come up.

A machine that hangs without panicking must be power cycled; it then starts the old
version, because the trial is used up.

## Get the image

The installer itself is the shell command `bgprouter system install`, which runs only on
the ISO's live system; see [Install on hardware](vm.md#install-on-hardware).

`bash vm/build.sh` writes `vm/out/bgprouter.upg` and `bgprouter.upg.sha256` next to the
disk images. Choose the version name with `VERSION=... bash vm/build.sh`. GitHub builds and
tests one for every change on `main`, too: see [releases.md](releases.md).
The package is not signed yet: see [Signed images](#signed-images).

## Upgrade

```
router# install http://192.0.2.10/bgprouter.upg
router# reload
```

`install` takes any of these:

| Source | Meaning |
|---|---|
| `http://...` or `https://...` | Download it. |
| `usb:NAME` or `cdrom:NAME` | A file on a USB stick, CD/DVD or second disk (FAT, exFAT, ISO 9660 or ext4). `dir usb:` lists them. |
| `flash:NAME` | A file already on the router. |
| `/path/to/file` | A file in the Linux file system, for example one copied there from the console. |

To fetch first and install later:

```
router# copy http://192.0.2.10/bgprouter.upg flash:
router# verify flash:bgprouter.upg 9f2c...   ! the SHA-256 from bgprouter.upg.sha256
router# install flash:bgprouter.upg
router# reload
```

| Command | What it does |
|---|---|
| `dir flash:` (or `dir`), `dir usb:`, `dir cdrom:` | List files. |
| `copy SOURCE flash:[NAME]` | Copy an image into `flash:`. It is kept only if it is complete and undamaged. |
| `verify flash:NAME [SHA256]` | Check an image and its signature, and compare its SHA-256 if you give one. |
| `delete flash:NAME` | Remove a file. |
| `install SOURCE` | Write an image to the other slot and boot it once at the next reload. |
| `install SOURCE unverified`, `install SOURCE older` | Install an image without a trusted signature, or one older than the running image ([details](#signed-images)). |
| `show software authenticity`, `install key add\|revoke\|delete` | The keys whose signatures the router accepts. |
| `install previous` | Go back: to the version in the other slot, the same way; after `reload live` to the router software before it ([details](live-upgrade.md#afterwards-the-next-version-or-back)); or cancel an image that waits for its first boot. |
| `show boot` | Which version is in each slot, which runs or is on trial, whether `reload live` has replaced the router software in the running slot, and why the last upgrade failed. |
| `reload` | Restart. It offers to save a changed configuration and asks for confirmation. |
| `reload live`, `reload fast` | Start only the new router software while traffic goes on; start the new kernel without firmware and boot loader ([live-upgrade.md](live-upgrade.md)). |
| `install patch SOURCE` | Fix the running kernel without a restart ([live-upgrade.md](live-upgrade.md#kernel-fixes-live-patches)). |

`flash:` is 512 MB and holds about two images. Delete old ones when a copy fails for lack
of space.

## USB sticks and virtual DVDs

On real hardware and QEMU, plug the stick in (or attach it) and run `dir usb:`. Hyper-V
generation 1 VMs cannot use a USB stick directly. Put the file on an ISO and attach that
to the VM's DVD drive, or attach a second virtual disk holding it:

```powershell
Set-VMDvdDrive -VMName bgprouter -Path C:\images\upgrade.iso
```

then `install cdrom:bgprouter.upg`. An ISO made without long-name support shows names in
upper case or shortened; `dir cdrom:` shows what the router sees.

## Signed images

An image replaces the whole system, so the router has to know who made it. The checksums in
a package only catch damage. A **signature** by a key the router trusts proves the origin,
whatever way the file came: `http://`, a USB stick or somebody's laptop.

**The check is on as soon as the router knows an upgrade key**, from its image or added in
the CLI. Until then it installs images as earlier releases did and prints a note that nobody
has checked who made them. With a key, `install` does this before it writes anything to the
other slot:

| The image | Result |
|---|---|
| signed with a trusted key | installed |
| not signed, or signed with a key this router does not know | refused; `install SOURCE unverified` installs it anyway |
| signed with a trusted key, but built before the running image | refused; `install SOURCE older` installs it anyway |
| changed after signing, or signed with a revoked key | refused, no override |
| damaged or cut short | refused, no override |

Both overrides can be given together, count for one command, and are logged as warnings.
`install previous` needs none: it boots a system that is already on the disk. `verify
flash:NAME` tells whether `install` would accept an image, and why not.

The build time in the signature decides what is older, not the version name. It protects
against somebody offering an old, genuinely signed image with a known hole as the newest one.
Images from before signing have no build time, so nothing is older than a running one.
If a build machine's clock was ahead, later images look older: use `older` once.

### Keys on the router

```
router# show software authenticity
Running image built 2026-12-20 14:05 UTC
Images must be signed with a trusted key

Key ID            State     Source    Public key
0123456789abcdef  trusted   image     MCowBQYDK2VwAyEA...

router# install key add MCowBQYDK2VwAyEA...    ! the base64 line of the PEM file
router# install key revoke 0123456789abcdef
router# install key delete 0123456789abcdef
```

- **From the image:** every image carries the public keys that were in `vm/upgrade-keys/` when
  it was built (on the router in `/usr/share/bgprouter/upgrade-keys/`). An upgrade replaces
  them all, so a key left out of the next image is no longer trusted once that image runs.
- **Added by the operator:** `install key add` keeps the key in `/etc/bgprouter/upgrade-trust.json`,
  which goes along with upgrades and with `install previous`. `install key delete` forgets such a key.
- **Revoked:** `install key revoke` refuses a key for good, wherever it comes from, later images
  included. Only `install key add` with the same key takes it back. An image can revoke too, with a
  line in `vm/upgrade-keys/revoked`; that beats keys added by hand.
- Revoking the last key does **not** switch the check off: everything is refused then, except
  with `unverified`. Deleting the last one added by hand does, if the image has none.
- A key file that cannot be read does not switch it off either; `show software authenticity`
  names the problem.

These commands need privilege level 15 and exist only in the CLI on the router, not in the
web UI. A user with root rights on the router can change the files as well: signatures
protect the way to the router, not against its administrators, and the boot loader does not
check the installed system at boot.

### Set up signing

Do this once, on a machine you trust. **Keep the private key out of the repository** and
back it up. Nothing in the build creates a key or needs one.

```sh
mkdir -p ~/bgprouter-signing && chmod 700 ~/bgprouter-signing
# asks for a passphrase twice; leave out -aes256 for a key without one
openssl genpkey -algorithm ed25519 -aes256 -out ~/bgprouter-signing/upgrade-2027.pem
# the public key: this file belongs in the repository
openssl pkey -in ~/bgprouter-signing/upgrade-2027.pem -pubout -out vm/upgrade-keys/upgrade-2027.pem
git add vm/upgrade-keys/upgrade-2027.pem && git commit -m "Trust the 2027 upgrade key"
```

Then for every build:

```sh
bash vm/build.sh                                         # says that the package is not signed
bash vm/sign.sh ~/bgprouter-signing/upgrade-2027.pem     # signs vm/out/bgprouter.upg
```

`vm/sign.sh` asks for the passphrase and rewrites `bgprouter.upg` and its `.sha256`. Run it on
the machine that has the key, after copying `vm/out/` back if the build ran somewhere else.
The key never enters a container, an image or an argument list. It needs Go and OpenSSL 3
(Git for Windows has it). If the passphrase prompt does not appear in Git Bash's own window,
start it as `winpty bash vm/sign.sh ...` or use another terminal.

The first image with a key reaches the routers like any earlier one: they do not check
signatures yet. Compare its SHA-256 for that step (`verify flash:NAME SHA256`). From then
on they do. To switch a router on without a new image, use `install key add` there.

### Replace a key

- **Planned rotation.** Create the new key and add its public half to `vm/upgrade-keys/`, next to
  the old one. Sign with **both** keys for a while (run `vm/sign.sh` once with each): routers
  that know either one accept the image, also those that skipped versions. When all routers
  run an image that carries the new key, remove the old file and sign with the new key only.
- **Leaked key.** On each router: `install key add` the new key, then `install key revoke` the old ID. Do it
  by hand and soon: whoever has the old key can sign images as well as you can. In the
  repository, delete the old public key, add its ID to `vm/upgrade-keys/revoked` and
  the new public key, and build an image signed with the new key. If a router may have installed a foreign
  image, [reinstall it](vm.md#install-on-hardware).
- **Lost key.** Nobody else can use it, but you cannot sign either. `install key add` the new key on
  each router, or install the first image with the new key with `unverified`, after comparing its
  SHA-256. Remove the old public key from the repository.

### The installer ISO

The ISO is where trust starts: it brings the checking program as well as the package, so it
cannot vouch for itself, and `bgprouter system install` does not ask for a signature. Check
the ISO before you write it to a stick, against `bgprouter.iso.sha256` from the build. To pass
an ISO on, sign that file and check it with the public key:

```sh
cd vm/out
openssl pkeyutl -sign -rawin -inkey ~/bgprouter-signing/upgrade-2027.pem -in bgprouter.iso.sha256 -out bgprouter.iso.sig
openssl pkeyutl -verify -rawin -pubin -inkey ../upgrade-keys/upgrade-2027.pem -in bgprouter.iso.sha256 -sigfile bgprouter.iso.sig
sha256sum -c bgprouter.iso.sha256
```

An installed router trusts the keys of the image on the ISO, and those added in the live system.

### Package format

A package is a tar of `manifest.json`, `vmlinuz`, `initramfs` and `rootfs.tar.gz`. The manifest names
the size and SHA-256 of the others, the version and the build time (`built`, Unix seconds).
`signatures` is a list of `{"key": ID, "sig": base64}`, at most eight. The ID is the first 16 hex
digits of the SHA-256 of the 32-byte public key. Each signature is Ed25519 over this text, with
features and files sorted and a line feed after every line:

```
bgprouter upgrade package
format 1
product bgprouter
version 0.4.0
built 1766239500
feature uuid-root
file initramfs SIZE SHA256
file rootfs.tar.gz SIZE SHA256
file vmlinuz SIZE SHA256
```

The text, and not the JSON, is signed so that the signature can sit inside the manifest.
It has to: releases from before signing refuse packages with an additional file, but ignore
manifest fields they do not know, so they install signed images. The package is read through
the same open file for the check and for the installation, and every member is hashed again as
it is unpacked; if anything differs from what was checked, the slot stays empty and is never booted.

### Who can use the commands

The upgrade commands are served only to the CLI on the router itself, not by the web UI or to
remote API clients. Every CLI user of privilege level 15, including SSH users, can use them.

## Behaviour changes of the upgrade itself

**Changed after 0.3.0.** `install` checks signatures once the router trusts an upgrade key
([Signed images](#signed-images)). An image built without keys installs images as before, with
a note in the output. Older releases install signed images, and `install previous` goes back to
them. A `kron` or event manager job that runs `install` needs a signed image, or the
word `unverified`, on a router with a key.

## Configuration behaviour changes

Saved configurations from older releases keep loading. Where a release changes what an
existing line does, it is listed here with the way to keep the old behaviour.

### next-hop-self and reflected routes

**Changed after 0.3.0.** `neighbor X next-hop-self` now sets this router as the next hop
only of routes learned from eBGP (and confederation) neighbors and of its own routes.
Routes reflected from one iBGP neighbor to a route reflector client keep the client's next
hop, as on IOS and FRR. Up to 0.3.0 it rewrote reflected routes as well.

- Nothing is translated at load time: the line and the JSON field `next_hop_self` are
  unchanged, and the new behaviour is the one IOS and FRR have.
- A route reflector that relied on the old behaviour, because it is the forwarding hop
  between its clients, needs `neighbor X next-hop-self all` (JSON
  `"next_hop_self_all": true`; FRR's `force` is accepted too) to keep it.
- Check before upgrading: on a route reflector with `next-hop-self` toward clients, look at
  `show bgp ipv4 unicast` on a client. After the upgrade, routes from other clients show
  their originating client as the next hop; the client needs a route to it (IGP or static).
- Changing `next-hop-self` no longer resets the session; the routes are sent again.

### Spanning tree

**Changed after 0.3.0.**

- `spanning-tree mode rapid-pvst` now can mean a tree per VLAN
  ([Rapid PVST+](layer2.md#rapid-pvst-mode-rapid-pvst)). Older releases read it as another
  name for `rstp`, and saved it as `mode rstp`. An old file keeps that meaning: without the
  line `spanning-tree extend system-id`, which no older release accepted, it is read as `mode
  rstp`, and the log says so once. The next save writes `mode rstp`.
- Going back to 0.3.0 from a configuration with `mode mst`, `mode rapid-pvst` with
  `extend system-id`, or the new guards: the old release refuses these lines. Remove them first.
- In mode `rstp`, a change of a cost, priority or guard applies to the running engine; it no
  longer restarts it. Up to 0.3.0 some port settings only took effect after such a restart.
- `guard root` in mode `rstp` now blocks the port for every BPDU that would make it a root or
  alternate port. Before, it only looked for a better root, so a guarded port could still
  become the way to the root when the other one failed.
- `/sbin/bridge-stp`, written by the router, now answers for the switch bridge only and is
  removed when no engine of bgprouter runs. Before, it stayed after `mode rstp` was
  removed, and the kernel's 802.1D in mode `stp` and on bridge groups then ran in no one's
  hands: ports stayed blocked or loops went unnoticed. If you relied on the file for another
  program, install your own; the router replaces it only while it runs an engine.

### local-as

**Changed after 0.3.0.** With `neighbor X local-as N`, the OPEN now carries N, not the `router bgp` AS,
and a neighbor whose `remote-as` differs from N is external, even when it equals the
`router bgp` AS; routes whose AS path contains N are loops (subject to `allowas-in`).
Before, only the AS path was rewritten, so a neighbor configured with `remote-as N`
never came up. A neighbor that worked only because it was configured with our real AS
must now be configured with `remote-as N`. A `local-as` that cannot make the session
external (our AS, the neighbor's AS, `remote-as internal`, confederation peers,
route-reflector clients) is ignored with a warning instead of being refused. See
[routing](routing.md#local-as).

### update-source of the other address family

A neighbor whose `update-source` is an address of the other family, usually inherited from
a peer group, never connected by itself in earlier releases; its session came up only when
the other side connected. It now connects from the default source address, and the log says
so once. The configuration does not change. If the other side accepts sessions from one
address only, give the group an interface name or the neighbor its own `update-source`.

### Next hops reached through BGP routes

**Changed after 0.3.0.** The next hop of a BGP or static route may now be reached through
another BGP route, as on IOS and FRR ([rules](routing.md#next-hop-resolution)). Before, BGP
routes were skipped in this lookup. That had two effects:

- a BGP path or static route whose next hop only a BGP route covered was unusable
  (`(inaccessible)`);
- if a less specific static or IGP route covered it too, typically the default route, *that*
  was used, and traffic went out of the wrong interface. A static route with
  `nexthop-vrf default` could so send traffic to the internet once the route to its next hop
  moved from OSPF to iBGP.

Nothing is translated at load time. What to expect after the upgrade:

- More BGP paths are usable, so the best path of a prefix can change, and with it what is
  advertised. Paths that used to go out of the default route now follow the BGP route that
  covers their next hop.
- The IGP metric that breaks ties is, over a BGP route, the metric to that route's next hop.
- Unchanged: a connected, static or IGP default route still carries next hops, a BGP default
  route still does not, and next hops on connected networks, labeled unicast and VPN routes
  resolve as before.
- A route whose next hop lies in its own prefix now uses the less specific route steadily;
  before, the result depended on the order of events.

Look at `show bgp ipv4 unicast` for `(inaccessible)` paths before upgrading: those with a next
hop inside another BGP route become usable. To keep such a path out, filter it with a
route-map or prefix-list on the neighbor. To keep a next hop on another way, give it a more
specific static route (`ip route 192.0.2.254 255.255.255.255 GATEWAY`).

### Addresses of a shut interface

**Changed after 0.3.0.** The router no longer answers for the addresses of an interface
that is `shutdown`, or of the subinterfaces of a shut port, as on IOS. Before, the IPv4
address went on answering on the other interfaces. Nothing is translated at load time. If a
session or a service depends on the address of a shut interface (a loopback with `shutdown`
used as `update-source`, say), remove the `shutdown` before upgrading. See
[interfaces](interfaces.md#administrative-state).

### Leaving a VRF

**Changed after 0.3.0.** `no vrf forwarding`, and a rollback that amounts to it, now take
the interface out of the VRF in the kernel; before, it stayed until the VRF was deleted or
the system restarted. A configured interface without `vrf forwarding` that is found in one
of the router's VRFs, because a script put it there for example, is taken out as well: give
it `vrf forwarding NAME` to keep it. See
[VRFs](vrf-vpn.md#joining-and-leaving-a-vrf).

### Neighbor filters per address family

`neighbor X prefix-list|route-map|filter-list NAME in|out` typed inside an
`address-family` block now applies to that family only, and is written back inside the
block (JSON: `af_policy` on the neighbor or peer group, keyed by family). Before, the line
was stored on the neighbor, applied to every family and was written under `router bgp`, so
a second line in another family silently replaced the first, and an IPv6-only prefix-list
denied every IPv4 route.

- **Saved configurations need no conversion.** Older releases wrote every one of these
  filters under `router bgp` (JSON `prefix_list_in` and so on on the neighbor), and that
  form keeps its meaning: it applies to every family. A per-family filter overrides it for
  its family only. A VRF neighbor's filters, which older releases repeated in each of its
  `address-family ipv4|ipv6 vrf` blocks, come back as one setting for both.
- **Hand-written files** that put these lines inside an address family now get the
  per-family meaning, as on IOS and FRR: a `prefix-list` under `address-family ipv4
  unicast` no longer filters IPv6 routes. If you relied on one line filtering every family,
  move it under `router bgp`.

### BFD in VRFs

**Changed after 0.3.0.** `bfd` on a neighbor under `address-family ipv4|ipv6 vrf NAME` now runs
its session in the VRF. Before, the session was opened in the default table, where it could not
come up (or reached a peer with the same address there). Saved configurations need no change,
but such a session now comes up and then resets the neighbor when it fails, as configured.
`bfd` on a VRF neighbor or in a peer group is also enough to start BFD now; before, something
else had to need it.

`show bfd peers` and `/api/bfd` name the VRF of a session bound to a VRF device as its `VRF`,
not as its interface. `peer X interface VRFNAME` under `bfd` still loads and means the same;
`peer X vrf VRFNAME` is the new way to write it.

### Replacing the primary IPv4 address

**Changed after 0.3.0.** `ip address A MASK` on an interface that has secondary addresses
replaces the primary only, as on IOS. Before, the first secondary was lost as well. Saved
configurations list the primary first and load as before. In a hand-written file whose
`secondary` lines come before the primary, the first secondary is no longer dropped.

Removing the primary address alone no longer turns the first secondary into the primary in
the configuration: it stays `secondary`, and typing a primary again keeps it. A saved
configuration with only `secondary` lines loads with the same addresses in the same order.

### Services in several VRFs

`ip ssh server vrf`, `ip http vrf` and `snmp-server vrf` can now be repeated, with `default`
for the global table; `ip dns server vrf`, `ntp vrf` and `tftp-server vrf` are new.

- **Saved configurations need no conversion.** They hold at most one VRF per service, which
  means what it did, and no line still means everywhere. A single VRF is still saved in the
  JSON field `vrf`; an older release refuses the new field `vrfs`, so remove the extra lines
  before a downgrade.
- **Changed at the CLI:** a second `... vrf B` line adds B instead of replacing A. To move a
  service, also enter `no ... vrf A`.
- A VRF name that is not configured is a warning now, not an error.

### DNS: one address in several VRFs, and views for VRF clients

**Fixed after 0.3.0.** With one address in the global table and in VRFs, only one copy got a
listener, and UDP queries that arrived in a VRF were answered into the global table.
Now every copy has its own listener.

- **Unchanged:** a client in a VRF that reaches a listener of the global table, because its
  own table has none for that address, still counts as a client of the global table, so the
  same views and hosts serve it. Its answers now leave in its VRF, from the address asked.
- **This can change which view answers** where the configuration listens on the address in
  the VRF as well (`ip dns listen` for the address or for both interfaces). The VRF's
  listener failed to start before (`dns listener ... address already in use` in the log)
  and the global one answered, reliably only over TCP. Now the VRF's own listener does,
  and its clients count as clients of the VRF, which skips view-list entries for views of
  the global table, as on IOS. Add `restrict source vrf any` (or the VRF) to such entries;
  `show dns` and the log name them.
- Nothing is translated at load time: whether an entry should serve other VRFs cannot be
  told from the old configuration, and doing it unasked could show internal names to guests.

### Keys of neighbors in VRFs and listen ranges

**Changed after 0.3.0 (security fix).** `password` on a neighbor in a VRF, or in the peer
group of a `bgp listen range`, now also protects the sessions the *neighbor* opens. Up to
0.3.0 only sessions this router opened were signed: an unsigned session from the neighbor's
address was accepted, and a correctly signed one was dropped. See
[session protection](routing.md#session-protection).

- Nothing is translated: the configuration lines are the same and still load.
- **Check before upgrading:** a neighbor with `password` here whose own side has none, or
  another one, may have worked through this gap. After the upgrade its sessions are
  refused. Compare the keys, or remove `password` on both sides.
- Removing a `password` from a running router now removes the key from the listening socket
  too. Before, the neighbor's unsigned connections stayed blocked until a restart.
- A connection that arrives in a VRF goes to that VRF's neighbor. Before, a neighbor with
  the same address in the default table or another VRF could get it. Only when the VRF has
  no such neighbor does a configured one of the default table take it, as before (it may be
  reached through the VRF); not when it has a key, nor for a listen range.
- `tcp-ao` is accepted on neighbors in VRFs.
- BGP listens on a socket per VRF, which other programs on the host now find in use.

### Secondary addresses in OSPF and IS-IS

**Changed after 0.3.0.** OSPFv2 and IS-IS now advertise the networks of an interface's
secondary IPv4 addresses, as IOS does; before, only the primary's was. OSPFv3 and IS-IS
also pick up addresses added while they run.

- Nothing is translated at load time. After the upgrade neighbors learn additional prefixes
  if an OSPF or IS-IS interface has secondaries. A secondary that was exported by
  `redistribute connected` becomes an intra-area OSPF route instead of an external one.
- To keep a secondary out of OSPF, enable the interface with a `network` statement that
  covers the primary only, instead of `ip ospf 1 area` on the interface. IS-IS has no such
  filter per address.
- **Which address a `network` statement picks.** When several addresses of one interface
  match, OSPF now runs from the primary; before, from the numerically lowest. An interface
  whose lowest matching address is a secondary changes its hello source at the upgrade:
  check that the neighbors have an address in the primary's subnet, or cover only the
  secondary with the `network` statement. If only a secondary matches, nothing changes.

### Outer TTL of GRE tunnels in VPP

**Changed after 0.3.0.** With `dataplane vpp`, a GRE tunnel that VPP carries sends its outer
packets with TTL 254. Before, the inner packet's TTL was copied, and with a `tunnel key` VPP
took a wrong byte for it and dropped, among others, every SYN-ACK of a Linux host (see
[vpp.md](vpp.md#tunnels-in-vpp)). Nothing is translated. Tunnels the kernel carries still
copy the inner TTL.

### EVPN MAC moves

**Changed after 0.3.0**, for every router with an L2 VNI. Nothing in the configuration
changes.

- A MAC heard on an access port while another VTEP advertises it was ignored, so a host
  that moved here was reachable only after its old VTEP had aged it out. Now the
  router advertises it at once with a MAC mobility sequence number, and withdraws its own
  route when another VTEP sends a higher one ([evpn.md](evpn.md#mac-moves)).
- A MAC that moves here more than 5 times in 180 seconds is left alone for 180 seconds,
  with the log line `duplicate mac`. If it appears after the upgrade, look for a loop
  or a duplicate address that went unnoticed before.
- Routes of type 1 and 4 from other VTEPs are used now: traffic to a segment of two VTEPs is
  spread over both.
- Two cases are fixed in which the bridge had no entry for a remote MAC although `show evpn mac` had
  one, so that its frames were flooded until its route changed: when a static address here gave way to a static one
  of another VTEP, and when the kernel removed the entry by itself, because it had been learned on a port that then
  went down. Such an entry is written again now ([evpn.md](evpn.md)).

### Interfaces of VNIs

**Changed after 0.3.0**, for routers with an `interface br<VNI>` section. Nothing in the
configuration changes.

- At boot, the addresses and the VRF of such an interface were set before EVPN had created the
  bridge, so they were missing until the next configuration change. The bridge now exists
  first.
- Received type 2 routes with an IP address are still used for the MAC only, unless the VNI
  has one of the new lines of [evpn-irb.md](evpn-irb.md).

### Multicast on Ethernet segments

**Changed after 0.3.0**, for VTEPs with an Ethernet segment. Nothing in the configuration changes.

- The kernel snoops IGMP and MLD in the bridge of a VNI as soon as something asks for groups there,
  such as PIM on `br<VNI>` or a router behind a port. A segment's host reports its groups to one VTEP
  only, so the other one, perhaps the designated forwarder, kept the groups from the segment. Ports
  of segments now get every group, unless the VNI has the new
  [selective multicast](evpn-multicast.md).
- When the port-channel of a segment returns, the broadcasts and multicasts of this VTEP's own hosts
  reach the segment through the other VTEPs until 250 ms after the announcement. The server got them
  twice in that time.

### OSPF, OSPFv3 and IS-IS details

**Changed after 0.3.0.** Nothing in the configuration changes, but these protocol details
now follow the RFCs, IOS and FRR:

- **Forwarding addresses.** An OSPF external whose forwarding address is unreachable is no
  longer used; before, traffic went to the router that announced it. A forwarding address on
  a connected network is now the next hop itself. If an external route disappears after the
  upgrade, `show ip route ADDRESS` for the forwarding address must show an OSPF
  intra-area or inter-area route.
- **Link state IDs** of externals and summaries whose prefixes share a network address
  change once. Neighbors see the old LSAs withdrawn and new ones appear.
- **Route tags** of OSPF externals are on the routes now. A `match tag` in a route-map used
  for redistribution from OSPF starts to match, and OSPFv3 sends the tag of redistributed
  routes (static routes with `tag N`).
- **NSSA.** A border router that redistributes into an NSSA clears the P-bit of those type 7
  LSAs, because it announces the routes to the rest of the AS itself. Type 7 LSAs
  of OSPFv3 now have a forwarding address, so FRR and IOS border routers translate them:
  routes that stayed inside the NSSA may appear outside. Filter them with a `route-map`
  on the `redistribute` line if that is not wanted.
- **IS-IS** links with metric 16777215 and prefixes above 0xFE000000 are not used.
- **OSPF authentication lines.** Several `ip ospf message-digest-key` lines on an interface are
  all kept now, and the last one signs; before, only the last one counted, for sending
  and receiving, so an adjacency that formed still forms. While the neighbor uses another
  key, packets go out once per key. An `authentication-key` next to a
  `message-digest-key` no longer replaces the MD5 key.
- **`ip ospf authentication null`** is saved as a line now, since it overrides
  `area A authentication`. Without that command it means what it did: no authentication.
- **`no area A stub no-summary`** and `no area A nssa OPTION`, typed in configuration mode,
  remove the option and keep the area a stub or NSSA, as on IOS; before, the whole line went.
  Saved configurations are not affected.

The rest of the OSPF area options is new and changes nothing by itself: an existing
`area range` gets no discard route, and an NSSA keeps the default route its border router
injects ([configuration.md](configuration.md#ospf-areas-summaries-and-timers) has the
differences from IOS and FRR).

### RPKI caches and the Only to Customer attribute

**Changed after 0.3.0.** Configurations load unchanged, and roles and ASPA validation are
off until configured. Differences for a router that uses neither:

- **The first cache validates old routes.** Routes learned before `bgp rpki cache` or `bgp rpki server`
  was configured are validated now (route refresh or stored routes, no session reset).
  Before, they stayed without a state until the neighbor sent them again; with
  `reject-invalid`, invalid ones among them now disappear. Removing the last cache clears the states the same way.
- **A protocol error of a cache ends the use of its records at once** (RFC 8210 section 12), and the next
  preference takes over. Before, the last good records stayed until they expired. A lost
  connection still keeps them.
- **RTR version 0** is tried when a cache does not speak version 1. Such a cache failed before.
- **The Only to Customer attribute (35)** is known now: it is shown and passed on without the
  Partial flag being added. A malformed one makes the route withdrawn, as RFC 9234 requires; before it was passed on unread.

### Configuration API

**Changed after 0.3.0.** Saved configurations are not concerned; clients of the HTTP API are:

- `?confirm=` with anything but a positive number is refused with 400. Before, it was
  ignored: the change stayed, and was saved.
- A posted configuration that has a user's password in plain text keeps the stored hash when it is the
  same password, so posting it again changes nothing. Before, every post made a new hash.
- `POST /api/config`, `/replace` and `/rollback` answer more fields (`changed`, `diff`, `saved`).
- `copy FILE running-config` no longer complains about `exit-address-family` and the like.

`GET` is the only method of `/api/system` now (and `HEAD`); it only ever returned data, but answered
any method. A script that used `POST` gets 405.

### Web users without a web server

`username NAME secret PASSWORD` is accepted without `ip http server`, and the users stay when
the server is removed (JSON: `users`). Older configurations load as before. A configuration saved
with users and no server does not load in an older release: remove the users before going back.

### SSH users without an SSH server

`username NAME ssh ...` lines typed before `ip ssh server` are kept (JSON: `ssh_users`), and
stay after `no ip ssh server`. Earlier releases accepted and forgot them. An older configuration
file that has such lines loads, and still nobody can log in without `ip ssh server`; a user in it
that is not valid is left out with a warning in the log. Going back: an older release forgets the
users again when it reads IOS text, and refuses a JSON file with `ssh_users`.

### OSPFv3 and address families

**Changed after 0.3.0.** `ipv6 router ospf` and `ipv6 ospf` load, run and save as before.
On the wire OSPFv3 now sets the AF-bit (RFC 5838) in its options, as BIRD and IOS XE do;
neighbors without address family support ignore it. An instance with an instance ID above
31 does not set it, and a log line (`the instance ID is outside 0-31`) says that the ID
belongs to another address family by now: it keeps running IPv6.

An instance ID from JSON (`ospf6.instance_id`) was lost when the configuration was saved
as IOS text. It is now `ipv6 ospf 1 area A instance N`, per interface.

### OSPFv3 options

**Changed after 0.3.0.** Everything under [OSPFv3 options](configuration.md#ospfv3-options), and
OSPFv2's `default-metric`, `distribute-list` and `log-adjacency-changes`, is new and off without its line: an existing configuration
keeps its LSAs, routes and log lines. New is only that a change of an OSPFv3 area's options
(ranges, `no-summary`, `default-cost`) is applied in place instead of restarting the instance.

### OSPF in VRFs: PE-CE options

**Changed after 0.3.0.** `domain-id`, `domain-tag`, `capability vrf-lite` and `area A sham-link`
are new for `router ospf` and `ipv6 router ospf` in VRFs. An existing configuration has none of
them and keeps its routes, LSA types and metrics; in particular the DN bit and route tags of
received LSAs are still ignored. Two details are different without them:

- An NSSA border router that translates a type 7 LSA copies its DN bit to the type 5 LSA.
- The OSPF extended communities of VPN routes are printed by name in `show` commands.

### nexthop-vrf with a VRF of the operating system

**Fixed after 0.3.0.** A static route with an interface and `nexthop-vrf NAME` loads again when
the configuration does not define the VRF `NAME`, because something else on the host created
it. Builds since December 18, 2026 refused such a configuration at startup (`nexthop-vrf NAME
is not defined`). Without an interface the VRF must still be defined.

### One subnet on two interfaces

With the same subnet on two interfaces of a table, its hosts and the next hops in it were
reached through the interface that got its address first, and after a reboot perhaps through the
other. Now the names decide ([routing.md](routing.md#one-subnet-on-two-interfaces)). If that is
the wrong one, name the interface in the static route.

### PPPoE default route

**Changed after 0.3.0.** The default routes of `ppp default-route` are now candidates in the
routing table (protocol `pppoe`, distance 19), written to the kernel by the router. Before,
pppd installed them without the routing table knowing: any other default route the router had
(leaked from a VRF, DHCP, OSPF, BGP, a floating static) displaced the session's, and when
that one was withdrawn no default was left until the next redial.

- Nothing is translated; `ppp default-route` and the JSON field `default_route` are unchanged.
- **Check before upgrading** if the table has another default route next to the session's: the
  session now wins over eBGP, OSPF, IS-IS, iBGP, DHCP, leaked routes and static routes with a
  distance above 19. To prefer such a default over the session, replace `ppp default-route` by
  `ip route 0.0.0.0 0.0.0.0 pppoe0 250` (and `ipv6 route ::/0 pppoe0 250`), or give the static
  route a distance below 19. While the session's default is selected, a static or BGP default
  behind it is not redistributed, as for any route that is not selected.
- The router advertises nothing new: the route is not redistributed or leaked, and does not
  trigger `default-information originate`. See [home-router.md](home-router.md#pppoe).
- A multi-WAN uplink with `ip next-hop interface` now gets its default route in the main table,
  as documented; before, the kernel only had one there with `ppp default-route`.
- Changing the route targets of a VRF without `vni` no longer restarts the VRF (with `rd`: since after 0.12.0), and a
  VRF that is rebuilt redials only the PPPoE sessions that use it, not all of them.

### Err-disabled ports

A port that port security shut down now also comes back with `shutdown` followed by
`no shutdown`, and with `errdisable recovery cause psecure-violation`; before, only
`clear port-security` did that. `show interfaces status err-disabled` lists such ports with
those of storm control and UDLD. The configuration of port security is the same.

BPDU guard now takes the link of the port down, as on IOS; before, the port only stopped
forwarding and came back when the cable was pulled. The ways back are the same, with
`errdisable recovery cause bpduguard`.

### Link-local address of an interface with a mac-address

The IPv6 link-local address of an interface with `mac-address` is now the one of that MAC
address, as on IOS, from the start. Before, the interface had the address of the original
MAC after a boot, the new one after its link went down and up, and both after a change of
VRF. Hosts that use the router through router advertisements follow by themselves. **A
neighbor that has the old link-local address in its configuration** (a BGP neighbor, a
static route) must be changed. `show ipv6 interface IF` shows the address.

### MAC address of the switch and the bridge groups

`sw0`, `bgN` and the VLAN interfaces have the same MAC address after the upgrade as before.
It no longer changes when a port is added or removed while the router runs
([layer2.md](layer2.md#mac-address-of-the-switch)).

### Commands on VPP ports with a name of their own

`configure terminal` took a port of `dataplane vpp` that is not named like a physical one
(`port wan ...`) for a virtual interface, and refused `switchport`, `lldp` and other
commands of real ports there. It accepts them now, as it did on a port named `eth1`.

### LLDP settings of a port

`no lldp transmit` and `no lldp receive`, the hostname and descriptions now take effect while
LLDP runs, without a restart of the router.

### Extended communities and link bandwidth

- Extended communities marked non-transitive are no longer sent to other ASes when they were
  learned from a neighbor (RFC 4360, as FRR does). A route-map on the outbound side can still set one.
- The link bandwidth community of a router with a 4-byte AS number now carries AS 23456; before,
  the number was cut to its lower 16 bits, which named another AS.
- A weighted next hop that is reached through several gateways splits its share among them;
  before, each gateway got the whole weight and the next hop too much traffic.
- When a neighbor that sends several paths per prefix (ADD-PATH) goes down, all its paths are
  removed. Before, one per prefix was, and the others could stay in use.

No configuration changes its meaning, and no session negotiates anything new.

### Secrets that contain an interface name

**Fixed after 0.3.0.** Password hashes, keys and passwords are no longer changed when they
contain something like `Po9`, `Lo5` or `Vlan7` between two punctuation characters (`.`, `/`,
`+`, `=`, `$`). The router took it for an interface name and wrote it in its own spelling
(`...8.Po9/g...` became `...8.po9/g...`), so that the password no longer worked after a save or
a reload. Few secrets are affected, but which ones is chance. Nothing else changes: interface
names are still accepted in every spelling, as words of their own.

- A secret that an older release changed cannot be recovered: if a login or key fails, enter
  it again. With `service interface-naming cisco`, long names saved inside a secret
  (`Port-channel3`, `GigabitEthernet0/0/1`) are turned back when the configuration is loaded.
- A password that is nothing but an interface name (`Vlan10`) is still stored in the router's
  spelling (`vlan10`), as before. Do not use one.

### What a read-only user can read

**Changed after 0.3.0.** An SSH user below privilege 15 could ask the local API socket for
more than the CLI shows. This is closed; saved configurations are not affected.

- `?secrets=1` of the configuration endpoints and reading files through the API
  (`/api/config/file`, a path in `/api/config/diff`) need privilege 15.
- The password hashes of SSH users and passwords inside URLs of the JSON form are hidden from
  users below privilege 15.
- `sshd` no longer forwards Unix sockets (`AllowStreamLocalForwarding no`), as it already
  refused TCP forwarding. Whoever reached the API socket through `ssh -L` uses the web API
  or a command (`ssh USER@ROUTER`) instead.
- A changed access list now reaches the running SNMP agent; before, it kept the old one
  until another `snmp-server` line changed.
- `snmp-server host` with `snmp-server enable traps` now sends notifications without a
  `snmp-server community` or `user` line, as on IOS; before, nothing was sent. A saved
  configuration with only those two starts to send. UDP 161 stays closed until there is a
  community or user.

### IP SLA

**Changed after 0.3.0.** Saved `ip sla`, `track` and `event manager` lines keep their meaning.

- `snmp-server enable traps` without a type also turns on the new `ipsla` notifications. They
  are only sent for operations with an `ip sla reaction-configuration`, which is new.
- `no ip sla N` removes the operation's schedule, reactions and triggers too, as on IOS.
  Before, the schedule had to be removed first.

### Parser views and command privileges

**Changed after 0.3.0.** Nothing changes until `enable secret`, `parser view` or `privilege` lines are
configured ([roles.md](roles.md)). With `privilege` lines that raise a command, users below that
level lose the web UI and the HTTP API, through which the command's output could be read. An older
release refuses a configuration with these lines: remove them before going back.

### BGP Prefix-SID attribute

The Prefix-SID attribute (RFC 8669, RFC 9252) is understood now. Before, it was passed on
like any unknown attribute. No configuration changes, but routes that carry it are treated
differently:

- A VPN route with an SRv6 service is used, and accepted from a neighbor in another AS, only
  with `neighbor X encapsulation-type srv6`. Earlier releases imported it with the label in
  it, which is no MPLS label, and lost the packets.
- The SRv6 services are removed when this router changes the next hop, since they describe
  another router. Other parts of the attribute are passed on.
- A malformed attribute no longer passes: the route is withdrawn (VPN and EVPN) or loses the
  attribute.

An interface called `srv6` cannot be configured while `segment-routing srv6` is on. A device `srv6pol`
that is not the router's keeps [policies over SRv6](segment-routing.md#policies-over-srv6) down, with the reason in the show command.

### BGP prefix SIDs with labels

**Changed after 0.9.0.** No configuration changes. [BGP prefix SIDs](segment-routing.md#bgp-prefix-sids)
for MPLS (RFC 8669) are used only with the new `segment-routing mpls` in a BGP address family. But
the label index in the Prefix-SID attribute, which was passed on unread, now follows the RFC also
without it:

- Labeled unicast routes from and to **eBGP** neighbors lose the attribute, unless the
  neighbor has `neighbor X prefix-sid`. Add it where this router stands between routers that use
  the index. iBGP neighbors, a route reflector's clients among them, get it as before.
- An IPv4 or IPv6 unicast route without a label loses a label index and an Originator SRGB. Other
  parts of the attribute stay.

An older release refuses a configuration with `segment-routing mpls` under BGP, `neighbor X
prefix-sid` or `set label-index`: remove them before going back.

### Multicast: learned RPs, asserts and prunes

**Changed after 0.3.0.** Nothing is translated, and a configured RP is still the one used for
its groups.

- A PIM router now takes part in the bootstrap router protocol without configuration, as on
  IOS and FRR: it floods bootstrap messages, and **groups without a static RP get the RP** that a
  bootstrap router in the network announces. They had none before. `ip pim bsr-border` on an
  interface keeps the messages out.
- Two routers that forward onto one link now settle with an Assert who does, and a Prune is
  sent when the last receiver leaves instead of waiting for the state to run out.
- An interface that is missing or down at the start no longer keeps multicast routing from
  starting: it joins when it is there.
- `show ip mroute`, `show ip pim ...` and `show ip igmp groups` print the IOS layout. Scripts
  that read the text need a look; `/api/pim` only got new fields, but the letters in the `flags`
  of a route now have their IOS meaning (`P` instead of `N`, `R` only for the shared tree).
- `ip pim` on an interface of a VRF still runs in the default instance until
  `ip multicast-routing vrf NAME` is there.

### OSPFv2: border routers without a neighbor in the backbone

**Changed after 0.3.0.** Nothing is translated, and it matters only for a router in several areas:

- A border router without a full neighbor in the backbone uses the summaries of its other areas
  (RFC 3509), where it had no route to other areas before. With `ospf abr-type standard` it looks at the backbone only, as before.
- Which path an external route takes has not changed: the rules of before are `compatible rfc1583`, which is
  the default. FRR has the RFC 2328 rules by default: next to it in several areas, use
  `no compatible rfc1583` here or `ospf rfc1583compatibility` there.

### IS-IS: graceful restart helper

**Changed after 0.3.0.** Nothing is translated, and everything new is off, with one exception: the
router now helps a neighbor that restarts gracefully (RFC 8706), as IOS does. It keeps the
adjacency of a neighbor whose hellos ask for it, for the neighbor's hold time. `nsf ietf helper
disable` under `router isis` turns that off.

### Configuration mode: refusals and lines typed again

Saved configurations load as before. What is different at the keyboard:

- Every refusal starts with `% `. Those about a value (`bad list "x"`, a bad route target) did
  not, so a script that looks for `%` took them for accepted.
- `macsec`, `ipv6 pim` and `ip multicast-routing` no longer remove the lines beside them that
  begin with the same words, such as `macsec access-control should-secure`. `no ip
  multicast-routing` and `no ipv6 multicast-routing` leave the VRFs' lines alone.
- `no route-target both X` in an EVPN instance over MPLS and `no errdisable recovery cause all`
  remove all the lines that the word stands for.
- `l2vpn evpn` is not shown when there are only EVPN instances and Ethernet segments, which
  have blocks of their own. An empty `l2vpn evpn` block no longer stays when the last one is
  removed.
- `no vrf forwarding` removes the interface's `ip pim` and `ip igmp` lines when multicast routing
  runs in that VRF and not in the default table. They used to turn it on in the default table.

### Tables of VRFs without `table N`

**Changed after 0.3.0.** Nothing is translated. VRFs are numbered as before at boot: 1001, 1002, ... in the
order of their definitions.

- Before, removing a VRF, or changing the order of the definitions, left NAT statements with
  `vrf`, `set vrf` in route-maps, multi-WAN in a VRF and the graceful restart of BGP with the new position's
  table, while the VRFs behind it kept the old one. Their hosts lost the internet, or got
  the answers of another VRF, until the router was started again. Now everything uses the
  number that [the VRF keeps](vrf-vpn.md#table-numbers).
- The first start of the new version takes the tables over from the VRF devices in the kernel.
- `table N` or `mpls label N` with a number the router had chosen for another VRF was refused.
  Now the other VRF moves. An older release still refuses such a configuration when it is started.
- With conntrack synchronisation, type the same `table N` on both routers for VRFs with NAT, as
  [ha.md](ha.md) already asked. Two routers with the same text can have different numbers now.

### IKEv2: rekeys of the IKE SA on a bad network

**Changed after 0.3.0.** Nothing is translated and no command changed. It concerns every IKEv2
tunnel, crypto map, remote access session and GETVPN membership.

- When the answer to the rekey of an IKE SA got lost for more than 30 seconds, the router that had answered
  deleted the old SA and the tunnel went down until it was negotiated again. It keeps the old SA for up to
  two minutes now, so two SAs to one peer are normal for that long. Meanwhile it sends no liveness check to that peer.
- When both ends rekeyed at once and the delete of the old SA got lost, the tunnel went down about 90 seconds
  later. Now the new SA takes over.
- The first fix works on the router that answers a rekey, the second on the one whose own request stays
  unanswered. Either can be either end: upgrade both.

### EVPN multihoming: starts and changes of the forwarder

**Changed after 0.3.0.** Nothing is translated and no command changed.

- A router whose start takes longer than `delay-restore` waits for BGP and the IGP before it serves its Ethernet
  segments, as one that starts quickly did already. Over MPLS it also waits for labelled paths to the
  other PEs if somebody else serves the segment. A minute is the limit, as before.
- Type 1 routes per VNI or instance carry the Layer 2 Attributes community, which says who the designated
  forwarder is. A new forwarder waits for it. An older release ignores the community and does not send it:
  until all VTEPs of a segment are upgraded, a change of the forwarder is as it was.

### WireGuard mesh: renewed certificates, join tokens, revocation lists

Configurations, keys and certificates from before work unchanged, and nothing new is on without a line for it. But
a router from before [refuses a certificate that an issuer has renewed](wg-mesh.md#certificates-that-renew-themselves), and with it
the site. So **upgrade every router of the mesh before you configure an `issuer`** or make the first join token. Certificates of
the root with `-renew-for` are understood by both. A router from before also ignores
[revocation lists](wg-mesh.md#revoke-a-certificate): type `trust revoke serial N` there until it is upgraded.

After a downgrade a router uses the certificate that was imported (the renewed one is a file of its own); it needs a new one of the
root if that has ended.

### WireGuard mesh: what a restart keeps

The mesh has one more file beside its configuration, `wg-paths.json`. A damaged `wg-mesh-state.json` does not stop the mesh
any more: a file that cannot be read is renamed to `FILE.damaged` ([wg-mesh.md](wg-mesh.md#verify-operation)). Files from before are read as they
are, and routers of both versions work together. A downgraded router ignores the new file.

### WireGuard mesh: discovery inside the tunnel

The mesh used to find its sites over a BGP session on the open Internet, with a second session inside
WireGuard for the VPN routes. Now a site [enrolls](wg-mesh.md#configure-the-routers) with its anchor in one
encrypted datagram, and one session inside WireGuard carries both. The mesh makes it by itself.

Old configurations load. A neighbor or a peer group with `tunnel-encapsulation wireguard` and without
`transport overlay` is **ignored**: it neither dials nor accepts, so nothing goes out in clear. The log and
`show wireguard mesh` name each one. To finish the change:

1. Upgrade all anchors and sites. A mesh of both versions does not work.
2. Open UDP 51819 to the anchors (`enrollment port`). TCP 179 is needed no more.
3. Remove the mesh's neighbors, peer groups and listen ranges, those for the VPN routes too. If the
   neighbor for the VPN routes stays, it takes the place of the automatic session. Then it must carry the
   sites as well: activate it in the unicast family of the site IDs, with `tunnel-encapsulation
   wireguard send receive`.
4. Remove routes that were there only for the old discovery session, such as `nexthop-vrf` routes to
   the anchors.

An ordinary neighbor of an anchor no longer gets the site routes.

### OSPF through the firewall

**Fixed in 0.4.0.** Under `input-policy drop` or a WAN zone, the router accepts what its own configuration
needs. It did so for OSPF only on interfaces with an `ip ospf N area` line. Interfaces that a `network` statement
selects are included now, so an adjacency that the firewall kept down can come up after the upgrade. Use
`passive-interface` where you do not want one.

### Peer groups in VRFs

**New in 0.10.0.** Earlier releases accepted `neighbor ADDRESS peer-group NAME` under `address-family
ipv4|ipv6 vrf NAME`, ignored it, and lost the line when they saved. They refused the lines that define a
group there, so an old configuration names at most a group that its VRF does not have.

Such a configuration loads, and the neighbor runs on its own settings, as before, also when the default
instance has a group of that name: groups [belong to a VRF](routing.md#peer-groups-in-a-vrf). Now the line stays
in the configuration, and the log says once per start or change `bgp peer group or template without
effect` with the neighbor and the group. **As soon as you define the group in the VRF, those
neighbors inherit from it**: a password, a filter or a timer they did without until then. Look for the
warning first, and remove memberships that you do not want.

Also changed for neighbors in a VRF:

- A setting typed in one address family of the VRF that the neighbor also has in the other one (`password`,
  `timers`, `description`, ...) replaces it in both. Before, the value in the block read last won, and a change
  in the other one had no effect.
- `inherit peer-session` and `inherit peer-policy` work there. In JSON, `inherit_peer_session` and
  `inherit_peer_policy` of a neighbor in a VRF were accepted and ignored; now they apply if the template exists
  and fits, and are named in the same warning if not.
- Under `input-policy drop`, the BFD rules of a neighbor in a VRF no longer follow a peer group of the default instance.

### Static routes leaked between VRFs

**Changed after 0.12.0.** A VRF's static routes reach the VRFs that import its route targets only when
its BGP has them (`redistribute static`, `network`) or with the new line `export static` in the VRF's
definition. Before, all of them did, and a static default could take the place of the importing VRF's own.

A configuration saved by an older release keeps its meaning: when it is loaded, every VRF whose static
routes another VRF would lose gets `export static`, and the log names them
(`configuration of an older release: static routes go on leaking to other VRFs`). The next save writes the
line. Look at those VRFs, and enter `no export static` where the leak was not wanted; an import map that
only kept the default route out can go then. The same happens with a file or an archived revision that is
loaded as a whole (`configure replace`, rollback) and with JSON without `export_static`. Lines typed or
merged into the running configuration follow the new rule. The running configuration shows
`no export static` where static routes are held back, so a configuration saved by this release is never
taken for an older one. A release up to 0.12.0 does not know the line: remove it before going back.

# Upgrading without an outage

There are four ways to change a running router, from the smallest interruption to the largest.
Which one fits depends on what changes:

| What changes | Command | Traffic |
|---|---|---|
| The router software | [`reload live`](#new-router-software-reload-live) | goes on, except for [what starts again](#new-router-software-reload-live); the lab loses no packet |
| A fix inside the running kernel | [`install patch`](#kernel-fixes-live-patches) | goes on |
| The kernel or anything else of the image, with a second router beside this one | [`system mode maintenance`](#a-new-kernel-with-two-routers), then `reload` | moved to the other router first |
| The same with one router | [`reload fast`](#a-new-kernel-with-one-router-reload-fast) | stops while the new kernel starts |

**One router cannot start another kernel version without an interruption.** The kernel forwards
the packets, and there is only one. Live patches fix functions of the kernel that runs; they
cannot turn it into another version. If no outage at all is allowed, use two routers.

## New router software: `reload live`

```
router# install http://192.0.2.10/bgprouter.upg
router# reload live
router# show reload live
```

`install` writes the image into the other slot, as for every [upgrade](upgrades.md). `reload live`
takes the router software out of that image and starts it in place of the running one. The kernel,
the libraries and the other programs of the image stay as they are until the next `reload`, which
boots the new slot on trial as usual. Without an installed image `reload live` starts the
installed version of the software again.

What happens:

1. The new version reads the running configuration, saved or not, and says whether it can take
   over. If not, nothing has changed, and the command says why.
2. The old process writes down what the neighbors would miss and becomes the new one. It takes
   nothing down: routes, interfaces, firewall rules, NAT and eBPF programs stay in the kernel,
   which goes on forwarding.
3. The new process brings the kernel in line with the configuration. For one to two seconds
   no routing protocol answers.
4. The new version is on trial for up to two minutes from the moment the router runs. When it is
   healthy for half a minute it becomes the installed one. When it is not, or crashes, the old
   version comes back. `show reload live` says which.

The trial in detail:

- Healthy means that every component works which worked before. One that already failed under
  the old version does not count, even when it now fails for another reason.
- A new version that cannot start the router goes back at once.
- One that hangs goes back by itself: when a single step of its start takes longer than three
  minutes, or when the running router has not been judged after three. A start with many steps
  may take as long as it needs. After a hang the BGP sessions start again, because their state
  is lost with the version that hung; the routes stay in the kernel.
- A change of the configuration that restarts the whole router begins the trial anew.
- Another `reload live` is refused until the trial is over.

CLI and web sessions end and can log in again at once.

| Part | During `reload live` |
|---|---|
| Static and connected routes, VRFs, switching, VLANs, firewall, NAT, QoS | untouched |
| GRE, WireGuard and VXLAN tunnels, EVPN | untouched |
| BGP sessions, also with neighbors from `bgp listen range` | handed over; the neighbor sees no reset |
| BFD sessions | handed over; the neighbors are [asked for patience](#bfd) first |
| OSPF, OSPFv3 and IS-IS, also in VRFs and with sham links | restart gracefully, with or without `nsf ietf` here; needs a neighbor that [helps](#routing-protocols-other-than-bgp) |
| EIGRP, Babel, RIP and RIPng, also in VRFs | go on where they were; the neighbors [notice nothing](#routing-protocols-other-than-bgp) |
| LDP sessions and every MPLS label this router gave out | [handed over](mpls.md#live-upgrade); labelled traffic goes on |
| VRRP master, active HSRP router | keeps its addresses, without an election |
| IPsec: protected tunnels, GRE, DMVPN, crypto maps, VPN clients | handed over with their keys; no peer notices ([ipsec.md](ipsec.md#live-upgrade)) |
| PPPoE client and server sessions | go on, except on a server whose users AAA method lists admit; the client's [default route](home-router.md#pppoe) too |
| VPN and labeled routes whose way to the next hop comes back late (an LDP, OSPF or IS-IS neighbor that started again) | the old route [forwards until then](routing.md#routes-that-wait-for-a-path) |

**What starts again.** The command warns before it begins when the configuration has one of these:

- VPP. It ends with the router software, so its ports lose traffic until it is back.
- RSVP-TE.
- The engine of [intrusion detection](intrusion-detection.md). Until it has loaded its signatures,
  inspected traffic passes without inspection, or is dropped with `fail close`.
- LDP, RIP, EIGRP, Babel and the IGPs in VRFs, when the other version is 0.12 or older: also on the
  way back to one.
- IPsec, when the other version cannot take it over (the command says so) or the previous one hung:
  the tunnels are negotiated again. Their traffic waits, and is never sent in clear. [GETVPN](getvpn.md)
  always begins again.
- L2TP version 2 sessions, and all sessions of a PPPoE server with
  [AAA method lists](aaa.md#ppp-users): the users dial again.
- NAT64, 464XLAT, MAP, DS-Lite and 6rd. Their interfaces are made again. Connections through
  stateful NAT64 must be opened again.
- Pseudowires and VPLS (their LDP sessions and labels stay, the devices are made again), EVPN over MPLS or SRv6, EVPN multihoming, vPC, MACsec, LISP, segment routing
  over IPv6 with OSPFv3 (with IS-IS it goes on, [policies](segment-routing.md#policies-over-srv6) included), spanning tree, ring protection, port access control, subscriber sessions and multicast
  routing. These are not measured yet; expect a gap of some seconds.
- BGP sessions with a neighbor that does not support route refresh, with outbound route filters,
  or of the WireGuard mesh and the mDNS relay, and those whose settings changed since they came up
  in a way that only a new session applies, such as the hold time. With graceful restart on both
  ends the neighbor keeps the routes meanwhile.
- What depends on BFD, when a BFD neighbor does not confirm a longer detection time.

A BGP neighbor must also take the updates that wait for it within 3 seconds, so that no withdrawal
is lost. The session of one that reads more slowly starts again. The log says so with
`live upgrade: session not handed over`; `live upgrade: the session of the previous process does
not go on` comes from the new version, when it negotiates the session differently.

The new version announces its routes again and then withdraws what it no longer has: once the
neighbor has sent nothing for 5 seconds, or, for one that never stops, after a minute. It first
waits for the routes of every BGP neighbor, in every VRF (at most `bgp graceful-restart select-defer-time`) and
for the IGPs.

`reload live` is also refused during a confirmed commit, and for a version whose handover has
another form: use `reload` for that upgrade.

When the new version cannot read the handover, it starts as after a crash: it closes the BGP
sessions it inherited, uses the saved configuration and is not on trial. The log says `the handover
is not readable`, and the next start of the router runs the installed version.

### Afterwards: the next version, or back

`reload live` replaces only the router software in the running slot. `show boot` then shows both:

```
router# show boot
Slot a: 0.13.0  [running, default]  with router version 0.14.0, taken over live
Slot b: 0.14.0  [boots once at the next reload]
```

The next `reload`, or a power failure, starts slot b, with the new kernel and system, on trial. If
that fails, slot a comes back with the router software it has now. You need not do it soon:

- **The next version:** `install` it and `reload live` again, as often as you like. It replaces the one
  that waits in slot b.
- **Back to the version before:** `install previous`, then `reload live` (no outage) or `reload`. Slot b
  no longer boots. The version before reads the running configuration first. If it does not understand
  a line, the command says so and changes nothing: remove that line, save, and try again.
- **Back after the `reload`:** `install previous` starts slot a again, with the router software of its
  own image.

**On 0.12 and older** `install` and `install previous` refuse this state with `trial boot pending or in
progress`. The next version cannot be installed until the one that waits has booted or is given up:

- With an outage: `reload`, wait until `show boot` says `[running, default]` for the new slot, then
  `install SOURCE` and `reload live`.
- Without one, from the Linux shell of the router as root. The first line is for a router started by
  BIOS, the second for UEFI (`ls /sys/firmware/efi` exists). Then continue in the CLI at once:

  ```sh
  extlinux --clear-once /boot && rm /boot/trial
  { printf '# GRUB Environment Block\n'; head -c 999 /dev/zero | tr '\0' '#'; } > /boot/grubenv && sync && rm /boot/trial
  ```

  ```
  router# install SOURCE
  router# reload live
  ```

On the new version there is nothing to repair. It takes the image that waits, also one that an older
version has installed, for what it is. An older version did not note which router software belongs to
the image of the running slot; the new one finds out from the version numbers, and when it cannot (two
or more live upgrades under old versions), `install previous` after a `reload` starts that slot with the router software it has.

### BFD

A BFD neighbor with the default timers takes this router for dead after 900 ms, which is less than
the software needs to start. Before it hands over, the router therefore announces a longer transmit
interval to each neighbor (RFC 5880, section 6.8.3), which makes the neighbor wait at least 10
seconds. The router goes on sending at the usual rate until the neighbor has confirmed. The usual
timers come back 5 seconds after the new version has started, or after 30 seconds when no handover
follows. Meanwhile this neighbor notices a real failure of this router later.

`reload live` waits up to 2 seconds for the confirmations and names each neighbor that gave none.
Nothing helps with a neighbor in demand mode, which decides by itself how long it waits for an
answer. If such a neighbor reports the failure, the BGP sessions, OSPF or IS-IS adjacencies and
static routes that use BFD go down on its side until BFD is up again. Raise its timers, or take
BFD off, before `reload live`.

OSPF exchanges its databases again after the upgrade. A neighbor that ends its BFD session for
that and begins a new one, as bgprouter did before 0.4.0, makes the adjacency go down for some
seconds. Upgrade such neighbors first, or take BFD off the OSPF interface.

Versions up to 0.12.0 sometimes do not take over one of several BFD sessions that were handed to
them. About six seconds after the switch the neighbor then sees that session go down, and with it
possibly the others to the same address: static routes and BGP lose traffic for some seconds, OSPF
for up to a hello interval more. The version that starts decides this, so an upgrade from 0.12.0 to a
newer one is not affected, but going back to 0.12.0 during the trial, or restarting it with
`reload live`, is.

### Routing protocols other than BGP

**OSPF, OSPFv3 and IS-IS** ask their neighbors to keep the routes while they start, as in a
[graceful restart](routing.md#igp-graceful-restart). `reload live` always does this; `nsf ietf` is only
needed for other restarts, and VRFs do not have it. The neighbor must help: bgprouter does by
default, FRR needs `graceful-restart helper enable` under `router ospf` and `router ospf6`, and
`capability opaque` under `router ospf`: without that it never sees the request and drops its
routes for a moment. FRR also stops helping when a network changes meanwhile, unless it has `no
graceful-restart helper strict-lsa-checking` (`router ospf`) and `graceful-restart helper
lsa-check-disable` (`router ospf6`). FRR's IS-IS cannot help, so its routes through this router are
lost for some seconds.

**EIGRP, Babel, RIP and RIPng** have no such request. The old process hands over what it knows:
neighbors, sequence numbers, learned routes with the time they have left, and what it told whom. The new
one continues there, and the neighbors see one hello or update that comes a little late. Nothing
needs to be configured. What to know:

- The hold time of a neighbor must be longer than the router needs to start, one to two seconds on
  most machines. All defaults are. With BFD see [above](#bfd).
- A route that disappears meanwhile, or that a neighbor did not confirm, leaves the kernel after the
  same time as without the upgrade.
- The log says `live upgrade: routes confirmed` for each instance, 5 seconds to a minute after the start.
- `live upgrade: starting anew`, with the reason, means that an instance could not use the handover, for
  example because its router ID is another one. Its neighbors see a restart. Its old routes forward
  for up to 30 seconds more; Babel's are removed at once, because they could make a loop.
- When an older version comes back or is started that does not know this handover, these protocols start
  again as they did before. The same happens after a version that hung.

Routes that one protocol redistributes from another stay announced until the other one has
them again, for 4 minutes at most.

## Kernel fixes: live patches

A live patch replaces functions of the running kernel, using the kernel's own livepatch
mechanism. It is meant for security fixes that cannot wait for the next restart.

```
router# install patch http://192.0.2.10/fix-1.klp
router# show install patch
router# install patch remove fix-1
```

- A patch fits exactly one kernel build. The router refuses any other.
- It needs a signature by a trusted key as soon as the router has one, as images do
  ([upgrades.md](upgrades.md#signed-images)). `install patch SOURCE unverified` overrides that.
  A patch is code that runs in the kernel: treat it like an image.
- The kernel moves one task after the other to the new functions. If that is not complete after
  60 seconds, the patch is taken back.
- A new patch is on trial for two minutes. It is taken back when the kernel reports an error or
  the router is not healthy. After a crash or restart during the trial it is not loaded again.
- A proven patch is loaded at each start with the same kernel. After three starts that did not
  last it is given up; planned restarts do not count. With another kernel it stays unused: the new image should have the fix.

### Make a patch

Keep `vm/out/linux-lts-dev-*.apk` of every image you roll out. It belongs to that image's kernel,
and Alpine's servers keep only the newest one.

```sh
KERNEL_DEV=linux-lts-dev-6.x.apk bash vm/livepatch.sh fix-1 path/to/source "what it fixes"
bash vm/sign.sh KEYFILE vm/out/fix-1.klp
```

The source is a directory with one C file of a livepatch module, like
[lab/liveupgrade/patch](../lab/liveupgrade/patch/version.c), or a finished module. The kernel's own
`klp-build` makes such a module from a source patch; it needs the kernel's sources and a full build.

**Not every fix can be a live patch.** Changed data structures, start-up code, and functions that
are always in use on some task cannot be replaced safely. Try a patch on a test machine first: the
trial catches a crash, not a wrong result.

## A new kernel with two routers

With a second router that can carry the traffic, move the traffic there first:

```
r1(config)# system mode maintenance
r1(config)# end
r1# show system mode             ! wait until nothing is listed under "Still"
r1# write memory                 ! so that r1 comes back without taking traffic
r1# install http://192.0.2.10/bgprouter.upg
r1# reload
r1# show boot                    ! after the restart: the new version is running
r1# show ip bgp summary          ! the neighbors are back
r1(config)# no system mode maintenance
r1(config)# end
r1# write memory
```

Then do the same on the other router. In maintenance mode the router goes on forwarding, but asks
everybody to use other paths:

| Protocol | What it does |
|---|---|
| BGP | graceful shutdown (RFC 8326): the community on what it sends, the lowest local preference |
| OSPF, OSPFv3 | the highest metric for its links, and for summaries and external routes of OSPFv2 |
| IS-IS | the overload bit |
| VRRP, HSRP | the lowest priority |

The configuration itself does not change: only the line `system mode maintenance` is added, and
without it everything is as before.

- The VRRP backup takes over because it preempts by default. **HSRP needs `standby N preempt` on
  the other router**; without it, the active router stays active until it restarts.
- Static routes, RIP, EIGRP and Babel have no such signal. `show system mode` lists what still
  brings traffic here.
- A BGP neighbor must honour the `GRACEFUL_SHUTDOWN` community. Its operator decides that.
- NAT connections survive the move only with [conntrack synchronisation](ha.md).

## A new kernel with one router: `reload fast`

`reload fast` starts the next kernel directly from the running one (kexec), without the firmware
and the boot loader. The kernel is read into memory while the router still forwards. The outage is the
start of the kernel and of the router software. How much shorter this is than `reload` depends mostly on the
machine's firmware: a server that tests its memory for minutes gains minutes, a VM only seconds.

After `install`, it starts the new slot on trial, as `reload` does. If the new kernel crashes, the
machine restarts through the boot loader into the old version.

The kernel must have been started with `kexec_load_disabled=0`, because Alpine's kernels refuse kexec
otherwise. New images and installations have it in their boot menu. On an older one the first
`reload fast` adds it, changes nothing else, and asks for one normal `reload`.

Some devices do not come up after a kexec, because the firmware has not reset them. Try it once in a
maintenance window; `reload` always works.

## Tests

- `bash lab/scenarios/run.sh live-upgrade` replaces the software while hosts send a ping every 10 ms
  over each kind of path. `reload live` must lose none.
- `bash lab/livedv/verify.sh` does the same with FRR, babeld and BIRD as neighbors, for every protocol
  that is handed over or helped, and with a return to the old version.
- `bash lab/liveupgrade/vm.sh` does it in the VM image, with a live patch, `reload fast` and `reload`,
  and prints the longest outage of each. See [operations.md](operations.md#live-upgrade-lab).

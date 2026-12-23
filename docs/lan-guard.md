# Protection against rogue hosts on the LAN

A host on a switch port can answer DHCP requests, claim the gateway's address with ARP or
neighbor discovery, send from somebody else's address, or advertise itself as the IPv6
router. The commands here stop that at the port, as the features of the same names do on
IOS:

| Feature | Stops | Needs |
|---|---|---|
| DHCP snooping | DHCP servers on ports that are not trusted, forged and flooding clients; learns which address belongs to which port | – |
| Dynamic ARP inspection | ARP that claims another host's address | DHCP snooping, or static bindings |
| IP source guard (`ip verify source`) | IPv4 packets from an address that is not the port's | DHCP snooping |
| RA guard | router advertisements and redirects from hosts | – |
| DHCPv6 guard | DHCPv6 servers on host ports | – |
| ND inspection | neighbor discovery that claims another host's address | – (learns by itself) |
| IPv6 source guard | IPv6 packets from an address that is not the port's | – (learns by itself) |

Everything is off by default. It works on the ports of the switch (`switchport`, per VLAN,
access and trunk) and of bridge groups, whether the frames are bridged or addressed to the
router. A frame is judged where it enters.

Who may use a port at all is another matter: [802.1X and MAC authentication](dot1x.md).
The guards see and learn from authorized hosts only.

- [Quick start](#quick-start)
- [Turning it on in a running network](#turning-it-on-in-a-running-network)
- [Commands](#commands)
- [Bindings](#bindings)
- [What is refused, exactly](#what-is-refused-exactly)
- [Show and clear](#show-and-clear)
- [Differences from IOS, and limits](#differences-from-ios-and-limits)
- [How it works](#how-it-works)

## Quick start

VLAN 10 has hosts on `eth2` to `eth4`; the router is its DHCP server and gateway. `eth4` has
a printer with a fixed address:

```
ip dhcp snooping
ip dhcp snooping vlan 10
ip arp inspection vlan 10
ip source binding 0200.0000.0009 vlan 10 10.10.0.9 interface eth4
!
vlan configuration 10
 ipv6 nd raguard
 ipv6 dhcp guard
 ipv6 nd inspection
!
interface eth2
 ip dhcp snooping limit rate 15
 ip verify source port-security
 ipv6 source-guard
```

The router itself needs no trust: its own DHCP answers and advertisements do not enter
through a port. A port that leads to another DHCP server, router or switch does:

```
ipv6 nd raguard policy UPLINK
 trusted-port
ipv6 dhcp guard policy UPLINK
 trusted-port
ipv6 nd inspection policy UPLINK
 trusted-port
!
interface eth1
 ip dhcp snooping trust
 ip arp inspection trust
 ipv6 nd raguard attach-policy UPLINK
 ipv6 dhcp guard attach-policy UPLINK
 ipv6 nd inspection attach-policy UPLINK
```

## Turning it on in a running network

ARP inspection and source guard refuse what has no binding, and a network that is already
running has hosts without one:

- **Clients of the router's own DHCP server** are bound within seconds from its leases and
  the switch's MAC table.
- **Clients of another DHCP server** are bound when they renew, at the latest after half
  their lease time.
- **Hosts with a fixed address** never are: they need `ip source binding` or an ARP access
  list, and so do routers and servers.
- **IPv6 hosts** are bound by their first neighbor discovery message, usually within
  seconds.

So turn it on in **monitoring mode** first. Everything is learned, counted and logged, and
nothing is dropped:

```
first-hop-security monitor vlan 10
ip dhcp snooping
ip dhcp snooping vlan 10
ip arp inspection vlan 10
```

Wait at least one lease time, then look at `show first-hop-security violations`: each line
is a host that enforcement would cut off (*passed* in the column *Action*). Trust the port,
add a binding, or remove the culprit. When the list stays empty after
`clear first-hop-security counters`, enforce with `no first-hop-security monitor vlan 10`.

## Commands

Lists of VLANs add up, as on IOS: `ip dhcp snooping vlan 20` after `vlan 10` guards both,
and `no ip dhcp snooping vlan 10` takes one out. `bridge LIST` in place of `vlan LIST` names
bridge groups.

### DHCP snooping

| Command | Effect |
|---|---|
| `ip dhcp snooping` | The main switch. Nothing is snooped without it. |
| `ip dhcp snooping vlan\|bridge LIST` | Where. Both lines are needed. |
| `no ip dhcp snooping verify mac-address` | Accept client messages whose hardware address is not the frame's source address (checked by default). Needed behind wireless bridges that rewrite addresses. |
| `ip dhcp snooping information option allow-untrusted` | Accept client messages with option 82 or a relay address on untrusted ports: from a switch or relay further down. |
| `ip dhcp snooping trust` (interface) | A DHCP server, or the way to one, is on this port. |
| `ip dhcp snooping limit rate N` (interface) | At most N DHCP client messages a second (1-100000); more are dropped. |

### ARP inspection

| Command | Effect |
|---|---|
| `ip arp inspection vlan\|bridge LIST` | ARP must agree with a binding: sender address and sender MAC. |
| `ip arp inspection trust` (interface) | Not on this port. |
| `ip arp inspection limit rate N [burst interval S]` (interface) | At most N ARP packets a second, measured over S seconds (1-15, default 1). |
| `ip arp inspection validate [src-mac] [dst-mac] [ip [allow zeros]]` | Also: sender MAC equals the frame's source; target MAC of a reply equals its destination; no `0.0.0.0`, `255.255.255.255` or multicast address. `allow zeros` accepts probes (sender `0.0.0.0`), which Windows and others send before they use an address. |
| `arp access-list NAME` | Entries `permit\|deny ip SENDER mac SENDER`, each `any`, `host X` or `X WILDCARD`. |
| `ip arp inspection filter NAME vlan\|bridge LIST [static]` | The list decides first; what it does not mention goes on to the bindings, with `static` it is refused. |

```
arp access-list SERVERS
 permit ip host 10.10.0.9 mac host 0200.0000.0009
 permit ip 10.10.1.0 0.0.0.255 mac any
!
ip arp inspection filter SERVERS vlan 10
```

### IPv4 source guard and static bindings

| Command | Effect |
|---|---|
| `ip verify source` (interface) | IPv4 packets only from addresses bound to this port. DHCP itself passes. |
| `ip verify source port-security` (or `mac-check`) | The source MAC address must match the binding too. |
| `ip source binding H.H.H vlan\|bridge N A.B.C.D interface IF` | A host with a fixed address. |

As on IOS source guard is inactive on a port that DHCP snooping trusts and in VLANs without
snooping; `show ip verify source` says `inactive-trust-port` or `inactive-no-snooping-vlan`.

### IPv6

Each guard is attached to a port, or to VLANs under `vlan configuration LIST`; the port's
own line wins. The bare command attaches the strictest form (the policy called `default`,
which may also be defined), `attach-policy NAME` a policy:

| Command | Policy (`... policy NAME`) |
|---|---|
| `ipv6 nd raguard` | `device-role host\|router`; `trusted-port`; for routers: `hop-limit minimum\|maximum N`, `managed-config-flag on\|off`, `other-config-flag on\|off`, `router-preference maximum high\|medium\|low` |
| `ipv6 dhcp guard` | `device-role client\|server`, `trusted-port` |
| `ipv6 nd inspection` | `trusted-port`, `limit address-count N` (addresses one port may hold, default 256) |
| `ipv6 source-guard` | `trusted`, `permit link-local` |
| `ipv6 neighbor binding vlan\|bridge N X:X::X interface IF H.H.H` | (global) a fixed binding |

`device-role router` accepts advertisements that match the policy, so a compromised or
misconfigured router cannot, say, switch the LAN to DHCPv6 or make itself preferred.

### Monitoring mode

`first-hop-security monitor` for everything, or `first-hop-security monitor vlan|bridge
LIST`. This is an addition; IOS has no such mode.

## Bindings

A binding says: this address belongs to this MAC address on this port. The sources, in
`show ip dhcp snooping binding` and `show ipv6 neighbors binding`:

| Type | From | Lifetime |
|---|---|---|
| `static` | the configuration; never replaced | infinite |
| `dhcp-snooping` | a trusted server's (or this router's) answer to a client | the lease |
| `dhcp-server` | a lease of the router's own server that was there before snooping | the lease |
| `dhcpv6`, `dhcpv6-pd` | addresses and delegated prefixes from DHCPv6 answers | the valid lifetime |
| `nd` | the first host to use an IPv6 address (RFC 6620) | 24 hours after its last message |

**First come, first served:** an IPv6 address belongs to whoever uses it first. Another MAC
address can take it over when the owner's port has lost its link, when the claim comes from
a trusted port, or when the owner has been silent for 24 hours. The router's own addresses
can never be claimed. Bind important hosts (servers, other routers) statically, or a host
that is there first can take their address while they are off.

**Moving to another port:** ARP inspection does not look at the port, so a host that moves
keeps its ARP. Source guard does, so it needs a DHCP exchange on the new port, which clients
make when their link comes up. An IPv6 address moves with the next neighbor discovery
message of the same MAC address.

**Restarts:** the table is saved in `/var/lib/bgprouter/lan-guard-bindings.json` within a
second of every change. After a restart every binding is good for at least half its lease,
because a client may have renewed while nobody was listening. While the daemon is down after
a crash, or restarts, the kernel goes on enforcing with the bindings it has; a client that
gets a *new* address in that time has to wait for the daemon. An orderly stop
(`rc-service bgprouter stop`) takes the guard off the ports: they are then unprotected, not
cut off. On a system whose `/var/lib` does not survive a reboot, clients of an external DHCP
server have no binding until they renew.

## What is refused, exactly

The reasons as `show first-hop-security statistics` and the log name them:

| Reason | Meaning |
|---|---|
| DHCP server message on an untrusted port | Anything to UDP port 68, or a BOOTP reply to port 67 |
| DHCP client address is not the source MAC | `verify mac-address` |
| DHCP message with a relay address or option 82 | without `information option allow-untrusted` |
| DHCP release or decline of another host's address | the address is bound to another MAC address or port |
| malformed or fragmented DHCP message | also options hidden in the `sname` and `file` fields |
| DHCP rate limit, ARP rate limit | |
| ARP without a matching binding, ARP denied by an access list, invalid ARP | |
| source IP address without a matching binding | |
| router advertisement or redirect | |
| DHCPv6 server message on an untrusted port | |
| neighbor discovery message without a matching binding | also a link-layer address option that is not the sender's |
| source IPv6 address without a matching binding | |
| IPv6 headers that hide or fragment a guarded message | see below |
| second VLAN tag or LLC/SNAP header | IP or ARP packed so that a check might miss it; some systems accept it |

**Evasion (RFC 7113, RFC 6980):** the guards follow up to eight IPv6 extension headers. A
packet whose first fragment ends before the upper-layer header, or that has more headers, is
refused, as is fragmented neighbor discovery. Later fragments pass: without the first they
are worthless. Priority tags (VLAN 0) and the port's own VLAN tag are seen through.

Not refused: duplicate address detection (`::` as source), ARP probes (unless `validate ip`
without `allow zeros`), and, under `ipv6 source-guard`, ICMPv6 from `::`.

## Show and clear

```
router# show ip dhcp snooping binding
MacAddress      Address      Lease(sec)  Type           Domain   Interface
0200.0000.0001  10.10.0.100  3412        dhcp-snooping  vlan 10  eth2
Total number of bindings: 1
router# show first-hop-security
Interface  Domain   Mode     Refused  Guards
eth1       vlan 10  trusted  0        -
eth2       vlan 10  enforce  17       dhcp-snooping arp-inspection verify-source ra-guard
router# show first-hop-security violations
Last seen            Interface  Domain   MAC             Address    Frames  Action   Reason
2026-12-20 10:14:02  eth2       vlan 10  0200.0000.0003  10.10.0.1  17      dropped  ARP without a matching binding
```

| Command | Shows |
|---|---|
| `show ip dhcp snooping [binding \| statistics]` | State and ports; bindings; refused messages |
| `show ip source binding [interface IF]` | IPv4 bindings, static ones included |
| `show ip arp inspection [statistics]` | Checks and ports; refused ARP |
| `show ip verify source [interface IF]` | What each port may send from (`deny-all`: nothing is bound) |
| `show ipv6 neighbors binding [interface IF]` | IPv6 bindings |
| `show first-hop-security [violations \| statistics \| policies]` | All guards per port; refused frames by host; per reason; IPv6 policies |
| `clear ip dhcp snooping binding *\|A.B.C.D\|interface IF` | Forget learned bindings: the host is cut off until its next DHCP exchange |
| `clear ipv6 neighbors binding *\|X:X::X\|interface IF` | The same for IPv6 |
| `clear first-hop-security counters` | Counters and violations |

Each kind of refused frame (reason, port, MAC address, IP address) is logged at most once a
minute with the number of frames, and at most ten lines a second in all.

## With port security on the same port

The guard sees a frame first, [port security](layer2.md#port-security) what the guard lets
through. A frame the guard drops is counted here, takes no place among the port's secure
addresses and is no port security violation. So with `ip verify source port-security`, IPv4
from an unknown MAC address does not err-disable a port with `violation shutdown`; other
frames from that address do.

## Differences from IOS, and limits

- **Rate limits drop** what is over the limit and count it. IOS shuts the port down
  (err-disable), which lets one device cut off everybody behind the same port. IOS also has a
  default ARP limit of 15 per second; here there is none.
- Option 82 is not inserted into client messages (IOS does so by default). The router's own
  relay agent can add it: [dhcp.md](dhcp.md).
- `ip dhcp snooping database URL` does not exist: the table is always saved locally.
- The first IPv6 message of a host that has no binding yet may be refused, because the
  daemon learns from the same message; the host repeats it. Hosts that check their address
  first (duplicate address detection, the norm) are bound before that.
- A port whose device disappears and comes back returns to its bridge by itself
  ([layer2.md](layer2.md#ports-that-disappear-and-come-back)) and gets its guard within about
  a second. Frames in that second are not judged.
- Static bindings have the VLAN and the port, as on IOS; there are no bindings without a port.
- A device that sends from one IPv6 address with changing MAC addresses (a VRRP or HSRP
  router with physical addresses, some load balancers) belongs on a port with a trusted
  policy.
- Frames with a second VLAN tag are refused in guarded VLANs: do not guard VLANs that carry
  customer tags.
- Tagged frames on bridge-group ports, and VXLAN tunnels (EVPN) that are ports of a guarded
  bridge, are not judged: a guard protects against the hosts on this router's own ports.
- At most 65536 bindings, 4096 IPv6 addresses per port, 1000 ARP access list entries in use.
- **VPP** (`dataplane vpp`): switch and bridge-group ports are forwarded by the kernel
  (`show dataplane`: *switchport*, *bridge-group*), so everything here applies unchanged.

## How it works

One eBPF program sits on the tc ingress of each guarded port, before the bridge
([languard_bpf.go](../languard_bpf.go)). The nftables bridge family, which port security and
port access lists use, cannot do this: the checks compare fields of a frame with each other
(DHCP hardware address or ARP sender with the source MAC), walk DHCP options and extension
headers, and need frames with odd encapsulations. The program also works on kernels without
that family.

The program looks up the port and VLAN in a map, then the claimed address in the binding maps.
Only learning is in the daemon ([languard_bind.go](../languard_bind.go)): packet sockets with
a filter receive the DHCP and neighbor discovery messages of guarded VLANs, a DHCP client's
port is taken from its request, and the answer makes the binding. The OFFER already makes a
provisional one (30 seconds), so that a client's first packets after the ACK do not race with
the daemon. The kernel never expires a binding by itself; the daemon does, so a daemon that
is away does not cut hosts off one by one.

If the kernel refuses the program (no eBPF or `clsact`), the router runs without the guard,
logs `lan guard not enforced`, and the show commands start with `% Not (fully) enforced`.

Tests: `languard_test.go` runs whole LAN scenarios through the program in an eBPF
interpreter; `languard_linux_test.go` (root) repeats every frame in the kernel and compares.
Lab: `bash lab/languard/verify.sh` in the private Docker daemon, `bash lab/languard/vm.sh` in
the VM image: real DHCP clients and an attacker ([lab/languard](../lab/languard)).

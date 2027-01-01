# VPP dataplane (DPDK)

By default the Linux kernel forwards packets, and bgprouter programs it over netlink.
With `dataplane vpp`, [FD.io VPP](https://fd.io) forwards instead, for the ports you
hand to it. VPP takes a NIC away from the kernel with DPDK and forwards in user space,
with poll-mode drivers and vector processing. This is **experimental** and **off by
default**.

The routing protocols do not change. Each port gets a TAP *mirror* in Linux with the
port's name (VPP's `linux-cp` plugin), and bgprouter, OSPF, IS-IS, BGP, LDP, BFD and the
services use that mirror as an ordinary kernel interface. **bgprouter is the only writer
of VPP's state:** it writes every route the RIBs install, the ports' VRF tables,
addresses and MTUs, and the MPLS labels to VPP over VPP's binary API, next to the
kernel.

```
     bgprouter: OSPF, IS-IS, BGP, LDP, BFD ─► RIBs (default and VRFs), label table
        │ kernel sockets                       │ netlink           │ binary API (api.sock)
        │                                      ▼                   ▼
   TAP mirror "eth1" ◄── punt / inject ──►  kernel FIB          VPP FIB, MPLS FIB,
        ▲                                                       port tables, addresses
        │ linux-cp pair                                            │
   NIC ══ DPDK ══► VPP "eth1" ───────── forwards in VPP ───────────┘
```

- **Forwarded traffic** stays in VPP: in on a port, through VPP's FIB, out on a port,
  or into a GRE or WireGuard tunnel VPP carries.
- **Traffic for the router itself** (OSPF and IS-IS hellos, BGP, LDP and BFD sessions,
  ARP and ND, ICMP to the router, DHCP) is punted to the mirror and reaches Linux.
- **Traffic the router sends** leaves through the mirror; VPP sends it out of the port.
- **Everything else the kernel dataplane does keeps working** ([parity](#parity-with-the-kernel-dataplane)):
  what VPP cannot forward itself it hands to the kernel, which has the same routes.

## When to use it

Use it to forward more packets per second than the kernel can on the same hardware, on
NICs that DPDK supports. Every feature works with it, but some run at the kernel's speed:
the firewall and NAT put every port in kernel mode, and PPPoE, VLAN subinterfaces,
bridges and PIM put their port in kernel mode ([parity](#parity-with-the-kernel-dataplane)).
A home router behind NAT therefore gains nothing. Leave it off when the kernel is fast
enough: it adds a second dataplane to run and debug.

## Design

### Why bgprouter programs VPP itself

An earlier version let VPP's `linux-nl` plugin copy the kernel's routes, addresses and
neighbours into VPP (and `lcp-sync` the link state). That needs no code in the router,
but:

- **Two writers, no feedback.** linux-nl follows the kernel after the fact, with its own
  rules. A route it does not understand, or one it gets wrong, fails silently: the router
  believes the route is forwarded and cannot report otherwise.
- **Only what the kernel holds.** Labelled routes need a kernel with MPLS, VRF routes
  depend on linux-nl's table mapping, and its netlink socket overflows on large tables
  (it needs a large receive buffer and resyncs when it loses messages).
- **Version drift.** Its options change between VPP releases: VPP 26.10 refuses the
  `linux-nl { rx-buffer-size }` setting that earlier releases needed, and VPP did not
  start.

bgprouter already knows every route, its table, its paths and labels, and the label
table. It writes them to VPP directly, counts what VPP has (`show dataplane vpp fib`),
reports failures per route, and reconciles after a restart. `linux_nl_plugin.so` is
disabled in `startup.conf`, and `linux-cp` runs without `lcp-sync` or `lcp-auto-subint`.

### Punt and inject: linux-cp pairs only

Control-plane traffic must reach Linux. There were two ways:

| | (a) keep linux-cp, pairs only (chosen) | (b) own taps and punt redirects |
|---|---|---|
| Mirror | `lcp create`: a TAP in Linux with the port's name and MAC | a VPP `tap` per port, named and addressed by bgprouter |
| Router's own traffic | linux-cp punts what VPP hands to the host (unicast to the router, ARP/ND copies) to the mirror; bgprouter adds mFIB entries so that link-local multicast reaches the host too | `ip punt redirect` per port and protocol, plus the same mFIB entries |
| Traffic the router sends | linux-cp cross-connects the mirror to the port | an L2 cross-connect (or xconnect feature) per tap |
| Code in bgprouter | none for the path itself | taps, punt rules, cross-connects, multicast entries, restored after each VPP restart |
| Risk | depends on linux-cp's punt path (stable across releases) | every protocol needs a punt rule; a missing one breaks a protocol silently |

Two things lcp-sync used to do fall to bgprouter, and the lab found both:

- **Link-local multicast.** VPP drops multicast that its mFIB has no entry for
  ("Multicast RPF check failed" in `show dataplane vpp errors`), and OSPF hellos
  (224.0.0.5) are such packets. For each port bgprouter adds `(*, 224.0.0.0/24)` and
  `(*, ff02::/16)` with the port as an accepting interface, and a forward-to-local
  path, in the port's table (`ip_mroute_add_del`). linux-cp punts what reaches the host
  to the mirror. ND and the all-nodes groups have VPP's own, more specific entries.
- **Addresses the router learns.** The address a LAN port takes from a delegated prefix
  (`ipv6 address dhcp-pd`) or a [general prefix](tunnels.md#6rd) is set on the mirror and in
  VPP, and leaves both when the prefix is withdrawn or expires, so such a port is forwarded
  by VPP. After a VPP restart the new mirrors get these addresses, and the uplink its DHCP
  address, back at once with the rest of their lifetimes, not at the next renewal.
- **The mirror's link state and MTU.** linux-cp creates the mirror down, with the MTU VPP
  reports for the port (9000 for an af-packet port). bgprouter brings each mirror up
  after every VPP start, and gives each port, in VPP and on the mirror, its configured
  `mtu`, or 1500. A mirror with a larger MTU than its neighbours leaves OSPF stuck in
  ExStart/Exchange (the DD packets carry the MTU).

linux-cp's pair code is the part of the plugin that does exactly this, and it changes
little between releases; its syncing (linux-nl, lcp-sync) is what we replaced. (b) would
re-implement the same path with more VPP objects to create and restore, for no
forwarding gain. bgprouter creates the pairs in VPP's startup script (`lcp create`), so
a VPP that restarts has its mirrors back before bgprouter reconnects.

### Neighbours

VPP resolves ARP and ND itself on its ports, and answers for the router's addresses.
bgprouter programs one kind of neighbour: the static entries of each table's
[door](#parity-with-the-kernel-dataplane). The kernel keeps its own neighbour table on the
mirrors for the router's own traffic, and for what VPP hands it. The two are
independent, as on any router with a separate forwarding plane.

Two things about an `af-packet` port follow from its device staying in the kernel:

- **The kernel does not answer ARP on the device** (`ip link set DEVICE arp off`, turned
  on again when the dataplane is removed). The port's address is on the mirror, but Linux
  answers ARP for any local address on every interface. A neighbour then got two answers,
  VPP's and the kernel's with the device's own MAC, and used whichever came last: its
  IPv4 traffic could go through the kernel until the entry expired, and into the main
  table even on a VRF port. IPv6 never had this: Linux answers a neighbour solicitation
  only for an address of that interface.
- **The port's MAC address is the same at every start.** VPP would pick a random one, and
  after a VPP restart every neighbour went on sending to the old address until its ARP or
  ND entry expired (up to about a minute for Linux, hours for some routers). bgprouter
  passes `hw-addr`, a locally administered address derived from the device's name and its
  own MAC. It is not the device's own MAC: the kernel would take the frames too and
  forward them twice. A DPDK port uses the NIC's address, which does not change.

### Talking to VPP: the binary API

bgprouter speaks VPP's binary API over the socket transport (`api.sock`), with a client
written in Go's standard library ([vppapi.go](../vppapi.go), codec in
[vppapi_msg.go](../vppapi_msg.go)):

- A 16-byte frame header (length at bytes 8-11, big-endian), then the message: message
  ID, client index and context for requests; message ID and context for replies. Every
  integer is big-endian.
- The client registers with `sockclnt_create` (ID 15, the one ID known in advance), and
  VPP answers with its message table. Every other message is looked up by `name_crc`, for
  example `ip_route_add_del_b8ecfe0d`. **A VPP whose layout of a message differs has
  another CRC, and bgprouter refuses to connect** (naming the message), rather than
  misread it. The CRCs are those of VPP 26.10; a VPP release that changes one of the
  messages below needs the codec updated.
- Requests are pipelined, 512 at a time, and VPP answers them in order. A dump is
  followed by a `control_ping`, whose reply ends it.
- `lcp_itf_pair_get` is paged: a VPP that has used up its time slice, on a busy machine
  after a single pair, answers EAGAIN (-165) with a cursor, and bgprouter asks again
  from there. (It used to count as a failed connection, which restarted VPP.)

Messages used: `sockclnt_create`/`delete`, `control_ping`, `sw_interface_set_flags`,
`sw_interface_add_del_address`, `sw_interface_set_table`, `sw_interface_set_mtu`,
`sw_interface_ip6_enable_disable`, `ip_table_add_del`, `ip_route_add_del`,
`ip_route_dump`, `mpls_table_add_del`, `mpls_route_add_del`, `mpls_route_dump`,
`sw_interface_set_mpls_enable`, `ip_mroute_add_del`, `lcp_itf_pair_get`,
`sw_interface_set_l2_xconnect`, `ip_neighbor_add_del`, `set_punt`,
`sw_interface_ip6nd_ra_config`, `lcp_ethertype_enable`. Optional, from plugins loaded
only when a tunnel or IS-IS needs them (a VPP without them is not refused, and only the
operation that needs one fails): `lcp_osi_proto_enable`, `lcp_itf_pair_add_del_v2`,
`gre_tunnel_add_del_v2`, `wireguard_interface_create`/`delete`,
`wireguard_peer_add_v2`/`remove`, `wireguard_peers_v2_dump`; for EVPN,
`vxlan_add_del_tunnel_v3`, `bridge_domain_add_del_v2`, `sw_interface_set_l2_bridge`,
`l2fib_add_del`, `l2_fib_table_dump`, `l2_interface_feat_flags_set`, `bvi_create`,
`bvi_delete`, `sw_interface_ip4_enable_disable`; for [Ethernet over MPLS](#ethernet-over-mpls),
`mpls_tunnel_add_del`, `l2fib_flush_int`, `ip_neighbor_dump`.

VPP 26.10's `sw_interface_ip4_enable_disable` turns IPv4 on with `enable=0` (see
[EVPN](#layer-3-vnis-type-5)).

VPP 26.10's `lcp_ethertype_enable` handler applies `htons` to a field the API has already
converted to host order, so bgprouter sends the ethertype byte-swapped; sent as the API
file describes it, VPP answers -7 (invalid value) for LLDP and LACP.

`vppctl` would have been simpler, but it starts a process and parses text for every
command. Measured in the lab against VPP 26.10 (`TestVPPAPILive`, 100 000 /32 routes,
AF_PACKET lab under Docker on WSL2): about 1.4 ms per route through `vppctl` (about 720
routes per second), against about 81 000 routes per second added and 90 000 per second
deleted through the API, and a dump of all 100 000 in 0.24 s. One million routes would
take about 23 minutes through `vppctl`, and about 12 seconds through the API. `show dataplane vpp WORD` still uses `vppctl`, for
VPP's own text output.

### The VPP FIB backend

[vpp_fib.go](../vpp_fib.go) has one object, `vppDP`, that holds what VPP should have,
whether VPP runs or not:

- **Routes.** A tee (`vppTeeFIB`) sits in front of every kernel FIB: the main table and
  each VRF's table. For each route the RIB installs it writes the kernel first, then
  records the route for VPP. Removal goes the other way: VPP first, and the tee waits
  until VPP has done it, then the kernel. This is the order `mplsFwd` keeps for labels.
- **What goes to VPP.** Every path through a VPP port, by the port's VPP interface; a
  path with no interface (a BGP next hop the kernel resolves) as a next hop VPP resolves
  itself, in the same table. Equal-cost paths, IPv6, IPv4 routes with IPv6 next hops,
  and labels (VPN routes, already resolved to their transport by the VRF FIB) go with
  the route. A route through an interface VPP does not forward for (a kernel
  interface, a loopback, a VXLAN or wg-mesh route, a port in kernel mode) is written to
  VPP pointing at the kernel, through the table's door
  ([parity](#parity-with-the-kernel-dataplane)). The subnets of the kernel's interfaces
  are written the same way, so that VPP sends their traffic to the kernel.
- **Ports.** Per port: up, IPv6 enabled, its VRF's table (IPv4 and IPv6, created in VPP
  as needed), its addresses, its MTU (the interface's `mtu`, or 1500), and the mFIB
  entries that hand link-local multicast to the mirror. They come from the configuration
  and are applied live when the `interfaces` and `mtu` units run. A table change removes the port's
  addresses, rebinds it and adds them back, because VPP refuses to move an interface
  with addresses. IPv6 is enabled on a port only after it is in its table, and turned
  off and on again around a table change: enabling IPv6 registers the port on VPP's own
  IPv6 multicast entries (all-nodes, solicited-node) in the table it is in at that
  moment, and they do not follow the port. A port enabled in the wrong table answers no
  neighbour solicitations in its VRF ("Multicast RPF check failed").
- **Writing.** Changes are queued and coalesced by prefix; one goroutine writes them in
  batches of up to 16384, pipelined. A route whose write fails is kept as failed, with
  VPP's error, and written again when it next changes or at the next reconcile.
- **BGP backup paths** ([routing.md](routing.md#backup-paths-pic)). The RIB makes the
  switch and VPP gets the new routes in batches like any others. VPP's own path preference is
  not used, because VPP would not learn of a BFD failure. With `bgp suppress-fib-pending`
  a route counts as installed when VPP has confirmed its batch.
- **Fast reroute** of OSPF and IS-IS ([routing.md](routing.md#fast-reroute)) works the same way,
  and [TI-LFA](routing.md#ti-lfa) with it: VPP gets the repair as a route or label entry with up to 16 labels.
- **Link state of the ports.** The mirror of a port keeps its carrier when the NIC loses its
  link. bgprouter subscribes to VPP's interface events (`want_interface_events`, on a
  connection of its own), and for an AF_PACKET port watches the kernel device behind it
  ([vpp_link.go](../vpp_link.go)). A lost link then switches backup paths and repair paths,
  takes the port and its subinterfaces out of OSPF and IS-IS
  ([routing.md](routing.md#a-link-that-goes-down)), and resets directly connected eBGP sessions
  (`bgp fast-external-fallover`), as on a kernel port. `show interfaces` still shows the mirror's own state. DPDK polls the link state of
  most NICs, so VPP can report it seconds late: configure BFD where that matters.
- **A port's subnet that was reached another way.** While a port has no link, its subnet can
  be a protocol's route through another port. When the link returns and that route is
  deleted, VPP 26.10 is left with the network address as the source of its ARP requests out
  of the port: it drops the answers, and with them the traffic to every neighbor there until
  the neighbor asks first. bgprouter therefore deletes and adds the port's address after it
  deletes a route to one of the port's own subnets (`resetSubnet` in
  [vpp_link.go](../vpp_link.go)).
- **Reconcile.** When the API connects (VPP has started or restarted), bgprouter maps
  the ports to VPP interfaces (`lcp_itf_pair_get`), sets the ports, dumps the IPv4 and
  IPv6 routes of every table it uses, and writes only the difference: routes missing or
  different are written, and routes of bgprouter's kind (normal paths with a next hop or
  labels) that it no longer wants are deleted. VPP's own entries (attached and local
  prefixes, neighbours' host routes, drops) are left alone. A route VPP already has
  right is not written again.

### Parity with the kernel dataplane

Every feature the kernel dataplane has works with `dataplane vpp`. VPP forwards what it
can; the rest goes through the kernel, which has every route as well. There are two
mechanisms.

**The door: routes VPP hands to the kernel.** In each table, the first VPP-forwarded
port whose mirror bgprouter knows is the table's door. A route VPP cannot forward
itself is written to VPP with one path: out of the door's tap (VPP's side of the
mirror), to next hop `169.254.255.254` (IPv4) or `fe80::ffff:ffff:ffff:fffe` (IPv6).
A static neighbour that adds no FIB entry maps both to the mirror's MAC, so the packet
reaches Linux on the mirror, and the kernel forwards it by its own route (out of a
tunnel, a loopback, a kernel-mode port, a VXLAN bridge). bgprouter sets the door
mirror's `rp_filter` to loose (traffic from behind other ports arrives there) and
accepts MPLS on it. Labels follow the same path: a label whose next hop is not through
a VPP-forwarded port, and every VPN label, is written to VPP as "forward to the door
with the same label", and the kernel's label table does the rest. When the doors or the
port modes change, every route is rewritten. A table with no VPP-forwarded port has no
door; its routes stay with the kernel, and `show dataplane vpp fib` counts them as
failed with that reason.

**Kernel mode: ports whose every frame the kernel must see.** Some features act on
frames VPP would consume or forward without Linux seeing them. Their ports run in kernel
mode: VPP cross-connects the port and its mirror at layer 2 in both directions, and
keeps no address, table or route on it. Linux then sees all of the port's traffic, as
without VPP, and forwards it. A configuration change that moves a port between the modes (adding NAT or
zones, a DHCP pool, a `service-policy`) takes effect live: the `mtu` unit carries the
ports' modes and re-applies them to VPP, as a restart would.

| Feature | Ports in kernel mode | Why |
|---|---|---|
| Firewall: `forward-policy drop`, forward rules (in JSON, a rule without a chain is one), interface access groups (also with a `synproxy` entry: the SYN proxy is nftables'), the zone-based firewall (`zone security`), `ip verify unicast`, `firewall drop-bogons`, NAT (also `ip nat port-mapping`, carrier-grade NAT, [cgnat.md](cgnat.md#together-with-other-features), and `ip nat outside source`, whose eBPF translator sits on the kernel interface), NAT66 (also checksum-neutral NPTv6, whose eBPF translator sits on the kernel interface), NAT64, conntrack helpers (`ip nat service`), firewall acceleration, TCP MSS clamping | all | they act on forwarded traffic, which only the kernel's netfilter sees |
| A WAN zone | the WAN interface | the same, and DHCP client on it |
| `ip conntrack exclude` alone, `tftp-server` | none | conntrack exclusions only matter where the kernel tracks: traffic VPP forwards is not tracked anyway, and traffic to the router (the TFTP server too) reaches the kernel through the mirror. Dynamic object groups (`add-to-group`) are used by access lists, which already put the ports in kernel mode; [address lists from URLs](firewall.md#address-lists-from-urls) likewise |
| VLAN subinterface `PORT.N` or `vlan` | the parent port | VPP would not tag or untag for Linux's VLAN devices |
| `switchport`, `bridge-group`, `channel-group` | that port | Linux bridges and bonds need the frames; port security and the [LAN guard](lan-guard.md) apply there unchanged |
| `dot1x pae supplicant` | that port (reason `802.1X supplicant`) | the login uses packet sockets on the kernel's port ([dot1x.md](dot1x.md#the-router-logs-in-itself)) |
| `authentication port-control auto` or `force-unauthorized` | that port, routed ones too (reason `port access control (802.1X, MAB)`) | the programs that open the port per MAC address are tc classifiers of the kernel, and the port must stay closed when the router is not running ([dot1x.md](dot1x.md)). With `auto` but neither `dot1x system-auth-control` nor `mab` nothing is closed, and VPP forwards |
| `ip subscriber` | that port, or the parent port of a subinterface (reason `subscriber sessions (ip subscriber)`) | the programs that let single hosts in are tc classifiers of the kernel, and so are the queues per session ([subscribers.md](subscribers.md)) |
| PTP with `transport ethernet` | that port (reason `PTP over Ethernet`) | VPP does not know EtherType 0x88F7 and refuses to hand it to Linux ([ptp.md](ptp.md#firewall-vrfs-and-vpp)) |
| `macsec` | that port, routed ones too (reason `MACsec`) | VPP has no MACsec plugin; the kernel encrypts, and `tc` classifiers lead the traffic through it ([macsec.md](macsec.md)) |
| [Multichassis port-channels](vpc.md) | the member links of vPCs and of the peer link | reason `port-channel member`, or `vpc` for a peer link that is a single port: LACP, the filters and the MAC table are the kernel's |
| Port mirroring, storm control, `udld port`, an explicit `cdp enable` | sources and destinations of a session; the port | tc classifiers and packet sockets on the kernel's interface ([switching.md](switching.md)). `cdp run` alone moves no port: VPP's ports announce the router and hear nobody |
| Ethernet CFM (`ethernet cfm mep`, `ethernet cfm mip`) | the port with the maintenance point (the parent of a subinterface) | VPP has no CFM and cannot hand over frames by their level; the classifiers are the kernel's ([ethernet-oam.md](ethernet-oam.md)) |
| Link OAM (`ethernet oam`) | the port | VPP drops the frames, and could not send received ones back during a loopback and end that by itself when the daemon is gone ([ethernet-oam.md](ethernet-oam.md#link-oam)) |
| Ring protection (`ethernet ring g8032`) | the ring ports | VPP has no G.8032, and the switch is the kernel's bridge anyway; the programs that close a port are the kernel's ([ethernet-oam.md](ethernet-oam.md#ring-protection)) |
| EVPN access port, when EVPN runs in the kernel | that port | the kernel's VXLAN bridge (see [EVPN](#evpn)) |
| A [crypto map](ipsec.md#crypto-maps), a tunnel with `tunnel protection` or `tunnel mode ipsec` | the port with the map; the port with the tunnel source | ESP and its policies are the kernel's (XFRM) |
| PIM (IPv4 and IPv6) | its interfaces | multicast forwarding is the kernel's |
| DHCP server | an interface pool's interface, and each interface in a network pool's VRF with an address in its subnet (a network pool with no such interface only serves relayed requests, unicast to the router) | broadcast requests to the router |
| DHCP relay, DHCPv6 relay, UDP broadcast forwarding | interfaces with `ip helper-address` or `ipv6 dhcp relay destination` | client broadcasts and multicasts for the relay agent and `ip forward-protocol udp` |
| DHCPv6 prefix delegation | an `ipv6 dhcp pool` named after the interface with `prefix-delegation` | the requests are multicast, and the delegated prefixes are routed through link-local next hops on that port ([dhcp.md](dhcp.md#vrfs-firewall-and-vpp)); a pool with `link-address` needs no kernel port |
| PPPoE (client or server) | its interface | see [PPPoE](#pppoe) |
| BGP FlowSpec filtering (`flowspec interface`) | all | the filter is a tc classifier |
| Flow export (`ip flow monitor`, `ipv6 flow monitor`) | the monitored port (the parent of a subinterface) | flow export reads the kernel's connection tracking (monitoring.md); VPP's flowprobe plugin is not used. SNMP and `/metrics` report VPP's own counters for VPP ports (`show interface` in VPP) |
| Application recognition (`ip nbar protocol-discovery`) | that port | recognition reads the first packets through the kernel's firewall and keeps the result in its connection tracking ([nbar.md](nbar.md)) |
| [Intrusion detection](intrusion-detection.md) (`utd enable`, or `all-interfaces` under `utd`) | that port (the parent of a subinterface); every port | the engine gets its packets from the kernel's netfilter queues |
| `mpls ip` with a backend other than `vpp` | that port | the label table it uses is not VPP's |
| `mpls traffic-eng tunnels` with a backend other than `vpp` | that port | as above. With `mpls forwarding backend vpp` the port stays in VPP: labels and tunnel routes are in its FIBs, and it hands RSVP messages to the host, those for other routers too (VPP punts IPv4 packets with options). Packets with options that Linux sends would be punted as well: a punt redirect per mirror sends them out of the port |
| L2VPN and EVPN over MPLS: an `xconnect`, a `bridge-domain` member or the `member` of a `vpws context`, when VPP cannot forward that service | the attachment circuit's port (the parent of `PORT.N`) | the reason names what VPP lacks: L2TPv3 (the kernel's sessions carry it), `control-word`, an Ethernet segment, an anycast gateway, a subinterface, a bridge domain that joins a VNI or pseudowires to an instance ([evpn-multisite.md](evpn-multisite.md)) ([Ethernet over MPLS](#ethernet-over-mpls)) |
| [SRv6](srv6.md): `segment-routing srv6` on an interface, or in an address family of a VRF | the ports of the SR domain (reason `SRv6 domain (segment-routing srv6: the kernel has the SIDs)`) and those of the VRF (`VRF NAME uses SRv6`) | [policies over SRv6](segment-routing.md#policies-over-srv6) are the kernel's as well: their routes go out of VPP's tables to the host. VPP has no SID for both families of a VRF ([srv6.md](srv6.md#requirements-and-what-the-kernel-gets)) |
| [EVPN over SRv6](evpn-mpls.md#evpn-over-srv6): `encapsulation srv6` in an instance | the ports of its bridge domain or service (reason `EVPN over SRv6: the kernel has the SIDs`) | the SIDs of a router are in one place, the kernel |
| LISP: an instance with an `eid-table` | the ports in the locator table and in the EID tables (reason `LISP (tunnels in the kernel)`) | the map cache is an eBPF map on kernel devices ([lisp.md](lisp.md#forwarding)); VPP's LISP plugin gives packets without a mapping only to its own control plane |
| VRRP group (`vrrp N address-family ...`) | its interface | advertisements and virtual addresses use the kernel's interface ([vrrp.md](vrrp.md)) |
| HSRP group (`standby N ...`) | its interface | the same: messages, virtual MAC and addresses use the kernel's interface ([hsrp.md](hsrp.md)) |
| A further WAN DHCP client (multi-WAN) | its interface | the DHCP client runs on the kernel's interface |
| `ip proxy-arp`, `ipv6 nd proxy`, `ip unnumbered`, a static `arp` or `ipv6 neighbor` entry | that port | the kernel answers the proxied requests, owns the /32 unnumbered addresses and the permanent neighbor entries ([interfaces.md](interfaces.md)) |
| `ip tcp adjust-mss`, `ipv6 tcp adjust-mss` | that port | the clamping is an nftables rule ([tunnels.md](tunnels.md)) |
| `service-policy input` or `output` | that port (reason `service-policy (QoS)`) | classification, policing and marking are nftables rules and the queues are the kernel's tc ([qos.md](qos.md)); VPP's policer is not programmed |
| `qos pre-classify` on a WireGuard interface | that tunnel (reason `qos pre-classify`) | the class of a packet travels through the kernel's encryption to the kernel's queues of the uplink, which is a kernel port because of its policy. The mesh's tunnels are the kernel's anyway |
| `control-plane` with `service-policy input` | nothing | VPP hands packets for the router to Linux, where the policy meets them; VPP's punt policer has one rate for all of them ([qos.md](qos.md#control-plane-policing)) |
| A tunnel the kernel carries because of its mode (`gre ipv6`, `ipip`, `ipv6ip`, `ipv6`, `ethernet gre`, `gre multipoint`, `nat64 clat`, `ds-lite`, `map-e`, `nat64 map-t`, `ipv6ip 6rd`), `keepalive`, `ip nhrp`, a host name as `tunnel destination`, or `tcp adjust-mss`; a VXLAN or GENEVE interface (`interface vxlanN`, `geneveN`: the kernel bridges them, see [tunnels.md](tunnels.md#layer-2-tunnels)) | the port whose address is its `tunnel source` | VPP would take the tunnel's packets for itself, or drop them in its `gre` plugin |
| L2VPN and EVPN over MPLS, when some core interface is not VPP's or the backend is not `vpp` | every core interface | VPP cannot take part of the labels: the kernel's programs decapsulate all of them |

`shutdown` on a VPP port sets both VPP's interface and its Linux mirror administratively
down. `mac-address`, `speed`, `duplex` and `no negotiation auto` are refused on a VPP
port: VPP owns the NIC through DPDK, and the kernel's ethtool settings would not reach it.
QinQ subinterfaces (`second-dot1q`, `dot1ad`) put their parent port in kernel mode like
any `PORT.N`.

[PTP](ptp.md#firewall-vrfs-and-vpp) over UDP needs no kernel-mode port: VPP hands its multicast groups (224.0.1.129,
ff0e::181) to Linux. The messages are stamped after they passed VPP, so the time is less exact than on a port of
the kernel.

The DNS forwarder and the dynamic DNS client need no kernel-mode port: queries to the
router's addresses (UDP and TCP 53) and the answers to its own upstream queries reach
Linux through the mirrors like other traffic for the router ([dns.md](dns.md#vpp-dataplane)).

[Unnumbered BGP neighbors](routing.md#bgp-unnumbered) need no kernel-mode port: router
advertisements and the session reach Linux through the port's mirror, and VPP forwards
IPv4 to the neighbor's IPv6 link-local next hop itself. VPP drops IPv4 that arrives on a
port without an IPv4 address, so bgprouter enables IPv4 on each port with an interface
neighbor (`sw_interface_ip4_enable_disable`), and disables it when the neighbor goes.

BGP listens in Linux, on a socket per VRF bound to the VRF device, so
[MD5 and TCP-AO keys](routing.md#session-protection) work as on the kernel dataplane:
connections reach the socket of their VRF through the port's mirror.

AAA and the management VRF need no kernel-mode port either ([aaa.md](aaa.md)): RADIUS and
TACACS+ are the router's own connections, whose answers reach Linux through the mirrors
(RADIUS is UDP, which VPP hands to Linux), and SSH to a VRF's address arrives on the
mirror of a port in that VRF, where sshd's socket bound to the VRF device takes it. The
`line vty` access class is an nftables input rule (`inet bgprouter_mgmt`), so it applies
to SSH arriving on VPP ports too. `lab/vpp/services.sh` checks both: a permitted and a
refused source on a VPP-forwarded port, then `ip ssh server vrf mgmt` added live and the
same through a VPP port in VRF `mgmt`.

On Debian and Ubuntu (where FD.io ships VPP) the router manages the SSH accounts with
shadow-utils (`useradd`, `groupadd`, `usermod`, `userdel`) and creates sshd's privilege
separation directory `/run/sshd`; on Alpine it uses BusyBox's `adduser`, `addgroup` and
`deluser`. sshd is started with `rc-service`, with `systemctl` only where systemd is the
running init system, and directly otherwise (a container).

A port that returns from kernel mode to VPP loses its cross-connect; VPP then resets the
mirror's tap to an L3 interface's flags, which drop the frames Linux sends through it
(they carry the neighbour's MAC). bgprouter sets the tap promiscuous again
(`sw_interface_set_promisc`), as linux-cp creates it, so the router stays reachable on the
port after NAT or an access list comes and goes.

`show dataplane` names each port's forwarding mode and reason. Everything else runs on
VPP-forwarded ports. For the router's own traffic, bgprouter asks VPP at every start to
hand Linux all UDP that VPP itself does not claim (BFD, DHCP, RIP, VXLAN, LDP discovery,
the WireGuard mesh, kernel WireGuard), LLDP and LACP frames, and IS-IS (OSI) frames. VPP
answers pings to the router's addresses itself; it suppresses its own IPv6 router
advertisements on the ports, so that only the router's RA service sends them, from the
mirror.

The kernel must be allowed to forward (`ip routing`/`ipv6 unicast-routing`, or the
system's `net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding`), or what VPP hands it
is dropped.

**Route leaking** works as without VPP: a static route through an interface in another
VRF (`nexthop-vrf`) becomes a VPP path to its next hop out of that interface, in both
directions. Without a next hop (a whole subnet of the other VRF leaked on-link) it becomes
a lookup in the interface's own table, where VPP has the subnet's neighbours; an on-link
prefix that is not in one of the port's subnets goes to the kernel. VPP's own form for
such a route, an attached path into the other table, is not used: VPP copies the
neighbours into the route's table, a neighbour copied before its ARP was answered stays
unresolved there for good (all its traffic dropped until something rewrites the route),
and removing the route can crash VPP 26.10 (`fib_attached_export_purge` in `vpp.out`). VPN routes imported between VRFs are labelled or tunnelled,
and go to VPP like any other.

**Multi-WAN** (`wan uplink`) is rejected with `dataplane vpp`: it steers connections with
conntrack marks and ip rules that VPP does not see ([multi-wan.md](multi-wan.md)).

**Policy routing** (`ip policy route-map`) uses the kernel's packet marks and ip rules,
which VPP has no equivalent for: a port with a policy is put into kernel mode, and `show
dataplane` names the reason `policy routing (ip policy route-map)`. `ip local policy` needs
nothing from VPP. See [policy-routing.md](policy-routing.md#dataplanes-1).

**Static routes** go to VPP like other routes. A `nexthop-vrf` route with a next hop alone
becomes a path through the gateway and port found in the other table, also when the way
there leads over BGP routes: VPP always gets the final gateway. ECMP lines keep their
`weight` (the path weight of `ip_route_add_del`). `Null0`, `unreachable` and `prohibit`
become `drop`, `icmp-unreachable` and `icmp-prohibit` paths, so VPP discards the traffic
itself. The reconciliation after a VPP restart does not read discard routes back from
VPP's dump (it cannot tell them from VPP's own); it writes them again.

### Tunnels in VPP

GRE and WireGuard interfaces are forwarded by VPP when their source is VPP's:

- bgprouter creates the tunnel in VPP over the API (`gre_tunnel_add_del_v2`,
  `wireguard_interface_create` and one `wireguard_peer_add_v2` per peer), and pairs it
  with a Linux **TUN** mirror of the configured name (`lcp_itf_pair_add_del_v2`), brought
  up with the tunnel's MTU. From then on the tunnel is a port: its VRF table, addresses,
  MTU, multicast punts (OSPF across the tunnel works) and routes are set as for any
  port. The tunnel units wait until the mirror exists, so that the interfaces unit can
  configure it.
- **GRE** goes to VPP when `tunnel source` is an address of a VPP-forwarded port in the
  tunnel's `tunnel vrf`; the outer table is that VRF's. The key is supported. The
  outer TTL is VPP's own, 254, not a copy of the inner one as in Linux; `tunnel ttl` is
  refused for a tunnel VPP carries, because VPP's API cannot set it. VPP can copy the
  inner TTL, but bgprouter does not ask for it: with a key, VPP 26.10 copies the high byte
  of the inner packet's IP ID instead (it does not allow for the key's 4 bytes), and drops
  every packet whose ID is below 512, among them the SYN-ACKs of Linux hosts, which have
  ID 0; and without a key, OSPF's packets would leave with TTL 1 and expire at the first
  router between the tunnel's ends. Changing the source, destination, key or VRF creates
  the tunnel again.
- **WireGuard** goes to VPP when a VPP-forwarded port in the underlay's table (`wireguard
  vrf`, else the global table) has an address to send from; each peer is added with that
  VRF's table as the table of its endpoint (`wireguard_peer_add_v2`'s `table_id`): the one on a peer's subnet, else the first of the peers' IP version. The
  listen port is the configured one, else 51820 + N for `wgN` (VPP needs one). Peers are
  added, changed and removed in place: the others keep their sessions. VPP picks a peer
  by the route's next hop, among the peers' allowed IPs; a route through the tunnel with
  no next hop gets its own address as next hop, which is in the allowed IPs of the peer
  it is for. `show wireguard` says "forwarded by VPP" and, per peer, whether the session
  is established: VPP keeps no handshake times or byte counts per peer.
- A tunnel VPP does not carry stays a kernel device, and VPP hands the routes through it
  to the kernel. `show dataplane` lists the tunnels and which dataplane carries each.
- VPP carries only `tunnel mode gre ip`. The other modes (`gre ipv6`, `ipip`, `ipv6ip`,
  `ipv6`, `ipv6ip 6rd`, `nat64 clat`, `ds-lite`, `map-e`, `nat64 map-t`, [tunnels.md](tunnels.md)) and any tunnel with `ip`/`ipv6 tcp adjust-mss` stay
  in the kernel, and the port that owns their `tunnel source` address runs in kernel mode
  (reason `source of TunnelN: ...`), so that the outer packets reach Linux. VPP's GRE API
  takes IPv6 endpoints, so `gre ipv6` could move to VPP later; it has not been tested
  there. `tunnel tos` is refused on a GRE tunnel VPP carries, and `tcp adjust-mss` on a
  WireGuard interface VPP carries.
- VPP loads the `gre` and `wireguard` plugins only when a tunnel needs them, because each
  claims traffic (IP protocol 47, its UDP ports). A change to that set restarts VPP.
  WireGuard needs VPP's crypto engines (package `vpp-crypto-engines`): without them VPP
  rejects every handshake ("Peer error" in `show dataplane vpp errors`).
- With IS-IS configured VPP also loads `osi`, which hands IS-IS frames to the mirrors,
  and `ppp`, without which `osi` fails to initialise ("ppp_plugin.so is not loaded" in
  `vpp.out`) and VPP exits at startup.
- The WireGuard mesh's devices are the kernel's, and so are an anchor's relay and the socket that punches
  holes for a site behind NAT. With an underlay VRF (`vrf` in the mesh
  block, or a plain tunnel the kernel carries) the kernel routes the encrypted packets
  with a firewall mark and an ip rule ([wireguard.md](wireguard.md#underlay-in-a-vrf)),
  so they leave through the VRF's port: through VPP when VPP forwards that port.

### PPPoE

PPPoE works with `dataplane vpp`, but the kernel forwards its sessions: the port runs in
kernel mode. VPP's `pppoe` plugin was examined and does not fit a router whose PPPoE
control plane is pppd in Linux:

- It is built as an access concentrator whose control plane sits behind one control
  interface. It learns which port leads to a MAC only from frames arriving from the
  wire, and drops what the control interface sends to a MAC it has not learned: a
  **client**'s first discovery frame, a broadcast from the router, never leaves.
- On the **server** side, IP packets the router itself sends to a subscriber (answers to
  pings, DNS, anything from Linux) enter VPP through the control interface as session
  frames, where the plugin finds no session for them and drops them.
- Neither handles the IPv6 control traffic (ND, RA, DHCPv6 prefix delegation) that the
  router's PPPoE IPv6 support needs.

The client's default route (`ppp default-route`) is a RIB route, so VPP knows it: traffic
from VPP's other ports to the Internet goes through the door to the kernel and out of the
session.

The PPPoE server's users, `ip local pool`, authentication, timeouts and session limits
work the same under VPP: they are pppd and pppoe-server settings on that kernel-mode
port. So does [RADIUS for PPP users](aaa.md#ppp-users): the routes to users go through the door. [L2TP version 2](l2tp.md#firewall-nat-and-vpp) needs no kernel-mode port: its packets are addressed to the
router, and the users' addresses are written to VPP through the door. [PKI](pki.md) trustpoints are control plane only (the web UI's HTTPS and TLS
syslog are the router's own connections) and need nothing from the dataplane.

### Restarts

- **VPP exits:** bgprouter's supervisor starts it again (growing delays). VPP runs its
  startup script, which creates the AF_PACKET ports and the mirrors. bgprouter then
  reconnects and reconciles (a new VPP is empty, so everything is written), puts back
  what the kernel lost with the old mirrors (addresses, VRF membership, MTUs, every
  route), and programs the labels again from the label table. Tunnels VPP carries are
  created again, with their mirrors, before the interfaces get their addresses back.
- **bgprouter starts and a VPP from an earlier run is still there:** VPP runs as a
  child that dies with bgprouter (`PR_SET_PDEATHSIG`), so this happens only if that
  failed. bgprouter keeps VPP's PID in `/run/bgprouter/vpp/vpp.pid`; at start it stops
  a process with that PID if its name is `vpp`, and starts its own. We **clear** rather
  than take over, because the old VPP may have been started from another configuration
  (other ports, workers or buffers) that only a restart can change. Taking over would
  still need the reconcile, which bgprouter does at every start anyway.

## Requirements

- **VPP 26.10 with the `linux_cp` plugin**, installed as `vpp` and `vppctl` on `PATH`
  (Debian/Ubuntu: packages `vpp` and `vpp-plugin-core` from
  packagecloud.io/fdio/release; add `vpp-plugin-dpdk` for DPDK ports, and
  `vpp-crypto-engines` for WireGuard tunnels). Another release
  works only if the messages above have the same CRCs; bgprouter says which one differs.
  **The Alpine VM image and the installer ISO do not include VPP**: VPP is not packaged
  for Alpine (musl). Run bgprouter on a glibc distribution to use this dataplane.
- **`/dev/vhost-net`** (kernel module `vhost_net`): linux-cp creates each mirror as a
  vhost-backed tap. bgprouter loads the module if the device is missing and refuses to
  start VPP without it. In a container, create the node: `mknod /dev/vhost-net c 10 238`.
- **DPDK ports:** a NIC DPDK supports, the `vfio-pci` module and an IOMMU (or `vfio` in
  no-IOMMU mode), and huge pages (`hugepages`, below).
- **CPU:** VPP polls its NICs, so a forwarding thread uses a whole core all the time.
  Give VPP its own cores (`cpu main-core`, `cpu workers`) and keep them out of the kernel
  scheduler (`isolcpus=`) on a busy router.
- **MPLS:** the kernel still needs `CONFIG_MPLS_ROUTING`, because labels are written to
  the kernel's table first ([mpls-ebpf.md](mpls-ebpf.md#what-the-fast-path-does)).

## Configuration

```
dataplane vpp
 port eth1 dpdk 0000:00:08.0 rx-queues 2  ! NIC at this PCI address; its mirror is eth1
 port eth2 dpdk 0000:00:09.0
 port lab3 af-packet veth3                ! read kernel device veth3 (labs); mirror lab3
 cpu main-core 1                          ! core of VPP's main thread (VPP's default)
 cpu workers 2                            ! worker threads; default none (main forwards)
 buffers 65536                            ! packet buffers per NUMA node (VPP's default)
 hugepages 1024                           ! 2 MiB pages to reserve (vm.nr_hugepages)
!
interface eth1
 ip address 10.1.0.1/24
 ip ospf 1 area 0
 mpls ip
!
interface eth2
 vrf forwarding red
 ip address 10.2.0.1/24
!
mpls forwarding backend vpp
```

| Command | Meaning | Default |
|---|---|---|
| `port NAME dpdk PCI [rx-queues N]` | Hand the NIC at PCI address `PCI` (`0000:00:08.0`, lower case) to VPP through DPDK. The VPP interface and the Linux mirror are both called `NAME`. `rx-queues` (1-64) spreads receive across workers. | - |
| `port NAME af-packet DEVICE` | VPP reads kernel device `DEVICE` through AF_PACKET (VPP interface `host-DEVICE`), and the mirror is called `NAME`, which must differ from `DEVICE`. Much slower than DPDK; for labs and NICs DPDK cannot drive. The kernel stops answering ARP on `DEVICE`, and the port has [a MAC address of its own](#neighbours). | - |
| `cpu main-core N` | Core (0-1023) of VPP's main thread. | VPP's (core 1) |
| `cpu workers N` | Worker threads (0-64). With none, the main thread forwards. | 0 |
| `buffers N` | Packet buffers per NUMA node (4096-4194304). | VPP's |
| `hugepages N` | Sets `vm.nr_hugepages` to N before VPP starts (2 MiB pages; DPDK needs them). 0 leaves the system's value. | 0 |

- Use the port's name (`NAME`) everywhere else in the configuration: `interface NAME`,
  OSPF, `mpls ip`, `vrf forwarding`, `mtu`.
- A port must be an Ethernet NIC: not a loopback, GRE or WireGuard interface. Tunnels
  need no `port` line: VPP carries them when their source is on a port
  ([tunnels](#tunnels-in-vpp)).
- JSON: `vpp` with `ports` (a list of `{"name", "pci", "rx_queues"}` or
  `{"name", "af_packet"}`), `main_core`, `workers`, `buffers`, `hugepages`.

### What a change does

- **A change to `dataplane vpp` restarts VPP.** The ports go down for the few seconds
  VPP needs to start, and routing sessions over them may drop. The units that configure
  the mirrors follow (interfaces and addresses, MTU, layer 2, the MPLS backend), every
  route is installed again in the kernel, and the reconcile writes VPP.
- **A port's addresses, VRF and MTU change live**, in the kernel and in VPP, without
  restarting VPP, and so does a port's mode (VPP or kernel).
- **Tunnels change live.** A change to the plugins VPP loads restarts it: adding the
  first GRE or WireGuard tunnel VPP carries, removing the last one, and adding or
  removing `router isis`.
- **Removing `dataplane vpp`** stops VPP and gives the DPDK NICs back to the kernel
  drivers they had, so the kernel interfaces come back without a reboot. `af-packet`
  devices answer ARP again. If bgprouter was killed instead of stopped and the dataplane
  is then removed, do it by hand: `ip link set DEVICE arp on`.

## MPLS

`mpls forwarding backend vpp` puts the label table into VPP's MPLS FIB, next to the
kernel's ([mpls-ebpf.md](mpls-ebpf.md)). The one writer of the label table, `mplsFwd`,
writes each label to the kernel first and then to VPP, and removes it from VPP first.

- An `mpls ip` interface that is a VPP port and uses another backend runs in kernel
  mode, so that the kernel sees its labelled packets.
- The global `mpls forwarding backend vpp` applies to VPP ports only; other `mpls ip`
  interfaces stay with the kernel. It cannot be combined with the eBPF backends.
- Each transit label becomes two VPP entries, end of stack and not, with all ECMP
  paths and their outgoing labels. PHP pops: the end-of-stack entry forwards the IP
  packet, the other pops to the label below (implicit null). IPv6 next hops work.
- A change rewrites the entry in one step (`mpls_route_add_del` without multipath
  replaces its paths). If VPP refuses one entry of a label, bgprouter removes the label
  from VPP rather than leave it half written, and reports why.
- **VPN labels go to the kernel**, through the main table's door with the label kept:
  the kernel pops it into the VRF, for IPv4 and IPv6 alike. So does a label whose next
  hop is not through a VPP-forwarded port. This needs `CONFIG_MPLS_ROUTING`.
- **The router's own label** (its segment routing SID): VPP pops it and forwards by the label
  under it; a packet without one is for the router or has to be routed, and goes to the kernel.
- A label whose door changes later keeps its old entry until the label itself changes.

## Ethernet over MPLS

With `mpls forwarding backend vpp`, VPP forwards pseudowires and VPLS ([l2vpn.md](l2vpn.md)),
EVPN over MPLS and EVPN-VPWS ([evpn-mpls.md](evpn-mpls.md#with-the-vpp-dataplane)). The
code is in [vpp_l2.go](../vpp_l2.go) (what VPP should have, and the writer) and
[vpp_l2_dp.go](../vpp_l2_dp.go) (which service runs where, and the dataplane that the protocol engines see).

[Multicast VPNs](mvpn.md#with-the-vpp-dataplane) always run in the kernel, as all multicast does;
VPP passes their labels on ([vpp_mvpn.go](../vpp_mvpn.go)).

**In VPP or in the kernel** is decided per service, from the configuration alone (`vppL2Homes`):

- All core interfaces must be ports that VPP forwards for, in the default VRF, with this
  backend, and no VNI may have a number of 16700000 or more (the numbers of the bridge domains
  below). Otherwise the kernel has all services and the core is in kernel mode.
- A service that needs a control word, an Ethernet segment, an anycast gateway, a VLAN
  subinterface or a port in kernel mode stays in the kernel. Only its attachment circuits
  are in kernel mode for it. The core stays in VPP, whose entry for the service's label hands the packet, label
  included, to the kernel through the main table's door. The kernel's decapsulation program is
  attached to that mirror, and what it sends goes out through the mirror of the core port.

**What VPP gets:**

| Object | For |
|---|---|
| A layer 2 MPLS tunnel per PE and label (`mpls_tunnel_add_del`) | sending: its paths carry the transport labels and the service label. New paths are added before old ones are removed. VPP 26.10 knows a path by its next hop only: of two PEs behind the same next hop (an Ethernet segment, seen from a PE with one link into the core) the tunnel sends to the first, and a path whose labels change goes before it returns, which takes a moment in which that tunnel drops |
| An entry in the MPLS FIB for the label at the end of the stack, with a path of type `INTERFACE_RX` | receiving: the frame goes on as if that interface had received it, without its control word if there is one |
| Two tunnels per EVPN instance that are down | the interfaces that the unicast and the flood label name. They only receive: a tunnel that is down sends nothing |
| Bridge domain 16700000 + the `bridge-domain` number | attachment circuits, the receiving tunnels and the tunnels that are flooded to; everything toward the core is in split-horizon group 1. Core interfaces of an EVPN instance do not learn, those of a VPLS do |
| Bridge domain 16720000 + the port's place in `dataplane vpp` | a point-to-point service: two members, no learning |
| Bridge domain 16730000 | the tunnels for known unicast, which MAC entries name. No frame gets into this domain itself |
| Entries in the L2 FIB | MAC addresses behind other PEs. They are not static ones: VPP drops the frames of a host whose static entry names another interface, so a host could not move here |
| A BVI with the mirror `l2bdN` | `interface BDIN` |

A tunnel that has no path to its PE gets a path that drops. VPP crashes over a tunnel path without a
label, so each path has one.

**What VPP cannot do** (26.10): nothing puts a control word on (`POP_PW_CW` only takes it
off); a second label below the service label cannot decide which ports get a frame (the split
horizon of Ethernet segments), and there is no designated forwarder.

**Counters** of received frames come from `show interface`, read at most once a second. VPP does not count
what a layer 2 MPLS tunnel sends, so the show commands say `(not counted by VPP)` (the API: `tx_not_counted`).
The counters of the attachment circuit and of the core port include those frames.

**After a VPP restart** everything is written again from the wanted state. Hosts on VPP's
ports are learned again when they send.

## EVPN

When every EVPN VNI can run in VPP, VPP forwards EVPN: the VXLAN tunnels, one bridge
domain per VNI, the L2 FIB, and the L3VNIs of VRFs (type-5). The code is in
[vpp_evpn.go](../vpp_evpn.go). Otherwise EVPN stays in the kernel, as without VPP.

### In VPP or in the kernel

EVPN runs in VPP when:

- the VTEP source (`vtep source`) is an address of a VPP-forwarded port, in the default
  table. A VTEP on a loopback, a kernel-mode port or a tunnel is not: VPP would have to
  send from an address it does not own.
- every access port (`member interface`) of every L2 VNI is a VPP port that would
  otherwise be VPP-forwarded (no other feature needs it in kernel mode).
- there is no [Ethernet segment](evpn-multihoming.md#with-a-vpp-dataplane): bonding with a shared
  LACP system ID and the filters for broadcasts need the kernel.
- there is no anycast gateway, address learning, ARP suppression, advertised gateway or
  `evpn host-routes` ([evpn-irb.md](evpn-irb.md#with-the-vpp-dataplane)): they need the
  kernel's bridge and neighbour table.
- no VNI has `multicast advertise enable` ([evpn-multicast.md](evpn-multicast.md)): it needs the
  kernel's IGMP and MLD snooping.
- no VNI is a member of a `bridge-domain`, joined to [MPLS, pseudowires or another VXLAN
  fabric](evpn-multisite.md): the port of a gateway must close by itself when the daemon ends.

It is all or nothing, for every VNI at once. Once VPP has one VXLAN tunnel, it claims
UDP 4789 for the router's addresses and drops a VXLAN packet from a VTEP it has no
tunnel for ("no such tunnel"), so the kernel's VXLAN devices would receive nothing.
Otherwise every access port runs in kernel mode, with the reason `EVPN VNI N access
port (EVPN in the kernel: WHY)`, and the router logs `evpn stays in the kernel: WHY`;
EVPN works exactly as without VPP (VXLAN is punted to the kernel's devices). `show
dataplane` prints `EVPN: VPP` or `EVPN: kernel (WHY)`.

A configuration change can move EVPN between the two, for example an Ethernet segment
added or removed. EVPN's kernel devices are removed on the move to VPP, because VPP's
interface in Linux takes the name `br<VNI>`. A bridge of that name that EVPN did not
create, or that holds other ports, stays: the router logs `evpn moves to VPP` with the
bridge's name, the change is rolled back, and it works once you have removed the bridge.

The vxlan plugin is loaded only when EVPN runs in VPP.

### Layer 2 VNIs (type 2 and type 3)

- **One bridge domain per VNI**, with the VNI as its ID: flooding, unknown-unicast
  flooding, forwarding and learning on, MAC age 5 minutes. The access ports leave their
  L3 mode and join it (`show dataplane`: `VPP, VNI N bridge domain`).
- **IPv4 or IPv6 underlay**: `vtep source` is an IPv4 or IPv6 address of a VPP port, and the tunnels
  are of its family.
- **One VXLAN tunnel per remote VTEP** (source the VTEP address, UDP 4789 both ways),
  added to the bridge domain with split-horizon group 1, so that what comes from one
  remote VTEP is never flooded to another (as ingress replication requires). Learning
  is off on the tunnels.
- **Type-3 (IMET) routes drive flooding:** a remote VTEP with an IMET route for the VNI
  gets a tunnel in the bridge domain, which floods to every member.
- **Type-2 routes become static L2 FIB entries**, MAC to the tunnel of the route's VTEP.
  A tunnel exists for every VTEP that a type-2 or a type-3 route names.
- **Static MACs** (`mac-address static`) are static L2 FIB entries on the access port, written once the
  port is in the domain. VPP does not tell of a lost carrier: only `shutdown` withdraws them.
- **Local learning comes from VPP.** VPP learns source MACs on the access ports. Every 2
  seconds EVPN reads the learned entries of each bridge domain (`l2_fib_table_dump`),
  in place of the kernel's FDB, and advertises them as type-2 routes, as it does with
  the kernel. A MAC VPP ages out is withdrawn; a MAC that moves to another port or
  another VTEP is re-advertised or withdrawn at the next read.
- **The router in the VNI (IRB):** each L2 bridge domain has a BVI with a TAP mirror,
  named like the kernel's bridge (`br<VNI>`, or the configured bridge name). Give it an
  address in the configuration (`interface br10100` / `ip address ...`); VPP holds the
  address on the BVI and the router's own traffic reaches Linux on the mirror.

ARP termination (answering ARP and neighbour solicitations for remote MAC+IP routes in
VPP) is not done: ARP requests are flooded to the remote VTEPs.

### Layer 3 VNIs (type 5)

VPP's `is_l3` VXLAN mode sends bare IP with no inner Ethernet header, which EVPN peers
do not accept. So each VRF's L3VNI is a layer-2 bridge domain like the others, with:

- a BVI whose MAC is the router MAC (the one type-5 routes carry), in the VRF's table,
  with IPv4 and IPv6 enabled (a BVI with no address would drop what it receives, at
  `ip4-not-enabled`). VPP 26.10's `sw_interface_ip4_enable_disable` acts the wrong
  way round (`enable=1` adds the `ip4-not-enabled` drop, `enable=0` removes it), so
  bgprouter sends `enable=0`; a VPP whose message changes needs this rechecked;
- per remote VTEP, a tunnel in the bridge domain, a static L2 FIB entry for the VTEP's
  router MAC into that tunnel, and static neighbours on the BVI that map the VTEP's
  address and its IPv4-mapped IPv6 address (`::ffff:VTEP`) to that MAC, with no FIB
  entry of their own. An IPv6 VTEP needs only its own address;
- the VRF's type-5 routes in the VRF's table, via the VTEP (IPv4) or `::ffff:VTEP`
  (IPv6) on the BVI, or all via the VTEP's IPv6 address.

A type-5 route whose L3VNI's BVI is not ready yet is pending (`show dataplane vpp fib`:
`L3VNI N is not in VPP yet`) and is written once it is; a VXLAN route of a VRF with no
L3VNI wanted in VPP goes to the kernel through the door.
The kernel's L3VNI devices (`l3br<VNI>`, `l3vx<VNI>`) are still created: the router's own
traffic into a VRF is routed by the kernel, and leaves through them and a mirror.

### Programming and restarts

The same writer as for routes and tunnels does it, in stages across flush rounds: first
the bridge domains, BVIs and tunnels are created; then the ports and tunnels join the
bridge domains, the BVIs get their tables and mirrors; then the static MACs and
neighbours. After a VPP restart, everything is created again from the wanted state. A
VNI that is removed takes its static MACs, tunnels, BVI and mirror with it, and its
bridge domain once no access port is left in it. A failed step is retried at the next
flush, and `show dataplane` shows the VNI as `failed` and the router logs `vpp evpn`.

### A lab caveat: checksum offload over AF_PACKET

A frame that VPP receives over AF_PACKET from a veth whose peer has TX checksum offload
on arrives with its checksum still to be filled in. VPP keeps that flag through VXLAN
decapsulation, and when it sends the inner frame to another AF_PACKET port, the kernel
drops it. The VPP lab turns TX offload off on every veth that feeds VPP (`ethtool -K
DEV tx off`). DPDK ports and real NICs are not affected; neither are AF_PACKET ports on a
physical NIC, whose received frames are complete.

## Operating it

bgprouter writes VPP's files to `/run/bgprouter/vpp/`:

| File | What it is |
|---|---|
| `startup.conf` | VPP's configuration: `unix` (CLI socket, log, startup script), a private `api-segment` prefix `bgprouter` and sockets, `cpu`, `buffers`, `linux_cp` on and `linux_nl` off, `dpdk` devices. Rewritten at every start: do not edit it. |
| `setup.vpp` | The commands VPP runs at every start (`unix startup-config`): the AF_PACKET ports and `lcp create` for each port. Everything else is set over the API. |
| `api.sock`, `cli.sock` | The binary API bgprouter uses, and the CLI: `vppctl -s /run/bgprouter/vpp/cli.sock show interface`. |
| `vpp.pid` | The running VPP, to stop one an earlier run left. |
| `vpp.log`, `vpp.out` | VPP's log, and what it printed. Read them when VPP does not start. |

- VPP runs as a child of bgprouter, under its supervisor (`show processes`). At start,
  bgprouter waits up to 90 s for VPP to answer and every mirror to appear, then connects
  to the API and reconciles. If any of that fails, the `vpp` component fails and the rest
  of the router runs without the ports. After boot, a change that fails this way is
  rolled back.
- VPP uses its own shared memory prefix and sockets, so it does not conflict with a VPP
  the distribution runs as a service. Do not give the same NIC to both.

`show dataplane` shows VPP's process, version and start count, and per port the driver,
device, VPP interface, mirror and table. `show dataplane vpp fib` compares the routes in
VPP with the RIBs: routes installed, through VPP ports or not, written to VPP, pending,
failed, the last error and the last reconcile. `show dataplane vpp WORD` passes a fixed
VPP command through: `interfaces`, `hardware`, `lcp`, `errors`, `mpls`, `ip`, `ipv6`,
`runtime`, `version` ([cli-reference.md](cli-reference.md)). Per tunnel, `show
dataplane` says which dataplane carries it and its VPP interface (or why it is not
there yet).

## Limits

- **Ethernet over MPLS with a control word** or with an Ethernet segment runs at the kernel's
  speed ([why](#ethernet-over-mpls)).
- **What the kernel forwards runs at the kernel's speed**: kernel-mode ports, the door,
  PPPoE, EVPN when it cannot run in VPP, tunnels VPP does not carry. The door is one port's tap per table, which
  limits what VPP can hand the kernel to that tap's rate.
- **tcpdump on a mirror** sees only what is punted to Linux and what the router sends,
  not forwarded traffic. Use VPP's `pcap trace` or capture on a neighbour. The same holds
  for `monitor capture` ([diagnostics.md](diagnostics.md#packet-capture)) on a VPP port.
- **Diagnostics** (`ping`, `traceroute`, `mtr`, `test tcp`) are the router's own traffic:
  their sockets live in the kernel and leave through the mirrors, which VPP forwards, so
  they work unchanged. `show ip cef` shows the kernel's table, which the VPP tee keeps
  equal to VPP's FIB; `show dataplane` shows VPP's own view.
- **Management traffic** (syslog over UDP, TCP or TLS, SNMP traps and informs, NTP,
  remote archive uploads over HTTP or scp, kron's CLI) is likewise the router's own
  traffic: kernel sockets through the mirrors, so it needs no port mode and works on both
  dataplanes. The hardware watchdog does not touch the network.
- Kernel features configured on a mirror do not apply to forwarded traffic: tc, XDP,
  `ip rule`, bridges.
- The eBPF fast paths do not run on VPP ports (XDP and tc act on the mirrors, which see
  no forwarded traffic).

## Tests

| Test | What it checks |
|---|---|
| `TestIOSVPPRoundTrip`, `TestVPPValidation`, `TestVPPPortModes` | Grammar, rendering, round trip; refused combinations (mixed MPLS backends, bad PCI addresses, duplicate devices, a tunnel as a port); which ports run in kernel mode, and why. |
| `TestVPPFIBKernelMode`, `TestVPPFIBConnected` | Cross-connects in and out of kernel mode, the doors and their neighbours, routes rewritten when they change; subnets of kernel interfaces written through the door, VPP ports' own left to VPP. |
| `TestVPPTunnelModes`, `TestVPPTunnelLifecycle`, `TestVPPAPITunnelMessages` | Which tunnels VPP carries and why not; the plugins; GRE and WireGuard created, paired with TUN mirrors, configured as ports, recreated on a change, peers changed in place, routes through them (WireGuard next hops), restored after a VPP restart, removed; failures reported; the tunnel messages' layout; an operation of a plugin VPP did not load failing alone. |
| `TestVPPStartupFiles` | `startup.conf` for DPDK and for AF_PACKET only, linux-nl off and no lcp-sync; `setup.vpp`. |
| `TestVPPAPIFraming`, `TestVPPAPIRouteLayout`, `TestVPPAPIMessages`, `TestVPPAPIClient` | The codec at fixed byte offsets and back; the client against a fake VPP socket: registration, pipelining, a pair listing interrupted (EAGAIN) and continued, across windows, dumps, a VPP missing a message. |
| `TestVPPFIBRoutes`, `TestVPPFIBFailures`, `TestVPPFIBReconcile`, `TestVPPFIBInterfaces` | Against a fake VPP that decodes the requests: which routes go to VPP (ports, kernel-only, recursive, IPv6, ECMP, labels, VRF tables), the kernel/VPP order both ways, no rewrite of unchanged routes, failures and retries, reconcile (stale, wrong, right and VPP's own entries), a VPP restart, port addresses, tables and MTU, the multicast entries that follow a port's VRF, IPv6 enabled only in the port's own table (also after a VRF change). |
| `TestVPPLabelRoutes`, `TestMPLSFwdVPP` | Label entries (swap, PHP, VPN, kernel next hop); programming through the label mirror, in-place replacement, no half-written label, refill after a restart. |
| `TestVPPAFPacketMAC`, `TestVPPAFPacketARP` | An AF_PACKET port's MAC: the same at every start, not the device's own, different per device and machine; ARP turned off on the device while VPP has it, and on again afterwards. |
| `TestVPPFIBOnLinkLeak` | Subnets leaked on-link to another table, both ways and both families: lookups in the port's table, prefixes outside the port's subnets to the kernel, rewritten when the port's addresses change. |
| `TestVPPUnits`, `TestVPPProcess*`, `TestVPPVhostCheck`, `TestVPPIfWants` | Unit dependencies; the child process: waiting for the mirrors, bringing them up at MTU 1500 on every start, restarts, failures at start; the `/dev/vhost-net` check; each port's table, addresses and MTU (default 1500). |
| `TestVPPEVPNModes`, `TestVPPEVPNL2`, `TestVPPEVPNType5`, `TestVPPEVPNRemovedUnderPort`, `TestVPPEVPNFailure`, `TestVPPEVPNShowDataplane`, `TestVPPAPIEVPNMessages` | When EVPN runs in VPP and why not (VTEP not on a VPP port, an access port in kernel mode); the vxlan plugin; bridge domains, BVIs, tunnels and their mirrors created in stages; type-3 and type-2 routes driving tunnels, flooding and static MACs; learned MACs read back from VPP; type-5 routes via the BVI with the router-MAC neighbours; restart recovery; removal (also with a port still in the bridge domain); failures; `show dataplane`; the messages' layout. |
| `TestVPPL2Homes`, `TestVPPL2Instance`, `TestVPPL2KernelBeside`, `TestVPPL2PathInKernelMode`, `TestVPPL2Refused`, `TestVPPL2Random`, `TestVPPL2Counters`, `TestVPPL2Heard`, `TestVPPL2PathSteps`, `TestVPPL2OtherLabels`, `TestVPPL2KernelKeepsMAC` | Ethernet over MPLS: which service VPP has and why not; an EVPN instance, point-to-point services and what is in VPP for them; make before break for paths; a host that moves; a service in the kernel beside one in VPP, and services changing place; a path through a kernel-mode port; refusals; random changes with VPP restarts, after which nothing is left over; the counters. |
| `TestVPPL2Live` | The same objects written to a real VPP and read back (run by `lab/vpp/l2.sh`). |
| `TestVPPLearnedAddress`, `TestLearnedAddressRestoreAndExpiry` | Addresses from a delegated or general prefix: given to VPP on a port it forwards, not on one in kernel mode, kept over a configuration change, there when the port moves to VPP, withdrawn; put back with the rest of their lifetimes after a VPP restart; expiry. |
| `TestVPPAPILive` | The client against a real VPP (run by the lab): 100000 labelled routes written, dumped and read back, deleted; an MPLS entry; the rate against `vppctl`. |
| `bash lab/vpp/verify.sh` | Real VPP 26.10, AF_PACKET ports, linux-nl not loaded, dual stack: mirrors and pairs, port addresses (IPv4 and IPv6) and a VRF port's table set over the API, OSPF and OSPFv3 with FRR through the punt path, the OSPF and OSPFv3 routes (link-local next hop) and IPv4 and IPv6 VRF static routes written to VPP, RIP and RIPng with FRR through the punt path (routes both ways, written to VPP, removed again), EIGRP the same way, Babel with FRR through the punt path (routes both ways, written to VPP, removed again), OSPFv3 for IPv4 with BIRD (its route in the kernel and in VPP, the peer's pings to it forwarded by VPP), IPv4 and IPv6 pings forwarded by VPP (VPP's counters, not the kernel's) in the default table and in the VRF, VRF isolation for both families, two rounds of 2000 IPv4 routes and one of 1000 IPv6 routes of churn, the traffic history recording a flow from VPP's counters (which the kernel does not see) and showing no spike after VPP restarts, recovery after `kill -9` of VPP (OSPF, OSPFv3, IPv4 and IPv6 forwarding in both tables, the route count matching the RIB), no router errors other than the forced restart, `TestVPPAPILive`. Parity: static `nexthop-vrf` route leaking between the main table and a VRF (IPv4 and IPv6, through VPP; also with the route removed and added again while its neighbour is unresolved, without a VPP crash), the router's own address in a leaked VRF subnet (both families), a host behind a kernel interface reached through the door (both families), a kernel-mode port carrying a VLAN subinterface, BFD with FRR (UDP punt), also single-hop and multihop in VRF `red`, a GRE tunnel (key, OSPF across it, TCP whose SYN-ACKs have IP ID 0) and a WireGuard tunnel to kernel peers, both encapsulating in VPP, and all of it again after VPP is killed. EVPN in VPP against FRR with kernel VXLAN (a second VTEP behind `vpp6`): the bridge domains, BVIs and tunnels (split horizon), L2 pings across VNI 10100 with VPP's tunnel counters moving both ways, MAC learning both ways (VPP learns the access host and the router advertises it; FRR's MAC is a static L2 FIB entry), no learning through the tunnel, IRB on the BVI's mirror (IPv4 and IPv6, local and across the VNI), type-5 in both directions between VRF `red` and FRR's VRF (IPv4 and IPv6, the remote router MAC as a neighbour on the BVI, VPP's counters moving and the kernel's L3VNI not), and all of it after VPP is killed. A border gateway whose VRF has another L3VNI in each fabric: IPv4 and IPv6 from FRR's VTEP to a second bgprouter, in with one VNI and out with the other by VPP's tunnel counters, the kernel sending nothing. BGP unnumbered with FRR on a port without addresses, IPv4 and IPv6 forwarded by VPP, also after VPP is killed. A BGP backup path: the outage in VPP when BFD reports the neighbor, and `suppress-fib-pending`. TCP MD5 per VRF: a neighbor with one address in the main table and in VRF `red` with different keys, opened by FRR and by the router, another table's key and no key refused, and the sessions back after VPP is killed. Only VPP answers ARP for a port's address, and the ports keep their MACs across the restart. A failed check in the forwarding and restart parts prints the state at that moment (neighbour tables, port MACs, VPP's routes and errors, both ends' OSPF databases, the log; lines with `|`). A general prefix (6rd) and a delegated prefix (DHCPv6-PD from a second bgprouter) on a LAN port that VPP goes on forwarding, the router answering at that address, traffic into the prefix without the kernel, the address back after a VPP restart and gone with the client. `HOLD=1` keeps the lab up for debugging. About 295 checks, 20 minutes. |
| `bash lab/vpp/verify.sh home` | Home-router services on real VPP (`lab/vpp/home.sh`): `show dataplane` naming each kernel-mode port's reason (an interface DHCP pool, a network pool with `vrf`, `service-policy`, a flow monitor, the source of an ipip tunnel), DHCPv4 leases on a kernel-mode port and in a VRF, a DHCPv6 reservation by DUID, DNS answers through the mirror of a port VPP forwards (IPv4 and IPv6) and none to the uplink, the DNS rate limit, the web UI's access class enforced on a VPP port, forwarding through each fallback (QoS shaper on the mirror, flow cache), then NAT and the zone firewall added live: the remaining VPP port moves to the kernel, the LAN is translated, the uplink cannot reach the LAN. About 6 minutes. |
| `bash lab/vpp/verify.sh lfa` | Fast reroute of OSPFv2, OSPFv3 and IS-IS on VPP, with the packets lost at a loss of link and at a failure only BFD notices, with and without it (`lab/fastreroute/inside.sh`, FRR neighbors) |
| `bash lab/vpp/verify.sh srv6` | [SRv6](srv6.md) beside VPP (`lab/vpp/srv6.sh`): the ports of the SR domain and of a VRF with a locator are the kernel's and carry an L3VPN to a router with the kernel dataplane, another port stays VPP's, and nobody behind that one gets into the VRF or reaches a SID. SKIP without SRv6 in the kernel (WSL2) |
| `bash lab/vpp/verify.sh bgpsid` | [BGP prefix SIDs](segment-routing.md#bgp-prefix-sids) on VPP (`lab/bgpsid/inside.sh`): labels of the global block pushed, swapped and popped in VPP between FRR routers with eBGP labeled unicast, IPv4 and IPv6 |
| `bash lab/vpp/verify.sh map` | VPP's `map` plugin and 6rd as the **provider's** border relay for a router with the kernel dataplane (`lab/vpp/map.sh`): MAP-T, MAP-E and 6rd against an implementation that shares no code with bgprouter |
| `bash lab/vpp/verify.sh services` | Router services on real VPP with real traffic (`lab/vpp/services.sh`), a second bgprouter (kernel dataplane) as VRRP peer: `show dataplane` naming VRRP and DHCP relay ports; VRRP master on a VPP port, the virtual address answering with the master's MAC, failover to the peer (MAC moves) and preemption back; a DHCPv4 lease through `ip helper-address` on a VPP port from a server behind another; the `line vty` access class on a VPP-forwarded port (one source permitted, one refused), then `ip ssh server vrf mgmt` live (SSH through a VPP port in VRF `mgmt`, the access class there too, none through the default VRF); TWAMP and STAMP measurements in both directions through a port that stays in VPP; VRF isolation in VPP both ways and in VPP's table, a port moved out of its VRF and back live; `firewall` input rules (TCP and ICMP to the router) on a VPP port that stays in VPP; an interface ACL added live (every port to the kernel, reason named), enforced, removed (ports back in VPP, the router reachable through the mirror again); NAT overload, a port forward and [port mapping](port-mapping.md) (NAT-PMP, discovery) added live and removed; multi-WAN refused with its message; configuration synchronisation with the kernel-dataplane peer in both directions ([ha.md](ha.md#configuration-synchronisation)), the VPP ports staying in VPP; ACME `http01` with Pebble behind two VPP ports, one of them in a VRF, with the input closed ([pki.md](pki.md#dataplanes)); L2TPv3 pseudowires from a kernel-mode port over a VPP-forwarded and over a kernel-mode core port, with full-size frames; one daemon PID throughout. About 5 minutes. |
| `bash lab/vpp/verify.sh l2` | Ethernet over MPLS on real VPP (`lab/vpp/l2.sh`) against two bgprouter PEs on the kernel dataplane, with FRR as the P router (OSPF and LDP): EVPN with its `BDI`, EVPN-VPWS, an LDP xconnect and VPLS forwarded by VPP both ways (VPP's tunnel counters move, the kernel's mirrors do not); full-size frames; broadcasts that arrive once at each PE; MAC addresses and hosts that move; an instance with a control word forwarded by the kernel, which gets its labels from VPP; an instance that moves to the kernel and back; all of it after VPP is killed; nothing left after removal; `TestVPPL2Live`. Needs a kernel with MPLS, and is skipped without. About 6 minutes. |
| `bash lab/vpp/parity.sh` | The main lab (`lab/verify.sh`, FRR for BGP, OSPF, OSPFv3, IS-IS, BFD, EVPN, VRFs, PIM) against go-router running `dataplane vpp`, every lab network an AF_PACKET port. |

MPLS forwarding in VPP is checked against real VPP only at the API level (an entry
written and read back): the Docker lab kernel has no MPLS for LDP's kernel table, and the
QEMU MPLS lab image (Alpine) has no VPP. DPDK ports have not been tested on hardware here.

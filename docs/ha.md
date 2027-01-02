# High availability: stateful firewall and NAT pairs

Two routers share their gateway addresses with [VRRP](vrrp.md). That alone moves the
addresses at a failover, but a NAT or stateful-firewall router also holds every
connection's state in the kernel's connection tracking table: the binding of an inside
host to an outside address and port, the conntrack zone of its VRF, its mark, the TCP state
the firewall's `ct state established` rule relies on. Without that table the new master
drops or re-translates every packet of an existing connection, and the connection breaks.

**Conntrack synchronisation** copies the table between the routers, as conntrackd does in
its FT-FW mode, but inside bgprouter (no conntrackd, one binary): each router sends the
connections it forwards to the other over a dedicated link, the other keeps them in a
cache outside its kernel, and writes the cache into its kernel when its VRRP group becomes
master, before it takes the virtual addresses. The connections continue with the same
outside address and port; the lab (below) shows a long-lived TCP connection and a UDP flow
surviving a planned and an unexpected failover without a reset.

**[Configuration synchronisation](#configuration-synchronisation)** keeps the shared parts of
both routers' configurations equal.

The code of conntrack synchronisation is in [ctsync.go](../ctsync.go) (model, validation, engine),
[ctsync_msg.go](../ctsync_msg.go) (wire format and ctnetlink messages),
[ctsync_linux.go](../ctsync_linux.go) (sockets), [ctsync_unit.go](../ctsync_unit.go) (unit,
VRRP hooks, API), [vrrp_ha.go](../vrrp_ha.go) (VRRP additions), [ios_ha.go](../ios_ha.go)
(grammar) and [cli_redundancy.go](../cli_redundancy.go) (show commands).

Everything here works with [HSRP](hsrp.md#with-ha-pairs) groups too: where this page says VRRP
`sync-group`, use the `name` of an HSRP group; where it says master, read active.

## Example

r1 (preferred) and r2: LAN 10.1.0.0/24 with the gateway 10.1.0.254, outside subnet
203.0.113.0/24 where both share 203.0.113.1, which is also the NAT address, and a direct
link `sync` between them.

```
interface eth0
 ip address 10.1.0.1 255.255.255.0                  ! r2: 10.1.0.2
 vrrp delay reload 30                               ! optional: see below
 ip nat inside
 zone-member security INSIDE
 vrrp 1 address-family ipv4
  address 10.1.0.254 primary
  priority 150                                      ! r2: 100
  timers advertise 300
  sync-group LAN
interface wan
 ip address 203.0.113.2 255.255.255.0               ! r2: .3
 ip nat outside
 zone-member security OUTSIDE
 vrrp 2 address-family ipv4
  address 203.0.113.1 primary
  priority 150
  timers advertise 300
  sync-group LAN
interface sync
 ip address 10.255.0.1 255.255.255.252              ! r2: .2
!
access-list 1 permit 10.1.0.0 0.0.0.255
ip nat pool PUB 203.0.113.1 203.0.113.1 netmask 255.255.255.0
ip nat inside source list 1 pool PUB overload
!
redundancy
 conntrack sync interface sync peer 10.255.0.2      ! r2: peer 10.255.0.1
 conntrack sync group LAN
 conntrack sync key 7c1b0f5e9a2d48c3
```

Translate to the shared outside address (a pool of the VRRP address), not with
`interface wan overload`: an interface's own address belongs to one router, and the
replies to it would never reach the other. NAT leaves the ARP of a pool address that is a
VRRP address to VRRP, so only the master answers for it.

## Commands

Under `redundancy` (global configuration; an extension, IOS has no equivalent):

| Command | Meaning | Default |
|---|---|---|
| `conntrack sync interface IFNAME [peer A.B.C.D\|X:X::X]` | The link the routers synchronise over. The socket is bound to the interface, so it works in the interface's VRF. With `peer`, messages go to that address (unicast, IPv4 or IPv6) and only its messages are accepted; without, to the multicast group 225.0.0.50 on the link | required |
| `conntrack sync key WORD` | Shared key (8-128 characters): every message carries an HMAC-SHA256 with it. Required. Hidden in `show running-config` for users without the secrets privilege, like every secret | - |
| `conntrack sync group WORD` | The VRRP `sync-group` whose mastership commits the cache | any VRRP group |
| `conntrack sync port <1-65535>` | UDP port, both ends | 3780 |
| `conntrack sync resync-interval <10-86400>` | Seconds between unsolicited transfers of the whole table | 300 |
| `conntrack sync purge-timeout <1-86400>` | When this router stops being master, the seconds its own synchronised connections have left (see "Failback") | 60 |
| `conntrack sync mark-mask 0xHEX` | The connection mark bits copied with a connection; the others stay as the receiving router sets them | `0xffffffff` |
| `conntrack sync ignore A.B.C.D/M\|X:X::X/M` | Do not synchronise connections with an address in the prefix (repeatable) | - |

Under an interface, as on IOS:

| Command | Meaning |
|---|---|
| `vrrp delay minimum <0-3600> [reload <0-3600>]`, `vrrp delay reload <0-3600>` | The VRRP groups of the interface wait `reload` seconds after the router starts, and `minimum` seconds after the interface comes back from a fault, before they take part. Meanwhile they are in state Init (`show vrrp` names the delay), and the other members of their sync groups stay backup |

Each line has a `no` form; `no redundancy` removes the block. JSON: `redundancy` with
`conntrack_sync` (`interface`, `peer`, `group`, `key`, `port`, `resync_interval`,
`purge_timeout`, `mark_mask`, `ignore`) and `vrrp_delays[]` (`interface`, `minimum`,
`reload`).

The firewall accepts the sync messages (`udp dport 3780` on the sync interface) under
`input-policy drop` or a WAN zone by itself.

## How it works

- **Events.** Each router subscribes to the kernel's conntrack events (new, update,
  destroy). After each read it sends what arrived, batched into datagrams of at most 1400
  bytes, so an event reaches the peer within about a millisecond. Not synchronised: the sync
  traffic itself, loopback, multicast and link-local addresses, connections the router opened
  itself or that end at one of its addresses (a port forward, which translates the
  destination, is synchronised), and the `ignore` prefixes.
- **Each router sends, each router keeps.** Both run the same engine; the backup normally
  has nothing to send. What a router receives goes into its *cache*, outside the kernel:
  the backup's kernel table stays empty of the master's connections, so a backup never
  forwards with stale state.
- **Messages.** UDP: a 24-byte header (magic `BRCS`, version, type, flags, node, sequence
  number, generation, time), the entries, and an HMAC-SHA256 over everything. Types:
  update, destroy, bulk request, bulk begin, bulk end, hello. An entry carries family,
  protocol, both tuples (addresses, ports, ICMP id/type/code), status, seconds left, mark,
  the zones of both directions, TCP state, window scales and flags.
- **Loss and restarts.** Every data message has the next sequence number; the hello sent
  every second carries the last one. A gap (in the middle or at the tail), a peer that
  starts or restarts (a new random node number), and an overflow of the kernel's event
  queue (`ENOBUFS`) each lead to a *bulk transfer*: the sender dumps its table between a
  begin and an end marker, and the receiver drops the cache entries the bulk did not
  contain. A bulk also goes out every `resync-interval`, which refreshes the cached
  timeouts. A request that is not answered within five seconds is repeated. A peer that
  sends nothing for three seconds is down.
- **Commit at takeover.** When a group of the sync group is about to become master, VRRP
  calls the engine synchronously, before the group adds its addresses and sends its
  gratuitous ARP. The engine writes every cached connection into the kernel
  (`IPCTNL_MSG_CT_NEW` with `NLM_F_CREATE`): the original tuple; a reply tuple that is the
  inverse of the original; `CTA_NAT_SRC`/`CTA_NAT_DST` naming exactly the translated address
  and port, so that the kernel sets up the same binding a packet would have; the status
  (confirmed, seen-reply, assured, the NAT bits); the timeout it had (at least 10 s); the
  mark under `mark-mask`; the zone (`CTA_ZONE` for both directions, or `CTA_TUPLE_ZONE` in
  the one direction a VRF's NAT gives a zone, see [nat.md](nat.md)). A TCP connection gets
  its state and window scales, and the "be liberal" flag in both directions: the new master
  never saw the sequence numbers, so it must not judge segments by a window it does not
  know. This is per connection; `nf_conntrack_tcp_be_liberal` stays as it is. An entry the
  kernel already has is updated instead (timeout, TCP state with "be liberal", the masked
  mark bits). The result is in `show conntrack sync` (`Last commit`) and the log.
- **Failback.** When the last group of the sync group stops being master, the router's own
  synchronised connections get `purge-timeout` seconds (the kernel keeps refreshing those
  that still pass, for example while hosts move). If it becomes master again within that
  time, its stale entries are updated from the cache rather than created.
- **Marks.** The whole mark is copied unless `mark-mask` says otherwise. Multi-WAN keeps
  the uplink of a connection in bits 24-26 and NAT's VRF routing uses bit 27 and bits
  0-15; both routers must then have the same uplinks and VRF table ids. To keep the
  receiving router's own bits, leave them out of the mask (for example
  `mark-mask 0x0800ffff` copies only NAT's bits).
- **VRFs.** A connection's zone is copied as is: a VRF's zone is its table id, so both
  routers need the same `table` for each VRF with NAT statements (set `table N` in the
  `vrf definition` on both). Without it each router chooses its own numbers
  ([Table numbers](vrf-vpn.md#table-numbers)): two routers with the same configuration can
  differ after VRFs were removed, and a connection would end up in the wrong VRF. The router
  logs a warning that names such VRFs. The sync link may be in a VRF of its own.

- **Carrier-grade NAT.** Port blocks are not synchronised. The router that takes over gives
  each subscriber the block that its connections use, and logs that; deterministic NAT needs
  nothing. See [cgnat.md](cgnat.md#together-with-other-features).

## Split brain, delays, tracking

- **Split brain** is both routers master at once: hosts and switches send to either, and
  NAT bindings split. The router notices it two ways:
  - VRRP: while master, it keeps hearing another master's advertisements (three, each
    within three intervals of the previous). RFC 9568 makes the master of lower priority
    give way at the first advertisement it hears, so this lasts only when one router does
    not hear the other (a one-way failure, a filter). `show vrrp` says
    `SPLIT BRAIN: another master keeps advertising` and counts the episodes; the log says
    `VRRP split brain`.
  - The sync link: each hello carries whether the sender is master. Both masters for two
    seconds is a split brain (a takeover overlaps for a moment): `show conntrack sync` and
    `show vrrp` (for the groups of the sync group) say so, `split_brains` counts it, and the
    log says `conntrack sync: split brain`. This catches a LAN split, where neither hears
    the other's advertisements but the sync link still works.
- **`vrrp delay reload`** keeps a router that just started from taking over before it has
  the peer's table: the bulk transfer usually takes well under a second, but routing
  protocols and DHCP leases may need longer. `vrrp delay minimum` does the same after the
  interface returns from a fault.
- **Tracking** of routes and IP SLA probes is VRRP's `track N decrement D` on `track N ip
  route ...` or `track N ip sla ...` objects ([policy-routing.md](policy-routing.md#track-objects)).
  To make a router give up mastership when its sync link fails, track the link:
  `track 9 interface sync line-protocol` and `track 9 decrement 60` in each group. Whether
  that is wise depends on the failure you fear more: a router without a sync link has a
  stale cache, but taking the gateway away because of it costs every connection too.

## Which connections survive

| Connection | Planned failover (priority change, `shutdown`, router stopped) | Unexpected failover (crash, power, links down) |
|---|---|---|
| Established TCP, UDP and ICMP flows through NAT and the zone firewall, created more than a few milliseconds before | Survive: same outside address and port; in the lab the longest gap was about 100 ms | Survive after the master-down time (3 advertisement intervals plus skew: about 1 s with `timers advertise 300`); in the lab TCP's longest gap was 1.5 s (a retransmission), UDP's 0.9 s |
| A connection whose first packets crossed the master in the last milliseconds before it died | - | Lost when its new-connection event had not left the master. Its next packets reach the new master without state: TCP is picked up mid-stream as a new connection (`nf_conntrack_tcp_loose`), NAT may choose another port, and the zone firewall drops the outside side's packets as unsolicited. The client usually sees a stall and a reset |
| Messages lost on the sync link | Repaired by a bulk transfer within about a second; a takeover before it completes misses the connections it would have brought | The same |
| TCP connections with window tracking | The committed entries do not check the window ("be liberal"), so retransmissions and segments in flight pass | The same |
| Expectations (FTP data, SIP media of the conntrack helpers) | Not synchronised: a related connection that had not opened yet fails; ones already open are ordinary entries and survive | The same |
| Connections to or from the router itself (BGP, SSH, DNS on the gateway address) | Not synchronised: they belong to one router | The same |
| Traffic without connection state (plain routing) | Unaffected; VRRP alone covers it | The same |

The router that comes back (restart, power) requests the whole table at once, so it is
ready to take over again after its bulk transfer; with preemption it should wait at least
that long (`preempt delay minimum` or `vrrp delay reload`).

## Show commands

| Command | Shows |
|---|---|
| `show redundancy` | Since when the router runs; per VRRP group: state, since when, sync group, flags (split brain, reason); sync groups as a whole; VRRP delays; conntrack sync role, peer, cache size and last commit; the last 32 state changes |
| `show conntrack sync` | The sync link, transport and port; this node and its role; the peer (node, address, role, last heard); whether a whole bulk arrived; cache size; last bulk received and sent; split brain; the last commit; the counters |
| `show conntrack sync statistics` | The counters only: messages and entries sent and received, send errors, authentication failures, malformed, stale (clock), duplicates or replays, lost messages, bulk requests and transfers both ways, kernel event overflows, peer restarts, split brains, commits, local events not synchronised |
| `show conntrack sync cache` | The connections the peer sent, as `show conntrack` shows connections, with zone (and VRF) and mark |
| `clear conntrack sync` | Drop the cache and request the peer's whole table |
| `clear conntrack sync statistics` | Reset the counters |

API: `GET /api/redundancy`, `GET /api/conntrack/sync`, `GET /api/conntrack/sync/cache`,
`POST /api/conntrack/sync/clear` (`?what=statistics` for the counters). `/api/vrrp` has
`split_brain`, `split_brains` and `sync_split_brain` per group.

## Security

- The key authenticates every message (HMAC-SHA256, Go's standard library); a message with
  another key is dropped and counted. Without the key nobody can add a connection to the
  cache, which would open a hole in the firewall at the next takeover.
- Replays: sequence numbers per node reject old messages; a message more than five
  minutes from the receiver's clock is dropped (keep the clocks within that, with NTP), so
  a recorded message cannot be replayed after the sender restarted for long.
- There is no encryption: the sync link carries every connection's addresses and ports.
  Use a dedicated link or VLAN between the two routers (or a VRF), not a shared segment.
- The key is a secret like the BGP passwords: redacted in `show running-config` for
  read-only users, the web UI, the API (unless `?secrets=1` on the local socket),
  archives and diffs.

## Dataplanes and limits

- Kernel: complete. VPP: NAT and the zone firewall already put every port in the kernel
  (`show dataplane` reason `NAT` or the zone firewall), VRRP keeps its interfaces there, and
  the sync interface stays in the kernel too (reason `conntrack sync`): conntrack is the
  kernel's.
- Two routers per sync link (an active/backup pair). Active/active pairs (each master of
  some groups) work as far as each router commits the other's connections when it takes a
  group over, but a connection that changes routers in both directions at once is not
  handled specially.
- The cached timeouts are those the master last reported (at each state change and each
  bulk); a committed connection with no traffic expires on the new master as the kernel
  decides.
- No synchronisation of expectations, conntrack labels, helpers' private state,
  sequence-number adjustments (`CTA_SEQ_ADJ`, used by helpers that rewrite payloads, such as
  FTP with NAT), or flowtable offload state (a committed connection is offloaded again by the
  new master's own rules).
- The commit runs before the takeover: tens of thousands of connections delay it by the
  time ctnetlink needs to create them (about 20-50 us each).

## Configuration synchronisation

Both routers of a pair need the same firewall, NAT and policy configuration, or a
failover changes what the network does. **Configuration synchronisation** copies the shared
sections of the configuration from the router that is the source to the other, whenever they
change. What belongs to one router (host name, addresses, router ID, VRRP priority, keys,
certificates) is never copied. It is off until configured, and independent of conntrack
synchronisation; the two can share the link.

The code is in [cfgsync.go](../cfgsync.go) (model, sections, taking a configuration apart and
merging), [cfgsync_store.go](../cfgsync_store.go) (what a router remembers, comparison),
[cfgsync_run.go](../cfgsync_run.go) (the engine), [cfgsync_net.go](../cfgsync_net.go) (TLS),
[cfgsync_unit.go](../cfgsync_unit.go) (unit, hooks, API),
[ios_cfgsync.go](../ios_cfgsync.go) and [cli_cfgsync.go](../cli_cfgsync.go).

### Example

On both routers (r2: `peer 10.255.0.1`, the same key):

```
redundancy
 config sync interface sync peer 10.255.0.2
 config sync key 8f0c2be1d7a94c3e5b6d            ! make one: openssl rand -hex 24
 config sync source vrrp-master group LAN        ! optional: default is any VRRP group
```

If only one of them has shared configuration so far, it is copied when that router is the
source. If both have, and it differs, nothing is copied until you choose:

```
r1# show redundancy config-sync diff
r1# redundancy config-sync push dry-run
r1# redundancy config-sync push force
```

### Commands

Under `redundancy` (an extension; IOS has no equivalent between two routers):

| Command | Meaning | Default |
|---|---|---|
| `config sync interface IFNAME peer A.B.C.D\|X:X::X` | The link and the other router's address on it. The sockets are bound to the interface, so the link works in the interface's VRF | required |
| `config sync key WORD` | 16-128 characters, the same on both routers. Hidden like every secret | required |
| `config sync port <1-65535>` | TCP port | 3781 |
| `config sync source vrrp-master [group WORD]` | The source is the router that is VRRP master, of any group or of a VRRP `sync-group` | this |
| `config sync source local`, `config sync source peer` | A fixed source: `local` on the router you configure, `peer` on the other | - |
| `config sync include SECTION` | Also synchronise a section that is not by default | - |
| `config sync exclude SECTION` | Do not synchronise a section that is by default | - |
| `config sync manual` | Compare only; copy with the commands below | off |

A section is synchronised only if both routers have it in their list; the receiver decides
for itself what it accepts. Lines can be typed in any order: until the interface, the peer
and the key are there (and a VRRP group for `vrrp-master`), the state is `INCOMPLETE` with
the reason. JSON: `redundancy.config_sync` (`interface`, `peer`, `key`, `port`, `source`,
`group`, `include`, `exclude`, `manual`).

| Exec command | What it does |
|---|---|
| `redundancy config-sync push` | Copy this router's shared sections to the peer now, whoever is the source |
| `redundancy config-sync pull` | Copy the peer's to this router |
| `... section SECTION` | Only that section |
| `... dry-run` | The receiving router validates the change and answers what it would change (lines and units); nothing is applied |
| `... force` | Also where it overwrites something that was only configured on the receiving router. Without it such a copy is refused and names the sections |
| `show redundancy config-sync` | State and reason, source, link, peer and version, last sync, per section whether it is synchronised (and if not, why), its state, whether it is saved on both, the last events |
| `show redundancy config-sync diff [SECTION]` | `-` lines are only here, `+` lines only on the peer |
| `clear redundancy config-sync` | Forget the history: the routers are compared from scratch, as at the first contact |

API: `GET /api/redundancy/config-sync`, `GET /api/redundancy/config-sync/diff?section=`,
`POST /api/redundancy/config-sync/push` and `/pull` (`section=`, `force=1`, `dry-run=1`),
`POST /api/redundancy/config-sync/clear`.

### Sections

| Section | By default | Contents |
|---|---|---|
| `access-lists` | yes | IP, IPv6 and MAC access lists, time ranges |
| `object-groups` | yes | Object groups and address lists |
| `firewall` | yes | `firewall`, zones, zone pairs, inspect class, policy and parameter maps, `ip conntrack exclude`, `utd` |
| `nat` | yes | `ip nat`, `nat source`, `nat66`, `nat64` statements and pools |
| `qos` | yes | Class maps and policy maps |
| `policy` | yes | Route maps, prefix lists, community and AS path lists, local policy routing |
| `dhcp` | no | DHCP and DHCPv6 pools and options, `ip forward-protocol` |
| `dns` | yes | `ip dns` (not `ip dns listen`), `ip host`, `ip domain`, `ip name-server` |
| `users` | yes | `username` |
| `interface-policy` | yes | On interfaces that both routers have configured under the same name: `ip access-group`, `ipv6 traffic-filter`, `mac access-group`, `ip nat`, `nat66`, `nat64`, `zone-member`, `firewall`, `service-policy`, `ip policy`, `ip verify`, `ip helper-address`, `ip tcp adjust-mss`, `ip dns` |
| `aaa` | no | AAA, RADIUS, TACACS+ |
| `automation` | no | Event manager applets, kron, CLI macros |
| `bgp` | no | `router bgp`, without `bgp router-id` and `bgp cluster-id` |
| `logging` | no | `logging`, `service timestamps` |
| `management` | no | Lines, banners, login protection, `ip ssh` without its listen addresses and VRFs |
| `mdns` | no | mDNS service lists |
| `monitoring` | no | SNMP, flow export, sFlow, alerts, history |
| `static-routes` | no | `ip route`, `ipv6 route` |
| `time` | no | NTP, time zone |
| `tracking` | no | `ip sla`, `track` |
| `vrf` | no | VRF definitions without the route distinguisher |
| everything else | never | Host name, router ID, interfaces and their addresses, VRRP, IGPs, MPLS, `redundancy`, certificates, key chains, WireGuard, dataplane, web listener, sysctls, archive, uplinks |

- Ports that hosts open with [`ip nat port-mapping`](port-mapping.md#vrfs-several-uplinks-and-ha-pairs)
  are not copied: only the active router answers, and the hosts ask it again after a takeover.
- Interface names in the shared sections (`ip nat inside source list 1 interface wan
  overload`) mean the same interface on both: give the interfaces of both routers the same
  names. An interface only one router has is listed and left alone.
- A shared section may refer to one that is not shared (a NAT statement `vrf red`, a route
  map with `track 3`, a policy with a VRF). The peer then needs that part by hand, or the
  section has to be included; otherwise it refuses the change and says what is missing.
- Trustpoints, keys, ACME accounts and `ip ddns` methods stay each router's own. Which ACME
  challenge works on a pair: [docs/pki.md](pki.md#ha-pairs).
- `users` has the web users (`username NAME secret`) and the SSH users. The servers, `ip http
  server` and `ip ssh server`, are not shared: on a router without one, its users are kept and
  nobody can log in with them. A peer with an older release refuses `users` instead.
- `dhcp` is not synchronised by default, because the DHCP server has no failover protocol: two
  routers with the same pool answer on the LAN without knowing each other's leases, and can
  give one address to two clients. Give each router its own range. Include `dhcp` only if the
  pools are safe to share, for example when they hold reservations only.

### Who changed what

Each router remembers, per section, the text both last agreed on, with a number that grows
with each synchronisation, in `<configuration file>.config-sync` (mode 0600). Comparing
"changed since" on both sides tells what to do without comparing clocks:

| Situation | What happens |
|---|---|
| Changed on the source only | Copied, about two seconds after the last line was typed |
| Changed on the other router only | Kept there and reported (`changed on the router that is not the source`), never overwritten. Entering `configure terminal` there prints a warning. When that router becomes master its change is copied |
| Changed on both (a split, or an edit on the backup) | Conflict: that section is left alone on both and reported. Other sections continue |
| Changed on the master of the time, while the other was away | Copied when it returns, even if mastership went back first |
| Never synchronised and different | As a conflict, unless the receiver has nothing in that section |
| Both routers are the source (both master, or both `source local`) | Nothing is copied |
| A router restarted without `write memory` and lost a change that was already copied | With `vrrp-master` it gets the change back from the peer. With a fixed source nothing is copied until you choose, because the restart may have been meant to undo it |

You solve a conflict with `push` or `pull`, for all sections or one. What `force`
overwrites stays in the archive of the router it was overwritten on.

### How a change is applied

- The receiver puts the sections in the place of its own, validates the result as any
  configuration and checks that nothing else changed. A transfer is applied whole or not at
  all, through the reconciler, so only what differs is touched: running connections and
  sessions stay.
- It is a normal change there: a revision with source `config-sync` and the user and
  revision of the origin (`show archive`), and rollback works. A rollback on the receiver
  is a change on the router that is not the source: it stays, and is reported.
- **Confirmed commits.** While a commit is on trial on either router, nothing is copied
  (state `HELD`). The change goes to the peer when it is confirmed, and never if it is
  rolled back.
- **Locks.** If somebody holds the configuration lock on the receiver, or it is busy with
  another change, the copy waits
  (`WAITING`) and is tried again.
- **Saving.** A change is saved on the receiver when it is saved on the source: `write
  memory` on the source saves the shared sections on both. Only those are written to the
  receiver's startup configuration; its own unsaved changes stay unsaved.
- **Refused changes.** If the change does not validate or does not start on the receiver,
  the receiver keeps running what it ran, the source keeps its change, and the state is
  `REFUSED` with the reason. It is tried again when anything in either configuration changes, or
  with `push`.
- **Different versions.** Synchronisation works between versions. A section with a line the
  other version cannot read, or would write differently, is refused with the line and both
  version numbers; the other sections are copied. It follows by itself after the upgrade.

### Security

- TLS 1.3 with authentication of both ends. The key pair both use is derived from `config
  sync key` (PBKDF2, 600000 rounds, to an Ed25519 key), so there are no certificates to
  manage or renew, and clocks do not matter. A router with another key sees nothing. Every
  connection has fresh keys, so a recorded one can neither be decrypted later nor replayed.
- Use a long random key. Someone who can connect as the peer address can try guesses
  offline against the certificate; the key derivation only makes that slow.
- The port accepts connections from the peer address on the sync interface only, eight at a
  time, and at most 4 MB per message. With `input-policy drop` or zones the firewall rule is
  added by itself.
- The receiver refuses sections it does not synchronise, and lines that do not belong to
  the section they were sent in. So the peer can never change `redundancy`, interfaces,
  keys or anything else that is local. But it can change what is shared, `users` included:
  whoever controls one router controls the shared part of the other. Exclude `users` if
  that is not acceptable.
- `diff` and `dry-run` hide secrets.

### Limits

- Two routers. Removing an interface or a VRF that only the receiver has is up to you.
- On VPP the sync interface stays in the kernel (reason `config sync`); the sections are
  configuration, so they work with either dataplane, also when the routers differ in it.
- Comparison is per section (per interface for `interface-policy`), not per line: two edits
  in the same section on both sides are a conflict even if they do not overlap.

## Lab

`bash lab/ha/verify.sh` (in your private Docker daemon; about 2 minutes) builds
[lab/ha/flow.go](../lab/ha/flow.go), then runs two routers (VRRP pair, NAT to the shared
outside address, zone firewall), a client and a server in network namespaces, in the global
table and again with the LAN in VRF `red` (VRF-aware NAT, conntrack zone 1001). A TCP
connection and a UDP flow send a counter every 100 ms, echoed by the server. It checks:
the cache on the backup holds the flows (with the zone), and its kernel does not; (a) a
planned failover (the backup's priority raised): commit, the same NAT binding in the new
master's kernel, both flows continue, TCP not reset, the server sees the same address and
port, an unsolicited connection from outside is still dropped; a second flow started on
the new master reaches the other's cache; (b) an unexpected failover (`kill -9` and the
router's links down): both flows continue on the old master, which updates its stale
entries and creates the new ones; the dead router comes back, receives the whole table,
and the peer counts its restart (its LAN group waits out `vrrp delay reload` first); a one-way VRRP failure is reported as a split brain by
VRRP and by the sync link, and its end too. `VRFS=default`, `VRFS=red`, `VRFS=hsrp` or `VRFS=hsrp-red` (HSRP groups) runs one pass,
`HOLD=start|planned|unexpected|end` keeps the lab running at that point.

Then [lab/ha/config.sh](../lab/ha/config.sh) runs configuration synchronisation between two
routers, with the link in the global table and in a VRF: the first copy to an empty r2, the
link's traffic captured and searched for clear text, a change on the master with a
connection through the pair and one to the backup itself, `write memory`, confirmed commits
(confirmed and rolled back), a failover and a change on the new master, a split with a
conflict (diff, refused push, dry run, pull), a change that the peer's kernel refuses, a
peer built without one command, the peer killed at different points of a sync, another key, and
removal. `VRFS=none` runs only this part, `CONFIG=0` leaves it out.

## Troubleshooting

| Symptom | Check |
|---|---|
| `show conntrack sync` says `Peer unknown` or `down` | The routers do not hear each other: same `port` and `key` on both? `Authentication failures` counts a key mismatch, `Stale` a clock more than five minutes off. With `peer`, the address must be the other router's address on the sync link. `show running-config` must have `conntrack sync interface` on both |
| `Synchronised: no` stays | A bulk transfer never completes: `Lost messages` grows (a lossy link, or the receiver's socket buffer overflowing during big transfers); `Bulk requests sent` should be answered by the peer's `Bulk transfers sent` |
| Connections break at a failover anyway | `show conntrack sync` on the new master: `Last commit` must show the connections created; `failed` names the first errors (a kernel without NAT support (`nf_nat`) cannot take bindings). The NAT address must be a VRRP address (a pool), not `interface X overload`. Both routers need the same NAT and zone configuration and the same VRF table ids |
| The new master drops packets of committed TCP connections as invalid | They should be "be liberal": check that the entry exists (`show conntrack`) with the same outside port; a host that kept sending to the old master's MAC (no gratuitous ARP accepted) needs `virtual-mac` |
| `SPLIT BRAIN` | Both routers are master: `show vrrp` (advertisements received), a filter or one-way link between them; `show redundancy` lists the transitions |
| `Kernel event overflows` grows | The kernel dropped events (a burst of new connections): each overflow sends a bulk; nothing to do unless it is constant |
| A router takes over at boot before it has the table | Add `vrrp delay reload N` to its VRRP interfaces |
| `show redundancy config-sync` says `PEER-DOWN` | The reason is on the next line. `does not answer`: is `config sync` configured on the peer with this router's address as `peer`, the same port, the link up? A connection from another address than `peer` is closed without an answer. `another "config sync key"`: the keys differ |
| `CONFLICT` | Both routers have something the other does not. `show redundancy config-sync diff`, then `push` or `pull` with `section NAME` and `force` |
| `REFUSED` | The peer could not read, validate or start the change; the reason names the section. Fix it on either router, exclude the section, or upgrade the older router; `redundancy config-sync push` tries again at once |
| `HELD` | A confirmed commit waits for `configure confirm` on one of the routers |
| A section is `no: not synchronised on the peer` | `config sync include`/`exclude` differ between the routers |
| `the peer has this router's own identity` | One router's disk is a copy of the other's: `clear redundancy config-sync` on one of them |

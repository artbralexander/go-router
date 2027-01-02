# CLI and API reference

Every `show` command the router has, and every HTTP endpoint behind them. The CLI is a client of the
daemon's HTTP API on the Unix socket `/run/bgprouter/api.sock`, so each command below is one or more of the endpoints at the end.
This file is checked by a test (`TestOperatorReferenceCoversCommands`): a new `show` command or endpoint
that is not listed here fails the build.

Run a command interactively (`bgprouter cli`), one-shot (`bgprouter cli -c "show bgp summary"`), or over
the API. Commands that take a VRF also accept `vrf NAME` (for example `show ip route vrf red`); the
`vrf` forms are not repeated below. `?` lists what can follow, Tab completes keywords and
interface names (see [valid interface names](configuration.md#valid-interface-names-in-configuration-mode)).
After `interface`, Tab and `?` also offer the types the router can create (`Loopback`, `Dialer`, `pppoe`,
`Tunnel`, `gre`, `wg`, `Vlan`, `Port-channel`, `bg`) when no existing interface matches what you typed:
`interface Loo<Tab>` gives `interface Loopback`, and you add the number.

## System

| Command | Shows |
|---|---|
| `show version` | System hardware and software status |
| `show boot` | System image slots, the running and default one, a trial, the router version if `reload live` replaced it, what `install previous` has chosen, and the last failed upgrade (VM image; see [upgrades.md](upgrades.md)) |
| `show reload live` | The last `reload live`: versions, duration, BGP sessions handed over, whether the new version was accepted ([live-upgrade.md](live-upgrade.md)) |
| `show install patch` | Kernel live patches: kernel, state, whether they are loaded ([live-upgrade.md](live-upgrade.md#kernel-fixes-live-patches)) |
| `show system mode` | Normal or maintenance mode, which protocols ask for other paths, and what still brings traffic here ([live-upgrade.md](live-upgrade.md#a-new-kernel-with-two-routers)) |
| `show software authenticity` | The keys whose signatures `install` accepts, where they come from, revoked ones, and when the running image was built ([upgrades.md](upgrades.md#signed-images)) |
| `show running-config` | Current operating configuration |
| `show running-config interface WORD` | Interface name |
| `show processes` | Router components (one per protocol or service), their state, restarts and last error, and how many bad inputs were recovered from, how many goroutines run, the daemon's open file descriptors and resident memory (Linux; what a leak shows first, see [lifecycle soak](operations.md#lifecycle-soak)) ([operations.md](operations.md#failure-handling)) |
| `show tech-support` | Show system information for Tech-Support |
| `show logging` | Logging destinations (console, buffer, syslog hosts with sent/dropped/error counters, persistent files, subsystem levels), then the buffer ([system.md](system.md#logging)) |
| `show logging persistent` | The last 500 lines of the persistent log files |
| `show startup-config` | Contents of startup configuration |
| `show clock` | The system clock in the configured time zone; a leading `*` means not synchronised |
| `show clock detail` | Also the time source: NTP, PTP, another NTP client, or none |
| `show ptp clock running`, `show ptp clock running domain <0-127>` | The [PTP](ptp.md) clock: state, who sets the system clock, ports with role, state and time stamps, peers, and the clocks that PTP reads or sets |
| `show ptp clock dataset default`, `show ptp clock dataset current`, `show ptp clock dataset parent`, `show ptp clock dataset time-properties` | This clock; steps, offset and delay to the master; the master and grandmaster; UTC offset and leap seconds |
| `show ptp port dataset port`, `show ptp port dataset foreign-master` | Each clock port with its settings; the masters it hears (`*`: followed) |
| `show ptp port counters` | PTP messages by type, ignored, malformed, over the rate limit, without a time stamp |
| `ptp clock step` | Accept the time of a master that is refused because it is over 128 ms away, once, within the next minute |
| `show privilege` | `Current privilege level is N`: the level of this session, as the daemon sees it (local socket: the SSH user's level; 15 without one) |
| `show parser view` | The [parser view](roles.md) of this session: `Current view is 'NAME'`, `root` without one |
| `show parser view all` | Every view: superview or not, whether it has a secret, its users, its lines, and those that match no command of this release. Unrestricted sessions only |
| `show parser macro`, `show parser macro brief`, `show parser macro name WORD` | The [CLI macros](macros.md): all with their lines, only the names, one |
| `show parser macro description`, `show parser macro description interface WORD` | Which macros were applied to the router and to its interfaces |
| `show ip vrf`, `show ip vrf detail` | The older IOS spelling of `show vrf` and `show vrf detail`. With a [second L3VNI](vrf-vpn.md#another-l3vni-in-the-other-fabric) the list has both (`5000, 6000`), and `detail` the lines `Fabric-external L3VNI 6000, EVPN RD ...` with its route targets, or why it is not used |
| `show vrf leaks`, `show vrf leaks WORD`, `show ip vrf leaks`, `show ip vrf leaks WORD` | Local route leaking between VRFs ([vrf-vpn.md](vrf-vpn.md#local-route-leaking)): each direction (source, importing VRF, shared route targets, export and import map), then every leaked route of all importing VRFs or of VRF WORD: prefix, source VRF and protocol, next hop and interface in the source VRF, metric, tag, whether the importing VRF's BGP got it (`BGP yes`) and its AS path. `show ip route vrf X` marks leaked routes `V` with `(vrf SOURCE)` after the interface; `show bgp vrf X` writes their next hop as `NEXTHOP@SOURCE` and `show bgp vrf X PREFIX` says `Imported from vrf SOURCE` |
| `show ntp associations` | NTP servers: state (`*` system peer, `+` candidate, `x` falseticker), ref ID, stratum, when, poll, reach, delay, offset, jitter |
| `show ntp associations detail` | Per server: address, VRF, source, version, counters, root delay and dispersion, authentication, last error |
| `show ntp status` | Synchronised or not, stratum, reference, offset, clock steps and slews, kernel state, serving counters, the VRFs clients are served in |
| `show reload` | The scheduled reload, its reason and who scheduled it |
| `show watchdog` | The watchdog device, its identity, timeout, keep-alives, health checks and any failing check (system.md#watchdog) |
| `show login` | The web UI's failed-login limit (`login block-for` or the default), the password minimum length, and the source addresses blocked now |
| `show event manager policy registered` | Each event manager applet: its event, runs, failures, events skipped while it ran, and the last run and result (system.md#event-manager) |
| `show event manager history events`, `show event manager history events detail` | The last 32 applet runs: time, applet, trigger, duration, result; `detail` adds the full trigger and each run's output |
| `event manager run NAME` | Run an applet with `event none` now |
| `show kron schedule`, `show kron schedule detail` | Each kron occurrence: its schedule, the next run, runs, failures and the last result; `detail` adds the output of the last run |
| `show processes cpu` | CPU use (5 s, 1 min, 5 min), load average, and Linux processes by PID |
| `show processes cpu sorted` | The same, busiest first |
| `show processes cpu history` | CPU use as text graphs: the last 10 minutes, 60 minutes and 72 hours; needs `history` ([monitoring.md](monitoring.md#history)) |
| `show processes memory` | System memory and swap; the router's heap and goroutines |
| `show platform` | Vendor, product, board, BIOS, CPU, memory and kernel |
| `show inventory` | Chassis and serial number, network ports (driver, PCI ID, MAC), disks |
| `show environment` | Hardware sensors with thresholds and state |
| `show environment all` | The same as `show environment` |
| `show environment temperature` | Temperature sensors only |
| `show file systems` | Mounted file systems with size, free space and use |
| `show users` | Management sessions: CLI on the console (`con N`) and over SSH (`vty N`), web UI logins (`http N`); user, client, idle time, privilege, how authenticated; `*` is this session ([aaa.md](aaa.md#sessions)) |
| `show aaa servers` | RADIUS and TACACS+ servers: requests, accepts, rejects, timeouts, errors, accounting requests and responses, last answer, round trip, last error |
| `show aaa local user lockout` | Local users with failed logins and whether `max-fail` locked them |

Exec commands of the AAA area ([aaa.md](aaa.md)), privilege 15: `clear line vty|con|http N`
(ends a session: the CLI process is hung up, a web login must log in again),
`clear users NAME` (every session of a user), `clear aaa local user lockout username NAME|all`.
With command authorization, a refused line prints `% Command authorization failed.`

Exec commands of the system area ([system.md](system.md)): `clock set hh:mm:ss DAY MONTH YEAR`,
`reload live`, `reload fast` and `install patch SOURCE [unverified]` or `install patch remove NAME`
([live-upgrade.md](live-upgrade.md)),
`reload in MMM|HHH:MM [REASON]`, `reload at HH:MM [DAY MONTH] [REASON]`, `reload cancel`,
`clear logging`. They need privilege 15; at a lower privilege the prompt ends in `>`
and `configure` is refused.

The installer is not a router command. On the [installer ISO](vm.md#install-on-hardware),
from the `linux` shell:

| Shell command | Description |
|---|---|
| `bgprouter mesh key generate\|show\|import` | Keys of a [WireGuard mesh](wg-mesh.md#provision-each-site) in the key store; prints public keys only |
| `bgprouter mesh cert issue\|import` | Issue a site's certificate with the root key (`-renew-for` lets an issuer renew it); import one |
| `bgprouter mesh issuer issue\|import` | Approve an [issuer](wg-mesh.md#certificates-that-renew-themselves) with the root key; import its certificate on the anchor |
| `bgprouter mesh token create\|show` | Make a [join token](wg-mesh.md#add-a-site-with-a-token) with the root key; say what one is good for (read from standard input) |
| `bgprouter mesh join [-apply]` | Join a mesh with the token on standard input: keys, certificate, configuration |
| `bgprouter mesh crl issue\|import\|show` | Sign the next [revocation list](wg-mesh.md#revoke-a-certificate) with the root key; import one at any router; show one |
| `bgprouter anchor [init\|check\|health]` | Run only the [anchor of a WireGuard mesh](wg-anchor.md#commands); make its keys and configuration; check a configuration; can sites enroll? |
| `bgprouter system install [DISK] [--yes]` | Write the router onto a disk; without `DISK`, list the disks and ask |

## Interfaces and layer 2

| Command | Shows |
|---|---|
| `show interfaces` | Interface status and configuration |
| `show interfaces brief` | Brief summary |
| `show interfaces status` | Line status |
| `show interfaces description` | Interface description |
| `show interfaces switchport` | Show interface switchport information |
| `show interfaces switchport WORD` | Interface name |
| `show interfaces WORD` | Interface name; also speed, duplex, autonegotiation, link flaps and the last link change, five-minute input and output rates, when the counters were cleared, and a link setting that is not in effect ([interfaces.md](interfaces.md#statistics-and-link-monitoring)) |
| `show interfaces counters` | Octets and packets in and out, multicast in, and the five-minute rates, per interface |
| `show interfaces counters errors` | Receive errors and drops, FCS, frame and overrun errors, transmit errors and drops, collisions |
| `show vlan` | VTP VLAN status |
| `show vlan brief` | VTP all VLAN status in brief |
| `show vlan id <1-4094>` | VLAN id |
| `show spanning-tree` | Spanning tree topology |
| `show spanning-tree vlan <1-4094>` | The spanning tree that carries a VLAN |
| `show spanning-tree vlan <1-4094> detail` | The same with timers, designated bridges and BPDU counts |
| `show spanning-tree mst` | MST instances, their regional roots and ports |
| `show spanning-tree mst detail` | The same with designated bridges and BPDU counts |
| `show spanning-tree mst <0-4094>` | One MST instance |
| `show spanning-tree mst <0-4094> detail` | One MST instance in detail |
| `show spanning-tree mst configuration` | Name, revision and VLAN mapping of the MST region |
| `show spanning-tree mst configuration digest` | The same with the digest that neighbors compare |
| `show spanning-tree interface WORD` | One port in every spanning tree |
| `show spanning-tree interface WORD detail` | One port in every spanning tree, in detail |
| `show spanning-tree detail` | Every tree with timers, topology changes, designated bridges and BPDU counts |
| `show spanning-tree summary` | Spanning tree defaults, and ports per state |
| `show spanning-tree inconsistentports` | Ports held back by loop guard, root guard or a VLAN mismatch |
| `show spanning-tree blockedports` | Blocked ports per tree |
| `show spanning-tree root` | Root bridge, cost and root port per tree |
| `show mac address-table` | MAC forwarding table |
| `show mac address-table vlan <1-4094>` | VLAN id |
| `show mac address-table interface WORD` | Interface name |
| `show mac address-table dynamic` | Dynamic entries |
| `show mac address-table static` | Static entries |
| `show etherchannel` | EtherChannel information |
| `show etherchannel summary` | One-line summary per channel-group |
| `show ip igmp snooping` | IGMP/MLD snooping and querier state of the switch (`sw0`) and the bridge groups |
| `show ip igmp snooping groups` | Multicast groups the bridges have learned (IPv4 and IPv6), per VLAN and port, from the kernel's MDB |
| `show etherchannel detail` | Per channel: bonding mode, link monitor, LACP rate and system priority, min-links, primary and active member; per member: link, bundled, speed, duplex, link failures, LACP partner |
| `show port-security` | Ports with port security: maximum, current addresses, violations, action ([layer2.md](layer2.md#port-security)) |
| `show port-security interface WORD` | One port: status (secure-up, secure-down, secure-shutdown), mode, maximum, addresses, last violating source, violation count |
| `show port-security address` | The secure MAC addresses, configured or learned, per port |
| `clear spanning-tree detected-protocols [interface WORD]` | Try the rapid protocol again on ports that fell back to 802.1D |
| `clear port-security all\|dynamic [interface WORD]` | Forget learned secure addresses and bring err-disabled ports back up |
| `show authentication sessions` | Hosts on the ports with access control: MAC, method (`dot1x`, `mab`), domain, status, session ID ([dot1x.md](dot1x.md#show-and-clear)) |
| `show authentication sessions details` | The same with user, VLAN, access list, timers, server, counters, and why a host is refused |
| `show authentication sessions interface WORD` | The hosts of one port |
| `show authentication sessions interface WORD details` | The same with details |
| `show authentication sessions mac H.H.H` | One host, with details |
| `show authentication sessions mac H.H.H details` | The same |
| `show dot1x` | Whether 802.1X is on, the CoA listener and its counters, settings that leave a port open or closed for good |
| `show dot1x all` | Every port with access control: mode, state, VLAN in effect, violations, timers |
| `show dot1x all details` | The same with the hosts of each port |
| `show dot1x all statistics` | EAPOL counters of every port |
| `show dot1x interface WORD` | One port: mode, state, VLAN in effect, violations, timers |
| `show dot1x interface WORD details` | The same with its hosts |
| `show dot1x interface WORD statistics` | Its EAPOL counters |
| `show dot1x supplicant` | The router's own logins at its switches: state, method, the server's certificate, why it failed ([dot1x.md](dot1x.md#the-router-logs-in-itself)) |
| `show dot1x statistics` | The same as `show dot1x all statistics` |
| `clear authentication sessions [interface WORD\|mac H.H.H]` | End sessions; except with `mac` this also brings back up ports that port access control err-disabled |
| `dot1x supplicant restart` | The router logs in again on every port with `dot1x pae supplicant` |
| `dot1x supplicant restart interface WORD` | The same on one port |
| `dot1x re-authenticate interface WORD` | Authenticate the hosts of a port again; they keep their access meanwhile |
| `show macsec` | Ports with MACsec: secured or why not, cipher, traffic key, peers, counters ([macsec.md](macsec.md#show-and-clear)) |
| `show macsec interface WORD` | One port |
| `show macsec summary` | One line per port |
| `show mka sessions` | Key agreement, one line per port and key: source, status, key server, peers |
| `show mka sessions detail` | The same with member IDs and every peer |
| `show mka sessions interface WORD` | The keys of one port |
| `show mka sessions interface WORD detail` | The same with details |
| `show mka statistics` | Key agreement messages sent, received and refused by reason, and traffic keys, per port |
| `clear mka sessions [interface WORD]` | Start the key agreement again; a must-secure port is closed until it is done |
| `show ip dhcp snooping` | DHCP snooping: VLANs, checks, ports with trust and rate limit ([lan-guard.md](lan-guard.md)) |
| `show ip dhcp snooping binding` | Learned IPv4 bindings: address, MAC, lease, VLAN, port |
| `show ip dhcp snooping binding interface WORD` | Those of one port |
| `show ip dhcp snooping statistics` | Refused and accepted DHCP messages per port and reason |
| `show ip source binding` | IPv4 bindings, static ones included |
| `show ip source binding interface WORD` | Those of one port |
| `show ip arp inspection` | ARP inspection: extra checks, access lists, ports with trust and rate limit |
| `show ip arp inspection statistics` | Refused and accepted ARP packets per port and reason |
| `show ip verify source` | IP source guard: the addresses each port may send from, or why it is inactive |
| `show ip verify source interface WORD` | One port |
| `show ipv6 neighbors binding` | IPv6 bindings: from neighbor discovery, DHCPv6 and the configuration |
| `show ipv6 neighbors binding interface WORD` | Those of one port |
| `show first-hop-security` | Every guard per port and VLAN, enforcing or monitoring, with refused frames |
| `show first-hop-security violations` | Refused frames by host: last seen, port, MAC, address, reason |
| `show first-hop-security statistics` | Refused frames per port and reason |
| `show first-hop-security policies` | IPv6 RA guard, DHCPv6 guard, ND inspection and source guard policies and where they apply |
| `clear ip dhcp snooping binding *\|A.B.C.D\|interface WORD` | Forget learned IPv4 bindings; the hosts need a new DHCP exchange |
| `clear ipv6 neighbors binding *\|X:X::X\|interface WORD` | Forget learned IPv6 bindings |
| `clear first-hop-security counters` | Reset the counters and the list of violations |
| `show cdp` | CDP timers ([switching.md](switching.md#cdp)) |
| `show cdp neighbors` | CDP neighbors: device, local interface, holdtime, capabilities, platform, port |
| `show cdp neighbors detail` | With addresses, software version, native and voice VLAN, duplex, mismatches |
| `show cdp neighbors WORD` | Neighbors on one interface |
| `show cdp neighbors WORD detail` | The same with everything they announce |
| `show cdp entry WORD` | One neighbor by its device ID, `*` for all |
| `show cdp interface` | The ports CDP runs on, and why one does not hear its neighbors |
| `show cdp interface WORD` | One port |
| `show cdp traffic` | CDP counters |
| `clear cdp table\|counters` | Forget the neighbors, or the counters |
| `show udld` | UDLD per port: mode, state, phase, neighbors ([switching.md](switching.md#udld)) |
| `show udld WORD` | One port |
| `show udld neighbors` | Neighbors of every port |
| `udld reset` | Bring the ports up again that UDLD shut down |
| `show ethernet cfm maintenance-points local`, `show ethernet cfm maintenance-points local detail` | MEPs and MIPs of this router, their defects, or why one does not run ([ethernet-oam.md](ethernet-oam.md)) |
| `show ethernet cfm maintenance-points remote`, `show ethernet cfm maintenance-points remote detail`, `show ethernet cfm maintenance-points remote detail mpid <1-8191>` | Remote MEPs: address, port and interface state, RDI, age |
| `show ethernet cfm domain` | Domains and their services |
| `show ethernet cfm errors` | Lost, wrong and cross-connected continuity checks |
| `show ethernet cfm statistics` | Frames per maintenance point |
| `show ethernet cfm traceroute-cache` | Results of earlier traceroutes |
| `show ethernet oam summary` | Link OAM (802.3ah): the other end of each link, its abilities, the state ([ethernet-oam.md](ethernet-oam.md#link-oam)) |
| `show ethernet oam discovery`, `show ethernet oam discovery interface WORD`, `show ethernet oam statistics`, `show ethernet oam statistics interface WORD`, `show ethernet oam status`, `show ethernet oam status interface WORD` | Both ends of a link; OAMPDU counters and events; settings and thresholds |
| `ethernet oam remote-loopback start\|stop interface IF` | Let the other end of the link send everything back: **the link carries no traffic until `stop`** |
| `ethernet oam remote-loopback test interface IF [count <1-10000> [size <60-1514>]]` | Frames that come back during the loopback |
| `clear ethernet oam statistics [interface IF]` | Counters and events of link OAM |
| `show ethernet ring g8032 brief`, `show ethernet ring g8032 brief WORD`, `show ethernet ring g8032 brief WORD instance <1-64>`, `show ethernet ring g8032 status`, `show ethernet ring g8032 status WORD`, `show ethernet ring g8032 status WORD instance <1-64>`, `show ethernet ring g8032 statistics`, `show ethernet ring g8032 statistics WORD`, `show ethernet ring g8032 statistics WORD instance <1-64>` | [Ring protection](ethernet-oam.md#ring-protection): state and ports of each instance; timers and VLANs; counters |
| `show ethernet ring g8032 profile`, `show ethernet ring g8032 profile WORD` | Timer profiles |
| `ethernet ring g8032 force-switch\|manual-switch WORD instance <1-64> port0\|port1` | Close a ring port of this node instead of the protection link |
| `ethernet ring g8032 clear WORD instance <1-64>` | End that, or go back to normal without waiting |
| `clear ethernet ring g8032 statistics [WORD [instance <1-64>]]` | Counters of the rings |
| `clear ethernet cfm errors [domain WORD]`, `clear ethernet cfm maintenance-points remote [domain WORD]`, `clear ethernet cfm statistics\|traceroute-cache` | Forget errors, remote MEPs, counters or traceroutes |
| `ping ethernet mpid <1-8191>\|H.H.H\|multicast domain WORD vlan <1-4094>\|port\|service NAME [source <1-8191>] [repeat N] [size N] [timeout N] [interval N]` | CFM loopback |
| `traceroute ethernet mpid <1-8191>\|H.H.H domain WORD vlan <1-4094>\|port\|service NAME [source <1-8191>] [ttl N] [timeout N]` | CFM linktrace |
| `show monitor` | Port mirroring sessions: sources, destinations, why one is down ([switching.md](switching.md#port-mirroring)) |
| `show monitor detail` | With the copied and failed frames of each destination, and what else arrived there and was dropped |
| `show monitor session <1-66>`, `show monitor session <1-66> detail` | One session |
| `show monitor session all`, `show monitor session all detail` | All sessions |
| `show monitor session local`, `show monitor session local detail` | Local sessions |
| `show monitor session erspan-source`, `show monitor session erspan-source detail` | ERSPAN source sessions |
| `show monitor session erspan-destination`, `show monitor session erspan-destination detail` | ERSPAN destination sessions |
| `show storm-control` | Storm control per port and traffic: state, thresholds, current rate, dropped frames ([switching.md](switching.md#storm-control)) |
| `show storm-control broadcast`, `show storm-control multicast`, `show storm-control unicast` | One kind of traffic |
| `show storm-control WORD` | One port |
| `show storm-control WORD broadcast`, `show storm-control WORD multicast`, `show storm-control WORD unicast` | One port, one kind of traffic |
| `show vpc`, `show vpc brief` | Multichassis port-channels: state, role, the paths to the other router, and each vPC with the reason when it is down ([vpc.md](vpc.md#looking-at-it)) |
| `show vpc <1-1023>` | One vPC |
| `show vpc role` | Role, priority and address of both routers |
| `show vpc peer-keepalive` | The two paths to the other router: when it was last heard, addresses, timers |
| `show vpc consistency-parameters global` | Settings that must be alike on both routers, side by side ([vpc.md](vpc.md#settings-that-must-be-alike)) |
| `show vpc consistency-parameters vpc <1-1023>`, `show vpc consistency-parameters interface WORD` | Those of one vPC |
| `show vpc orphan-ports` | Switch ports that lead to this router only |
| `show vpc history` | The last events, with their time |
| `show errdisable recovery` | Which causes recover by themselves, and the time left per port ([switching.md](switching.md#err-disabled-ports)) |
| `show interfaces status err-disabled` | Err-disabled ports, with the cause |
| `clear errdisable interface WORD` | Bring an err-disabled port up |
| `show vlan private-vlan` | Private VLANs, their ports, and the state and drops of each private port ([switching.md](switching.md#private-vlans)) |
| `show interfaces private-vlan mapping` | The secondary VLANs mapped to VLAN interfaces |
| `show lldp` | LLDP information |
| `show lldp neighbors` | LLDP neighbor information |
| `show lldp neighbors detail` | Show detailed information |
| `show lldp neighbors WORD` | Interface name |
| `show arp` | ARP table (as `show ip arp`) |
| `show arp WORD` | Only this interface |

## Routes, addresses and neighbors

| Command | Shows |
|---|---|
| `show ip interface` | IP interface status and configuration |
| `show ip interface brief` | Brief summary of IP status and configuration |
| `show ip interface WORD` | Interface name |
| `show ip http server status` | Web UI: listen address, HTTPS, access classes, the VRFs it answers in |
| `show ip ssh` | SSH server: state, port, listen addresses, the VRFs it answers in, authentication, users |
| `show ip protocols` | IP routing protocol process parameters and statistics |
| `show ip pim neighbor` | PIM neighbors with uptime, expiry, DR priority and which one is the DR. Every `show ip pim`, `show ip mroute` and `show ip igmp` command below also takes `vrf NAME` after its first word (`show ip pim vrf red neighbor`) |
| `show ip pim neighbor WORD` | Neighbors on one interface |
| `show ip pim interface` | PIM interfaces: neighbors, hello interval, DR, message counters, and configured interfaces that do not run, with the reason |
| `show ip pim interface WORD` | One interface |
| `show ip pim interface df` | Bidirectional PIM: the designated forwarder per interface and RP (`*`: this router), its metric, and the state of the election (Win, Lose, Offer, Backoff; `RP link`: none there) |
| `show ip pim interface df A.B.C.D` | The same for one RP |
| `show ip pim rp` | The RP of each active group |
| `show ip pim rp mapping` | Every group range with its RPs: static, bootstrap and Auto-RP, with source, priority and expiry |
| `show ip pim rp-hash A.B.C.D` | The RP this router uses for a group, and where it comes from |
| `show ip pim bsr-router` | The bootstrap router, this router's candidate roles, message counters |
| `show ip pim assert` | Assert winners and losers per interface, with the metric that won |
| `show ip mroute` | IP multicast routing table, IOS layout: timers, flags, RPF neighbor, outgoing interfaces |
| `show ip mroute A.B.C.D` | The entries of one group (or source) |
| `show ip mroute A.B.C.D A.B.C.D` | One group and source, in either order |
| `show ip mroute count` | Packets forwarded per source and group |
| `show ip mroute static` | The `ip mroute` lines, and whether each is usable |
| `show ip rpf A.B.C.D` | Where multicast from an address is expected: interface, neighbor, and the route that decides (static, multicast BGP, unicast); `show ip rpf vrf NAME A.B.C.D` |
| `show ip msdp summary` | MSDP peers, one line each: AS, state, uptime, resets, sources learned. `vrf NAME` after `msdp` for a VRF |
| `show ip msdp peer` | MSDP peers in detail: state, last error, mesh group, filters, limit, message counters |
| `show ip msdp peer A.B.C.D` | One peer |
| `show ip msdp sa-cache` | Active sources: learned from peers, and our own (`local`); `joined` when this router has receivers for them |
| `show ip msdp sa-cache A.B.C.D` | Those of one group or source |
| `show mvpn` | [Multicast VPNs](mvpn.md): PE address, per VRF and address family its state or what is missing, notes, the other PEs, and the flows that cross the core with their direction and packets |
| `show mvpn detail` | Also limits, active sources of other PEs, and per flow the receiving PEs with labels, transport labels and packets |
| `show mvpn vrf NAME` | One VRF |
| `show mvpn vrf NAME detail` | One VRF in detail |
| `show ip igmp groups` | IGMP group membership |
| `show ip igmp groups detail` | With sources, blocked sources and timers |
| `show ip igmp interface` | IGMP interface information, with the memberships against the limit and how many were refused |
| `show ipv6 pim neighbor` | IPv6 PIM neighbors. `show ipv6 pim`, `mroute`, `mld` and `rpf` take `vrf NAME` after that word |
| `show ipv6 pim neighbor WORD` | Neighbors on one interface |
| `show ipv6 pim interface` | IPv6 PIM interfaces, and those that do not run, with the reason |
| `show ipv6 pim interface WORD` | One interface |
| `show ipv6 pim interface df` | Designated forwarders of bidirectional PIM, as for IPv4 |
| `show ipv6 pim interface df X:X::X` | The same for one RP |
| `show ipv6 pim group-map` | Group ranges with their RPs: static, bootstrap, embedded |
| `show ipv6 pim group-map X:X::X` | The RP used for one group |
| `show ipv6 pim bsr election` | The bootstrap router and this router's candidate roles |
| `show ipv6 pim bsr rp-cache` | The candidate RPs known from the bootstrap router |
| `show ipv6 pim assert` | Assert winners and losers per interface |
| `show ipv6 mroute` | IPv6 multicast routing table |
| `show ipv6 mroute X:X::X` | The entries of one group (or source) |
| `show ipv6 mroute X:X::X X:X::X` | One group and source |
| `show ipv6 mroute count` | Packets forwarded per source and group |
| `show ipv6 mld groups` | MLD group membership |
| `show ipv6 mld groups detail` | With sources, blocked sources and timers |
| `show ipv6 mld interface` | MLD interface information, limits and refusals |
| `show ipv6 rpf X:X::X` | Where multicast from an address is expected |
| `show ip arp` | IP ARP table of the default VRF: address, MAC, kernel state (`PERMANENT` for `arp` entries, `REACHABLE`, `STALE`, `FAILED`, ...) and interface. `show ip arp vrf NAME` for a VRF |
| `show ip arp WORD` | Only this interface |
| `show ip route` | IP routing table. The letters are explained above the routes; `L` is the router's own address in another VRF ([vrf-vpn.md](vrf-vpn.md#the-routers-own-addresses)) |
| `show ip route A.B.C.D` | Network in the routing table (longest match), with every next hop of a multipath route. For a route with a colour also the [segment routing policy](segment-routing.md#policies) that its packets take, or that they take the IGP path |
| `show ip route A.B.C.D/M` | Exact prefix |
| `show ip route summary` | Summary of all routes |
| `show ip route repair-paths`, `show ip route repair-paths PREFIX` | Routes with a repair path (`Backup via ...`, `in use` while it forwards): from [fast reroute](routing.md#fast-reroute) or [BGP](routing.md#backup-paths-pic); one prefix, or the longest match of an address |
| `show ip route connected` | Connected routes |
| `show ip route static` | Static routes |
| `show ip route pppoe` | Default routes of PPPoE clients (`P`; `show ipv6 route pppoe` too) |
| `show ip route bgp` | Bgp routes |
| `show ip route ospf` | Ospf routes |
| `show ip route isis` | Isis routes |
| `show ip route dhcp` | Dhcp routes |
| `show ip dhcp binding` | DHCP leases: address (and VRF), client identifier or MAC, time left (or `infinite`), `automatic` or `manual` (reserved), state (`active`, `offered`, `expired`), pool, host name ([dhcp.md](dhcp.md#leases-persistence-and-clearing)) |
| `show ip dhcp binding A.B.C.D` | One lease |
| `show ip dhcp pool` | Each pool: network and where it serves (interface, network, relay agents), VRF, use in percent, lease time, total, leased, offered, reserved, declined and excluded addresses, and per range leased/total; says when a pool is exhausted |
| `show ip dhcp pool WORD` | One pool |
| `show ip dhcp conflict` | Addresses a client declined (found in use): quarantined for 10 minutes, with the client that reported them |
| `show ip dhcp server statistics` | Messages received and sent by type, relayed requests, dropped and malformed packets, DISCOVERs refused because the pool was exhausted |
| `show ip forward-protocol` | UDP broadcast forwarding: the ports, each interface's helper addresses (with their VRF), and counters: received, forwarded, dropped (TTL, the router's own re-broadcast), send errors ([dhcp.md](dhcp.md#udp-broadcast-forwarding)); `GET /api/ip/forward-protocol` |
| `show ip dhcp relay` | DHCPv4 and DHCPv6 relay agents: interface, its address (giaddr or link address), VRF, servers; whether option 82 is inserted and its policy; counters (`to-server`, `to-client`, `dropped`, and the same for DHCPv6, plus `hop-limit6`, `source-wait6` (Relay-forwards that waited for the upstream address to finish DAD) and the relayed delegations `pd-routes6`, `pd-released6`, `pd-expired6`, `pd-withdrawn6`), then the delegated prefixes it routes |
| `show ip prefix-list` | Build a prefix list |
| `show ip prefix-list WORD` | Name of a prefix list |
| `show ipv6 dhcp binding` | DHCPv6 address leases (IA_NA), then the delegated prefixes (IA_PD): prefix, DUID, IAID, state, expiry, pool, the next hop of its route (`Via`, `-` when the server does not route it), interface and VRF ([dhcp.md](dhcp.md#dhcpv6-prefix-delegation-server)) |
| `show ipv6 dhcp statistics` | DHCPv6 server counters: messages received directly and from relay agents, relayed replies, malformed messages, relayed requests no pool serves (`no-pool`), prefixes delegated, released, declined, expired, withdrawn by a configuration change, cleared, and requests refused because the local pool was exhausted (`pd-no-prefix`) |
| `show ipv6 dhcp relay binding` | Prefixes delegated through this router's DHCPv6 relay agent and routed by it: prefix, next hop (the requesting router), interface, VRF, expiry |
| `show ipv6 local pool` | IPv6 local pools: prefix, assigned length, free and delegated prefixes |
| `show ipv6 interface` | IPv6 interface status and configuration, IOS layout, for every interface that has an IPv6 address: line/protocol state, VRF (`VPN Routing/Forwarding`), link-local and global unicast addresses with their subnet, joined multicast groups, IPv6 MTU, ND DAD attempts, reachable time and retransmit interval (kernel values), and the router advertisements the router sends there (interval, lifetime, preference, M/O flags, prefixes, DNS servers) or that it sends none ([interfaces.md](interfaces.md#ipv6-interface-status)) |
| `show ipv6 interface brief` | Every interface as `NAME [status/protocol]` followed by its IPv6 addresses (link-local first), or `unassigned` |
| `show ipv6 interface brief vrf WORD` | Only the interfaces in this VRF |
| `show ipv6 interface vrf WORD` | Only the interfaces in this VRF |
| `show ipv6 interface WORD` | One interface (Linux or Cisco name); says `IPv6 is not enabled` without an IPv6 address, `IPv6 is disabled` when the kernel has `disable_ipv6` set |
| `show ipv6 neighbors` | IPv6 neighbor table of the default VRF, with `(router)` for routers; `show ipv6 neighbors vrf NAME` for a VRF |
| `show ipv6 neighbors WORD` | Only this interface |
| `show ipv6 prefix-list` | Build a prefix list |
| `show ipv6 prefix-list WORD` | Name of a prefix list |
| `show ipv6 route` | IPv6 routing table |
| `show ipv6 route X:X::X` | Network in the routing table (longest match) |
| `show ipv6 route X:X::X/M` | Exact prefix |
| `show ipv6 route summary` | Summary of all routes |
| `show ipv6 route repair-paths`, `show ipv6 route repair-paths PREFIX` | The same for IPv6 |
| `show ipv6 route connected` | Connected routes |
| `show ipv6 route static` | Static routes |
| `show ipv6 route bgp` | Bgp routes |
| `show ipv6 route ospf` | Ospf routes |
| `show ipv6 route isis` | Isis routes |
| `show ipv6 route dhcp` | Dhcp routes |
| `show ipv6 ra` | Router advertisement status: interval (and minimum), lifetime, prefixes with lifetimes and flags, DNS servers and search list, routes, router preference, suppression and the PREF64 NAT64 prefix |

## Tracking and policy routing

See [policy-routing.md](policy-routing.md).

| Command | Shows |
|---|---|
| `show ip sla statistics` | Every `ip sla` operation: latest round trip and return code, successes, failures, state, time to live |
| `show ip sla statistics <1-2147483647>` | One operation |
| `show ip sla statistics details`, `show ip sla statistics <1-2147483647> details` | The same with every jitter value of the last operation |
| `show ip sla statistics aggregated`, `show ip sla statistics aggregated <1-2147483647>` | Statistics by hour: successes, failures by kind, round trip time, jitter and loss |
| `show ip sla history`, `show ip sla history <1-2147483647>` | Kept results of the operations with `history lives-kept` |
| `show ip sla configuration`, `show ip sla configuration <1-2147483647>` | Settings of the operations, defaults included |
| `show ip sla reaction-configuration`, `show ip sla reaction-configuration <1-2147483647>` | Reactions: thresholds, type, action, last value, state, how often they occurred |
| `show ip sla reaction-trigger`, `show ip sla reaction-trigger <1-2147483647>` | Which operation starts which, and the state of the started one |
| `show ip sla responder` | The IP SLA responder: where it listens, control messages, refusals, permanent ports, current senders |
| `show ip sla twamp connection requests` | The [TWAMP](policy-routing.md#twamp-and-stamp) server: whether and where it listens (or what is missing), refused connections, and the control connections |
| `show ip sla twamp connection detail` | Each control connection: client, VRF, mode, state, number of test requests, age |
| `show ip sla twamp session` | Test sessions of the server's clients: addresses, ports, packets received and sent |
| `show ip sla twamp session source-ip A.B.C.D`, `show ip sla twamp session source-ip A.B.C.D source-port <1-65535>`, `show ip sla twamp session source-ip X:X::X`, `show ip sla twamp session source-ip X:X::X source-port <1-65535>` | Those of one sender, with DSCP and padding |
| `show ip sla twamp-light session` | Sessions of `ip sla responder twamp-light`: status, addresses, packets, senders heard of |
| `show ip sla summary` | One line per operation: type, target, VRF, RTT, return code, state |
| `show track` | Every track object: what it watches, its state, changes and last change, delays and a pending delayed change, the operation's latest result, and the clients ("Tracked by") |
| `show track <1-1000>` | One track object |
| `show track brief` | One line per track object |
| `show ip static route` | Every static route line of the global table: `>` used, `B` a backup (with its distance), `D` cannot forward now, with the reason (track down, interface down or missing, next hop unreachable) |
| `show ipv6 static route` | The same for IPv6 lines |
| `show ip policy` | Interfaces with `ip policy route-map` (and `local`), then per route-map entry and VRF: the action, its state (active, or why the packets are routed normally) and the packets and bytes it matched |
| `show ipv6 policy` | The same for `ipv6 policy route-map` |

## Multi-WAN, VRRP and HSRP

See [multi-wan.md](multi-wan.md), [vrrp.md](vrrp.md) and [hsrp.md](hsrp.md).

| Command | Shows |
|---|---|
| `show wan uplinks` | One line per uplink: state (active, standby, down, shutdown), gateways, track and its state, weight, metric, share of new IPv4 and IPv6 connections, since when, and why it is down |
| `show wan uplinks detail` | Per uplink also: interface, DHCP client state, address, gateways per family, the delegated IPv6 prefix and whether its LAN prefixes are `preferred` or `deprecated on the LANs` (JSON `delegated_prefix`, `prefix_deprecated`), mark, table, changes, flushed connections and new connections the balancer gave it |
| `show vrrp` | Every VRRP group in detail (same as `show vrrp detail`) |
| `show vrrp detail` | Per group: state and reason, since when, virtual addresses and MAC, interval, preemption and delay, priority (effective and configured), tracked objects and their state, sync group, master router and its interval, counters |
| `show vrrp brief` | One line per group: interface, group, family, priority, interval, owner, preemption, state, master address, group address |
| `show vrrp interface WORD` | The groups of one interface, in detail |
| `show vrrp interface WORD brief` | The same, one line per group |
| `show vrrp vrf NAME [brief\|detail]` | The groups in a VRF |
| `show standby`, `show standby all` | Every HSRP group in detail ([hsrp.md](hsrp.md)) |
| `show standby brief` | One line per HSRP group: interface, group, priority, preemption (`P`), state, active and standby router, virtual address |
| `show standby WORD`, `show standby WORD brief` | The HSRP groups of one interface |
| `show standby WORD <0-4095>`, `show standby WORD <0-4095> brief` | One HSRP group |
| `show standby vrf NAME [brief]` | The HSRP groups in a VRF |
| `show redundancy` | HA summary ([ha.md](ha.md)): per VRRP group state, since when, sync group and flags (split brain); sync groups as a whole; VRRP delays; conntrack sync role, peer, cache and last commit; the last 32 state changes; `GET /api/redundancy` |
| `show redundancy config-sync` | Configuration synchronisation ([ha.md](ha.md#configuration-synchronisation)): state and reason, source, link, peer and its version, last sync, each section (synchronised or why not, state, saved on both), last events; `GET /api/redundancy/config-sync` |
| `show redundancy config-sync diff` | What differs between the routers in the synchronised sections: `-` only here, `+` only on the peer; `GET /api/redundancy/config-sync/diff` |
| `show redundancy config-sync diff SECTION` | The same for one section (`?section=`) |
| `show conntrack sync` | Conntrack synchronisation: link, transport, port, this node's role, the peer (node, address, role, last heard), whether a whole table arrived, cache size, last bulk transfers, split brain, last commit, counters; `GET /api/conntrack/sync` |
| `show conntrack sync statistics` | The counters: messages and entries both ways, send errors, authentication failures, malformed, stale, duplicates or replays, lost messages, bulk requests and transfers, kernel event overflows, peer restarts, split brains, commits, local events not synchronised |
| `show conntrack sync cache` | The peer's connections this router would commit at a takeover, with zone, VRF and mark; `GET /api/conntrack/sync/cache` |

## BGP

| Command | Shows |
|---|---|
| `show ip bgp` | BGP information |
| `show ip bgp summary` | Summary of BGP neighbor status |
| `show ip bgp summary slow` | Neighbors that read their updates too slowly |
| `show ip bgp dampened-paths` | Display paths suppressed due to dampening |
| `show ip bgp flap-statistics` | Display flap statistics of routes |
| `show ip bgp A.B.C.D` | Network in the BGP routing table (longest match) |
| `show ip bgp A.B.C.D/M` | Exact prefix, with the route's [BGP prefix SID](segment-routing.md#bgp-prefix-sids) (`sr-label index 0x4 (4), local label 16004`, `Originator SRGB`, `Label index not used: REASON`); the best path says why it won, as FRR does: `best (AS Path)`, `best (Local Pref)`, ... ([routing.md](routing.md#best-path)) |
| `show ip bgp A.B.C.D/M longer-prefixes` | The prefix and the more specific routes it covers |
| `show ip bgp regexp LINE` | Paths whose AS path matches the regular expression (`_` matches a delimiter, as in as-path lists) |
| `show ip bgp rpki servers` | Each RPKI cache: preference, state (synchronized, connecting, stale: down with unexpired data, expired), whether its records are in use, serial, record count, last sync and last error; with ASPA validation also the RTR version and the ASPA records of each cache; then the number of records BGP validates against |
| `show ip bgp rpki aspa` | ASPA path validation ([routing.md](routing.md#aspa-path-validation)): off, marking or rejecting; records in use; received paths by result; external neighbors that are not validated because they have no `local-role` |
| `show ip bgp rpki aspa records` | Every ASPA record in use: customer AS and its providers (`none (AS 0)`: it declares to have none) |
| `show ip bgp rpki aspa customer <1-4294967295>` | The record of one customer AS |
| `show ip bgp rpki aspa route A.B.C.D/M` | Explains each received path of the prefix, used or not: result, procedure, the reason, every hop with what the records say, and the ramp lengths of the draft |
| `show ip bgp rpki aspa route X:X::X/M` | The same for an IPv6 prefix |
| `show ip bgp rpki aspa path provider LINE` | Validates an AS path typed by hand (nearest AS first), as if received from a customer |
| `show ip bgp rpki aspa path rs-server LINE` | As if received from a route server client |
| `show ip bgp rpki aspa path rs-client LINE` | As if received from a route server |
| `show ip bgp rpki aspa path customer LINE` | As if received from a provider (downstream procedure) |
| `show ip bgp rpki aspa path peer LINE` | As if received from a lateral peer |
| `show ip bgp leaks` | Received routes that are route leaks: refused by the Only to Customer attribute (RFC 9234), or with an invalid ASPA path; with neighbor, path, whether they are used, and the reason |
| `show ip bgp peer-group` | The BGP peer groups: remote AS, address families, listen ranges, and the members with their session state (`dynamic` for a neighbor from a listen range). With `vrf NAME` (`show ip bgp vrf NAME peer-group`, `show bgp vrf NAME peer-group`) those of a VRF, which has [its own](routing.md#peer-groups-in-a-vrf) |
| `show ip bgp peer-group WORD` | One peer group |
| `show ip bgp template peer-session` | Every BGP session template (`Template:NAME`): what it inherits, its own commands (`Locally configured session commands:`), those it inherits (`Inherited session commands:`) and the neighbors and templates that use it (`Used by:`). From the configuration (`/api/config`) |
| `show ip bgp template peer-session WORD` | One session template |
| `show ip bgp template peer-policy` | Every BGP policy template, as for session templates, with the inherited policy templates and their sequence numbers |
| `show ip bgp template peer-policy WORD` | One policy template |
| `show ip bgp filter-list WORD` | Paths whose AS path the as-path access list permits (as `neighbor X filter-list` would) |
| `show ip bgp prefix-list WORD` | Paths whose prefix the prefix list permits |
| `show ip bgp route-map WORD` | Paths the route-map permits, shown with its `set` actions applied (as FRR); the stored paths are not changed |
| `show ip bgp community LINE` | Paths carrying every community given (AA:NN, a well-known name, or GA:LD1:LD2 for large communities) |
| `show ip bgp neighbors` | Detailed information on BGP neighbor connections, including whether its prefix SIDs are ignored (`Prefix SIDs of this neighbor are ignored`, JSON `prefix_sid_ignored`), why connections the neighbor opens are refused, if it has a key that cannot be checked (`Incoming connections are refused:`, JSON `inbound_refused`; [session protection](routing.md#session-protection)), the address families configured (`Address families configured:`) and, on an established session, negotiated with the peer. `Graceful restart:` shows what each side advertised (restart time, restart bit, the families it keeps forwarding for, the RFC 8538 N bit), the families whose End-of-RIB arrived, whether ours is deferred by a restart, the stale routes kept for the neighbor (helper), and after this router restarted, whether it has converged (`This router restarted: converged after 2.1s (End-of-RIB from every neighbor), 3 stale kernel routes deleted`) or still waits. JSON: `graceful_restart` per neighbor (`advertised`, `restart_time`, `restart_bit_sent`, `forwarding_sent`, `received`, `peer_restart_time`, `peer_restart_bit`, `peer_forwarding`, `notification`, `end_of_rib_received`, `end_of_rib_deferred`, `stale_routes`, `stale_families`, `router`, and for RFC 9494 `llgr_advertised`, `llgr_stale_time`, `llgr_received`, `peer_llgr_stale_time`, `llgr_families`, `llgr_routes`, `llgr_expires_in`); `Long-lived graceful restart: local stale time N s, neighbor stale time M s` and, while a neighbor is down, `Long-lived stale routes kept: N, families F, expire in T`; `Inherits from template NAME for session parameters` / `... policy parameters` with peer templates (JSON `inherit_peer_session`, `inherit_peer_policy`); `Last reset:` the last error, with the peer's shutdown communication in quotes when it sent one (RFC 8203); with `local-as` in effect the first line shows the AS the neighbor sees and its options (`local AS 65005 no-prepend replace-as`; JSON `local_as`, `local_as_no_prepend`, `local_as_replace_as`) |
| `show ip bgp neighbors A.B.C.D` | Neighbor address |
| `show ip bgp neighbors A.B.C.D routes` | Routes learned from the neighbor (after inbound policy) |
| `show ip bgp neighbors A.B.C.D received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show ip bgp neighbors A.B.C.D received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show ip bgp neighbors A.B.C.D advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show ip bgp neighbors X:X::X` | IPv6 neighbor address |
| `show ip bgp neighbors X:X::X routes` | Routes learned from the neighbor (after inbound policy) |
| `show ip bgp neighbors X:X::X received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show ip bgp neighbors X:X::X received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show ip bgp neighbors X:X::X advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show ip bgp neighbors IFNAME` | Interface of an unnumbered neighbor. The first line is `BGP neighbor on eth1: fe80::..., remote AS ...` with the learned address; then the local address, the routers heard on the link, which router advertisements announce this router, why no session can start (JSON `unnumbered`: `address`, `local`, `routers`, `problem`, `own_ra`, `configured_ra`, `extended_nexthop`). See [routing.md](routing.md#bgp-unnumbered) |
| `show ip bgp neighbors IFNAME routes` | Routes learned from the neighbor (after inbound policy) |
| `show ip bgp neighbors IFNAME received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show ip bgp neighbors IFNAME received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show ip bgp neighbors IFNAME advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp` | BGP information |
| `show bgp all summary` | The same per-family summary as `show bgp summary`: one block per address family with the neighbors configured or negotiated in it (`NoNeg` for a family configured but not negotiated) |
| `show bgp summary` | Summary of BGP neighbor status including IPv4 and IPv6 Labeled Unicast. The unicast prefix detail includes Label for received BGP-LU bindings. |
| `show bgp peer-group` | Same as `show ip bgp peer-group` |
| `show bgp peer-group WORD` | Same as `show ip bgp peer-group WORD` |
| `show bgp neighbors` | Detailed information on BGP neighbor connections |
| `show bgp neighbors A.B.C.D` | Neighbor address |
| `show bgp neighbors A.B.C.D routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp neighbors A.B.C.D received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp neighbors A.B.C.D received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp neighbors A.B.C.D advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp neighbors X:X::X` | IPv6 neighbor address |
| `show bgp neighbors X:X::X routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp neighbors X:X::X received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp neighbors X:X::X received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp neighbors X:X::X advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp neighbors IFNAME` | Interface of an unnumbered neighbor. The first line is `BGP neighbor on eth1: fe80::..., remote AS ...` with the learned address; then the local address, the routers heard on the link, which router advertisements announce this router, why no session can start (JSON `unnumbered`: `address`, `local`, `routers`, `problem`, `own_ra`, `configured_ra`, `extended_nexthop`). See [routing.md](routing.md#bgp-unnumbered) |
| `show bgp neighbors IFNAME routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp neighbors IFNAME received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp neighbors IFNAME received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp neighbors IFNAME advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv4` | Address family |
| `show bgp ipv4 unicast` | Address Family modifier |
| `show bgp ipv4 unicast summary` | Summary of BGP neighbor status |
| `show bgp ipv4 unicast summary slow` | Neighbors that read their updates too slowly |
| `show bgp ipv4 unicast dampened-paths` | Display paths suppressed due to dampening |
| `show bgp ipv4 unicast flap-statistics` | Display flap statistics of routes |
| `show bgp ipv4 unicast rpki servers` | Same as `show ip bgp rpki servers` |
| `show bgp ipv4 unicast rpki aspa` | Same as `show ip bgp rpki aspa` |
| `show bgp ipv4 unicast rpki aspa records` | Same as `show ip bgp rpki aspa records` |
| `show bgp ipv4 unicast rpki aspa customer <1-4294967295>` | Same as `show ip bgp rpki aspa customer <1-4294967295>` |
| `show bgp ipv4 unicast rpki aspa route A.B.C.D/M` | Same as `show ip bgp rpki aspa route A.B.C.D/M` |
| `show bgp ipv4 unicast rpki aspa route X:X::X/M` | Same as `show ip bgp rpki aspa route X:X::X/M` |
| `show bgp ipv4 unicast rpki aspa path provider LINE` | Same as `show ip bgp rpki aspa path provider LINE` |
| `show bgp ipv4 unicast rpki aspa path rs-server LINE` | Same as `show ip bgp rpki aspa path rs-server LINE` |
| `show bgp ipv4 unicast rpki aspa path rs-client LINE` | Same as `show ip bgp rpki aspa path rs-client LINE` |
| `show bgp ipv4 unicast rpki aspa path customer LINE` | Same as `show ip bgp rpki aspa path customer LINE` |
| `show bgp ipv4 unicast rpki aspa path peer LINE` | Same as `show ip bgp rpki aspa path peer LINE` |
| `show bgp ipv4 unicast leaks` | Same as `show ip bgp leaks` |
| `show bgp ipv4 unicast peer-group` | Same as `show ip bgp peer-group` |
| `show bgp ipv4 unicast peer-group WORD` | Same as `show ip bgp peer-group WORD` |
| `show bgp ipv4 unicast template peer-session` | Same as `show ip bgp template peer-session` |
| `show bgp ipv4 unicast template peer-session WORD` | Same as `show ip bgp template peer-session WORD` |
| `show bgp ipv4 unicast template peer-policy` | Same as `show ip bgp template peer-policy` |
| `show bgp ipv4 unicast template peer-policy WORD` | Same as `show ip bgp template peer-policy WORD` |
| `show bgp ipv4 unicast A.B.C.D` | Network in the BGP routing table (longest match) |
| `show bgp ipv4 unicast A.B.C.D/M` | Exact prefix |
| `show bgp ipv4 unicast A.B.C.D/M longer-prefixes` | The prefix and the more specific routes it covers |
| `show bgp ipv4 unicast regexp LINE` | Paths whose AS path matches the regular expression (`_` matches a delimiter, as in as-path lists) |
| `show bgp ipv4 unicast filter-list WORD` | Paths whose AS path the as-path access list permits |
| `show bgp ipv4 unicast prefix-list WORD` | Paths whose prefix the prefix list permits |
| `show bgp ipv4 unicast route-map WORD` | Paths the route-map permits, with its `set` actions applied to the copy shown |
| `show bgp ipv4 unicast community LINE` | Paths carrying every community given (AA:NN, a well-known name, or GA:LD1:LD2 for large communities) |
| `show bgp ipv4 unicast labels` | Per best path: the label this router advertises it with to labeled unicast neighbors (In: its own label, `imp-null` for a route it originates, `nolabel`) and the label it was received with (Out), as IOS prints it |
| `show bgp ipv4 unicast neighbors` | Detailed information on BGP neighbor connections |
| `show bgp ipv4 unicast neighbors A.B.C.D` | Neighbor address |
| `show bgp ipv4 unicast neighbors A.B.C.D routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv4 unicast neighbors A.B.C.D received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv4 unicast neighbors A.B.C.D received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv4 unicast neighbors A.B.C.D advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv4 unicast neighbors X:X::X` | IPv6 neighbor address |
| `show bgp ipv4 unicast neighbors X:X::X routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv4 unicast neighbors X:X::X received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv4 unicast neighbors X:X::X received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv4 unicast neighbors X:X::X advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv4 unicast neighbors IFNAME` | Interface of an unnumbered neighbor |
| `show bgp ipv4 unicast neighbors IFNAME routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv4 unicast neighbors IFNAME received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv4 unicast neighbors IFNAME received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv4 unicast neighbors IFNAME advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv4 multicast` | Address Family modifier |
| `show bgp ipv4 multicast summary` | Summary of BGP neighbor status |
| `show bgp ipv4 multicast summary slow` | Neighbors that read their updates too slowly |
| `show bgp ipv4 multicast A.B.C.D` | Network in the BGP routing table (longest match) |
| `show bgp ipv4 multicast A.B.C.D/M` | Exact prefix |
| `show bgp ipv4 multicast A.B.C.D/M longer-prefixes` | The prefix and the more specific routes it covers |
| `show bgp ipv4 multicast regexp LINE` | Paths whose AS path matches the regular expression (`_` matches a delimiter, as in as-path lists) |
| `show bgp ipv4 multicast filter-list WORD` | Paths whose AS path the as-path access list permits |
| `show bgp ipv4 multicast prefix-list WORD` | Paths whose prefix the prefix list permits |
| `show bgp ipv4 multicast route-map WORD` | Paths the route-map permits, with its `set` actions applied to the copy shown |
| `show bgp ipv4 multicast community LINE` | Paths carrying every community given (AA:NN, a well-known name, or GA:LD1:LD2 for large communities) |
| `show bgp ipv4 multicast neighbors` | Detailed information on BGP neighbor connections |
| `show bgp ipv4 multicast neighbors A.B.C.D` | Neighbor address |
| `show bgp ipv4 multicast neighbors A.B.C.D routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv4 multicast neighbors A.B.C.D received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv4 multicast neighbors A.B.C.D received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv4 multicast neighbors A.B.C.D advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv4 multicast neighbors X:X::X` | IPv6 neighbor address |
| `show bgp ipv4 multicast neighbors X:X::X routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv4 multicast neighbors X:X::X received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv4 multicast neighbors X:X::X received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv4 multicast neighbors X:X::X advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv4 multicast neighbors IFNAME` | Interface of an unnumbered neighbor |
| `show bgp ipv4 multicast neighbors IFNAME routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv4 multicast neighbors IFNAME received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv4 multicast neighbors IFNAME received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv4 multicast neighbors IFNAME advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv4 vpn` | VPN Address Family modifier |
| `show bgp ipv4 vpn summary` | Summary of BGP neighbor status |
| `show bgp ipv4 vpn summary slow` | Neighbors that read their updates too slowly |
| `show bgp ipv4 vpn A.B.C.D` | Network in the BGP routing table (longest match) |
| `show bgp ipv4 vpn A.B.C.D/M` | Exact prefix |
| `show bgp ipv4 vpn A.B.C.D/M longer-prefixes` | The prefix and the more specific routes it covers |
| `show bgp ipv4 vpn regexp LINE` | Paths whose AS path matches the regular expression (`_` matches a delimiter, as in as-path lists) |
| `show bgp ipv4 vpn filter-list WORD` | Paths whose AS path the as-path access list permits |
| `show bgp ipv4 vpn prefix-list WORD` | Paths whose prefix the prefix list permits |
| `show bgp ipv4 vpn route-map WORD` | Paths the route-map permits, with its `set` actions applied to the copy shown |
| `show bgp ipv4 vpn community LINE` | Paths carrying every community given (AA:NN, a well-known name, or GA:LD1:LD2 for large communities) |
| `show bgp ipv4 vpn neighbors` | Detailed information on BGP neighbor connections |
| `show bgp ipv4 vpn neighbors A.B.C.D` | Neighbor address |
| `show bgp ipv4 vpn neighbors A.B.C.D routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv4 vpn neighbors A.B.C.D received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv4 vpn neighbors A.B.C.D received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv4 vpn neighbors A.B.C.D advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv4 vpn neighbors X:X::X` | IPv6 neighbor address |
| `show bgp ipv4 vpn neighbors X:X::X routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv4 vpn neighbors X:X::X received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv4 vpn neighbors X:X::X received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv4 vpn neighbors X:X::X advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv4 vpn neighbors IFNAME` | Interface of an unnumbered neighbor |
| `show bgp ipv4 vpn neighbors IFNAME routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv4 vpn neighbors IFNAME received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv4 vpn neighbors IFNAME received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv4 vpn neighbors IFNAME advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp vpnv4 unicast` | IOS spelling of `show bgp ipv4 vpn` |
| `show bgp vpnv4 unicast all` | Every VPNv4 route, all route distinguishers |
| `show bgp vpnv4 unicast all labels` | Per route distinguisher (with the local VRF that has it) and best path: In label (the VRF's label for a route exported here, this router's own label for a route it passes on with next hop self, `nolabel`) and Out label (received with the route; `nolabel(VRF)` for a route the local VRF exports, as on IOS) |
| `show bgp vpnv4 unicast all neighbors` | Detailed information on BGP neighbor connections |
| `show bgp vpnv4 unicast all neighbors A.B.C.D` | The neighbor in detail |
| `show bgp vpnv4 unicast all neighbors A.B.C.D routes` | VPNv4 routes learned from the neighbor (after inbound policy and the route-target filter), with RD, label and extended communities |
| `show bgp vpnv4 unicast all neighbors A.B.C.D received-routes` | VPNv4 routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp vpnv4 unicast all neighbors A.B.C.D received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp vpnv4 unicast all neighbors A.B.C.D advertised-routes` | VPNv4 routes sent to the neighbor: RD, prefix, next hop, label and the extended communities (`RT:` route targets) they carry. A route listed here has been sent; whether the neighbor keeps it depends on the route targets it imports |
| `show bgp vpnv4 unicast all neighbors X:X::X` | The neighbor in detail |
| `show bgp vpnv4 unicast all neighbors X:X::X routes` | VPNv4 routes learned from the neighbor (after inbound policy and the route-target filter), with RD, label and extended communities |
| `show bgp vpnv4 unicast all neighbors X:X::X received-routes` | VPNv4 routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp vpnv4 unicast all neighbors X:X::X received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp vpnv4 unicast all neighbors X:X::X advertised-routes` | VPNv4 routes sent to the neighbor: RD, prefix, next hop, label and the extended communities (`RT:` route targets) they carry. A route listed here has been sent; whether the neighbor keeps it depends on the route targets it imports |
| `show bgp vpnv4 unicast all neighbors IFNAME` | Interface of an unnumbered neighbor |
| `show bgp vpnv4 unicast all neighbors IFNAME routes` | VPNv4 routes learned from the neighbor (after inbound policy and the route-target filter), with RD, label and extended communities |
| `show bgp vpnv4 unicast all neighbors IFNAME received-routes` | VPNv4 routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp vpnv4 unicast all neighbors IFNAME received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp vpnv4 unicast all neighbors IFNAME advertised-routes` | VPNv4 routes sent to the neighbor: RD, prefix, next hop, label and the extended communities (`RT:` route targets) they carry. A route listed here has been sent; whether the neighbor keeps it depends on the route targets it imports |
| `show bgp ipv6` | Address family |
| `show bgp ipv6 unicast` | Address Family modifier |
| `show bgp ipv6 unicast summary` | Summary of BGP neighbor status |
| `show bgp ipv6 unicast summary slow` | Neighbors that read their updates too slowly |
| `show bgp ipv6 unicast dampened-paths` | Display paths suppressed due to dampening |
| `show bgp ipv6 unicast flap-statistics` | Display flap statistics of routes |
| `show bgp ipv6 unicast X:X::X` | Network in the BGP routing table (longest match) |
| `show bgp ipv6 unicast X:X::X/M` | Exact prefix |
| `show bgp ipv6 unicast X:X::X/M longer-prefixes` | The prefix and the more specific routes it covers |
| `show bgp ipv6 unicast regexp LINE` | Paths whose AS path matches the regular expression (`_` matches a delimiter, as in as-path lists) |
| `show bgp ipv6 unicast filter-list WORD` | Paths whose AS path the as-path access list permits |
| `show bgp ipv6 unicast prefix-list WORD` | Paths whose prefix the prefix list permits |
| `show bgp ipv6 unicast route-map WORD` | Paths the route-map permits, with its `set` actions applied to the copy shown |
| `show bgp ipv6 unicast community LINE` | Paths carrying every community given (AA:NN, a well-known name, or GA:LD1:LD2 for large communities) |
| `show bgp ipv6 unicast labels` | The same for IPv6 labeled unicast |
| `show bgp ipv6 unicast neighbors` | Detailed information on BGP neighbor connections |
| `show bgp ipv6 unicast neighbors A.B.C.D` | Neighbor address |
| `show bgp ipv6 unicast neighbors A.B.C.D routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv6 unicast neighbors A.B.C.D received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv6 unicast neighbors A.B.C.D received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv6 unicast neighbors A.B.C.D advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv6 unicast neighbors X:X::X` | IPv6 neighbor address |
| `show bgp ipv6 unicast neighbors X:X::X routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv6 unicast neighbors X:X::X received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv6 unicast neighbors X:X::X received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv6 unicast neighbors X:X::X advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv6 unicast neighbors IFNAME` | Interface of an unnumbered neighbor |
| `show bgp ipv6 unicast neighbors IFNAME routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv6 unicast neighbors IFNAME received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv6 unicast neighbors IFNAME received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv6 unicast neighbors IFNAME advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv6 multicast` | Address Family modifier |
| `show bgp ipv6 multicast summary` | Summary of BGP neighbor status |
| `show bgp ipv6 multicast summary slow` | Neighbors that read their updates too slowly |
| `show bgp ipv6 multicast X:X::X` | Network in the BGP routing table (longest match) |
| `show bgp ipv6 multicast X:X::X/M` | Exact prefix |
| `show bgp ipv6 multicast X:X::X/M longer-prefixes` | The prefix and the more specific routes it covers |
| `show bgp ipv6 multicast regexp LINE` | Paths whose AS path matches the regular expression (`_` matches a delimiter, as in as-path lists) |
| `show bgp ipv6 multicast filter-list WORD` | Paths whose AS path the as-path access list permits |
| `show bgp ipv6 multicast prefix-list WORD` | Paths whose prefix the prefix list permits |
| `show bgp ipv6 multicast route-map WORD` | Paths the route-map permits, with its `set` actions applied to the copy shown |
| `show bgp ipv6 multicast community LINE` | Paths carrying every community given (AA:NN, a well-known name, or GA:LD1:LD2 for large communities) |
| `show bgp ipv6 multicast neighbors` | Detailed information on BGP neighbor connections |
| `show bgp ipv6 multicast neighbors A.B.C.D` | Neighbor address |
| `show bgp ipv6 multicast neighbors A.B.C.D routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv6 multicast neighbors A.B.C.D received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv6 multicast neighbors A.B.C.D received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv6 multicast neighbors A.B.C.D advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv6 multicast neighbors X:X::X` | IPv6 neighbor address |
| `show bgp ipv6 multicast neighbors X:X::X routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv6 multicast neighbors X:X::X received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv6 multicast neighbors X:X::X received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv6 multicast neighbors X:X::X advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv6 multicast neighbors IFNAME` | Interface of an unnumbered neighbor |
| `show bgp ipv6 multicast neighbors IFNAME routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv6 multicast neighbors IFNAME received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv6 multicast neighbors IFNAME received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv6 multicast neighbors IFNAME advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv6 vpn` | VPN Address Family modifier |
| `show bgp ipv6 vpn summary` | Summary of BGP neighbor status |
| `show bgp ipv6 vpn summary slow` | Neighbors that read their updates too slowly |
| `show bgp ipv6 vpn X:X::X` | Network in the BGP routing table (longest match) |
| `show bgp ipv6 vpn X:X::X/M` | Exact prefix |
| `show bgp ipv6 vpn X:X::X/M longer-prefixes` | The prefix and the more specific routes it covers |
| `show bgp ipv6 vpn regexp LINE` | Paths whose AS path matches the regular expression (`_` matches a delimiter, as in as-path lists) |
| `show bgp ipv6 vpn filter-list WORD` | Paths whose AS path the as-path access list permits |
| `show bgp ipv6 vpn prefix-list WORD` | Paths whose prefix the prefix list permits |
| `show bgp ipv6 vpn route-map WORD` | Paths the route-map permits, with its `set` actions applied to the copy shown |
| `show bgp ipv6 vpn community LINE` | Paths carrying every community given (AA:NN, a well-known name, or GA:LD1:LD2 for large communities) |
| `show bgp ipv6 vpn neighbors` | Detailed information on BGP neighbor connections |
| `show bgp ipv6 vpn neighbors A.B.C.D` | Neighbor address |
| `show bgp ipv6 vpn neighbors A.B.C.D routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv6 vpn neighbors A.B.C.D received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv6 vpn neighbors A.B.C.D received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv6 vpn neighbors A.B.C.D advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv6 vpn neighbors X:X::X` | IPv6 neighbor address |
| `show bgp ipv6 vpn neighbors X:X::X routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv6 vpn neighbors X:X::X received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv6 vpn neighbors X:X::X received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv6 vpn neighbors X:X::X advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp ipv6 vpn neighbors IFNAME` | Interface of an unnumbered neighbor |
| `show bgp ipv6 vpn neighbors IFNAME routes` | Routes learned from the neighbor (after inbound policy) |
| `show bgp ipv6 vpn neighbors IFNAME received-routes` | Routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp ipv6 vpn neighbors IFNAME received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp ipv6 vpn neighbors IFNAME advertised-routes` | Routes advertised to the neighbor (after outbound policy) |
| `show bgp vpnv6 unicast` | IOS spelling of `show bgp ipv6 vpn` |
| `show bgp vpnv6 unicast all` | Every VPNv6 route |
| `show bgp vpnv6 unicast all labels` | In and Out labels of the VPNv6 routes, as for VPNv4 |
| `show bgp vpnv6 unicast all neighbors` | Detailed information on BGP neighbor connections |
| `show bgp vpnv6 unicast all neighbors A.B.C.D` | The neighbor in detail |
| `show bgp vpnv6 unicast all neighbors A.B.C.D routes` | VPNv6 routes learned from the neighbor (after inbound policy and the route-target filter), with RD, label and extended communities |
| `show bgp vpnv6 unicast all neighbors A.B.C.D received-routes` | VPNv6 routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp vpnv6 unicast all neighbors A.B.C.D received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp vpnv6 unicast all neighbors A.B.C.D advertised-routes` | VPNv6 routes sent to the neighbor: RD, prefix, next hop, label and the extended communities (`RT:` route targets) they carry. A route listed here has been sent; whether the neighbor keeps it depends on the route targets it imports |
| `show bgp vpnv6 unicast all neighbors X:X::X` | The neighbor in detail |
| `show bgp vpnv6 unicast all neighbors X:X::X routes` | VPNv6 routes learned from the neighbor (after inbound policy and the route-target filter), with RD, label and extended communities |
| `show bgp vpnv6 unicast all neighbors X:X::X received-routes` | VPNv6 routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp vpnv6 unicast all neighbors X:X::X received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp vpnv6 unicast all neighbors X:X::X advertised-routes` | VPNv6 routes sent to the neighbor: RD, prefix, next hop, label and the extended communities (`RT:` route targets) they carry. A route listed here has been sent; whether the neighbor keeps it depends on the route targets it imports |
| `show bgp vpnv6 unicast all neighbors IFNAME` | Interface of an unnumbered neighbor |
| `show bgp vpnv6 unicast all neighbors IFNAME routes` | VPNv6 routes learned from the neighbor (after inbound policy and the route-target filter), with RD, label and extended communities |
| `show bgp vpnv6 unicast all neighbors IFNAME received-routes` | VPNv6 routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp vpnv6 unicast all neighbors IFNAME received prefix-filter` | Outbound route filter (prefix-list) received from the neighbor |
| `show bgp vpnv6 unicast all neighbors IFNAME advertised-routes` | VPNv6 routes sent to the neighbor: RD, prefix, next hop, label and the extended communities (`RT:` route targets) they carry. A route listed here has been sent; whether the neighbor keeps it depends on the route targets it imports |
| `show bgp l2vpn evpn` | Ethernet VPN |
| `show bgp l2vpn evpn summary` | Summary of BGP neighbor status |
| `show bgp l2vpn evpn summary slow` | Neighbors that read their updates too slowly |
| `show bgp link-state link-state` | Link-state routes (RFC 9552) in the notation of IOS XE, with next hop, metric, local preference and AS path. `[V]` is a node, `[E]` a link, `[T]` a prefix, `[S]` an SRv6 SID; the header explains the other letters |
| `show bgp link-state link-state detail` | The same with every descriptor and attribute explained, and the paths. TLVs this router does not know are shown by number, in hex |
| `show bgp link-state link-state node` | Routers and LAN pseudonodes only |
| `show bgp link-state link-state node detail` | Routers and LAN pseudonodes only, with every descriptor and attribute |
| `show bgp link-state link-state link` | Links only |
| `show bgp link-state link-state link detail` | Links only, with every descriptor and attribute |
| `show bgp link-state link-state prefix` | IPv4 and IPv6 prefixes only |
| `show bgp link-state link-state prefix detail` | IPv4 and IPv6 prefixes only, with every descriptor and attribute |
| `show bgp link-state link-state srv6-sid` | SRv6 SIDs only (RFC 9514) |
| `show bgp link-state link-state srv6-sid detail` | SRv6 SIDs only, with endpoint behavior and structure |
| `show bgp link-state link-state sources` | What `distribute link-state` adds: per database its size, the routes made of it, how many were advertised and withdrawn, and whether a change waits for the throttle timer |
| `show bgp link-state link-state summary` | Neighbors with the family |
| `show bgp link-state` | The same as `show bgp link-state link-state` |
| `show bgp ipv4 mvpn`, `show bgp ipv6 mvpn` | Routes of [multicast VPNs](mvpn.md) (RFC 6514), written `[type][RD]...` with next hop, label and communities |
| `show bgp ipv4 mvpn summary`, `show bgp ipv6 mvpn summary` | The neighbors of that address family |
| `show bgp ipv4 sr-policy`, `show bgp ipv6 sr-policy` | [Segment routing policies](segment-routing.md#policies-from-bgp) (SAFI 73), written `[discriminator][color][end point]`, and whether each is for this router |
| `show bgp ipv4 sr-policy summary`, `show bgp ipv6 sr-policy summary` | The neighbors of that address family |
| `show bgp link-state link-state neighbors` | The neighbors in full, as `show bgp neighbors` |
| `show bgp link-state link-state neighbors A.B.C.D` | One neighbor by IPv4 address |
| `show bgp link-state link-state neighbors A.B.C.D routes` | Link-state routes learned from the neighbor (after inbound policy) |
| `show bgp link-state link-state neighbors A.B.C.D received-routes` | Link-state routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp link-state link-state neighbors A.B.C.D advertised-routes` | Link-state routes advertised to the neighbor |
| `show bgp link-state link-state neighbors A.B.C.D received prefix-filter` | Always empty: outbound route filters do not apply to link state |
| `show bgp link-state link-state neighbors X:X::X` | One neighbor by IPv6 address |
| `show bgp link-state link-state neighbors X:X::X routes` | Link-state routes learned from the neighbor (after inbound policy) |
| `show bgp link-state link-state neighbors X:X::X received-routes` | Link-state routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp link-state link-state neighbors X:X::X advertised-routes` | Link-state routes advertised to the neighbor |
| `show bgp link-state link-state neighbors X:X::X received prefix-filter` | Always empty: outbound route filters do not apply to link state |
| `show bgp link-state link-state neighbors IFNAME` | One unnumbered neighbor by interface |
| `show bgp link-state link-state neighbors IFNAME routes` | Link-state routes learned from the neighbor (after inbound policy) |
| `show bgp link-state link-state neighbors IFNAME received-routes` | Link-state routes received before inbound policy (soft-reconfiguration inbound) |
| `show bgp link-state link-state neighbors IFNAME advertised-routes` | Link-state routes advertised to the neighbor |
| `show bgp link-state link-state neighbors IFNAME received prefix-filter` | Always empty: outbound route filters do not apply to link state |
| `show bgp l2vpn vpls` | VPLS routes: auto-discovery (`RD ... PE ...`) and label blocks (`RD ... VE N offset M`) with their label range (`base-last`), next hop and extended communities |
| `show bgp l2vpn vpls summary` | Neighbors with the `l2vpn vpls` family |
| `show bgp community-list` | List community-list |
| `show bgp community-list WORD` | List name |
| `show bgp large-community-list` | List large-community list |
| `show bgp large-community-list WORD` | List name |
| `show bgp extcommunity-list` | List extended-community list |
| `show bgp extcommunity-list WORD` | List name |
| `show bgp as-path-access-list` | List AS path access lists |
| `show bgp as-path-access-list WORD` | AS path access list name |

## OSPF

| Command | Shows |
|---|---|
| `show ip rip`, `show ip rip vrf NAME` | RIP state: timers, next update, versions per interface, gateways (`/api/rip`, `?vrf=NAME`) |
| `show ip rip database`, `show ip rip vrf NAME database` | Every prefix RIP knows: connected, redistributed, learned with hop count, next hop and age, or held down |
| `show ip rip neighbors`, `show ip rip vrf NAME neighbors` | Routers heard from: version, distance, last update, bad packets and routes |
| `show ip rip interface`, `show ip rip vrf NAME interface` | Interfaces in RIP: versions, authentication, split horizon, updates received, sent and ignored |
| `show ipv6 rip`, `show ipv6 rip vrf NAME` | RIPng state (`/api/ripng`, `?vrf=NAME`); `database`, `neighbors` and `interface` as for RIP |
| `show ipv6 rip database`, `show ipv6 rip neighbors`, `show ipv6 rip interface` | RIPng prefixes, neighbors and interfaces, also with `vrf NAME` |
| `show ip route rip`, `show ipv6 route rip` | Routes from RIP and RIPng |
| `show ip eigrp neighbors`, `show ip eigrp neighbors detail`, `show ip eigrp vrf NAME neighbors` | EIGRP neighbors: hold time, uptime, SRTT, RTO, queue (`/api/eigrp`, `?vrf=NAME`); `detail` adds version, stub, BFD and retransmissions |
| `show ip eigrp topology`, `show ip eigrp vrf NAME topology` | Destinations with successors and feasible successors |
| `show ip eigrp topology all-links`, `show ip eigrp topology active` | Also the paths that are not feasible; only the routes that are being computed, with the neighbors they wait for |
| `show ip eigrp topology A.B.C.D`, `show ip eigrp topology A.B.C.D/M` | Every path of one destination with its metric components and external data |
| `show ip eigrp interfaces`, `show ip eigrp interfaces detail`, `show ip eigrp vrf NAME interfaces` | Interfaces in EIGRP; `detail` adds timers, authentication, summaries, ignored packets and why |
| `show eigrp address-family ipv4 neighbors`, `show eigrp address-family ipv6 vrf NAME 100 topology` | The commands `neighbors`, `topology`, `interfaces` and `traffic` in the spelling of named mode, with an optional VRF and AS |
| `show ip eigrp traffic`, `show ip eigrp vrf NAME traffic` | EIGRP packet counters |
| `show ipv6 eigrp neighbors`, `show ipv6 eigrp topology`, `show ipv6 eigrp interfaces`, `show ipv6 eigrp traffic` | The same for the IPv6 process (`/api/eigrp6`, `?vrf=NAME`), also with `vrf NAME` |
| `show ipv6 eigrp neighbors detail`, `show ipv6 eigrp interfaces detail`, `show ipv6 eigrp topology all-links`, `show ipv6 eigrp topology active`, `show ipv6 eigrp topology X:X::X`, `show ipv6 eigrp topology X:X::X/M` | The detailed forms, as for IPv4 |
| `show ip route eigrp`, `show ipv6 route eigrp` | Routes from EIGRP |
| `clear ip eigrp neighbors [ADDRESS\|IF]`, `clear ip eigrp vrf NAME neighbors` | Reset EIGRP adjacencies (`POST /api/eigrp/clear?neighbor=ADDRESS&interface=IF`) |
| `clear ipv6 eigrp neighbors [ADDRESS\|IF]`, `clear ipv6 eigrp vrf NAME neighbors` | The same for IPv6 (`POST /api/eigrp6/clear`) |
| `show ip ospf` | OSPF information, including graceful restart (configured, in progress, last restart, neighbors helped) and the [OSPFv2 options](configuration.md#ospfv2-options) in effect: ABR type, RFC 1583, prefix suppression, `max-lsa` (LSAs now, time until OSPF starts again), redistribution limit. `/api/ospf`: `options`, and per interface `options` |
| `show key chain` | Key chains: each key's algorithm, whether it has a key string, its send and accept lifetimes, whether they hold now, and the key a protocol sends with (`(sending)`); never the key strings |
| `show key chain WORD` | One key chain |
| `show ip ospf neighbor` | Neighbor list; on `non-broadcast` and `point-to-multipoint non-broadcast` interfaces a configured neighbor not heard from is listed as `Down` with router ID 0.0.0.0 |
| `show ip ospf interface` | Interface information (`Internet Address` is the interface's address and prefix length; an unnumbered link prints `Interface is unnumbered, using address A, Interface ID N`, with `/api/ospf` fields `unnumbered` and `ifindex`; `Network Type BROADCAST`, `POINT-TO-POINT`, `POINT-TO-MULTIPOINT`, `POINT-TO-MULTIPOINT NON-BROADCAST` or `NON-BROADCAST`; no DR on the point-to-point types); with authentication, a line naming it (`Cryptographic authentication enabled, key chain K, sending with key id 1 (hmac-sha-256)`); with `mpls ldp sync` on an LDP interface, `LDP-IGP sync achieved`, `LDP-IGP sync not achieved: maximum metric`, `... holddown expired: normal metric` or `LDP-IGP sync disabled on this interface` (`/api/ospf` field `ldp_sync`) |
| `show ip ospf neighbor IFNAME`, `show ip ospf neighbor IFNAME detail` | The neighbors on one interface |
| `show ip ospf neighbor detail`, `show ip ospf neighbor A.B.C.D` | All neighbors, or one (router ID or address), with area, DR and BDR, options, number of state changes, time in the state, retransmission and request lists |
| `show ip ospf interface IFNAME` | One interface |
| `show ip ospf interface brief` | One line per interface: area, address, cost, state, neighbors full/all |
| `show ip ospf border-routers` | Routes to area border and AS boundary routers: cost, next hops, role, area |
| `show ip ospf segment-routing` | Segment routing in OSPF: nodes with their label blocks, adjacency SIDs, prefix SIDs with flags |
| `show ip ospf flex-algo`, `show ip ospf flex-algo <128-255>` | [Flexible algorithms](segment-routing.md#flexible-algorithms): the elected definition and its source, definitions that lost, whether the algorithm runs here and why not |
| `show ip ospf topology flex-algo <128-255>` | Metric and next hops to the routers that take part |
| `show ip ospf rib flex-algo <128-255>` | The algorithm's prefix SIDs: metric, index, origin, next hops |
| `show ipv6 ospf flex-algo`, `show ipv6 ospf flex-algo <128-255>`, `show ospfv3 flex-algo`, `show ospfv3 flex-algo <128-255>` | [Flexible algorithms in OSPFv3](segment-routing.md#flexible-algorithms-in-ospfv3), per area: as `show ip ospf flex-algo`. `show ospfv3` has a heading for each instance, and takes a process and address family like its other commands |
| `show ipv6 ospf topology flex-algo <128-255>`, `show ospfv3 topology flex-algo <128-255>` | Metric and next hops to the routers that take part |
| `show ipv6 ospf rib flex-algo <128-255>`, `show ospfv3 rib flex-algo <128-255>` | The algorithm's prefix SIDs and [SRv6 locators](srv6.md#flexible-algorithms), and why a locator has no route |
| `show ip ospf fast-reroute`, `show ip ospf fast-reroute PREFIX` | Per prefix: metric, next hops, the [repair path](routing.md#fast-reroute) with its router, metric and attributes (what it protects against), or why there is none. With [TI-LFA](routing.md#ti-lfa) also its segments, or why TI-LFA is not in use |
| `show ip ospf fast-reroute prefix-summary` | Per area: prefixes, how many are protected, with priority high, node-protected, with segments; time of the computation |
| `show ip ospf summary-address` | Every `summary-address` and `area A nssa range`: whether it is advertised, how many own and translated externals it covers, its metric |
| `show ip ospf virtual-links` | Virtual links: state, transit area, interface, cost, timers, authentication |
| `show ip ospf database router`, `show ip ospf database router A.B.C.D`, `show ip ospf database router adv-router A.B.C.D`, `show ip ospf database router self-originate`, `show ip ospf database router A.B.C.D adv-router A.B.C.D`, `show ip ospf database router A.B.C.D self-originate` | Router LSAs with flags and links: all, one link state ID, those of one advertising router, or this router's own |
| `show ip ospf database network`, `show ip ospf database network A.B.C.D`, `show ip ospf database network adv-router A.B.C.D`, `show ip ospf database network self-originate`, `show ip ospf database network A.B.C.D adv-router A.B.C.D`, `show ip ospf database network A.B.C.D self-originate` | Network LSAs: attached routers |
| `show ip ospf database summary`, `show ip ospf database summary A.B.C.D`, `show ip ospf database summary adv-router A.B.C.D`, `show ip ospf database summary self-originate`, `show ip ospf database summary A.B.C.D adv-router A.B.C.D`, `show ip ospf database summary A.B.C.D self-originate` | Type 3 summaries |
| `show ip ospf database asbr-summary`, `show ip ospf database asbr-summary A.B.C.D`, `show ip ospf database asbr-summary adv-router A.B.C.D`, `show ip ospf database asbr-summary self-originate`, `show ip ospf database asbr-summary A.B.C.D adv-router A.B.C.D`, `show ip ospf database asbr-summary A.B.C.D self-originate` | Type 4 summaries |
| `show ip ospf database external`, `show ip ospf database external A.B.C.D`, `show ip ospf database external adv-router A.B.C.D`, `show ip ospf database external self-originate`, `show ip ospf database external A.B.C.D adv-router A.B.C.D`, `show ip ospf database external A.B.C.D self-originate` | Type 5 externals: metric, type, forwarding address, tag |
| `show ip ospf database nssa-external`, `show ip ospf database nssa-external A.B.C.D`, `show ip ospf database nssa-external adv-router A.B.C.D`, `show ip ospf database nssa-external self-originate`, `show ip ospf database nssa-external A.B.C.D adv-router A.B.C.D`, `show ip ospf database nssa-external A.B.C.D self-originate` | Type 7 externals of NSSAs |
| `show ip ospf database opaque-link`, `show ip ospf database opaque-link A.B.C.D`, `show ip ospf database opaque-link adv-router A.B.C.D`, `show ip ospf database opaque-link self-originate`, `show ip ospf database opaque-link A.B.C.D adv-router A.B.C.D`, `show ip ospf database opaque-link A.B.C.D self-originate` | Type 9 opaque LSAs, data in hexadecimal |
| `show ip ospf database opaque-area`, `show ip ospf database opaque-area A.B.C.D`, `show ip ospf database opaque-area adv-router A.B.C.D`, `show ip ospf database opaque-area self-originate`, `show ip ospf database opaque-area A.B.C.D adv-router A.B.C.D`, `show ip ospf database opaque-area A.B.C.D self-originate` | Type 10 opaque LSAs |
| `show ip ospf database opaque-as`, `show ip ospf database opaque-as A.B.C.D`, `show ip ospf database opaque-as adv-router A.B.C.D`, `show ip ospf database opaque-as self-originate`, `show ip ospf database opaque-as A.B.C.D adv-router A.B.C.D`, `show ip ospf database opaque-as A.B.C.D self-originate` | Type 11 opaque LSAs |
| `show ip ospf database` | Database summary, one table per LSA type and area; opaque LSAs (types 9, 10 and 11) of other routers are listed too |
| `show ip ospf route` | OSPF routing table |
| `show ipv6 ospf` | OSPFv3 information, including graceful restart |
| `show ipv6 ospf neighbor` | Neighbor list |
| `show ipv6 ospf interface` | Interface information |
| `show ipv6 ospf interface WORD` | One interface, with its timers and options |
| `show ipv6 ospf interface brief` | One line per interface, `Nbrs F/C`: full and all neighbors |
| `show ipv6 ospf database` | Database summary |
| `show ipv6 ospf route` | OSPFv3 routing table |
| `show ipv6 ospf border-routers`, `show ospfv3 border-routers` | Border routers (ABR) and ASBRs with area, cost and next hops |
| `show ipv6 ospf fast-reroute`, `show ipv6 ospf fast-reroute PREFIX`, `show ipv6 ospf fast-reroute prefix-summary`, `show ospfv3 fast-reroute`, `show ospfv3 fast-reroute PREFIX`, `show ospfv3 fast-reroute prefix-summary` | Repair paths of OSPFv3, as for `show ip ospf fast-reroute` |
| `show ipv6 ospf summary-prefix`, `show ospfv3 summary-prefix` | Each `summary-prefix` and `nssa range`, how many routes it covers, metric and tag |
| `show ipv6 ospf segment-routing`, `show ospfv3 segment-routing` | [Segment routing in OSPFv3](segment-routing.md#ospfv3): nodes with their label blocks, adjacency SIDs, prefix SIDs with flags |
| `show ipv6 ospf virtual-links`, `show ospfv3 virtual-links` | Each virtual link: transit area, address and interface toward the far end, cost, neighbor state, timers, and why it is down |
| `show ipv6 ospf database detail`, `show ipv6 ospf database detail adv-router A.B.C.D`, `show ipv6 ospf database detail self-originate` | The contents of the LSAs, of all or one router |
| `show ospfv3 database detail`, `show ospfv3 database detail adv-router A.B.C.D`, `show ospfv3 database detail self-originate` | The same per address family |
| `clear ipv6 ospf [vrf WORD] process`, `clear ipv6 ospf [vrf WORD] force-spf`, `clear ipv6 ospf [vrf WORD] redistribution` | As `clear ospfv3`, for the IPv6 instance |
| `clear ipv6 ospf [vrf WORD] neighbor [A.B.C.D\|IF]` | Drops all neighbors, one (router ID) or those of an interface; the adjacency forms again from the next hello |
| `show ip ospf vrf WORD` | The OSPF instance of a VRF; everything that follows `show ip ospf` above can follow (`% ospf not configured in vrf WORD` without one) |
| `show ipv6 ospf vrf WORD` | The OSPFv3 instance of a VRF, with the subcommands of `show ipv6 ospf` |
| `show ip ospf sham-links`, `show ipv6 ospf sham-links`, `show ospfv3 sham-links` | After `vrf WORD`: each sham link with its area, endpoints, cost, timers, neighbor and its state, how often it changed, why it is down; then how many prefixes are reached over sham links and which of them have no VPN route to forward them (`/api/ospf` and `/api/ospf6` fields `sham_links` and `sham_routes`) |
| `clear ip ospf [vrf WORD] process` | Starts the OSPF process over: it withdraws its LSAs, drops every neighbor and its database, and the adjacencies form again. OSPF routes are gone meanwhile |
| `clear ip ospf [vrf WORD] neighbor [A.B.C.D]` | Drops all neighbors, or one (router ID or address); the adjacency forms again from the next hello |
| `show ospfv3` | Every OSPFv3 instance of the default table, IPv4 and IPv6 ([address families](routing.md#ospfv3-address-families)), those of `ipv6 router ospf` included |
| `show ospfv3 neighbor` | Neighbors, one table per instance under `OSPFv3 1 address-family ipv4 (router-id A.B.C.D)` |
| `show ospfv3 neighbor WORD` | Those on an interface |
| `show ospfv3 neighbor detail` | With area, link-local address and the next hop of the routes through each |
| `show ospfv3 neighbor WORD detail` | The same on an interface |
| `show ospfv3 interface` | Interfaces: link-local address, area, process and instance ID, network type, cost, state, DR, timers |
| `show ospfv3 interface WORD` | One interface |
| `show ospfv3 interface brief` | One line per interface, `Nbrs F/C`: full and all neighbors |
| `show ospfv3 database` | Database summary by LSA type and area; IPv4 prefixes in an IPv4 instance |
| `show ip route ospfv3` | The IPv4 routes of OSPFv3 |

`show ospfv3` narrows with `[N] [ipv4\|ipv6] [vrf NAME\|*]` before the subcommand, as on
IOS: `show ospfv3 1 ipv4 vrf * neighbor`. `clear ospfv3 [N] [ipv4\|ipv6] [vrf NAME\|*]
process\|force-spf\|redistribution\|neighbor` starts the instances over (every adjacency forms
again), runs SPF now, reads the redistributed routes again, or drops neighbors (`neighbor
[A.B.C.D\|IF]`) (`POST /api/ospfv3/clear?what=WORD`, with `process`, `af` and `vrf`).

`show ip ospf` and `show ipv6 ospf` add `Originating a default route` while
`default-information originate` advertises one, and both add `Originating
router-LSAs with maximum metric` while `max-metric router-lsa` is in effect. The JSON of
`GET /api/ospf` and `GET /api/ospf6` has `default_originate` and `max_metric`.

In a VRF with a domain ID, domain tag or sham link both print `Connected to MPLS VPN
Superbackbone`, the domain IDs, the tag and the number of VPN routes advertised as inter-area.

Both also print the SPF schedule: with `timers throttle spf` the initial delay, hold and
maximum wait (`Initial SPF schedule delay 50 msecs`, ...) and `Current SPF hold time` while
the back-off is raised; otherwise `SPF runs on the one-second timer`. Then the LSA throttle
timers when configured, `Minimum LSA arrival N msecs`, when SPF last ran and how long it
took, a pending run (`SPF scheduled to run in N msecs`) and `SPF algorithm executed N
times`. JSON: `spf` (`throttle_spf`, `throttle_lsa`, `lsa_arrival_ms`, `spf_runs`,
`spf_last_ago_ms`, `spf_last_duration_us`, `spf_current_hold_ms`, `spf_pending_in_ms`).

## IS-IS

| Command | Shows |
|---|---|
| `show isis summary` | IS-IS process summary |
| `show isis interface` | IS-IS interfaces |
| `show isis interface detail` | Detailed interface information |
| `show isis neighbors` | IS-IS neighbor adjacencies |
| `show isis neighbors detail` | Detailed neighbor information |
| `show isis database` | IS-IS link state database |
| `show isis database detail` | Decoded LSP contents |
| `show isis database level-1` | Level-1 database |
| `show isis database level-1 detail` | Decoded LSP contents |
| `show isis database level-2` | Level-2 database |
| `show isis database level-2 detail` | Decoded LSP contents |
| `show isis topology` | SPF tree of each level |
| `show ospfv3 segment-routing srv6 locators`, `show ipv6 ospf segment-routing srv6 locators` | SRv6 locators, End and End.X SIDs each router announces in [OSPFv3](srv6.md#ospfv3), per area |
| `show isis segment-routing srv6 locators` | SRv6 locators, End and End.X SIDs each router announces |
| `show isis fast-reroute`, `show isis fast-reroute PREFIX`, `show isis fast-reroute prefix-summary` | Repair paths per level, as for `show ip ospf fast-reroute` |
| `show isis hostname` | Dynamic hostname mappings |
| `show isis route` | IS-IS routing table |
| `show isis segment-routing` | Segment routing in IS-IS: nodes with their label blocks, adjacency SIDs, prefix SIDs with flags |
| `show isis flex-algo`, `show isis flex-algo <128-255>` | [Flexible algorithms](segment-routing.md#flexible-algorithms): the elected definition and its source, definitions that lost, whether the algorithm runs here and why not |
| `show isis topology flex-algo <128-255>` | Metric and next hops to the routers that take part |
| `show isis rib flex-algo <128-255>` | The algorithm's prefix SIDs and [SRv6 locators](srv6.md#flexible-algorithms): metric, index, origin, next hops, and why a locator has no route |
| `clear isis [vrf WORD] *` | Starts the IS-IS process over: it purges its LSPs, drops every neighbor and its database, and the adjacencies form again. IS-IS routes are gone meanwhile |
| `clear isis [vrf WORD] neighbors [WHO]` | Drops all neighbors, or one (system ID or hostname); the adjacency forms again from the next hello |
| `show isis vrf WORD` | The IS-IS instance of a VRF: `summary`, `interface`, `neighbors`, `database`, `topology`, `hostname` and `route` follow as above |
| `show babel`, `show babel vrf NAME` | Babel instance: router-id, sequence number, interfaces, neighbors, requests (`/api/babel`, `?vrf=NAME`). See [babel.md](babel.md) |
| `show babel interface`, `show babel vrf NAME interface` | Interfaces with `babel enable`: state and why one does not run, link type, cost, intervals, authentication, packets |
| `show babel neighbors`, `show babel vrf NAME neighbors` | Neighbors: Hello history, cost in each direction, round-trip time, routes in use and known, BFD |
| `show babel topology`, `show babel vrf NAME topology` | Every prefix with all its routes: metric, advertised metric, router-id, sequence number, feasibility |
| `show ip route babel`, `show ipv6 route babel` | Routes from Babel (code `A`) |
| `clear babel neighbors [IF]`, `clear babel vrf NAME neighbors [IF]` | Forget the neighbors and find them again (`POST /api/babel/clear`, `interface`, `vrf`) |

`show ip protocols` lists every instance; a VRF's carries its VRF and its own router ID
(`Routing Protocol is "ospf 2" (vrf red)`, `Routing Protocol is "isis CE" (vrf red)`).

## BFD

| Command | Shows |
|---|---|
| `show bfd peers` | BFD peers, each with its VRF and, when it is bound to one, its interface |
| `show bfd peers brief` | Brief peer list with the VRF of each session |
| `show bfd peers counters` | Packet and event counters |
| `show bfd peer WORD` | Peer address |

## EVPN and VRFs

| Command | Shows |
|---|---|
| `show evpn vni` | VNI information; `joined to N` is the VNI of another fabric behind a border gateway |
| `show evpn mac` | MAC addresses |
| `show evpn mac vni all` | All VNIs |
| `show evpn es` | Ethernet segments: identifier, port, state, designated forwarder, other VTEPs ([evpn-multihoming.md](evpn-multihoming.md)) |
| `show evpn es detail` | Why a segment is down, whether it is all-active or single-active, each VTEP's algorithm, preference and election flags, who is the forwarder per VNI and why, whether the port is blocked, frames the filter dropped, how long the ports would stay open if the daemon stood still and why (`lease_ms`, `lease_reason` in `/api/evpn/es`) |
| `show evpn es-evi` | The designated forwarder per segment and VNI, with the reason |
| `show evpn multisite` | Bridge domains that join a VNI to MPLS or to a VNI of another fabric ([evpn-multisite.md](evpn-multisite.md)): role of this gateway and why, the other gateways, VTEPs of each fabric and PEs, MTU of both sides, warnings, how long it would forward if the daemon stood still and why (`lease_ms`, `lease_reason` in the API) |
| `show evpn multisite mac` | Their MAC addresses, the side each is on (`vxlan`, `other-fabric`, `mpls`, `pseudowire` or `local`), mobility number, sticky and duplicate addresses |
| `show evpn l2-nh` | Next hop groups toward the VTEPs of segments |
| `show evpn arp-cache` | IP addresses of the hosts of every VNI: MAC, port or VTEP, sequence number ([evpn-irb.md](evpn-irb.md)) |
| `show evpn arp-cache vni <1-16777215>` | The same for one VNI |
| `show evpn arp-cache vni all` | The same as `show evpn arp-cache` |
| `show evpn duplicate` | MAC and IP addresses that keep moving, with the limits in force, and those not followed for a while or until cleared |
| `show fabric forwarding anycast-gateway` | Gateway MAC; per VNI its interface, VRF, L3VNI, anycast gateway, address learning, ARP suppression and host counts; lines without effect, with the reason |
| `clear evpn dup-addr vni all`, `clear evpn dup-addr vni <1-16777215> [mac H.H.H \| ip ADDR]` | Follows addresses found to be duplicates again |
| `show l2vpn evpn ethernet-segment` | The same as `show evpn es` |
| `show l2vpn evpn ethernet-segment detail` | The same as `show evpn es detail` |
| `show l2vpn evpn summary` | EVPN over MPLS or SRv6 ([evpn-mpls.md](evpn-mpls.md)): PE address, instances, remote PEs, MAC addresses, core interfaces, dataplane errors |
| `show l2vpn evpn evi` | One line per instance: bridge domain, state, RD, labels or SIDs, number of PEs and MACs, and why an instance is idle |
| `show l2vpn evpn evi all` | The same as `show l2vpn evpn evi` |
| `show l2vpn evpn evi <1-65535>` | One instance |
| `show l2vpn evpn evi detail`, `show l2vpn evpn evi all detail`, `show l2vpn evpn evi <1-65535> detail` | Route targets, control word, interfaces, counters, and per PE the flood label or SID, next hop and transport labels, or why it cannot be reached |
| `show l2vpn evpn vc` | Point-to-point services (EVPN-VPWS): interface, target and source, state, PEs of the other end, and why one is down |
| `show l2vpn evpn mac` | MAC addresses of the instances: ESI, sequence number, port or PEs, and labels or SIDs |
| `show l2vpn evpn mac evi <1-65535>` | Those of one instance |
| `show l2vpn evpn multicast` | Selective multicast ([evpn-multicast.md](evpn-multicast.md)): per VNI its state, and the groups with the ports and VTEPs that have receivers |
| `show l2vpn evpn multicast vni <1-16777215>` | One VNI |
| `show l2vpn evpn multicast detail`, `show l2vpn evpn multicast vni <1-16777215> detail` | Also the ports, multicast routers, what each VTEP gets and why, and frame counters |
| `clear l2vpn evpn multicast`, `clear l2vpn evpn multicast vni <1-16777215>` | Forgets the hosts' groups and asks for them again; multicast is flooded until they have answered |

## L2VPN

Pseudowires and VPLS ([l2vpn.md](l2vpn.md)). All of these read `/api/l2vpn`; without
any L2VPN configuration they print `% L2VPN is not configured`.

| Command | Shows |
|---|---|
| `show l2vpn` | Router ID, pseudowires up and down per kind (`xconnect`, `vfi`), counts of VFIs, bridge domains and VPLS routes, and dataplane errors |
| `show l2vpn atom vc` | One line per pseudowire: local interface (or `VFI NAME`), circuit type, peer, VC ID (and remote VE), UP/DOWN |
| `show l2vpn atom vc detail` | Per pseudowire: device, bridge domain, peer and VC ID, down reason, imposed label stack, out interface, next hop, last change, signalling and FEC, PW status (local/remote, Status TLV support), local and remote labels, MTU and PW type at both ends, control word, the peer's description and VCCV, packet/byte/drop counters |
| `show mpls l2transport vc` | Same as `show l2vpn atom vc` |
| `show mpls l2transport vc detail` | Same as `show l2vpn atom vc detail` |
| `show l2tp` | L2TPv3 control connections and sessions, one line each |
| `show l2tp tunnel`, `show l2tp tunnel all` | Control connections: IDs, peer, state, sessions; with `all` who opened it, the peer's name, digest, hello, queue, retransmissions, half-open and refused requests, failed digests and why it is down |
| `show l2tp session`, `show l2tp session all` | Sessions: IDs, peer, VC ID, circuit, state; with `all` as `show l2vpn atom vc detail`, which for L2TPv3 has cookie lengths, sequencing and the outer header instead of labels |
| `show xconnect`, `show xconnect all` | Every `xconnect`: circuit, encapsulation, peer and VC ID, state and reason |
| `clear l2tp all`, `clear l2tp remote ip A.B.C.D` | Closes the control connections, with their sessions; they are opened again after a second. `POST /api/l2tp/clear` |
| `show l2vpn vfi` | Per VFI: VPN ID, signalling (manual LDP, BGP-AD with LDP, BGP), bridge domain, RD, route targets, VPLS ID or VE ID, VE range and label blocks; its pseudowires with peer, remote VE, labels, state and down reason |
| `show l2vpn vfi name WORD` | One VFI |
| `show l2vpn core` | Per core interface the hook that takes pseudowire and EVPN frames off it (`native`: in the driver, `generic`, `tc`), the driver, and why this one ([l2vpn.md](l2vpn.md#the-hook-of-the-decapsulation)). Reads `/api/l2vpn/core` |
| `show l2vpn mac` | MAC addresses learned in every bridge domain: port (an interface, or `pw PEER`), VLAN, age; `(local)` for the router's own |
| `show bridge-domain` | Per bridge domain: Linux device, MAC ageing, MAC withdrawal, attachment circuits up/down, the VFI and its pseudowires |
| `show bridge-domain <1-16384>` | One bridge domain |
| `show bridge-domain <1-16384> mac` | The MAC addresses of one bridge domain |

## MPLS and LDP

| Command | Shows |
|---|---|
| `show mpls interfaces` | Interfaces that accept labelled packets, in the IOS columns: `IP` (`mpls ip`, LDP), `BGP` (`mpls bgp forwarding`, set or automatic toward a directly connected labelled BGP neighbor), `Operational`. Works without LDP |
| `show mpls forwarding-table` | Label table: local label, outgoing label (`Pop Label` for a neighbor's implicit null, `No Label` when the next hop gave no binding: the label is popped and the packet forwarded as IP; JSON `untagged`), prefix or VRF, outgoing interface, next hop. LDP's labels, the VRFs' VPN labels and BGP's labels (prefix `RD:prefix` for a VPN route); works without LDP. A BGP label the kernel does not have is listed with a `% LABEL (...): not installed: REASON` line; a first line says when the kernel forwards no MPLS at all |
| `show segment-routing srv6 manager` | SRv6: whether packets can be encapsulated, the interfaces of the SR domain, the prefixes dropped at all others, the number of policies and the MTU for them, problems |
| `show segment-routing srv6 locator` | SRv6 locators of this router, their flexible algorithm and their state |
| `show segment-routing srv6 locator WORD` | One locator |
| `show segment-routing srv6 sid` | Local SIDs: behavior, VRF, neighbor or policy, packets, errors, and why one is not installed |
| `show mpls label range` | Range dynamic labels are allocated from (LDP and BGP) |
| `show mpls label table` | Every label the router holds and its owner: `ldp`, `bgp-vpn`, `bgp-lu`, `vrf:NAME`, `l2vpn`, `sr-global`, `sr-local`, `sr-adj`, `sr-policy` ([segment routing](segment-routing.md): its two blocks as ranges, adjacency SIDs, and binding SIDs outside of the local block) |
| `show mpls ldp neighbor` | LDP sessions: state, role, MD5, `Transport address route` (the route to the neighbor's transport address: connected, IGP, static or BGP; JSON `transport_route`), uptime, discovery sources, neighbor addresses; with `mpls ldp session protection`, `LDP Session Protection:` (`ready (targeted adjacency up), duration D`, `incomplete (no targeted adjacency yet: ...)`, or `protecting: no link adjacency for T, R left`) (JSON field `session_protection`) |
| `show mpls ldp discovery` | Hello adjacencies (link and targeted) |
| `show mpls ldp bindings` | Label information base: local and received labels, which are in use; with `mpls ldp label` set, the allocation filter first (JSON `label_allocation`) |
| `show mpls ldp bindings A.B.C.D/M` | The bindings of one prefix, and when it has no local label, why: `BGP route: not eligible`, `denied by prefix-list NAME`, `not a host route`, `no route to exactly this prefix`, ... (API `/api/mpls?prefix=P/L`, JSON `explain`) |
| `show mpls forwarding backend` | Configured and active forwarding backend, and per interface the backend, the hook in use (`xdp-native`, `xdp-generic`, `tc`, `linux`), the program ID and why it is not attached |
| `show mpls forwarding statistics` | Per label: whether the fast path has it, packets, bytes, packets it handed to the kernel, and why a label is not in it |
| `show mpls traffic-eng tunnels`, `show mpls traffic-eng tunnels IFNAME` | Traffic engineering tunnels that start here: state and the reason when down, path options, bandwidth, path with labels and backup, history; then the paths that pass or end here ([mpls-te.md](mpls-te.md#checking-it)) |
| `show mpls traffic-eng tunnels brief` | One line per tunnel and path |
| `show mpls traffic-eng topology` | The traffic engineering database of each OSPF area and IS-IS level: links with metrics, attribute flags and free bandwidth per priority |
| `show mpls traffic-eng link-management`, `show mpls traffic-eng link-management bandwidth-allocation` | This router's links: what can be reserved, what is, flags, weight, backup tunnel, and why a link is not used |
| `show ip explicit-paths` | The configured `ip explicit-path` lists |
| `show ip rsvp interface` | RSVP per interface: bandwidth allocated and allowed |
| `show ip rsvp neighbor` | RSVP neighbors: refresh reduction, hello state, when last heard |
| `show ip rsvp sender`, `show ip rsvp reservation` | The paths (Path messages) and the reservations with labels (Resv messages) |
| `show ip rsvp counters` | Messages by type, malformed and refused ones, timers |
| `mpls traffic-eng reoptimize`, `mpls traffic-eng reoptimize TunnelN` | Look for better paths now |
| `show segment-routing mpls state` | Segment routing: enabled, or `WAITING` for its label blocks and who holds labels in them; conflicts between SIDs; labels the kernel refused |
| `show segment-routing mpls gb`, `show segment-routing mpls lb` | The global block (SRGB) and the local block (SRLB) |
| `show segment-routing mpls connected-prefix-sid-map ipv4`, `show segment-routing mpls connected-prefix-sid-map ipv6` | The configured prefix SIDs, and all prefix SIDs in use with their label and outgoing labels, those of BGP too |
| `show segment-routing mpls mapping-server ipv4`, `show segment-routing mpls mapping-server ipv6` | Mapping server entries, configured and received |
| `show segment-routing traffic-eng policy`, `show segment-routing traffic-eng policy all` | [Segment routing policies](segment-routing.md#policies): up or down with the reason and since when, binding SID, candidate paths of the configuration and of BGP with their labels or SRv6 SIDs, the next hops in use; over SRv6 also the packets sent, and why unicast traffic cannot use it |
| `show segment-routing traffic-eng policy name WORD` | One policy |
| `show segment-routing traffic-eng policy summary` | One line per policy |
| `show dataplane` | The VPP dataplane: VPP's process, version, starts and last error, files; per port the driver, device, VPP interface, mirror (ifindex, up), VRF table and forwarding mode (`VPP`, `VPP, door`, `kernel (reason)`); per GRE and WireGuard tunnel the dataplane that carries it and its VPP interface; EVPN: `VPP` or `kernel (reason)`, and per VNI in VPP its kind (L2 or L3), VRF table, BVI, state (`pending`, `ready`, `failed: ...`), remote VTEPs, flood list and static MAC count. An access port in VPP reads `VPP, VNI N bridge domain`, an attachment circuit `VPP, bridge-domain N` or `VPP, point-to-point service`. Ethernet over MPLS: the tunnels, labels and MAC addresses in VPP, the labels handed to the kernel, and what VPP refused |
| `show dataplane vpp fib` | Routes the RIBs installed: forwarded by VPP, handed to the kernel, subnets of VPP ports (VPP's own); routes in VPP, pending and failed writes, API writes and errors, the last error and the last reconcile (unchanged, added, removed) |
| `show dataplane vpp interfaces` | VPP: `show interface` (counters per VPP interface) |
| `show dataplane vpp hardware` | VPP: `show hardware-interfaces` (NIC, driver, queues) |
| `show dataplane vpp lcp` | VPP: `show lcp` (linux-cp pairs: port and mirror) |
| `show dataplane vpp errors` | VPP: `show errors` (drop and punt counters per node) |
| `show dataplane vpp mpls` | VPP: `show mpls fib` |
| `show dataplane vpp ip` | VPP: `show ip fib summary` |
| `show dataplane vpp ipv6` | VPP: `show ip6 fib summary` |
| `show dataplane vpp runtime` | VPP: `show runtime` (time per graph node, vectors per call) |
| `show dataplane vpp version` | VPP: `show version` |
| `show dataplane` | The VPP dataplane: VPP's process, version, starts and last error, files; per port the driver, device, VPP interface, mirror (ifindex, up), VRF table and forwarding mode (`VPP`, `VPP, door`, `kernel (reason)`); per GRE and WireGuard tunnel the dataplane that carries it and its VPP interface; EVPN: `VPP` or `kernel (reason)`, and per VNI in VPP its kind (L2 or L3), VRF table, BVI, state (`pending`, `ready`, `failed: ...`), remote VTEPs, flood list and static MAC count. An access port in VPP reads `VPP, VNI N bridge domain` |
| `show dataplane vpp fib` | Routes the RIBs installed: forwarded by VPP, handed to the kernel, subnets of VPP ports (VPP's own); routes in VPP, pending and failed writes, API writes and errors, the last error and the last reconcile (unchanged, added, removed) |
| `show dataplane vpp interfaces` | VPP: `show interface` (counters per VPP interface) |
| `show dataplane vpp hardware` | VPP: `show hardware-interfaces` (NIC, driver, queues) |
| `show dataplane vpp lcp` | VPP: `show lcp` (linux-cp pairs: port and mirror) |
| `show dataplane vpp errors` | VPP: `show errors` (drop and punt counters per node) |
| `show dataplane vpp mpls` | VPP: `show mpls fib` |
| `show dataplane vpp ip` | VPP: `show ip fib summary` |
| `show dataplane vpp ipv6` | VPP: `show ip6 fib summary` |
| `show dataplane vpp runtime` | VPP: `show runtime` (time per graph node, vectors per call) |
| `show dataplane vpp version` | VPP: `show version` |
| `show mpls acceleration` | The eBPF fast path: TTL mode, VPN pop, table use and capacity, map memory, programs and their size, per-reason counters, egress devices |
| `show mpls acceleration errors` | Why the fast path, an interface or a label is not accelerated; forwarding errors; recent events |

## LISP

See [lisp.md](lisp.md).

| Command | Description |
|---|---|
| `show lisp`, `show lisp instance-id <0-16777215>` | Locator table, roles of each instance, map resolvers, map servers with the state of the registration, probed locators |
| `show lisp service ipv4`, `show lisp service ipv6`, `show lisp instance-id <0-16777215> ipv4`, `show lisp instance-id <0-16777215> ipv6`, `show ip lisp`, `show ipv6 lisp` | The same for one address family, or one instance |
| `show ip lisp database`, `show ipv6 lisp database`, `show ip lisp database instance-id <0-16777215>`, `show ipv6 lisp database instance-id <0-16777215>`, `show lisp service ipv4 database`, `show lisp instance-id <0-16777215> ipv4 database`, `show lisp service ipv6 database`, `show lisp instance-id <0-16777215> ipv6 database` | Our EID prefixes, their locator set and the state of each locator |
| `show ip lisp map-cache`, `show ipv6 lisp map-cache`, `show ip lisp map-cache instance-id <0-16777215>`, `show ipv6 lisp map-cache instance-id <0-16777215>`, `show lisp service ipv4 map-cache`, `show lisp instance-id <0-16777215> ipv4 map-cache`, `show lisp service ipv6 map-cache`, `show lisp instance-id <0-16777215> ipv6 map-cache` | Mappings of other sites: age, expiry, origin, locators or the action of a negative entry |
| `show lisp statistics`, `show ip lisp statistics`, `show ipv6 lisp statistics`, `show lisp service ipv4 statistics`, `show lisp instance-id <0-16777215> ipv4 statistics`, `show lisp service ipv6 statistics`, `show lisp instance-id <0-16777215> ipv6 statistics` | Counters of the control messages, errors and rate limits |
| `show lisp site` | Map server: each configured or registered prefix, its last registration and who sent it |
| `show lisp site WORD`, `show lisp site detail` | One site, or all, with every registration: ETR, xTR-ID, algorithm, expiry, locators |
| `lig A.B.C.D [instance-id N] [to RESOLVER]`, `lig X:X::X`, `lig self ipv4`, `lig self ipv6` | Ask the mapping system where an EID is, and print the answer; the map cache stays as it is |
| `clear ip lisp map-cache [instance-id N]`, `clear ipv6 lisp map-cache`, `clear lisp map-cache` | Forget learned mappings (instance 0 without a number; every instance with `clear lisp`) |
| `clear lisp site WORD`, `clear lisp site *` | Map server: forget registrations. The ETRs repeat them within a minute |

## WireGuard mesh and PPPoE

| Command | Shows |
|---|---|
| `show wireguard` | [WireGuard interfaces](wireguard.md): keys, ports, peers, handshakes and traffic; for a tunnel VPP carries, "forwarded by VPP" and per peer whether the session is established |
| `show wireguard interface WORD` | One WireGuard interface |
| `show crypto ikev2 sa` | [IPsec](ipsec.md): the IKE SAs: tunnel, addresses and ports, transport and inside VRF, state, role, algorithms, age |
| `show crypto ikev2 sa detailed` | With identities, authentication, NAT, SPIs, time to rekeying, when the peer was last heard, dropped packets and the listeners |
| `show crypto ipsec sa` | Per tunnel the ESP SAs: SPIs, algorithms, encapsulation, replay window, packets and bytes each way, lifetimes, the MTU |
| `show crypto ipsec sa interface WORD` | Of one tunnel |
| `show crypto map` | [Crypto maps](ipsec.md#crypto-maps): each entry's list, peers and settings, the peer in use, and per pair of networks the state, SAs and packets |
| `show crypto map interface WORD` | Those on one interface |
| `show crypto map tag WORD` | One map |
| `show crypto session` | State of every protected tunnel and VPN client (with user, assigned addresses, time limits and accounting session), the peer's identity, and the last error with its age; at the end how many accounting records were sent, wait or were lost |
| `clear crypto session [interface WORD]` | Delete the IKE SAs with their ESP SAs, here and at the peer; they are negotiated again (`clear crypto ikev2 sa` is the same) |
| `clear crypto session username WORD` | Disconnect a [VPN client](ipsec.md#remote-access) by its user name, or its IKE identity if it has none |
| `clear crypto sa [interface WORD]` | Delete the ESP SAs only and negotiate new ones |
| `clear crypto sa map WORD`, `clear crypto sa peer A.B.C.D\|X:X::X` | Delete the ESP SAs of a crypto map, or of one peer; traffic makes new ones |
| `show crypto gkm` | [GETVPN](getvpn.md): the groups of this router as key server and as member: state, policy, SPIs and lifetimes of the keys (never the keys), interfaces with counters |
| `show crypto gkm ks`, `show crypto gkm ks members` | The key server's groups; with each member, its last acknowledgment and whether it has the newest keys |
| `show crypto gkm gm`, `show crypto gkm group WORD` | The member's side; one group |
| `clear crypto gkm [group WORD]` | A member registers again; a key server removes its members, which register again and get new keys |
| `crypto gkm ks rekey [group WORD]` | Key server: send new keys to all members now |
| `clear crypto pki crls` | Forget revocation lists and OCSP answers; they are fetched again when a certificate is checked |
| `show crypto key wireguard` | Stored WireGuard keys and their public keys |
| `show crypto key mypubkey` | [PKI](pki.md) RSA and EC key pairs: type and size, SHA-256 fingerprint of the public key, the trustpoint that uses it, the public key in PEM; never the private key |
| `show crypto key mypubkey rsa` | The RSA key pairs only |
| `show crypto key mypubkey ec` | The EC key pairs only |
| `show crypto pki acme` | Trustpoints with [ACME enrollment](pki.md#acme-lets-encrypt): server, names, challenge type, account key, state of the certificate (`valid`, `expired`, `none`, `incomplete` with what is missing), when it was issued and expires, the step of a running attempt, the next automatic attempt and its reason, failures in a row and the last error, until when the CA asked to wait |
| `show crypto pki acme WORD` | The same for one trustpoint |
| `show crypto pki certificates` | Every trustpoint certificate, IOS layout: status (`valid`, `expiring` within 30 days, `expired`, `not yet valid`), serial, issuer, subject, alternative names, start and end date, days left, key, SHA-256 fingerprint, trustpoint; a problem with the trustpoint (key pair does not match) after them |
| `show crypto pki certificates WORD` | The certificates of one trustpoint |
| `show crypto pki trustpoints` | Per trustpoint: enrollment, key pair and whether the key store has it, number of router and CA certificates, users (`ip http secure-trustpoint`, `logging host H`) |
| `show crypto pki crls` | Revocation lists and OCSP answers in the cache: CA or certificate, dates, number of revoked certificates, last error ([pki.md](pki.md#revocation)) |
| `crypto pki enroll WORD`, `crypto pki import WORD pem\|ca terminal\|url PATH`, `crypto pki authenticate WORD`, `crypto pki export WORD pem terminal` | Exec: enroll (sign or print a CSR), import certificates and a key, print certificates; see [PKI](pki.md). `crypto key generate rsa label L [modulus N]`, `crypto key generate ec keysize 256\|384 label L`, `crypto key import pem L terminal\|url PATH`, `crypto key zeroize rsa\|ec L` manage the key pairs. Enroll with ACME orders a certificate at once and waits for it |
| `show wireguard mesh` | The local site advertisement; [enrollment](operations.md#wireguard-mesh): each anchor and its state, an anchor's enrolled sites and its requests by result; configuration lines that have no effect |
| `test wireguard mesh [site SITE-ID]` | Go through the whole chain of the mesh, from the configuration to the VPN routes, and say what the first fault is, how it is known and what to do ([troubleshooting](wg-mesh.md#troubleshooting)). Changes nothing, sends a few small packets. On a small anchor also `bgprouter anchor test [-site ID]`. Exec mode, local socket only |
| `clear wireguard mesh enrollment WORD` | Forget the enrollment of a site (its site ID) on an anchor, with the time of its last request, so that a site whose clock went back can enroll again |
| `show wireguard mesh paths` | Show WireGuard path health, AllowedIPs and what fails at the moment (`Problem:`); between two sites behind NAT also whether a relay or a punched hole is used, whose relay, and the next attempt |
| `show wireguard mesh relay` | On an anchor with `relay`: ports, limits, the pairs of sites with their state (waiting, relaying, direct), octets and drops |
| `show wireguard mesh sites` | Show every known site with certificate expiry and the number of the revocation list that it has in force |
| `show policy-map` | [QoS](qos.md) policy-maps and their classes' actions (and `show policy-map type inspect ...` for the zone firewall) |
| `show policy-map WORD` | One QoS policy-map |
| `show policy-map control-plane` | The [control plane's policy](qos.md#control-plane-policing): the sessions and neighbors accepted before it, and each class's counters |
| `show policy-map interface` | Every attached QoS policy, per interface and direction: each class's classified packets and bytes, the policer's conformed, exceeded and violated counters and actions, and the queue (HTB classid, rate, ceiling, depth, drops, overlimits, packets and bytes sent, its queue discipline; for a `random-detect` class the random and tail drops; the current rate, queue delay and ECN marks); the tunnels classified before encryption; `% queues not in place: REASON` when the queues could not be built, `% no effect: REASON` when nothing carries a VLAN tag |
| `show policy-map interface WORD` | The same for one interface |
| `show class-map` | QoS class-maps and their match lines |
| `show class-map WORD` | One QoS class-map |
| `show pppoe` | Helper state, session IDs and peer MACs grouped by source Ethernet or VLAN port |
| `show pppoe server sessions` | [PPPoE server](configuration.md#pppoe-server-users-pools-and-limits) subscriber sessions: PPP device, server port, user, address, peer MAC (when pppd's plugin exports it, else `-`) and uptime, from records the sessions' ip-up scripts write |
| `show ppp all` | [PPP users that method lists admit](aaa.md#ppp-users), of the PPPoE server and of L2TP: each server with its lists (or why nobody is admitted), sessions, the latest refused logins with the reason |
| `show ppp interface WORD`, `show ppp username WORD` | Sessions in detail: line, MAC address or L2TP peer, who admitted the user, addresses, prefixes, routes, DNS, MTU, [speed](aaa.md#speed) and why it is not in force, time left, counters, accounting, ignored attributes |
| `show subscriber session` | [Subscriber sessions](subscribers.md) (`ip subscriber`) and PPP users in one list: interface, host, user, address, time; hosts refused lately with the reason |
| `show subscriber session detail` | Every session: addresses, routes, who admitted it, speed and access list, limits, counters, accounting, ignored attributes, notes |
| `show subscriber session identifier mac-address H.H.H`, `show subscriber session identifier source-ip-address ADDRESS`, `show subscriber session identifier authenticated-username WORD` | The same of one host or user |
| `show subscriber interface` | Interfaces with `ip subscriber`: closed, kept down or idle, what is missing, what of the configuration does nothing |
| `clear subscriber session all`, `clear subscriber session interface WORD`, `clear subscriber session identifier mac-address H.H.H`, `clear subscriber session identifier source-ip-address ADDRESS`, `clear subscriber session identifier authenticated-username WORD`, `clear subscriber session identifier session-id WORD` | Ends sessions; refused hosts may try again at once |
| `clear pppoe session all\|device pppN\|username NAME` | Hangs up PPPoE server sessions (SIGTERM to their pppd, which sends LCP terminate and PADT); `POST /api/pppoe/sessions/clear?all=1\|device=pppN\|user=NAME` |
| `show vpdn` | [L2TP version 2](l2tp.md): the groups, with the reason of one that does not run, refused tunnels, then tunnels and sessions |
| `show vpdn tunnel` | Tunnels: IDs, the peer's name and address, our role (`LNS`, `LAC`), state, VRF, sessions, up time, group |
| `show vpdn session` | Sessions: IDs, user and address (LNS), device or PPPoE session, state (`connecting` until PPP runs, then `authenticating` until the user is accepted), up time |
| `clear vpdn all`, `clear vpdn tunnel <1-65535>`, `clear vpdn tunnel <1-65535> session <1-65535>`, `clear vpdn username WORD` | Closes L2TP tunnels or sessions; `POST /api/vpdn/clear` |
| `show tunnel` | [Tunnel interfaces](tunnels.md) (`interface TunnelN`, every `tunnel mode`): mode, resolved source, destination, transport VRF, key, TTL (`inherit`), TOS, path MTU discovery, the device's MTU and state, and the dataplane that carries it (`kernel` or `vpp`, with the reason under VPP); `missing` when the kernel has no such device. Then the `ip`/`ipv6 tcp adjust-mss` rules: interface, family, direction, MSS and the SYNs clamped so far. For [`nat64 clat`, `ds-lite`, `map-e`, `nat64 map-t`](ipv4-over-ipv6.md#watching-it-work) and [`ipv6ip 6rd`](tunnels.md#6rd): both ends and where they were learned, or why the interface is down, and the translation counters |
| `show tunnel 6rd`, `show tunnel 6rd WORD` | [6rd](tunnels.md#6rd) tunnels: source, 6rd prefix, common IPv4 bits, border relays and the prefix of this customer |
| `show tunnel 6rd destination X:X::X/M`, `show tunnel 6rd destination X:X::X/M WORD`, `show tunnel 6rd prefix A.B.C.D`, `show tunnel 6rd prefix A.B.C.D WORD` | The IPv4 address packets for an IPv6 address go to; the IPv6 prefix of the customer with an IPv4 address; of one tunnel or of all |
| `show dmvpn` | [DMVPN](dmvpn.md): per multipoint or NHRP tunnel, its role (hub or spoke) and one line per peer: NBMA address, tunnel address, state, up time, attributes (`S` static, `D` dynamic, `T1` a shortcut route uses it). With `tunnel protection` also the IPsec state; `IPSEC` is a peer that waits for its SA |
| `show ip nhrp` | Every NHRP mapping and shortcut, IOS layout: tunnel address, interface, age, expiry, type (`static`, `nhs`, `dynamic` = registered with us, `resolved`, `shortcut`) and NBMA address |
| `show ip nhrp brief` | The same, one line per entry |
| `clear ip nhrp [IF]` | Drops learned NHRP mappings and shortcut routes (on one tunnel or all) and registers with the hubs again at once; configured mappings stay; `POST /api/nhrp/clear` |

## Home-router services

| Command | Shows |
|---|---|
| `show firewall` | Firewall and NAT ruleset |
| `show object-group` | Object groups as configured, with the member count after nested groups are expanded, and the current addresses of each `fqdn` member ([firewall.md](firewall.md#object-groups)); `GET /api/object-groups`. `GET /api/object-groups/fqdn`: each DNS name with its groups, addresses, TTL, last answer, seconds to the next lookup, lookups and failures |
| `show object-group WORD` | One object group |
| `show object-group WORD` (dynamic group) | The addresses `add-to-group` entries put in a dynamic group, with the seconds left of their timeout ([firewall.md](firewall.md#dynamic-groups-filled-by-rules)); `GET /api/object-groups/dynamic?name=WORD` |
| `show address-list` | Address lists fetched from URLs: state (`ok`, `stale`: the last fetch failed and the old list is in use, `never loaded`: matches nothing, `fetching`, `no url`), entries, merged ranges, last success, next fetch, object groups ([firewall.md](firewall.md#address-lists-from-urls)); `GET /api/address-lists` |
| `show address-list WORD` | One list in detail: warnings, lines that are no entries, the last error |
| `show address-list lookup A.B.C.D` | Which lists hold an IPv4 address, and in which range; `GET /api/address-lists/lookup?address=A` |
| `show address-list lookup X:X::X` | The same for an IPv6 address |
| `show access-lists` | Every access list with its entries, sequence numbers and per-entry packet and byte counters, and where it is applied ([firewall.md](firewall.md#counters-and-show-commands)); `GET /api/firewall/access-lists` |
| `show access-lists WORD` | One access list; MAC lists (`mac access-list extended`) appear as "Extended MAC access list", and an IP list bound to a layer 2 port counts the bridged frames too |
| `show ip access-lists` | The IPv4 access lists (standard and extended) |
| `show ip access-lists WORD` | One IPv4 access list |
| `show ipv6 access-list` | The IPv6 access lists |
| `show ipv6 access-list WORD` | One IPv6 access list |
| `show zone security` | Security zones and their member interfaces, and the system zone `self`; `GET /api/firewall/zones` |
| `show zone security WORD` | One zone |
| `show zone-pair security` | Zone-pairs: source and destination zone, service policy |
| `show zone-pair security WORD` | One zone-pair |
| `show policy-map type inspect zone-pair` | Per zone-pair and class: action, packets and bytes, packets dropped by `police` and new sessions dropped by `sessions maximum` |
| `show policy-map type inspect zone-pair WORD` | One zone-pair |
| `show firewall shadowed` | Access-list entries and zone-policy classes that an earlier entry or class fully covers: `shadowed` (other action) or `redundant` (same action), with the covering rule ([firewall.md](firewall.md#shadowed-and-redundant-rules)); `GET /api/firewall/shadowed` |
| `show firewall explain LINE` | Trace a packet through the firewall: `in IF\|self [out IF\|self] tcp\|udp\|icmp\|PROTO SRC [SPORT] DST [DPORT] [state new\|established\|related\|invalid] [flags syn,ack] [icmp-type N] [icmp-code N] [ext-header hbh,routing,dest-option] [routing-type N] [over-limit] [vrf NAME]`. Without `out`, the route to the destination picks the output interface. Prints each stage (reverse-path check, inbound access list, connection state, rules, zone-pair class, LAN/WAN zones, default policy, outbound access list), the rule that decided and the result ([firewall.md](firewall.md#explaining-a-packet)); `GET /api/firewall/explain?in=&out=&proto=&src=&dst=&sport=&dport=&state=&flags=&icmp-type=&icmp-code=&ext-header=&routing-type=&over-limit=&vrf=` |
| `clear access-list counters [WORD]` | Reset the counters of all access lists, or one; `POST /api/firewall/counters/clear?what=access-list&name=` |
| `clear ipv6 access-list [WORD]` | Reset the counters of the IPv6 access lists; `what=ipv6-access-list` |
| `clear ipv6 dhcp binding *\|X:X::X\|X:X::X/M` | Forgets DHCPv6 leases: all, one address, or one delegated prefix, whose route is removed at once (the router that held it gets NoBinding at its next renewal and asks again); `POST /api/dhcp6/clear` |
| `clear zone-pair [WORD] counter` | Reset the zone-pair class counters; `what=zone-pair` |
| `show firewall acceleration` | Acceleration backends in use, kernel capabilities, per-interface flowtable and XDP state with the reason for each exclusion, access-list entries left to nftables ([firewall-acceleration.md](firewall-acceleration.md#watching-it-work)) |
| `show firewall acceleration interfaces` | Only the per-interface table: flowtable member or excluded, XDP mode, inbound lists, reasons; below it, the connections between members that are not offloaded, and why |
| `show firewall acceleration statistics` | Per XDP interface: drops, passes, fallbacks to nftables by reason, packets and bytes per access-list entry; flowtable totals |
| `show firewall acceleration flows` | Connections offloaded to the flowtable (software or hardware) with their tuples and counters |
| `show firewall acceleration programs` | Loaded XDP programs: id, mode, instructions, maps, load time |
| `show firewall acceleration programs detail` | The same with the disassembly of each program |
| `show firewall acceleration errors` | The last 64 acceleration errors: kernel refusals, verifier logs, attachment failures |
| `show ip nat translations` | Static translations, then each translated IPv4 connection: inside global, inside local, outside local, outside global ([nat.md](nat.md#watching-it-work)); `GET /api/nat/translations` |
| `show ip nat translations tcp`, `show ip nat translations udp`, `show ip nat translations icmp` | One protocol's translations |
| `show ip nat translations inside A.B.C.D`, `show ip nat translations outside A.B.C.D` | The translations of one inside host (inside local address), or to one outside host (outside local or global address) |
| `show ip nat translations vrf WORD`, `show ip nat translations vrf WORD verbose` | The static translations and connections of one VRF's statements (`vrf default`: of the global table's); verbose names the zone and VRF ([nat.md](nat.md#inside-hosts-in-vrfs)) |
| `show ip nat translations verbose`, `show ip nat translations tcp verbose`, `show ip nat translations udp verbose`, `show ip nat translations icmp verbose`, `show ip nat translations inside A.B.C.D verbose`, `show ip nat translations outside A.B.C.D verbose` | The same with time left, TCP state, flags, packets, bytes and the conntrack id |
| `show ip nat statistics` | Active translations, inside and outside interfaces, hairpin, per statement the translations made (inbound, outbound, hairpin) and exempted, pool use (for a pool without `overload`: allocated addresses, misses and each host's binding), connection table size, and a `Warning:` per statement that cannot work because the hosts and the uplink are in different VRFs ([nat.md](nat.md#an-uplink-in-a-vrf-of-its-own)); `GET /api/nat/statistics` |
| `show ip nat port-mapping` | Ports that inside hosts opened with UPnP, NAT-PMP or PCP: outside address and port, host, protocol, time left, description ([port-mapping.md](port-mapping.md)); `GET /api/nat/port-mapping` |
| `show ip nat port-mapping statistics` | Its policy, interfaces (listening, or why not), outside addresses and epochs, counters of requests, refusals and dropped packets |
| `show nat66 translations`, `show nat66 translations verbose` | Translated IPv6 connections (NAT66) |
| `show conntrack`, `show conntrack detail` | The connection table: protocol, both tuples, TCP state, seconds left, flags (`detail`: ids, marks, zones, per-direction counters); `GET /api/conntrack` |
| `show conntrack ipv4`, `show conntrack ipv6`, `show conntrack nat`, `show conntrack protocol WORD`, `show conntrack address WORD`, `show conntrack source WORD`, `show conntrack destination WORD`, `show conntrack port <1-65535>`, `show conntrack zone <0-65535>`, `show conntrack vrf WORD` | Filtered: by family, translated only, protocol name or number, an address or prefix at either end, the originator, the original destination, a port, a zone, the zone of a VRF's NAT statements |
| `show conntrack ipv4 LINE`, `show conntrack ipv6 LINE`, `show conntrack nat LINE`, `show conntrack protocol WORD LINE`, `show conntrack address WORD LINE`, `show conntrack source WORD LINE`, `show conntrack destination WORD LINE`, `show conntrack port <1-65535> LINE`, `show conntrack zone <0-65535> LINE`, `show conntrack vrf WORD LINE` | More filters after the first, in any order, and `detail`: `show conntrack protocol tcp port 443 detail` |
| `show ip nat cgn` | Carrier-grade NAT ([cgnat.md](cgnat.md)): pools with subscribers and port blocks in use, deterministic statements, limits, drops, the log and its collectors; `GET /api/nat/cgn` |
| `show ip nat port-blocks`, `show ip nat port-blocks inside A.B.C.D`, `show ip nat port-blocks global A.B.C.D`, `show ip nat port-blocks global A.B.C.D port <1-65535>` | Which subscriber has which outside address and ports, both ways; add `vrf NAME` after nothing or after `inside A.B.C.D`. Deterministic hosts are listed when an address is given ([cgnat.md](cgnat.md#who-had-this-address-and-port)); `GET /api/nat/port-blocks` |
| `show conntrack helpers` | The connection tracking helpers `ip nat service` configured (service, kernel helper, protocol, port, connections attached) and the connections they expect now ([nat.md](nat.md#connection-tracking-helpers-algs)); `GET /api/conntrack/helpers` |
| `show conntrack exclude` | The `ip/ipv6 conntrack exclude` access lists, with the matches per entry and whether the entry stops tracking ([nat.md](nat.md#excluding-traffic-from-connection-tracking)); `GET /api/conntrack/exclude` |
| `show conntrack statistics` | Entries against `nf_conntrack_max`, by protocol and TCP state, translated count, and each connection tracking setting as the kernel has it, configured value and refusal; `GET /api/conntrack/statistics` |
| `show nat64 translations` | NAT64 bindings: each IPv6 host and the IPv4 address it is translated to, static or dynamic, age and idle time ([nat64.md](nat64.md#watching-it-work)) |
| `show nat64 statistics` | Per VRF: NAT64 device, prefix, overload target, whether the eBPF kernel fast path is attached, and packet and drop counters for both paths |
| `show nat64 map-t`, `show nat64 map-e`, `show nat64 map-t domain <1-128>`, `show nat64 map-e domain <1-128>` | [MAP](ipv4-over-ipv6.md#map-e-and-map-t) domains with their rules, and what each tunnel interface made of them: IPv4 address, port set, IPv6 address, border relay, or why it is down |
| `show wan` | WAN address, gateway, DNS and delegated prefix state when configured |
| `show dns` | DNS forwarder status: domain, listeners, upstream servers with health, views, view-list warnings, ACL, statistics, hosts files ([dns.md](dns.md#status-and-troubleshooting)) |
| `show dns cache` | Cached answers: name, type, view, remaining TTL, rcode, records |
| `show dns cache WORD` | The cached answers for one name |
| `show hosts` | Local names: `ip host` records, hosts files, DHCP clients, automatic PTRs, with their VRF or view |
| `show ip ddns update` | Dynamic DNS per interface: current addresses, what each method published, last result, next attempt |
| `clear dns cache [NAME]` | Empty the DNS cache, or drop one name (also forgets the DNSSEC zone cache) |
| `show ip dns dnssec` | DNSSEC validation: on or off, trust anchors, negative trust anchors, views not validated, zone cache size, answers by state (secure, insecure, indeterminate, bogus) and lookups ([dns.md](dns.md#dnssec)) |
| `show ip dns dnssec trust-anchors` | Each trust anchor (zone, DS or DNSKEY, key tag, algorithm, digest, built-in or configured) and the negative trust anchors |
| `show ip dns dnssec statistics` | The validator's counters: `secure`, `insecure`, `indeterminate`, `bogus`, `bogus from cache`, `lookups` (DS and DNSKEY), `lookup failures`, `retries` (another upstream asked after a bogus answer) |
| `show ip dns blocklist` | DNS blocklists: state (as `show address-list`), format, names in use, queries blocked, last success, next fetch, the filters that use it, and running pauses ([dns.md](dns.md#blocklists)) |
| `show ip dns blocklist WORD` | One list in detail: skipped lines, warnings, the last error, exceptions |
| `show ip dns blocklist lookup WORD` | Which lists hold a name, by which entry, and what each filter does with it |
| `show ip dns blocklist top` | The 20 names blocked most often |
| `show ip dns blocklist top <1-4096>` | The same for another number of names |
| `show ip dns filter` | DNS filters: clients, lists, answer, pause, and the queries seen, blocked, and let through by an allow list |
| `show ip dns filter WORD` | One filter |
| `clear dns blocklist` | Zero the counters of the blocklists and filters, and the top names |
| `test ip dns dnssec NAME [TYPE]` | Validate a name from scratch (no caches) through the upstreams of the default view and print the state, the reason, the extended DNS error, the answer and every step of the chain of trust. `TYPE` is a mnemonic (`AAAA`, `MX`) or `TYPEnnn`; default `A`. Exec mode, local socket only |
| `show dhcp binding` | DHCP address bindings (as `show ip dhcp binding`) |
| `show dhcp binding A.B.C.D`, `show dhcp pool`, `show dhcp pool WORD`, `show dhcp conflict`, `show dhcp server statistics`, `show dhcp relay` | The same as the `show ip dhcp` forms |

For [PPPoE](configuration.md#pppoe), `show pppoe` identifies the source
port. Use `show running-config` to find its dial interface. On Linux,
`ip route show vrf blue` and `ip -6 route show vrf blue` include PPP defaults
installed outside the router RIB. Check a DHCPv4 gateway with
`show ip route vrf blue`.

NAT and connection tracking clear commands ([nat.md](nat.md#clearing)):

| Command | Does |
|---|---|
| `clear ip nat translation *` | Delete every translated IPv4 connection (NAT64's are left alone) |
| `clear ip nat translation inside GLOBAL LOCAL [outside LOCAL GLOBAL]` | Delete one inside host's translations to one global address |
| `clear ip nat translation outside LOCAL GLOBAL` | Delete the translations to one outside host, and its dynamic outside translation |
| `clear ip nat translation vrf WORD` | Delete every translated connection of one VRF's statements |
| `clear ip nat statistics` | Reset the per-statement counters of `show ip nat statistics` |
| `clear ip nbar protocol-discovery`, `clear ip nbar protocol-discovery interface WORD` | Start the traffic counts per application again |
| `clear utd engine standard logging events`, `clear utd engine standard statistics` | Forget the alerts of [intrusion detection](intrusion-detection.md); count from zero |
| `clear ip nat port-mapping *`, `clear ip nat port-mapping host ADDRESS`, `clear ip nat port-mapping tcp <1-65535>`, `clear ip nat port-mapping udp <1-65535>`, `clear ip nat port-mapping vrf WORD` | Close ports that inside hosts opened, with their connections |
| `clear nat66 translation *` | Delete every translated IPv6 connection |
| `clear object-group WORD [ADDRESS]` | Remove every learned address, or one, from a dynamic object group; `POST /api/object-groups/clear?name=WORD[&address=A]` |
| `address-list refresh [WORD [force]]` | Fetch one address list, or all, now. `force` fetches it whole and accepts it however small it is; `POST /api/address-lists/refresh?name=WORD[&force=true]` |
| `dns blocklist refresh [WORD [force]]` | Fetch one DNS blocklist, or all, now. `force` accepts it however small it is |
| `dns blocklist pause <1-1440> [filter WORD]` | Let every name through for some minutes, in every filter or in one |
| `dns blocklist resume [filter WORD]` | End a pause |
| `clear conntrack FILTERS` | Delete the connections the `show conntrack` filters select, translated or not |
| `clear conntrack all` | Empty the connection table |
| `redundancy config-sync push [section NAME] [dry-run\|force]` | Copy this router's shared configuration to the HA peer now; `POST /api/redundancy/config-sync/push` |
| `redundancy config-sync pull [section NAME] [dry-run\|force]` | Copy the peer's to this router; `POST /api/redundancy/config-sync/pull` |
| `clear redundancy config-sync` | Forget what was synchronised and compare the routers from scratch; `POST /api/redundancy/config-sync/clear` |
| `clear conntrack sync` | Drop the conntrack synchronisation cache and request the peer's whole table ([ha.md](ha.md)); `POST /api/conntrack/sync/clear` |
| `clear conntrack sync statistics` | Reset the synchronisation counters (`?what=statistics`) |

## Other

| Command | Shows |
|---|---|
| `show bridge` | Bridge Forwarding/Filtering Database |
| `show route-map` | route-map information; entries used by policy routing add `Policy routing matches: N packets, M bytes` |
| `show route-map WORD` | route-map name |

## Monitoring

SNMP agent, flow export and metrics: [monitoring.md](monitoring.md).

| Command | Shows |
|---|---|
| `show sysctl` | Configured kernel parameters: configured value, the kernel's current value, the original value removal restores, errors ([system.md](system.md#kernel-parameters-sysctl)); `GET /api/system/sysctl` |
| `show tftp-server` | TFTP server: listening address, the VRFs it answers in, files with alias and access list, requests, transfers served, denied, not found, failed, bytes sent |
| `show snmp` | Agent state, the VRFs it answers in, packet and USM counters, notification receivers (traps or informs), traps sent and failed, informs sent, acknowledged, failed, retried, dropped and pending, last error |
| `show snmp view` | SNMP views: subtree as configured, included or excluded, in numbers; views that are used but not configured |
| `show snmp group` | SNMPv3 groups: level, context (`*`: a prefix), read, write and notify view, access lists |
| `show snmp community` | Communities: `ro` or `rw`, view, context, access lists. Below privilege 15 the strings are hidden |
| `show snmp user` | SNMPv3 users: group, authentication and privacy protocol |
| `show snmp context` | SNMP contexts and the VRF each one shows |
| `show snmp engineID` | Engine ID, boots and engine time (configure SNMPv3 trap receivers with it) |
| `show flow monitor` | Every flow monitor: record, template ID, exporters, interfaces, records exported; connections followed and whether conntrack accounting is on |
| `show flow monitor cache` | The same with up to 200 followed connections (tuples, interfaces, bytes, packets, age) |
| `show flow monitor WORD` | One monitor |
| `show flow monitor WORD cache` | One monitor and the followed connections |
| `show flow exporter` | Destination, VRF, port, protocol, packets and records sent, send errors, last error |
| `show flow exporter statistics` | The same |
| `show sflow` | sFlow agent: collector and VRF, agent address, sampling rate, poll interval, datagrams, flow and counter samples, send errors, and per data source its ifIndex and samples ([monitoring.md](monitoring.md#sflow)) |
| `show ip nbar protocol-discovery` | Traffic of each application on the interfaces with `ip nbar protocol-discovery`, the most traffic first ([nbar.md](nbar.md)) |
| `show ip nbar protocol-discovery interface WORD`, `show ip nbar protocol-discovery interface WORD top-n <1-255>` | One interface |
| `show ip nbar protocol-discovery top-n <1-255>` | Only the applications with the most traffic |
| `show ip nbar protocol-id`, `show ip nbar protocol-id WORD` | Applications that `match protocol` knows, with their numbers |
| `show ip nbar statistics` | Application recognition: whether it runs and for whom, lines that cannot match, connections recognised and unknown, limits hit |
| `show utd engine standard status` | [Intrusion detection](intrusion-detection.md): whether traffic is inspected, and why not; engine, memory, signatures in use |
| `show utd engine standard config` | The same as configured, with the defaults |
| `show utd engine standard statistics` | Traffic inspected and missed, alerts, drops, counters of the engine |
| `show utd engine standard logging events`, `show utd engine standard logging events <1-1000>` | The last alerts, newest first |
| `show utd engine standard signatures`, `show utd engine standard signatures id <1-4294967295>`, `show utd engine standard signatures class WORD`, `show utd engine standard signatures contains WORD` | Signatures in use and their actions, at most 1000 |
| `show utd engine standard signature update status` | Each signature set: source, last success, errors, signatures chosen |
| `show restconf` | Whether RESTCONF answers and where, number of YANG modules, open event streams ([restconf.md](restconf.md)) |
| `show netconf-yang status` | Whether NETCONF answers, its port and datastores ([netconf.md](netconf.md)) |
| `show netconf-yang sessions` | NETCONF sessions: user, address, counters |
| `show netconf-yang statistics` | Counters over all NETCONF sessions |
| `show netconf-yang datastores` | NETCONF's locks, and whether the candidate has changes |
| `clear netconf-yang session N` | Ends a NETCONF session: its locks are free, its unconfirmed commit is undone |
| `show gnxi state` | Whether gNMI answers, where, and what is missing ([gnmi.md](gnmi.md)) |
| `show gnxi state detail` | gNMI counters per method, and the open subscriptions with user, address and paths |
| `show telemetry ietf subscription` | Telemetry subscriptions: state, update policy, receivers, filter ([restconf.md](restconf.md#model-driven-telemetry)) |
| `show telemetry ietf subscription all` | The same |
| `show telemetry ietf subscription all detail` | Every subscription with the reason if it is invalid, counters, last error and receivers |
| `show telemetry ietf subscription all receiver` | Every subscription's receivers: state and since when, messages and bytes sent, messages dropped, last error |
| `show telemetry ietf subscription <1-2147483647>` | One subscription |
| `show telemetry ietf subscription <1-2147483647> detail` | One subscription in detail |
| `show telemetry ietf subscription <1-2147483647> receiver` | One subscription's receivers |
| `show flow interface` | Interfaces with a flow monitor and its direction |
| `show call-home` | Alerts by webhook and e-mail ([monitoring.md](monitoring.md#alerts)): hold time, group delay, rate limit, sender, mail servers; per profile its alert groups, what is missing, and per destination messages and alerts sent, queued, failed, given up, dropped, the last error and next attempt |
| `show call-home alerts` | Active alerts: since when, `reported`, `recovering` or `pending`, severity, group, object, count, text |
| `show call-home history` | The last 200 alerts, and the last 200 messages with attempts and result, newest first |
| `show history` | Recorded history ([monitoring.md](monitoring.md#history)): series and memory, resolutions, first and last value, last save and its size, series per metric |
| `show history cpu`, `show history cpu last RANGE`, `show history memory`, `show history memory last RANGE`, `show history conntrack`, `show history conntrack last RANGE` | Text graph of the CPU use, memory use or tracked connections. RANGE is a number with `m`, `h`, `d` or `w`; without `last`, an hour |
| `show history temperature`, `show history temperature last RANGE`, `show history temperature WORD`, `show history temperature WORD last RANGE` | Temperatures, or one sensor |
| `show history interface WORD`, `show history interface WORD last RANGE`, `show history interface WORD traffic`, `show history interface WORD traffic last RANGE` | Input and output rate of an interface |
| `show history interface WORD packets`, `show history interface WORD packets last RANGE`, `show history interface WORD errors`, `show history interface WORD errors last RANGE` | Packets per second; errors and drops |
| `show history bgp`, `show history bgp last RANGE`, `show history bgp WORD`, `show history bgp WORD last RANGE` | BGP sessions (up or down over time) and prefixes received, or one neighbor; before `last`, `vrf NAME` chooses a VRF |
| `show history adjacencies`, `show history adjacencies last RANGE`, `show history adjacencies WORD`, `show history adjacencies WORD last RANGE` | OSPF, OSPFv3 and IS-IS adjacencies up; `ospf`, `ospfv3` or `isis`; `vrf NAME` |
| `show history routes`, `show history routes last RANGE` | Size of the routing tables; `vrf NAME` |
| `show history ip-sla`, `show history ip-sla last RANGE`, `show history ip-sla <1-2147483647>`, `show history ip-sla <1-2147483647> last RANGE` | Round trip time and failed probes of IP SLA operations |
| `show history uplink`, `show history uplink last RANGE`, `show history uplink WORD`, `show history uplink WORD last RANGE` | Health of WAN uplinks |
| `show history dhcp`, `show history dhcp last RANGE`, `show history dhcp WORD`, `show history dhcp WORD last RANGE` | Active leases per DHCP pool; `vrf NAME` |
| `show history events`, `show history events last RANGE` | Changes of state: links, BGP sessions, probes, uplinks, starts (default: the last day) |
| `show history series` | Every recorded series with its VRF, unit, last value's time and description |

| Command | Does |
|---|---|
| `clear history` | Forgets the recorded history, also on disk |
| `call-home test [profile NAME] [message TEXT]` | Sends a test message to all active profiles, or one (also an inactive one), at once, and prints each destination's answer |
| `clear call-home alerts` | Stops waiting for lost neighbors and interfaces that will not come back |
| `clear call-home queue` | Drops the alerts that wait for delivery |

## Diagnostics

See [diagnostics.md](diagnostics.md). The exec commands `ping`, `traceroute`, `mtr`,
`test tcp`, `monitor capture`, `debug` and `undebug` are described there.

| Command | Shows |
|---|---|
| `show ip cef A.B.C.D`, `show ip cef A.B.C.D detail` | The kernel's forwarding decision for a destination (matched prefix, table, next hop or drop type); `detail` adds the kernel route's protocol and the RIB's longest match. `vrf NAME` after `cef` looks in a VRF |
| `show ip cef A.B.C.D input-interface WORD`, `show ip cef A.B.C.D input-interface WORD detail` | The same, as if the packet had arrived on an interface (needs `exact-route` for the source) |
| `show ip cef exact-route A.B.C.D A.B.C.D`, `show ip cef exact-route A.B.C.D A.B.C.D detail` | The decision for one source and destination |
| `show ip cef exact-route A.B.C.D A.B.C.D input-interface WORD`, `show ip cef exact-route A.B.C.D A.B.C.D input-interface WORD detail` | The same, arriving on an interface |
| `show ipv6 cef X:X::X`, `show ipv6 cef X:X::X detail`, `show ipv6 cef X:X::X input-interface WORD`, `show ipv6 cef X:X::X input-interface WORD detail` | IPv6 forwarding decision |
| `show ipv6 cef exact-route X:X::X X:X::X`, `show ipv6 cef exact-route X:X::X X:X::X detail`, `show ipv6 cef exact-route X:X::X X:X::X input-interface WORD`, `show ipv6 cef exact-route X:X::X X:X::X input-interface WORD detail` | IPv6 decision for one source and destination |
| `show control-plane host open-ports` | The router's TCP and UDP sockets with state, VRF or device, and process; `vrf NAME` limits to one VRF |
| `show mac address-table address H.H.H` | The VLAN and port where a MAC address was learned |
| `show monitor capture`, `show monitor capture WORD` | Capture points: interfaces, filter, limits, state, packets captured and seen, why it stopped |
| `monitor ip nbar`, `monitor ip nbar host A.B.C.D \| X:X::X`, `monitor ip nbar seconds <1-3600>`, `monitor ip nbar host A.B.C.D \| X:X::X seconds <1-3600>` | Connections as their application is recognised, with the name of the server, until Ctrl-C. Personal data: nothing of it is stored ([nbar.md](nbar.md#privacy)) |
| `utd signature update`, `utd signature update WORD`, `utd signature update WORD force` | Read the signature sets now. `force` takes a set however small it is, and stops the engine for the check where the memory is short |
| `show monitor capture WORD buffer`, `show monitor capture WORD buffer brief` | One line per captured packet: time, interface, direction, addresses, ports, protocol, length |
| `show monitor capture WORD buffer dump` | The same with the bytes in hexadecimal |
| `show debugging` | The debug topics that are on |
| `show tech-support archive`, `show tech-support archive WORD` | Write the support archive (tar.gz) to the default directory or a new file |

## Clear commands of the interfaces area

| Command | Does |
|---|---|
| `clear counters [IF]` | Sets the counters `show interfaces` prints to zero, for one or all interfaces. The kernel cannot reset its counters, so the router keeps an offset; the kernel's own counters (`ip -s link`) do not change. |
| `clear arp-cache [interface IF] [vrf NAME]` | Flushes the dynamic ARP entries; `arp` entries stay |
| `clear ipv6 neighbors [interface IF] [vrf NAME]` | Flushes the dynamic IPv6 neighbor entries; `ipv6 neighbor` entries stay |
| `clear mac address-table dynamic [vlan N \| interface IF]` | Flushes the learned MAC entries of the switch (`sw0`) and the bridge groups, of one VLAN or one port; `mac address-table static` entries stay. Runs `bridge fdb flush ... dynamic` (Linux 5.19 or later). |

## Commit mode

With `service commit-mode`, `configure terminal` builds a candidate
([reconfiguration.md](reconfiguration.md#commit-mode)). These commands are then available in
configuration mode:

| Command | Does |
|---|---|
| `commit` | Apply the candidate. While this session's confirmed commit is on trial, also confirms it. |
| `commit comment TEXT` | Apply it and describe it in the history |
| `commit confirmed [SECONDS \| minutes N] [comment TEXT]` | Apply it on trial: it is rolled back after SECONDS (30-65535, default 600) or N minutes unless `commit` or `configure confirm` follows |
| `commit check` | Validate it and list what would change |
| `show configuration` | Lines the commit would remove (`-`) and add (`+`), under their blocks |
| `discard` | Drop the changes and stay |
| `abort` | Drop the changes and leave |

## Configuration management

The archive, rollback, confirmed changes, locks, copying and erasing; see
[config-management.md](config-management.md).

| Command | Shows |
|---|---|
| `show archive` | The revision list: maximum, directory, each revision with time, user, source, whether it was saved, comment; the remote backup (destination, triggers, uploads, failures, last attempt and error); a change on trial; a startup configuration that did not load |
| `show archive config differences` | Contextual differences from the startup to the running configuration |
| `show archive config differences WORD` | From that configuration (`running-config`, `startup-config`, a revision number or a file path) to the running configuration |
| `show archive config differences WORD WORD` | Between any two of them |
| `show archive revision <1-2147483647>` | One archived configuration, secrets hidden |
| `show configuration commit list` | The revisions, newest first |
| `show configuration commit list detail` | With session, size and hash |
| `show configuration commit changes <1-2147483647>` | What that revision changed from the one before |
| `show configuration rollback changes last <1-1000>` | What `rollback configuration last N` would change |
| `show configuration rollback changes to <1-2147483647>` | What `rollback configuration to ID` would change |
| `show configuration lock` | Who holds the configuration lock, and a change on trial |
| `show configuration sessions` | The `configure terminal` sessions; `*` marks the one holding the lock |

| Command | Does |
|---|---|
| `write memory`, `copy running-config startup-config` | Save the running configuration (refused while a change is on trial) |
| `copy running-config FILE`, `copy startup-config FILE` | Write it to a file on the router (absolute path), with its secrets |
| `copy FILE running-config`, `copy startup-config running-config` | Merge: enter the file's lines as one paste |
| `copy FILE startup-config` | Validate the file and make it the startup configuration, without running it |
| `configure replace SOURCE [list] [force] [time MINUTES]` | Replace the running configuration with `startup-config`, a file or a revision number, through the reconciler; `time` keeps it on trial |
| `configure terminal lock` | Configure with the exclusive lock |
| `configure terminal revert timer MINUTES` | Configure on trial: the session's changes are rolled back unless confirmed |
| `configure confirm` | Keep a change on trial |
| `configure revert now`, `configure revert timer MINUTES` | Roll a change on trial back now, or restart its timer |
| `rollback configuration last N`, `rollback configuration to ID` | Go back N revisions, or to a revision |
| `clear configuration lock` | Take the lock from the session that holds it |
| `archive config` | Copy the running configuration to the remote archive `path` now (redacted unless `include-secrets`); prints the file name |
| `erase startup-config`, `write erase` | Make the startup configuration the factory default (asks; the old one stays in the archive) |
| `api get PATH`, `api post PATH` | One request to the HTTP API, for tools over SSH; the body comes from standard input, the answer is JSON. Reaches what a web login reaches ([automation.md](automation.md)) |
| `more system:running-config` | The running configuration with its secrets |

## HTTP API

All endpoints are on the Unix socket `/run/bgprouter/api.sock` (`bgprouter api PATH`, see [operations](operations.md#http-api)). `GET` returns JSON. Use `?vrf=NAME` for routing and BGP queries. DHCP, WAN and PPPoE status span the router. A `POST`
needs the header `X-Requested-With: bgprouter`.

Conventions, which every endpoint follows and new ones must too:

- **Names:** JSON keys are `snake_case`. `/api/system` also carries its older capitalised
  keys (`Hostname`, `RouterID`, `Version`, ...) next to the `snake_case` ones for existing
  clients; the WireGuard mesh endpoints (`/api/wgmesh/...`) still use capitalised keys.
- **Methods:** `GET` only reads. Everything that changes the router (clear, save,
  rollback, apply) is `POST` with `X-Requested-With: bgprouter`, and answers a `GET`
  with `405` (tested by `TestAPIActionsRefuseGET`), so a read-only login (privilege below
  15) can send any `GET` and nothing else.
- **Errors:** a status of 400 or above with a one-line plain-text message, which the CLI
  prints as it is: `404 ... not configured` when the feature is not configured, `400`
  for a bad argument, `403` for a missing privilege or header, `500` when the kernel
  refuses or the platform lacks the feature (`only supported on Linux`). The
  configuration endpoints (`/api/config...`) answer JSON instead:
  `{"ok": false, "error": "..."}`.
- **VRFs:** `?vrf=NAME` selects a VRF where the data is per VRF (`/api/routes`, `/api/rib`,
  `/api/bgp/...`, `/api/neighbors`, `/api/static`, `/api/vrrp`, `/api/diag/...`,
  `/api/firewall/explain`); `vrf=default` or none is the global table. The routing and
  BGP endpoints answer `404` for an unknown VRF; `/api/vrrp` filters, so it answers an
  empty list. Endpoints whose data spans the router (DHCP, WAN, PPPoE, NAT, the
  firewall) list the VRF in each entry instead.
- **Local only:** endpoints marked "local socket" answer only on the Unix socket, never
  on the web listener (diagnostics, captures, tech-support, secrets).

| Endpoint | Returns |
|---|---|
| `/api/diag/ping`, `/api/diag/traceroute`, `/api/diag/mtr` | `POST` JSON options (`dest`, `vrf`, `family`, `source`, ...): a stream of JSON lines (`start`, one per probe or round, `done`); local socket only |
| `/api/diag/tcp` | `POST {"dest","port",...}`: `test tcp` result; local socket only |
| `/api/diag/route` | `?dest=A[&src=S][&iif=IF][&vrf=V]`: the kernel's forwarding decision (`show ip cef`) |
| `/api/diag/sockets` | `[?vrf=V]`: the router's TCP and UDP sockets |
| `/api/diag/debug` | Debug topics and which are on; `POST ?topic=WORDS&on=true\|false` (local socket) |
| `/api/diag/capture` | Capture points; `POST` a request (`name`, `action`: interface, match, limit, start, stop, clear, delete, export) on the local socket |
| `/api/diag/capture/buffer`, `/api/diag/capture/pcap` | `?name=N[&hex=1]`: the captured packets decoded, or as a pcap file; local socket, privilege 15 |
| `/api/diag/tech-support` | `POST {"file": PATH}` or `{}`: write the support archive, returns its path and size; local socket |
| `/api/processes` | Components with `state`, `restarts` and `last_error`, `recovered_panics`, `goroutines`, and on Linux `open_fds` and `rss_bytes` (the daemon's descriptors and resident set size) |
| `/api/system` | `hostname`, `router_id`, `version`, `go_version`, `uptime`, `asn` and the `protocols` that are running, `interface_naming`; `reloading`, and `config_error` when the last applied change failed to start; `degraded` lists components that are not working |
| `/api/interfaces` | Interfaces, addresses, counters, and whether each is physical; `vrf` (from `vrf forwarding`) and `ipv6` (the kernel's `disabled`, `dad_transmits`, `reachable_ms`, `retrans_ms`, `forwarding`, `accept_ra`, `mtu6` and the joined multicast `groups`; absent off Linux) |
| `/api/interfaces/clear-counters` | `POST [?interface=IF]`: `clear counters` |
| `/api/neighbors` | `?family=ipv4\|ipv6[&interface=IF][&vrf=NAME]`: the ARP or ND table of one routing table |
| `/api/l2/snooping` | Snooping state per bridge and the learned groups (`show ip igmp snooping`) |
| `/api/l2/clear-mac` | POST, `?vlan=N` or `?interface=IF`: flush learned MAC entries (`clear mac address-table dynamic`) |
| `/api/neighbors/clear` | `POST ?family=ipv4\|ipv6[&interface=IF][&vrf=NAME]`: flush the dynamic entries |
| `/api/l2` | VLANs, bridge ports, MAC table, port-channels, spanning tree |
| `/api/spanning-tree` | Spanning trees in every mode: `mode`, `region` (MST) and per instance root, bridge, timers and ports with role, state, cost, inconsistency and BPDU counts |
| `/api/spanning-tree/detect-protocols` | `POST [?interface=IF]`: `clear spanning-tree detected-protocols` (local socket only) |
| `/api/lldp` | LLDP neighbors |
| `/api/cdp`, `POST /api/cdp/clear?what=table\|counters` | `show cdp ...`: `interval`, `holdtime`, counters, `ports`, `neighbors`; clear (local socket) |
| `/api/udld`, `POST /api/udld/reset` | `show udld`: per port `mode`, `state`, `phase`, `neighbors` with their `echo` lists; `udld reset` (local socket) |
| `/api/cfm`, `POST /api/cfm/clear?what=errors\|remote\|statistics\|traceroute-cache[&domain=]` | `show ethernet cfm ...`: `domains`, `points`, `remote`, `errors`, `traceroute_cache`; clear (local socket) |
| `/api/link-oam`, `POST /api/link-oam/clear[?interface=]` | `show ethernet oam ...`: per port `state`, `local`, `remote`, `counters`, `monitors`, `events`; clear (local socket) |
| `POST /api/link-oam/loopback` | `ethernet oam remote-loopback` (local socket). Body: `interface`, `action` (`start`, `stop`, `test`), for a test `count` and `size`; answers `sent`, `received`, `bad` |
| `/api/ethernet-ring` | `show ethernet ring g8032 ...`: `rings[]` with `note` (why it does not run), `blocked_vlans`, and per instance `state`, `role`, timers, counters and `ports` |
| `POST /api/ethernet-ring/command` | `ethernet ring g8032 ...` and `clear ethernet ring g8032 statistics` (local socket). Body: `ring`, `instance`, `action` (`force-switch`, `manual-switch`, `clear`, `clear-statistics`), `port` (`port0`, `port1`) |
| `POST /api/cfm/ping`, `POST /api/cfm/traceroute` | `ping ethernet` (a line of JSON per answer) and `traceroute ethernet` (local socket). Body: `domain`, `service`, `vlan` or `port`, `mpid` or `mac`, `source_mpid`, `repeat`, `size`, `timeout`, `interval`, `ttl` |
| `/api/monitor` | `show monitor`: the sessions with `up`, `reason` and `copies` per destination |
| `/api/storm-control` | `show storm-control`: per port and traffic `level`, `state`, `current`, `dropped`, `storms` |
| `/api/vpc` | `show vpc`: `state`, `reason`, `role`, `peer_link`, `peer_keepalive`, `session`, `vpcs`, `orphan_ports`, `spanning_tree`, `peer_switch`, `peer_gateway`, `track`, `consistency` (per setting `type`, `vpc`, `local`, `peer`, `consistent`), `events`; 404 without a domain |
| `/api/errdisable`, `POST /api/errdisable/clear?interface=` | Err-disabled `ports` with `cause` and `recovers_in`; bring one up (local socket) |
| `/api/private-vlan` | `show vlan private-vlan`: `vlans`, `ports`, `svis` |
| `/api/port-security` | `show port-security`: per port `interface`, `enabled`, `maximum`, `violation`, `status`, `static`, `addresses`, `violations`, `last_source`, `violators`, `err_disabled`, `error`; POST `/api/port-security/clear?interface=IF` (local socket only) is `clear port-security` |
| `/api/dot1x` | Port access control: `system_auth_control`, `warnings`, `error`, `ports` (state, VLAN in effect, violations, `config`, `sessions` with user, method, grant, timers and counters), `dynamic_author`; POST `/api/dot1x/clear[?interface=IF\|mac=H.H.H]` and POST `/api/dot1x/reauthenticate?interface=IF` (local socket only) are the exec commands |
| `/api/dot1x/supplicant` | `show dot1x supplicant`: per port `state`, `open`, `method`, `tls`, `server_certificate`, `error`, `logins`, `failures`; no password. POST `/api/dot1x/supplicant/restart[?interface=]` logs in again (local socket) |
| `/api/macsec` | MACsec: `ports` (`secured`, `access_control`, `cipher`, `key_id`, `problem`, `counters`, `mka_counters`, `sessions` with their peers), `error`; no keys. POST `/api/macsec/clear[?interface=IF]` (local socket only) is `clear mka sessions` |
| `/api/lan-guard` | DHCP snooping, ARP inspection, source guard and IPv6 guards: `ports` (guards, `active`, `monitor`, `counters` by reason), `bindings`, `violations`, `config`, `error`; POST `/api/lan-guard/clear?what=bindings\|counters[&family=4\|6][&address=A][&interface=IF]` (local socket only) is the clear commands |
| `/api/routes` | Routing table (all protocols) |
| `/api/rib` | The RIB with candidates per protocol. `unresolved` marks a candidate that cannot be selected because its next hop is unreachable. |
| `/api/wireguard` | WireGuard interfaces and the kernel's state of their peers |
| `/api/qos` | QoS class-maps, policy-maps and, per attached policy, the class counters and queue statistics and the control plane's policy (`show policy-map`, `show class-map`, `show policy-map interface`, `show policy-map control-plane`). `?rate=1` waits a second for the current rates when they are older than ten seconds |
| `/api/tunnels` | Tunnel interfaces as configured and their device state, and the TCP MSS clamping counters (`show tunnel`) |
| `/api/nat64/map` | MAP domains, and the state of the `map-e` and `nat64 map-t` interfaces (`show nat64 map-e`, `show nat64 map-t`); `inactive`: rules that lack a line, with `mode`, `domain`, `rule` (0: the basic rule) and `reason` |
| `/api/nhrp` | NHRP per tunnel: role, mappings and shortcuts, the hubs' registration state, packet counters per type, authentication failures (`show ip nhrp`, `show dmvpn`) |
| `/api/l2tp/clear` | POST, `?remote=A.B.C.D` optional: `clear l2tp` |
| `/api/nhrp/clear` | POST, `?interface=NAME` optional: `clear ip nhrp` |
| `/api/crypto/ipsec` | IPsec tunnels with their IKE and ESP SAs, counters and last errors, as the `show crypto` commands; no keys |
| `/api/crypto/ipsec/clear` | POST, `?interface=NAME` optional, `?what=sa` for the ESP SAs only, `?user=NAME` for one VPN client, `?map=NAME` and `?peer=ADDRESS` for crypto maps: `clear crypto` |
| `/api/crypto/gkm` | GETVPN groups: `show crypto gkm`; no keys |
| `/api/crypto/gkm/clear` | POST, `?group=NAME` optional, `?what=members` (default) or `?what=rekey`: `clear crypto gkm`, `crypto gkm ks rekey` |
| `/api/crypto/map` | Crypto maps with their entries, peers and the state of each pair of networks: `show crypto map` |
| `/api/wireguard/keys` | Stored keys without their secrets. `POST ?name=N&kind=wireguard\|preshared` generates (empty body) or imports (base64 body) and `DELETE ?name=N` removes; both only from the router itself |
| `/api/firewall/acceleration` | Firewall acceleration state, as `show firewall acceleration`; `?disasm=1` adds the XDP disassembly |
| `/api/firewall/acceleration/flows` | Connections in the flowtable, read from conntrack |
| `/api/vrfs` | VRFs and their routes; `fabric_external` is the L3VNI for other fabrics |
| `/api/bgp/neighbors` | BGP neighbors and session state. `peer_group` is the neighbor's group. `malformed_updates` and `discarded_attributes` count what RFC 7606 error handling did since the daemon started (left out while 0); `show bgp neighbors` prints them as `Malformed updates`. `oversize_routes` counts routes not advertised to the neighbor because their attributes do not fit in a message. |
| `/api/keychains` | Key chains with their keys' state (`send_valid`, `accept_valid`, `send_active`); no key strings. |
| `/api/bgp/rpki` | `show ip bgp rpki servers`: `servers` (`address`, `preference`, `state`, `in_use`, `session_id`, `serial`, `records`, `last_sync`, `expires`, `error`, `rtr_version`, `aspa_records`), `vrps`, `aspa_records` (in use) and `aspa_enabled` |
| `/api/bgp/aspa` | ASPA path validation: `enabled`, `reject_invalid`, `count` (records), `paths` (received paths by result), `no_role`. `?records=all` or `?customer=ASN` adds `records`, `?prefix=P` or `?path=ASNS&role=ROLE` adds `routes` with the explanation (`state`, `reason`, `hops`, ramps). 400 for a malformed query |
| `/api/bgp/link-state` | Link state (RFC 9552): `sources` (what `distribute link-state` adds) and `routes`: the fields of `/api/bgp/rib` plus `nlri_type`, `protocol`, `instance_id` (a string), `local` and `remote` node, `descriptors` and `attributes` (`type`, `name`, `value`). `?type=node\|link\|prefix\|ipv4-prefix\|ipv6-prefix\|srv6-sid`, `?protocol=ospf\|ospfv3\|isis-level-1\|isis-level-2` and `?neighbor=ADDRESS` narrow it down |
| `/api/bgp/leaks` | `show ip bgp leaks`: the leaked routes, in the form of `routes` above |
| `/api/bgp/rib/filtered?filter_list=N\|prefix_list=N\|route_map=N` | The Loc-RIB reduced to the paths one policy object permits (a route-map's sets applied); 400 when the object is not defined. |
| `/api/bgp/rib` | BGP RIB (Loc-RIB). `inaccessible` marks a path left out of best path selection because its next hop is unreachable; `igp_metric` is the metric of the route to the next hop. `prefix_sid`: `label_index`, `originator_srgb`, and on the best path `label` from the global block or the `problem` why there is none. |
| `/api/bgp/received` | Routes received from a neighbor (Adj-RIB-In) |
| `/api/bgp/advertised` | Routes advertised to a neighbor (Adj-RIB-Out), all address families, with the attributes sent: `?neighbor=ADDRESS`, and `&vrf=NAME` for a neighbor in a VRF. VPN routes have `rd`, `prefix`, `next_hop`, `labels` and `ext_communities` (route targets as `RT:`) |
| `/api/bgp/dampened` | Dampened and flapping paths (404 when dampening is off) |
| `/api/bgp/clear` | `POST` `?neighbor=ADDR` (hard reset) with optional `&mode=soft|in|out`: refresh or re-send routes without dropping the session; `mode=prefix-filter` sends the inbound prefix-list as outbound route filter again; `mode=slow` ends the neighbor's slow peer state |
| `/api/bgp/prefix-filter` | `?neighbor=ADDR`, `&vrf=NAME`: the outbound route filters received from a neighbor, per `family`, with `entries` (`seq`, `deny`, `prefix`, `ge`, `le`) |
| `/api/ospf` | OSPFv2 neighbors, interfaces, database, routes; `?vrf=NAME` for a VRF's instance (404 `ospf not configured in vrf NAME` without one) |
| `/api/ospf/database` | LSAs with their contents: `?type=router` (the keywords of `show ip ospf database`), `&id=`, `&adv=`, `&self=1`, `&vrf=` |
| `/api/ospf/border-routers` | Routes to border routers, `?vrf=` |
| `/api/fast-reroute` | Repair paths of an IGP: `?protocol=ospf\|ospf6\|isis`, `?vrf=`, for `ospf6` also `process` and `af` |
| `/api/ospf/clear` | `POST ?what=process` or `?what=neighbor[&neighbor=A.B.C.D]`, `&vrf=`: `clear ip ospf` |
| `/api/ospf6` | OSPFv3 state, IPv6 family; `?vrf=NAME` as for `/api/ospf` |
| `/api/ospfv3` | A list of OSPFv3 instances, each as `/api/ospf6` with `vrf`, `process` and `address_family`: `?process=N`, `?af=ipv4\|ipv6`, `?vrf=NAME` (`*` for all; default the default table). 404 when none matches |
| `/api/ospfv3/clear` | `POST` with `?what=process\|force-spf\|redistribution` and the same filters: `clear ospfv3` |
| `/api/srv6` | Segment routing over IPv6: locators with their `algorithm`, SIDs with counters, domain, border, `policies` and `policy_mtu`, problems |
| `/api/ospf6/srv6` | SRv6 locators and SIDs in the OSPFv3 database, per area and router |
| `/api/isis/srv6` | SRv6 locators and SIDs in the IS-IS database, per router |
| `/api/isis` | IS-IS adjacencies, database, topology; `?vrf=NAME` as for `/api/ospf` |
| `/api/isis/clear` | `POST ?what=process` or `?what=neighbor[&neighbor=ID\|NAME]`, `&vrf=`: `clear isis` |
| `/api/bfd` | BFD sessions and counters |
| `/api/ip-sla` | `ip sla` operations: type, target, VRF, state (`pending`, `active`, `finished`), latest RTT, return code and error, successes, failures, `life_left` (-1 forever), and of the last operation `latest` (jitter, loss, one-way delay, MOS) and `path` |
| `/api/ip-sla/aggregated` | `show ip sla statistics aggregated`: per operation its `hours` |
| `/api/ip-sla/history` | `show ip sla history`: per operation the kept `entries` |
| `/api/ip-sla/reactions` | `show ip sla reaction-configuration` |
| `/api/ip-sla/responder` | `show ip sla responder` |
| `/api/ip-sla/twamp` | `show ip sla twamp ...` and `show ip sla twamp-light session`: the server (`enabled`, `why`), `connections`, `sessions`, `light`, dropped packets |
| `/api/static` | Static route lines of a table (`?vrf=NAME`): each `line` as configured, `active`, and `down`, the reason it is not used |
| `/api/pbr` | Policy routing: `bindings` (interface, VRF, family, route-map) and `clauses` per route-map entry, family and VRF (`set`, `state`, `next_hop`, `interface`, `table`, `mark`, `packets`, `bytes`), `rule_priority`, `error` |
| `/api/vrf-leak` | Local route leaking between VRFs: per direction `from`, `to`, `route_targets`, `export_map`, `import_map`, `routes`, the number of leaked routes in the importing VRF, and `statics_held`, the static routes of `from` that stay there because its BGP does not have them and `export static` is not set ([vrf-vpn.md](vrf-vpn.md#local-route-leaking)) |
| `/api/vrf-leak/routes` | `[?vrf=NAME]`: the leaked routes (of one importing VRF): `prefix`, `from`, `to`, `proto` (in the source), `next_hop`, `interface`, `metric`, `tag`, `bgp` (imported into the importing VRF's BGP) and, then, `as_path`, `communities`, `ext_communities`, `large_communities` as the importing VRF's BGP got them |
| `/api/track` | Track objects: configuration, `up`, `changes`, `last_change`, `pending` and `pending_at` for a change a delay holds back, the operation's latest result, `tracked_by` |
| `/api/mpls` | LDP discovery, neighbors, bindings, the label forwarding table (each entry with `owner` `ldp`, `vrf` or `bgp`, and for BGP `rd` and `not_installed`), `label_allocation`, `kernel` and `kernel_reason`, `label_space` (every label and its owner) and `ttl_expired_replies`; `?prefix=P/L` adds `explain`, why that prefix has or lacks a local LDP label. Answers without LDP when BGP uses labels or `mpls bgp forwarding` is set (404 without any MPLS) |
| `/api/mpls/forwarding` | The MPLS forwarding backend and fast path: interfaces, counters, map use, egress devices, exclusions, events; `?labels=1` adds per-label statistics (404 without any MPLS) |
| `/api/mpls/traffic-eng` | Traffic engineering: tunnels, transit paths, links, explicit paths |
| `/api/mpls/traffic-eng/topology` | The traffic engineering database per area or level |
| `/api/mpls/traffic-eng/reoptimize` | `POST [?tunnel=TunnelN]`: look for better paths now |
| `/api/rsvp` | RSVP: neighbors, paths, reservations, message counters |
| `/api/segment-routing/policies` | Segment routing policies: state, reason, binding SID, candidate paths and segment lists as labels or SIDs, next hops; `dataplane` (`mpls`, `srv6`), and under `srv6` the lists in use, binding SID, `service_sid_needed` and counters; `bgp_paths_over_limit` |
| `/api/segment-routing` | Segment routing: state, blocks, problems, prefix SIDs with labels and paths (`proto` `bgp` for [BGP prefix SIDs](segment-routing.md#bgp-prefix-sids), `bgp` true when BGP takes labels from the block), and per IGP the nodes, links and adjacency SIDs, and the flexible algorithms (`flex_algo`: definitions, state, paths, prefixes, SRv6 `locators`; there with SRv6 alone too) |
| `/api/dataplane` | The VPP dataplane: process, ports and `fib` (the VPP FIB status); `?show=fib` the FIB status alone (after the queued writes are done); `?show=WORD` one of VPP's show commands as `{"command", "output"}` (404 without `dataplane vpp`, 503 while VPP is not running) |
| `/api/dataplane` | The VPP dataplane: process, ports and `fib` (the VPP FIB status); `?show=fib` the FIB status alone (after the queued writes are done); `?show=WORD` one of VPP's show commands as `{"command", "output"}` (404 without `dataplane vpp`, 503 while VPP is not running) |
| `/api/evpn` | EVPN routes, VNIs and the MAC table |
| `/api/evpn/multisite` | Bridge domains that join a VNI to MPLS or to another fabric (`stitched_vni`, `stitched_vteps`): role, sides, MAC addresses, warnings |
| `/api/evpn/mpls` | EVPN over MPLS: instances, labels, PEs, MACs, segments, dataplane errors |
| `/api/evpn/irb` | EVPN gateways, addresses of hosts and duplicates per VNI |
| `POST /api/evpn/duplicates/clear?vni=N[&address=A]` | Lets duplicate addresses move again (`vni=0`: every VNI) |
| `/api/evpn/multicast` | Selective multicast per VNI: state and reason, ports, VTEPs, groups, frame counters |
| `POST /api/evpn/multicast/clear?vni=N` | Forgets the hosts' groups and asks again (`vni=0`: every VNI) |
| `/api/evpn/es` | EVPN Ethernet segments, elections and next hop groups |
| `/api/l2vpn/core` | `mode` (`auto`, `native`, `generic`) and `ports`: `interface`, `hook` (`xdp-native`, `xdp-generic`, `tc`), `driver`, `reason`. Also with EVPN over MPLS alone; `ports` is empty when nothing decapsulates in the kernel |
| `/api/l2vpn` | Pseudowires (labels or L2TPv3 session, transport, negotiation, counters, down reason), VFIs with label blocks, bridge domains, VPLS routes, L2TPv3 control connections (`l2tp_tunnels`) and dataplane errors; `?macs=1` adds the learned MACs per bridge domain (404 when L2VPN is not configured) |
| `/api/pim` | PIM neighbors, RPs, bootstrap router, asserts, IGMP groups and multicast routes; `?vrf=NAME` for a VRF's instance (404 when PIM is off there) |
| `/api/pim/rpf` | `?address=A[&vrf=NAME]`: interface, neighbor and route used for RPF toward an address |
| `/api/msdp` | MSDP peers and active sources; `?vrf=NAME` |
| `POST /api/msdp/clear` | `?what=peer[&peer=A]` resets sessions, `?what=sa-cache` forgets the learned sources |
| `/api/mvpn` | Multicast VPNs: `pe`, `core_interfaces`, `routes`, `held_routes`, and per VRF and family state, notes, labels, PEs, limits and flows with receivers and counters |
| `/api/pim6` | As `/api/pim`, for IPv6 (PIM and MLD) |
| `/api/pim6/rp-hash` | As `/api/pim/rp-hash`, for IPv6; the source can also be `embedded` |
| `/api/pim6/rpf` | As `/api/pim/rpf`, for IPv6 |
| `/api/pim/rp-hash` | `?group=G[&vrf=NAME]`: the RP used for a group and its source (`static`, `auto-rp`, `bootstrap`) |
| `/api/dhcp/leases` | DHCPv4 leases (404 without a DHCP server). The DNS service reads the active ones with a host name |
| `/api/dhcp/pools` | DHCPv4 pools and their utilisation |
| `/api/dhcp/conflicts` | Declined (quarantined) addresses |
| `/api/dhcp/stats` | DHCPv4 server counters; `POST` resets them (`clear ip dhcp server statistics`) |
| `/api/dhcp/clear` | `POST` `?address=*|A.B.C.D` with optional `&pool=NAME`, `&vrf=NAME`, `&conflicts=1`: removes leases (or quarantined addresses); returns `{"cleared": N}` |
| `/api/dhcp6/clear` | `POST` `?address=*|X:X::X|X:X::X/M`: removes DHCPv6 leases or a delegated prefix and its route (`clear ipv6 dhcp binding`); returns `{"cleared": N}` |
| `/api/dhcp6/statistics` | DHCPv6 server counters (`show ipv6 dhcp statistics`) |
| `/api/dhcp6/local-pools` | IPv6 local pools and their use (`show ipv6 local pool`) |
| `/api/dhcp/relay` | DHCPv4 and DHCPv6 relay agents and their counters, and (`pd`) the prefixes delegated through the DHCPv6 relay agent (404 when no relay is configured) |
| `/api/dhcp6/leases` | DHCPv6 address leases and delegated prefixes (`prefix`, `pool`, `via`, `vrf` set for a delegation) |
| `/api/pppoe` | PPPoE workers and kernel sessions by source port |
| `/api/vpdn` | L2TP version 2: `groups` (`problem`: why one does not run), `tunnels` with their `sessions`, `listen`, `counters` |
| `/api/vpdn/clear` | `POST ?all=1`, `?tunnel=ID`, `?tunnel=ID&session=ID` or `?user=NAME`: closes them, answers `{"cleared": N}` |
| `/api/pppoe/sessions` | PPPoE server sessions: `interface`, `device`, `user`, `address`, `mac`, `pid`, `since`, `uptime_seconds` |
| `/api/ppp/sessions` | PPP users that method lists admit: `lines` (servers), `sessions`, `failures` (refused logins, 32 at most), `logins_waiting`. A session with a speed has `speed_in` (what the user sends), `speed_out`, and `speed_problem` when the kernel did not take it |
| `/api/subscribers` | [Subscriber sessions](subscribers.md): `interfaces` (`state` is `closed`, `down`, `absent` or `idle`, with `problem` and `notes`), `sessions`, `failures` (refused hosts, 32 at most), `logins_waiting`, `refused_hosts`, `session_limit`, `accounting` |
| `/api/subscribers/clear` | `POST`, local socket only, with any of `?interface=IF`, `?host=MAC or address`, `?id=ID`, `?user=NAME`: ends the sessions that fit all, answers `{"cleared": N}` |
| `/api/pppoe/sessions/clear` | `POST ?all=1`, `?device=pppN` or `?user=NAME`: hangs the sessions up, answers `{"cleared": N}` |
| `/api/pki/trustpoints` | Trustpoints with enrollment, key pair state, users and each certificate's subject, issuer, serial, dates, `days_left`, `status`, alternative names, key and fingerprint |
| `/api/pki/crls` | The cache of revocation lists and OCSP answers (`show crypto pki crls`) |
| `/api/pki/crls/clear` | `POST ?trustpoint=NAME` (optional; local socket): forgets them |
| `/api/pki/acme` | `show crypto pki acme`: per trustpoint `trustpoint`, `url`, `names`, `authentication`, `state`, `detail`, `step`, `account_key`, `issued`, `not_after`, `auto_enroll`, `next_attempt`, `reason`, `last_try`, `failures`, `last_error`, `wait_until` |
| `/api/pki/keys` | RSA and EC key pairs: name, kind, fingerprint, type, public key in PEM, trustpoint. `POST ?name=N&kind=rsa\|ec&bits=B` generates (empty body) or imports a PEM key (body); `DELETE ?name=N` removes one no trustpoint uses; both local socket |
| `/api/pki/export` | `?trustpoint=NAME`: the trustpoint's certificates in PEM (text) |
| `/api/pki/enroll` | `POST ?trustpoint=NAME` (local socket): signs the certificate into the running configuration (`selfsigned`, `trustpoint ISSUER`) or answers the CSR (`terminal`); `{"csr", "key_generated", "certificate"}`. With ACME enrollment it orders a certificate and answers when the CA has (up to 15 minutes), with `"kept": true`: the certificate is on disk, not in the configuration |
| `/api/pki/import` | `POST ?trustpoint=NAME&kind=pem\|ca` (local socket), PEM body: imports certificates (and a key with `pem`) into the running configuration; answers the trustpoints' status |
| `/api/wan` | WAN status including DHCPv6-PD, or 404 when unconfigured |
| `/api/wan/uplinks` | Status of the further DHCP clients of multi-WAN (one entry per interface, as `/api/wan`) |
| `/api/multi-wan` | Multi-WAN: `configured`, `vrf`, `hash`, `error`, and `uplinks[]` with `name`, `interface`, `state`, `reason`, `gateway`, `gateway6`, `address`, `track`, `track_up`, `weight`, `metric`, `share_ipv4`, `share_ipv6`, `mark`, `table`, `flush_connections`, `last_change`, `changes`, `connections_flushed`, `new_connections` |
| `/api/vrrp` | VRRP groups (`?vrf=NAME`): `interface`, `id`, `family`, `vrf`, `state` (Init, Backup, Master, Fault, Shutdown), `reason`, `addresses`, `priority`, `effective_priority`, `preempt`, `preempt_delay`, `advertise_ms`, `master_address`, `master_advertise_ms`, `local_address`, `virtual_mac`, `mac`, `sync_group`, `tracks` (`track`, `decrement`, `up`), `last_change`, `master_transitions`, `adverts_sent`, `adverts_received`, `split_brain` (another master keeps advertising), `split_brains`, `sync_split_brain` (the conntrack sync peer is master too) |
| `/api/dns` | DNS forwarder status, or 404 when unconfigured. `vrfs` is the `ip dns server vrf` choice, `warnings` names view lists without a view for a VRF's clients. `busy` counts queries that arrived with every upstream slot taken |
| `/api/dns/cache` | DNS cache entries (`?name=` filters, `?limit=` caps, default 1000) and the total, or 404 when unconfigured |
| `/api/dns/cache/clear` | POST: empty the DNS cache, or one name with `?name=`; returns the number of entries dropped |
| `/api/dns/hosts` | Local DNS names with type, data, source and scope, or 404 when unconfigured |
| `/api/ddns` | Dynamic DNS status per interface, or 404 when unconfigured |
| `/api/dns/blocklists` | `lists` (as `/api/address-lists`, with `format`, `names`, `exceptions`, `blocked`), `filters` (`queries`, `blocked`, `allowed`, `paused_seconds`), `blocked`, and `top` (`?top=N` names, default 20); 404 when the forwarder is unconfigured |
| `/api/dns/blocklists/lookup` | What the lists and filters say about `name` |
| `/api/dns/blocklists/refresh` | POST: fetch `name` (all without it) now; `force=true` accepts a list however small |
| `/api/dns/blocklists/pause` | POST: `minutes` (0-1440, 0 ends the pause), `filter` (all without it) |
| `/api/dns/blocklists/clear` | POST: zero the counters |
| `/api/dns/dnssec` | DNSSEC validation status: `validate`, `trust_anchors`, `negative_trust_anchors`, `insecure_views`, `zone_cache`, `stats`; 404 when the forwarder is unconfigured |
| `/api/dns/dnssec/test` | `GET ?name=N&type=T&vrf=V`: validate a name from scratch and return `state`, `reason`, `ede`, `rcode`, `answer` and `trace`. Local socket only (it sends queries upstream); 400 when validation is off |
| `/api/ra` | Router advertisement status, or 404 when unconfigured; `managed` and `other` are the M and O flags |
| `/api/firewall` | Firewall, NAT and port-forward state |
| `/api/hsrp` | HSRP groups (`?vrf=NAME`): `interface`, `id`, `family`, `vrf`, `version`, `state` (Init, Learn, Listen, Speak, Standby, Active), `reason`, `address`, `learned`, `secondary`, `priority`, `effective_priority`, `preempt` and its delays, `hello_ms`, `hold_ms`, `authentication` (the kind, never the key), `active` and `standby` (`address`, `priority`, `expires_ms`, `local`), `mac`, `virtual_mac`, `name`, `follow`, `tracks`, `state_changes`, `active_transitions`, `last_change`, `messages_sent`, `messages_received`, `bad_authentication`, `split_brain` |
| `/api/redundancy` | HA summary: `vrrp` (as `/api/vrrp`), `sync_groups` (`name`, `state`, `members`), `conntrack_sync` (as below), `vrrp_delays`, `boot_time`, `transitions` (`time`, `interface`, `id`, `family`, `vrf`, `from`, `to`, `reason`) |
| `/api/redundancy/config-sync` | Configuration synchronisation: `state` (`in-sync`, `pending`, `held`, `waiting`, `conflict`, `refused`, `manual`, `peer-down`, `incomplete`), `detail`, `interface`, `vrf`, `peer`, `port`, `source`, `is_source`, `peer_up`, `peer_host`, `peer_version`, `peer_error`, `last_sync`, `sections[]` (`name`, `synchronised`, `why`, `status`, `saved`, `peer_saved`, `items`), `auth_failures`, `events[]`; 404 when unconfigured |
| `/api/redundancy/config-sync/diff` | `GET ?section=NAME`: `diff`, the differing lines, secrets hidden (asks the peer) |
| `/api/redundancy/config-sync/push` | `POST ?section=NAME&force=1&dry-run=1`: copy to the peer; answers `items`, `diff`, `changes`, `revision`, `saved`. 409 when it would overwrite something without `force`, when a confirmed commit is on trial, or when the receiver refused it (`kind`, `error`); 502 when the peer does not answer |
| `/api/redundancy/config-sync/pull` | `POST`, the same options: copy from the peer |
| `/api/redundancy/config-sync/clear` | `POST`: forget the history |
| `/v1/` (TCP 3781 on the sync link, not on the API) | What the two routers of an HA pair say to each other: `state`, `apply`, `get`, `save`. TLS with the shared key on both ends, only for the configured peer ([ha.md](ha.md#security-1)) |
| `/api/conntrack/sync` | Conntrack synchronisation: `interface`, `vrf`, `transport`, `port`, `group`, `error`, `node`, `master`, `peer_state`, `peer_node`, `peer_address`, `peer_master`, `peer_last_heard`, `synced`, `cache_entries`, `split_brain`, `resync_interval`, `last_bulk_received`, `last_bulk_sent`, `statistics`, `last_commit` (`at`, `entries`, `created`, `updated`, `failed`, `duration_ms`, `error`); 404 when not configured |
| `/api/conntrack/sync/cache` | The synchronisation cache, as `/api/conntrack` entries |
| `/api/conntrack/sync/clear` | POST: drop the cache and request a bulk transfer; `?what=statistics` resets the counters |
| `/api/nat/translations` | NAT translations; `?family=ipv6` for NAT66, filters as for `/api/conntrack` |
| `/api/nat/statistics` | NAT statistics: interfaces, per-statement counters, pools, table size, `warnings` |
| `/api/nat/clear` | POST: delete translated connections, `?all=1` or filters (`inside-global`, `inside-local`, `outside`, `outside-global`, `proto`, ...; `family=ipv6` for NAT66); answers `{"deleted": N}` |
| `/api/nat/cgn` | Carrier-grade NAT: pools, deterministic statements, limits, drops, log |
| `/api/nat/port-blocks` | Port blocks of subscribers: `?inside=A`, `?global=A[&port=N]`, `?vrf=NAME` |
| `/api/nat/statistics/clear` | POST: reset the per-statement counters |
| `/api/lisp` | LISP: roles, own prefixes, map servers, probed locators, counters ([lisp.md](lisp.md)) |
| `/api/lisp/map-cache` | Mappings of other sites, per instance and family |
| `/api/lisp/sites` | Sites of the map server and their registrations |
| `/api/lisp/map-cache/clear` | POST: forget learned mappings: all, or `?instance=N&family=ipv4` (or `ipv6`), `&prefix=P` |
| `/api/lisp/sites/clear` | POST: forget registrations: all, or `?site=NAME` |
| `/api/lisp/lig` | POST, local socket only: ask the mapping system: `?eid=A` or `?self=1&family=ipv4`, `&instance=N`, `&resolver=A` |
| `/api/nat/port-mapping` | Port mapping: policy, interfaces, outside addresses, mappings with host, protocol and expiry, counters ([port-mapping.md](port-mapping.md)) |
| `/api/nat/port-mapping/clear` | POST: close mappings and their connections: `?all=1`, or any of `host`, `proto` (tcp, udp), `port` (outside) and `vrf`; answers `{"deleted": N}` |
| `/api/conntrack` | Connection table entries. Filters: `family`, `proto`, `address`, `source`, `destination`, `port`, `sport`, `dport`, `zone`, `nat` (`nat`, `snat`, `dnat`), `inside-local`, `inside-global`, `outside` (local or global), `outside-global`, `vrf` (the zone of a VRF's NAT statements; `default`: zone 0); an unknown filter is an error. Entries carry `zone` and `reply_zone` (directional zones) and `vrf` |
| `/api/conntrack/statistics` | Table size and limit, counts by protocol and TCP state, connection tracking settings |
| `/api/conntrack/exclude` | The conntrack exclusion lists: `list`, `ipv6`, `entries` (`entry`, `notrack`, `packets`) |
| `/api/address-lists` | Address lists fetched from URLs: `state`, `entries`, `ipv4_ranges`, `ipv6_ranges`, `last_success`, `next_in_seconds`, `error`, `warnings`, `groups` |
| `/api/address-lists/lookup` | The lists that hold `address`: `list`, `range` |
| `/api/address-lists/refresh` | POST: fetch `name` (all without it) now; `force=true` accepts a list however small. Answers `{"fetching": N}` |
| `/api/object-groups/dynamic` | Dynamic object groups and their learned `members` (`address`, `timeout`, `expires`); `?name=` selects one |
| `/api/object-groups/clear` | POST: `name` (a dynamic group), `address` optional; answers `{"cleared": N}` |
| `/api/conntrack/clear` | POST: delete the entries the filters select; without a filter it needs `all=1`. Answers `{"deleted": N}` |
| `/api/nat64` | NAT64 per VRF: device, prefix, fast path, bindings and counters (an empty list when nothing translates) |
| `/api/system/boot`, `/api/system/dir` | System slots and files, for `show boot` and `dir`. These and the `/api/system/...` actions below exist only on the local API socket |
| `/api/system/copy`, `/api/system/verify`, `/api/system/install`, `/api/system/boot-previous`, `/api/system/delete`, `/api/system/reload` | POST: the `copy`, `verify`, `install`, `install previous`, `delete` and `reload` commands; progress as text, a failure as a last line starting `%ERROR`. `install` takes `source`, `unverified=1` and `older=1`; `reload` takes `fast=1` (`reload fast`) |
| `/api/system/authenticity` | Local socket. `GET`: `required`, `built`, `keys[]` (`id`, `source`, `state`, `key`), `problem`. `POST ?action=add&key=BASE64`, `?action=revoke&id=ID`, `?action=delete&id=ID`: the `install key` commands |
| `/api/system/live` | Local socket. `GET`: `version`, `from`, `at`, `took_ms`, `state` (`on trial`, `accepted`, `returned`), `reason`, `bgp_sessions`. `POST`: `reload live` |
| `/api/system/livepatch` | Local socket. `GET`: `show install patch`. `POST ?source=SOURCE[&unverified=1]`: `install patch`; `?remove=NAME`: `install patch remove` |
| `/api/system/mode` | `show system mode`: `mode` (`normal`, `maintenance`), `drained[]`, `holds[]` |
| `/api/http-server` | Web UI status: listen address, `tls`, access classes and `listeners`, the state per VRF (`show ip http server status`) |
| `/api/ssh` | SSH server status; `listeners` gives the state per VRF |
| `/api/wgmesh/status` | WireGuard mesh: the local advertisement and why it is idle; `Enrollment` (anchors, enrolled sites, requests by result; `Renewal` of the own certificate, `Issuer` of an anchor, revocation `Lists`) and `Warnings` |
| `/api/wgmesh/relay` | WireGuard mesh: the relay of an anchor: `Configured`, `Running` or `Problem`, ports, `Limits`, `Pairs`, `Counts`. The state of each path of a site is `NAT` in `/api/wgmesh/paths` |
| `POST /api/wgmesh/enrollment/clear?site=ID` | WireGuard mesh: forget a site's enrollment and the time of its last request |
| `POST /api/wgmesh/test` | WireGuard mesh: the check of `test wireguard mesh`. Body `{"site": "ID"}` or `{}`. Answers `site`, `role`, `target`, `result` (`ok`, `failed`, `unknown`), `first` (the index of the first fault in `checks`, -1 without one), `checks` (`step`, `state`, `found`, `how`, `do`) and `sent`. Local socket only; 429 while another test runs |
| `/api/wgmesh/paths` | WireGuard tunnel paths, handshakes, probes; `Problem` when idle, `Problems` for failures that leave the rest running |
| `/api/wgmesh/sites` | Every known mesh site, certificate expiry, stale, direct neighbor |
| `/api/config` | `GET` the running configuration as JSON, secrets hidden; `POST` a new one (validated, applied part by part, rolled back on failure; the answer lists the `changes`, the new `hash` and the `revision`). `?plan=1` lists them without applying anything; `?save=0` applies without saving; `?comment=TEXT` describes it in the history; `?confirm=SECONDS` puts it on trial (not saved). A hidden secret (`********`) posted back is replaced with the running one. 423 while another session holds the lock, 409 while someone else's change is on trial |
| `/api/config/merge` | `POST` configuration lines as typed, `no` included: applied together or not at all. `?check=1` changes nothing, `?save=1` saves, `confirm=SECONDS`, `comment=`. Answers `changed`, `diff`, `changes`, `notes`, `hash`, `saved`, `revision`, `trial`, `refused`; refused `lines` with a 400. See [automation.md](automation.md#changing-the-configuration) |
| `/api/openapi.json` | The OpenAPI 3.0 description of all endpoints |
| `/api/config/ios` | The running configuration as IOS text, secrets hidden (`?secrets=1` on the local socket shows them). The `X-Config-Hash` header identifies it; send it back as `X-Config-Base` with a `POST /api/config` and a change made against an older configuration is refused with 409 and `"conflict": true` |
| `/api/config/raw` | The running configuration as JSON, secrets hidden; what the web UI edits |
| `/api/config/startup` | The startup configuration as IOS text, secrets hidden; a file that does not load comes back as it is, with the reason in `X-Config-Error` |
| `/api/config/save` | `POST`: `write memory`. Answers the `revision` it saved |
| `/api/config/validate` | `POST` a configuration: validated only |
| `/api/config/archive/backup` | `POST`: `archive config`, upload a copy to the remote path now; answers `file`, or 502 with the error |
| `/api/config/archive` | The archive: `backup` (remote backups: `url`, `vrf`, `include_secrets`, `write_memory`, `time_period_minutes`, `uploads`, `failures`, `last_attempt`, `last_success`, `last_file`, `last_error`, `last_trigger`, `next_periodic`; null without a URL path), `path`, `maximum`, `next`, `revisions` (`id`, `time`, `user`, `session`, `source`, `comment`, `saved`, `hash`, `size`), `running` (hash), `trial` and `boot` (`startup_error`, `recovered_from`, `unconfirmed`) |
| `/api/config/archive/{id}` | One revision as IOS text, secrets hidden (`?secrets=1` on the local socket) |
| `/api/config/diff` | `?from=A&to=B` (`running`, `startup`, `factory`, a revision ID or, on the local socket, a file): contextual differences as text |
| `/api/config/rollback` | `POST ?to=ID` or `?last=N`, with `confirm=SECONDS` and `comment=`: replace the running configuration with a revision |
| `/api/config/replace` | `POST ?source=startup\|ID\|PATH`, or the configuration in the body (import): replace the running configuration; `confirm=SECONDS` keeps it on trial |
| `/api/config/confirm` | `POST`: keep a change on trial |
| `/api/config/revert` | `POST`: roll a change on trial back now; `?timer=SECONDS` restarts its timer instead |
| `check=1` on `/api/config`, `/api/config/replace`, `/api/config/rollback` | What the `POST` would change, without changing it; the answer has the fields of `/api/config/merge` |
| `/api/config/lock` | The sessions, the lock holder and a trial |
| `/api/config/lock/clear` | `POST`: `clear configuration lock` |
| `/api/config/session` | `POST`, local socket only, `?lock=1`: a configuration session that lasts as long as the request is open |
| `/api/config/export` | The running configuration to download, secrets hidden; `?format=json`; `?secrets=1` on the local socket for a backup |
| `/api/config/file` | Local socket only: `GET ?path=P` reads a file, `POST ?path=P&from=running\|startup` writes the configuration to one |
| `/api/config/erase` | `POST ?confirm=yes`, local socket only: `erase startup-config` |
| `/api/logs` | `?n=N`: the last N log lines |
| `/api/logs/clear` | POST: `clear logging` |
| `/api/logs/persistent` | `?n=N`: the last N lines of the persistent log files; 404 when persistent logging is off |
| `/api/logging` | Logging levels, destinations and counters (`show logging`) |
| `/api/system/clock` | GET: time, zone, UTC offset, `source` (`ntp`, `ptp`, `kernel`, `none`), `synchronized`. POST `?time=RFC3339` (local socket only): `clock set` |
| `/api/ptp` | The [PTP](ptp.md) clock: state, offset, master, time properties, ports, clocks; 404 without `ptp clock` |
| `/api/ptp/step` | POST, local socket only: `ptp clock step` |
| `/api/ntp` | NTP status and associations; `clock_owner` is `ptp` while PTP sets the clock, `ptp_differs` when the servers have another time; `listeners` gives the server's state per VRF; 404 when NTP is not configured |
| `/api/ip/forward-protocol` | UDP broadcast forwarding: ports, interfaces with helpers, counters (`show ip forward-protocol`) |
| `/api/system/sysctl` | Configured kernel parameters with current and original values (`show sysctl`) |
| `/api/tftp-server` | TFTP server files, listening address or start error, and counters (`show tftp-server`) |
| `/api/snmp/access` | Views, groups, communities, users and contexts (`show snmp view`, `group`, `community`, `user`, `context`), and `missing_views` |
| `/api/snmp` | SNMP agent status and counters (`show snmp`), with `informs` (`sent`, `acknowledged`, `failed`, `retries`, `dropped`, `pending`) once one was sent; 404 when no community or user is configured |
| `/api/sflow` | `show sflow`: `running`, `collector`, `vrf`, `port`, `agent_ip`, `sampling_rate`, `poll_interval`, `max_header`, `datagrams`, `flow_samples`, `counter_samples`, `send_errors`, `error`, `data_sources` (`interface`, `ifindex`, `samples`, `error`) |
| `/api/nbar` | `show ip nbar`: `active`, `error`, `used_by`, `interfaces` (each with `applications`: packets, bytes and rates in and out), `counters`, `problems` |
| `/api/nbar/applications` | `show ip nbar protocol-id`: `name`, `id`, `description`, `custom` |
| `/api/nbar/clear` | `POST`: `clear ip nbar protocol-discovery` (query `interface`) |
| `/api/nbar/names` | `POST`: `monitor ip nbar`: a stream of JSON lines with `time`, `client`, `server`, `protocol`, `application`, `name`; body `host`, `seconds`. Local API socket only |
| `/api/utd` | `show utd engine standard status`, `config`, `statistics`, `signature update status`: `state`, `reason`, `effect`, `engine`, `signatures`, `sets`, `traffic`, `events` |
| `/api/utd/events` | `show utd engine standard logging events` (query `limit`) |
| `/api/utd/signatures` | `show utd engine standard signatures` (query `id`, `class`, `contains`): `signatures`, `more` |
| `/api/utd/clear` | `POST`: query `what` is `events` or `statistics` |
| `/api/utd/update` | `POST`: `utd signature update` (query `name`, `force`) |
| `/api/restconf` | `show restconf`: `enabled`, `https`, `listen`, `yang_modules`, `open_streams`. RESTCONF itself is under `/restconf` ([restconf.md](restconf.md)) |
| `/api/gnmi` | `show gnxi state`: `enabled`, servers with ports, `listeners`, `connections`, `methods` with counters, `subscribers` (paths without keys) |
| `/api/netconf` | `show netconf-yang`: `enabled`, `ssh_port`, `ssh_server`, `candidate_datastore`, `candidate_modified`, `sessions`, `locks`, `counters`, `capabilities` |
| `POST /api/netconf/clear?session=N` | `clear netconf-yang session` |
| `POST /api/netconf/session` | The session behind the SSH server: an upgraded connection, on the local socket only |
| `/api/telemetry` | `show telemetry ietf subscription`: per subscription `id`, `state` (`Valid`, `Invalid`), `reason`, settings, `updates`, `updates_failed`, `last_build_ms`, `last_error`, `stream_clients`, `receivers` (`state`, `since`, `messages_sent`, `bytes_sent`, `messages_dropped`, `last_error`) |
| `/api/call-home` | `show call-home`: settings, `profiles` (with `problems`), `receivers` (counters, `queued`, `last_error`, `next_try`), `active` alerts; `configured` false without `call-home` |
| `/api/call-home/history` | `alerts` and `deliveries`, oldest first, at most 200 of each |
| `POST /api/call-home/test?profile=&message=` | Send a test message; answers with a list of `profile`, `type`, `destination`, `ok`, `error`, `milliseconds` (local socket only) |
| `POST /api/call-home/clear?what=alerts\|queue` | Forget lost objects, or drop waiting alerts; answers `cleared` (local socket only) |
| `/api/history` | `show history`: `configured`, `series`, `max_series`, `refused`, `memory_bytes`, `memory_max_bytes`, `oldest`, `newest` (Unix time), `clock_held`, `save_interval`, `saved_at`, `saved_bytes`, `save_error`, `levels`, `metrics`, `counts` |
| `/api/history/series` | The recorded series: `metric`, `group`, `unit`, `object`, `vrf`, `label`, `last_seen`; the filters of `/api/history/data` |
| `/api/history/data` | Values: `?metric=A,B`, `group=` (`system`, `interface`, `bgp`, ...), `object=` or `interface=`, `vrf=` (`default` for the global table), `range=6h` or `from=`/`to=` (Unix time), `points=` (at most, 1-5000, default 400), `step=` (at least, seconds). Answers `start`, `step`, `count`, `series` with `avg` and `max` (`null`: nothing recorded) and `events`; at most 200 series; 404 without `history` |
| `POST /api/history/clear` | Forget everything, also the file (local socket only) |
| `/api/flow` | `?cache=N`: flow monitors, exporters and up to N followed connections (`show flow`); 404 without `ip flow monitor` |
| `/api/metrics` | Prometheus text exposition; 404 without `ip http metrics`. Also served as `/metrics` on the web listener |
| `/api/system/resources` | `?top=N`: uptime, load, CPU, the N busiest processes, memory, file systems, sensors, platform |
| `/api/aaa/session` | POST, local socket only: the CLI registers its session (exec authorization and accounting); answers its ID, line, privilege. `/api/aaa/session/stop` ends it |
| `/api/aaa/command` | POST `{"line","mode","seq"}`, local socket only: command authorization and accounting of one CLI line; `{"permitted":bool}` |
| `/api/cli/open` | POST, local socket only: opens the CLI session of a restricted user inside the daemon; `/api/cli/line` (POST `{"id","line"}`) runs one line and streams its output, `/api/cli/interrupt`, `/api/cli/help` and `/api/cli/complete` are Ctrl-C, `?` and Tab. A session answers only the user and process that opened it ([roles.md](roles.md#how-it-works)) |
| `/api/cli/run` | POST `{"lines":[...]}`: runs CLI lines with the caller's view and level; `{"output","failed"}` ([roles.md](roles.md#automation-and-the-web-ui)) |
| `/api/roles` | `show parser view all`: `views`, `privileges` and the levels with an enable secret (never the secrets); privilege 15 |
| `/api/macros` | `show parser macro`: `macros` (`name`, `lines`), `global` (the description of the router) and `interfaces` (`name`, `description`) |
| `/api/aaa/sessions` | Management sessions (`show users`) |
| `/api/aaa/clear` | POST `?line=vty+N` or `?user=NAME`: end sessions (`clear line`, `clear users`) |
| `/api/aaa/servers` | RADIUS and TACACS+ server counters (`show aaa servers`) |
| `/api/aaa/lockout` | Local users' failed logins and lockouts; POST `/api/aaa/lockout/clear?user=NAME` (empty: all) unlocks |
| `/api/system/session` | The caller's user and privilege, the exec banner, exec-timeouts, a scheduled reload, whether a confirmed commit is on trial |
| `/api/system/reload/schedule` | GET: the scheduled reload. POST `?in=MMM\|HHH:MM` or `?at=HH:MM[&date=DAY MONTH][&reason=TEXT]` (local socket only): schedule one |
| `/api/system/reload/cancel` | POST (local socket only): `reload cancel` |
| `/api/system/watchdog` | `show watchdog`: `configured`, `device`, `identity`, `timeout`, `armed`, `healthy`, `failing`, `keepalives`, `last_keepalive`, `error`, `checks` |
| `/api/system/login` | `show login`: `configured`, `block` (`block_for`, `attempts`, `within`), `password_min_length`, `blocked` |
| `/api/event-manager` | `show event manager policy registered`: per applet `name`, `event`, `runs`, `failures`, `skipped`, `running`, `last_run`, `last_result` |
| `/api/event-manager/history` | `show event manager history events`: per run `time`, `applet`, `trigger`, `duration_seconds`, `result`, `output` |
| `/api/event-manager/run` | POST `?name=APPLET` (local socket only): `event manager run NAME` |
| `/api/system/kron` | `show kron schedule`: per occurrence `name`, `schedule`, `next`, `done`, `runs`, `failures`, `last_run`, `last_result`, `last_output` |
| `/metrics` | Prometheus text for the WireGuard mesh, only on the `metrics listen` address (not on the API socket). On the web listener, with `ip http metrics`: the router's metrics (monitoring.md) |

When a BGP RPKI cache is configured, prefix detail includes the validation result on received unicast paths. The corresponding `/api/bgp/rib` field is `rpki` (valid, invalid or not-found). Rejected routes are absent from the accepted table. With ASPA validation it also has the path's state, field `aspa` (valid, invalid or unknown). `only_to_customer` is the AS of the Only to Customer attribute. `/api/bgp/neighbors` has `role` (`local`, `strict`, `remote`, `leaks`) when either side has a BGP role.

| Command | Purpose |
|---|---|
| `show bgp ipv4 flowspec` | List accepted IPv4 FlowSpec paths and match criteria. |
| `show bgp ipv6 flowspec` | List accepted IPv6 FlowSpec paths and match criteria. |

The BGP table shows control-plane state. Verify the active classifier separately with tc and the daemon log.

Use `show bgp ipv4 flowspec summary` or `show bgp ipv6 flowspec summary` to check the sessions and prefix counts.

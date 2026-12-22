# Monitoring and telemetry

Three ways to watch the router from a network management system, all off until configured:

- an **SNMP agent** (SNMPv1, v2c and v3 with USM) that serves IF-MIB, IP-MIB, BGP4-MIB,
  OSPF-MIB and host resources, and sends **notifications** (traps) for link changes, cold
  start, authentication failures and BGP sessions;
- **flow export** in NetFlow version 9 or IPFIX, configured like IOS Flexible NetFlow;
- a **Prometheus** text endpoint, `/metrics`, on the web listener.

LLDP is in [layer2.md](layer2.md), BMP in [configuration.md](configuration.md#bmp-monitoring),
syslog in [system.md](system.md), and the WireGuard mesh's own metrics endpoint in
[wg-mesh.md](wg-mesh.md).

## SNMP

```
access-list 10 permit 192.0.2.0 0.0.0.255
snmp-server community s3cret ro 10
snmp-server location Rack 4, Room 2
snmp-server contact noc@example.net
snmp-server group OPS v3 priv access 10
snmp-server user alice OPS v3 auth sha alicepass1 priv aes 128 aliceprivpw
snmp-server enable traps snmp linkdown linkup coldstart
snmp-server enable traps bgp
snmp-server trap-source eth0
snmp-server host 192.0.2.50 traps version 2c trapcomm
snmp-server host 192.0.2.51 traps version 3 priv alice udp-port 1162
```

| Command | Meaning |
|---|---|
| `snmp-server community NAME ro [ipv6 ACL6] [ACL]` | SNMPv1 and v2c read access with the community NAME, from the managers the standard access list ACL (IPv4) and the IPv6 access list ACL6 permit; without a list every address may ask. There is no `rw`: the agent changes nothing, and a SET is answered with `noAccess` |
| `snmp-server group NAME v3 noauth\|auth\|priv [access [ipv6 ACL6] [ACL]]` | An SNMPv3 group: the least security level its users must use, and who may ask. A request below the level is answered with `authorizationError` |
| `snmp-server user NAME GROUP v3 [auth md5\|sha\|sha-224\|sha-256\|sha-384\|sha-512 PASS [priv aes 128 PASS]]` | An SNMPv3 user: HMAC-MD5-96 or HMAC-SHA-96 authentication (RFC 3414), HMAC-SHA-2 (RFC 7860: `sha-224` HMAC-128-SHA-224, `sha-256` HMAC-192-SHA-256, `sha-384` HMAC-256-SHA-384, `sha-512` HMAC-384-SHA-512) and AES-128 CFB privacy (RFC 3826; the privacy key is localized with the authentication hash and its first 16 bytes used, as net-snmp does). Passwords take 8 to 64 characters; the keys are localized to the engine ID. net-snmp names them `-a SHA-224\|SHA-256\|SHA-384\|SHA-512` |
| `snmp-server engineID local HEX` | The engine ID (10 to 64 hex digits). Without it the router makes one up once (net-snmp's format, `80001f8880` and 8 random bytes) and keeps it in `/var/lib/bgprouter/snmp-engine` with the boot counter |
| `snmp-server location LINE`, `snmp-server contact LINE` | `sysLocation.0` and `sysContact.0`; `sysName.0` is the hostname |
| `snmp-server vrf NAME\|default` | Answer requests only in this VRF, or in the global table; repeat for more ([system.md](system.md#services-in-vrfs)). An extension in the style of IOS XR's `snmp-server vrf` |
| `snmp-server enable traps [snmp [authentication] [coldstart] [linkdown] [linkup] \| bgp \| vrrp]` | Which notifications are sent. Without a keyword: all of them |
| `snmp-server host ADDR [vrf NAME] [traps] version 2c COMMUNITY [udp-port N]` | A notification receiver for SNMPv2c traps (UDP 162 by default) |
| `snmp-server host ADDR [vrf NAME] [traps] version 3 noauth\|auth\|priv USER [udp-port N]` | A receiver of SNMPv3 traps sent as USER at that level. The router is the authoritative engine of its traps, so the receiver needs the user with the router's engine ID (`show snmp engineID`) |
| `snmp-server host ADDR [vrf NAME] informs version 2c COMMUNITY\|3 LEVEL USER [udp-port N]` | A receiver of informs: notifications it acknowledges with a Response. Unanswered ones are sent again after `timeout` seconds, `retries` times, then counted as failed. For SNMPv3 informs the receiver is the authoritative engine: the router discovers its engine ID, boots and time first (an unauthenticated request that draws a Report), localizes USER's keys to it, and keeps it per host; a Report that says the time is off makes it discover again. So on snmptrapd the user is created with snmptrapd's own engine ID (`createUser NAME SHA-256 PASS AES PASS`, no `-e`) |
| `snmp-server inform [retries 0-100] [timeout SECONDS]` | Defaults 3 retries and 15 seconds, as IOS. At most 25 informs wait for an answer at once; more are dropped and counted (`show snmp`) |
| `snmp-server trap-source IFNAME` | The interface whose address the traps come from |

The agent runs when a community or a user exists and listens on UDP 161 (IPv4 and IPv6).
Under `input-policy drop` or a WAN zone the firewall opens port 161 (not on `ip nat
outside` interfaces); the access lists of the communities and groups still decide who gets
an answer. A refused community, unknown user or wrong digest counts in `show snmp` and,
with `snmp-server enable traps snmp authentication`, sends `authenticationFailure`.

Not supported: SET (write access), SNMPv1 traps (`version 1`), views
(`snmp-server view`), contexts, DES and AES-192/256 privacy, proxy. Write access is left
out on purpose: the configuration has one model and one path (the reconciler, archive,
confirmed commits), and an SNMP SET that changed `ifAdminStatus` behind it would be undone
by the next reload or leave the running and archived configurations apart; it also needs
SNMPv3 to be safe at all. AES-192/256 for USM exists only as an expired draft
(Blumenthal), not an RFC, so it is not implemented. A `snmp-server host`
without `version` is an IOS SNMPv1 receiver and is refused.

### MIBs

| MIB | Objects |
|---|---|
| SNMPv2-MIB | `system` group (`sysDescr`, `sysObjectID` = net-snmp's Linux OID, `sysUpTime` = agent uptime, `sysContact`, `sysName`, `sysLocation`, `sysServices` 78), `snmp` group counters, `snmpEnableAuthenTraps` |
| IF-MIB | `ifNumber`, `ifTable` and `ifXTable` (64-bit `ifHC*` counters, `ifName`, `ifHighSpeed`, `ifAlias` = interface description). `ifIndex` is the kernel's interface index |
| IP-MIB, IP-FORWARD-MIB | `ipForwarding`, `ipDefaultTTL`, `ipAddrTable` (IPv4), `inetCidrRouteNumber` (selected routes of the default table) |
| BGP4-MIB | `bgpVersion`, `bgpLocalAs` (AS_TRANS above 65535), `bgpIdentifier`, `bgpPeerTable` for IPv4 peers of the default instance (identifier, state, admin status, version, remote address and AS, message counters) |
| OSPF-MIB | `ospfRouterId`, `ospfNbrTable` (OSPFv2) |
| HOST-RESOURCES-MIB, UCD-SNMP-MIB | `hrSystemUptime`, `hrMemorySize`, `memTotalReal`, `memAvailReal`, `laTable` (load averages) |
| SNMP-FRAMEWORK-MIB, SNMP-USER-BASED-SM-MIB | `snmpEngineID`, boots, time, maximum message size, `usmStats` |

The objects are a snapshot taken at most every two seconds; a reconfiguration in progress
serves the previous one. Counters are never reset by `clear counters` (SNMP counters must
only grow). Under `dataplane vpp` the counters of VPP ports are VPP's (`show interface` in
VPP), not the kernel mirror's.

### Notifications

| Notification | When | Varbinds after `sysUpTime.0` and `snmpTrapOID.0` |
|---|---|---|
| `coldStart` | the agent starts | |
| `linkDown`, `linkUp` | the link monitor sees an interface go down or up (also `shutdown`) | `ifIndex`, `ifAdminStatus`, `ifOperStatus`, `ifDescr` |
| `authenticationFailure` | a wrong community or SNMPv3 user or digest | |
| `bgpEstablishedNotification`, `bgpBackwardTransNotification` | an IPv4 BGP session of the default instance reaches or leaves Established (sampled every second) | `bgpPeerRemoteAddr`, `bgpPeerLastError`, `bgpPeerState` |
| `vrrpv3NewMaster` (VRRPv3-MIB, RFC 6527, `1.3.6.1.2.1.207.0.1`) | a VRRP group of this router becomes master (IPv4 or IPv6) | `vrrpv3OperationsMasterIpAddr` and `vrrpv3StatisticsNewMasterReason` indexed by ifIndex, VRID and address type; the reason is `priority` (1) from Init, `preempted` (2) when the VRRP reason names a preemption, else `masterNoResponse` (3) |

Notifications are queued (256) and never wait: a full queue drops them. Failures show in
`show snmp` (traps failed, last error; informs sent, acknowledged, failed, retries,
dropped and pending). Informs run in their own goroutines, so a silent receiver never
delays traps to the others.

## Flow export

```
flow record WAN-IN
 match ipv4 source address
 match ipv4 destination address
 match ipv4 protocol
 match transport source-port
 match transport destination-port
 collect interface input
 collect interface output
 collect counter bytes long
 collect counter packets long
 collect timestamp absolute first
 collect timestamp absolute last
!
flow exporter COLLECTOR
 destination 192.0.2.60
 transport udp 2055
 export-protocol ipfix
 source eth0
!
flow monitor WAN
 record WAN-IN
 exporter COLLECTOR
 cache timeout active 60
!
flow monitor WAN6
 record netflow ipv6 original-input
 exporter COLLECTOR
!
interface eth0
 ip flow monitor WAN input
 ip flow monitor WAN output
 ipv6 flow monitor WAN6 input
```

| Command | Meaning |
|---|---|
| `flow record NAME` | A record. `match` fields are keys, `collect` fields are reported. Keys: `ipv4\|ipv6 source address`, `ipv4\|ipv6 destination address`, `ipv4\|ipv6 protocol`, `transport source-port`, `transport destination-port` (ICMP: type * 256 + code), `interface input\|output`, `flow direction`. Collected: `interface input\|output`, `flow direction`, `counter bytes [long]`, `counter packets [long]` (always 64-bit), `timestamp sys-uptime first\|last` (milliseconds since the exporter started), `timestamp absolute first\|last` (milliseconds since 1970). A record matches one family |
| `flow exporter NAME` | `destination ADDR [vrf NAME]`, `source IFNAME`, `transport udp PORT` (default 9995), `export-protocol netflow-v9\|ipfix` (default NetFlow v9), `template data timeout SECONDS` (default 600), `dscp N` |
| `flow monitor NAME` | `record NAME` or `record netflow ipv4\|ipv6 original-input` (the traditional five-tuple record with input and output interface, counters and sys-uptime timestamps), `exporter NAME` (several allowed), `cache timeout active SECONDS` (60 to 604800, default 1800) |
| `ip flow monitor NAME input\|output`, `ipv6 flow monitor NAME input\|output` | Attach a monitor to an interface |

### How it works

Flows come from the kernel's **connection tracking**, not from copies of packets. The
kernel counts every connection's packets and bytes in both directions
(`net.netfilter.nf_conntrack_acct`, which the router turns on while a monitor is attached
and restores afterwards) and announces connections when they start and end (ctnetlink
events). That costs nothing per packet in user space, unlike NFLOG or AF_PACKET sampling,
and sees what the kernel forwards, including NAT and VRFs.

Conntrack does not record interfaces, so each interface with a monitor gets a slot and the
table `inet bgprouter_flow` sets **conntrack label** bit 2 x slot on a connection's first
packet arriving on it (prerouting) and bit 2 x slot + 1 on its first packet leaving through
it (postrouting). At most 64 interfaces can carry monitors. A connection is two flows:
`input` on X reports the direction that enters X (the original direction of connections
that arrived on X, the reply direction of those that left through X); `output` the other
way round, with `flow direction` 1. The reported interface index is the kernel's
`ifIndex`, as in IF-MIB; an interface without a monitor is reported as 0.

Records are sent when the connection ends and, for long connections, every active timeout
with the counts since the previous report. A dump of the table every 30 seconds catches
connections whose events were lost (a full socket buffer), reports the active timeouts and
refreshes the templates.

Limits and differences from IOS:

- Only connections conntrack tracks: traffic marked `notrack` and packets dropped before
  conntrack are not reported. ICMP errors belong to the connection they refer to.
- A flow ends when conntrack drops the connection, so the inactive timeout is conntrack's
  (for example 120 s of TCP TIME_WAIT, `ip nat translation` timeouts); `cache timeout
  inactive` does not exist. `timestamp ... last` is that moment.
- There is no sampling and no TCP flags, ToS, MPLS or BGP fields.
- Connections from before the monitor was attached are not labelled and not reported.
- **VPP**: traffic VPP forwards never reaches conntrack, so ports with a flow monitor stay
  kernel ports under `dataplane vpp` (`show dataplane` names the reason). VPP's flowprobe
  plugin is not used.

## sFlow

An sFlow v5 agent samples the packets interfaces receive and sends the samples, with
periodic interface counters, to one collector. The commands are NX-OS's (IOS XE has no
sFlow):

```
sflow collector-ip 192.0.2.60 vrf mgmt     ! the collector; without vrf: the global table
sflow collector-port 6343                  ! default 6343
sflow sampling-rate 1000                   ! one in N received packets, default 4096
sflow counter-poll-interval 20             ! seconds, default 20; 0: no counter samples
sflow max-sampled-size 128                 ! bytes of each packet sent, 64-256, default 128
sflow max-datagram-size 1400               ! default 1400
sflow agent-ip 192.0.2.1                   ! default: the source address towards the collector
sflow data-source interface eth1           ! one line per interface
```

The agent runs only with a collector and at least one data source; nothing is sampled
until both are configured. Each datagram carries flow samples (format 1: a raw Ethernet
header record with the frame length, FCS included, the sampling rate, the sample pool and
the input ifIndex; the output ifIndex is 0, unknown) and counter samples (format 2: the
generic interface counters record from the kernel's statistics). Samples are sent when a
datagram is full and at least once a second.

How it works: each data source has an `AF_PACKET` socket with a classic BPF filter that
drops outgoing frames, keeps one received frame in N (`SKF_AD_RANDOM` modulo N) and
truncates it to the header size, so the kernel copies only sampled frames to the daemon;
`PACKET_AUXDATA` gives the original length. The sample pool is the interface's received
packet counter since sampling started. Only received packets are sampled (ingress
sampling, as most switches do), and frames the NIC received with a VLAN tag show it
removed. A collector that is not listening answers with ICMP port unreachable; the agent
then sends the datagram once more and otherwise counts a send error. Every configuration
change restarts the agent (sequence numbers start again, which collectors accept).

**VPP**: data sources stay kernel ports under `dataplane vpp` (`show dataplane`:
*sFlow data source*), because the sampling sockets see only what the kernel receives.

`show sflow` prints the settings, datagrams, flow and counter samples, send errors, and per
data source its ifIndex and samples; the API is `/api/sflow`. `lab/sflow.sh` checks it with
real traffic and tcpdump's sFlow decoder in the collector's namespace.

## Metrics

```
ip http server 0.0.0.0:8080
username prom privilege 1 secret scrape-me
ip http metrics
```

`ip http metrics` serves the Prometheus text exposition at `/metrics` on the web listener
(and `/api/metrics` on the web listener and the local API socket). It needs `ip http
server`. Scrapes log in like any web user (Prometheus `basic_auth`); privilege 1 is enough
and recommended; `ip http access-class` and `ip http vrf` apply. Without `ip http metrics`
both paths answer 404.

```yaml
scrape_configs:
  - job_name: bgprouter
    basic_auth: {username: prom, password: scrape-me}
    static_configs: [{targets: ['192.0.2.1:8080']}]
```

| Metric | Labels |
|---|---|
| `bgprouter_build_info`, `bgprouter_uptime_seconds` | `version` |
| `bgprouter_interface_info` | `interface`, `ifindex`, `description`, `dataplane` (`kernel` or `vpp`) |
| `bgprouter_interface_{admin,oper}_up`, `_mtu_bytes`, `_speed_bits_per_second` | `interface` |
| `bgprouter_interface_{receive,transmit}_{bytes,packets,errors,drops}_total` | `interface` (VPP's counters on VPP ports) |
| `bgprouter_bgp_neighbor_up`, `_state` (1 idle .. 6 established), `_messages_{received,sent}_total`, `_prefixes_{received,sent}` | `vrf`, `neighbor`, `remote_as`, `family` |
| `bgprouter_ospf_neighbor_full`, `_state` (1 down .. 8 full) | `version` (2 or 3), `neighbor`, `interface` |
| `bgprouter_isis_adjacency_up` | `system`, `interface`, `level` |
| `bgprouter_rib_routes` | `vrf`, `protocol` (selected routes) |
| `bgprouter_conntrack_entries`, `bgprouter_conntrack_max` | |
| `bgprouter_dhcp_leases` | `pool` (active DHCPv4 leases) |
| `bgprouter_load_average`, `_cpu_utilization_percent`, `_memory_{total,available}_bytes`, `_process_heap_bytes`, `_goroutines`, `_system_uptime_seconds`, `_filesystem_{size,free}_bytes` | `minutes`, `mount` |
| `bgprouter_snmp_{requests,bad_community,usm_errors,traps_sent,trap_errors}_total` | when the agent runs |
| `bgprouter_address_list_entries`, `_ranges`, `_last_success_timestamp_seconds`, `_failures_total` | `list`, `family` (`_ranges`): address lists fetched from URLs. Alert on an old `_last_success` |
| `bgprouter_dns_blocklist_names`, `_blocked_total`, `_last_success_timestamp_seconds`, `_failures_total` | `list`: [DNS blocklists](dns.md#blocklists) |
| `bgprouter_dns_filter_queries_total`, `_blocked_total`, `_paused` | `filter`: DNS filters |
| `bgprouter_flow_tracked_connections`, `_lost_events_total`, `_export_{packets,records,errors}_total` | `exporter`, when flow export runs |

Interface counters are the raw kernel (or VPP) counters, never reset by `clear counters`.

## Operations

| Command | Shows |
|---|---|
| `show snmp` | Agent state, packet and USM counters, notification receivers, traps sent and failed, the last error |
| `show snmp engineID` | The engine ID, boots and time (for SNMPv3 trap receivers) |
| `show flow monitor [NAME] [cache]` | Monitors, their records, template IDs, exporters, interfaces and records exported; whether conntrack accounting is on; `cache`: up to 200 followed connections |
| `show flow exporter [statistics]` | Destinations, protocol, packets and records sent, send errors |
| `show flow interface` | Interfaces with monitors |
| `show sflow` | sFlow agent: collector, rate, counters, data sources and their samples |

See [operations.md](operations.md#troubleshooting) for the troubleshooting rows. The lab
`lab/monitoring.sh` walks the agent with net-snmp's tools (v2c and v3 authPriv), receives
traps with `snmptrapd`, collects NetFlow v9 and IPFIX with a small collector
(`lab/monitoring/collector.go`) and scrapes `/metrics`. Its header has the two commands that
build the collector and run the lab in a privileged router container (18 checks, about a minute).

## Design notes

- The BER codec, the SNMP and USM messages and the NetFlow/IPFIX encoders are written by
  hand (`snmp_msg.go`, `flow_msg.go`) and use only Go's standard cryptography (HMAC-MD5,
  HMAC-SHA-1, AES). The key localization is checked against RFC 3414's test vectors, and
  the decoders against random input.
- snmpEngineBoots is kept in `/var/lib/bgprouter/snmp-engine`. If the file cannot be
  written, boots start at 1 after every restart, and SNMPv3 managers that cached the old
  time get one `notInTimeWindows` report before they resynchronise.
- Conntrack labels 0 to 127 belong to flow export while a monitor is attached; no other
  part of the router uses them.

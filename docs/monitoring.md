# Monitoring and telemetry

Three ways to watch the router from a network management system, and **alerts** the router
sends itself by webhook and e-mail ([below](#alerts)), and **graphs** of what it recorded
itself, without any other system ([below](#history)); all off until configured:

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
snmp-server enable traps ethernet cfm alarm      ! defects of Ethernet CFM (ethernet-oam.md)
snmp-server enable traps storm-control           ! for "storm-control action trap" (switching.md)
snmp-server trap-source eth0
snmp-server host 192.0.2.50 traps version 2c trapcomm
snmp-server host 192.0.2.51 traps version 3 priv alice udp-port 1162
```

| Command | Meaning |
|---|---|
| `snmp-server community NAME [view VIEW] ro\|rw [ipv6 ACL6] [ACL]` | SNMPv1 and v2c access with the community NAME, from the managers the standard access list ACL (IPv4) and the IPv6 access list ACL6 permit; without a list every address may ask. `ro` reads what VIEW shows (default everything but the access control tables); `rw` may also set the objects of [write access](#snmp-write-access) that VIEW contains. The string travels in clear text: use `rw` only with an access list on a trusted network, or SNMPv3 |
| `snmp-server group NAME v3 noauth\|auth\|priv [context CTX [match exact\|prefix]] [read VIEW] [write VIEW] [notify VIEW] [access [ipv6 ACL6] [ACL]]` | An SNMPv3 group: the least security level its users must use, what they may read, change and be notified of ([views](#snmp-views)), in which [context](#snmp-contexts-one-vrf-per-context), and who may ask. A request below the level is answered with `authorizationError` |
| `snmp-server view NAME OID included\|excluded` | One subtree of a view; repeat with the same NAME for more |
| `snmp-server context NAME`, `snmp context NAME` in a VRF, `snmp mib community-map COMMUNITY context NAME` | Contexts: the MIBs of one VRF |
| `snmp-server user NAME GROUP v3 [auth md5\|sha\|sha-224\|sha-256\|sha-384\|sha-512 PASS [priv aes 128 PASS]]` | An SNMPv3 user: HMAC-MD5-96 or HMAC-SHA-96 authentication (RFC 3414), HMAC-SHA-2 (RFC 7860: `sha-224` HMAC-128-SHA-224, `sha-256` HMAC-192-SHA-256, `sha-384` HMAC-256-SHA-384, `sha-512` HMAC-384-SHA-512) and AES-128 CFB privacy (RFC 3826; the privacy key is localized with the authentication hash and its first 16 bytes used, as net-snmp does). Passwords take 8 to 64 characters; the keys are localized to the engine ID. net-snmp names them `-a SHA-224\|SHA-256\|SHA-384\|SHA-512` |
| `snmp-server engineID local HEX` | The engine ID (10 to 64 hex digits). Without it the router makes one up once (net-snmp's format, `80001f8880` and 8 random bytes) and keeps it in `/var/lib/bgprouter/snmp-engine` with the boot counter |
| `snmp-server location LINE`, `snmp-server contact LINE` | `sysLocation.0` and `sysContact.0`; `sysName.0` is the hostname |
| `snmp-server vrf NAME\|default` | Answer requests only in this VRF, or in the global table; repeat for more ([system.md](system.md#services-in-vrfs)). An extension in the style of IOS XR's `snmp-server vrf` |
| `snmp-server enable traps [snmp [authentication] [coldstart] [linkdown] [linkup] \| bgp \| vrrp \| ipsla \| storm-control \| ethernet cfm alarm]` | Which notifications are sent. Without a keyword: all of them |
| `snmp-server host ADDR [vrf NAME] [traps] version 2c COMMUNITY [udp-port N]` | A notification receiver for SNMPv2c traps (UDP 162 by default) |
| `snmp-server host ADDR [vrf NAME] [traps] version 3 noauth\|auth\|priv USER [udp-port N]` | A receiver of SNMPv3 traps sent as USER at that level. The router is the authoritative engine of its traps, so the receiver needs the user with the router's engine ID (`show snmp engineID`) |
| `snmp-server host ADDR [vrf NAME] informs version 2c COMMUNITY\|3 LEVEL USER [udp-port N]` | A receiver of informs: notifications it acknowledges with a Response. Unanswered ones are sent again after `timeout` seconds, `retries` times, then counted as failed. For SNMPv3 informs the receiver is the authoritative engine: the router discovers its engine ID, boots and time first (an unauthenticated request that draws a Report), localizes USER's keys to it, and keeps it per host; a Report that says the time is off makes it discover again. So on snmptrapd the user is created with snmptrapd's own engine ID (`createUser NAME SHA-256 PASS AES PASS`, no `-e`) |
| `snmp-server inform [retries 0-100] [timeout SECONDS]` | Defaults 3 retries and 15 seconds, as IOS. At most 25 informs wait for an answer at once; more are dropped and counted (`show snmp`) |
| `snmp-server trap-source IFNAME` | The interface whose address the traps come from |

The agent runs when a community or a user exists and listens on UDP 161 (IPv4 and IPv6).
Notifications need neither: as on IOS, `snmp-server host` with a version 2c community and
`snmp-server enable traps` are enough. The community on that line only goes out with the
traps and gives nobody access, and while there is no `snmp-server community` or `user` line
the agent answers no requests and UDP 161 stays closed; `show snmp` says `Notifications only`.
Without `snmp-server enable traps` nothing is sent. Version 3 receivers need the user, and with a
user the agent listens.
Under `input-policy drop` or a WAN zone the firewall opens port 161 (not on `ip nat
outside` interfaces); the access lists of the communities and groups still decide who gets
an answer. A refused community, unknown user or wrong digest counts in `show snmp` and,
with `snmp-server enable traps snmp authentication`, sends `authenticationFailure`.

Not supported: SNMPv1 traps (`version 1`), DES and AES-192/256 privacy, proxy. AES-192/256
for USM exists only as an expired draft (Blumenthal), not an RFC, so it is not implemented.
A `snmp-server host` without `version` is an IOS SNMPv1 receiver and is refused.

### SNMP views

A view is a set of subtrees. Without one nothing is restricted, as before views existed:
a community or group reads everything, and changes nothing.

```
snmp-server view NOC internet included
snmp-server view NOC bgp excluded
snmp-server view PORT2 ifEntry.*.2 included          ! every column of interface 2
snmp-server view PORT2 ifXEntry.*.2 included
snmp-server view DESCR ifAlias included
snmp-server community s3cret view NOC ro 10
snmp-server group OPS v3 priv read NOC write DESCR notify NOC access 10
```

- An OID is written in numbers, or begins with a name: `iso`, `internet`, `mgmt`, `mib-2`,
  `system`, `interfaces`, `ifEntry`, `ifMIB`, `ifXEntry`, `ip`, `ospf`, `bgp`, `snmp`, `host`,
  `private`, `enterprises`, `cisco`, `snmpModules`, `snmpUsmMIB`, `snmpVacmMIB`, `sysContact`,
  `sysName`, `sysLocation`, `ifAdminStatus`, `ifAlias`. `*` stands for any one sub-identifier.
- The rule with the longest OID that matches decides, whatever the order of the lines (RFC
  3415). An object that no rule matches is not in the view.
- What a view hides is answered like an object that does not exist, and a walk steps over it.
- A view that is used but not configured shows **nothing**; `show snmp view` names it.
- Without a `read` view everything is readable except the access control tables
  (SNMP-VIEW-BASED-ACM-MIB, `1.3.6.1.6.3.16`), which list groups, users and views. A view
  that contains them (`iso`, `internet`, `snmpVacmMIB`) shows them. They are read-only:
  `snmpvacm` can list what is there, the configuration is where it changes. Communities
  appear in them as `community1`, `community2`, never with their string.
- Without a `write` view a group changes nothing. Without a `notify` view its users'
  receivers get every enabled notification; with one, only those whose own OID and all of
  whose objects are in the view (`linkDown` carries `ifIndex`, `ifAdminStatus` and others).
  The receivers of SNMPv2c notifications have no group and no filter.
- A group has one line without a context, and one per context and level. Of the lines that
  match a request the exact context wins over a prefix, then the longer prefix, then the
  highest level the request reaches.

### SNMP contexts: one VRF per context

```
vrf definition blue
 snmp context cust-blue
snmp-server context cust-blue
snmp-server community bluecomm ro
snmp mib community-map bluecomm context cust-blue
snmp-server group BLUE v3 auth context cust-blue
snmp-server user bob BLUE v3 auth sha bobpass1234
```

`snmpwalk -v3 -n cust-blue -u bob ...` and `snmpwalk -v2c -c bluecomm ...` then see VRF
blue only: its interfaces and their addresses, the number of its routes, its BGP neighbors
and its OSPFv2 instance, with the router's `system` group and engine ID. Resources, the
agent's counters and the access control tables are not in it.

- A context that no VRF names shows only the `system` group.
- A user reaches a context only if his group has a line for it (`context cust-blue`, or
  `context cust- match prefix`); otherwise the answer is `authorizationError`. A line
  without `context` is for the default context, which shows the whole router.
- Once a context is configured, a request that names an unknown one draws a report
  (`snmpUnknownContexts`). Without any configured context, names are ignored as before.
- `ifIndex` values are the kernel's, the same in every context.

### SNMP write access

`rw` communities and groups with a `write` view may set:

| Object | Configuration line |
|---|---|
| `sysContact.0`, `sysLocation.0` | `snmp-server contact`, `snmp-server location` |
| `sysName.0` | `hostname` (one label of letters, digits and hyphens) |
| `ifAdminStatus.N` | `shutdown` (2) and `no shutdown` (1); `testing` is refused |
| `ifAlias.N` | `description`, up to 64 characters |

Nothing else is writable: another object answers `notWritable`, one outside the write view
`noAccess`, an interface that does not exist `noCreation`.

A SET is a configuration change like one from the CLI: it is checked, applied by the
reconciler, recorded in the archive with source `snmp` and user `snmp:NAME` (`show
archive`), and **not saved** until `write memory`. All variables of a request take effect
together or none does. While somebody holds the configuration lock, or a confirmed commit
is on trial, it answers `resourceUnavailable`. Setting the value an object already has
changes and records nothing.

- Text is printable ASCII on one line, without blanks at the ends or two in a row; anything
  else is `wrongValue`. A line break can therefore not smuggle in another command.
- An interface that is not in the configuration can be set only if it is a port of the
  router. In a VRF's context only that VRF's interfaces can be set, and the `system` group
  not at all.
- A manager whose own path leads through the interface it shuts loses the router, as with
  the CLI. There is no confirmed commit over SNMP.
- SNMPv3 accepts a captured request again for up to 150 seconds (RFC 3414's time window).
  Repeating a SET sets the same value again. Use `priv`, and restrict the source.
- At most four SETs of one socket are at work at once; more are dropped and the manager
  asks again.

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
| SNMP-VIEW-BASED-ACM-MIB | `vacmContextTable`, `vacmSecurityToGroupTable`, `vacmAccessTable`, `vacmViewTreeFamilyTable`, `vacmViewSpinLock`, read-only and only through a view that contains them |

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

## Alerts

The router tells you when something goes wrong, and when it is over, with an HTTP POST to
a webhook (chat, incident or home automation services) or by e-mail:

```
call-home
 sender from router@example.com
 mail-server mail.example.com priority 1 username router password S3cret
 profile CHAT
  destination address http https://hooks.example.com/services/T000/B000/XXXX
  body {"text":"$text"}
  subscribe-to-alert-group all severity warnings
  subscribe-to-alert-group configuration
 profile NOC
  destination address email noc@example.com
  subscribe-to-alert-group bgp
  subscribe-to-alert-group wan severity errors
```

Then `call-home test` sends a message to every active profile at once and prints what each
destination answered. `show call-home` shows the state, `show call-home alerts` what is
wrong now, `show call-home history` the last 200 alerts and messages.

**Why `call-home`.** IOS has no command for webhook alerts. Its Call Home feature is the
nearest: profiles with HTTP and e-mail destinations, `mail-server` with priorities,
alert groups with severities, a rate limit and a test command. The keywords above are IOS
XE's. Differences: the messages are ours, not Cisco's XML, and nothing is ever sent to
Cisco or anyone else you did not configure; `service call-home` is not needed, a profile
with a destination and a subscription is enough; `rate-limit` counts messages per hour, not
per minute; the alert groups are the router's. `hold-time`, `group-delay`, `threshold`,
`exclude`, `trustpoint`, `destination http-header`, `destination token`, `content-type`
and `body` are extensions. The event manager ([system.md](system.md#event-manager)) remains
the tool for *doing* something about an event.

### What is reported

| Alert group | Problem and recovery | Severity |
|---|---|---|
| `bgp` | A session that is not established, in the default instance and every VRF (not neighbors that are `shutdown`). A dynamic neighbor counts once it has been up | errors |
| `igp` | An OSPF, OSPFv3, IS-IS, EIGRP or Babel adjacency that was up and is lost, as long as the protocol is still configured on the interface; also when the interface loses its link, but not when it is `shutdown`. `OSPFv3-IPv4` is the IPv4 address family of `router ospfv3`, `EIGRP-IPv6` is EIGRP for IPv6. RIP has no adjacencies | errors |
| `interface` | A configured or physical interface that was up and goes down or disappears. `shutdown` is not a problem, and a port that never had a link is not reported | warnings |
| `wan` | A `wan uplink` that fails its checks; without multi-WAN, a WAN port without a DHCP lease | errors; critical when no uplink is left |
| `vrrp` | Each change to or from master, and faults (single events); split brain (problem) | notifications; fault errors; split brain critical |
| `track` | A `track` object that is down, and with it its `ip sla` operation | warnings |
| `ip-sla` | A [reaction](policy-routing.md#reactions) of an `ip sla` operation with a trap action occurred or cleared (single events) | warnings; informational when it clears |
| `environment` | A file system or memory at 90 % or more, a temperature at its sensor's own limit (85 C if it has none) | warnings; critical from 97 % or at the sensor's critical limit |
| `certificate` | A trustpoint's certificate or CA certificate that expires within 30 days. One that ACME renews by itself (`auto-enroll`) counts only when its renewal is well overdue: less than a sixth of its lifetime is left | warnings; critical when expired |
| `component` | A part of the router that fails and is being restarted | errors |
| `configuration` | The running configuration was changed, by whom, or rolled back (single event) | notifications |
| `login` | A source or user locked out after failed logins (single event) | warnings |
| `system` | The router started (single event) | notifications |
| `syslog pattern "RE"` | A line of the router's log that matches the regular expression: for anything the other groups lack | the line's |

`subscribe-to-alert-group all` takes every group but `syslog`; a line for one group
overrides `all` for it. `severity LEVEL` takes that level and worse (`emergencies` ...
`debugging`, as in `logging`); the default is `notifications`, for `syslog`
`informational`. `threshold disk|memory|temperature|certificate N` changes the limits. A
value must fall a little below its limit (3 percentage points, 5 C) to be good again.
`exclude GROUP OBJECT` silences an object, named as in `show call-home alerts`; `*` and `?`
are wildcards: `exclude interface eth3`, `exclude bgp 10.9.*`, `exclude environment disk:/mnt/*`.
An object in a VRF is `NAME@VRF`.

### How many messages

- A problem is reported after it has lasted `hold-time` (default 30 seconds, 0-3600), with
  the time it *started*. What is over sooner is not reported. The recovery must last as
  long. A BGP neighbor, uplink or track that has not been up yet, after a restart or when
  it is new, gets at least 2 minutes.
- Something that goes down 5 times in 10 minutes is reported once as *flapping*, even if
  no single outage lasts `hold-time`.
- Each further problem of the same object doubles the quiet time before its recovery is
  believed, up to 30 minutes, until an hour has passed without a problem. A link that goes
  down and up every minute for a day gives a handful of messages, and the recovery says how
  many interruptions there were. Repeated single events are gathered the same way.
- Alerts wait `group-delay` (default 10 seconds) for others and leave in one message, up
  to 50 in each.
- Each destination gets at most `rate-limit` messages an hour (default 60, 1-3600), 10 of
  them at once. What exceeds that is not lost: it goes into the next message.

### When the way out is down

Alerts wait in memory for a destination that cannot be reached, up to 200 for each, and are
tried again after 10 seconds, doubling to 5 minutes, and at once when an uplink, interface,
session or track recovers. So the outage of the only uplink is reported when it is over,
with the time it began and a line that says how late the message is. When more than 200
wait, the oldest are dropped and the next message says how many. A message the server
*refuses* (HTTP 3xx and 4xx except 408 and 429, SMTP 5xx) is given up after 5 attempts, so that one bad
message does not block the rest; `Retry-After` is honoured.

A message can arrive twice when the answer to the first attempt was lost; each alert has an
`id` that stays the same. Queue, history and what was reported live in memory: they
survive configuration changes and `reload` of the router's configuration, but not a restart
of the daemon or the machine. After one, what is still wrong is reported again. **A router
that is dead or cut off for good cannot say so**: watch its reachability from outside too.

### Webhooks

`destination address http URL` takes one `http://` or `https://` URL per profile. Without
`body` the router posts this document:

```json
{"router":"edge1","time":"2030-01-01T12:00:41Z","profile":"NOC","status":"problem","severity":"errors",
 "subject":"[edge1] PROBLEM: BGP neighbor 192.0.2.1 is down: hold timer expired",
 "text":"2030-01-01 12:00:01 UTC PROBLEM errors: BGP neighbor 192.0.2.1 is down: hold timer expired\n",
 "alerts":[{"id":"t1x2y3-7","group":"bgp","object":"192.0.2.1","severity":"errors","status":"problem",
            "time":"2030-01-01T12:00:01Z","text":"BGP neighbor 192.0.2.1 is down: hold timer expired"}]}
```

`status` is `problem`, `recovered` (every alert in it is a recovery) or `event`. Alerts have
`since`, `duration_seconds` and `count` when they apply, and `vrf` and `interface`.

`body LINE` replaces the document for services with a format of their own. These are
filled in, quoted for JSON unless `content-type` is another type (write the quotes around
them yourself): `$text` (all alerts, one line each), `$subject`, `$status`, `$severity`,
`$count`, `$hostname`, `$time`, `$group` and `$object` (of the most severe alert), `$token`,
and `$alerts`, the JSON array. `$$` is a dollar sign. Examples, by the format each service
documents (the lab checks the substitution, not these services):

| Service | Lines in the profile |
|---|---|
| Slack, Mattermost, Rocket.Chat incoming webhook | `body {"text":"$text"}` |
| Discord webhook | `body {"content":"$text"}` (a message has at most 2000 characters: prefer `$subject` where many alerts come together) |
| Telegram bot | `destination address http https://.../botTOKEN/sendMessage` and `body {"chat_id":"-100123","text":"$text"}` |
| ntfy topic | `content-type text/plain` and `body $text` |
| Gotify | `destination http-header X-Gotify-Key KEY` and `body {"title":"$subject","message":"$text"}` |
| A service with a bearer token | `destination http-header Authorization Bearer TOKEN` |
| A service with the key in the document | `destination token KEY` and `body {"key":"$token","summary":"$subject"}` |

The URL's path, header values and the token are secrets: `show running-config` prints
`https://hooks.example.com/********`, and they are removed from error texts. Put a key into
`destination token`, not into `body`, which is shown. Redirects are not followed.

### E-mail

`destination address email ADDRESS` may be repeated (20). `mail-server HOST priority N`
names a server; several are tried in order of priority. `secure starttls` is the default
(port 587): without STARTTLS on offer nothing is sent. `secure tls` is TLS from the start
(port 465). `secure none` (port 25) is for a relay in your own network and refuses a
password. `port` changes the port. PLAIN and LOGIN authentication are supported; services
that ask for OAuth usually offer an application password. `sender from` sets the sender
(default `router@HOSTNAME`), `sender reply-to` the reply address.

### Certificates, VRF, source

HTTPS and SMTP servers are verified against the system's CA certificates (the VM images and
the container image have them); `trustpoint NAME` adds the CA of a trustpoint
([pki.md](pki.md)) for a server with a private one. There is no way to switch the check
off. `vrf NAME` makes the connections and the name lookup in a VRF, `source-interface IF`
uses that interface's address.

### How it works

`callhome_collect.go` reads the state once a second (environment every 30 seconds,
certificates hourly) into a list of conditions, good or bad. Alerts follow state and not
log lines because state has an end: that gives recoveries, and forgets what is removed from
the configuration. Only what has no state is reported by the code that logs it
(configuration, login, VRRP transitions). `callhome_engine.go` decides what becomes a
message; it runs on the times it is given, so its tests simulate a day in milliseconds.
`callhome_send.go` delivers, each destination on its own, so that a silent one delays no
other. Alerts are independent of the event manager's applets and of SNMP traps, which read
the same sources. On VPP the messages leave through the kernel's sockets like all
management traffic ([vpp.md](vpp.md)); a crash of VPP itself is reported once it forwards
again. The link state of a VPP port is that of its Linux mirror: the `interface` group
depends on VPP passing a lost carrier on to it, which the lab, with virtual ports, does not
check. Lost sessions, adjacencies and uplinks over such a port are reported in any case.

## History

```
history
```

The router records its own traffic, load, sessions and probes in memory and shows them as
graphs: in the web UI (tab **History**) and as text with `show history`. It answers "what
happened last night" on a router that sends its counters nowhere. For more than a month,
or for many routers in one place, use [Prometheus](#metrics) or [SNMP](#snmp).

### What is recorded

Every ten seconds, in the global table and every VRF:

| Metric | Object | Value |
|---|---|---|
| `rx-bps`, `tx-bps`, `rx-pps`, `tx-pps` | interface | Bits and packets per second |
| `errors`, `drops` | interface | Input and output errors, and drops, per second |
| `cpu`, `memory` | | Percent in use |
| `conntrack` | | Tracked connections |
| `temperature` | sensor (`chip/name`) | Degrees C, read every 30 seconds |
| `bgp-up` | neighbor | 1 while the session is established |
| `bgp-prefixes` | neighbor | Prefixes received |
| `adjacencies` | `ospf`, `ospfv3`, `isis` | Neighbors up |
| `routes` | table | Selected routes |
| `sla-rtt`, `sla-loss` | `ip sla` operation | Round trip time in ms, failed probes in percent |
| `uplink-up` | `wan uplink` | 1 while the uplink is healthy |
| `dhcp-leases` | pool | Active DHCPv4 leases |

Latency and loss of a WAN uplink are those of the `ip sla` operation its `track` object
watches; the graph names the uplink. Between two probes the last result stands, so an
operation that runs once a minute gives a line and not a row of dots.

Changes of state (a link, a BGP session, a probe, an uplink, the start of the recording, the
clock set back) are kept as well, the last 1000 of them, and marked in the graphs. They are
found by comparing two readings: the time is right to ten seconds, and a session or link that
went down and came back in between is reported as *went down and up*.

Not recorded: the loopback `lo`, the internal devices of VRFs and pseudowires, and packets a
firewall rule dropped (`show access-lists` counts those).

### Resolution and memory

| One value every | Kept for |
|---|---|
| 10 seconds | 1 hour |
| 1 minute | 1 day |
| 10 minutes | 31 days |

The coarser levels hold the average **and** the highest ten-second value of each step, so a
short peak is still there after a week. Each value takes two bytes and is right to 0.05 %.
Memory is fixed: **24.3 KB for a series**, whatever it holds and however long the router
runs.

`max-series` bounds it: 1000 series by default, 24 MB. An interface has six series. A
router with 100 interfaces has 604 (14.7 MB). When the limit is reached, a series that has
had no values for ten minutes (a removed interface) makes room; otherwise the new one is not
recorded and `show history` says how many are left out. Configured interfaces go before
others, and the router's own values and sessions before interfaces. A series without values
for 31 days is forgotten.

| With 100 interfaces (604 series) | Measured on a Ryzen 7 5800X |
|---|---|
| Reading and storing, every 10 s | 0.8 ms (0.01 % of one core) |
| Writing the file, once per `save-interval` | 50 ms |
| A graph of one interface over a month | under 0.1 ms |

`BenchmarkHistoryRecord`, `...Save` and `...Query` measure it again. The first figure leaves
out the kernel's own work for `/proc/net/dev`. On VPP, `vppctl show interface` runs once per
reading.

### Settings

```
history
 max-series 2000                 ! 50 to 10000, default 1000
 save-interval 360               ! minutes, 30 to 10080; default: never written to disk
 exclude interface veth*         ! repeatable; * and ? match
```

**Disk.** Without `save-interval` nothing is written, and a restart loses the history. With
it, the whole history is written every so many minutes and once more at an orderly stop or
upgrade, compressed, to `/var/lib/bgprouter/history.db`. The file is replaced atomically: a
power cut leaves the old one, and costs what was recorded since. Each save rewrites the
file, at most the memory in use and usually much less; at the largest, 1000 series every 6
hours are about 100 MB a day. On a USB stick or SD card, choose a long interval or none.
A file that is damaged is refused with a warning, and the recording starts empty.

Never recorded: `lo`, the devices the router keeps for itself (VRF bridges, pseudowires) and
the fallback devices of the kernel's tunnel modules (`gre0`, `sit0`, `ip6tnl0`...).

`no history` stops the recording and frees the memory. The file, if there is one, stays, and
is read when `history` with `save-interval` comes back; `clear history` deletes both.

### Gaps

Nothing recorded is not the same as zero, and is shown as a gap: the line ends, the
background is gray, and the text graph has a dot. There is a gap while the router was off,
while an interface did not exist, for the round trip time while no probe is answered, and for
the ten seconds in which counters started again (a device made anew, a restart of VPP, a
port that moved between VPP and the kernel). A restarted counter is never a spike.
`clear counters` does not touch the history.

**The clock.** Values are stored by time of day. Set back by up to ten minutes, the clock
overwrites that time again. A router without a battery-backed clock starts in the past until
NTP answers: when the clock is more than ten minutes behind the newest values, or jumps ahead
by more than a day, nothing is recorded for up to 15 minutes, so that a wrong clock does not
cost what was saved (`show history` says *Waiting*). After that the clock is believed.

### Looking at it

The **History** tab of the web UI (`ip http server`; privilege 1 is enough) has a choice of
time range, kind, VRF and object. Pointer, touch or arrow keys read a value, *Table* lists
them all, and state changes are marked. It loads nothing from elsewhere.

On the CLI (`last` takes a number with `m`, `h`, `d` or `w`; the default is an hour). This is
the lab: the recording had just started, 35 seconds of traffic came in on `eth1`, and
later two links were cut for 20 seconds:

```
router# show history interface eth1 last 10m
GigabitEthernet0/0/1: Input rate (to the neighbor), last 10m
      10 M |
           |
       8 M |                                                       ##
           |                                                       ###
       6 M |                                                      ####
           |                                                      ####
       4 M |                                                      ####
           |                                                      ####
       2 M |                                                      ####
           |............................................          ####
           ++---------+---------+---------+---------+---------+---------
            17:06     17:08     17:09     17:11     17:13     17:14
            # = average   * = maximum   . = no data   1 column = 10 s
            last 204 bit/s, average 1.78 Mbit/s, lowest 204 bit/s, maximum 8.11 Mbit/s
...

router# show history events
Time                 Kind    VRF  Change
2026-12-22 17:13:35  start   -    The recording started, version 0.3.0
2026-12-22 17:16:40  bgp     -    BGP neighbor 10.1.0.2 is down
2026-12-22 17:16:40  uplink  -    WAN uplink ISP1 is down
2026-12-22 17:16:40  link    -    Interface GigabitEthernet0/0/1 is down
2026-12-22 17:16:40  link    -    Interface GigabitEthernet0/0/4 is down
2026-12-22 17:16:49  ip-sla  -    IP SLA 1 (icmp-echo 203.0.113.1, uplink ISP1) is down
2026-12-22 17:17:00  bgp     -    BGP neighbor 10.1.0.2 is up
2026-12-22 17:17:00  ip-sla  -    IP SLA 1 (icmp-echo 203.0.113.1, uplink ISP1) is up
2026-12-22 17:17:00  uplink  -    WAN uplink ISP1 is up
2026-12-22 17:17:00  link    -    Interface GigabitEthernet0/0/1 is up
2026-12-22 17:17:00  link    -    Interface GigabitEthernet0/0/4 is up

router# show history bgp 192.0.2.1 last 1d     ! session and prefixes
router# show history ip-sla 1 last 7d          ! round trip time and loss
router# show processes cpu history             ! 10 minutes, an hour, 72 hours, as on IOS
```

The API is `GET /api/history/data` ([cli-reference.md](cli-reference.md#http-api)), which
gives the numbers to scripts.

### How it works

`history.go` holds the store: round-robin levels indexed by time, one array per series and
level, so that a value needs no timestamp. A value is an unsigned 16-bit floating point
number (6 bits of exponent, 10 of mantissa), 0 meaning nothing recorded; temperatures are
stored with an offset of 100. `histClock` decides whether the clock can be believed.
`history_collect.go` reads the values: interface counters from `/proc/net/dev` in one read or
from VPP, prefixes from the counter of `maximum-prefix` instead of a walk through the table.
`history_file.go` is the file: a header, the series and the events, compressed, with a
checksum over the content. `history_unit.go` has the unit `history`, which is changed in place,
and the API; `webui/history.js` draws the graphs. The lab is `lab/history/verify.sh`.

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
change restarts the agent (sequence numbers start again, which collectors accept). Pseudowire and
EVPN frames that XDP takes off an MPLS core interface are not sampled there
([l2vpn.md](l2vpn.md#the-hook-of-the-decapsulation)).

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
| `bgprouter_bgp_neighbor_slow` (1 while a [slow peer](routing.md#slow-peers)), `_queue_bytes` | `vrf`, `neighbor`, `remote_as`; while slow peer handling is configured or messages wait |
| `bgprouter_bgp_neighbor_up`, `_state` (1 idle .. 6 established), `_messages_{received,sent}_total`, `_prefixes_{received,sent}` | `vrf`, `neighbor`, `remote_as`, `family` |
| `bgprouter_ospf_neighbor_full`, `_state` (1 down .. 8 full) | `version` (2 or 3), `neighbor`, `interface`; `address_family="ipv4"` for OSPFv3 neighbors of the IPv4 family |
| `bgprouter_isis_adjacency_up` | `system`, `interface`, `level` |
| `bgprouter_babel_neighbor_up`, `bgprouter_babel_neighbor_cost`, `bgprouter_babel_neighbor_rtt_seconds` | `vrf`, `neighbor`, `interface` |
| `bgprouter_rib_routes` | `vrf`, `protocol` (selected routes) |
| `bgprouter_conntrack_entries`, `bgprouter_conntrack_max` | |
| `bgprouter_cgnat_subscribers`, `_port_blocks`, `_port_blocks_used`, `_refused_total`, `_exhausted_total` | `pool`: [carrier-grade NAT](cgnat.md). Alert when `_refused_total` grows |
| `bgprouter_cgnat_log_lost_total` | log records dropped |
| `bgprouter_ptp_aligned`, `_sets_system_clock`, `_offset_seconds`, `_path_delay_seconds`, `_master_changes_total` | [PTP](ptp.md), when configured; offset and delay while a master is followed |
| `bgprouter_ptp_clock_steps_total`, `_masters_refused_total` | `clock` (`system`, `ptp0`). Alert when `_masters_refused_total` grows: a master is wrong, or this router |
| `bgprouter_dhcp_leases` | `pool` (active DHCPv4 leases) |
| `bgprouter_load_average`, `_cpu_utilization_percent`, `_memory_{total,available}_bytes`, `_process_heap_bytes`, `_goroutines`, `_system_uptime_seconds`, `_filesystem_{size,free}_bytes` | `minutes`, `mount` |
| `bgprouter_snmp_{requests,bad_community,usm_errors,traps_sent,trap_errors}_total` | when the agent runs |
| `bgprouter_address_list_entries`, `_ranges`, `_last_success_timestamp_seconds`, `_failures_total` | `list`, `family` (`_ranges`): address lists fetched from URLs. Alert on an old `_last_success` |
| `bgprouter_dns_blocklist_names`, `_blocked_total`, `_last_success_timestamp_seconds`, `_failures_total` | `list`: [DNS blocklists](dns.md#blocklists) |
| `bgprouter_dns_filter_queries_total`, `_blocked_total`, `_paused` | `filter`: DNS filters |
| `bgprouter_flow_tracked_connections`, `_lost_events_total`, `_export_{packets,records,errors}_total` | `exporter`, when flow export runs |
| `bgprouter_application_bytes_total`, `bgprouter_application_packets_total` | `interface`, `application`, `direction` (`in`, `out`): interfaces with `ip nbar protocol-discovery` ([nbar.md](nbar.md)), read every 30 seconds |
| `bgprouter_utd_up`, `_restarts_total`, `_memory_bytes`, `_signatures`, `_alerts_total`, `_drops_total`, `_traffic_bytes_total`, `_inspected_bytes_total`, `_missed_bytes_total` | [Intrusion detection](intrusion-detection.md), when configured. Alert when `_up` is 0 for longer than the signatures take to load |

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
| `show call-home` | Alerts: settings, profiles with what is missing in them, and per destination messages sent, queued, failed and the last error |
| `show call-home alerts` | What is wrong now: *reported*, *recovering* (good again, waiting to be sure) or *pending* (waiting for `hold-time`) |
| `show call-home history` | The last 200 alerts and the messages that carried them, with attempts and result |
| `show history` | What is recorded, memory, last save; `show history interface IF`, `cpu`, `bgp`, `ip-sla` ... draw graphs ([above](#looking-at-it)) |
| `call-home test [profile NAME] [message TEXT]` | Sends a test message now, past queue and rate limit, and prints each destination's answer |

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

# Configuration reference

The router reads one configuration file (`-config`, default `/etc/bgprouter/config.json`).
The file can be **IOS-style text** or **JSON**; a file starting with `{` is read as JSON.
Both formats describe the same model and go through the same validation.
`show running-config` always prints IOS text.

## Applying changes

| How | What happens |
|---|---|
| `configure terminal` in the CLI | Changes apply to the running router. Use `write memory` to save them to disk. |
| Save in the web UI, `POST /api/config` | The whole configuration is validated and written; the old file is kept as `<config>.bak`. |
| `SIGHUP` | Reloads the file from disk. |
| `configure replace`, `rollback configuration`, `copy FILE running-config` | Another configuration, an archived revision, or lines from a file; see [config-management.md](config-management.md). |

Every change is kept as a revision in the archive, with who made it and when, so it can be
compared and rolled back. Files are written atomically: a crash or power cut leaves the old
file or the new one. If the startup configuration does not load at boot, the router starts
the last configuration known to work and says so. See
[config-management.md](config-management.md) for the archive, confirmed changes, locks,
backups and secrets.

A change touches only the part it concerns: sessions, adjacencies and routes elsewhere are
left alone. A change that fails is refused and the previous configuration stays. See
[reconfiguration.md](reconfiguration.md) for what each change interrupts.

To collect lines and apply them as one change, turn on commit mode:

```
service commit-mode
```

`configure terminal` then builds a candidate that `commit` applies; see
[commit mode](reconfiguration.md#commit-mode). It is off by default.

In `configure terminal`:
- Commands may be abbreviated (`int`, `nei`).
- `?` shows help and Tab completes.
- `no <command>` removes a setting. Free text may be repeated in full or left out:
  `no description` and `no description uplink to core` both remove a description.
  The line may also be given as it was typed where the router shows it differently:
  `no ip route 10.0.0.0/24 10.1.1.1` removes `ip route 10.0.0.0 255.255.255.0 10.1.1.1`.
  Removing some settings takes with it the lines that would otherwise bring it back:
  - `no router ospf N` (the last OSPF process) removes every interface `ip ospf ...`
    line, as IOS does; `no ipv6 router ospf N` likewise removes `ipv6 ospf ...` lines, and
    `no router isis` the `ip router isis`, `ipv6 router isis` and `isis ...` lines.
  - `no ip router isis` on an interface removes its `isis ...` lines, which would keep
    IS-IS running there.
  - `no zone security Z` removes `zone-member security Z` from the interfaces.
  - `no crypto pki trustpoint NAME` removes `crypto pki certificate chain NAME`.
  - `no lldp run` removes `lldp timer` and `lldp holdtime`; `no spanning-tree mode`
    removes the other global `spanning-tree` lines. Both would turn the feature back on.
  - `no neighbor A.B.C.D remote-as N` removes the neighbor: every line about it, in the
    address families too. A peer group keeps its other lines.
  - A BGP line is removed where it was typed, also when it is shown in another block. For
    example `redistribute connected` typed directly under `router bgp` is shown under
    `address-family ipv4 unicast`, and `no redistribute connected` works in both places.
  - `no neighbor GROUP peer-group` removes every line about the group and the memberships, in a
    VRF from the VRF's IPv4 and IPv6 address families.

  Some lines are implied by others and stay: `switchport mode access` while
  `switchport access vlan N` is set, `ip ospf N area 0` while another `ip ospf` setting
  or `passive-interface` names the interface, and `address-family ipv4 unicast` under
  `router bgp` while `bgp default ipv4-unicast` activates neighbors there. `no neighbor X
  activate` is itself a setting (an explicit deactivation, see
  [address-family activation](#bgp-address-family-activation)).
- `no ip multicast-routing [vrf NAME]` is refused while an `ip pim` or `ip igmp` line is
  configured in that table, because those lines turn multicast routing on by themselves; remove
  them first. The lines of an interface belong to its VRF if that has `ip multicast-routing vrf
  NAME`, else to the default table.
- A WireGuard mesh key rotation (`next-identity key` and `next-certificate`) is held
  until both lines are there, like the PPPoE client below. With `shared-secret` the first is enough.
- `show privilege` prints the session's privilege level, as on IOS.
- A command from an enclosing mode leaves the sub-mode, as on IOS.
- Interactive edits normally apply immediately. For a new [PPPoE client](#pppoe),
  the CLI holds the partial settings until it has both the source interface and
  CHAP username. Leaving the block with either missing triggers validation.
  The CLI reports rejected edits and restores the previous configuration.
- `end`, `exit` (at the top level) and Ctrl-Z only leave the mode. If the running
  configuration differs from the saved one, a note says to use `write memory`.
- `default COMMAND` takes a command back as if it had never been typed. For most commands
  that is `no COMMAND`; where `no` is a setting of its own (`no cdp enable`), it removes
  either form. The word cannot be abbreviated.
- `do write memory` (or `do write`) saves from inside configuration mode; other `do`
  commands see everything entered so far.
- Pasted input is applied in one go once the pasted lines have been read, and so is a
  script (`bgprouter cli -c ...`, piped input), so a paste is one change. If the router
  refuses the batch, the lines are replayed one at a time to find and report the bad one.
- A process can be turned on without configuring anything under it: `router bgp 65000`,
  `router ospf 1`, `ipv6 router ospf 1`, `router isis` (idle until a `net` is set), `bfd`,
  `vrf definition NAME` are kept when the mode is left empty.

### Configuration archive and locking

```
archive
 path /var/lib/bgprouter/revisions   ! default: "archive" next to the configuration file
 maximum 50                          ! revisions kept, 1-1000 (default 100)
configuration mode exclusive         ! every configure terminal session takes the lock
```

The archive is always on: the settings only move it or change how many revisions it keeps.
A smaller `maximum` removes the oldest revisions at the next change; the newest saved revision
and the one a change on trial goes back to are never removed. A new `path` starts using that
directory (revisions already there are read); the old one is left as it is. `no archive`
and `no configuration mode exclusive` go back to the defaults. See
[config-management.md](config-management.md).

Remote backups: a `path` that is a URL is where copies of the running configuration go; a
`path` that is a directory stays the local revision store, and both may be given.

```
archive
 path scp://backup@192.0.2.10/srv/cfg/$h-$t                  ! or sftp://
 path https://bk:PASSWORD@backup.example.net/cfg/$h-$t.cfg vrf mgmt include-secrets
 write-memory          ! upload a copy at every "write memory"
 time-period 1440      ! and every 1440 minutes (1-525600) when the configuration changed
```

The URL names a file: `$h` is replaced by the host name and `$t` by the UTC time
(`20261219-100203`); a name without either gets `-$t` appended. `http`/`https` upload with
PUT (basic authentication from the URL, certificates checked against the system roots, no
redirects); `scp`/`sftp` run the system's OpenSSH client in batch mode with root's SSH keys
(a password is refused), learning the server's host key at the first upload
(`StrictHostKeyChecking=accept-new`). `vrf NAME` uploads through a VRF. Copies are redacted
(`********`) unless `include-secrets` is given; the HTTP password is itself a secret and
hidden in `show running-config`. Only one URL `path` is kept (the last). `write-memory` and
`time-period` need a URL `path`; nothing is uploaded without one. `archive config` (exec)
uploads a copy at once. Each `path`, `write-memory` and `time-period` line has a `no` form.

## Global settings

```
hostname NAME
router-id A.B.C.D                 ! required; used by every protocol
ip routing | no ip routing        ! IPv4 forwarding (plus "ipv6 unicast-routing")
no fib-install                    ! compute routes, do not program the kernel
api socket PATH                   ! Unix socket of the local API (default /run/bgprouter/api.sock)
api listen ADDR:PORT              ! obsolete: accepted and ignored, the API has no TCP listener
ip http server ADDR:PORT          ! web UI
ip http secure-server             ! serve it over HTTPS (self-signed certificate, kept)
ip http secure-trustpoint NAME    ! or: the certificate of a PKI trustpoint (see "PKI" below)
username NAME secret PASSWORD     ! web UI login, required; stored as a $6$ hash
```

Define the `username` first, then `ip http server`: a server that is not on loopback is
refused without a user. Users without a server are accepted and kept, also after
`no ip http server`; nobody can log in with them until there is a server. The other `ip http` lines
need the server.

Forwarding is on by default when the configuration has a WAN, a DHCP server or a firewall,
and otherwise off. Off means the router leaves the kernel's forwarding settings as they are:
it does not turn forwarding off at boot, and when forwarding is turned off while running (with
`no ip routing`, or by removing the last of those features), it restores the values the
system had before the router turned forwarding on. `ip routing` that you configured is
not affected by those features: it stays in the configuration, and forwarding stays on,
when the last of them is removed.

`system mode maintenance` moves traffic to other routers before an upgrade, and `no system mode
maintenance` takes it back. It is one line; no other setting changes. JSON: `system.maintenance`. See
[live-upgrade.md](live-upgrade.md#a-new-kernel-with-two-routers).

`hostname` is also set in the kernel and in `/etc/hostname` (see [system.md](system.md#host-name)).

## System: clock, NTP, logging, users and management access

All of these are explained in [system.md](system.md); nothing here is on until configured.

```
clock timezone Europe/Berlin           ! or: clock timezone CET 1 0 (fixed offset)
ip domain lookup                       ! manage /etc/resolv.conf and /etc/hosts for the router itself
banner motd ^CAuthorised access only^C ! also: banner login (SSH pre-login), banner exec (CLI start)
ntp server 192.0.2.10 prefer iburst    ! [vrf NAME] HOST [key N] [prefer] [iburst] [version 3|4]
ntp server vrf mgmt 10.99.0.5 minpoll 5 maxpoll 8 source eth2
ntp source Loopback0
ntp authentication-key 1 sha256 KEY    ! md5 | sha1 | sha256
ntp trusted-key 1
ntp authenticate                       ! only authenticated servers
ntp access-group serve-only 10         ! serve time to the clients ACL 10 permits
ntp vrf mgmt                           ! ... only in this VRF; repeatable, "default" is the global table
ntp master 8                           ! serve time even when not synchronised
no ntp update-clock                    ! measure only, never change the clock
clock protocol ptp                     ! PTP sets the system clock (below); clock protocol ntp is the default
logging console warnings               ! emergencies alerts critical errors warnings notifications informational debugging
logging buffered 65536 informational
logging trap notifications
logging facility local5
logging source-interface eth1
logging host 192.0.2.20
logging host ipv6 2001:db8::20 transport tcp port 6514
logging host vrf mgmt 10.99.0.6 transport udp port 1514
logging level bgp debugging            ! per subsystem
logging persistent url /var/log/bgprouter size 10485760 filesize 1048576
username viewer privilege 1 secret PASSWORD   ! web UI user, read only below 15
username ops ssh privilege 1           ! CLI privilege of an SSH user
username olga ssh view OPERATOR        ! SSH user in a parser view (docs/roles.md)
username peter view OPERATOR secret PW ! web login in a parser view
enable secret PASSWORD                 ! for "enable"; also: enable secret level 7 PASSWORD
privilege exec all level 7 clear ip bgp ! gives commands to levels below 15, or takes them away
ip http access-class 10                ! web UI: standard ACL; ip http access-class ipv6 NAME
ip http vrf mgmt                       ! web UI only in this VRF; repeatable, or "default"
line vty 0 4
 access-class 10 in                    ! SSH logins; ipv6 access-class NAME in
 exec-timeout 10 0                     ! minutes seconds; 0 = never
line console 0
 exec-timeout 5
logging host 192.0.2.21 transport tls ca-file /etc/ssl/syslog-ca.pem   ! RFC 5425, port 6514
logging host 192.0.2.22 transport tls trustpoint LOGS   ! CA and client certificate from a PKI trustpoint
service timestamps log datetime msec localtime show-timezone       ! or: uptime [msec]; also "debug"
security passwords min-length 12       ! new web and SSH secrets
login block-for 300 attempts 3 within 60   ! web UI: refuse a source after 3 failures in 60 s
line vty 0 4
 session-limit 4                       ! concurrent SSH users' CLI sessions (root never refused)
watchdog timeout 60                    ! [device /dev/watchdogN] keep the watchdog fed while healthy
kron policy-list NIGHTLY
 cli write memory                      ! exec commands only
 cli archive config
kron occurrence BACKUP at 02:30 recurring   ! or: in [[DD:]HH:]MM; at HH:MM [mon..sun]; oneshot
 policy-list NIGHTLY
event manager applet VRRP-MASTER       ! IOS EEM applet: one event, actions in label order
 event syslog pattern "VRRP state.* interface=eth1 group=10 .* state=Master" occurs 1 period 60 maxrun 60
 action 1.0 syslog msg "now master: $_syslog_msg"
 action 2.0 cli command "clear ip nat translation *"
 action 3.0 wait 2
 action 4.0 script /config/scripts/master.sh eth1   ! extension: a program, run as root
event manager applet UPLINK
 event track 1 state down              ! or: event ipsla operation-id N [reaction-type ELEMENT], event none [maxrun S] (event manager run NAME)
 action 1 cli command "show wan uplinks"
```

`event manager applet` runs actions on a log line (`event syslog pattern`), a track
object's change (`event track`) or by hand (`event none`, `event manager run NAME`); see
[system.md](system.md#event-manager) for the events, the actions, `maxrun` and the
variables.

`watchdog` (our own command), `kron`, `security passwords min-length`, `login block-for`,
`session-limit` and `service timestamps` are explained in [system.md](system.md); each has
a `no` form and does nothing until configured.

Exec commands: `clock set 14:30:00 18 Dec 2026`, `reload in 30`, `reload at 02:00 24 Dec`,
`reload cancel`, `show reload`, `clear logging`.

### PTP

[ptp.md](ptp.md) explains the commands, their defaults and the election.

```
clock protocol ptp                               ! PTP sets the system clock; without it PTP only measures
ptp clock boundary domain 0                      ! or: ptp clock ordinary domain 0
 priority1 100
 priority2 128
 utc-offset 37                                   ! TAI - UTC while no master tells it
 time-properties persist 300                     ! seconds
 clock-port UP slave                             ! or master; neither: the election decides
  transport ipv4 unicast interface Loopback0     ! ipv4 | ipv6 | ethernet, unicast | multicast
  clock source 192.0.2.10 1                      ! a master, priority 0-2
  clock destination 192.0.2.20                   ! a slave (on a port that may be a master)
  delay-asymmetry 250                            ! ns
  sync interval -3                               ! powers of two of a second
  announce interval 1
  announce timeout 3
  delay-req interval -3
  time-stamping software                         ! not the network card's
 clock-port DOWN master
  transport ipv6 multicast interface eth2
  delay-mechanism p2p                            ! or e2e
```

With the telecom profile G.8275.1, which all ports of a clock have or none has:

```
ptp clock boundary domain 24                     ! 24-43
 local-priority 128
 clock-port CORE profile g8275.1 local-priority 10
  transport ethernet multicast interface eth3
 clock-port EDGE master profile g8275.1
  transport ethernet multicast interface eth4
```

JSON: `system.clock_protocol`, and `ptp` with `boundary`, `domain`, `priority1`, `priority2`,
`local_priority`, `utc_offset`, `time_properties_persist_seconds` and `ports` (`name`, `role`, `profile`,
`local_priority`, `transport`, `unicast`, `interface`, `sources` with `address` and `priority`,
`destinations`, `peer_delay`, `sync_interval`, `announce_interval`, `delay_req_interval`,
`announce_timeout`, `delay_asymmetry_ns`, `software_timestamps`).

## Monitoring: SNMP, flow export, metrics

Explained in [monitoring.md](monitoring.md); nothing runs until configured.

```
access-list 10 permit 192.0.2.0 0.0.0.255
snmp-server community s3cret ro 10              ! SNMPv1/v2c, read only, from list 10
snmp-server group OPS v3 priv access 10         ! SNMPv3 group: noauth, auth or priv
snmp-server user alice OPS v3 auth sha alicepass1 priv aes 128 aliceprivpw
snmp-server user carol OPS v3 auth sha-256 carolpass1 priv aes 128 carolpriv1   ! sha-224|sha-256|sha-384|sha-512 (RFC 7860)
snmp-server view NOC internet included          ! what a community or group sees
snmp-server view NOC bgp excluded
snmp-server view DESCR ifAlias included
snmp-server community netops view NOC rw 10     ! read-write: contact, name, location, ifAdminStatus, ifAlias
snmp-server group NOC v3 priv read NOC write DESCR notify NOC access 10
snmp-server context cust-blue                   ! the MIBs of one VRF ("snmp context cust-blue" in it)
snmp-server group BLUE v3 auth context cust-blue
snmp-server group CUST v3 auth context cust- match prefix read NOC
snmp-server community bluecomm ro
snmp mib community-map bluecomm context cust-blue
snmp-server engineID local 80001f8804626770726f75746572   ! optional
snmp-server location Rack 4
snmp-server contact noc@example.net
snmp-server vrf mgmt                            ! answer only in this VRF; repeatable, or "default"
snmp-server enable traps snmp linkdown linkup coldstart authentication
snmp-server enable traps bgp
snmp-server enable traps vrrp                   ! VRRPv3-MIB vrrpv3NewMaster
snmp-server enable traps ethernet cfm alarm     ! Ethernet CFM defects (dot1agCfmFaultAlarm)
snmp-server enable traps ipsla                  ! reactions of ip sla operations (rttMonNotification)
snmp-server trap-source eth0
snmp-server host 192.0.2.50 traps version 2c trapcomm udp-port 162
snmp-server host 192.0.2.51 vrf mgmt traps version 3 priv alice
snmp-server host 192.0.2.52 informs version 2c infcomm   ! acknowledged, sent again
snmp-server inform retries 3 timeout 15         ! the defaults
ip http metrics                                 ! Prometheus /metrics on the web listener
flow record R4
 match ipv4 source address
 match ipv4 destination address
 match ipv4 protocol
 match transport source-port
 match transport destination-port
 match interface input
 match flow direction
 collect interface output
 collect counter bytes long
 collect counter packets long
 collect timestamp sys-uptime first
 collect timestamp sys-uptime last
 collect timestamp absolute first
 collect timestamp absolute last
flow exporter COLL
 description collector
 destination 192.0.2.60 vrf mgmt
 source eth0
 transport udp 2055                             ! default 9995
 export-protocol ipfix                          ! or netflow-v9 (default)
 template data timeout 300                      ! default 600
 dscp 10
flow monitor M4
 description WAN flows
 record R4                                      ! or: record netflow ipv4 original-input
 exporter COLL
 cache timeout active 60                        ! default 1800
flow monitor M6
 record netflow ipv6 original-input
 exporter COLL
interface eth0
 ip flow monitor M4 input
 ip flow monitor M4 output
 ipv6 flow monitor M6 input
sflow collector-ip 192.0.2.60 vrf mgmt
sflow collector-port 6343
sflow sampling-rate 1000
sflow counter-poll-interval 20
sflow max-sampled-size 128
sflow max-datagram-size 1400
sflow agent-ip 192.0.2.1
sflow data-source interface eth1
```

The `sflow` lines configure the sFlow v5 agent ([monitoring.md](monitoring.md#sflow)): it
samples one in `sampling-rate` packets received on each `data-source` interface and sends
them with interface counters every `counter-poll-interval` seconds to the collector. It runs
only with a `collector-ip` and at least one `data-source`. JSON: `sflow` (`collector`, `vrf`,
`port`, `sampling_rate`, `poll_interval`, `no_counter_poll`, `max_header`, `max_datagram`,
`agent_ip`, `data_sources`).

#### Application recognition

```
ip nbar custom backup composite server-name *.backup.example.com
ip nbar custom backup tcp 9102
ip nbar custom voice udp range 16384 16483
interface eth1
 ip nbar protocol-discovery
class-map match-any streaming
 match protocol netflix
route-map second-line permit 10
 match protocol backup
```

`ip nbar protocol-discovery` counts the traffic of an interface per application. `ip nbar
custom NAME` defines an application by server names (`composite server-name`) or ports.
`match protocol` uses applications in class-maps and in route-maps for policy routing. All of
it, with its limits, is in [nbar.md](nbar.md). JSON: `nbar` (`custom`, `discovery`).

### Intrusion detection

```
utd engine standard
 logging syslog
 home-network 198.51.100.0/24
 memory-limit 1024
 cpu-threads 2
 threat-inspection
  threat protection
  policy balanced
  whitelist
  signature class policy-violation disable
  signature id 64497 alert
  signature generator-id 3 id 64498 disable
  signature update OPEN
   url https://rules.example.net/suricata-8/rules.tar.gz
   refresh 86400
  signature update LOCAL
   file /etc/bgprouter/local.rules
utd threat-inspection whitelist
 generator id 1 signature id 64499 comment our monitoring does this
utd
 engine standard
  fail close
interface eth1
 utd enable
```

`utd` inspects the forwarded traffic of the interfaces with `utd enable`, or of all with `all-interfaces` below `utd`, with
Suricata: `threat detection` (the default) reports, `threat protection` drops. No signatures
come with the router: `signature update NAME` names a `url` (with the settings of every list: `refresh`, `max-size`,
`shrink-limit`, `authentication`, `trustpoint`, `vrf`, `source-interface`) or a `file`. `policy` (`connectivity`,
`balanced`, `security`) chooses among them, `signature class` and `signature id` give single ones the action `alert`, `drop`
or `disable`. While the engine does not run, traffic passes, or is dropped with `fail close`. Everything else, the memory it needs above
all, is in [intrusion-detection.md](intrusion-detection.md). JSON: `utd`.

### RESTCONF and telemetry

[restconf.md](restconf.md) explains both. `restconf` needs `ip http server` and `ip http
secure-server`; JSON: `restconf`.

```
restconf
telemetry ietf subscription 101
 encoding encode-kvgpb                          ! or encode-json; default: what the receiver takes
 filter xpath /ietf-interfaces:interfaces/interface/statistics
 stream yang-push                               ! the only one, and the default
 update-policy periodic 1000                    ! hundredths of a second; or: update-policy on-change
 source-address 192.0.2.1
 source-vrf mgmt
 receiver ip address 192.0.2.10 57500 protocol grpc-tcp
 receiver ip address 192.0.2.11 57500 protocol grpc-tls profile COLLECTOR-CA
 receiver ip address 192.0.2.12 443 protocol https profile COLLECTOR-CA path /telemetry
```

A receiver is known by its address and port: a line with the same ones replaces it.
JSON: `telemetry`, a list of `id`, `encoding`, `filter_xpath`, `stream`, `period`, `on_change`,
`source_address`, `source_vrf` and `receivers` (`address`, `port`, `protocol`, `profile`, `path`).

### NETCONF

[netconf.md](netconf.md) explains it. It needs `ip ssh server` and an SSH user.

```
netconf-yang                                   ! the SSH subsystem netconf, and port 830
netconf-yang ssh port 2830                     ! another port than 830
netconf-yang feature candidate-datastore       ! changes go through a candidate and commit
```

JSON: `netconf` with `enabled`, `ssh_port` (0: 830) and `candidate_datastore`.

### gNMI

[gnmi.md](gnmi.md) explains it. It needs `username NAME secret PASSWORD`, not a web server.

```
gnxi                                           ! on; answers only with one of the servers below
gnxi secure-server                             ! with TLS, port 9339
gnxi secure-port 9340                          ! another port
gnxi secure-trustpoint GNMI                    ! its certificate; default: self-signed
gnxi access-class 10                           ! source addresses that may connect
gnxi access-class ipv6 MGMT6
gnxi vrf mgmt                                  ! answer in this VRF only; repeat for more
gnxi server                                    ! without TLS, on 127.0.0.1 and ::1 only
gnxi port 50051                                ! its port, default 50052
```

JSON: `gnmi` with `enabled`, `server`, `port`, `secure_server`, `secure_port`, `secure_trustpoint`,
`access_class`, `ipv6_access_class`, `vrf` and `vrfs`.

### Alerts by webhook and e-mail

`call-home` sends a message when something goes wrong and when it is over
([monitoring.md](monitoring.md#alerts) explains every line, the alert groups and body
examples for chat services). Off without a profile that has a destination and a subscription.

```
call-home
 sender from router@example.com                 ! default router@HOSTNAME
 sender reply-to noc@example.com
 mail-server mail.example.com priority 1 username router password S3cret   ! STARTTLS, port 587
 mail-server 192.0.2.25 priority 2 port 2525 secure none                   ! also: secure tls (465)
 vrf mgmt                                       ! connect from this VRF
 source-interface eth1
 trustpoint LAB                                 ! also trust this trustpoint's CA
 rate-limit 60                                  ! messages an hour per destination (1-3600)
 hold-time 30                                   ! seconds a problem lasts before it is reported (0-3600)
 group-delay 10                                 ! seconds alerts wait for others (0-3600)
 threshold disk 90                              ! percent; also: memory 90
 threshold temperature 85                       ! degrees C; default: the sensor's own limit
 threshold certificate 30                       ! days before expiry
 exclude interface eth3                         ! GROUP OBJECT, with * and ?
 profile CHAT
  destination address http https://hooks.example.com/services/T000/XXXX
  destination http-header Authorization Bearer TOKEN
  destination token KEY                         ! $token in the body
  content-type application/json                 ! the default
  body {"text":"$text"}                         ! default: the router's own JSON document
  subscribe-to-alert-group all severity warnings
  subscribe-to-alert-group syslog severity warnings pattern "fib install failed"
 profile NOC
  no active                                     ! keep it, but send nothing
  destination address email noc@example.com     ! repeatable
  subscribe-to-alert-group bgp
```

Lines may come in any order; what a profile still lacks (a mail server, a VRF or trustpoint
that does not exist, a body that is not JSON) is shown by `show call-home` and does not
refuse the configuration. The mail password, the path of the URL, header values and the
token are secrets and print as `********`. JSON: `call_home` (`sender_from`, `sender_reply_to`,
`mail_servers`, `vrf`, `source_interface`, `trustpoint`, `rate_limit`, `hold_time`,
`group_delay`, `threshold_*`, `excludes`, `profiles`).

SNMPv3 passwords and the community of a trap host are secrets: `show running-config` prints
them as `********`. A `snmp-server community` line is shown as written, as on IOS, because its
string is also the entry's name: `no snmp-server community NAME` must be able to name it. The
string of a read-write community is hidden from users below privilege 15, who could otherwise
change the router with it. Restrict
who can read the configuration (privilege levels, access classes) and prefer SNMPv3 where the
community must stay private. In JSON: `snmp` (`communities`, `groups`, `users`, `views`,
`contexts`, `community_maps`, `hosts`, `location`,
`contact`, `engine_id`, `vrf`, `traps`, `trap_source`), `flow` (`records`, `exporters`,
`monitors`, `interfaces`) and `metrics: {}`.

### History graphs

```
history                          ! record traffic, load, sessions and probes for a month
 max-series 1000                 ! bounds the memory: 24 KB each (50-10000)
 save-interval 360               ! minutes between writes to disk (30-10080); default never
 exclude interface veth*         ! repeatable, with * and ?
```

Off by default. `show history` and the web UI's History tab draw what was recorded
([monitoring.md](monitoring.md#history)). `no history` stops it and frees the memory. JSON:
`history` (`max_series`, `save_interval`, `exclude_interfaces`).

## Interfaces

```
interface eth1
 description TEXT
 vrf forwarding NAME               ! put the interface into a VRF
 mtu 9000                          ! interface MTU (see "MTU and jumbo frames")
 ip address 10.0.0.1 255.255.255.0 [secondary]
 ipv6 address 2001:db8::1/64
 ip ospf 1 area 0.0.0.0            ! enable OSPF (see below)
 ip router isis                    ! enable IS-IS
```

An interface may be referenced by name or by one of its addresses: `interface 10.91.2.2`
selects the interface that owns that address. If several interfaces own it (the same
address in two VRFs, for example), name the interface instead.

### Loopback interfaces

`interface LoopbackN` (N is 0-9999999; `lo0` and `loopback0` are accepted too) creates a
loopback. Entering the block is enough to create it, and `no interface LoopbackN` removes
it. It can be put in a VRF:

```
vrf definition red
!
interface Loopback0                 ! in the global table
 ip address 10.255.0.1 255.255.255.255
 ip ospf 1 area 0.0.0.0
!
interface Loopback1                 ! in VRF red
 vrf forwarding red
 ip address 10.9.0.1 255.255.255.255
```

- A loopback takes addresses, `vrf forwarding`, `description`, `mtu`, and the OSPF, OSPFv3,
  IS-IS and PIM commands. The protocols advertise its addresses as host routes (for a /32
  or /128) and send no hellos on it.
- It cannot be a tunnel or a switch port.
- On Linux it is a dummy device with the alias `bgprouter:loopback`. The router removes
  only the devices it marked this way. A dummy device with the same name that something
  else created is used as it is.
- Linux's own `lo` is still there as `interface lo`. It cannot join a VRF.
- `interface loopback 0`, with a space, is accepted as well.

#### Using an interface as a source address

`neighbor ... update-source` and `tunnel source` take an address or an interface name, as
on IOS. A loopback is the usual choice for iBGP:

```
router bgp 65000
 neighbor 10.255.0.2 remote-as 65000
 neighbor 10.255.0.2 update-source Loopback0
!
interface Tunnel1
 tunnel source Loopback0
 tunnel destination 192.0.2.2
```

| Command | Address used | If there is none |
|---|---|---|
| `update-source NAME` | The interface's first address of the neighbor's family, looked up on each connection attempt | The session stays down, and the neighbor's last error says `update-source: NAME has no IPv4 address`. No other source is used |
| `update-source ADDRESS` | That address | An address of the other family (a peer group with an IPv6 source that also holds IPv4 neighbors, or the reverse) is ignored for the neighbor: it connects from the default source, and the log says once `update-source is an address of the other family`. An interface name serves both families |
| `tunnel source NAME` | The first IPv4 `ip address` in that interface's configuration; for a tunnel over IPv6 (`tunnel mode gre ipv6` or `ipv6`), its first global `ipv6 address` | The configuration is rejected. An address from DHCP or SLAAC, or set outside the router, does not count, except for [IPsec tunnels](ipsec.md), which read the interface's address at run time |

A mesh neighbor (`transport overlay`) with `update-source Loopback0` uses the site ID, as
before.

### MTU and jumbo frames

`mtu <68-9216>` under `interface` sets the largest IP packet the interface carries. It
works on every kind of interface: physical ports, port-channels, subinterfaces, `vlanN`,
`bgN`, GRE and WireGuard tunnels, and PPPoE dialers. Without it the router leaves the
MTU alone. Ethernet ports are normally 1500.

```
interface eth1                     ! a core port with jumbo frames
 mtu 9000
!
interface eth1.100                 ! a subinterface needs the room on its parent too
 mtu 9000
```

The JSON form is `"mtu": 9000` in the `interfaces` entry. `no mtu N` puts back the value
the device had before the router changed it. `show interfaces` shows the MTU the kernel
is using.

What the hardware and the network must allow:

- **Both ends of a link, and every switch between them, must take the size.** A port set
  to 9000 facing one at 1500 passes small packets and loses large ones. OSPF also
  refuses the adjacency when the neighbor's MTU is larger than ours (`dbd mtu mismatch`
  in the log). OSPF and OSPFv3 take a changed MTU within 2 seconds (`interface MTU
  changed` in the log), without dropping their adjacencies. Where the MTUs must stay
  different, `ip ospf mtu-ignore` / `ipv6 ospf mtu-ignore` lets the adjacency form
  (see [OSPF](#ospf)).
- **A virtual machine needs the host to allow jumbo frames** on the virtual switch and
  the physical adapter.
- **A driver may support less than 9216.** The kernel then refuses the value, the router
  logs `cannot set interface MTU` and keeps running with the old one.

Rules the configuration is checked against:

| Setting | Requirement |
|---|---|
| Interface with an IPv6 address | `mtu` at least 1280 |
| Subinterface | No larger than the parent's `mtu`. Above 1500 the parent must set `mtu` |
| Member of a port-channel | Not allowed: set it on the port-channel |
| PPPoE dialer above 1492 | The source interface needs `mtu` of at least the dialer's plus 8 |
| `tunnel mtu` or `wireguard mtu` as well | Both must agree; either one is enough |
| WireGuard mesh device (`wg-ctl`, `wg-VRF`) | Not allowed: the [mesh](#wireguard-mesh) has its own `mtu` |

A `vlanN` interface larger than the switch bridge raises the bridge (`sw0`) with it. The
switch ports still need their own `mtu`. An interface that appears after startup, or
is created again, gets its MTU within five seconds; this includes the VXLAN devices
EVPN creates, if you name one in an `interface` block.

For MPLS, raise the MTU on the core links: see [mpls.md](mpls.md). There is no separate
`mpls mtu` or `ip mtu` command; Linux has one MTU per interface for IP and labelled
packets together.

### Physical interfaces

Every physical interface is always listed in `show running-config`, with an empty
`interface` block if it has no settings. On Linux a physical interface is one backed by a
device (`/sys/class/net/NAME/device`); veth ports, which are a container's network
ports, count too. `no interface NAME` is refused for these ports. To clear a port's
settings, remove them one at a time inside its block. The empty blocks are not treated as
unsaved changes, and `write memory` stores them.

### Valid interface names in configuration mode

Tab completes interface names, in configuration mode and in `show` commands, from the
interfaces on the router and those already in the configuration. `interface NAME` accepts:

| Name | Condition |
|---|---|
| An existing or already configured interface | Any spelling, or one of its addresses |
| `vlanN` / `VlanN` | N is 1-4094 |
| `poN` / `Port-channelN`, `bgN` | N is 1-9999; may be configured before the members |
| `PARENT.N` | PARENT exists or is configured and is not a vlan interface; N is 1-4094 |
| `LoopbackN`, `loN` | N is 0-9999999; see [loopback interfaces](#loopback-interfaces) |
| `wgN` | New [WireGuard tunnel](wireguard.md); needs `wireguard private-key` |
| `Virtual-TemplateN` | For [VPN clients](#vpn-clients); needs `tunnel source`, `tunnel mode ipsec` and `tunnel protection` |
| `TunnelN`, `greN` | New GRE, IP or [IPsec](ipsec.md) tunnel; needs `tunnel source` and `tunnel destination`, or one of the modes that find the far end themselves (`nat64 clat`, `ds-lite`, `map-e`, `nat64 map-t`, `ipv6ip 6rd`; `gre0` is reserved) |
| `dialN`, `dialerN`, `pppoeN`, `pppN` | New PPPoE client; needs `source interface` and `ppp chap hostname` |

Anything else is refused with `% Invalid interface`, so a mistyped port name creates
nothing. Every interface name in the configuration is 1 to 15 characters of letters,
digits, `.`, `-` and `_` (after Cisco names are mapped to Linux ones); other characters
are refused even where Linux would allow them, because the names go into nftables
scripts and `ip` commands. A link that something else creates, such as a veth pair,
must exist before it can be configured. The devices behind a VRF are not interfaces: see
[VRFs](#vrfs). These checks apply to `configure terminal`; a
configuration file or an API upload may name an interface that does not exist yet.

### Cisco interface names and subinterfaces

```
service interface-naming cisco     ! or linux (the default)
interface GigabitEthernet0/0/1.100
 encapsulation dot1q 100
 ip address 10.0.100.1 255.255.255.0
```

With `service interface-naming cisco` (JSON `"interface_naming": "cisco"`, the VM image
default) configuration text and CLI output show `GigabitEthernet0/0/N` for `ethN`,
`Port-channelN` for `poN` and `VlanN` for `vlanN`. Kernel names stay `ethN` etc. Every
spelling (`Gi0/0/1`, `gigabitEthernet0/0/1`, `eth1`) is accepted as input in either mode.
A subinterface `PARENT.N` is an 802.1Q VLAN device on its parent; `encapsulation dot1q N`
sets the tag (default: the number after the dot). The parent must not be a switchport,
bridge-group or channel member, and a vlan interface cannot have subinterfaces.

### Commands offered for each interface and address family

In `configure terminal`, `?`, Tab and input are limited to what applies to the thing being
configured. Anything else is refused with `% Command does not apply to ...`, even if the
same words exist in global mode.

| Interface | Not offered |
|---|---|
| Physical port | `tunnel`, `source`, `ppp`, `encapsulation` |
| Port-channel | `tunnel`, `source`, `ppp`, `encapsulation`, `channel-group`, `lldp`, `cdp`, `udld` |
| Subinterface | `tunnel`, `source`, `ppp` and the layer 2 commands |
| VLAN, bridge, other virtual link | the above and `encapsulation` |
| Tunnel | `source`, `ppp`, `encapsulation` and the layer 2 commands |
| PPPoE client | `tunnel`, `encapsulation`, `ip address` and the layer 2 commands |
| `lo` | as for a virtual link, plus `mpls`, `vrf`, `ip nat`, `nat66`, `ip igmp`, `ipv6 dhcp`, `ipv6 nd` |

`xconnect` is offered only on physical ports, port-channels, subinterfaces, `pw-etherN`
and other virtual links: not on loopbacks, tunnels, WireGuard, PPPoE, VLAN or bridge
interfaces.

The layer 2 commands are `switchport`, `bridge-group`, `channel-group`, `lacp`,
`spanning-tree`, `storm-control`, `lldp`, `cdp`, `udld` and `ethernet` (which subinterfaces
take too); `private-vlan` is offered on VLAN
interfaces only. In BGP, `address-family ipv4` takes only IPv4 `network`
prefixes and `ipv6` only IPv6 ones; the `vpnv4`, `vpnv6`, `l2vpn evpn`, `l2vpn vpls` and `link-state`
families take only `neighbor` commands. `no` is not limited, so a setting that arrived from a
configuration file can always be removed. Files and API uploads are checked by the
router's normal validation, not by these lists.

### Point-to-point GRE

Use a dedicated Linux interface to route IPv4 or IPv6 over an IPv4 path.
Configure the peer with the outer addresses reversed, the same key and the
other inner addresses (`10.0.0.2/30` and `2001:db8::2/64`).

```
interface Tunnel1
 tunnel mode gre ip
 tunnel source 192.0.2.1
 tunnel destination 192.0.2.2
 tunnel key 42
 tunnel ttl 64
 tunnel mtu 1400
 ip address 10.0.0.1/30
 ipv6 address 2001:db8::1/64
!
ip route 10.10.0.0 255.255.0.0 10.0.0.2
```

The equivalent JSON interface entry is

```json
{"name":"Tunnel1","addresses":["10.0.0.1/30","2001:db8::1/64"],
 "gre":{"source":"192.0.2.1","destination":"192.0.2.2","key":42,"ttl":64,"mtu":1400}}
```

Use `tunnel vrf transit` under `interface Tunnel1` to look up the outer
destination in VRF `transit`. Set `vrf forwarding blue` on the same tunnel
for the inner addresses. In JSON these are `gre.vrf` and the interface's
`vrf` respectively. Each defaults independently to the global table.
Define both VRFs and put the outer source interface in `transit`.

Only the two distinct unicast endpoints are required. GRE over IPv4 is the
default tunnel mode. Assign the source locally and keep a route to the
destination outside the tunnel. Use a free name such as `Tunnel1`. Linux
reserves `gre0`. In `configure terminal` a new tunnel is `TunnelN` or `greN`;
a configuration file may also use any name of letters, digits, underscores or
hyphens, starting with a letter, up to 15 characters.

- Omit the key for plain GRE. A key (0–4294967295) identifies traffic in
  both directions. GRE provides no encryption or peer authentication.
- Omit TTL to inherit the inner TTL or set 1–255.
- Linux selects the MTU by default. Allow 24 bytes for outer IPv4 and GRE,
  plus four with a key. A 1500-byte path fits 1476 or 1472 bytes respectively.
  Explicit MTUs start at 68 bytes (1280 with IPv6) and stop at 65511 or
  65507 with a key.
- If input policy drops traffic, allow the peer with a firewall rule such as
  `rule input accept in eth0 src 192.0.2.2/32 proto gre`. GRE uses IP protocol
  47 and has no ports. Apply forwarding policy separately to inner traffic.
- With `dataplane vpp`, VPP carries the tunnel when `tunnel source` is an address of a
  VPP port, and Linux has a TUN device of the tunnel's name for the router's own
  traffic. `tunnel ttl` and `tunnel tos` are then refused: VPP sends with its own
  TTL (254) and sets no TOS ([vpp.md](vpp.md#tunnels-in-vpp)).

### Other tunnel modes, tunnel options and MSS clamping

`tunnel mode` selects the encapsulation, with the IOS keywords. Every mode is a kernel
tunnel device of the interface's name; the full guide is [tunnels.md](tunnels.md).

| Command | Carries | Transport | Linux device |
|---|---|---|---|
| `tunnel mode gre ip` (default) | IPv4 and IPv6 | IPv4, protocol 47 | `gre` |
| `tunnel mode gre ipv6` | IPv4 and IPv6 | IPv6, next header 47 | `ip6gre` |
| `tunnel mode ipip` | IPv4 | IPv4, protocol 4 | `ipip` (mode ipip) |
| `tunnel mode ipv6ip` | IPv6 (6in4, as a tunnel broker uses) | IPv4, protocol 41 | `sit` (mode ip6ip) |
| `tunnel mode ipv6` | IPv4 and IPv6 | IPv6, next header 4 or 41 | `ip6tnl` (mode any) |
| `tunnel mode nat64 clat` | IPv4, translated by the provider's NAT64 ([464XLAT](ipv4-over-ipv6.md)) | IPv6 | `tun` |
| `tunnel mode ds-lite` | IPv4 to the provider's AFTR ([DS-Lite](ipv4-over-ipv6.md#ds-lite-b4)) | IPv6, next header 4 | `ip6tnl` (mode ipip6) |
| `tunnel mode map-e` | IPv4 to the provider's border relay, with a shared address and a port set ([MAP](ipv4-over-ipv6.md#map-e-and-map-t)) | IPv6, next header 4 | `ip6tnl` or `tun` |
| `tunnel mode nat64 map-t` | The same, translated instead of encapsulated | IPv6 | `tun` |
| `tunnel mode ipv6ip 6rd` | IPv6, through an IPv4-only provider ([6rd](tunnels.md#6rd)) | IPv4, protocol 41 | `sit` |
| `tunnel mode ipsec ipv4` | IPv4 and IPv6, encrypted ([below](#ipsec-tunnels)) | IPv4, ESP | `xfrm` |
| `tunnel mode ipsec ipv6` | IPv4 and IPv6, encrypted | IPv6, ESP | `xfrm` |

```
interface Tunnel4
 description tunnel broker
 tunnel mode ipv6ip
 tunnel source eth0
 tunnel destination 203.0.113.9
 ipv6 address 2001:db8:1f0a::2/64
 ipv6 tcp adjust-mss 1420
!
interface Tunnel2
 tunnel mode gre ipv6
 tunnel source 2001:db8:f::1
 tunnel destination 2001:db8:f::2
 tunnel tos 184
 ip address 10.0.2.1 255.255.255.252
 ip tcp adjust-mss 1360
!
interface Tunnel3
 tunnel mode ipip
 tunnel source 192.0.2.1
 tunnel destination 192.0.2.2
 no tunnel path-mtu-discovery
 ip address 10.0.3.1 255.255.255.252
!
ipv6 route ::/0 Tunnel4
```

| Command | Default | Notes |
|---|---|---|
| `tunnel source`, `tunnel destination` | required | Addresses of the mode's transport family; `tunnel source` may name an interface |
| `tunnel destination dhcp` | - | `ds-lite` only: the AFTR that DHCPv6 option 64 names |
| `tunnel nat64 prefix X:X::X/M` | discovered | `nat64 clat` only: the provider's NAT64 prefix |
| `tunnel clat source dhcp-pd [subnet-id N] \| autoconfig \| X:X::X/M` | none | `nat64 clat` only: the IPv6 addresses IPv4 hosts appear under ([ipv4-over-ipv6.md](ipv4-over-ipv6.md#464xlat-customer-side-clat)) |
| `tunnel map domain N \| dhcp`, `border-relay`, `hub-and-spoke`, `end-user-prefix X:X::X/M` | none | `map-e` and `nat64 map-t` only: the mapping rules and this router's part in them ([below](#map-domains)) |
| `tunnel 6rd dhcp`, or `prefix X:X::X/M`, `ipv4 prefix-len N`, `br A.B.C.D` | none | `ipv6ip 6rd` only: the provider's 6rd domain, from DHCP option 212 or typed ([tunnels.md](tunnels.md#6rd)) |
| `tunnel vrf NAME` | global table | Outer lookup in VRF NAME, for every mode |
| `tunnel key N` | none | GRE modes only |
| `tunnel ttl <1-255>` | inherit the inner TTL (IPv4 transport); hop limit 64 (IPv6 transport) | |
| `tunnel tos <0-254>` | 0 | Outer TOS byte (IPv4) or traffic class (IPv6): DSCP times 4, so even. 184 is EF |
| `no tunnel path-mtu-discovery` | DF set (Linux's default, unlike IOS) | IPv4 transport only, and only without `tunnel ttl` (Linux refuses both). `tunnel path-mtu-discovery` restores the default |
| `tunnel mtu N` | Linux's | 1280 or more with an IPv6 address; at most 65535 minus the outer headers |
| `ip tcp adjust-mss <500-1460>` | off | Any routed interface: lowers the MSS of forwarded IPv4 TCP SYNs, in and out, to N |
| `ipv6 tcp adjust-mss <1220-1440>` | off | The same for IPv6 |

A mode that carries one family refuses the other's addresses (`ipip` has no `ipv6
address`, `ipv6ip` no `ip address`). Two tunnels of the same mode may not share both
endpoints (and key). In JSON the mode, TOS and path MTU discovery are `gre.mode`
(`""`, `gre-ipv6`, `ipip`, `ipv6ip`, `ipv6`, ...), `gre.tos` and `gre.no_path_mtu_discovery`;
MSS clamping is the interface's `tcp_adjust_mss` and `tcp_adjust_mss6`.

#### MAP domains

The mapping rules of a provider that does not send them by DHCPv6
([MAP-E and MAP-T](ipv4-over-ipv6.md#map-e-and-map-t)). A domain does nothing until a tunnel
interface names it.

```
nat64 map-t domain 1
 default-mapping-rule 2001:db8:cc:1::/64       ! MAP-T
 basic-mapping-rule
  ipv6-prefix 2001:db8:100::/48
  ipv4-prefix 192.0.2.0/28
  port-parameters share-ratio 16 start-port 1024
 forwarding-mapping-rule 1                     ! customers to reach directly
  ipv6-prefix 2001:db8:200::/48
  ipv4-prefix 198.51.100.7/32
  port-parameters share-ratio 16 start-port 1024
  ea-bits 0                                    ! with a psid: one customer per rule
  psid 5
!
nat64 map-e domain 1
 border-relay 2001:db8:cc::1                   ! MAP-E
 basic-mapping-rule
  ipv6-prefix 2001:db8:100::/48
  ipv4-prefix 192.0.2.16/28
  port-parameters share-ratio 16 start-port 1024
```

#### General prefixes

`ipv6 general-prefix NAME 6rd TunnelN` names the prefix a [6rd](tunnels.md#6rd) tunnel gives, and
`ipv6 address NAME X:X::X/M` numbers an interface from it. The address given is the part after
the prefix. Interfaces are renumbered when the prefix changes.

```
ipv6 general-prefix ISP 6rd Tunnel1
!
interface eth1
 ipv6 address ISP ::1:0:0:0:1/64
 ipv6 nd ra
```

#### Layer 2 tunnels, VXLAN, GENEVE, keepalives and DMVPN

[tunnels.md](tunnels.md) and [dmvpn.md](dmvpn.md) describe these in full.

```
interface Tunnel10
 tunnel mode ethernet gre ipv4
 tunnel source eth0
 tunnel destination 192.0.2.2
!
interface vxlan100
 vxlan vni 100
 vxlan source 192.0.2.1
 vxlan ingress-replication 192.0.2.2
 vxlan ingress-replication 192.0.2.3
!
interface geneve7
 geneve vni 7
 geneve destination 192.0.2.2
!
interface bridge 1
 bridge-group member Tunnel10
 bridge-group member vxlan100
!
interface Tunnel1
 tunnel source eth0
 tunnel destination vpn.example.net
 keepalive 5 3
 ip address 10.0.1.1 255.255.255.252
!
interface Tunnel0
 tunnel mode gre multipoint
 tunnel source eth0
 tunnel key 42
 ip address 10.255.0.2 255.255.255.0
 ip nhrp network-id 1
 ip nhrp authentication DMVPNKEY
 ip nhrp holdtime 300
 ip nhrp nhs 10.255.0.1 nbma 198.51.100.1
 ip nhrp shortcut
```

| Command | Default | Notes |
|---|---|---|
| `tunnel mode ethernet gre ipv4\|ipv6` | | Ethernet over GRE (`gretap`, `ip6gretap`): a bridge port, not routed; `tunnel key` allowed |
| `tunnel mode gre multipoint` | | mGRE: no `tunnel destination`; needs `ip nhrp` |
| `tunnel destination HOSTNAME` | | Resolved at start and every minute; the tunnel follows the address |
| `keepalive [<1-32767> [<1-255>]]` | off; `keepalive` alone is 10 s, 3 retries | `tunnel mode gre ip` only. Line protocol goes down after the retries, and routes through the tunnel are withdrawn |
| `shutdown` | | Every tunnel type: the device stays down |
| `vxlan vni N` | required | `interface vxlanN`. Must not equal an EVPN VNI |
| `vxlan source A` | | Outer source address |
| `vxlan ingress-replication A` (many) | | Static flood list (head-end replication) |
| `vxlan mcast-group G` | | Flood to a multicast group instead; excludes peers and `vxlan vrf` |
| `vxlan udp-port N` | 4789 | |
| `vxlan vrf NAME`, `vxlan ttl N`, `vxlan tos N` | global table, kernel, 0 | Underlay |
| `geneve vni N`, `geneve destination A` | required | `interface geneveN`; also `geneve udp-port` (6081), `ttl`, `tos` |
| `ip nhrp network-id N` | off | Turns NHRP on for a GRE tunnel |
| `ip nhrp authentication WORD` | none | Cleartext, at most 8 characters, redacted in output |
| `ip nhrp holdtime N` | 7200 | Seconds our registrations and replies stay valid |
| `ip nhrp registration timeout N` | holdtime / 3 | |
| `ip nhrp nhs A [nbma B]` (many) | | Hub (next hop server) |
| `ip nhrp map A B` (many) | | Static tunnel address to NBMA mapping |
| `ip nhrp redirect` | off | Hub: tell spokes about better paths (phase 3) |
| `ip nhrp shortcut` | off | Spoke: install shortcut routes from redirects (phase 3) |

### WireGuard

```
interface wg0
 ip address 10.9.0.1 255.255.255.0
 wireguard private-key HOME
 wireguard listen-port 51820
 wireguard peer laptop
  public-key BASE64-PUBLIC-KEY
  preshared-key LAPTOP
  allowed-ips 10.9.0.2/32
  endpoint 203.0.113.5 port 51820
  persistent-keepalive 25
```

Create the private key first with `crypto key generate wireguard HOME`.
`wireguard mtu` changes the inner MTU. `wireguard vrf NAME` sends the encrypted
packets through a VRF's table, for an Internet uplink that is in a VRF (the WireGuard
mesh has `vrf NAME` in its block for the same). See [wireguard.md](wireguard.md) for
every command, routing, keys, the underlay VRF and troubleshooting.

## IPsec tunnels

```
crypto ikev2 keyring KEYS
 peer partner
  address 198.51.100.1
  pre-shared-key TEXT
!
crypto ikev2 profile PARTNER
 match identity remote address 198.51.100.1
 authentication local pre-share
 authentication remote pre-share
 keyring local KEYS
!
crypto ipsec transform-set GCM esp-gcm 256
!
crypto ipsec profile PARTNER
 set transform-set GCM
 set ikev2-profile PARTNER
!
interface Tunnel1
 ip address 10.0.0.1 255.255.255.252
 tunnel source 192.0.2.1
 tunnel destination 198.51.100.1
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile PARTNER
```

| Command | Contains |
|---|---|
| `crypto ikev2 proposal NAME` | `encryption`, `integrity`, `prf`, `group`: algorithms of the IKE SA |
| `crypto ikev2 policy NAME` | `match fvrf NAME\|any`, `match address local A`, `proposal NAME`: which proposals where |
| `crypto ikev2 keyring NAME` | `peer NAME` with `address`, `identity`, `pre-shared-key [local\|remote] [hex] KEY` |
| `crypto ikev2 profile NAME` | `match identity remote`, `identity local`, `authentication local\|remote`, `keyring local`, `pki trustpoint`, `lifetime`, `dpd`, `nat force-encap`, `mobike` |
| `crypto ikev2 authorization policy NAME` | what VPN clients get: `pool`, `ipv6 pool`, `dns`, `ipv6 dns`, `def-domain`, `split-dns`, `route set remote ipv4\|ipv6` ([below](#vpn-clients)) |
| `crypto ikev2 nat keepalive N`, `fragmentation mtu N`, `cookie-challenge N` | for all tunnels |
| `crypto ipsec transform-set NAME ...` | `esp-gcm` or `esp-aes` with an HMAC; `esn`, `mode tunnel`, `mode transport [require]` |
| `crypto ipsec profile NAME` | `set transform-set`, `set ikev2-profile`, `set pfs`, `set security-association ...`, `responder-only` |
| `tunnel protection ipsec profile NAME [shared]` | on the tunnel; required by `tunnel mode ipsec`, and encrypts `gre ip`, `gre ipv6` and `gre multipoint` ([below](#protected-gre-and-dmvpn)) |

A block that no tunnel uses may be incomplete. A tunnel whose profile lacks something, or
names something that does not exist, is refused. [ipsec.md](ipsec.md) has every option with
its default, what is and is not protected, and what happens while the tunnel is down. In
JSON the blocks are in `ipsec`, the tunnel's in `gre.protection` with the modes
`ipsec-ipv4` and `ipsec-ipv6`.

### Crypto maps

IPsec chosen by an access list on the outside interface, for peers that want it that way.
IKEv2 only: `crypto isakmp` does not exist.

```
ip access-list extended TO-PARTNER
 permit ip 10.1.0.0 0.0.255.255 10.2.0.0 0.0.255.255
!
crypto dynamic-map ROAMING 10
 match address BRANCHES
 set ikev2-profile BRANCHES
 reverse-route
!
crypto map VPN local-address Loopback0
crypto map VPN 10 ipsec-isakmp
 match address TO-PARTNER
 set peer 198.51.100.1 default
 set peer 203.0.113.1
 set transform-set GCM
 set ikev2-profile PARTNER
 set pfs group20
 set security-association idle-time 3600
 reverse-route static
crypto map VPN 65000 ipsec-isakmp dynamic ROAMING
!
interface eth0
 crypto map VPN
```

| Command | Contains |
|---|---|
| `crypto map [ipv6] NAME SEQ ipsec-isakmp [dynamic NAME]` | an entry: `match address`, `set peer A [default]`, `set transform-set`, `set ikev2-profile`, `set pfs`, `set security-association lifetime\|idle-time\|replay`, `set reverse-route distance\|tag`, `reverse-route [remote-peer A] [static]`, `responder-only`, `description` |
| `crypto map [ipv6] NAME local-address IF` | the address of another interface for IKE and ESP |
| `crypto dynamic-map NAME SEQ` | an entry for peers with unknown addresses: the same without `set peer` |
| `crypto map NAME`, `ipv6 crypto map NAME` | on the interface: use the map for IPv4, for IPv6 |

What a list permits never leaves that interface in clear. An entry without a peer or profile
drops its traffic until it is complete. Read [ipsec.md](ipsec.md#crypto-maps) about NAT,
which comes before the map, and about routes that lead out of another interface. In JSON:
`ipsec.crypto_maps`, `ipsec.crypto_dynamic_maps` and `ipsec.crypto_map_interfaces`.

### GETVPN groups

Sites of a private WAN that share keys from a key server ([getvpn.md](getvpn.md), read its
first section before you use it):

```
crypto gkm group BRANCHES          ! on the key server
 identity number 1234
 server local
  gikev2 MEMBERS
  address ipv4 192.0.2.10
  authorization address ipv4 SITES
  sa ipsec 1
   profile GETVPN
   match address ipv4 PRIVATE
!
crypto gkm group BRANCHES          ! on a member
 identity number 1234
 server address ipv4 192.0.2.10
 client protocol gikev2 KS
!
crypto map WAN gkm fail-close
 match address MANAGEMENT
!
crypto map WAN 10 gkm
 set group BRANCHES
!
interface eth0
 crypto map WAN
```

| Command | Contains |
|---|---|
| `crypto gkm group NAME` | `identity number N\|address ipv4 A`; a member's `server address ipv4 A` (repeatable) and `client protocol gikev2 PROFILE`; or `server local` |
| `server local` | `gikev2 PROFILE`, `address ipv4 A`, `authorization address ipv4 LIST`, `authorization identity address\|fqdn\|email\|key-id ...`, `client limit N`, `rekey transport unicast`, `rekey retransmit S [number N]`, `sa ipsec N` with `profile NAME` and `match address ipv4 LIST` |
| `crypto map NAME SEQ gkm` | `set group NAME`, `match address LIST` (its `deny` lines stay in clear), `description` |
| `crypto map NAME gkm fail-close` | `match address LIST`: what passes before the registration; `no activate`: everything does, in clear |

The interface is closed until the router has registered, and stays closed when something is
missing. In JSON: `ipsec.gkm_groups`, and `gkm`, `group` and `gkm_fail_close` in the crypto map.

### Protected GRE and DMVPN

```
crypto ikev2 keyring DMVPN
 peer all
  address 0.0.0.0 0.0.0.0
  pre-shared-key TEXT
!
crypto ikev2 profile DMVPN
 match identity remote fqdn domain dmvpn.example.com
 identity local fqdn s1.dmvpn.example.com
 authentication local pre-share
 authentication remote pre-share
 keyring local DMVPN
!
crypto ipsec transform-set DMVPN esp-gcm 256
 mode transport
!
crypto ipsec profile DMVPN
 set transform-set DMVPN
 set ikev2-profile DMVPN
!
interface Tunnel0
 ip address 10.255.0.2 255.255.255.0
 tunnel source 192.0.2.2
 tunnel mode gre multipoint
 tunnel key 42
 ip nhrp network-id 1
 ip nhrp nhs 10.255.0.1 nbma 192.0.2.1
 ip nhrp shortcut
 tunnel protection ipsec profile DMVPN
```

The tunnel stays GRE and sends nothing in clear, with or without a peer. On a point-to-point
GRE tunnel the lines are the same, with a `tunnel destination`. `shared` lets tunnels
between the same addresses, with different keys, use one IKE SA. See
[ipsec.md](ipsec.md#gre-and-dmvpn) and [dmvpn.md](dmvpn.md#encryption).

### VPN clients

```
aaa new-model
aaa authentication login VPN local
username alice password SECRET
ip local pool CLIENTS 10.9.0.10 10.9.0.200
!
crypto ikev2 authorization policy CLIENTS
 pool CLIENTS
 dns 10.1.0.53
 def-domain example.com
 split-dns corp.example.com
 route set remote ipv4 10.1.0.0 255.255.0.0
!
crypto ikev2 profile CLIENTS
 match identity remote any
 identity local fqdn vpn.example.com
 authentication local rsa-sig
 authentication remote eap query-identity
 pki trustpoint VPN
 aaa authentication eap VPN
 aaa authorization group eap list default CLIENTS
 virtual-template 1
!
crypto ipsec profile CLIENTS
 set ikev2-profile CLIENTS
!
interface Virtual-Template1
 ip unnumbered Loopback0
 tunnel source 192.0.2.1
 tunnel mode ipsec ipv4
 tunnel protection ipsec profile CLIENTS
```

`interface Virtual-TemplateN` takes IKEv2 clients from any address and gives each an address
of the pool. It has no `tunnel destination`; `interface Virtual-Template 1 type tunnel`, as
IOS writes it, is accepted. The kernel's name of it is `vtemplateN`. Everything else is in
[ipsec.md](ipsec.md#remote-access).

A user's own address, DNS servers and time limits, from RADIUS or from an attribute list, and
accounting:

```
aaa accounting network VPN start-stop|stop-only group radius
aaa accounting update periodic 15        ! minutes
aaa attribute list ALICE
 attribute type addr 10.9.0.50           ! or: addr-pool POOL
 attribute type addrv6 2001:db8:9::50    ! or: ipv6-addr-pool POOL
 attribute type dns-servers 10.1.0.53 10.1.0.54
 attribute type ipv6-dns-servers-addr 2001:db8:1::53
 attribute type timeout 28800            ! seconds
 attribute type idletime 1800
 attribute type sub-qos-policy-in GOLD-UP       ! PPP users only: a policy-map for what the user sends
 attribute type sub-qos-policy-out GOLD         ! and for what he gets
username alice aaa attribute list ALICE
crypto ikev2 profile CLIENTS
 aaa authorization user eap cached       ! or: cert|psk list default
 aaa accounting eap VPN                  ! or: cert|psk VPN, or just VPN
```

Without `aaa authorization user` nobody gets anything of his own. See
[ipsec.md](ipsec.md#a-users-own-address), also for addresses that are taken.
JSON: `"attribute_lists"` and `"accounting_network"` in `"aaa"`, `"aaa_attribute_list"` in a
`"ppp_users"` entry, `"aaa_authorization_user"`, `"aaa_accounting"` and
`"aaa_accounting_kind"` in an IKEv2 profile.

## Static routes

```
ip route 10.20.0.0 255.255.0.0 192.168.1.254 [DISTANCE]
ip route 10.20.0.0/16 192.168.1.254
ipv6 route 2001:db8:99::/48 fe80::1 [DISTANCE]
ip route vrf NAME 10.50.0.0 255.255.0.0 10.210.1.2
! out of an interface, with or without a next hop
ip route 192.168.8.0 255.255.255.0 wg6
ip route 10.30.0.0/16 wg6 10.99.0.2 [DISTANCE]
! through an interface that is in another VRF (route leaking)
ipv6 route 2001:db8:2::/64 wg1 nexthop-vrf overlay
! through a next hop looked up in another VRF, or in the global table
ip route vrf red 10.60.0.0 255.255.0.0 10.0.0.1 nexthop-vrf blue
ip route vrf red 0.0.0.0 0.0.0.0 192.0.2.1 nexthop-vrf default
! two next hops sharing the traffic 3:1, and a floating backup
ip route 0.0.0.0 0.0.0.0 192.0.2.1 weight 3 name isp-a track 1
ip route 0.0.0.0 0.0.0.0 192.0.2.2 weight 1 name isp-b track 2
ip route 0.0.0.0 0.0.0.0 198.51.100.1 250 name lte
! discard routes
ip route 10.0.0.0 255.0.0.0 Null0 250
ip route 172.16.0.0/12 unreachable
ipv6 route 2001:db8:dead::/48 prohibit
```

After the prefix comes where the traffic goes, then options in any order:

| Part | Meaning |
|---|---|
| `NEXTHOP` | A gateway. It may be several hops away: it is [resolved](routing.md#next-hop-resolution) through any route but a BGP default route, and never through the route itself. |
| `IFNAME [NEXTHOP]` | Out of an interface (also `NEXTHOP IFNAME`). The gateway, if given, is taken to be on that link (on-link). |
| `Null0` | Discard silently (kernel `blackhole`). |
| `unreachable`, `prohibit` | Discard and answer ICMP destination unreachable (host unreachable), or administratively prohibited. These two are an extension: IOS has only `Null0` (FRR calls the first `reject`). |
| `DISTANCE` | 1-255, default 1. A higher distance makes a floating route. |
| `track N` | The line is used only while [track object](policy-routing.md#track-objects) N is up. |
| `permanent` | The line is used even while its interface is down or its next hop does not resolve (IOS `permanent`). Not with `track` or `bfd`. |
| `weight N` | 1-255: the line's share of the traffic among the lines used together (below). An extension; the default is 1. |
| `tag N` | 1-4294967295. Carried into the RIB and shown by `show ip route PREFIX`. |
| `name WORD` | A label, shown by `show ip route PREFIX` and `show ip static route`. |
| `nexthop-vrf NAME` | The interface or next hop is in another table: a VRF, or `default` for the global table (FRR's syntax). |
| `bfd [multi-hop] [source A] [profile P]` | The line is used only while BFD to the next hop is up. In a VRF (`ip route vrf NAME ...`) the session's socket is bound to the VRF device, so its packets use the VRF's table; `show bfd peers` shows the VRF. |

**How the lines of one prefix combine.** A line can forward when its track object and
BFD session (if any) are up, its interface exists and is up, and its next hop resolves.
Among those that can, the lowest distance wins, and *all* lines with that distance are
installed together as one multipath (ECMP) route, each with its weight; the kernel hashes
flows across them. The others are backups: when the better lines cannot forward, the next
distance takes over, within two seconds for a link and at once for a track object, BFD or
a change in the routing table. Between two lines of the same distance a discard line and a
forwarding line do not mix: the first one configured is used. The static route then
competes with the other protocols' routes for the prefix by distance
([administrative distances](#administrative-distances)).

Mix next hops and interfaces in one ECMP group only when every gateway is on a connected
network: an interface makes the route on-link, and an on-link route is not resolved
recursively.

An **interface route** follows its link. It is installed while the device exists and is
up, so the device may be created after the router starts (for example by `wg-quick`), and
it is removed within about two seconds of the link going down. `show ip route` prints it as
`directly connected, IFNAME`.

`nexthop-vrf NAME` with an interface installs the route only while the interface is in
that VRF (`default` means no VRF), and logs a warning otherwise. Such a VRF need not be in
the configuration: it may be one the operating system created. The interface may also be
the VRF's own device (`ip route vrf WAN 192.0.2.0 255.255.255.0 INSIDE nexthop-vrf INSIDE`):
the packet is then looked up again in that VRF's table, and the zone firewall sees that
device, not the port, as the output interface. With a next hop alone, the
next hop is looked up in that VRF's table: the route is installed through the gateway and
interface found there, and follows that table's changes. It may be reached there through BGP
([how](routing.md#next-hop-resolution)). If that table has no way to it the line is not used
(`show ip static route`: `next hop unreachable in vrf NAME`); the route's own table is never
tried instead. Return traffic needs a route the
other way. A `nexthop-vrf` route also turns on `net.ipv4.tcp_l3mdev_accept` and
`udp_l3mdev_accept`, so that BGP and BFD in the default table can reach a peer behind that
interface. Link-local next hops in another VRF need the interface.

Each line is identified by its prefix and where it goes: typing the same prefix and next
hop again with other options replaces the line. `no ip route PREFIX MASK NEXTHOP` removes
one line, `no ip route PREFIX MASK` every line of the prefix. In JSON a line is an entry of
`static_routes` (or a VRF's `static_routes`) with `prefix`, `next_hop`, `interface`,
`distance`, `nexthop_vrf`, `type` (`blackhole`, `unreachable`, `prohibit`), `track`,
`permanent`, `weight`, `tag`, `name` and the `bfd_*` fields.

`show ip static route [vrf NAME]` (and `show ipv6 static route`) lists every line and
whether it is used (`>`), a backup (`B`), or cannot forward now (`D`, with the reason).

With `dataplane vpp`, static routes, weights and the discard routes are written to VPP
(`drop`, `ip4-icmp-unreachable`/`prohibit` paths); see [vpp.md](vpp.md).

WireGuard needs one more thing: the destination must be in the peer's `allowed-ips`, or
the tunnel drops the packet ([wireguard.md](wireguard.md#routes)).

## Reachability tracking (IP SLA and track)

`ip sla` operations probe a target; `track` objects turn a probe, an interface's line
protocol, a route or a list of other objects into an up/down state that other features
follow. Nothing runs until an operation is scheduled. The full description, defaults and
troubleshooting are in [policy-routing.md](policy-routing.md).

```
ip sla 1
 icmp-echo 192.0.2.1 source-interface eth0      ! or source-ip A.B.C.D, IPv6 too
  frequency 10                                  ! seconds, default 60
  timeout 1000                                  ! ms, default 5000
  threshold 500                                 ! ms, default 5000
  vrf red                                       ! probe from a VRF's table
ip sla 2
 tcp-connect 192.0.2.10 443
ip sla 3
 http get http://192.0.2.80/health
ip sla schedule 1 life forever start-time now   ! life default 3600; start-time default pending
ip sla schedule 2 life forever start-time after 00:00:30
!
track 1 ip sla 1 reachability                   ! or "state": only OK counts
 delay down 10 up 5
track 2 interface eth1 line-protocol
track 3 ip route 10.0.0.0 255.0.0.0 reachability
 ip vrf red
track 4 ipv6 route 2001:db8::/32 reachability
track 5 list boolean and                        ! or "or"
 object 1
 object 2 not
```

More operations, the responder and reactions ([policy-routing.md](policy-routing.md#udp-jitter)):

```
ip sla 10
 udp-echo 192.0.2.10 5000 source-port 5001 control disable   ! control: ask the responder first (default)
  request-data-size 200
  tos 184                                       ! traffic-class for IPv6
  verify-data
  tag Branch 1
  history hours-of-statistics-kept 24
  history lives-kept 1
  history buckets-kept 30
  history filter failures                       ! none (default), all, overThreshold, failures
ip sla 11
 udp-jitter 2001:db8::10 5000 num-packets 50 interval 20
ip sla 12
 udp-jitter 192.0.2.10 5002 codec g729a codec-numpackets 500 codec-size 32 codec-interval 20 advantage-factor 5
ip sla 13
 icmp-jitter 192.0.2.10 num-packets 20 interval 50
ip sla 14
 path-echo 192.0.2.10
ip sla 15
 dns www.example.com name-server 192.0.2.53
ip sla 16                                       ! between two MEPs of Ethernet CFM (ethernet-oam.md)
 ethernet y1731 delay DMM domain CUSTOMER vlan 10 mpid 3 cos 5 source mpid 1
  frame interval 100                            ! ms, default 1000
  frame size 128                                ! octets, default 64
  aggregate interval 60                         ! seconds, default 900
  max-delay 1000                                ! ms, default 5000
  clock sync                                    ! both clocks agree: one-way delay
ip sla 17
 ethernet y1731 loss SLM domain CUSTOMER vlan 10 mac-address 0200.0000.0001
ip sla 18
 twamp 192.0.2.10 control-port 862 source-port 6000 num-packets 50 interval 20   ! a TWAMP server
ip sla 19
 twamp-light 192.0.2.10 862 reflector-mode stateful num-packets 50 interval 20   ! TWAMP Light or STAMP; or stateless
!
ip sla reaction-configuration 11 react packetLossSD threshold-value 2 1 threshold-type xOfy 2 3 action-type trapAndTrigger
ip sla reaction-configuration 11 react timeout threshold-type consecutive 3 action-type trapOnly
ip sla reaction-trigger 11 14                   ! operation 14 must be pending
ip sla key-chain SLA                            ! sign the control protocol; signed requests only
ip sla responder                                ! answer other routers' UDP operations
ip sla responder vrf blue                       ! only there; repeatable, or "default"
ip sla responder udp-echo ipaddress 192.0.2.1 port 5000   ! always open
ip sla responder tcp-connect port 5001 vrf blue
```

Being measured with [TWAMP and STAMP](policy-routing.md#twamp-and-stamp):

```
ip sla server twamp                             ! control protocol; does nothing without the next block
 port 862                                       ! TCP, default 862
 timer inactivity 900                           ! seconds, 1-6000, default 900
 access-group CLIENTS                           ! default: everybody may connect
 vrf blue                                       ! only there; repeatable, or "default"
ip sla responder twamp                          ! reflects the test packets of the server's clients
 timeout 900                                    ! seconds, 1-604800, default 900
ip sla responder twamp-light test-session 1 local-ip 192.0.2.1 local-port 862 remote-ip 198.51.100.7
ip sla responder twamp-light test-session 2 local-ip 192.0.2.1 local-port 5000 remote-ip 198.51.100.7 remote-port 6000 vrf blue
```

`no` removes each block or line; `no ip sla responder` leaves the TWAMP lines alone. JSON: `twamp` with `server` (`port`, `inactivity_timer_seconds`,
`access_group`, `vrf`, `vrfs`), `responder` (`timeout_seconds`) and the list `light` (`id`, `local_ip`,
`local_port`, `remote_ip`, `remote_port`, `vrf`); the operations are types `twamp` and `twamp-light` of
`ip_sla`, with `stateless`.

JSON: in `ip_sla` also `source_port`, `control_disabled`, `num_packets`, `interval_ms`, `codec`,
`advantage_factor`, `name_server`, `request_data_size`, `tos`, `verify_data`, `tag`,
`hours_of_statistics_kept`, `history_lives_kept`, `history_buckets_kept`, `history_filter`,
`ethernet` (`domain`, `vlan`, `port`, `service`, `mpid`, `mac`, `cos`, `source_mpid`, `frame_interval`,
`frame_size`, `aggregate_interval`, `max_delay`, `clock_sync`);
`ip_sla_reactions` (`ip_sla`, `react`, `threshold_upper`, `threshold_lower`, `threshold_type`,
`x`, `y`, `action_type`), `ip_sla_triggers` (`ip_sla`, `target`), `ip_sla_key_chain`,
`ip_sla_responder` (`enabled`, `vrf`, `vrfs`, `ports` with `type`, `address`, `port`, `vrf`).

Remove with `no ip sla N`, `no ip sla schedule N`, `no track N`, and inside a track
`no delay`, `no object N`, `no ip vrf`. JSON: `ip_sla` (`id`, `type` = `icmp-echo`,
`tcp-connect` or `http-get`, `target`, `port`, `source_ip`, `source_interface`, `vrf`,
`frequency`, `timeout`, `threshold`, `schedule` with `life`, `start`, `start_after`) and
`tracks` (`id`, `type` = `ip-sla`, `interface`, `ip-route` or `list`, `ip_sla`, `sla_mode`,
`interface`, `route`, `vrf`, `list_op`, `objects`, `delay_up`, `delay_down`).

## Policy-based routing

A `route-map` applied to an interface's incoming packets (`ip policy route-map`) or to the
router's own packets (`ip local policy route-map`) chooses their next hop, interface, VRF or
table by access list and packet length. Nothing is policy routed until a route-map is
applied. The full description, how it maps onto nftables marks and ip rules, and
troubleshooting are in [policy-routing.md](policy-routing.md#policy-based-routing).

```
route-map PBR permit 10
 match ip address WEB [MORE...]                ! extended/standard access lists, any of them
 match ipv6 address WEB6                       ! IPv6 policy only
 match length 0 1500
 set ip next-hop 192.0.2.1                     ! must be directly connected
route-map PBR permit 20
 set ip next-hop verify-availability 192.0.2.1 10 track 1
 set ip next-hop verify-availability 198.51.100.1 20 track 2
route-map PBR permit 30
 set ip default next-hop 198.51.100.1          ! only without a specific route; ipv6 too
route-map OTHER permit 10
 set interface tun0                            ! or: set vrf NAME, set table N
 set ipv6 next-hop 2001:db8:2::1
!
interface eth1
 ip policy route-map PBR
 ipv6 policy route-map PBR
ip local policy route-map OTHER                ! the router's own traffic; ipv6 local too
ip policy rule-priority 500                    ! first ip rule priority (default 500)
```

`match interface NAME [NAME...]` (the packet's output interface) is for NAT route-maps;
policy routing and BGP reject it. Each entry may have one forwarding action per family. A route-map applied with `ip policy`
may only use these clauses, and a route-map with them cannot be used by BGP. Remove with
`no ip policy route-map NAME`, `no ip local policy route-map NAME`, `no ip policy
rule-priority`, and inside the route-map `no match ip address ...`, `no set ...`. JSON:
`policy_routing` (`interfaces` with `name`, `route_map`, `route_map_v6`; `local`,
`local_v6`, `rule_priority`) and in route-map entries `match.ip_address`,
`match.ipv6_address`, `match.length_min`, `match.length_max`, `match.interface`, `set.next_hop`,
`set.next_hop_v6`, `set.next_hop_verify` (`seq`, `addr`, `track`), `set.default_next_hop`,
`set.default_next_hop_v6`, `set.interface`, `set.vrf`, `set.table`.

## Multi-WAN uplinks

Several Internet uplinks, each with its own default route, health check and NAT, shared
by weight and failing over to each other; every connection stays on the uplink it started
on. The full guide is [multi-wan.md](multi-wan.md). IOS has no such command; `wan uplink`
is an extension. Nothing is balanced until an uplink exists.

```
interface eth1
 ip address dhcp                                ! with uplinks: on several interfaces
interface eth2
 ip address dhcp
!
wan uplink ISP1
 description Fibre
 interface eth1
 ip next-hop dhcp                               ! or A.B.C.D, or: interface (PPPoE)
 ipv6 next-hop autoconfig                       ! or X:X::X, or: interface
 track 1                                        ! healthy while track 1 is up
 weight 3                                       ! share of new connections (default 1)
 metric 1                                       ! lowest healthy metric carries traffic (default 1)
 flush-connections                              ! delete its connections when it goes down
wan uplink ISP2
 interface eth2
 ip next-hop dhcp
 track 2
 shutdown                                       ! out of service
wan load-balance hash source-address            ! a client keeps one uplink (default: per connection)
wan load-balance distance 5                     ! distance of the default route (default 1)
```

At most 7 uplinks, all in one VRF; not with `dataplane vpp`. Remove with `no wan uplink
NAME`, `no wan load-balance hash source-address`, `no wan load-balance distance`, and in
the uplink mode `no` before any line. JSON: `multi_wan` (`uplinks[]` with `name`,
`description`, `interface`, `next_hop`, `next_hop6`, `track`, `weight`, `metric`,
`flush_connections`, `shutdown`; `hash`, `distance`); further DHCP clients in
`wan_extra[]`.

## VRRP

A virtual gateway address shared by two or more routers on a LAN (VRRPv3, RFC 9568, IPv4
and IPv6). The full guide is [vrrp.md](vrrp.md).

```
interface eth0
 vrrp 1 address-family ipv4
  address 192.0.2.254 primary                   ! more: address A.B.C.D secondary
  priority 150                                  ! 1-254, default 100
  preempt delay minimum 30                      ! or: no preempt (default: preempt at once)
  timers advertise 1000                         ! milliseconds, 10-40950 (default 1000)
  track 1 decrement 60                          ! while track 1 is down
  description LAN gateway
  virtual-mac                                   ! extension: macvlan with 00:00:5e:00:01:01
  sync-group LAN                                ! extension: fail over with the other members
  shutdown
 vrrp 1 address-family ipv6
  address 2001:db8:1::fe/64
  address fe80::fe primary                      ! the virtual link-local (needs virtual-mac)
 vrrp 2 ip 192.0.2.253                          ! IOS VRRPv2 one-line forms, IPv4
 vrrp 2 priority 110
```

Remove a group with `no vrrp N address-family ipv4|ipv6` (or `no vrrp N` in the one-line
form), and its settings with `no` in the group's mode. JSON: `vrrp[]` with `interface`,
`id`, `family` (`ipv4`, `ipv6`), `addresses`, `priority`, `no_preempt`, `preempt_delay`,
`advertise_ms`, `tracks` (`track`, `decrement`), `description`, `shutdown`, `virtual_mac`,
`sync_group`.

`fhrp version vrrp v2` (JSON `vrrp_version`) makes the IPv4 groups speak version 2; see
[vrrp.md](vrrp.md#version-2).

## HSRP

Cisco's gateway redundancy protocol. The full guide, with every default, is
[hsrp.md](hsrp.md).

```
interface eth0
 standby version 2                              ! default 1; for all groups of the interface
 standby delay minimum 10 reload 60             ! hold the groups back (default 1 and 5)
 standby use-bia                                ! the interface's own MAC, no virtual one
 standby 1 ip 192.0.2.1                         ! without an address: learned
 standby 1 ip 192.0.2.9 secondary
 standby 1 priority 110                         ! default 100
 standby 1 preempt delay minimum 30 reload 60 sync 20   ! default: no preemption
 standby 1 timers msec 300 msec 1000            ! hello and hold; default 3 and 10 seconds
 standby 1 track 1 decrement 20                 ! default 10; or: track 1 shutdown
 standby 1 authentication md5 key-string KEY timeout 60  ! or: md5 key-chain NAME, text WORD
 standby 1 mac-address 0200.0000.0001
 standby 1 name LAN
 standby 2 ip 192.0.2.5
 standby 2 follow LAN                           ! no election of its own
 standby 6 ipv6 autoconfig                      ! or: ipv6 fe80::1
 standby 6 ipv6 2001:db8:1::1/64
```

Remove a group with `no standby N`. JSON: `hsrp[]` and `hsrp_interfaces[]`.

## Conntrack synchronisation (HA pairs)

Two NAT/firewall routers in a VRRP pair copy their connection tracking tables over a
dedicated link, so that connections survive a failover with the same NAT binding. The full
guide is [ha.md](ha.md).

```
interface eth0
 vrrp delay minimum 5 reload 30           ! hold the interface's groups back after a fault / the start
!
redundancy
 conntrack sync interface sync peer 10.255.0.2   ! unicast; without peer: multicast 225.0.0.50
 conntrack sync key 7c1b0f5e9a2d48c3             ! required, HMAC-SHA256, same on both routers
 conntrack sync group LAN                        ! the VRRP sync-group that commits (default: any group)
 conntrack sync port 3780                        ! default
 conntrack sync resync-interval 300              ! seconds between bulk transfers (default)
 conntrack sync purge-timeout 60                 ! own connections' timeout after losing mastership
 conntrack sync mark-mask 0x0800ffff             ! mark bits copied (default all)
 conntrack sync ignore 192.0.2.0/24              ! connections not synchronised
```

The configuration needs VRRP groups, and a `group` that some VRRP group names as its
`sync-group`. Translate to a shared VRRP address (`ip nat pool` of it), not to an
interface's own address. JSON: `redundancy` with `conntrack_sync` (`interface`, `peer`,
`group`, `key`, `port`, `resync_interval`, `purge_timeout`, `mark_mask`, `ignore`) and
`vrrp_delays[]` (`interface`, `minimum`, `reload`).

## Configuration synchronisation (HA pairs)

The shared parts of the configuration are copied from the VRRP master (or a fixed source) to
the other router. Sections, conflicts and security: [ha.md](ha.md#configuration-synchronisation).

```
redundancy
 config sync interface sync peer 10.255.0.2      ! required; the interface's VRF is used
 config sync key 8f0c2be1d7a94c3e5b6d            ! required, 16-128 characters, same on both
 config sync port 3781                           ! TCP, default
 config sync source vrrp-master group LAN        ! default: the master of any VRRP group; or: local, peer
 config sync include static-routes               ! a section that is not synchronised by default
 config sync exclude users                       ! a section that is
 config sync manual                              ! copy only with "redundancy config-sync push|pull"
```

JSON: `redundancy.config_sync` (`interface`, `peer`, `key`, `port`, `source` (`local`,
`peer`, or unset for the VRRP master), `group`, `include`, `exclude`, `manual`).

## Administrative distances

The RIB of each VRF selects one route per prefix by distance. The lowest distance wins.

| Source | Distance |
|---|---|
| connected | 0 |
| static | 1 (or as configured) |
| eBGP | 20 |
| OSPF, OSPFv3 | 110 (at the same distance OSPFv2 is preferred to OSPFv3's IPv4 routes) |
| IS-IS | 115 |
| iBGP, and VPN/EVPN routes imported into a VRF | 200 |
| DHCP-learned default route | 254 |

## BGP

```
router bgp 65001
 bgp default ipv4-unicast          ! default; "no bgp default ipv4-unicast": activate each family explicitly
 bgp router-id A.B.C.D
 bgp listen [ADDR]:PORT            ! default :179
 bgp connect-retry SECONDS         ! default 5
 timers bgp KEEPALIVE HOLD         ! default 30 90
 neighbor 10.91.1.3 remote-as 65002          ! equal to the local AS = iBGP
 neighbor 10.91.1.3 remote-as external|internal  ! any AS but ours (learned from the OPEN) | ours
 neighbor 10.91.1.3 description TEXT
 neighbor 10.91.1.3 port N
 neighbor 10.91.1.3 update-source A.B.C.D|INTERFACE
 neighbor 10.91.1.3 transport connection-mode passive
 neighbor 10.91.1.3 next-hop-self [all|force]  ! eBGP-learned routes; "all" (FRR: force) reflected iBGP routes too
 neighbor 10.91.1.3 next-hop-ipv6 X:X::X     ! IPv6 next hop over an IPv4 session
 neighbor 10.91.1.3 soft-reconfiguration inbound
 neighbor 10.91.1.3 route-map NAME in|out
 neighbor 10.91.1.3 prefix-list NAME in|out
 neighbor 10.91.1.3 filter-list NAME in|out   ! a bgp as-path access-list per neighbor
 neighbor 10.91.1.3 weight N
 neighbor 10.91.1.3 route-reflector-client
 neighbor 10.91.1.3 route-server               ! the neighbor is a transparent route server: no first-AS check
 neighbor 10.91.1.3 route-server-client        ! we are its route server: no AS prepend, next hop and MED kept
 neighbor 10.91.1.3 peer-group NAME            ! inherit unset settings from the group
 neighbor 10.91.1.3 maximum-prefix N [warning-only] [restart MINUTES]
 neighbor 10.91.1.3 allowas-in [N]
 neighbor 10.91.1.3 as-override
 neighbor 10.91.1.3 remove-private-as [all [replace-as]]
 neighbor 10.91.1.3 local-as N [no-prepend [replace-as]]   ! appear as AS N: in the OPEN and the AS path
 neighbor 10.91.1.3 default-originate [route-map NAME]   ! both families; in an address-family, that one only
 neighbor 2001:db8::3 capability extended-nexthop   ! IPv4 routes with IPv6 next hops (RFC 8950)
 neighbor 10.91.1.3 advertise-map ADV (exist-map|non-exist-map) COND   ! conditional advertisement
 neighbor 10.91.1.3 next-hop-unchanged
 neighbor 10.91.1.3 timers KEEPALIVE HOLD
 neighbor 10.91.1.3 shutdown [message TEXT]    ! TEXT goes to the neighbor with the Cease (RFC 8203)
 neighbor 10.91.1.3 ebgp-multihop [N] | ttl-security hops N | password TEXT | disable-connected-check
 neighbor GROUP peer-group                     ! declare a group; configure it like a neighbor
 neighbor eth1 interface [v6only] [remote-as N|external|internal]   ! BGP unnumbered: the router on eth1 (see routing.md)
 neighbor eth1 interface [v6only] peer-group GROUP
 bgp listen range PREFIX peer-group GROUP      ! dynamic neighbors
 bgp listen limit N
 bgp cluster-id A.B.C.D
 bgp always-compare-med | deterministic-med | default local-preference N
 bgp bestpath as-path ignore | as-path multipath-relax | compare-routerid | med missing-as-worst
 bgp graceful-shutdown                         ! drain before maintenance (RFC 8326); see routing.md
 maximum-paths N                               ! eBGP; "maximum-paths ibgp N" for iBGP
 distance bgp 20 200 200                       ! external internal local (also in address-family ipv4|ipv6)
 aggregate-address PREFIX [as-set] [summary-only]
 no neighbor 10.91.1.3 send-community [standard|extended|large|both|all]
 !
 address-family ipv4 unicast | ipv6 unicast | ipv4 multicast | ipv6 multicast | vpnv4 unicast | vpnv6 unicast | ipv4 mvpn | ipv6 mvpn | ipv4 sr-policy | ipv6 sr-policy | l2vpn evpn | l2vpn vpls | link-state link-state
  neighbor 10.91.1.3 activate                ! "no neighbor X activate": deactivate (see below)
  neighbor 10.91.1.3 prefix-list|route-map|filter-list NAME in|out   ! this family only (see below)
  network 172.16.0.0 mask 255.255.255.0 [route-map NAME]
  network 2001:db8:172::/64 [route-map NAME]
  redistribute connected|static|ospf|ospf6|isis|dhcp [route-map NAME]
 exit-address-family
 !
 address-family mdns                          ! see "multicast DNS reflection" below
  neighbor 10.91.1.3 activate
 exit-address-family
 !
 address-family ipv4 vrf NAME | ipv6 vrf NAME
  neighbor 10.200.1.2 remote-as 65100   ! CE neighbors; active in the AFs they appear in
  neighbor GROUP peer-group             ! peer groups of the VRF (routing.md, Peer groups in a VRF)
  neighbor 10.200.1.3 peer-group GROUP
  bgp listen range PREFIX peer-group GROUP
  bgp listen limit N                    ! dynamic neighbors per range of this address family
  network ...
  redistribute connected|static [route-map NAME]
  advertise l2vpn evpn                  ! exchange type 5 routes with MPLS labels (evpn-mpls.md)
  export-gateway-ip                     ! name the route's next hop in its type 5 route (vrf-vpn.md)
 exit-address-family
 !
 address-family l2vpn evpn
  enable-resolve-overlay-index          ! route to the gateway named in type 5 routes (vrf-vpn.md)
  neighbor 192.0.2.2 peer-type fabric-external ! a neighbor in another fabric (border gateway, vrf-vpn.md)
  import vpnv4 unicast re-originate     ! send the VRFs' MPLS VPN routes into the fabric (vpnv6: IPv6)
  domain identifier 65001:1             ! our fabric in D-PATH; "... remote": the other fabrics
 address-family vpnv4
  import l2vpn evpn re-originate        ! send the VRFs' EVPN routes into the MPLS VPN (also in vpnv6)
  domain identifier 65001:3             ! the MPLS VPN in D-PATH
 exit-address-family
```

`next-hop-self` sets this router as the next hop of the routes it passes on from eBGP
neighbors and of its own routes; routes it reflects between iBGP neighbors keep their next
hop, as on IOS and FRR. `next-hop-self all` (JSON `next_hop_self_all`; `force` is FRR's
word for it and is saved as `all`) rewrites the reflected routes too. Changing either on a
running router sends the routes again; the session stays up. See
[routing.md](routing.md) for the details.

```
router bgp 65000
 neighbor 198.51.100.6 remote-as 65000
 neighbor 198.51.100.6 route-reflector-client
 neighbor 198.51.100.6 next-hop-self all     ! this RR is the hub its clients forward through
```

A neighbor is active in IPv4 unicast unless deactivated there, and in every other family
only where it is activated; see [address-family activation](#bgp-address-family-activation).
[routing.md](routing.md) explains best-path selection, next hops and communities.

There is one BGP instance per router, as on IOS. VRFs run inside it (`address-family ipv4
vrf NAME`), not as a second `router bgp`. In `configure terminal`, `router bgp N` with
another AS is refused at once, and the session stays in global configuration mode:

```
coresw(config)#router bgp 6500
% BGP is already running; AS is 65550
coresw(config)#
```

To change the AS, remove the instance first with `no router bgp 65550` (in the same session
or an earlier one), then enter `router bgp 6500`. A configuration file or paste with two
`router bgp` blocks with different AS numbers is refused with the same message. To present
another AS to some neighbors, use `neighbor X local-as N` instead:

```
router bgp 64500
 neighbor 192.0.2.2 remote-as 64500
 neighbor 192.0.2.2 local-as 65005 no-prepend replace-as
```

The neighbor sees AS 65005 in the OPEN and in the AS path (`replace-as` leaves 64500 out),
and the session is external although the neighbor is in AS 64500; configure it with
`remote-as 65005`. `no-prepend` keeps 65005 out of the paths learned from it. A `local-as`
equal to the BGP AS or the neighbor's `remote-as`, or set on an internal, confederation or
route-reflector-client neighbor, is ignored with a warning. See
[routing](routing.md#local-as).

`neighbor X shutdown` closes the session with a Cease, Administrative Shutdown (subcode 2).
`neighbor X shutdown message TEXT` also shuts the neighbor down and sends TEXT, up to 255
bytes of UTF-8, as the shutdown communication (RFC 8203 and RFC 9003), so the operator at the
other end learns why. JSON: `shutdown_message` next to `shutdown`, which it requires.
Changing only the text of a neighbor that is already shut down sends nothing. A
communication received from a neighbor (with Cease subcode 2 or 4) is logged and shown as
`Last reset: Cease (subcode 2): "TEXT"` in `show ip bgp neighbors`.

```
router bgp 64500
 no bgp fast-external-fallover
```

`bgp fast-external-fallover` is on by default, as on IOS: when the interface of a directly
connected eBGP session goes down (shut, carrier lost or deleted), the session is reset at
once instead of when the hold timer expires, so its routes are withdrawn within a second.
Multihop eBGP (`ebgp-multihop` above 1, `ttl-security` above 1) and iBGP sessions are not
affected; they wait for the hold timer or BFD. `no bgp fast-external-fallover` (JSON
`"no_fast_external_fallover": true` in `bgp`, or in a VRF's `bgp`) keeps the sessions up
across short link flaps. It changes in place. The reset is logged at info level
(`interface down: resetting the directly connected eBGP session (fast-external-fallover)`).

### BGP link state

BGP link state (RFC 9552, "BGP-LS") carries the topology of the IGPs over BGP to a
controller or a path computation element. Nothing is sent unless both parts are
configured: an IGP that is distributed, and a neighbor active in the family.

```
router ospf 1
 distribute link-state [instance-id N] [throttle SECONDS]
!
ipv6 router ospf 1                            ! and in the address families of "router ospfv3"
 distribute link-state instance-id 2
!
router isis
 distribute link-state instance-id 3          ! every level this router runs
!
router bgp 65000
 neighbor 192.0.2.10 remote-as 65000
 address-family link-state link-state
  neighbor 192.0.2.10 activate
 exit-address-family
```

| Option | Default | |
|---|---|---|
| `instance-id 0-18446744073709551615` | 0 | Names the IGP domain. Use the **same** number on every router that distributes one domain, and a **different** one for each other domain: a consumer takes routes with the same number for one network. |
| `throttle 1-3600` | 5 | Least time in seconds between two updates of one database. The first change after a quiet time is sent at once. |

- The family is off for every neighbor, whatever `bgp default ipv4-unicast` says.
  Activating it on a running session resets the session, as for every family.
- A router needs no IGP to pass on link-state routes from others: activate the family on
  the neighbors, with `route-reflector-client` where it reflects.
- `route-map`, `filter-list`, communities, `maximum-prefix`, `next-hop-self` and
  `additional-paths` work on the family. Prefix lists and outbound route filters do not
  apply: its routes have no prefix to compare. Use `maximum-prefix` as the limit towards a
  neighbor you do not control.
- `distribute link-state` works in the default instance only and is refused for an IGP in a VRF.
  The IPv4 and IPv6 families of OSPFv3 are two databases and need different instance-ids.
- Changing any of this does not touch the IGP's adjacencies.

JSON: `distribute_link_state` (`instance_id` as a string, `throttle`) in `ospf`, `ospf6`,
`isis` and the address families of `ospfv3`; `link-state` in a neighbor's `families`. What
is advertised, and what is not, is in [routing.md](routing.md#bgp-link-state).

### BGP address-family activation

The families a session carries follow IOS:

- With `bgp default ipv4-unicast` (the default) every neighbor and peer group is active
  in IPv4 unicast unless `no neighbor X activate` is set under `address-family ipv4
  unicast`. The running configuration shows the activation under `address-family ipv4
  unicast`, as IOS does.
- Every other family (IPv6 unicast, multicast, VPNv4/VPNv6, RTC, FlowSpec, EVPN, VPLS, link state)
  needs `neighbor X activate` in its address family. This includes IPv6 neighbors: an
  IPv6 session is active in IPv4 unicast too unless deactivated, as on IOS.
- `no bgp default ipv4-unicast` turns the IPv4 default off: a neighbor carries only the
  families it is activated in. Neighbors that already show `neighbor X activate` under
  `address-family ipv4 unicast` keep it, as on IOS; a neighbor added afterwards does not
  get IPv4 unicast.
- Labeled unicast is IPv4 or IPv6 unicast with `neighbor X send-label`, which also
  activates the family.
- A neighbor active in no family stays `Idle` (`show ip bgp neighbors` says "not active
  in any address family") and refuses connections: an OPEN without multiprotocol
  capabilities would mean IPv4 unicast to the peer.

In a VRF, a neighbor is active in the address families it is configured in, and a member
follows its group there: see [routing.md](routing.md#peer-groups-in-a-vrf).

Each family has three states per neighbor or peer group: activated (`neighbor X
activate`), deactivated (`no neighbor X activate`) or not configured. A member of a peer
group takes each family it leaves unconfigured from the group, and the group from
`bgp default ipv4-unicast`; a member can deactivate a family the group activates, or
activate one the group does not. Dynamic neighbors (`bgp listen range`) take the group's
families. `no neighbor X activate` is kept in the configuration only where it changes
something: in IPv4 unicast with the default on, or for a member whose group is active
in that family.

```
router bgp 65001
 bgp default ipv4-unicast
 neighbor 2001:db8::2 remote-as 65002
 neighbor 10.0.0.9 remote-as 65001
 neighbor CORE peer-group
 neighbor CORE remote-as 65001
 neighbor 10.0.1.2 peer-group CORE
 !
 address-family ipv4 unicast
  no neighbor 2001:db8::2 activate       ! an IPv6-only session
  no neighbor 10.0.0.9 activate          ! a VPN-only session
  neighbor CORE activate
  no neighbor 10.0.1.2 activate          ! this member leaves the group's IPv4 unicast
 exit-address-family
 !
 address-family ipv6 unicast
  neighbor 2001:db8::2 activate
  neighbor CORE activate
 exit-address-family
 !
 address-family vpnv4 unicast
  neighbor 10.0.0.9 activate
 exit-address-family
```

In a VRF (`address-family ipv4|ipv6 vrf NAME`) a neighbor is active in each address
family it is configured in, unless `no neighbor X activate` follows there.

**Changing the families of an established session resets it.** The families are
capabilities in the OPEN message, so, as on IOS, only a new session can change them:
the router resets only that session, logs `address families changed: resetting the
session to renegotiate capabilities` with the families added (`+`) and removed (`-`),
and the routes of a removed family are withdrawn in both directions. Toggling `bgp
default ipv4-unicast` resets only the sessions whose families it changes.

JSON: `families` lists the activated families, `deactivated_families` the deactivated
ones, and `bgp.default_ipv4_unicast` is the default (`true` or `false`).

**Configurations from earlier versions.** Before these states existed, a neighbor
without any `activate` line was active in IPv4 and IPv6 unicast, a neighbor with
`activate` lines exactly in those families, and a member's lines replaced its group's.
A configuration without a `bgp default ipv4-unicast` or `no bgp default ipv4-unicast`
line under `router bgp` (in JSON: without `default_ipv4_unicast`) is read with those old
rules and converted when it is loaded into explicit states that negotiate exactly the
same families:

- a neighbor or group without `activate` lines gets `activate` in IPv4 and IPv6 unicast;
- a neighbor whose families leave out IPv4 unicast (or some of its group's families)
  gets `no neighbor X activate` there;
- `bgp default ipv4-unicast` is set.

The router always writes the `bgp default` line, so a configuration it saved is never
read with the old rules again. Conversion was chosen over a permanent compatibility flag
so that one rule, IOS's, applies to every running configuration, and the saved text says
exactly what each session carries. The cost: a configuration written by hand without the
`bgp default` line is read the old way. Add `bgp default ipv4-unicast` to hand-written
configurations that expect IOS behaviour. A `router bgp` block created in `configure
terminal` gets the line automatically.

`distance bgp EXTERNAL INTERNAL LOCAL` (1-255 each, default 20 200 200) sets the
administrative distance of eBGP and iBGP routes in the global table, IPv4 and IPv6; a
change is applied to every installed route without resetting a session. BGP never
installs its own local routes (network, redistribute, aggregate), so LOCAL is kept for
IOS compatibility and has no effect. A VRF's BGP instance takes its own `distance bgp`
in `address-family ipv4 vrf NAME` (or `ipv6 vrf NAME`; one setting per VRF, rendered in
the IPv4 block; JSON `distance` in the VRF's `bgp`), also applied in place; without it the
VRF's neighbors get 20 and 200. VPN routes imported into a VRF keep 20 and 200. A `redistribute` route-map sees the RIB route's protocol and tag
(`match source-protocol`, `match tag`).

### BGP labeled unicast

```
router bgp 65001
 neighbor 10.40.0.2 remote-as 65007
 address-family ipv4 unicast
  neighbor 10.40.0.2 activate
  neighbor 10.40.0.2 send-label
  network 172.16.0.0 mask 255.255.255.0
 exit-address-family
 address-family ipv6 unicast
  neighbor 10.40.0.2 activate
  neighbor 10.40.0.2 send-label explicit-null
  network 2001:db8:172::/64
 exit-address-family
```

By default a peer exchanges plain unicast. Under IPv4 or IPv6, `send-label`
selects labeled unicast instead and activates the family. The JSON neighbor
setting for the example is `"send_label":{"ipv4":"implicit-null","ipv6":"explicit-null"}`.
Give the link an IPv6 address for IPv6 export. Configure MPLS input on
the receiving link for explicit null and use a kernel with MPLS support.
See [routing](routing.md#labeled-unicast) for label behavior.

### MPLS with BGP labels

```
interface eth2
 mpls bgp forwarding            ! accept labelled packets without LDP
!
route-map LU-OUT permit 10
 match ip address prefix-list LOOPBACKS
 set mpls-label                 ! only these routes go to the LU neighbor
!
router bgp 64500
 no bgp default route-target filter   ! keep VPN routes no VRF imports (option B ASBR)
 address-family vpnv4 unicast
  neighbor 10.255.0.2 activate
  neighbor 10.255.0.2 next-hop-self
  neighbor 192.0.2.2 activate
  neighbor 192.0.2.2 next-hop-unchanged
 exit-address-family
 address-family ipv4 unicast
  neighbor 192.0.2.6 send-label
  neighbor 192.0.2.6 route-map LU-OUT out
 exit-address-family
```

- `mpls bgp forwarding` (JSON `mpls_bgp_forwarding`, a list of interfaces) turns on
  labelled input on the interface. It is automatic toward directly connected neighbors
  active in VPNv4/VPNv6 or with `send-label`; set it for multihop neighbors. Not allowed on
  an interface in a VRF.
- `bgp default route-target filter` is on by default: VPN routes no VRF imports are
  dropped, unless the router has VPN route reflector clients. `no bgp default
  route-target filter` (JSON `"no_route_target_filter": true` in `bgp`) keeps them, as an
  inter-AS option B ASBR needs.
- `neighbor X prefix-list|route-map|filter-list NAME in|out` under `router bgp` applies to
  every family. Inside an `address-family` block (global or `vrf`) it applies to that
  family only, overrides the `router bgp` line of the same filter for that family, and is
  written back inside the block, as on IOS and FRR. Peer groups work the same way; a
  member's own filter (per family, then for all families) wins over the group's. Peer-policy
  templates take these filters under the template, for every family. Example: separate
  IPv4 and IPv6 lists on one dual-stack session:

  ```
  router bgp 65000
   neighbor 2001:db8::2 remote-as 65002
   address-family ipv4 unicast
    neighbor 2001:db8::2 prefix-list CUST-V4 in
   exit-address-family
   address-family ipv6 unicast
    neighbor 2001:db8::2 activate
    neighbor 2001:db8::2 prefix-list CUST-V6 in
   exit-address-family
  ```

  JSON: `af_policy` on the neighbor or peer group, keyed by family (`ipv4`, `ipv6`,
  `ipv4-multicast`, `ipv4-vpn`, `evpn`, ...), with the fields `prefix_list_in`,
  `prefix_list_out`, `route_map_in`, `route_map_out`, `filter_list_in`, `filter_list_out`:
  `"af_policy": {"ipv6": {"prefix_list_in": "CUST-V6"}}`. A prefix-list filters only IPv4
  and IPv6 unicast and multicast routes; labeled unicast uses the unicast family's filters.
  A prefix-list name with no entries of the route's family denies the route, so a
  `router bgp` line naming an IPv6-only list still denies every IPv4 route.
- `next-hop-self`, `next-hop-unchanged`, `soft-reconfiguration`, `route-reflector-client`,
  `allowas-in`, `as-override`, `weight`, `send-community` and `inherit peer-policy` are
  accepted inside an address family as on IOS, but apply to the neighbor in every family
  and are written back under `router bgp`.
- `set mpls-label` (JSON `"mpls_label": true` in a route-map's `set`): in a neighbor's
  outbound route-map, only the routes it is set on are sent to that labeled unicast
  neighbor; in a `network` or `redistribute` route-map, only the local routes it is set on.

The kernel MPLS table is opened as soon as BGP uses labels. Labels, the swap entries and
the three inter-AS options are described in [mpls-bgp.md](mpls-bgp.md).

## Routing policy

```
ip prefix-list NAME seq 5 permit 10.0.0.0/8 [ge N] [le N]
ipv6 prefix-list NAME seq 5 permit 2001:db8::/32 le 64
bgp community-list standard NAME seq 5 permit 65002:100 no-export
bgp community-list expanded NAME seq 10 permit ^65002:.*
bgp large-community-list standard NAME seq 5 permit 65001:0:1
bgp extcommunity-list standard NAME seq 5 permit rt 65000:100
bgp as-path access-list NAME seq 5 permit ^65002_
!
route-map NAME permit|deny SEQ
 match ip address prefix-list NAME | match ipv6 address prefix-list NAME
 match community NAME [exact-match] | match large-community NAME | match extcommunity NAME
 match as-path NAME | match metric N | match local-preference N | match origin igp|egp|incomplete
 match peer A.B.C.D | match evpn route-type macip|multicast|prefix|ead|es | match evpn vni N
 set metric BANDWIDTH DELAY RELIABILITY LOAD MTU  ! for redistribution into EIGRP only
 set local-preference N | set metric [+|-]N | set weight N | set origin igp|egp|incomplete
 set as-path prepend ASN... | set as-path prepend last-as N | set as-path exclude ASN...
 set community AA:NN|no-export|no-advertise|local-AS|graceful-shutdown... [additive] | set community none
 set comm-list NAME delete | set large-comm-list NAME delete
 set large-community GA:LD1:LD2... [additive] | set large-community none
 set extcommunity rt ASN:NN... | set extcommunity soo ASN:NN | set extcommunity none
 set extcommunity bandwidth MBPS|cumulative|num-multipaths [transitive]
 set extcommunity color N                        ! for a segment routing policy
 set label-index N                               ! BGP prefix SID, 0 to 1048560
 set aigp-metric N|igp-metric
 set ip next-hop A.B.C.D|peer-address|unchanged | set ipv6 next-hop global X:X::X
 on-match next | on-match goto SEQ        ! "continue [SEQ]" is accepted and shown as on-match
 call NAME
 match source-protocol bgp|connected|static|ospf|ospf6|isis|rip|ripng|eigrp|eigrp6|babel|dhcp|kernel|leak
 match tag N | set tag N | set metric-type type-1|type-2
```

`match source-protocol` and `match tag` look at the RIB route that a `redistribute`
statement (BGP, OSPF, OSPFv3) takes: its protocol and its tag (static routes carry a
`tag`). On paths learned from BGP peers the protocol is `bgp` and the tag 0. `set tag`
and `set metric-type` act on redistribution into OSPF and OSPFv3 (and `default-information
originate`); BGP ignores them.

Route-maps are referenced by:
- neighbors (`in`/`out`);
- `network` and `redistribute` statements;
- VRF `import map` / `export map`.

Every referenced route-map, prefix-list and community or AS-path list must exist, or the
configuration is rejected. A route that matches no entry of a route-map is denied. An
entry with no `match` lines matches everything.

## VRFs

```
vrf definition NAME
 rd ASN:NN | A.B.C.D:NN            ! enables VPNv4/VPNv6 export
 route-target both|import|export ASN:NN
 vni N                             ! EVPN L3VNI: type-5 routes (needs "l2vpn evpn" with a vtep)
 vni N fabric-external             ! the L3VNI of the fabrics of peer-type fabric-external neighbors (vrf-vpn.md)
 route-target both|import|export ASN:NN fabric-external   ! their route targets (default: those above)
 evpn host-routes                  ! install the host routes of other VTEPs (evpn-irb.md)
 table N                           ! kernel table (default 1001, 1002, ...: vrf-vpn.md, Table numbers)
 mpls label N                      ! per-VRF VPN label (default 1000, 1001, ...)
 import map ROUTE-MAP
 export map ROUTE-MAP
 [no] export static                ! leak static routes to local VRFs also when BGP does not have them (vrf-vpn.md)
 address-family ipv4 | ipv6        ! multicast VPN (mvpn.md), all off by default
  mdt auto-discovery ingress-replication
  mdt default ingress-replication
  mdt overlay use-bgp [spt-only]   ! source trees only, with or without the word
  mdt limit joins N                ! 1-10000 (1000) flows across the core, each direction
  mdt limit sources N              ! 1-10000 (1000) active sources, each direction
 exit-address-family
```

[vrf-vpn.md](vrf-vpn.md) explains how VRFs work, [mvpn.md](mvpn.md) multicast between the sites
of a VPN. The three `mdt` lines, `ip multicast-routing vrf NAME` and `address-family ipv4 mvpn` in
`router bgp` belong together; `show mvpn` says what is missing.

A border gateway whose fabrics have different L3VNIs for the VRF
([vrf-vpn.md](vrf-vpn.md#another-l3vni-in-the-other-fabric)):

```
vrf definition red
 vni 5000
 route-target both 65001:5000
 vni 6000 fabric-external
 route-target both 65002:6000 fabric-external
```

`no vni` without a number removes both VNIs, and `no vni 6000 fabric-external` only the second. JSON: `vni_external`,
`route_targets_external`, `import_rt_external`, `export_rt_external`.

Also as on IOS, `vrf forwarding NAME` in `configure terminal` removes the interface's
`ip address` and `ipv6 address` lines, and so does `no vrf forwarding`:

```
% Interface eth1 IPv4 disabled and address(es) removed due to enabling VRF red
```

Enter the addresses again after it.

The `ip pim` and `ip igmp` lines go too, with a message, when the interface leaves a VRF that has
`ip multicast-routing vrf NAME` for the default table, or for a VRF without that line, while
multicast routing is off in the default table: they would turn it on there. Where it is on, they stay.

Entering the VRF the interface is already in changes
nothing, and a VRF without a `vrf definition` is refused with `% VRF NAME not configured`.
A configuration file or API upload is taken as written, with both the VRF and the
addresses.

An address removed from the configuration, in this way or with `no ip address`, is also
deleted from the kernel interface when the change is applied.

As on IOS, a VRF is not an interface. The Linux devices behind it (the VRF device, named
after the VRF, and `l3brVNI` and `l3vxVNI` for an L3VNI) are left out of every `show`
command, Tab completion and the web UI. `interface NAME` refuses them, and a
configuration that names one is rejected. A VRF cannot be called `lo` or `LoopbackN`.
`show vrf` lists each VRF's interfaces. To give a VRF an address of its own, add a
[loopback](#loopback-interfaces) to it.

## MPLS and LDP

```
interface eth1
 mpls ip                                          ! LDP and labelled packets on this interface
!
mpls ldp router-id A.B.C.D                        ! LSR ID (default: router-id)
mpls ldp discovery transport-address A.B.C.D      ! session address (default: the LSR ID)
mpls ldp discovery hello interval SECONDS         ! default 5
mpls ldp discovery hello holdtime SECONDS         ! default 15
mpls ldp discovery targeted-hello holdtime SECONDS ! default 45
mpls ldp discovery targeted-hello accept          ! answer targeted hellos from any router
mpls ldp holdtime SECONDS                         ! session keepalive hold time, default 180
mpls ldp neighbor A.B.C.D targeted                ! multihop session with that LSR
mpls ldp neighbor A.B.C.D password WORD           ! TCP MD5
mpls ldp explicit-null                            ! advertise label 0 for connected networks
mpls ldp label                                    ! label allocation sub-mode (IOS XE)
 allocate global host-routes                      ! labels for /32 prefixes only
 allocate global prefix-list NAME                 ! labels only for eligible prefixes the ip prefix-list permits
mpls label range MIN MAX                          ! default 16 1048575
no mpls ip propagate-ttl                          ! hide the core from traceroute
mpls forwarding backend linux|ebpf-tc|ebpf-xdp|hybrid|vpp ! who forwards labelled packets, default linux
mpls forwarding xdp-mode auto|native|generic      ! XDP attach mode for ebpf-xdp, default auto
mpls forwarding entries N                         ! fast path table size, 1024-1048576, default 16384
interface eth1
 mpls forwarding backend linux|ebpf-tc|ebpf-xdp|hybrid|vpp ! override the global backend here
```

Example of a provider edge with one core link:

```
interface loop0
 ip address 10.255.0.1/32
 ip ospf 1 area 0.0.0.0
!
interface eth1
 ip address 10.1.1.1/24
 ip ospf 1 area 0.0.0.0
 mpls ip
```

In JSON this is the `mpls` object: `interfaces`, `router_id`, `transport_address`,
`label_min`, `label_max`, `hello_interval`, `hello_holdtime`, `targeted_holdtime`,
`holdtime`, `explicit_null`, `host_routes_only`, `no_propagate_ttl`, `accept_targeted`, and
`neighbors` (each `address`, `targeted`, `password`). Changing any of these restarts MPLS
and LDP only; other protocols keep running. [mpls.md](mpls.md) explains the behaviour.

### Segment routing

```
segment-routing mpls                              ! off by default
 global-block 16000 23999                         ! labels of prefix SIDs (SRGB), the default
 local-block 15000 15999                          ! SRLB, the default
 connected-prefix-sid-map
  address-family ipv4                             ! or ipv6 (IS-IS, OSPFv3)
   192.0.2.1/32 index 1 range 1                   ! or: 192.0.2.1/32 absolute 16001 range 1
  exit-address-family
 set-attributes
  address-family ipv4
   sr-label-preferred                             ! use the SID's label where LDP has one too
   explicit-null                                  ! neighbors keep a label up to this router
  exit-address-family
 mapping-server                                   ! SIDs for routers without segment routing
  prefix-sid-map
   address-family ipv4
    198.51.100.0/32 index 200 range 50
   exit-address-family
!
router isis                                       ! or router ospf N, ipv6 router ospf N, router ospfv3 N
 segment-routing mpls
 segment-routing prefix-sid-map advertise-local   ! send the mapping server's entries
 segment-routing prefix-sid-map receive disable   ! ignore those of others
interface Loopback1
 isis prefix-attributes n-flag-clear              ! an anycast address
 ip ospf prefix-attributes n-flag-clear
 ipv6 ospf prefix-attributes n-flag-clear         ! or: ospfv3 [N [ipv4|ipv6]] prefix-attributes n-flag-clear
ipv6 router ospf 1                                ! or router ospfv3 N, or an address family of it
 extended-lsa only                                ! RFC 8362 LSAs instead of RFC 5340's, on every router
```

Every router gets its own index. Changes apply without resetting an adjacency. A label range
that is already in use is reported by `show segment-routing mpls state` and segment routing
waits for it. OSPFv3 carries SIDs in extended LSAs, by default beside the usual ones: use
`extended-lsa only` only if all its routers do ([why](segment-routing.md#ospfv3)).
In JSON: `segment_routing.mpls`, and `segment_routing` under `isis`, `ospf` and `ospf6`
(there also `extended_lsa_only`).
[segment-routing.md](segment-routing.md) explains the commands, their defaults and how
segment routing works next to LDP.

#### BGP prefix SIDs

```
route-map LOOPBACK permit 10
 set label-index 101                    ! 0 to 1048560: the SID's index in the global block
!
router bgp 65001
 address-family ipv4 unicast            ! or ipv6 unicast
  segment-routing mpls                  ! off by default; needs the global segment-routing mpls
  network 203.0.113.1 mask 255.255.255.255 route-map LOOPBACK
  neighbor 192.0.2.2 send-label
  neighbor 192.0.2.2 prefix-sid         ! accept from and send to this eBGP neighbor
  neighbor 203.0.113.9 prefix-sid disable   ! an iBGP neighbor outside of the domain
 exit-address-family
```

- `segment-routing mpls` in BGP's IPv4 or IPv6 unicast family: labeled unicast routes with a label
  index get their label from the global block, and this router's own routes are sent with the
  index of `connected-prefix-sid-map` or `set label-index`. JSON: `"segment_routing_mpls": true`
  under `bgp.af_options.ipv4` or `.ipv6`.
- `neighbor X prefix-sid [disable]` also works for a peer group. The
  default is on for iBGP and confederation neighbors and off for eBGP. JSON: `"prefix_sid": "enable"`
  or `"disable"` under the neighbor's `af_options`. This command is bgprouter's own.
- `set label-index N` (JSON `"label_index"` in a route-map's `set`) has the syntax of IOS XR and FRR.
  It works for `network`, `redistribute` and a neighbor's route-maps.

Changes apply without resetting a session. How labels are chosen, conflicts and the reasons for
the defaults: [segment-routing.md](segment-routing.md#bgp-prefix-sids).

#### Segment routing policies

```
segment-routing traffic-eng                       ! needs segment-routing mpls, or srv6 for lists of SIDs
 segment-list name VIA-P2
  index 10 mpls label 16003                       ! a prefix, adjacency or binding SID
  index 20 mpls adjacency 198.51.100.9            ! or the link to the neighbor with this address
 policy TO-PE2
  color 10 end-point ipv4 192.0.2.4               ! or ipv6; BGP routes with colour 10 and this next hop
  binding-sid mpls 15001                          ! default: a dynamic label
  shutdown                                        ! take it out of use
  candidate-paths
   preference 200                                 ! 1-65535, the highest valid one is used
    explicit segment-list VIA-P2 weight 3         ! several lists share the traffic; default weight 1
   preference 150
    constraints
     segments
      algorithm 128                               ! the end point's SID of a flexible algorithm
    dynamic
   preference 100
    dynamic                                       ! the end point's node SID
     metric
      type igp                                    ! te and delay only with an algorithm
!
route-map GOLD permit 10
 set extcommunity color 10                        ! replaces the colour of the route
router bgp 65000
 address-family ipv4 sr-policy                    ! or ipv6: policies from a controller (SAFI 73)
  neighbor 192.0.2.99 activate
```

Over [SRv6](segment-routing.md#policies-over-srv6) the segments are SIDs, and the policy needs `segment-routing srv6`:

```
segment-routing traffic-eng
 segment-list name VIA-P2-V6
  no topology-check                               ! trust SIDs outside of the locators that are known; default: check
  index 10 srv6 sid 2001:db8:a2:1::               ! no labels in the same list
 policy TO-PE2-V6
  color 20 end-point ipv6 2001:db8:ffff::4
  binding-sid srv6 2001:db8:a1:9::                ! default: none
  candidate-paths
   preference 100
    explicit segment-list VIA-P2-V6
 policy LOW-DELAY
  color 30 end-point ipv6 2001:db8:ffff::4
  srv6                                            ! nothing else says that it is one of SRv6
   locator MAIN binding-sid dynamic               ! a binding SID that the router chooses
  candidate-paths
   preference 100
    constraints
     segments
      algorithm 128                               ! the End SID in a locator of the algorithm
    dynamic
```

A segment list has at most 12 segments (10 SIDs); two policies cannot share a colour and end point, or a
binding SID. In JSON the SRv6 parts are `sid` of a segment, `no_topology_check` of a list, and `srv6` and
`binding_sid_srv6` of a policy. A policy that cannot work (an unknown list, no valid path) loads and is shown as
down with the reason, and its traffic takes the IGP's path. In JSON:
`segment_routing.traffic_eng`, `extcommunity_color` in a route-map's `set`, and
`ipv4-sr-policy` and `ipv6-sr-policy` in a neighbor's `families`. See
[segment-routing.md](segment-routing.md#policies).

#### Flexible algorithms

```
segment-routing mpls
 connected-prefix-sid-map
  address-family ipv4 algorithm 128               ! SIDs of the algorithm; 128-255
   192.0.2.1/32 index 801 range 1
  exit-address-family
!
router isis                                       ! or router ospf N, ipv6 router ospf N, router ospfv3 N
 affinity-map RED bit-position 0
 flex-algo 128                                    ! take part
  advertise-definition                            ! and say what the algorithm is
  metric-type delay                               ! or te (OSPF: te-metric); default: IGP
  priority 200                                    ! default 128, the highest wins
  prefix-metric                                   ! own metric between areas and levels
  affinity
   exclude-any                                    ! or include-any, include-all
    name RED
  srlg exclude-any 100
!
interface Ethernet1
 isis affinity flex-algo                          ! or ip ospf affinity flex-algo
  name RED
 isis te-metric flex-algo 10                      ! or ip ospf te-metric flex-algo 10
 srlg gid 100
!
performance-measurement                           ! link delays, typed by hand
 interface Ethernet1
  delay-measurement
   advertise-delay 1500                           ! microseconds
```

OSPFv3 has the same commands, and on interfaces those of its two spellings:

```
ipv6 router ospf 1                                ! or router ospfv3 1, or its address-family
 affinity-map RED bit-position 0
 flex-algo 128
  advertise-definition
  metric-type te-metric
!
interface Ethernet1
 ipv6 ospf affinity flex-algo                     ! or ospfv3 [N [ipv4|ipv6]] affinity flex-algo
  name RED
 ipv6 ospf te-metric flex-algo 10                 ! or ospfv3 [N [ipv4|ipv6]] te-metric flex-algo 10
```

Under `router ospfv3 N` both address families have the algorithms and the map; an
`address-family` that names an algorithm or an affinity itself has its own instead. An address
family of a VRF ignores those of the process, and refuses its own.

A block that is not complete is not used, and `show isis flex-algo`, `show ip ospf flex-algo`
or `show ipv6 ospf flex-algo` says why. In JSON: `flex_algo` and `affinity_map` under `isis`,
`ospf` and `ospf6`; `flex_algo_affinity` and `flex_algo_te_metric` on their interfaces;
`performance_measurement`, `srlg`, and `flex_algo` in the address families of
`segment_routing.mpls`. See [segment-routing.md](segment-routing.md#flexible-algorithms).

### MPLS traffic engineering

```
mpls traffic-eng tunnels                          ! off by default
mpls traffic-eng reoptimize timers frequency 3600 ! seconds, the default; 0 never
ip rsvp signalling hello                          ! find lost neighbors (4 hellos)
ip rsvp signalling refresh interval 30000         ! ms, the default
ip rsvp signalling refresh misses 4               ! the default
ip rsvp signalling refresh reduction              ! RFC 2961
ip explicit-path name south
 index 10 next-address 10.0.2.3                   ! index is optional; also: next-address strict
 index 20 next-address loose 192.0.2.9
 index 30 exclude-address 10.0.7.1
interface GigabitEthernet0/0
 mpls traffic-eng tunnels                         ! tunnels may use the link
 mpls traffic-eng administrative-weight 20        ! default: the IGP's metric
 mpls traffic-eng attribute-flags 0x1
 mpls traffic-eng backup-path Tunnel9             ! link protection
 ip rsvp bandwidth 100000 50000                   ! kb/s in all [and per reservation]; default 75 %
interface Tunnel1
 ip unnumbered Loopback0
 tunnel mode mpls traffic-eng
 tunnel destination 192.0.2.4
 tunnel mpls traffic-eng path-option 10 explicit name south lockdown
 tunnel mpls traffic-eng path-option 20 dynamic
 tunnel mpls traffic-eng bandwidth 20000
 tunnel mpls traffic-eng priority 5 4             ! setup and hold, default 7 7
 tunnel mpls traffic-eng affinity 0x1 mask 0xFF   ! default 0x0 mask 0xFFFF
 tunnel mpls traffic-eng path-selection metric igp ! default: te
 tunnel mpls traffic-eng autoroute announce
 tunnel mpls traffic-eng autoroute metric relative -5 ! or: metric absolute 10
 tunnel mpls traffic-eng record-route
 tunnel mpls traffic-eng fast-reroute
router ospf 1
 mpls traffic-eng area 0
 mpls traffic-eng router-id Loopback0             ! default: the OSPF router ID
router isis
 mpls traffic-eng level-2                         ! or level-1
 mpls traffic-eng router-id Loopback0
```

Changes apply without resetting an adjacency; a tunnel moves without loss. In JSON:
`mpls_traffic_eng`, at the top level, in a tunnel's `gre`, and under `ospf` and `isis`. [mpls-te.md](mpls-te.md)
explains the commands, their limits and how to check a tunnel.

### LDP label allocation

LDP binds labels to connected, static, OSPF and IS-IS routes, never to iBGP or eBGP
routes (as IOS XE and FRR). The `mpls ldp label` sub-mode narrows that set; it cannot
widen it:

```
ip prefix-list LOOPBACKS seq 5 permit 10.255.0.0/16 ge 32
!
mpls ldp label
 allocate global prefix-list LOOPBACKS   ! only the prefixes the list permits
 allocate global host-routes             ! only /32 prefixes
```

Default: every eligible prefix. The prefix-list must be defined (`ip prefix-list`). Both
lines may be given, and a prefix then needs both. The one-line forms `mpls ldp label
allocate global host-routes|prefix-list NAME` are accepted too; the configuration is shown
in the sub-mode. In JSON: `host_routes_only` and `label_allocation.prefix_list` in the
`mpls` object. A change of the prefix-list or of its entries applies in place (unit
`ldp-label-allocation`): LDP withdraws the labels of prefixes now denied and advertises
the new ones, without resetting sessions. For labels across an AS boundary, use BGP
labeled unicast or VPNv4/VPNv6 ([interas.md](interas.md)).

### LDP session protection

```
ip access-list standard CORE-LSR
 permit 10.255.0.0 0.0.255.255
!
mpls ldp session protection                          ! every neighbor, kept as long as the session
mpls ldp session protection for CORE-LSR duration 600
```

With session protection, LDP also sends targeted hellos to the transport address of each
neighbor it has a link adjacency with (all neighbors, or those whose LDP router ID the
standard access list permits) and accepts the neighbor's targeted hellos. The session then
has a second adjacency that does not depend on the link: when the link fails, the session and
its labels stay up while the IGP reroutes to the neighbor's transport address, and the labels
are ready at once when the link returns. After the last link adjacency is gone, the targeted
adjacency is kept for `duration` seconds (30-2147483; default and `infinite`: as long as the
session lasts), then dropped, and with it the session. The neighbor must answer targeted
hellos: session protection there too, or `mpls ldp discovery targeted-hello accept`
(`discovery targeted-hello accept` on FRR). The setting is live and does not restart LDP.
`show mpls ldp neighbor` shows the state per neighbor (`LDP Session Protection:`).
JSON: `mpls.session_protection` (`acl`, `duration`; 0 is infinite).

### LDP-IGP synchronization (OSPFv2)

```
router ospf 1
 mpls ldp sync                    ! off by default
!
mpls ldp igp sync holddown 10000  ! milliseconds; default: wait for ever
!
interface eth2
 mpls ip
 no mpls ldp igp sync             ! this link does not wait for LDP
```

With `mpls ldp sync` under `router ospf`, every OSPF interface that also has `mpls ip`
advertises its point-to-point and transit links with the maximum metric (65535) until LDP
is synchronized on it (RFC 5443): LDP has heard a hello there, and the session to every
peer it hears there is operational. Then the configured cost returns. Traffic so avoids a
link while labels across it are missing, instead of being dropped or sent unlabelled
(which breaks MPLS VPNs). Stub links keep their cost. `mpls ldp igp sync holddown MS` caps
the wait: after that the normal metric is used even without LDP. `no mpls ldp igp sync` on
an interface excludes it. Interfaces without `mpls ip`, and every interface while LDP does
not run, are not affected. JSON: `mpls_ldp_sync` in `ospf`; `igp_sync_holddown` and
`igp_sync_disabled` (interface names) in `mpls`. All three change in place, without
restarting LDP or OSPF. IS-IS does the same with `mpls ldp sync` under
`router isis` ([below](#is-is-ldp-synchronization)); OSPFv3 does not wait.

### MPLS forwarding backend (experimental)

By default the kernel forwards labelled packets. An eBPF fast path can forward the
common cases in front of it, and hands everything else to the kernel:

```
mpls forwarding backend hybrid      ! native XDP where the driver supports it, tc elsewhere
!
interface eth3
 mpls ip
 mpls forwarding backend linux      ! keep this link on the kernel
```

- `ebpf-tc`: a tc ingress program; swaps and pushes, leaves pops to the kernel.
- `ebpf-xdp`: an XDP program; swap, push, PHP and VPN pop. `mpls forwarding xdp-mode
  native` refuses generic XDP, `generic` forces it, `auto` tries native first.
- `hybrid`: native XDP, or tc where the driver has no native XDP.

Only native XDP forwards faster than the kernel; tc and generic XDP are slower
([measurements](mpls-ebpf-bench.md)). Changing the backend restarts no protocol. The fast path keeps the incoming traffic class
on a swap, where Linux clears it. It needs a kernel with MPLS as its fallback. VPN labels
stay with the kernel while a firewall is configured. Measured results and the full
design: [mpls-ebpf.md](mpls-ebpf.md), [mpls-ebpf-bench.md](mpls-ebpf-bench.md). JSON:
`forwarding_backend`, `forwarding_xdp_mode`, `forwarding_entries` and
`interface_backends` (`[{"name": "eth3", "backend": "linux"}]`) in the `mpls` object.

## Segment routing over IPv6 (SRv6)

Off by default. [srv6.md](srv6.md) explains it, with a complete example and the security of
the domain's border.

```
segment-routing srv6
 encapsulation source-address 2001:db8:ffff::1
 locators
  locator MAIN
   prefix fc00:0:1::/48 block-len 32 node-len 16 func-bits 16
  locator MICRO
   format usid-f3216
   prefix fcbb:bb00:1::/48
  locator FAST
   algorithm 128                                  ! packets to it follow flexible algorithm 128
   prefix fc00:80:1::/48 block-len 32 node-len 16
!
interface GigabitEthernet0/0
 segment-routing srv6
!
router isis
 flex-algo 128
 segment-routing srv6 locator MAIN
 segment-routing srv6 locator FAST
!
ipv6 router ospf 1                             ! or router ospfv3 1
 segment-routing srv6 locator MAIN
!
router bgp 65000
 address-family vpnv4
  neighbor 2001:db8:ffff::2 encapsulation-type srv6
 address-family ipv4 vrf red
  segment-routing srv6 locator MAIN
  segment-routing srv6 alloc mode per-vrf
```

- `segment-routing srv6` on an interface makes it part of the SR domain. Packets to SIDs are
  accepted there only, and dropped at every other interface.
- A locator that is named before it is defined is no error; `show segment-routing srv6
  manager` lists it as a problem.
- A locator with `algorithm N` (JSON: `algorithm`) is announced only while the IGP that announces it
  takes part in the [flexible algorithm](srv6.md#flexible-algorithms).
- Two locators may not overlap, and the encapsulation source may not be inside a micro-SID
  locator.
- A VRF whose locator is missing, or whose SID is not in the kernel, is announced with its
  MPLS label as before.

## L2VPN: pseudowires and VPLS

Ethernet pseudowires (EoMPLS, RFC 4447/4448) and VPLS (RFC 4761, 4762, 6074) run over the
MPLS core that the `mpls` commands above build. Every L2VPN command needs `mpls ip` on the
core interfaces and an LDP router ID, except pseudowires with `encapsulation l2tpv3`, which
run over plain IP ([below](#l2tpv3-pseudowires)); VFIs with auto-discovery also need
`router bgp`. The grammar follows IOS XE.

```
l2vpn xdp-mode auto|native|generic      ! where received frames are taken off a core interface: in the driver or not (default auto; l2vpn.md)
l2vpn router-id A.B.C.D                 ! PE address in BGP auto-discovery and FEC 129 (default: the LDP router ID)
!
pseudowire-class NAME                   ! settings shared by several pseudowires
 encapsulation mpls|l2tpv3              ! default mpls; always shown
 control-word                           ! require the control word; "no control-word" never uses it
 vc type ethernet|vlan                  ! PW type 5 (port, the default) or 4 (VLAN tag carried)
 no status                              ! signal faults by withdrawing the label, not with the PW Status TLV
!
interface eth3                          ! point-to-point: the whole port...
 xconnect A.B.C.D VCID encapsulation mpls [pw-class NAME] [mtu N]
interface eth4.100                      ! ...or one VLAN of it
 xconnect 10.255.0.2 200 encapsulation mpls
interface pw-ether1                     ! ...or end it in the router: pw-ether1 to pw-ether9999
 ip address 192.168.100.2 255.255.255.0 ! the router is the CE at this end
 xconnect 10.255.0.2 300 encapsulation mpls
!
l2vpn vfi context NAME                  ! a VPLS instance
 vpn id N                               ! required; the same on every PE of the VPN
 mtu N                                  ! MTU signalled to the other PEs, 64-9216, default 1500
 control-word                           ! as in a pseudowire-class ("no control-word" to never use it)
 member A.B.C.D encapsulation mpls [pw-class NAME]   ! manual neighbor, LDP FEC 128 with VC ID = vpn id
 autodiscovery bgp signaling ldp|bgp    ! find the other PEs with BGP (address-family l2vpn vpls)
  rd ASN:NN                             ! default ASN:VPN-ID
  route-target [both|import|export] ASN:NN   ! default ASN:VPN-ID both ways; "route-target X" means both
  vpls-id ASN:NN                        ! signaling ldp only: the FEC 129 AGI, default ASN:VPN-ID
  ve id N                               ! signaling bgp only, required: this site's VE ID, 1-16383
  ve range N                            ! signaling bgp only: label block size, 2-100, default 10
!
bridge-domain ID                        ! 1-16384: a learning bridge
 member INTERFACE                       ! an attachment circuit (port or subinterface); repeat for more
 member vfi NAME                        ! at most one VFI
 member access-vfi NAME                 ! the same VFI as a side of its own, next to a VNI
 member evpn-instance N                 ! an EVPN instance over MPLS (evpn-mpls.md)
 member vni VNI                         ! a VNI of EVPN over VXLAN, joined to the others (evpn-multisite.md)
 mac aging-time SECONDS                 ! 10-1000000, default 300
 no mac withdrawal                      ! do not send LDP MAC withdrawal when a circuit goes down
!
router bgp 65000
 address-family l2vpn vpls              ! AFI 25 / SAFI 65, for VFIs with autodiscovery
  neighbor A.B.C.D activate
  neighbor A.B.C.D suppress-signaling-protocol ldp   ! accepted for IOS compatibility, not stored
```

Which signalling a pseudowire uses depends on where it is configured:

| Configured as | Signalling | Must match on the other PE |
|---|---|---|
| `xconnect` | LDP FEC 128, PW ID = the VC ID | peer address, VC ID, MTU, `vc type` |
| VFI `member` | LDP FEC 128, PW ID = `vpn id` (RFC 4762) | `vpn id`, MTU, `vc type` |
| `autodiscovery bgp signaling ldp` | BGP auto-discovery (RFC 6074), then LDP FEC 129 | `vpls-id`, route targets, MTU |
| `autodiscovery bgp signaling bgp` | BGP label blocks (RFC 4761) | route targets, MTU, control word; a unique `ve id` per site |

Example: a PE with one EoMPLS port and one VPLS that finds its peers with BGP.

```
mpls ldp router-id 10.255.0.1
!
pseudowire-class VLAN
 encapsulation mpls
 vc type vlan
!
l2vpn vfi context CUSTOMER-A
 vpn id 100
 autodiscovery bgp signaling bgp
  ve id 1
!
bridge-domain 100
 member eth2
 member eth3.100
 member vfi CUSTOMER-A
!
interface eth1
 ip address 10.1.1.1/24
 ip ospf 1 area 0.0.0.0
 mpls ip
!
interface eth4
 xconnect 10.255.0.2 1000 encapsulation mpls pw-class VLAN mtu 1500
!
router bgp 65000
 neighbor 10.255.0.2 remote-as 65000
 neighbor 10.255.0.2 send-community extended
 !
 address-family l2vpn vpls
  neighbor 10.255.0.2 activate
 exit-address-family
```

Defaults: the control word is negotiated (offered when the dataplane supports it) unless
a class or VFI says `control-word` or `no control-word`; the MTU is 1500; the PW Status TLV
is used; MAC withdrawal is sent; RD, route targets and VPLS ID are `ASN:VPN-ID` with the
`router bgp` AS number.

What the configuration check refuses, with the line it names:

- a pseudowire over MPLS without MPLS (`needs MPLS`);
- an attachment circuit that is also a core (`mpls ip`) interface, a switch port, or used
  twice (by two `xconnect`s, two bridge domains, or both);
- two pseudowires to the same peer with the same ID: an `xconnect` VC ID that equals the
  `vpn id` of a VFI with that peer as a `member`;
- a `pw-class` that is not defined, two VFIs with the same `vpn id`, a VFI in two
  bridge domains;
- `rd`, `route-target`, `vpls-id` or `ve` without `autodiscovery`, `vpls-id` with
  `signaling bgp`, and `ve` with `signaling ldp`.

`configure terminal` applies every line as it is typed, so a VFI that is not complete yet
is accepted and stays down: one without `vpn id`, one in no bridge domain, one with
`autodiscovery` before `router bgp` exists, and one with `signaling bgp` but no `ve id`.
`show l2vpn vfi` prints the reason (`Not active: no vpn id`) until the missing line is
added.

Changing `signaling ldp` to `bgp` in `configure terminal` needs `no autodiscovery` first;
a second `autodiscovery` line with the other signalling is refused. `control-word` and
`no control-word` are both stored settings: to go back to negotiation, delete the line
from the configuration (or the class) rather than typing `no`. Remember
`address-family l2vpn vpls` / `activate` on the BGP sessions to the other PEs: without
it, auto-discovered VFIs find no neighbors. `neighbor X send-community extended` is
accepted, but route targets and the Layer2 Info community are always sent in this
family.

In JSON this is the `l2vpn` object: `router_id`; `pseudowire_classes` (each `name`,
`control_word` (`include`/`exclude`), `vc_type`, `no_status_tlv`, and what
[L2TPv3](#l2tpv3-pseudowires) adds); `xconnects` (each
`interface`, `peer`, `vc_id`, `pw_class`, `mtu`); `vfis` (each `name`, `vpn_id`, `members`
(`peer`, `pw_class`), `autodiscovery` (`ldp`/`bgp`), `rd`, `import_rt`, `export_rt`,
`vpls_id`, `ve_id`, `ve_range`, `control_word`, `mtu`); `bridge_domains` (each `id`,
`interfaces`, `vfi`, `mac_aging`, `no_mac_withdraw`). BGP neighbors carry the family as
`vpls` in `families`.

### L2TPv3 pseudowires

Pseudowires over IPv4 without MPLS; [l2vpn.md](l2vpn.md#l2tpv3-pseudowires) explains them.

```
l2tp-class NAME                         ! the control connection to a peer; all optional
 hostname WORD                          ! name sent to the peer (default: the host name)
 digest [secret WORD] [hash md5|sha]    ! sign control messages; md5 is the default. Two lines to change the secret
 password WORD                          ! secret of hidden AVPs, and of a digest without its own
 hidden                                 ! hide session IDs and cookies in control messages
 cookie size 4|8                        ! cookie in the data packets (default none; 8 is recommended)
 hello SECONDS                          ! keepalive, 0-1000, default 60; 0 turns it off
 receive-window N                       ! 1-5000, default 512
 retransmit retries N                   ! 5-1000, default 15
 retransmit timeout min|max SECONDS     ! 1-8, default 1 and 8
 retransmit initial retries N           ! of the first message, 1-1000, default 2
 retransmit initial timeout min|max SECONDS
 timeout setup SECONDS                  ! 60-6000, default 300
!
pseudowire-class NAME
 encapsulation l2tpv3
 protocol l2tpv3 [L2TP-CLASS]           ! the default, without a class
 protocol none                          ! no signalling: only for "xconnect ... manual"
 ip local interface INTERFACE           ! required: the source address, and the VRF
 ip pmtu                                ! DF bit in the outer header, fragment to the learned path MTU
 ip dfbit set                           ! the same
 ip tos value N                         ! 1-255, default 0
 ip ttl N                               ! 1-255, default the system's
 sequencing transmit|receive|both       ! sequence numbers; late packets are dropped
 vc type ethernet|vlan                  ! as with MPLS
!
interface eth1
 xconnect A.B.C.D VCID encapsulation l2tpv3 pw-class NAME [mtu N]
 xconnect A.B.C.D VCID pw-class NAME [mtu N]      ! the same: the class gives the encapsulation
interface eth2
 xconnect A.B.C.D VCID encapsulation l2tpv3 manual pw-class NAME [mtu N]
  l2tp id LOCAL REMOTE                  ! session IDs, 1-4294967295
  l2tp cookie local 4|8 LOW [HIGH]      ! what the peer must send; decimal, 32 bits each
  l2tp cookie remote 4|8 LOW [HIGH]     ! what we send
  l2tp hello L2TP-CLASS                 ! a control connection as the keepalive
!
l2vpn vfi context NAME
 vpn id N
 member A.B.C.D encapsulation l2tpv3 pw-class NAME
```

A `pw-class` is needed, because `ip local interface` is there. The encapsulation of the
line and of its class must be the same; a class or an `l2tp-class` that is not defined, and a
session ID used twice, are refused. A line that is still missing something (`ip local
interface`, `l2tp id`) is accepted, and the pseudowire stays down with the reason. An
`xconnect` line typed again replaces the pseudowire together with the lines below it. With
`input-policy drop` the firewall lets protocol 115 in from the configured peers by itself.

JSON: `l2tp_classes` (`name`, `hostname`, `password`, `digests` (`secret`, `hash`),
`hidden`, `cookie_size`, `hello_interval`, `no_hello`, `receive_window`,
`retransmit_retries`, `retransmit_timeout_min`, `retransmit_timeout_max`,
`retransmit_initial_retries`, `retransmit_initial_timeout_min`,
`retransmit_initial_timeout_max`, `setup_timeout`) in the `l2vpn` object; `encapsulation`,
`protocol`, `l2tp_class`, `local_interface`, `path_mtu_discovery`, `df_bit`, `tos`, `ttl` and
`sequencing` in a pseudowire class; `encapsulation` and `manual` (`local_session`,
`remote_session`, `local_cookie` and `remote_cookie` (`size`, `value`), `hello_class`) in an
xconnect; `encapsulation` in a VFI member.

## OSPF

```
router ospf 1
 hello-interval 10
 dead-interval 40
 passive-interface IF|ADDRESS
 redistribute connected|static|bgp|ospf6|isis|dhcp   ! "ospfv3 N" is another way to write ospf6
 area 0.0.0.1 stub [no-summary]
 area 2 nssa [no-summary] [no-redistribution] [no-default-information]
        [default-information-originate [metric N] [metric-type 1|2]]
 area 2 nssa translate type7 always|never|suppress-fa
 area 2 nssa range 203.0.113.0/24 [not-advertise | cost N]
 area 0.0.0.1 default-cost N
 area 0.0.0.1 range 10.9.0.0 255.255.0.0 [advertise | not-advertise | cost N] [substitute A.B.C.D/M]
 area 0.0.0.1 authentication [message-digest]
 area 0.0.0.1 filter-list prefix NAME in|out
 summary-address 198.51.100.0 255.255.255.0 [not-advertise | tag N]
 discard-route internal [DISTANCE]
 no discard-route external
 maximum-paths 8                    ! 1-32, also under ipv6 router ospf
 default-metric 50                  ! of redistributed routes whose line names no metric
 distribute-list prefix NAME in [IF] | out [PROTOCOL]
 log-adjacency-changes [detail]
!
interface eth2
 ip ospf 1 area 0.0.0.0              ! each interface names its area
 ip ospf cost 10
 ip ospf priority 1
 ip ospf network point-to-point     ! default: broadcast; also point-to-multipoint [non-broadcast], non-broadcast
 ip ospf hello-interval 5            ! per interface; the dead interval defaults to 4 hellos
 ip ospf dead-interval 20
 ip ospf dead-interval minimal hello-multiplier N   ! 1 s dead interval, N (3-20) hellos a second
 ip ospf retransmit-interval S                  ! default 5
 ip ospf transmit-delay S                       ! default 1
 ip ospf authentication [message-digest | null]
 ip ospf authentication-key PASSWORD            ! simple, up to 8 characters
 ip ospf message-digest-key ID md5 KEY          ! MD5, up to 16 characters; several to change keys
 ip ospf authentication key-chain NAME          ! HMAC-SHA (RFC 5709) or MD5 keys from a key chain
 ip ospf mtu-ignore                             ! form the adjacency across an MTU mismatch
```

`ip ospf mtu-ignore` (and `ipv6 ospf mtu-ignore` for OSPFv3) turns off the MTU check of
RFC 2328 section 10.6. Without it, a router drops the neighbor's database description
packets when they carry an interface MTU larger than its own, and the adjacency stays in
ExStart/Exchange (`dbd mtu mismatch` in the log). With it, the router accepts them, and
it writes MTU 0 into its own, so a neighbor without `mtu-ignore` accepts them too: as
FRR and VyOS do, one end is enough. It is off by default, and changes in place without
resetting the adjacency.

Use it only where the MTUs differ on purpose, such as a router on 9000 facing a switch
whose routed interface runs at 1500. The check exists because the two ends then disagree
on the largest packet: an LSA update bigger than the smaller MTU is lost, and the
adjacency can stall in Loading. Setting the same `mtu` on both ends is the better fix.

### OSPF areas, summaries and timers

```
router ospf 1
 area 1 range 10.1.0.0 255.255.0.0            ! area 1's routes leave it as one
 area 1 authentication message-digest         ! every interface of area 1
 area 2 nssa no-default-information
 area 2 nssa range 203.0.113.0/24             ! one type 5 LSA for the NSSA's externals
 summary-address 198.51.100.0 255.255.255.0   ! one external for the redistributed routes
 redistribute static
!
interface eth1
 ip ospf 1 area 1
 ip ospf message-digest-key 1 md5 OLDKEY
 ip ospf message-digest-key 2 md5 NEWKEY
```

Every command here works in `router ospf N vrf NAME` too and changes in place: only the
type of an area (normal, stub, NSSA) restarts the instance.

In configuration mode `area 1` and `area 0.0.0.1`, and a mask and a length, name the same
thing, whichever `show running-config` prints. `no area A nssa OPTION` (and `no area A stub
no-summary`) removes the option and keeps the area's type; `no area A nssa` makes it a normal
area.

**`area A range P`** (an address with a mask, or `P/LENGTH`) announces the intra-area routes
of area A that lie inside P to the other areas as one route, with the highest cost of its
components or `cost N`. `not-advertise` announces nothing for them. `substitute Q` (as in
FRR) announces Q instead of P. The most specific range that contains a route takes it.

**`summary-address P`** does the same for the externals this router announces: redistributed
routes, and type 7 LSAs it translates. The summary is of type 2 if one of its components
is, with their highest type 2 metric, else of type 1 with the highest metric. `tag N` sets its
route tag, `not-advertise` (or FRR's `no-advertise`) suppresses the components. The default
route is never part of a summary. It disappears with its last component. IOS's `nssa-only`
does not exist.

**Discard routes.** Traffic for an address that a summary covers but no component does comes
to this router; without a route for it, it would follow a less specific route, perhaps back
to where it came from. So each summary-address and `nssa range` in use installs a `Null0`
route with distance 254, as IOS does (`discard-route external N` sets the distance,
`no discard-route external` turns it off). **For `area range` this is off by default,
unlike IOS and FRR**, so that existing routers do not change: turn it on with
`discard-route internal [DISTANCE]` (110 without one). A real route for the same prefix wins.

**NSSA options** on the border router:

- A border router injects a type 7 default route into an NSSA, with the metric of
  `default-cost` and type 1. **IOS and FRR do so only with
  `default-information-originate`.** `no-default-information` turns it off;
  `default-information-originate metric N metric-type 1|2` sets its metric and type. With
  `no-summary` the default is a type 3 summary, as on IOS, and always there.
- `no-redistribution` keeps this router's own externals out of the area; the rest of the
  network still gets them.
- `translate type7 always` translates type 7 LSAs even if another border router has the
  higher router ID, `never` does not translate. The others do not learn of `never`: if this
  router has the highest router ID, configure `always` on another one, or nobody translates.
  `translate type7 suppress-fa` leaves the forwarding address out, so that traffic goes
  through this router.
- `nssa range P` (FRR; RFC 3101) announces the translated LSAs inside P as one, whose metric is
  the highest type 2 metric plus one (type 1: the highest), or `cost N`. A range is tried before
  `summary-address`.

**Authentication.** `area A authentication [message-digest]` sets the type for the
interfaces of the area that have no authentication of their own; the keys stay on the
interfaces. An interface with a key uses it even if the area says nothing (IOS would need
`ip ospf authentication` as well). `ip ospf authentication null` turns authentication off on
an interface whatever its area says. An area's virtual links belong to the backbone and take
the backbone's.

**Changing an MD5 key** without losing the adjacency, as on IOS: add the new key next to the
old one on every router of the link, then remove the old one everywhere. The key configured
last signs and all are accepted. Until every neighbor has used the newest key, each packet is
sent once per key; `show ip ospf interface` names the key. With other algorithms and
lifetimes use a [key chain](#key-chains-and-ospf-hmac-sha-authentication).

**Timers.** `dead-interval minimal hello-multiplier N` detects a lost neighbor within one
second with N hellos a second. Every router on the link needs the minimal dead interval; the
multipliers may differ. It costs CPU per interface: [BFD](#bfd) is faster and cheaper where the
neighbor has it. `retransmit-interval` is how long an update waits for its acknowledgement
before it is sent again; `transmit-delay` is what each LSA ages on its way out, for slow links.

**`maximum-paths N`** (OSPFv2 and OSPFv3) limits the equal-cost paths of a route. The default
stays 8.

JSON, under `ospf`: `summary_addresses` (`prefix`, `not_advertise`, `tag`), `discard_route`
(`internal`, `internal_distance`, `no_external`, `external_distance`), `maximum_paths`;
under `areas[]`: `authentication` (`simple`, `md5`), `ranges[].substitute`, `nssa_options`
(`translate`, `suppress_fa`, `no_redistribution`, `no_default`, `default_metric`,
`default_metric_type`, `ranges`), `virtual_link_options`; under `interfaces[]`:
`hello_multiplier`, `retransmit_interval`, `transmit_delay`, and `auth.more_keys` (`key_id`,
`key`) for further MD5 keys.

FRR lab: `bash lab/ospfareas/verify.sh`.

### OSPFv2 options

```
router ospf 1
 prefix-suppression                           ! links between routers stay out of the LSAs
 ttl-security all-interfaces hops 1
 max-lsa 20000 80 ignore-time 5 ignore-count 5 reset-time 10
 redistribute maximum-prefix 1000 75
 max-metric router-lsa external-lsa include-stub on-startup 300 summary-lsa 16711680
 no compatible rfc1583
 ospf abr-type cisco|ibm|standard
 shutdown
!
interface eth1
 ip ospf prefix-suppression [disable]
 ip ospf database-filter all out
 ip ospf ttl-security [hops 2 | disable]
 ip ospf shutdown
```

All are off by default, changed in place, and work in a VRF's instance too.

- **`prefix-suppression`** (RFC 6860) keeps the networks between routers out of the other
  routers' tables: less to compute, and the links cannot be reached from afar. The
  router-wide form covers every interface except loopbacks, passive interfaces and secondary
  addresses; on an interface the command, or `prefix-suppression disable`, wins. On a
  broadcast network the DR decides, so configure it on every router that may become DR. In an
  NSSA keep a loopback in the area: type 7 LSAs need a forwarding address that the others
  can reach. Tools that ping or trace link addresses stop working from other routers.
- **`ttl-security`** (GTSM, RFC 5082) sends with TTL 255 and drops packets that crossed more
  than `hops` routers (default 1), so nobody farther away can reach OSPF. Both ends need
  it: a neighbor without it sends with TTL 1 and is dropped. FRR has no such command for OSPF.
  Virtual links are exempt; sham links have their own `ttl-security`.
- **`max-lsa N [PERCENT]`** protects the router from a database that grows without bound: it
  logs a warning at PERCENT (default 75), and when other routers' LSAs exceed N for a minute, OSPF
  **stops** for `ignore-time` minutes (default 5) and starts again. After `ignore-count`
  times (default 5) it stays stopped until `clear ip ospf process`. The count starts over
  after `reset-time` minutes (default 10) without trouble. `warning-only` only logs. Choose N well above
  the normal size (`show ip ospf` shows the count).
- **`redistribute maximum-prefix N [PERCENT] [warning-only]`** announces at most N
  redistributed prefixes. Those already announced stay; the default route does not count.
- **`max-metric router-lsa`** takes these options in any order, on one line that replaces the last: `include-stub` also gives stub
  networks 65535, `external-lsa [M]` and `summary-lsa [M]` give this router's external and
  summary LSAs the metric M (default 16711680), so that other exits are preferred too.
- **`compatible rfc1583`** is on by default, as on IOS; `no compatible rfc1583` gives the rules of RFC 2328.
  See [the preference of paths](routing.md#ospfv2). Use the same on every router
  of the domain: a mix can loop. FRR has the RFC 2328 rules by default (`ospf rfc1583compatibility`).
- **`ospf abr-type`** (FRR's syntax, IOS has none): what a router between areas does without a
  neighbor in the backbone (RFC 3509). `cisco`, the default, then uses the summaries of its
  other areas for its own traffic; `ibm` also counts as border router while the
  backbone interfaces are down; `standard` (RFC 2328) is one with any two areas and only
  ever uses the backbone's summaries. FRR's `shortcut` does not exist.
- **`database-filter all out`** sends no LSA to the neighbors of the interface. They must learn
  the routes another way.
- **`shutdown`** of the process withdraws its LSAs and routes and keeps the configuration;
  `ip ospf shutdown` does it for one interface. Neighbors are told at once.

Not available: demand circuits, `max-metric ... wait-for-bgp`. JSON, under
`ospf`: `prefix_suppression`, `no_compatible_rfc1583`, `abr_type`, `max_lsa`,
`redistribute_maximum_prefix`, `ttl_security_hops`, `shutdown`, and in `max_metric`
`include_stub`, `external_lsa`, `summary_lsa`; per interface `prefix_suppression`,
`database_filter_all_out`, `ttl_security_hops` (0 disables), `shutdown`, `multi_areas`
(`area`, `cost`). FRR lab: `bash lab/ospf2opts/verify.sh`.

### OSPF multi-area adjacency

```
interface GigabitEthernet0/0/0
 ip ospf 1 area 0
 ip ospf multi-area 1
 ip ospf multi-area 2 cost 50
```

Puts one link into further areas (RFC 5185). Use it on the link between two border routers:
OSPF prefers any path inside an area to one through the backbone, so without it, traffic of
area 1 goes round over slow links of area 1 even where the border routers have a fast link in
area 0. Off by default.

- Each area has an adjacency of its own over the link, always point-to-point, with the timers,
  authentication and BFD of the interface. If the interface has no authentication of its own, that of the
  further area counts (`area 1 authentication`), not that of the interface's area. The cost is the interface's unless `cost` gives one.
- Configure it at both ends. The other end may also be an ordinary point-to-point interface in
  that area, as with FRR, which has no multi-area adjacencies.
- The network of the link stays in the area of the interface.
- On a broadcast network there may be only two OSPF routers; a third one is not let into the
  adjacency. It does not run on passive, non-broadcast and point-to-multipoint interfaces, nor
  for the area that the interface is in: the log says `multi-area adjacency not used` and why.
- A router with an interface in area 0 and a multi-area adjacency is an area border router.
- Adding or removing one leaves the interface's other adjacencies alone.
- A virtual link may run over it. The far end of a virtual link needs an address in the transit area for that:
  a router whose only links there are multi-area adjacencies has none.
- Where the other end of the adjacency is a multi-area one too, `distribute link-state` tells the two addresses of
  the link apart by the area's other point-to-point links. Without one that is numbered they may be the wrong way round.
- SNMP lists only the interface's own neighbor, because OSPF-MIB names neighbors by address.
- Such links get no adjacency SID, no traffic engineering attributes and no fast reroute
  repair path of their own; prefix SIDs work across them.

`show ip ospf interface` and `show ip ospf neighbor` list the interface once per area, the
further ones with the type `multi-area`.

### OSPF over unnumbered links

```
interface Loopback0
 ip address 10.255.0.1 255.255.255.255
 ip ospf 1 area 0                    ! advertises the address the links borrow
 ipv6 address 2001:db8::1/128
 ipv6 ospf 1 area 0
interface eth1
 ip unnumbered Loopback0             ! eth1 gets 10.255.0.1/32 and no subnet
 ip ospf 1 area 0
 ip ospf network point-to-point      ! optional: an unnumbered link always runs as point-to-point
 ipv6 ospf 1 area 0                  ! OSPFv3 needs only the link-local address
interface eth2
 ip unnumbered Loopback0             ! several links may borrow the same address
 ip ospf 1 area 0
```

The other end must run the link as point-to-point too: IOS with `ip unnumbered` and
`ip ospf network point-to-point`, FRR with the same /32 on `lo` and on the interface and
`ip ospf network point-to-point`. OSPF names each unnumbered link by its ifindex in the
router LSA and installs routes through it as `onlink`. `show ip ospf interface` prints
`Interface is unnumbered, using address 10.255.0.1`.

Reverse-path filtering decides whether the first packets get through. The neighbor's
address is on no subnet of the link, so until OSPF has installed a route back to it,
a kernel with `rp_filter` on drops its hellos and ARP requests: strict mode (1)
always, loose mode (2) unless some route covers the address, such as a default route.
The VM image and the installed system set `rp_filter` to 0 on every interface, so the
router itself is not affected. Where bgprouter runs on another Linux host, and on a
Linux neighbor such as FRR, set `net.ipv4.conf.all.rp_filter` and the interface's own
value to 0 (the kernel uses the higher of the two). `ip verify unicast source
reachable-via rx` on an unnumbered interface can drop the same packets, so leave it off
there.
See [routing](routing.md#ospfv2).

### OSPF point-to-multipoint and non-broadcast networks

```
router ospf 1
 neighbor 10.0.0.2 priority 1                    ! NBMA: a neighbor that may become DR
 neighbor 10.0.0.3 poll-interval 60              ! priority 0 (default): never DR
!
interface eth1
 ip ospf 1 area 0
 ip ospf network non-broadcast                   ! or: point-to-multipoint [non-broadcast]
```

The three network types of RFC 2328 for links that are not a plain broadcast LAN:

- `point-to-multipoint`: no DR or BDR; hellos are multicast as on broadcast networks, and
  every neighbor that answers becomes adjacent. The router LSA lists a point-to-point link
  per Full neighbor and a /32 stub (metric 0) for the interface address instead of the
  subnet, so each router reaches the others through its neighbors' host routes. Use it on
  hub-and-spoke links (DMVPN, partial-mesh layer 2) where not every router hears every other.
- `point-to-multipoint non-broadcast`: the same, but nothing is multicast: hellos, updates
  and acknowledgements go by unicast to the neighbors listed under `router ospf`. Only
  those neighbors are discovered.
- `non-broadcast` (NBMA): a DR and BDR are elected as on broadcast networks, every packet is
  unicast (RFC 2328 9.5.1). A router that cannot become DR (priority 0) sends hellos only to
  the DR and BDR candidates; the DR and BDR send them to every listed neighbor.
  Two such routers are no neighbors of each other and still forward to each other directly; in
  OSPFv3 the next hop is then the address in the other router's link LSA (RFC 5340 4.8.2). The
  link must let them reach each other: otherwise use point-to-multipoint.

`neighbor A.B.C.D [priority N] [poll-interval S]` (router ospf) lists a neighbor for the
non-broadcast types. The priority (0-255, default 0) stands for the neighbor's own until its
first hello arrives; it decides whether a router that is not DR sends it hellos at all. While
a listed neighbor is silent it is polled every `poll-interval` seconds (default 120, as on
IOS) instead of every hello interval. A listed neighbor never heard is shown as `Down` in
`show ip ospf neighbor`. The neighbor lines and the network type are changed live; changing
the type restarts the interface's adjacencies, as on IOS.

Every router on the link must use the same type: a broadcast or point-to-point router does
not form an adjacency with a point-to-multipoint one (different hello rules, and FRR rejects
the mismatch). The non-broadcast types need the neighbors listed on each side, or at least
on the side that can become DR. OSPFv3 has the same types ([options](#ospfv3-options)). JSON:
`ospf.interfaces[].network` (`point-to-multipoint`, `point-to-multipoint non-broadcast`,
`non-broadcast`) and `ospf.neighbors` (`address`, `priority`, `poll_interval`).

### Key chains and OSPF HMAC-SHA authentication

```
key chain OSPF-KEYS
 key 1
  key-string SECRET1
  cryptographic-algorithm hmac-sha-256          ! md5 | hmac-sha-1 | hmac-sha-256 | hmac-sha-384 | hmac-sha-512
  send-lifetime 00:00:00 Jan 1 2025 00:00:00 Jul 1 2026
  accept-lifetime 00:00:00 Jan 1 2025 00:00:00 Jul 8 2026
 key 2
  key-string SECRET2
  cryptographic-algorithm hmac-sha-256
  send-lifetime 00:00:00 Jul 1 2026 infinite     ! or: duration SECONDS
!
interface eth2
 ip ospf authentication key-chain OSPF-KEYS
```

`ip ospf authentication key-chain NAME` (OSPFv2, IOS XE and FRR syntax) signs every packet
on the interface with a key of the chain and checks received packets against it. The
algorithm comes from each key's `cryptographic-algorithm`: `hmac-sha-1` to `hmac-sha-512`
are RFC 5709 (the digest is 20 to 64 bytes), `md5` is the keyed MD5 of RFC 2328 (key up to
16 characters). Every key of a chain used by OSPF needs an algorithm and an id of 0-255
(the packet carries one byte); validation rejects the configuration otherwise.

- **Sending** uses the lowest-numbered key whose `send-lifetime` holds now. A key without
  a lifetime is always valid. When no key may send, the interface sends nothing, so its
  adjacencies go down: `show ip ospf interface` says so.
- **Receiving** checks the key the packet's key id names, if that key's
  `accept-lifetime` holds; a key id the chain does not have, or one outside its accept
  lifetime, drops the packet. Replayed (older) sequence numbers are dropped, as with MD5.
- **Key rollover:** give the new key a higher id, overlap the accept lifetimes, and let
  the send lifetimes hand over at the same time on both routers. Changing a chain takes
  effect at once, without restarting OSPF or resetting adjacencies.
- Lifetimes are `hh:mm:ss MONTH DAY YEAR` or `hh:mm:ss DAY MONTH YEAR` in UTC (IOS uses
  local time; this router's configuration is always UTC), followed by `infinite`, an end
  time or `duration SECONDS`. A duration is stored and shown as its end time.
- Keys longer than the digest (for example over 32 characters with HMAC-SHA-256) are used
  as RFC 2104 HMAC uses them, as FRR does; RFC 5709 would hash them first. The router
  accepts both forms and sends FRR's. Up to 80 characters, no spaces.
- Interoperability is tested with FRR 10.2.1 (`bash lab/ospfauth/verify.sh`: adjacency,
  key rollover without a flap, wrong keys) and against hellos captured from it. That FRR
  build signs only HMAC-SHA-256 (it marks hmac-sha-512 keys "incomplete"); the other
  algorithms use the same code with another hash and are tested router to router.
- `show key chain [NAME]` lists the keys, their lifetimes, which are valid now and which
  one is sending; the key strings are never shown there and are `********` in the
  running configuration (secrets). JSON: `key_chains` (`name`, `keys`: `id`,
  `key_string`, `cryptographic_algorithm`, `send_lifetime`/`accept_lifetime` with
  RFC 3339 `start` and optional `end`); an interface's `auth` is
  `{"type": "key-chain", "key_chain": NAME}`.

OSPF runs on an interface only when `ip ospf 1 area` (`ipv6 ospf 1 area` for OSPFv3),
a covering `network` statement or `passive-interface` names it, as on IOS. Settings such
as `ip ospf cost` or `ip ospf bfd` on their own do not enable it: they wait until one
of those does, so `no ip ospf 1 area 0` stops OSPF on the interface and keeps its
settings (JSON marks such an entry `"inactive": true`). `passive-interface NAME` by
itself still runs OSPF on the interface, passively, as before.

A router with interfaces in the backbone and another area is an ABR. The first area
named becomes the process default; JSON has `area` for the default plus an `area` per
interface and an `areas` list for stub, NSSA and range settings.

`area ID filter-list prefix NAME in|out` (ABR only, as on IOS and FRR) filters the
type 3 summary LSAs this router originates through a prefix list: `in` checks the
prefixes advertised into area ID, `out` those advertised from area ID into the other
areas. Ranges are filtered as their summary prefix. A prefix the list denies, or a list
with no match, is not advertised. The prefix list must exist; a changed list or
statement takes effect at once, without a restart. JSON: `filter_list_in` and
`filter_list_out` in the area's `areas` entry. The running configuration shows the area
in dotted form, and `no area ... filter-list` must name it that way
(`no area 0.0.0.1 filter-list prefix NAME in`).

### OSPF network statements, redistribution and defaults

```
router ospf 1
 network 10.0.0.0 0.0.255.255 area 0          ! or: network 10.0.0.0/16 area 0
 passive-interface default
 no passive-interface eth1
 redistribute static metric 50 metric-type 1 route-map STATIC-TO-OSPF
 redistribute connected subnets               ! "subnets" is accepted and ignored: always classless
 default-information originate [always] [metric N] [metric-type 1|2] [route-map NAME]
 distance 115
 distance ospf intra-area 90 inter-area 100 external 150   ! per route type, each optional
 max-metric router-lsa [on-startup 300]       ! more options: see OSPFv2 options
 auto-cost reference-bandwidth 100000         ! Mbit/s; cost = reference / link speed
 timers throttle spf 50 200 5000              ! ms: initial delay, hold, maximum wait
 timers throttle lsa 0 100 5000               ! ms: per LSA
 timers lsa arrival 100                       ! ms between accepted copies of one LSA
!
ipv6 router ospf 1
 auto-cost reference-bandwidth 100000
 timers throttle spf 50 200 5000
 passive-interface default
 redistribute static metric-type 1 route-map MAP
 default-information originate always metric 10
 distance 115
 max-metric router-lsa on-startup 300
```

- **`network PREFIX WILDCARD area AREA`** runs OSPF on every interface with an IPv4
  address inside the prefix, as on IOS (VyOS: `protocols ospf area N network`). The
  most specific statement decides the area. The router rescans the interfaces every 2
  seconds, so an address added later joins and a removed one leaves. OSPF runs on one
  address per interface: the primary if it matches, else the first secondary that does.
  Secondary addresses are advertised as stub networks when a statement of the same area
  covers them (with `ip ospf 1 area` on the interface, always). Interfaces that belong to
  a VRF are not matched. An interface configured with `ip ospf 1 area` or `passive-interface` keeps
  its own settings; if it names no area, the matching network statement supplies it.
- **`passive-interface default`** makes every OSPF interface passive: its network is
  advertised but no hellos are sent. `no passive-interface NAME` (an interface name)
  keeps one active. Changing either resets the adjacencies of the interfaces whose
  passive state changes.
- **`redistribute PROTO [metric N] [metric-type 1|2] [route-map NAME]`**: the default
  metric is 20 for OSPFv2 and the route's own metric for OSPFv3, the default type 2.
  A route-map denies routes or sets `set metric [+|-]N`, `set metric-type type-1|type-2`
  and `set tag N`. The route's tag goes into the type 5/7 LSA (OSPFv2 and OSPFv3), and
  the tag of a received external is on the route (`match tag`, `show ip route PREFIX`).
  `match source-protocol` and `match tag` select by origin.
- **`default-metric N`** (0-16777214, OSPFv2 and OSPFv3) is the metric of every redistributed
  route, connected ones included, whose `redistribute` line and route-map set none.
- **`distribute-list prefix NAME out [PROTOCOL]`** (OSPFv2 and OSPFv3; OSPFv3 writes it
  `distribute-list prefix-list NAME`, as IOS does) redistributes only what the prefix list
  permits, of one protocol or of all; with both lines a route must pass both. The route of
  `default-information originate` is not filtered. **`... in [INTERFACE]`** keeps routes out of
  this router's routing table: all of them, or next hops through that interface. It changes
  nothing in the database, so the other routers still send traffic for those prefixes here:
  filter where a dropped packet is what you want, else use `filter-list` on the border router.
- **`log-adjacency-changes`** (OSPFv2 and OSPFv3) logs a neighbor going up or down only,
  `log-adjacency-changes detail` every state change, which is also what happens without the
  line. `no log-adjacency-changes` keeps them out of the log (they stay at debug level).
- **`default-information originate`** advertises a type 5 default (0.0.0.0/0 or ::/0)
  while the RIB has a default route from another protocol, or always with `always`.
  Metric 1 and type 2 by default. A route-map is applied to that default route (or to
  an empty 0.0.0.0/0 with `always` and no default): a deny withdraws the default, set
  clauses change metric, type and tag. It is not flooded into NSSAs; use `area N nssa
  default-information-originate` there. Without it, a default route that a
  `redistribute` line selects is still advertised as before.
- **`distance N`** (1-255) is the administrative distance of the protocol's routes
  (default 110). It is applied without restarting the process.
- **`distance ospf [intra-area N] [inter-area N] [external N]`** (OSPFv2 and OSPFv3, at
  least one, in this order) overrides it per route type; a type left out keeps `distance
  N` or 110. External covers E1, E2 and NSSA routes. Use it, for example, to let a static
  or BGP route win over OSPF external routes but not over intra-area ones. Applied in place.
- **`max-metric router-lsa`** (RFC 6987, OSPFv2 and OSPFv3) advertises the router's transit,
  point-to-point and virtual links with metric 65535 (in OSPFv3 every link of its router
  LSAs; prefixes are in intra-area-prefix LSAs and keep their cost), so traffic avoids the router while
  its stub networks stay reachable: use it before maintenance. `on-startup SECONDS`
  (5-86400) does it only for that long after the OSPF process starts, until the
  router's BGP has converged, for example. `show ip ospf` says when it is in effect.
- **`auto-cost reference-bandwidth MBPS`** (1-4294967, OSPFv2 and OSPFv3, as IOS and
  FRR) gives every interface without `ip ospf cost` / `ipv6 ospf cost` the cost
  MBPS / link speed in Mbit/s, between 1 and 65535. The speed is what the kernel reports
  in `/sys/class/net/IF/speed`; virtual links that report none (veth, tun, many virtual
  NICs) count as 10 Mbit/s, as on FRR. Without the command every such interface has cost
  10, as before (IOS would derive it from 100 Mbit/s). Use the same reference on every
  router of the domain. A change is applied in place (new router LSAs, no adjacency
  reset); the speed is read when the interface opens and at each configuration change,
  not when the link renegotiates. `show ip ospf interface` shows the cost.
- **`timers throttle spf START HOLD MAX`** (milliseconds, 0-600000, OSPFv2 and OSPFv3,
  IOS XE and FRR syntax) makes SPF event driven with exponential back-off: the first
  change after a quiet period runs SPF START ms later; the next run comes at least HOLD
  ms after the previous one, and each further run while changes keep arriving doubles
  that wait up to MAX. After twice MAX without a run the back-off starts over. HOLD must
  not exceed MAX. Without the command SPF runs on the engine's one-second timer, and
  at once when [a link goes down or returns](routing.md#a-link-that-goes-down). Small values converge faster; larger ones protect the CPU during churn (a
  flapping link far away). `show ip ospf` shows the timers, the hold now in force and
  how often SPF ran.
- **`timers throttle lsa START HOLD MAX`** (milliseconds) does the same for each LSA the
  router originates: changes are collected for START ms, then one LSA is originated
  again no sooner than HOLD ms after its previous instance, doubling to MAX while it
  keeps changing. Without it, origination runs on the one-second timer and one LSA is
  originated at most every 5 seconds (RFC 2328 MinLSInterval). A newer copy of our own
  LSA from a neighbour is still answered at once.
- **`timers lsa arrival MS`** (0-600000) is the minimum interval between two accepted
  instances of the same LSA from a neighbour (RFC 2328 MinLSArrival, default 1000 ms);
  a copy that comes sooner is dropped and the neighbour retransmits it. Set it below the
  neighbours' LSA hold time, or their throttled LSAs are refused.
- All three are applied without restarting the process or resetting adjacencies.

JSON: `networks` (`prefix`, `area`), `passive_interface_default`,
`no_passive_interfaces`, `redistribute_options` (per protocol: `metric`,
`metric_type`, `route_map`), `default_information` (`always`, `metric`,
`metric_type`, `route_map`), `distance`, `distance_ospf` (`intra_area`, `inter_area`,
`external`), `auto_cost_reference_bandwidth`,
`timers_throttle_spf` and `timers_throttle_lsa` (`start`, `hold`, `max`),
`timers_lsa_arrival` and `max_metric`
(`administrative` or `on_startup`). Every referenced route-map must exist.

## Fast reroute

Loop-free alternates of OSPFv2, OSPFv3 and IS-IS ([routing.md](routing.md#fast-reroute)),
[TI-LFA](routing.md#ti-lfa) and [microloop avoidance](routing.md#microloop-avoidance), with the commands of IOS. Nothing is computed without the first line of each block.

```
router ospf 1                    ! ipv6 router ospf N, router ospfv3 N and its address families the same
 fast-reroute per-prefix enable [area A] prefix-priority low|high
 fast-reroute per-prefix tie-break ATTRIBUTE [required] index 1-255
 prefix-priority high route-map NAME
 fast-reroute per-prefix ti-lfa [area A [disable]]     ! router ospf N only
 microloop avoidance protected
 microloop avoidance rib-update-delay 1-60000          ! milliseconds, default 5000
!
router isis
 fast-reroute per-prefix level-1|level-2 all|route-map NAME
 fast-reroute tie-break level-1|level-2 ATTRIBUTE 1-255
 fast-reroute ti-lfa level-1|level-2 [maximum-metric 1-4294967295]
 microloop avoidance protected
 microloop avoidance rib-update-delay 1-60000
!
interface eth1
 ip ospf fast-reroute per-prefix candidate disable     ! never a repair path
 ip ospf fast-reroute per-prefix protection disable    ! no repair paths for the routes over it
 ipv6 ospf fast-reroute per-prefix candidate|protection disable       ! also ospfv3 [N] [ipv4|ipv6]
 isis fast-reroute candidate|protection level-1|level-2 disable
 ip ospf fast-reroute per-prefix ti-lfa disable        ! plain alternates only for the routes over it
 isis fast-reroute ti-lfa protection level-1|level-2 disable
```

- `prefix-priority low` protects every prefix. `high` protects only those with priority high: host
  routes (/32, /128), or what the route-map of `prefix-priority high` permits. A line with
  `area` replaces the general one for that area.
- `ti-lfa` needs `segment-routing mpls` for the protocol and one of the lines that enable fast
  reroute. With `area A` it is for that area only, or with `disable` not for that area.
  `maximum-metric` refuses repair paths that cost more.
- `microloop avoidance rib-update-delay` changes the delay; without `microloop avoidance protected` it does nothing.
- `tie-break` lines replace the default order of the choice among several alternates. The
  lowest index is looked at first; each line keeps the alternates that have the attribute, if
  any has it. With `required` the others are out, even if none is left.

  | Attribute | Prefers an alternate that |
  |---|---|
  | `primary-path` | is on a shortest path itself (equal cost) |
  | `secondary-path` | is not |
  | `interface-disjoint` | leaves through another interface |
  | `broadcast-interface-disjoint` | also avoids the LAN of the primary next hop |
  | `node-protecting` | also avoids the primary next hop router |
  | `downstream` | is closer to the destination than this router |
  | `lowest-metric` (`lowest-backup-path-metric` in IS-IS) | has the lowest metric |

  IS-IS has no `interface-disjoint` lines. The attributes `srlg`, `linecard-disjoint` and
  `load-sharing` of IOS are not supported.
- Without `tie-break` lines the order is `primary-path`, `interface-disjoint`, `lowest-metric`,
  `node-protecting`, `broadcast-interface-disjoint`.
- A `distribute-list ... in` that refuses the alternate's next hop or interface for a prefix
  leaves the prefix without one.
- Changes apply in place. The adjacencies stay up.

JSON: `fast_reroute` in `ospf`, `ospf6` and `isis` (`areas`: priority by area ID, `""` for all;
`high_priority_route_map`; `levels`; `tie_break`), `fast_reroute_candidate_disable` and
`fast_reroute_protection_disable` on OSPF interfaces, `fast_reroute` with lists of levels on
IS-IS interfaces.

## OSPF, OSPFv3 and IS-IS in a VRF

```
router ospf N vrf NAME             ! or FRR's "router ospf vrf NAME"
 router-id A.B.C.D                 ! this instance's (default: the global router-id)
 ...                               ! every "router ospf" command
ipv6 router ospf N vrf NAME        ! or "ipv6 router ospf vrf NAME"
 router-id A.B.C.D
router isis [TAG] vrf NAME         ! needs its own net
 net 49.0002.0000.0000.0001.00
router bgp ASN
 address-family ipv4 vrf NAME
  redistribute ospf | ospf6 | ospfv3 N | isis | rip | ripng | eigrp | eigrp6 | babel ! the VRF's instance's routes
```

Each VRF can run one instance of each IGP. It runs only on the VRF's interfaces and
installs its routes in the VRF's table. The interface commands are the usual ones:
`ip ospf N area A`, `ipv6 ospf N area A` and `ip router isis [TAG]` on an interface with
`vrf forwarding NAME` put it in the VRF's instance when the configuration has one. A
VRF member whose VRF has no instance stays in the default instance, as before VRF
instances existed, and the router logs a warning at start. Example, a PE with a CE on
eth1:

```
interface eth1
 vrf forwarding red
 ip address 10.88.2.2 255.255.255.0
 ip ospf 2 area 0
!
router ospf 2 vrf red
 redistribute bgp
!
router bgp 65000
 address-family ipv4 vrf red
  redistribute ospf
```

JSON: `vrfs[].ospf`, `vrfs[].ospf6` and `vrfs[].isis` take the fields of the top-level
`ospf`, `ospf6` and `isis`, plus `process` (1-65535, how the instance renders; omitted:
`router ospf vrf NAME`) and `router_id` for OSPF and OSPFv3, and `tag` for IS-IS.

```json
"vrfs": [{"name": "red", "rd": "65000:1", "route_targets": ["65000:1"],
  "ospf": {"process": 2, "router_id": "10.88.0.11", "area": "0.0.0.0",
           "interfaces": [{"name": "eth1", "network": "point-to-point"}],
           "redistribute": ["bgp"]},
  "isis": {"tag": "CE", "net": "49.0002.0000.0000.0001.00", "interfaces": [{"name": "eth1"}]},
  "bgp": {"redistribute": ["ospf", "isis"]}}]
```

Refused in a VRF instance: an interface the configuration puts in another table,
`mpls ldp sync`, graceful restart's restarting side (`nsf ietf`, `graceful-restart`),
and an area that is not a dotted quad. See
[vrf-vpn.md](vrf-vpn.md#igp-instances-in-a-vrf) for how the instances work and their limits.

## RIP and RIPng

[rip.md](rip.md) explains every command, its default and what can go wrong.

```text
router rip                                   ! RIP for IPv4; nothing runs without a network statement
 version 2
 timers basic 30 180 180 240                 ! update, invalid, holddown, flush
 passive-interface default
 no passive-interface eth0
 network 10.0.0.0                            ! the class A network; also 10.1.0.0/16
 neighbor 10.0.0.9                           ! updates by unicast
 redistribute static metric 3 route-map RM   ! connected and static need no metric, others do
 default-information originate route-map RM
 default-metric 2
 distance 130
 distance 90 10.0.0.2 0.0.0.0 10             ! what 10.0.0.2 advertises, of access list 10
 distribute-list 10 in eth0
 distribute-list prefix PL out
 distribute-list gateway GW in               ! only from the neighbors that prefix list GW permits
 distribute-list prefix PL gateway GW in eth0
 offset-list 10 in 3 eth0
 maximum-paths 4
 auto-summary                                ! off unless configured
 no validate-update-source
 bfd all-interfaces
 !
 address-family ipv4 vrf red                 ! the same commands for the VRF's instance
  version 2
  network 10.0.0.0
!
ipv6 router rip HOME                         ! RIPng; "ipv6 router rip NAME vrf red" in a VRF
 timers 30 180 0 120
 redistribute connected
 distance 120
 distribute-list prefix-list P6 in eth0
 poison-reverse
 no split-horizon
!
interface eth0
 ip rip send version 2
 ip rip receive version 1 2
 ip rip v2-broadcast
 ip rip authentication mode md5              ! or text, the default
 ip rip authentication key-chain RIPKEY
 ip rip split-horizon poisoned-reverse
 no ip split-horizon
 ip summary-address rip 10.4.0.0 255.252.0.0
 ip rip bfd                                  ! or: ip rip bfd disable
 ipv6 rip HOME enable                        ! starts the process by itself
 ipv6 rip HOME metric-offset 3
 ipv6 rip HOME summary-address 2001:db8::/32
 ipv6 rip HOME default-information originate metric 4   ! or: only
```

JSON: `rip` and `ripng` at the top level and in `vrfs[]`, with `version`, `networks`,
`passive_interface_default`, `passive_interfaces`, `no_passive_interfaces`, `neighbors`,
`redistribute`, `redistribute_options`, `default_information`, `default_metric`, `distance`,
`distances`, `distribute_lists`, `offset_lists`, `timers`, `maximum_paths`, `auto_summary`,
`no_validate_update_source`, `bfd`, `name`, `poison_reverse` and `no_split_horizon`; the
interface commands are in `routing_interfaces[]` (`name`, `rip`, `ripng`).

## EIGRP

[eigrp.md](eigrp.md) explains every command, its default and what can go wrong.

```text
interface eth0
 bandwidth 100000                            ! kbit/s, only for the metric
 delay 10                                    ! tens of microseconds, only for the metric
 ip hello-interval eigrp 100 5
 ip hold-time eigrp 100 15
 ip authentication mode eigrp 100 md5
 ip authentication key-chain eigrp 100 EIGRPKEY
 ip summary-address eigrp 100 10.8.0.0 255.248.0.0
 no ip split-horizon eigrp 100
 no ip next-hop-self eigrp 100
 ipv6 eigrp 100                              ! IPv6 has no network statement
!
router eigrp 100                             ! classic mode
 eigrp router-id 192.0.2.1
 network 10.0.0.0
 network 172.16.5.0 0.0.0.255
 passive-interface default
 no passive-interface eth0
 neighbor 10.0.0.2 eth0
 redistribute static metric 100000 10 255 1 1500 route-map RM   ! bandwidth delay reliability load MTU
 default-metric 10000 100 255 1 1500
 distance eigrp 90 170
 distribute-list 10 in eth0
 distribute-list prefix PL out
 offset-list 10 in 2560 eth0
 variance 2
 maximum-paths 4
 metric maximum-hops 100
 metric weights 0 1 0 1 0 0
 timers active-time 3                        ! or: timers active-time disabled
 eigrp stub connected summary
 auto-summary
 bfd all-interfaces
 !
 address-family ipv4 vrf red autonomous-system 200
  network 10.0.0.0
!
ipv6 router eigrp 100
 redistribute connected
!
router eigrp OFFICE                          ! named mode, with wide metrics
 address-family ipv6 unicast autonomous-system 300
  af-interface default
   hello-interval 5
   hold-time 15
  exit-af-interface
  af-interface eth1
   authentication mode hmac-sha-256 s3cret
   passive-interface
   shutdown
   bfd
   next-hop-self
   split-horizon
   summary-address 2001:db8::/32
  exit-af-interface
  topology base
   redistribute static
  exit-af-topology
  metric rib-scale 128
 exit-address-family
```

JSON: `eigrp[]` with `name`, `ipv6`, `shutdown` and `address_families[]` (`ipv6`, `vrf`, `as`,
`router_id`, `networks`, `passive_interface_default`, `passive_interfaces`,
`no_passive_interfaces`, `neighbors`, `interfaces`, `redistribute`, `redistribute_options`,
`default_metric`, `distance_internal`, `distance_external`, `distribute_lists`, `offset_lists`,
`variance`, `maximum_paths`, `maximum_hops`, `metric_weights`, `rib_scale`, `active_time`,
`stub`, `auto_summary`, `bfd`); classic interface commands are in `routing_interfaces[].eigrp`
with `bandwidth` and `delay` beside it.

## Babel

[babel.md](babel.md) explains every command, its default and what can go wrong.

```text
router babel                                 ! optional; "router babel vrf red" for a VRF
 router-id 02:00:00:00:00:00:00:01           ! default: a new one at every start
 passive-interface default
 no passive-interface eth0
 redistribute static metric 10 route-map RM
 redistribute connected
 default-information originate always metric 5 route-map RM
 default-metric 128
 distance 120
 distribute-list prefix PL in
 distribute-list prefix PL out eth0
 bfd all-interfaces
!
interface eth0
 babel enable                                ! starts the instance of the interface's table
 babel link-type tunnel                      ! wired, wireless or tunnel
 babel cost 200
 babel hello-interval 2                      ! seconds; or: babel hello-interval msec 250
 babel update-interval 20
 no babel split-horizon
 babel rtt-cost 100 min 5 max 50             ! milliseconds
 babel authentication mode blake2s-128       ! or hmac-sha-256, the default
 babel authentication key-chain KC
 babel authentication accept-unauthenticated ! while the neighbors change over
 babel bfd                                   ! or: babel bfd disable
```

JSON: `babel` at the top level and in `vrfs[]`, with `router_id`,
`passive_interface_default`, `passive_interfaces`, `no_passive_interfaces`, `redistribute`,
`redistribute_options`, `default_information`, `default_metric`, `distance`,
`distribute_lists` (`prefix_list`, `out`, `interface`) and `bfd`; the interface commands are
in `babel_interfaces[]` (`name`, `enable`, `link_type`, `cost`, `hello_interval_ms`,
`update_interval`, `split_horizon`, `rtt_cost`, `authentication_mode`,
`authentication_key_chain`, `authentication_accept_unauthenticated`, `bfd`).

## OSPFv3

```
ipv6 router ospf 1
 hello-interval 10
 dead-interval 40
 passive-interface NAME
 redistribute connected|static|bgp|isis|ospf|dhcp
 area 0.0.0.1 range 2001:db8:9::/48 [not-advertise | cost N]

interface eth0
 ipv6 ospf 1 area 0 [instance 0-255]
 ipv6 ospf cost 10
 ipv6 ospf priority 1
 ipv6 ospf network point-to-point              ! default: broadcast
 ipv6 ospf hello-interval 5
 ipv6 ospf dead-interval 20
 ipv6 ospf mtu-ignore                          ! as ip ospf mtu-ignore (see OSPF)
```

More router and interface commands are under [OSPFv3 options](#ospfv3-options).

The first area named becomes the process default. The JSON section is `ospf6` with
`area`, `interfaces` (`name` is an interface name or one of its addresses, `instance_id`
the interface's instance) and `areas` (ranges). An `instance_id` for the whole section,
which older configurations may have, is moved to its interfaces when it is read.

This form carries IPv6 routes only. OSPFv3 for IPv4, and both families in one process, is
`router ospfv3`:

### OSPFv3 address families

`router ospfv3` runs OSPFv3 for IPv4 and IPv6 (RFC 5838), configured as on Cisco IOS XE.
Each address family is an instance of its own, with its neighbors, database and routes,
over the same links. How it works is in [routing.md](routing.md#ospfv3-address-families).

```
interface eth0
 ip address 10.0.0.1 255.255.255.0
 ospfv3 1 ipv4 area 0 [instance 64-95]     ! runs the family here; default instance 64
 ospfv3 1 ipv6 area 0 [instance 0-31]      ! default instance 0
 ospfv3 cost 20                            ! every process and family on the interface
 ospfv3 1 hello-interval 5                 ! both families of process 1
 ospfv3 1 ipv4 cost 30                     ! this family only

router ospfv3 1
 router-id 192.0.2.1                       ! for every family of the process
 passive-interface default
 no passive-interface eth0
 area 0.0.0.1 stub
 address-family ipv4 unicast
  redistribute static metric 20
  default-information originate
  area 0.0.0.1 range 10.20.0.0 255.255.0.0 [not-advertise | cost N]
 exit-address-family
 address-family ipv6 unicast
  redistribute connected
  area 0.0.0.1 range 2001:db8:9::/48
 exit-address-family
 address-family ipv4 unicast vrf red
 exit-address-family
```

**What enables it.** Only `ospfv3 N ipv4|ipv6 area A` on an interface starts a family
there. It creates `router ospfv3 N` and the address family when they are missing, as IOS
does; they stay when the interface line is removed. Every other `ospfv3` line, and an
address family without interfaces, starts nothing. `ospfv3 1 area 0 ipv4` is accepted too
and shown in the form above.

**Interface settings.** Each can be given for the interface (`ospfv3 cost`), a process
(`ospfv3 1 cost`) or a family (`ospfv3 1 ipv4 cost`); the most specific one wins:

| `ospfv3 [N [ipv4\|ipv6]] ...` | |
|---|---|
| `cost 1-65535` | Default 10, or from `auto-cost reference-bandwidth` |
| `network broadcast\|point-to-point\|point-to-multipoint [non-broadcast]\|non-broadcast` | Default broadcast; the others under [options](#ospfv3-options) |
| `neighbor`, `retransmit-interval`, `transmit-delay`, `database-filter all out`, `prefix-suppression` | See [options](#ospfv3-options) |
| `priority 0-255` | For the DR election, default 1 |
| `hello-interval`, `dead-interval` | Seconds, default 10 and four hellos |
| `bfd [disable]` | BFD with the neighbors; `disable` makes an exception to `bfd all-interfaces` |
| `mtu-ignore [disable]` | As `ip ospf mtu-ignore` |
| `authentication key-id N hash-algo ALG key SECRET` | RFC 7166 trailer, as for [`ipv6 ospf`](#ospfv3-authentication) |
| `authentication key-chain NAME` | The same with a [key chain](#key-chains-and-ospf-hmac-sha-authentication): keys can be rolled over. It needs key ids 1-65535 and an `hmac-sha-` algorithm |
| `prefix-attributes n-flag-clear` | The interface's SIDs are for an anycast address ([segment routing](#segment-routing)) |
| `authentication null` | None, whatever a wider scope says |

**Router settings.** Under `router ospfv3 N` and, overriding it, in an address family:
`router-id` (default: the router's), `passive-interface`, `auto-cost
reference-bandwidth`, `bfd all-interfaces`, `timers throttle spf|lsa`, `timers lsa
arrival`, `max-metric router-lsa`, `graceful-restart`, `area A stub|nssa|default-cost`,
`area A authentication key-chain NAME` (of the area's interfaces without a line of their own),
`log-adjacency-changes`, `prefix-suppression`, [`segment-routing`](#segment-routing),
`extended-lsa only`.
In address families only: `redistribute`, `default-information originate`, `distance`,
`maximum-paths`, `default-metric`, `distribute-list`, `summary-prefix`, `discard-route`,
`area A range|filter-list|virtual-link|sham-link`, `area A nssa range`, `domain-id`,
`capability vrf-lite`, [`distribute link-state`](#bgp-link-state). They mean what they do under `router ospf` and `ipv6 router ospf`.

**VRFs.** An interface belongs to the family of the VRF it is in, so `ospfv3 1 ipv4 area
0` on a member of `red` runs `address-family ipv4 unicast vrf red`. The restarting side of
`graceful-restart` runs in the default table only: what the process says about it does not
apply to VRFs, and `address-family ... vrf NAME` refuses it.

**Limits.** One process per address family and routing table; IPv6 is configured with
either `ipv6 router ospf` or `router ospfv3` in one table, not both (IPv4 with `router
ospfv3` beside `ipv6 router ospf` is fine, and beside `router ospf` too). An instance ID
outside the family's range is refused here. `ipv6 ospf 1 area 0 instance N` still takes
0-255 and always runs IPv6: a log line says so when N is outside 0-31.

**Different from IOS XE:**

- `redistribute ospfv3 N` is accepted under `router bgp` (and its address families),
  `router ospf` and `router isis`, with the options of the other protocols, and shown and
  saved as `redistribute ospf6`, the form it has always had here. Both mean the OSPFv3 routes
  of that routing table, IPv4 and IPv6 as the receiving protocol carries them. N selects
  nothing, as a table has one process per family, but it must be the one that runs there:
  `redistribute ospfv3 2` is refused while the process is 1. IOS's `match` and
  `include-connected` options are missing.
- Missing: `queue-depth`, `interface-id` (it is the kernel's interface index), the network
  type `manet`, `demand-circuit`, `flood-reduction`, `summary-prefix ... nssa-only`, IPsec
  authentication and encryption.
- `redistribute`, `distance`, `maximum-paths` and ranges are refused outside an address family.

JSON: `ospfv3` with `processes` (`process`, the router settings, `address_families` with
`family` and `vrf`) and `interfaces`, one entry per scope (`name`, `process`, `family`,
then `area`, `instance_id`, `cost`, `network`, `priority`, `hello_interval`,
`dead_interval`, `bfd`, `mtu_ignore`, `auth`, `auth_null`).

### OSPFv3 options

These work under `ipv6 router ospf` and in the address families of `router ospfv3`, and on
interfaces as `ipv6 ospf ...` and `ospfv3 [N [ipv4|ipv6]] ...`. An IPv4 family writes prefixes
as address and mask.

```
ipv6 router ospf 1
 summary-prefix 2001:db8:a::/48 [not-advertise | tag N]
 discard-route internal [DISTANCE]
 no discard-route external
 default-metric 50
 distribute-list prefix-list NAME in [IF] | out [PROTOCOL]
 log-adjacency-changes [detail]
 prefix-suppression
 area 1 filter-list prefix NAME in|out
 area 2 nssa [no-summary] [no-redistribution] [no-default-information]
        [default-information-originate [metric N] [metric-type 1|2]]
 area 2 nssa translate type7 always|never|suppress-fa
 area 2 nssa range 2001:db8:b::/48 [not-advertise | cost N]
 area 1 virtual-link 192.0.2.9 [hello-interval N] [dead-interval N] [retransmit-interval N]
        [transmit-delay N] [authentication key-chain NAME | authentication key-id N hash-algo ALG key SECRET]
!
interface eth0
 ipv6 ospf network point-to-multipoint [non-broadcast] | non-broadcast
 ipv6 ospf neighbor fe80::2 [priority N] [poll-interval S] [cost N]
 ipv6 ospf retransmit-interval 5
 ipv6 ospf transmit-delay 1
 ipv6 ospf database-filter all out
 ipv6 ospf prefix-suppression [disable]
 ipv6 ospf authentication key-chain NAME
```

- **Summaries, discard routes, NSSA options and filter lists** do what the OSPFv2 commands of
  the same name do ([areas and summaries](#ospf-areas-summaries-and-timers));
  `summary-prefix` is OSPFv2's `summary-address`. The prefix lists are `ipv6 prefix-list`s, in
  an IPv4 family `ip prefix-list`s; one that does not exist is refused. Mind the forwarding
  address of routes from an NSSA: if a filter or a suppression takes the route to it away,
  the other areas cannot use them (`translate type7 suppress-fa` avoids that).
- **`prefix-suppression`** (RFC 6860) leaves the prefixes of the links between routers out of
  the LSAs: smaller tables, and nobody can reach the links from afar. Loopbacks and passive
  interfaces are announced still. On an interface the command, or `prefix-suppression
  disable`, decides for it alone. Set it on every router of a broadcast link, because each may
  become the designated router, which announces the link. Traceroute answers from suppressed
  addresses cannot be pinged.
- **Network types.** Neighbors are configured on the interface, by link-local address, as on
  IOS. `non-broadcast` and `point-to-multipoint non-broadcast` send everything by unicast and
  need the neighbors listed on at least one side; plain `point-to-multipoint` finds them by
  multicast, and a listed one only gets its `cost`. A point-to-multipoint link announces the
  router's own addresses as /128 (/32) instead of the link's prefix. The timers stay hello 10,
  dead 40 on every type; IOS uses 30 and 120 on the last three: set `hello-interval 30` toward it.
- **`database-filter all out`** sends no LSA to the neighbors of the interface, as on IOS. They
  are adjacent and know nothing of what is behind this router, so give them a static route.
- **Virtual links** join an area without its own link to the backbone, or a split backbone,
  through a normal transit area, as in [OSPFv2](#ospf-virtual-links). Configure both ends, with the other's
  router ID. The packets go between global addresses, so each end needs one on an interface
  in the transit area; it is announced there as a /128 for this purpose, a loopback's if the
  area has one. The transit area must be neither stub nor NSSA. IPv6 only: the IPv4 family
  refuses the command (RFC 5838 has no virtual links for it). FRR 10.2 floods
  the LSAs but does not compute routes over virtual links: an FRR router inside the backbone
  gets no route to what is behind one. BIRD 2.15 cannot
  authenticate virtual links (its kernel checksum breaks the trailer): leave `authentication`
  out toward it. `show ipv6 ospf virtual-links`
  gives the state and, when a link is down, the reason.

All of them change in place, without losing an adjacency, except the network type of an
interface and, on a virtual link, its timers, which must be the same at both ends.

JSON, in `ospf6` and in the settings of `ospfv3`: `summary_prefixes` (`prefix`,
`not_advertise`, `tag`), `discard_route`, `prefix_suppression`, `default_metric`,
`distribute_list` (`in` and `out`, objects from interface or protocol, `""` for all, to a list),
`log_adjacency_changes` (`brief`, `detail`, `off`); in `areas`: `nssa`, `filter_list_in`,
`filter_list_out`, `virtual_links` (`router_id`, timers, `auth`), `sham_links`,
`authentication_key_chain` (`ospfv3`); on interfaces: `retransmit_interval`,
`transmit_delay`, `database_filter_all_out`, `prefix_suppression`, `neighbors` (`address`,
`priority`, `poll_interval`, `cost`).

## IS-IS

```
router isis
 net 49.0001.0000.0000.0001.00
 hostname NAME
 is-type level-1|level-1-2|level-2-only        ! default level-2-only
 metric-style wide|narrow|transition           ! default wide; narrow metrics stop at 63
 set-overload-bit [on-startup SECONDS]
 default-information originate
 area-password clear|md5|hmac-sha-1|hmac-sha-256|hmac-sha-384|hmac-sha-512 KEY [key-id N]
 domain-password ...                           ! same forms; Level-2
 lsp-mtu N | lsp-refresh-interval S | max-lsp-lifetime S | lsp-gen-interval S
 spf-interval S [INITIAL-MS SECOND-MS]         ! two more numbers: exponential back-off
 spf-delay-ietf init-delay MS short-delay MS long-delay MS holddown MS time-to-learn MS   ! RFC 8405
 maximum-paths N                               ! default 8
 advertise passive-only
 set-attached-bit | ignore-attached-bit | ignore-lsp-errors
 redistribute isis [ip] level-2 into level-1 [route-map NAME]   ! leak L2 routes into L1
 passive-interface IF|ADDRESS
 purge-originator                              ! name the originator in purges (RFC 6232)
 mpls ldp sync                                 ! largest metric until LDP is up on the link
 nsf ietf                                      ! graceful restart (RFC 8706)
 nsf t3 manual 60                              ! how long the neighbors wait (default 120 s)
 nsf ietf helper disable                       ! do not help neighbors that restart
 distance N                                    ! IPv4 routes; default 115
 summary-address 10.1.0.0 255.255.0.0 [level-1|level-1-2|level-2] [metric N]
 redistribute connected|static|bgp|ospf|dhcp [level-1|level-2|level-1-2] [metric 0-16777215] [route-map NAME]
 address-family ipv6
  multi-topology [transition]                  ! IPv6 in a topology of its own (RFC 5120)
  distance N                                   ! IPv6 routes; default 115
  summary-prefix 2001:db8:1::/48 [level-1|level-1-2|level-2] [metric N]
!
interface eth3
 ip router isis
 isis metric 10
 isis ipv6 metric 30                           ! in the IPv6 topology; default: isis metric
 isis circuit-type level-1|level-1-2|level-2-only
 isis network point-to-point|broadcast
 isis hello-interval S | isis hello-multiplier N | isis csnp-interval S
 isis priority 0-127                           ! DIS election
 isis password md5 KEY                         ! hello authentication, same forms as above
 isis hello-padding disable
 isis prefix-suppression
```

Hellos are padded to the interface's MTU (to 1497 bytes at most), so that an adjacency shows
that long packets pass in both directions. A new MTU is used within about two seconds,
whether it was set with `mtu` or outside of bgprouter. Change it at both ends within the hold
time and the adjacency stays. While the ends differ, the one with the smaller MTU may not
receive the other's hellos, and the adjacency ends until they agree. `isis hello-padding
disable` leaves the padding out.

`redistribute PROTO metric N` sets the IS-IS metric of the redistributed prefixes
(default 10; narrow metrics are capped at 63). `route-map NAME` denies routes or changes
the metric (`set metric [+|-]N`), and can select by `match source-protocol`, `match tag`
or prefix lists. Changes apply in place: our LSP is regenerated, adjacencies stay up. JSON:
`redistribute_options` under `isis`, per protocol `metric` and `route_map`.

`level-1`, `level-2` or `level-1-2` after the protocol (IOS) puts its prefixes into
exactly those levels. Without a level they go into Level 2 when the router runs Level 2,
otherwise into Level 1, as before (IOS defaults to Level 2). A level the router does not
run (`is-type`) is rejected. JSON: `redistribute_levels` (protocol to level).

`redistribute isis level-2 into level-1` leaks every Level-2 route into Level 1 with the
up/down bit set. Add `route-map NAME` to leak only the routes the map permits: it sees
the prefix (`match ip address prefix-list`, `match ipv6 address prefix-list`), the
metric (`match metric`) and the source protocol `isis`, and `set metric` changes the
metric the Level-1 LSP carries. A route the map denies, or one that matches no entry, is
not leaked. IOS's `distribute-list ACL` form is not supported: use a route-map with a
prefix list. JSON: `leak_level2_into_level1_route_map`. Both apply in place (our LSPs are
regenerated, adjacencies stay up).

None of the settings in the sections below is on unless it is configured, except the
graceful restart helper. The JSON names are fields of `isis`. Checked against FRR and
between bgprouters in `lab/isisopts`.

### IS-IS multi-topology

By default IS-IS computes one tree, and IPv6 prefixes follow it. A link without IPv6 on the
shortest path then loses IPv6 traffic, and a neighbor that uses multi-topology (`topology
ipv6-unicast` on FRR, `multi-topology` on IOS) offers IPv6 prefixes only in a form that belongs
to another topology, so they are not used. `multi-topology` under `address-family ipv6` gives
IPv6 its own topology (RFC 5120, MT-ID 2): its own links, tree and metrics. IPv4 stays in the
standard topology.

- A link is in the IPv6 topology when it has an IPv6 link-local address and, on a
  point-to-point link, the neighbor announces the topology as well.
- `isis ipv6 metric N` on an interface sets the metric there; without it the link has its
  `isis metric`. It has no effect without `multi-topology`.
- **All routers of an area (or of the Level-2 backbone) must agree.** A router without
  multi-topology does not see the IPv6 prefixes of one with it. To change a running network
  over, configure `multi-topology transition` on every router first: they announce both forms
  and keep computing one tree. Then remove `transition` router by router.
- `metric-style narrow` has no effect on this topology: its metrics are always wide.

JSON: `multi_topology` (`on` or `transition`), and `ipv6_metric` of an interface.

### IS-IS SPF timers

Without a setting, SPF runs within half a second after a change. `spf-interval S` keeps S
seconds between two runs. The two others react at once and slow down while the network is
unstable:

- `spf-interval 5 50 200` (IOS): the first run 50 ms after a change, the next at least 200 ms
  later, then 400, 800 ms and so on up to 5 s; back to 50 ms after 10 quiet seconds.
- `spf-delay-ietf init-delay 50 short-delay 200 long-delay 5000 holddown 10000 time-to-learn
  500` (RFC 8405, FRR's syntax): `init-delay` for the first change, `short-delay` for those in the
  next `time-to-learn` ms, `long-delay` after that, until there was no change for `holddown`
  ms. Configure the same values on all routers of an area, so that they compute at about the
  same time. It takes precedence over `spf-interval`.

JSON: `spf_interval` with `spf_initial_wait` and `spf_second_wait` (ms); `spf_delay_ietf`.

### IS-IS purge originator

With `purge-originator` a purge (an LSP that is removed from all databases) names the router
that sent it, and a purge received without a name gets this router's and its neighbor's. `show
isis database detail` prints them. When another router purges an LSP of this one, the log has
a warning with the name, with or without this setting. Routers that authenticate LSPs strictly by RFC 5304 drop
purges with content: use it only where all follow RFC 6233. JSON: `purge_originator`.

### IS-IS LDP synchronization

`mpls ldp sync` under `router isis` announces a link with metric 16777214 (63 with narrow or
transition metrics) while LDP is not up across it, as
[for OSPF](#ldp-igp-synchronization-ospfv2): `mpls ldp igp sync holddown` and
`no mpls ldp igp sync` on an interface apply to both. The metric in the IPv6 topology does not
change, since LDP has labels for IPv4 only. In the default table only: in a VRF the line is
refused. JSON: `mpls_ldp_sync`.

### IS-IS summaries and distance

`summary-address` and, for IPv6, `summary-prefix` replace the more specific prefixes in this
router's own LSP of a level (Level 2 without a word), whether they come from the other level,
from redistribution or from its interfaces. The summary is announced only while there is one
of them, with their lowest metric or with the configured `metric`. A Null0 route for it drops
traffic to a missing part, which would otherwise follow a default route back. Prefixes that
other routers of the level announce are not changed: summarize on the border router.

`distance N` changes the administrative distance (115) of the IPv4 routes of the instance, and
in `address-family ipv6` of the IPv6 routes. 255 keeps them out of the routing table.
JSON: `summaries`, `distance`, `ipv6_distance`.

### IS-IS graceful restart

With `nsf ietf` a planned stop of the daemon keeps traffic flowing (RFC 8706):

- before it stops, the router tells its neighbors in its hellos to keep the adjacency for the
  time of `nsf t3 manual` (default 120 s) and waits up to one second for their answer; the kernel
  keeps the IS-IS routes;
- the new process asks the neighbors for their databases and changes nothing meanwhile: it
  sends no LSPs of its own and computes no routes;
- when every neighbor from before is adjacent again and the databases are complete, or when
  the time is over, it sends its LSPs, computes the routes and deletes the kernel routes
  that are not used any more.

A crash, `rc-service bgprouter stop` and a start after the time has passed are not graceful, as
[for OSPF](#ospf-graceful-restart).

**The neighbors must be helpers.** bgprouter is one by default (`nsf ietf helper disable` turns it
off); IOS calls it "NSF-aware" and needs no configuration. BFD sessions that end with the restart
are treated [as in OSPF](#ospf-graceful-restart). FRR's isisd does not support it: it drops the
adjacency as soon as the new process says hello, and traffic through it is interrupted.

The SA bit is not sent: a router that starts without a restart can attract traffic before it
knows all routes. `set-overload-bit on-startup S` prevents that. In a VRF `nsf ietf` is refused.
JSON: `graceful_restart` (`restart`, `grace_period`), `graceful_restart_helper_disable`.

## BFD

```
bfd
 profile fast
  detect-multiplier 3
  receive-interval 100
  transmit-interval 100
 peer 10.0.0.2 interface eth0
  profile fast
 peer 10.9.9.9 multihop local-address 10.0.0.1
  detect-multiplier 5
  passive-mode
 peer fe80::1 interface eth0
 peer 10.0.0.2 vrf red
interface eth0
 ip ospf bfd
 ipv6 ospf bfd
 isis bfd
router bgp 65000
 neighbor 10.0.0.2 bfd profile fast
```

`peer` takes `multihop`, `local-address`, `interface` and `vrf`, in this order (a link-local
peer needs the interface; a multihop peer needs the local address). `vrf NAME` puts the
session in that VRF, which must be defined; with an `interface` it is not needed, because
the session is in the interface's VRF. The same address in two VRFs is two peers. Under `peer` and `profile`:
`detect-multiplier`, `receive-interval`, `transmit-interval` (milliseconds),
`passive-mode`, `shutdown`; a peer also takes `profile NAME`, `description` (or `label`) and,
for multihop, `minimum-ttl`.
`neighbor X fall-over bfd` is the same as `neighbor X bfd`. JSON uses a top-level `bfd`
object with `profiles` and `peers`, `"bfd": true` on OSPF and IS-IS interfaces, and
`"bfd": true, "bfd_profile": "NAME"` on a BGP neighbor. A neighbor under `address-family
ipv4|ipv6 vrf NAME` takes the same `bfd` options, and its session runs in that VRF. See
[routing.md](routing.md#bfd).

## BFD echo and demand mode

```
bfd
 profile fast
  echo-mode
  echo transmit-interval 50
  echo receive-interval 50
  demand-mode
```

Per profile or peer. Echo (RFC 5880 6.4) works on single-hop IPv4 sessions: when the peer
advertises a non-zero echo receive interval we send packets whose source and destination are
both our own address, in UDP port 3785 on an AF_PACKET socket straight to the neighbor's MAC.
The neighbor's kernel forwards them back (it needs IPv4 forwarding), so a lost packet means
the forwarding path is broken even if the neighbor's BFD process is alive. No returned packet
within detect-multiplier echo intervals takes the session down (diagnostic "echo function
failed"). While echo runs, control packets slow to one per second. Returned packets have our
own source address, so the interface needs `accept_local=1` and `rp_filter=0`; the router sets
them (in a container, set them in the compose file). Echo receive-interval is what we advertise
for looping the peer's echo packets. In a VRF the same two settings are made on the VRF
device as well.

Demand mode (RFC 5880 6.6, needs echo) asks the peer to stop periodic control packets while
echo watches the path. A Poll Sequence every two detection times proves the peer is alive, and
we honour the Demand bit of a peer in the same way. FRR does not implement demand mode, so it
is covered by unit tests only; echo is verified against FRR in `lab/bfdecho`.

## OSPFv3 authentication

```
interface eth0
 ipv6 ospf authentication key-id 7 hash-algo hmac-sha-256 key SECRET
```

`ipv6 ospf authentication key-chain NAME` takes the keys from a
[key chain](#key-chains-and-ospf-hmac-sha-authentication) instead, so that they can be rolled over.

Algorithms: `hmac-sha-1`, `hmac-sha-256`, `hmac-sha-384`, `hmac-sha-512`. JSON: an `auth`
object (`algorithm`, `key_id`, `key`) on the `ospf6.interfaces` entry.

## OSPF virtual links

```
router ospf 1
 area 0.0.0.1 virtual-link 10.9.0.2
 area 0.0.0.1 virtual-link 10.9.0.2 hello-interval 5 dead-interval 20
 area 0.0.0.1 virtual-link 10.9.0.2 retransmit-interval 5 transmit-delay 2
 area 0.0.0.1 virtual-link 10.9.0.2 authentication [message-digest | null]
 area 0.0.0.1 virtual-link 10.9.0.2 authentication-key PASSWORD
 area 0.0.0.1 virtual-link 10.9.0.2 message-digest-key ID md5 KEY
 area 0.0.0.1 virtual-link 10.9.0.2 authentication key-chain NAME
```

Joins this router to the backbone through transit area 0.0.0.1 and the area border router
10.9.0.2 (RFC 2328 section 15). Both ends configure it, and a router with a virtual link is
an ABR. The link is an unnumbered backbone interface of cost equal to the distance to the far
end inside the transit area. All its packets are unicast across the transit area, routes
through it leave by the transit area's next hops, and it goes down when the far end becomes
unreachable there. The transit area must be a normal area (not the backbone, stub or NSSA).

The options may stand on one line or several; a key ends its line. Without them the link has
the timers of `router ospf` and the authentication of area 0 (`area 0 authentication`). Both
ends need the same hello and dead intervals and keys. Several MD5 keys work as on an
interface. Links and options change in place, and only the virtual link's own adjacency can
drop. `show ip ospf virtual-links` shows the state. A [key
chain](#key-chains-and-ospf-hmac-sha-authentication) works as on an interface, and on sham links too. JSON:
`virtual_links` (router IDs) and `virtual_link_options` (by router ID: `hello_interval`,
`dead_interval`, `retransmit_interval`, `transmit_delay`, `auth`) on an entry of
`ospf.areas`. Verified against FRR in `lab/ospfvl`, `lab/ospfareas` and `lab/ospf2opts`.

They work in a VRF too (`router ospf N vrf NAME`), checked in `lab/igpvrf`.

## OSPF domain ID and PE-CE options

```
router ospf 10 vrf red
 domain-id 192.0.2.1 | null | type 0005|0105|0205|8005 value HHHHHHHHHHHH
 domain-id 192.0.2.2 secondary                 ! also with type ... value ...; several
 domain-tag 65010                              ! OSPFv2 only, 1-4294967295
 capability vrf-lite
!
ipv6 router ospf 10 vrf red
 domain-id 192.0.2.1
 capability vrf-lite
```

These make an instance in a VRF the PE side of RFC 4577 and RFC 6565. Nothing of it is on
without one of `domain-id`, `domain-tag` or a sham link, which differs from IOS;
`capability vrf-lite` turns it off. [vrf-vpn.md](vrf-vpn.md#ospf-as-pe-ce-protocol) says what
changes. `domain-id A.B.C.D` is type 0005 with value `AABBCCDD0200`, as on IOS. In the
default instance the lines are accepted and have no effect. JSON: `pe_ce` on a VRF's `ospf` or
`ospf6`, with `domain_id`, `domain_id_secondary`, `domain_tag` and `vrf_lite`.

## OSPF sham links

```
router ospf 10 vrf red
 area 1 sham-link 10.83.0.1 10.83.0.2 cost 5
 area 1 sham-link 10.83.0.1 10.83.0.2 ttl-security hops 3
 area 1 sham-link 10.83.0.1 10.83.0.2 bfd
 area 1 sham-link 10.83.0.1 10.83.0.2 hello-interval 5 dead-interval 20
 area 1 sham-link 10.83.0.1 10.83.0.2 retransmit-interval 5 transmit-delay 2
 area 1 sham-link 10.83.0.1 10.83.0.2 authentication [message-digest | null]
 area 1 sham-link 10.83.0.1 10.83.0.2 authentication-key PASSWORD
 area 1 sham-link 10.83.0.1 10.83.0.2 message-digest-key ID md5 KEY
!
ipv6 router ospf 10 vrf red
 area 1 sham-link 2001:db8:83::1 2001:db8:83::2 cost 5 hello-interval 5 dead-interval 20
 area 1 sham-link 2001:db8:83::1 2001:db8:83::2 ttl-security hops 3 bfd
 area 1 sham-link 2001:db8:83::1 2001:db8:83::2 authentication key-id 7 hash-algo hmac-sha-256 key SECRET
```

`area A sham-link SOURCE DESTINATION`: SOURCE is a host address (/32 or /128) of this VRF,
DESTINATION that of the other PE, and both are advertised by BGP, not by OSPF. The options may
stand on one line or several; a key ends its line. Defaults: cost 1, the timers of `router
ospf`, no authentication of its own (OSPFv2: that of the area). `ttl-security hops` is 1-254.
Both ends need the same timers and keys. `no area 1 sham-link SOURCE DESTINATION` removes the
link. [vrf-vpn.md](vrf-vpn.md#sham-links) explains when to use one and what it needs, and
`show ip ospf vrf NAME sham-links` says why a link is down. JSON: `sham_links` on an entry of
`areas`: `source`, `destination`, `cost`, `ttl_security_hops`, `bfd`, `hello_interval`,
`dead_interval`, `retransmit_interval`, `transmit_delay`, `auth` (OSPFv2) and `auth_trailer`
(OSPFv3).

## OSPF graceful restart

```
router ospf 1
 nsf ietf                            ! restart gracefully (RFC 3623); grace period 120 s
 nsf ietf restart-interval 60        ! ... announcing a 60 s grace period (1-1800)
 nsf ietf helper strict-lsa-checking ! as a helper, give up on a topology change
 graceful-restart helper disable     ! do not help restarting neighbors (helping is on by default)
 graceful-restart helper enable 192.0.2.7        ! except this router (with "helper disable")
 graceful-restart helper planned-only            ! help only announced software restarts and upgrades
 graceful-restart helper supported-grace-time S  ! do not help longer grace periods (10-1800)
!
ipv6 router ospf 1
 graceful-restart restart-interval 60 ! OSPFv3 (RFC 5187), IOS XE spelling
 graceful-restart helper strict-lsa-checking
```

Both modes accept every spelling: IOS XE's `nsf ietf [restart-interval N]` (OSPFv2) and
`graceful-restart [restart-interval N]` (OSPFv3), and FRR's `graceful-restart [grace-period
N]`. They render as shown above. JSON: `ospf.graceful_restart` and `ospf6.graceful_restart`,
with `restart`, `grace_period` (seconds, 0 = 120) and `helper_strict_lsa_checking`;
`helper_for`, `helper_planned_only` and `helper_supported_grace_time` are the other helper
options; `graceful_restart_helper_disable` stays where it was. Nothing changes until `nsf ietf` or
`graceful-restart` is configured, and changing these lines does not reset adjacencies.

**Restarting side.** With `nsf ietf`, a planned stop of the daemon (`rc-service bgprouter
restart`, `SIGTERM` to a daemon started by hand, a change that needs a full restart) is
graceful, as with [BGP graceful restart](#bgp-graceful-restart):

- before it stops, the router floods a grace LSA on every OSPF interface (OSPFv2: opaque
  link-local LSA type 9, opaque type 3, with the grace period, reason "software restart" and,
  on broadcast networks, the interface address; OSPFv3: LSA 0x000B), waits up to one second
  for the acknowledgements, and then changes nothing the neighbors can see;
- the kernel keeps the OSPF routes, and a marker file `api.sock.gr-ospf` (`.gr-ospf6`, `.gr-ospf6-ipv4`) next
  to the API socket records the stop and the grace period;
- the new process re-forms its adjacencies but neither originates LSAs nor computes routes; on
  a broadcast network it takes the DR and BDR its neighbors report instead of electing anew;
- it ends the restart when every adjacency of its pre-restart router LSA (the copy its
  neighbors give back) is full again, when a neighbor's LSA no longer lists it (the helper
  gave up), or when the grace period runs out; then it originates its LSAs with higher sequence
  numbers, flushes the grace LSAs, computes the routes, writes them to the kernel and deletes
  the kernel OSPF routes the previous process left that it did not write again;
- BGP's own restart waits for the IGPs: its sweep runs only after every IGP restart ended (plus
  two seconds), so BGP routes whose next hops resolve through OSPF are written first.

A process that starts after the grace period has run out, or after a crash (no marker), starts
normally. `rc-service bgprouter stop` is a full stop: routes removed, no grace LSA. The
neighbors must be helpers: bgprouter is one by default, FRR needs `graceful-restart helper
enable` under `router ospf` (and `ipv6 router ospf`).

**Helper side.** RFC 3623 helper mode. Hellos and database exchange advertise the O-bit
(opaque LSAs). When a full neighbor floods a Grace-LSA, this router keeps the adjacency in its
router LSA and keeps the routes for the grace period although the neighbor goes silent; while
it helps, the neighbor's hellos change neither its state nor the segment's DR (RFC 3623 3.2).
Helper mode ends when the Grace-LSA is flushed or its period runs out, and, with
`strict-lsa-checking` (off by default, as on IOS; FRR has it on), as soon as an LSA that would
be flooded to the restarting neighbor changes. `helper planned-only` helps only restarts whose
grace LSA says software restart or upgrade, `helper supported-grace-time S` only those that
ask for at most S seconds, and `helper enable A.B.C.D` (FRR) helps one router while
`helper disable` turns helping off for the others. It also ends with the adjacency, whatever
ended that (the interface, `clear ip ospf neighbor`). `show ip ospf neighbor` JSON carries
`graceful_restart_helper`. Verified against FRR in `lab/ospfgr` (FRR `capability opaque` and
`graceful-restart prepare ip ospf`) and `lab/gr/igp.sh` (both directions, with ping loss).

OSPFv3 has the same helper mode (RFC 5187): a link-scope Grace-LSA (type 0x000b) from a full
neighbor keeps the adjacency and routes for the grace period.

**With BFD** on the interface the session usually ends with the process that restarts. The helper
then keeps the adjacency all the same (RFC 5882 section 4.3), does not start fast reroute, and
drops the neighbor only if it has not begun again when helper mode ends. A neighbor that sets the
C bit in its BFD packets runs BFD apart from its control plane, in hardware for example: when such
a session goes down, the neighbor does not forward any more, and the helper drops it at once. This
router looks only at the neighbor's bit; its own BFD runs in the daemon and never sets it. A crash
is not announced, so there BFD ends the adjacency as always.

IS-IS has its own graceful restart, `nsf ietf` under `router isis`: see
[IS-IS graceful restart](#is-is-graceful-restart).

## OSPFv3 stub area

```
ipv6 router ospf 1
 area 0.0.0.1 stub
 area 0.0.0.2 stub no-summary
 area 0.0.0.2 default-cost 20
```

JSON: `type: "stub"`, `no_summary` and `default_cost` on an entry of `ospf6.areas`.

## OSPFv3 NSSA

```
ipv6 router ospf 1
 area 0.0.0.1 nssa
 area 0.0.0.2 nssa no-summary default-information-originate
```

RFC 3101 for OSPFv3. The N-bit must match on both ends of a link. An ASBR inside the NSSA
originates type 7 LSAs for its redistributed routes. An ABR injects a type 7 default into
the area (a type 3 default with `no-summary`) and translates the type 7 LSAs that have the
P-bit set into type 5 LSAs for the rest of the AS; with several ABRs the one with the
highest router id translates, unless another reachable one says that it always does.
A type 7 LSA carries a global address of the ASBR in the area as forwarding address (a
loopback's first): give an NSSA ASBR one, or other border routers (FRR, IOS) do not
translate its routes. An ASBR that is not an ABR sends a type 7 default only with
`default-information-originate`. More options are under
[OSPFv3 options](#ospfv3-options). JSON: `type: "nssa"`, `no_summary`, `default_originate`.
Verified against FRR ospf6d in `lab/ospf6nssa`.

## BGP ADD-PATH

```
router bgp 65001
 neighbor 10.0.0.2 addpath-rx
 neighbor 10.0.0.2 addpath-tx-all-paths
 neighbor 10.0.0.2 addpath-limit 4
 neighbor 10.0.0.3 addpath-tx-bestpath-per-AS
```

JSON per neighbor: `addpath` (`rx`, `tx-all`, `tx-best-per-as`, `both`), `addpath_rx` and
`addpath_limit`. See [routing.md](routing.md#add-path).

## BGP backup paths, route filtering, AIGP, slow peers

All of these are off by default.

```
router bgp 65000
 bgp bestpath aigp ignore                          ! do not compare the AIGP metric
 bgp suppress-fib-pending                          ! advertise only what is installed
 bgp slow-peer detection threshold 60              ! 5-3600 seconds, default 300
 bgp slow-peer split-update-group dynamic          ! [permanent]
 neighbor 192.0.2.2 slow-peer detection disable    ! or: detection [threshold N]
 neighbor 192.0.2.2 slow-peer split-update-group static  ! or: dynamic [permanent|disable]
 address-family ipv4 unicast                       ! also ipv6, vpnv4, vpnv6, "ipv4 vrf NAME"
  bgp additional-paths select backup               ! compute and show a backup path
  bgp additional-paths install                     ! and install it
  bgp additional-paths select best-external
  bgp dmzlink-bw
  table-map TM filter                              ! "filter" is optional
  network 203.0.113.0 mask 255.255.255.0 backdoor
  neighbor 192.0.2.2 capability orf prefix-list both   ! send, receive or both
  neighbor 192.0.2.2 unsuppress-map UNSUP
  neighbor 192.0.2.2 aigp send med                 ! "send med" is optional
  neighbor 192.0.2.2 dmzlink-bw
  neighbor 192.0.2.3 advertise best-external
```

The neighbor commands also work on peer groups. What each does, and what can go wrong, is in
[routing.md](routing.md#backup-paths-pic) and the sections after it. `table-map`, `backdoor`,
`unsuppress-map`, `dmzlink-bw` and `capability orf` are for IPv4 and IPv6 unicast only.

JSON: under `bgp`, `backdoor_networks` (prefixes), `bestpath_aigp_ignore`, `suppress_fib_pending`, `slow_peer`
(`detection`: `on`, `threshold`, `split_update_group`, `permanent`) and `af_options`, keyed by family
(`additional_paths_install`, `select_backup`, `select_best_external`, `dmzlink_bw`,
`table_map`, `table_map_filter`, and in a VRF's `af_options` `maximum_paths_ebgp` and
`maximum_paths_ibgp`); per neighbor `slow_peer` and `af_options`
(`orf_prefix_list`: `send`, `receive` or `both`, `aigp`, `aigp_send_med`,
`advertise_best_external`, `dmzlink_bw`, `unsuppress_map`).

## BGP peer templates

```
router bgp 65001
 template peer-session IBGP
  remote-as 65001
  update-source Loopback0
  timers 10 30
 exit-peer-session
 template peer-session CORE
  inherit peer-session IBGP              ! a session template inherits one other
  password SECRET
 exit-peer-session
 template peer-policy COMMON
  next-hop-self
 exit-peer-policy
 template peer-policy RR
  route-reflector-client
  route-map RR-OUT out
  inherit peer-policy COMMON 10          ! policy templates inherit several, by sequence
 exit-peer-policy
 neighbor 10.0.0.2 inherit peer-session CORE
 neighbor 10.0.0.2 inherit peer-policy RR
 neighbor 10.0.0.3 inherit peer-session CORE
 neighbor 10.0.0.3 timers 5 15           ! the neighbor's own line wins
 !
 address-family ipv6 unicast
  neighbor 2001:db8::2 inherit peer-policy RR
 exit-address-family
```

Templates, as on IOS, share configuration between neighbors in two separate parts: a
session template (`template peer-session NAME`) holds the session settings (`remote-as`,
`update-source`, `timers`, `password`, `tcp-ao`, `ebgp-multihop`, `ttl-security`,
`description`, `shutdown`, `local-as`, `fall-over bfd`, `transport connection-mode passive`,
`disable-connected-check`, `capability extended-nexthop`, `graceful-restart-disable`), a
policy template (`template peer-policy NAME`) the routing policy (`route-map`, `prefix-list`,
`filter-list`, `route-reflector-client`, `route-server-client`, `next-hop-self`,
`next-hop-unchanged`, `send-community`, `soft-reconfiguration inbound`, `maximum-prefix`,
`default-originate`, `allowas-in`, `remove-private-as`, `as-override`, `weight`,
`advertise-map`, `addpath-*`). In a template the commands are written
without `neighbor X`; a command of the wrong kind is refused. `exit-peer-session` and
`exit-peer-policy` leave the template.

A neighbor takes the settings it does not set itself from the template it names, then from
what that template inherits. A session template inherits one other (`inherit peer-session
NAME`); a policy template inherits several (`inherit peer-policy NAME SEQ`), and a higher
sequence number wins over a lower one. At most 7 levels, and no loops. Neighbors in a VRF
inherit the same templates, in `address-family ipv4|ipv6 vrf NAME`. `neighbor X inherit
peer-policy` can also be given inside `address-family ipv4|ipv6 unicast`. A neighbor uses
either a peer group or templates, not both, and a peer group cannot inherit templates (both
as on IOS). A template must exist before a neighbor inherits it, and cannot be removed while
a neighbor or another template uses it. In a VRF, a neighbor that names a template it cannot use
runs without it, with a warning in the log.

Changes are live and re-evaluated per neighbor: a policy template change re-applies the
neighbor's policy (route refresh or soft reconfiguration, as when the neighbor's own
route-map changes) without a reset; a session template change resets only the sessions
whose effective settings changed. `show ip bgp template peer-session|peer-policy [NAME]`
shows each template, its own and inherited commands, and who uses it; `show ip bgp neighbors`
names the templates a neighbor inherits from. JSON: `bgp.session_templates` and
`bgp.policy_templates` (name to settings; `inherit`, and `policies` with `name` and `seq`
in a policy template), per neighbor `inherit_peer_session` and `inherit_peer_policy`.

## BGP graceful restart

```
router bgp 65001
 bgp graceful-restart                       ! advertise the capability (RFC 4724)
 bgp graceful-restart restart-time 120      ! advertised restart time, 1-4095 s (default 120)
 bgp graceful-restart stalepath-time 360    ! most we keep a restarting peer's stale routes, 1-4095 s (default 360)
 bgp graceful-restart select-defer-time 120 ! after our own restart, most we wait for End-of-RIB, 1-3600 s (default: restart-time)
 neighbor 10.0.0.2 graceful-restart-disable ! do not advertise it to this neighbor
```

**Helper mode** is always on: when a peer that advertised graceful restart goes away without a
NOTIFICATION (or with one other than a Hard Reset, when both sides set the RFC 8538 N bit), its routes
stay in the RIB, marked stale, for the families it listed, until it returns and sends End-of-RIB or
`stalepath-time` passes. A family the returning peer no longer lists with the forwarding bit is
flushed at once. The WireGuard mesh's overlay sessions are the exception: their routes are withdrawn
the moment the session drops, whatever the capability says.

**Restarting speaker.** With `bgp graceful-restart` this router also restarts gracefully (RFC 4724
section 4.1). A planned stop (`SIGTERM`, `rc-service bgprouter restart`, or a change that needs a full
restart) leaves the BGP routes in the kernel (main table and VRF tables), closes the sessions without a
NOTIFICATION and writes a marker next to the API socket (`/run/bgprouter/api.sock.gr`). The next process
advertises the Restart State bit and the forwarding bit for IPv4/IPv6 unicast and VPNv4/VPNv6, keeps its
End-of-RIB back until every neighbor has sent its own (or `select-defer-time` passes), and then deletes
the kernel BGP routes it did not write again. Routes it learns again replace the old ones in place, so
forwarding does not stop. The neighbors keep our routes as stale for up to `restart-time`, so the router
must be back within that time. The VRF instances (`address-family ipv4|ipv6 vrf`) follow the default
instance's graceful restart settings.

- `rc-service bgprouter stop` (and a shutdown) is a full stop: the init script asks for one through
  `/run/bgprouter/api.sock.full-stop`, so the routes are removed and the neighbors are sent a Cease
  (a Hard Reset when the N bit was negotiated), and they flush our routes at once. To stop a daemon
  started by hand fully, create that file (named after its `api socket`) before `SIGTERM`.
- A crash (`kill -9`) also leaves the routes in the kernel; the next process treats it as a restart.
- Without `bgp graceful-restart`, a stop removes the routes and sends a Cease, as before; a new process
  still deletes BGP routes that an earlier one left and that nobody announces again.
- On the VPP dataplane the restart restarts VPP, whose FIB does not survive: the new process advertises
  the capability without the forwarding bit until it has converged, so the neighbors flush our routes
  at once. Helper mode works the same on both dataplanes.
- `clear ip bgp` and other administrative Ceases (shutdown, neighbor removed, maximum-prefix) are sent
  as Hard Resets when the N bit was negotiated, so the neighbor does not keep our routes.

JSON: `bgp.graceful_restart`, `bgp.restart_time`, `bgp.stalepath_time`, `bgp.select_defer_time`, and
per neighbor `graceful_restart_disable`. The state is in `show bgp neighbors` (see
[cli-reference.md](cli-reference.md)); [operations.md](operations.md#bgp-graceful-restart) explains how
to restart gracefully and what to check.

## BGP long-lived graceful restart

```
router bgp 65001
 bgp graceful-restart
 bgp graceful-restart restart-time 120
 bgp long-lived-graceful-restart stale-time 86400    ! 1-16777215 s; FRR's syntax
```

Long-lived graceful restart (RFC 9494) keeps a neighbor's routes for much longer than the
graceful restart time, but as a last resort. With `stale-time` set (it needs
`bgp graceful-restart`), the OPEN carries the LLGR capability (code 71) for the same
families and forwarding bits as the graceful restart capability, with this stale time. When
a neighbor that sent the capability goes away:

1. its routes are kept as graceful restart stale routes for its restart time, as before;
2. then they move to the long-lived phase for the neighbor's stale time, bounded by ours:
   they get the `LLGR_STALE` community (`llgr-stale`), lose best path to any route without
   it, are advertised only to neighbors that sent the LLGR capability (others get a
   withdrawal), and stay in the kernel if they remain best. Routes carrying `NO_LLGR`
   (`no-llgr`) are deleted when this phase starts.
3. The neighbor's End-of-RIB after it returns, or the end of the stale time, removes what it
   did not send again.

A neighbor whose graceful restart time is 0, or that sent LLGR without graceful restart,
goes straight to the long-lived phase. `neighbor X graceful-restart-disable` turns LLGR off
for that neighbor too. Use it for routes that are better kept stale than lost, such as VPN
routes from route reflectors over a long maintenance. Changing the stale time restarts BGP,
as for the other graceful restart settings (it is sent in the OPEN). The same stale time
applies to every family. JSON: `bgp.llgr_stale_time`. The state is in `show ip bgp neighbors`
(`Long-lived graceful restart:` and `Long-lived stale routes kept:`); a route in the
long-lived phase shows `Community: llgr-stale` in `show ip bgp PREFIX`.

## BGP confederation

```
router bgp 65001
 bgp confederation identifier 100
 bgp confederation peers 65002
 bgp confederation peers 65003
 neighbor 10.0.0.2 remote-as 65002
```

JSON: `confederation_id` and `confederation_peers` under `bgp`. `bgp dampening [HALF-LIFE
[REUSE SUPPRESS MAX]]` enables route flap dampening (`dampening` object in JSON). See
[routing.md](routing.md#confederations).

## LISP

`router lisp` maps the addresses of a site (EIDs) to the locators it is reached through, with
a map server that knows all sites. Nothing is on by default. All commands, the roles and the
security limits are in [lisp.md](lisp.md).

```
router lisp
 locator-table default                                   ! or: locator-table vrf NAME
 loc-reach-algorithm rloc-probing                        ! ask the locators in the map cache regularly
 locator-set WAN
  192.0.2.1 priority 1 weight 100                        ! lowest priority first, equal ones share by weight
  IPv6-interface eth1 priority 2 weight 100              ! the address of an interface; also IPv4-interface
 exit-locator-set
 service ipv4                                            ! for all instances
  itr map-resolver 192.0.2.100
  itr
  etr map-server 192.0.2.100 key s3cret hash-function sha2   ! sha1, sha2 (default) or hkdf
  etr map-server 192.0.2.100 proxy-reply                 ! the map server answers for us
  etr map-cache-ttl 1440
  etr
  map-cache-limit 1000
  use-petr 192.0.2.200                                   ! what is in no LISP site goes there
 exit-service-ipv4
 instance-id 0
  service ipv4
   eid-table default                                     ! or: eid-table vrf NAME
   database-mapping 10.1.0.0/16 locator-set WAN
   map-cache 10.0.0.0/8 map-request                      ! or native-forward, drop, or a locator with priority and weight
  exit-service-ipv4
 exit-instance-id
exit-router-lisp
```

Proxies and the mapping system:

```
router lisp
 service ipv4
  proxy-itr 192.0.2.200                                  ! our locator; a second one for IPv6
  proxy-etr
  map-server
  map-resolver
 exit-service-ipv4
 site BRANCH1
  description First branch
  authentication-key s3cret
  eid-record 10.1.0.0/16 accept-more-specifics
  eid-record instance-id 7 10.1.0.0/16
  nonce-check strict                                     ! only when all routers of the site increase their nonces
 exit-site
exit-router-lisp
```

## Multicast (PIM, IGMP and MLD)

```
ip multicast-routing                               ! "distributed" is accepted
ip multicast-routing vrf red                       ! an instance of its own for a VRF
ip pim rp-address 10.9.9.9                         ! for every group
ip pim rp-address 10.8.8.8 group-list 239.8.0.0/16 ! or a standard access list, also without "group-list"
ip pim vrf red rp-address 10.7.7.7                 ! every "ip pim" line takes "vrf NAME"
ip pim bidir-enable                                ! bidirectional PIM, off by default; needed on every router
ip pim rp-address 10.99.0.99 group-list 239.7.0.0/16 bidir ! these groups use it; "bidir" also ends rp-candidate and send-rp-announce
ip pim ssm range 232.0.0.0/8
ip pim join-prune-interval 60
ip pim keep-alive-timer 210
ip pim spt-threshold 0 | infinity                  ! infinity: stay on the shared tree
!
ip pim bsr-candidate Loopback0 30 100              ! hash mask length (default 0), priority (default 0, highest wins)
ip pim rp-candidate Loopback0 group-list RPGROUPS interval 60 priority 0   ! lowest priority wins
ip pim send-rp-announce Loopback0 scope 16 group-list RPGROUPS interval 60 ! Auto-RP: candidate RP
ip pim send-rp-discovery Loopback0 scope 16 interval 60                    ! Auto-RP: mapping agent
ip pim autorp listener                             ! learn from Auto-RP, flood its two groups
ip pim anycast-rp 10.9.9.9 10.0.0.1                ! one line per member that shares 10.9.9.9
ip pim accept-register list REGISTER               ! on the RP: which sources may register for which groups
ip igmp limit 500                                  ! memberships on all interfaces; "ip igmp vrf red limit N"
ip msdp peer 192.0.2.2 connect-source Loopback0 remote-as 65002   ! learn the sources of another RP
ip msdp description 192.0.2.2 RP of the other domain
ip msdp password peer 192.0.2.2 SECRET             ! TCP MD5
ip msdp mesh-group INSIDE 192.0.2.2                ! a peer that talks to all other members itself
ip msdp default-peer 192.0.2.2                     ! take everything from it, without RPF check
ip msdp sa-filter in 192.0.2.2 list SOURCES        ! extended list of (source, group); also "out"
ip msdp sa-limit 192.0.2.2 1000
ip msdp keepalive 192.0.2.2 60 75                  ! keepalive and hold time
ip msdp shutdown 192.0.2.2
ip msdp originator-id Loopback0                    ! the RP address in our own announcements
ip msdp timer 30                                   ! between connection attempts; "ip msdp vrf red ..." for a VRF
ip mroute 10.1.0.0 255.255.0.0 10.0.0.2            ! RPF toward these sources, by neighbor or interface
ip mroute vrf red 10.2.0.0/16 eth4 120             ! with a distance (default 0)
!
ip access-list standard RPGROUPS
 deny 239.255.0.0 0.0.255.255
 permit 239.0.0.0 0.255.255.255
!
interface eth1
 ip pim sparse-mode
 ip pim dr-priority 10
 ip pim query-interval 30                          ! hellos
 ip pim bsr-border                                 ! no bootstrap messages in or out
 ip igmp version 3
 ip igmp query-interval 125
 ip igmp query-max-response-time 10
 ip igmp static-group 239.1.1.1                    ! forward it here without a host asking
 ip igmp static-group 232.1.1.1 source 10.1.0.5
 ip igmp join-group 239.1.1.2                      ! the router itself is a member too
 ip igmp mroute-proxy eth0                         ! IGMP proxy: join on eth0 what is wanted here
 ip igmp access-group GROUPS                       ! which groups hosts may join
 ip igmp limit 50 except IPTV                      ! memberships on this interface
interface eth0
 ip igmp proxy-service                             ! the proxy's upstream interface: a host there, no PIM
```

`ip pim sparse-mode` on an interface also turns on IGMP there. A candidate names an interface
of the instance; the candidacy waits while the interface has no address. JSON uses a top-level
`pim` object (`interfaces`, `rp_addresses`, `ssm_range`, `join_prune_interval`, `keepalive_time`,
`spt_threshold`, `bsr_candidate`, `rp_candidates`, `auto_rp`, `anycast_rp`, `accept_register`,
`group_limit`, `mroutes`, `msdp`), and the same object
as `pim` of a VRF. A configured RP comes before a learned one, unlike on IOS. The BGP
`address-family ipv4 multicast` table feeds RPF lookups. See
[routing.md](routing.md#multicast-pim-sparse-mode-and-igmp).

IPv6:

```
ipv6 multicast-routing                             ! PIM and MLD on every IPv6 interface
ipv6 multicast-routing vrf red
ipv6 pim rp-address 2001:db8::9                    ! for every group; "ipv6 pim vrf red ..." for a VRF
ipv6 pim rp-address 2001:db8::8 ff3e::/16          ! or an IPv6 access list
ipv6 pim bidir-enable                              ! bidirectional PIM; "bidir" also ends "bsr candidate rp"
ipv6 pim rp-address 2001:db8:99::99 ff7e::/16 bidir
no ipv6 pim rp embedded                            ! ignore RPs named by the group address (on by default)
ipv6 pim bsr candidate bsr 2001:db8::1 126 priority 10
ipv6 pim bsr candidate rp 2001:db8::1 group-list RPGROUPS priority 10 interval 60
ipv6 pim anycast-rp 2001:db8::9 2001:db8::1        ! one line per member
ipv6 pim spt-threshold infinity
ipv6 pim accept-register list REGISTER
ipv6 mld state-limit 500                           ! memberships on all interfaces
!
interface eth1
 no ipv6 pim                                       ! not on this interface
 ipv6 pim dr-priority 10
 ipv6 pim hello-interval 30
 ipv6 pim bsr border
 ipv6 mld query-interval 125
 ipv6 mld query-max-response-time 10
 ipv6 mld static-group ff3e::1 include 2001:db8:1::5
 ipv6 mld join-group ff1e::2
 ipv6 mld access-group GROUPS
 ipv6 mld limit 50 except IPTV
interface eth0
 ipv6 mld host-proxy                               ! MLD proxy: join here what all other interfaces want
```

As on IOS, one global line turns PIM and MLD on for every interface with an IPv6 address
(loopbacks excepted), and `no ipv6 pim` takes one out. `ipv6 pim` lines without
`ipv6 multicast-routing` are kept and do nothing. Candidates name one of the router's own
addresses. JSON uses `pim6` with the same fields as `pim`, plus `enabled` and
`no_embedded_rp`. See [routing.md](routing.md#ipv6-multicast-pim-and-mld).

## EVPN (layer 2)

```
l2vpn evpn
 vtep source 10.91.4.2               ! or an IPv6 address, for an IPv6 underlay
 vni 10100
  route-target both 65000:10100      ! default ASN:VNI
  route-target import|export ...
  rd 65000:77                        ! default router-id:VNI
  bridge NAME                        ! default br<VNI>
  vxlan-interface NAME               ! default vxlan<VNI>
  member interface h1                ! access ports
```

The BGP neighbors also need `address-family l2vpn evpn` / `activate`. See [evpn.md](evpn.md).

The router's own interface in a VNI is its bridge. An anycast gateway and what a VNI does with
the addresses of its hosts, all off by default:

```
fabric forwarding anycast-gateway-mac 0200.5e00.0001   ! the same on every VTEP
interface br10100
 vrf forwarding red
 ip address 192.168.100.1 255.255.255.0
 fabric forwarding mode anycast-gateway
l2vpn evpn
 vni 10100
  ip local-learning enable|disable   ! advertise the hosts' addresses (default: on with an
                                     ! anycast gateway or suppress-arp)
  suppress-arp                       ! answer ARP and ND for remote hosts here
  advertise-svi-ip                   ! advertise this router's own address in the VNI
  default-gateway advertise          ! the same, as the gateway of VTEPs that only bridge
```

Addresses that move, and one that never does ([evpn.md](evpn.md#mac-moves)):

```
l2vpn evpn
 mac duplication limit 5 time 180 [freeze 180|permanent]   ! the defaults
 ip duplication limit 5 time 180 [freeze 180|permanent]
 vni 10100
  mac-address static 0200.0000.00aa interface eth1         ! sticky in its type 2 route
```

JSON: `fabric.anycast_gateway_mac`; `anycast_gateway` on the interface; `rd`,
`ip_local_learning`, `suppress_arp`, `advertise_svi_ip` and `default_gateway_advertise` on the
VNI. See [evpn-irb.md](evpn-irb.md).

Multicast groups only to the VTEPs and ports that have receivers (off by default):

```
l2vpn evpn
 vni 10100
  multicast advertise enable|disable        ! also turns on IGMP and MLD snooping in the VNI
  multicast router interface eth4           ! a multicast router there: it gets every group
  multicast leave-sync-delay 2              ! 0-20 seconds, on Ethernet segments (default 2)
  multicast group-limit 4096                ! per port, 1-65535 (default 4096)
```

JSON: `multicast` on the VNI, with `advertise`, `router_interfaces`, `leave_sync_delay` and
`group_limit`. See [evpn-multicast.md](evpn-multicast.md).

A port-channel shared with other VTEPs (EVPN multihoming) is an Ethernet segment:

```
interface eth0
 evpn multihoming core-tracking      ! an uplink: without any, the segments' links go down
interface po1
 evpn ethernet-segment 1
l2vpn evpn
 ethernet-segment delay-restore time 180    ! member links stay down after a start (default 180)
 ethernet-segment mac-holdtime 1080         ! default 1080 s
l2vpn evpn ethernet-segment 1
 identifier type 3 system-mac 4438.39ff.ff01      ! the same on every VTEP of the segment
 identifier type 0 00.11.22.33.44.55.66.77.88     ! or: nine octets of your choice
 lacp system-mac 4438.39ff.ff01      ! default: the type 3 system MAC
 redundancy single-active            ! default all-active; one VTEP per VNI forwards
 df-election algorithm preference    ! or lowest-preference, hrw, modulo; default preference
 df-election preference 200          ! default 32767, the highest wins
 df-election non-revertive           ! default off: do not take the role back after a failure
 df-election access-driven           ! default off: a candidate needs a port in the VNI
 df-election wait-time 3             ! default 3 s
```

JSON: `evpn.ethernet_segments`, `evpn.es_delay_restore`, `evpn.es_mac_holdtime`, and
`ethernet_segment` and `evpn_core_tracking` on the layer 2 port; in a segment `redundancy`,
`df_algorithm`, `df_preference`, `df_wait`, `df_non_revertive` and `df_access_driven`. See
[evpn-multihoming.md](evpn-multihoming.md).

## Joining two VXLAN fabrics at layer 2

```
l2vpn evpn
 vni 10100                              ! our fabric
  route-target both 65000:10100
  route-target import 65200:20100 stitching   ! the other fabric; both directions are needed
  route-target export 65200:20100 stitching   ! "route-target both RT stitching" writes the two
  stitching vni 20100                   ! its number there, 1-16777215; default: the same
  stitching rd 10.0.0.11:20100          ! default: router ID and number
!
bridge-domain 10
 member vni 10100
!
evpn multisite border-gateway 100       ! one of two or more gateways of this site
!
router bgp 65011
 address-family l2vpn evpn
  neighbor 198.51.100.1 peer-type fabric-external   ! a neighbor in the other fabric
```

Nothing of it is on by default. JSON: `stitching` of a VNI in `evpn.vnis`, with `vni`, `rd`, `import_rt` and
`export_rt`. What is incomplete is idle and `show evpn multisite` says why. See
[evpn-multisite.md](evpn-multisite.md#two-vxlan-fabrics).

## Joining VXLAN to MPLS at layer 2

```
l2vpn evpn
 vni 10100                              ! route targets toward the VTEPs; no "member interface"
!
bridge-domain 10
 member vni 10100                       ! at most one
 member evpn-instance 10                ! and/or "member vfi NAME" / "member access-vfi NAME"
!
evpn multisite border-gateway 100       ! 1-281474976710655: one of two or more gateways of this site
```

Without the last line this router must be the only gateway between the two sides; `no evpn
multisite border-gateway` is the default. JSON: `evpn.multisite_site`; `vni` and `access_vfi` on an entry of
`l2vpn.bridge_domains`. See [evpn-multisite.md](evpn-multisite.md).

## EVPN over MPLS and SRv6

```
l2vpn evpn
 router-id A.B.C.D|INTERFACE            ! PE address; default: l2vpn router-id, then the LDP router ID
!
l2vpn evpn instance 10 vlan-based       ! 1-65535, one bridge domain
 encapsulation mpls                     ! the default; or srv6, then with a locator:
 segment-routing srv6 locator MAIN      ! SIDs of this instance ("encapsulation srv6" only)
 rd ASN:NN                              ! default PE-address:instance
 route-target import|export|both ASN:NN ! default ASN:instance
 control-word                           ! off by default
!
bridge-domain 10
 member eth2                            ! ports, VLAN subinterfaces, port-channels with a segment
 member evpn-instance 10
!
interface BDI10                         ! the router's address there; the same as "interface l2bd10"
 vrf forwarding red
 ip address 192.168.10.254 255.255.255.0
 fabric forwarding mode anycast-gateway
!
router bgp 65000
 address-family ipv4 vrf red
  advertise l2vpn evpn                  ! type 5 routes with the VRF's MPLS label
!
l2vpn evpn instance 11 point-to-point   ! EVPN-VPWS: services between two interfaces
 vpws context SITE-A                    ! rd, route-target, control-word as above
  service target 200 source 100         ! 1-16777214; the other end has them the other way round
  member eth3                           ! a port, port-channel or VLAN subinterface
  shutdown                              ! withdraw it (default: no shutdown)
!
l2vpn evpn ethernet-segment 2
 redundancy single-active               ! or all-active, the default
```

The BGP neighbors need `address-family l2vpn evpn` / `activate`, and the router a labelled path
to every PE (LDP or BGP labels), or a direct link. With `encapsulation srv6` they need
`neighbor X encapsulation-type srv6` in that family, and the router [SRv6](#segment-routing-over-ipv6-srv6);
see [evpn-mpls.md](evpn-mpls.md#evpn-over-srv6). All instances of a router have the same encapsulation.

JSON: `evpn.router_id`; `evpn.instances` with `id`, `rd`, `import_rt`, `export_rt`,
`encapsulation`, `srv6_locator`, `control_word`, `point_to_point` and `services` (`name`, `target`, `source`,
`interface`, `shutdown`); `redundancy` in `evpn.ethernet_segments`; `evpn_instance` on an entry of `l2vpn.bridge_domains`;
`advertise_l2vpn_evpn` in a VRF's `bgp.af_options.ipv4` or `ipv6`. See
[evpn-mpls.md](evpn-mpls.md).

## WireGuard mesh

This carries VRFs between sites over the Internet in per-VRF WireGuard tunnels. The design
is [wg-mesh-design.md](wg-mesh-design.md).

Use `show wireguard mesh` to [check the local advertisement](operations.md#wireguard-mesh).
Use `show wireguard mesh paths` for live tunnel status and `show wireguard mesh sites` for every
known site (certificate serial and time left, stale or fresh, whether a direct neighbor exists). Follow the
[provisioning and deployment guide](wg-mesh.md) to issue certificates, configure
the anchor and run the three-site lab.

```
vrf definition RED
 rd 10.255.0.2:100                    ! one RD per site, type 1 (A.B.C.D:NN) or ASN:NN
 route-target both 65550:100
 wireguard-overlay
  listen-port 51901                   ! UDP port of wg-RED, unique on the router
  tunnel-address unnumbered Loopback0 ! or: tunnel-address 100.64.1.2/24
  mtu auto                            ! or 1280-9000
  tcp adjust-mss auto                 ! or 500-8960, or: no tcp adjust-mss
  keepalive 25                        ! default: the mesh keepalive
  no bfd                              ! BFD over the tunnel is on by default
!
wireguard mesh
 local-identity key MESH-B            ! names in the key store, never key material
 signing key SIGN-B
 shared-secret key SECRET             ! less secure: all sites share one secret and self-issue certificates;
                                     ! replaces trust root-key, signing key and both certificates
 certificate CERT-B
 site-id 10.255.0.2
 role spoke                           ! or anchor
 tunnel-type 65000                    ! 29-65535, default 65367 (0xFF57)
 container-subtlv 253                 ! 253 or 254
 listen-port 51820                    ! control tunnel wg-ctl
 qos pre-classify                     ! the uplink's QoS policy sees what is inside the tunnels
 enrollment port 51819                ! an anchor's UDP port for enrollment, default 51819
 enrollment maximum-sites 1000        ! sites an anchor accepts, default 1000
 automatic-sessions maximum-prefix 20000 ! routes accepted on each automatic session, default 20000
 discovery-only                       ! sessions with the anchors (or sites) carry sites, no VPN routes
 source-interface Dialer0
 endpoint advertise ipv4 dynamic      ! read from source-interface, re-advertised on change
 endpoint advertise ipv6 static [ADDRESS]
 endpoint advertise ipv4 nat          ! instead: no public address; this site calls, nobody can call it
 no nat-traversal                     ! two sites behind NAT: no relay and no hole punching (default: both)
 nat-traversal relay-only             ! or: use a relay, never punch
 issuer key ISSUER certificate ISSUER-CERT ! on an anchor: renew certificates, take join tokens; off without it
 relay                                ! on an anchor: connect sites that are both behind NAT; off without it
 relay rendezvous-only                ! with relay: only help them to punch holes
 relay port 52000 count 64            ! UDP ports, defaults
 relay rate-limit total 400000        ! kbit/s, defaults; also: site 200000, pair 100000
 relay maximum-pairs total 4096       ! defaults; also: site 256
 path-preference ipv6-direct ipv4-direct
 path probe-interval 60 max 3600      ! or: path probe-interval 60 fixed
 keepalive 25
 direct-peering                      ! automatic eBGP between sites that offer it; off without this line
 direct-peering max-sessions 8       ! default 8, at most 255
 direct-peering family ipv4-vpn ipv6-vpn
 direct-peering stale-sites drop-after 60    ! default: drop a stale site with no established direct session after this long; or: keep
 direct-peering capability-code 249  ! BGP OPEN capability marking a mesh session, 132-254
 metrics listen 127.0.0.1:9179       ! Prometheus /metrics, off by default; unauthenticated
 next-identity key MESH-B2            ! key rotation: announce this key, switch to it after the delay
 next-certificate CERT-B2
 rotation-delay 300                  ! seconds, default 300
 site-cache hold 24                  ! hours a site outlives its last anchor; or: site-cache disable
 anchor 203.0.113.115 port 51820 key BASE64-PUBLIC-KEY   ! and, if not 51819: enrollment-port N
 trust root-key BASE64-ED25519-KEY
 trust revoke serial 17
```

**Incomplete blocks are accepted.** A block missing what it needs to run is valid
configuration, because `configure terminal` applies every line as it is typed. It stays
idle, and its status says why:
- for the mesh: no local identity key, no site ID, a spoke with no anchor, or trust
  roots without this site's signing key and certificate;
- for a VRF: no `wireguard mesh`, no listen port, or no RD.

Preparing a signed advertisement also requires BGP, a trust root, matching local
keys and certificate, and at least one usable endpoint. Each advertised overlay
needs an export route target. Import-only targets are never advertised.

Every anchor needs a public address. A site can be behind NAT
([what works then](wg-mesh.md#a-site-behind-nat)). Two such sites need an anchor with `relay`
([two sites behind NAT](wg-mesh.md#two-sites-behind-nat)): that and hole punching are no `path-preference`,
they are used by themselves where no other path exists. `relay` on a router that is no anchor, or with a
port that something else uses, is accepted and has no effect; the log and `show wireguard mesh` say why.

`issuer` names an Ed25519 key and the certificate that the root gave it, both in the key store. With it the anchor
[renews the sites' certificates](wg-mesh.md#certificates-that-renew-themselves) and takes
[join tokens](wg-mesh.md#add-a-site-with-a-token). On a router that is no anchor, or with `shared-secret`, it is accepted and has no
effect, with a warning. Without valid files the anchor works as one without the line, and `show wireguard mesh` says why.

**JSON:** `wireguard_mesh` at the top level, and `wireguard_overlay` on a VRF.

### BGP sessions for the mesh

There is nothing to configure but `router bgp ASN`. An anchor makes a session with every site that
[enrolled](wg-mesh.md#configure-the-routers), and a site one with every anchor of an `anchor` line. Each runs
between the two site IDs inside `wg-ctl` and carries the sites and the VPN routes. With
`direct-peering` sites have sessions with each other, too. Such a session accepts only signed site
advertisements and VPN routes of verified sites, and at most `automatic-sessions maximum-prefix`
of them: beyond that it is closed for five minutes.

A `neighbor` at the site ID of an anchor or a site takes the place of the automatic session, and so
does a listen range over the site IDs on an anchor. It must then say everything itself:

```
router bgp 4200000002
 neighbor 10.255.0.1 remote-as external
 neighbor 10.255.0.1 route-server
 neighbor 10.255.0.1 transport overlay
 address-family ipv4 unicast
  neighbor 10.255.0.1 activate
  neighbor 10.255.0.1 tunnel-encapsulation wireguard send receive
 exit-address-family
 address-family vpnv4
  neighbor 10.255.0.1 activate
  neighbor 10.255.0.1 next-hop wireguard-overlay
 exit-address-family
 address-family vpnv6
  neighbor 10.255.0.1 activate
  neighbor 10.255.0.1 next-hop wireguard-overlay
 exit-address-family
```

| Command | JSON field | Meaning |
|---|---|---|
| `neighbor X transport overlay` | `transport_overlay` | The session runs inside `wg-ctl`, from this router's site ID. |
| `neighbor X tunnel-encapsulation wireguard send receive` | `wireguard_discovery` (`ipv4`, `ipv6`) | It carries the sites, in the unicast family of the site IDs. Needs `transport overlay`: without it **no session is made**, because discovery never leaves WireGuard. |
| `neighbor X next-hop wireguard-overlay` | `wireguard_next_hop` (`ipv4-vpn`, `ipv6-vpn`) | It carries the VPN routes of this family. |

Each works on a peer group as well. Mesh sessions are eBGP, and use sessions of their own: ordinary
routes, ADD-PATH, local-as, default origination and inbound soft reconfiguration belong on others.

Configurations written when discovery had a separate session outside of WireGuard still load.
`show wireguard mesh` and the log name each neighbor and listen range that is ignored, and what to
write instead ([upgrading](upgrades.md#wireguard-mesh-discovery-inside-the-tunnel)).

## PPPoE

Configure each client on its logical PPP interface. Choose an unused device
name such as `pppoe0` or `dial0`. Set `source interface` to the Ethernet or
VLAN port and `ppp chap hostname` to the username supplied by the ISP.
Both commands are required. The CLI waits for the pair before starting a
new client. When typing a new client line by line, enter the source first
and the username last so the VRF and DNS policy apply on the first dial. See [PPPoE setup](home-router.md#pppoe) for the CHAP file.

```text
interface pppoe0
 source interface eth0
 ppp chap hostname alice@example.net
 ppp ipv6
 ppp default-route
 ppp reject-dns
```

A session has an MTU and MRU of 1492, because PPPoE takes 8 bytes of a 1500-byte
frame. If the provider supports baby jumbo frames (RFC 4638), a full 1500-byte session
needs a larger port and an explicit MTU on the dialer:

```text
interface eth0
 mtu 1508
!
interface pppoe0
 mtu 1500
 source interface eth0
 ppp chap hostname alice@example.net
```

For a provider that uses a VLAN, set `mtu 1508` on both `eth0` and `eth0.35`. The
session stays at 1492 if the access concentrator does not accept the larger size; check
with `show interfaces pppoe0`. On the concentrator side, `mtu 1508` on the server's
interface lets subscribers negotiate up to 1500.

IPv4 negotiation is automatic. Each optional `ppp` switch is off by
default. `ppp default-route` offers the session's default routes to the routing table with
distance 19 ([details](home-router.md#pppoe)). Use `no ppp reject-dns` to accept DNS again or
`no interface pppoe0` to remove the entire client interface.

Each source port supports one role. The concentrator command stays global.

```text
pppoe server INTERFACE LOCAL_IPV4 FIRST_IPV4 SESSION_COUNT [ipv6 POOL_PREFIX [pd PD_POOL LENGTH]] [vrf NAME]
```

For example, dial an ISP on VLAN 7 and serve subscribers on a separate port.

```text
interface dial0
 source interface eth0.7
 ppp chap hostname alice@example.net
 ppp ipv6
 ppp default-route
!
pppoe server eth1 10.20.0.1 10.20.0.2 32 ipv6 2001:db8:42::/56
```

The equivalent JSON field is

```json
"pppoe": [
  {"role":"client","interface":"eth0.7","device":"dial0",
   "username":"alice@example.net","ipv6":true,"default_route":true},
  {"role":"server","interface":"eth1","local":"10.20.0.1",
   "first":"10.20.0.2","sessions":32,"ipv6_pool":"2001:db8:42::/56"}
]
```

Only one client per VRF may request a default route. The source port
and PPP session default independently to the global table. With both
VRFs defined, the following example carries PPPoE on `transit` and puts
the PPP session and subscriber interfaces in `blue`.

```text
interface eth0
 vrf forwarding transit
!
interface pppoe0
 source interface eth0
 vrf forwarding blue
 ppp ipv6
 ppp default-route
 ppp reject-dns
 ppp chap hostname alice
!
pppoe server eth1 10.20.0.1 10.20.0.2 32 vrf blue
```

Existing `pppoe client INTERFACE PPP_DEVICE USERNAME [ipv6] [default-route] [reject-dns] [vrf NAME]`
commands still load. Running configuration displays clients under their
interfaces. A client VRF supplied in JSON or the old command becomes
`vrf forwarding` on the dial interface. Conflicting VRFs are rejected.

Use `ppp reject-dns` (JSON `"reject_dns":true`, client only) to ignore provider
DNS. By default the router accepts DHCPv6-PD DNS and does not request IPCP
DNS. With rejection enabled it skips the DHCPv6 DNS request, ignores DNS
even on renewal and passes `noresolvconf` to pppd. Configured DNS remains
available.

The server allocates consecutive addresses starting at FIRST_IPV4, with one
address per session (1 to 4096). Keep pools and local addresses disjoint.

### PPPoE server: users, pools and limits

```text
username alice password 0 Replace-Me-1        ! PPP subscriber (CHAP and PAP), not a login
ip local pool SUBS 10.20.0.10 10.20.0.73      ! FIRST [LAST]; repeat the line for more ranges
ip local pool SUBS 10.20.1.10
pppoe server eth1 10.20.0.1 pool SUBS ipv6 2001:db8:42::/56   ! instead of FIRST COUNT
pppoe server eth1 ppp authentication chap pap ! chap (default), ms-chap-v2, pap, in the order you want
pppoe server eth1 ppp timeout idle 900         ! seconds without traffic
pppoe server eth1 ppp timeout absolute 1440    ! minutes per session
pppoe server eth1 sessions per-mac limit 2
pppoe server eth1 ac name BRAS-1               ! AC-Name tag (default: the host name)
pppoe server eth1 service name internet        ! Service-Name to offer (default: any)
!
interface pppoe0
 source interface eth0
 ppp chap hostname alice
 ppp chap password 0 Replace-Me-1              ! the client's own secret
```

- `username NAME password [0] SECRET` adds a PPP user. The router writes its users into a
  marked block of `/etc/ppp/chap-secrets` and `/etc/ppp/pap-secrets` (mode 0600; lines
  outside the block are the operator's and stay), and removes the block when the last
  user goes. A change applies to the next authentication, without dropping sessions.
  These users are not logins: the web UI and SSH use `username NAME secret`, and a name
  cannot be both (`username NAME aaa attribute list LIST` is for
  [VPN clients](#vpn-clients), and works without a password). The secret is 1-128 printable characters without blanks, quotes or
  backslashes; `show running-config` prints it as `********`.
- `ip local pool NAME FIRST [LAST]` (IOS) defines IPv4 addresses; several lines with
  the same name add ranges, up to 4096 addresses. `pppoe server IF LOCAL pool NAME`
  gives out these addresses, one per session; the session count is the pool size. The
  IPv6 /64 and the delegated prefix of a session follow its address's place in the pool.
- The option lines `pppoe server IF ...` change that concentrator only and restart it,
  which drops its sessions. They may come before or after the main line; an option line
  without a main line is refused. `ppp timeout absolute` is pppd's `maxconnect`,
  `ppp timeout idle` pppd's `idle`, `sessions per-mac limit` pppoe-server's `-x`.
- `ppp chap password [0] SECRET` on a dialer gives pppd the client's secret (CHAP and
  PAP) in its 0600 options file, so the client needs no `chap-secrets` line.
- JSON: `"ppp_users": [{"name","password"}]`, `"ip_local_pools": [{"name","ranges":
  [{"first","last"}]}]`, and in a `pppoe` server entry `"pool"`, `"authentication"`,
  `"idle_timeout"`, `"session_timeout_minutes"`, `"max_sessions_per_mac"`, `"ac_name"`,
  `"service_name"`; `"password"` in a client entry.

- `pppoe server IF vpdn-group NAME` instead of the main line forwards the port's sessions to
  an L2TP server ([below](#l2tp-version-2)).

Users can also come from RADIUS, with accounting and what each gets of his own
([aaa.md](aaa.md#ppp-users)):

```text
aaa authentication ppp default|LIST group radius|group G|local|none ...
aaa authorization network default|LIST group radius|group G|local|if-authenticated|none ...
aaa accounting network default|LIST start-stop|stop-only group radius
pppoe server eth1 ppp authentication chap ms-chap-v2 [default|LIST]
pppoe server eth1 ppp authorization default|LIST
pppoe server eth1 ppp accounting default|LIST
```

For example, RADIUS first and local users while it is down:

```text
aaa new-model
aaa authentication ppp default group radius local
aaa authorization network default group radius if-authenticated
aaa accounting network SUBS start-stop group radius
pppoe server eth1 ppp accounting SUBS
```

With a method list, `pppd` does not read its secrets files for this server, and the pool
does not limit the number of sessions (4096 at most), because a user can have an address of his own.
JSON: `"authentication_ppp"` and `"authorization_network"` in `"aaa"`, and
`"authentication_list"`, `"authorization_list"`, `"accounting_list"` in a `pppoe` server entry
or an interface's `"ppp"`.

Omit the IPv6 settings for IPv4-only service. On a dual-stack client,
`ppp default-route` requests both IPv4 and IPv6 default routes. The server's IPv6
pool must be a canonical unicast network with at least one /64 per session.
For example, a /56 can serve 256 simultaneous sessions. Route the pool to the
server upstream. Use a prefix assigned to your network in production.

### L2TP version 2

[l2tp.md](l2tp.md) explains it: a server for L2TP clients (LNS), and PPPoE sessions
forwarded to somebody's server (LAC). Off until `vpdn enable`.

```text
vpdn enable
vpdn-group NAME
 description TEXT
 accept-dialin                          ! this router is the LNS
  protocol l2tp
  virtual-template N                    ! 1-200: interface Virtual-TemplateN
 request-dialin                         ! or: this router is the LAC
  protocol l2tp
 initiate-to ip A.B.C.D                 ! LAC: the LNS; repeat for more, tried in turn
 terminate-from hostname NAME           ! LNS: only the client that calls itself so
 local name NAME                        ! our name; default: the host name
 source-ip A.B.C.D                      ! our address; default: any
 vpn vrf NAME                           ! the tunnel's own packets are in this VRF
 session-limit N                        ! 1-4096
 l2tp tunnel password [0] SECRET
 no l2tp tunnel authentication          ! do without a password
 l2tp tunnel hello SECONDS              ! 5-1000, default 60
 l2tp tunnel receive-window N           ! 1-1024, default 64
 l2tp hidden                            ! hide values in the messages with the password
 l2tp security crypto-profile NAME      ! a "crypto ipsec profile"; needs source-ip
!
interface Virtual-TemplateN             ! without "tunnel mode"
 ip unnumbered IF | ip address A.B.C.D MASK
 vrf forwarding NAME                    ! the users' VRF
 mtu N                                  ! default 1460, with IPsec 1380
 peer default ip address pool NAME      ! ip local pool
 peer default ipv6 pool NAME            ! ipv6 local pool that gives out /64
 ppp authentication ms-chap-v2 chap pap [default|LIST] ! one or more; default chap
 ppp authorization default|LIST         ! method lists: aaa.md
 ppp accounting default|LIST
 ppp timeout idle SECONDS
 ppp timeout absolute MINUTES
 ppp ipcp dns A.B.C.D [A.B.C.D]
!
pppoe server IF vpdn-group NAME         ! LAC: forward the PPPoE sessions of this port
```

Users are `username NAME password [0] SECRET`, as for the PPPoE server, or come from
[RADIUS](aaa.md#ppp-users). A group that lacks a
line is accepted and does not run; `show vpdn` says why. JSON: `"vpdn": {"enable", "groups":
[{"name", "description", "dialin": "accept"|"request", "protocol": "l2tp",
"virtual_template", "initiate_to", "terminate_from", "local_name", "source_ip", "vrf",
"session_limit", "password", "no_authentication", "hidden", "hello", "receive_window",
"crypto_profile"}]}`; in an interface `"ppp": {"pool", "ipv6_pool", "authentication",
"idle_timeout", "session_timeout_minutes", "dns"}`; in a `pppoe` server entry
`"vpdn_group"`.

### DHCPv6 prefix delegation over PPPoE

On the concentrator, give each subscriber a separate routed block for its
LANs. This example offers up to 32 sessions with a /64 on each PPP link and
a /56 delegated to each subscriber that requests one.

```text
ip routing
pppoe server eth1 10.20.0.1 10.20.0.2 32 ipv6 2001:db8:42::/56 pd 2001:db8:100::/48 56
```

In JSON, add `"pd_pool":"2001:db8:100::/48","pd_length":56` to the
IPv6 server entry. The delegation length is 32 through 64. The aggregate
must fit one block per session and must be disjoint from all PPPoE IPv6
pools. Route both aggregates to the concentrator upstream.

On a subscriber router, configure PD on the **dial device**. The existing
WAN commands select PPPoE automatically. Do not enable DHCPv4 on that device.
Give each LAN a different subnet ID. A /56 allows IDs 0 through 255.

```text
ip routing
interface dial0
 source interface eth0
 ppp chap hostname subscriber
 ppp ipv6
 ppp default-route
 ipv6 dhcp client pd hint ::/56
!
interface lan0
 ipv6 address dhcp-pd subnet-id 7
 ipv6 nd ra
```

The subscriber's JSON `wan` section uses the existing PD fields.

```json
"wan": {
  "mode": "pppoe", "interface": "dial0",
  "dhcpv6_pd": true, "pd_length": 56,
  "pd_lan": [{"interface":"lan0","subnet_id":7}]
},
"ra": {"interfaces":[{"name":"lan0"}]}
```

The hint is optional. The server chooses the length. For the first slot in
this example the subscriber gets `2001:db8:100::/56`, assigns
`2001:db8:100:7::1/64` to lan0 and advertises `2001:db8:100:7::/64`.
See [operation and checks](home-router.md#dhcpv6-pd-over-pppoe).

## PKI

Trustpoints hold the certificates of the web UI's HTTPS and of TLS syslog; their keys
stay in the key store, never in the configuration. [docs/pki.md](pki.md) is the full
guide: enrollment, import, expiry, keys and limits.

```text
crypto pki trustpoint ROOT
 enrollment selfsigned                 ! or: terminal (default, CSR + import), trustpoint ISSUER (local CA)
 subject-name CN=Example CA,O=Example
 validity 3650                         ! days, certificates the router signs (default 365)
 rsakeypair ROOT 3072                  ! or: eckeypair LABEL [256|384]; default RSA 2048, label = name
!
crypto pki trustpoint WEB
 enrollment trustpoint ROOT
 subject-alt-name gw.example.net       ! one line per DNS name or IP address
 subject-alt-name 192.0.2.1
!
crypto pki trustpoint CORP              ! CA of IPsec peers, imported with crypto pki import CORP ca
 revocation-check crl ocsp none         ! in this order; default: not checked
 crl query http://ca.example.com/ca.crl ! and "ocsp url URL": instead of the certificates' addresses
!
ip http secure-trustpoint WEB
logging host 198.51.100.2 transport tls trustpoint WEB
```

A certificate from Let's Encrypt or another ACME CA, renewed by the router
([docs/pki.md](pki.md#acme-lets-encrypt) has every line, `dns01` for routers without a public
port 80, and what happens on failures):

```text
crypto pki trustpoint PUB
 enrollment protocol acme url letsencrypt        ! or https://CA/directory
 enrollment protocol acme authentication http01  ! default; or dns01 DDNS-METHOD [delay SECONDS]
 enrollment protocol acme terms-of-service agreed
 enrollment protocol acme contact admin@example.com
 enrollment protocol acme eab KEY-ID KEY         ! only for CAs that hand one out
 enrollment protocol acme ca-trustpoint NAME     ! private CA: verifies the ACME server
 subject-alt-name gw.example.net
 auto-enroll                                     ! renew after 66 % of the lifetime; off without it
 vrf MGMT                                        ! default: the global table
 source interface lan0
```

Exec mode: `crypto pki enroll ROOT`, `crypto pki enroll WEB`, then `write memory`. The
certificates appear as `crypto pki certificate chain NAME` blocks (DER in hex, IOS
layout, each certificate ending in `quit`) and are written only by `crypto pki enroll`
and `crypto pki import`.

## DHCPv4 server

The full guide is [dhcp.md](dhcp.md). A pool is either named after a LAN interface (it
serves that interface's primary subnet) or has any name and a `network` statement (it
serves every interface with an address in that network, in the pool's VRF, and clients
behind relay agents whose `giaddr` is in it). Nothing is served until a pool exists.

```text
ip dhcp database /var/lib/bgprouter/leases.json      ! keep leases across restarts
ip dhcp excluded-address 192.168.1.1 192.168.1.9     ! never handed out dynamically
ip dhcp excluded-address vrf guest 10.20.0.1         ! the same for one VRF's pools
!
ip dhcp pool lan0                                    ! the interface's primary subnet
 address range 192.168.1.100 192.168.1.199           ! repeat for more ranges
 address range 192.168.1.220 192.168.1.239
 default-router 192.168.1.1                          ! up to 8; default: the router
 dns-server 192.168.1.1 9.9.9.9                      ! up to 8
 domain-name home.example
 domain-search home.example example.com              ! option 119
 lease 0 12 0                                        ! days hours minutes, or: lease infinite
 classless-static-route 10.0.0.0/8 192.168.1.254     ! option 121, repeatable
 next-server 192.168.1.5                             ! PXE: TFTP server (siaddr)
 bootfile pxelinux.0
 bootfile-arch 7 efi/grubx64.efi                     ! by client architecture (option 93)
 option 42 ip 192.168.1.1                            ! NTP servers
 option 66 ascii tftp.home.example                   ! any option: ip, hex or ascii
 option 43 hex 0104.c0a8.0105
 address 192.168.1.10 hardware-address 0011.2233.4455   ! reservation by MAC
 address 192.168.1.11 client-id 0100.1122.3344.66       ! reservation by client identifier
!
ip dhcp pool office                                  ! a named pool
 network 10.2.0.0 255.255.255.0                      ! or: network 10.2.0.0/24
 vrf red                                             ! VRF of its clients (default: global)
 default-router 10.2.0.1
```

- Without `address range` a pool hands out its whole subnet. The router's own addresses,
  the pool's default routers, and excluded addresses are never handed out.
- Several pools may serve one interface: an interface pool for its primary subnet and
  network pools for secondary subnets. A new client gets an address from the first pool
  (in configuration order) that has one free.
- `option N` (1-254) sends any option; `ip` takes up to many addresses, `hex` bytes (dots
  and colons are ignored), `ascii` text. It replaces a built-in option with the same
  number. Options the server manages (1, 50-59, 61, 82) are refused.
- `lease` defaults to one hour; `lease infinite` never expires.
- JSON: `dhcp.interfaces[]` with `name`, `network`, `vrf`, `range_start`/`range_end`,
  `ranges`, `router`, `routers`, `dns`, `domain`, `domain_search`, `lease_time` (-1:
  infinite), `routes` (`prefix`, `gateway`), `next_server`, `bootfile`,
  `arch_bootfiles` (`arch`, `bootfile`), `options` (`code` with `ip`, `hex` or `ascii`),
  `static` (`ip` with `mac` or `client_id`); `dhcp.excluded[]` (`start`, `end`, `vrf`).

### DHCP relay

```text
ip dhcp relay information option                 ! insert option 82 (circuit ID, remote ID)
ip dhcp relay information policy replace         ! or keep, drop: requests that carry one
no ip dhcp relay information check               ! accept replies without our option
!
interface lan5
 ip address 10.5.0.1 255.255.255.0
 ip helper-address 10.0.0.53                     ! server in the interface's VRF
 ip helper-address vrf red 172.16.0.53           ! in a VRF
 ip helper-address global 192.0.2.53             ! in the default VRF
 ipv6 dhcp relay destination 2001:db8::547       ! DHCPv6 relay
 ipv6 dhcp relay destination ff02::1:2 eth1      ! link-local or multicast: name the interface
 ipv6 dhcp relay destination vrf red 2001:db8:1::547
!
ip forward-protocol udp 9                        ! also forward UDP broadcasts to port 9 to the helpers
```

`ip forward-protocol udp PORT|NAME` (JSON `ip_forward_protocol_udp`, a list of ports)
forwards other UDP broadcasts to the same helper addresses, keeping the client's source
address ([dhcp.md](dhcp.md#udp-broadcast-forwarding)). Nothing but DHCP is forwarded
without it.

An interface relays or serves, not both. The relay agent uses the interface's primary
IPv4 address as `giaddr`, and its first global IPv6 address as link address. The circuit
ID is the interface name, the remote ID the host name (or the router ID). JSON:
`dhcp_relay` with `interfaces[]` (`name`, `servers[]`: `address`, `vrf`, `global`),
`interfaces6[]` (the same, plus `interface`), `information`, `information_policy`,
`no_check`.

The DHCPv6 relay agent always inserts the Interface-Id option (the interface name) and
drops a Relay-forward whose hop count has reached 8. `ipv6 dhcp-relay option remote-id`
(a command of our own in the IOS style; JSON `remote_id6`) also inserts the Remote-Id
option (RFC 4649): enterprise number 0 and the host name (or the router ID). When a
server's Reply delegates a prefix to a router behind the agent, the agent routes that
prefix through the requesting router, as IOS does ([dhcp.md](dhcp.md#dhcpv6-relay-agent)).

### WAN DHCP client options

```text
interface eth0
 ip address dhcp hostname gw
 ip dhcp client client-id ascii gw-wan           ! or: hex 0102.0304.0506.07, or an interface name
 ip dhcp client vendor-class ascii bgprouter     ! option 60
 ip dhcp client default-router distance 10       ! default 254
 ip dhcp client classless-static-route           ! request and install option 121 routes
```

With `classless-static-route`, routes the server sends in option 121 are installed with
the client's distance and replace the default route from option 3 (RFC 3442). JSON (in
`wan`): `client_id` (`hex`, `ascii` or `interface`), `vendor_class`, `dhcp_distance`,
`classless_routes`.

## DHCPv6 LAN server

This standalone example serves directly attached clients on an Ethernet LAN.
It works equally on a VLAN interface. No WAN, PPPoE, DHCPv4 or prefix
delegation configuration is required. Bring the interface up first.

```text
router-id 192.0.2.1
interface lan0
 ipv6 address 2001:db8:1::1/64
 ipv6 nd ra
!
ipv6 dhcp pool lan0
 address range 2001:db8:1::100 2001:db8:1::1ff
 dns-server 2001:db8:1::53
 domain-name home.example
 lease 3600
 address 2001:db8:1::50 client-id 0003.0001.0211.2233.4455   ! reservation by DUID
!
ipv6 dhcp database /var/lib/bgprouter/dhcp6.json
```

A reservation gives the client with that DUID (as `show ipv6 dhcp binding` prints it)
its address, inside or outside the range but in the pool's /64; no other client gets
it. In a delegated pool the address is a host ID (`address ::50 client-id ...`) placed
in the LAN's current /64. JSON: `static` (`address`, `duid`). `clear ipv6 dhcp binding
*|X:X::X` forgets leases.

Use one pool per LAN. Both endpoints are inclusive and must be in the same
on-link /64. Use your own IPv6 prefix and DNS server. The DNS list (up to
eight addresses), search domain and database are optional. The lease is the
valid lifetime in seconds, from 60 to 31536000, default 3600. The preferred
lifetime is half that. Use separate files for IPv4 and IPv6 leases.

The JSON equivalent of the example's DHCPv6 section is

```json
"dhcp6": {
  "leases_file": "/var/lib/bgprouter/dhcp6.json",
  "interfaces": [{
    "name": "lan0",
    "range_start": "2001:db8:1::100",
    "range_end": "2001:db8:1::1ff",
    "dns": ["2001:db8:1::53"],
    "domain": "home.example",
    "lease_time": 3600
  }]
}
```

For a LAN numbered by the [WAN PD client](home-router.md#wan-uplink-wango),
use host IDs in place of full addresses. This works with either an Ethernet
or a PPPoE uplink. Configure `ipv6 dhcp client pd` on the WAN first. The WAN does not
need IPv4: without `ip address dhcp` only the prefix is requested.

```text
interface eth0
 ipv6 address autoconfig
 ipv6 dhcp client pd                  ! or: ipv6 dhcp client pd hint ::/56
```

```text
interface lan0
 ipv6 address dhcp-pd subnet-id 7
 ipv6 nd ra
!
ipv6 dhcp pool lan0
 address delegated ::100 ::1ff
```

In JSON set `"delegated": true`, `"range_start": "::100"` and
`"range_end": "::1ff"`. Host IDs must be above ::1, which the router uses.
The pool waits for a delegated /64 and caps leases at the upstream lifetimes.
Use `show ipv6 dhcp binding` to check assignments.

## DHCPv6 prefix delegation server

Delegates prefixes to downstream routers (RFC 8415 IA_PD), as `ipv6 dhcp pool` with
`prefix-delegation` does on IOS. Nothing is delegated until a pool says so.

```text
ipv6 local pool CUSTOMERS 2001:db8:100::/40 56   ! NAME PREFIX/LEN ASSIGNED-LENGTH
!
ipv6 dhcp pool eth2                              ! routers on eth2
 prefix-delegation pool CUSTOMERS lifetime 86400 43200   ! valid, preferred (default 30 days, 7 days)
 prefix-delegation 2001:db8:200::/48 0003.0001.0211.2233.4455   ! reserved for one DUID
!
ipv6 dhcp pool far                               ! requests relayed from another link
 link-address 2001:db8:5::/64                    ! the relay agent's link address is in it
 vrf red                                         ! they arrive in VRF red (default: global)
 address range 2001:db8:5::100 2001:db8:5::1ff   ! optional: IA_NA for relayed hosts
 prefix-delegation pool CUSTOMERS
!
ipv6 dhcp database /var/lib/bgprouter/dhcp6.json ! keeps delegations across restarts
```

- With assigned length 128 (`ipv6 local pool NAME 2001:db8:9::/112 128`, /64 to /120) a pool is
  for [VPN clients](#vpn-clients), not for prefix delegation.
- `ipv6 local pool` hands out prefixes of the assigned length (up to /64) from the pool's
  prefix (/8 to /64). Pools must not overlap; several DHCPv6 pools can share one.
- A pool named after an interface serves the routers on that link (an address range is
  then optional). A pool with `link-address` serves only relayed requests whose relay
  agent nearest the client has a link address in that prefix; its name is free, and
  `vrf` names the VRF its requests arrive in. An interface pool uses its interface's VRF.
- `prefix-delegation PREFIX DUID` reserves a prefix (any length /8 to /64, inside a local
  pool or not) for the client with that DUID, as `show ipv6 dhcp binding` prints it.
- Each bound prefix is routed (protocol `dhcp6-pd`, distance 1) through the requesting
  router's link-local address, or, for a relayed request, through the relay agent when it
  is on a connected network, in the pool's VRF. The route goes on Release, Decline,
  expiry, `clear ipv6 dhcp binding`, and when a configuration change takes the prefix out
  of the pool; changing lifetimes keeps bindings and routes.

JSON: `dhcp6.local_pools[]` (`name`, `prefix`, `assigned_length`), and per pool `pd_pool`,
`pd_valid_lifetime`, `pd_preferred_lifetime`, `pd_static[]` (`prefix`, `duid`),
`link_address`, `vrf`. See [dhcp.md](dhcp.md#dhcpv6-prefix-delegation-server).

## Home-router services

These cover DHCP, DNS, WAN, router advertisements, NAT and the firewall. Example:

```
ip dns server
ip domain name home
ip name-server 1.1.1.1
ip host nas 192.168.1.5
!
ip dhcp database /var/lib/bgprouter/leases.json
ip dhcp pool lan0
 address range 192.168.1.100 192.168.1.199
 default-router 192.168.1.1
 dns-server 192.168.1.1 9.9.9.9
 domain-name home
 lease 1 2 3                          ! days hours minutes
 address 192.168.1.5 hardware-address 00:11:22:33:44:55
!
interface eth0
 ip address dhcp [hostname NAME]      ! WAN: DHCPv4 client
 ipv6 address autoconfig              ! learn the IPv6 default route from RAs
 ipv6 dhcp client pd [hint ::/56]     ! DHCPv6 prefix delegation (on each multi-WAN DHCP uplink, see multi-wan.md)
 ip nat outside
!
interface lan0
 ip address 192.168.1.1 255.255.255.0
 ipv6 address dhcp-pd subnet-id 1     ! number this LAN from the delegated prefix
 ip nat inside
 ip nat port-mapping                  ! hosts here may open ports with UPnP, NAT-PMP or PCP (off by default)
 ipv6 nd ra                           ! send router advertisements, plus optional lines:
 ipv6 nd ra interval S | ipv6 nd ra lifetime S | ipv6 nd ra mtu N
 ipv6 nd ra dns server X:X::X | ipv6 nd ra no-default-route
 ipv6 nd ra nat64-prefix 64:ff9b::/96 ! PREF64 option (RFC 8781)
 ipv6 nd prefix 2001:db8:1::/64
 ipv6 nd managed-config-flag | ipv6 nd other-config-flag
 ! more RA options, see dhcp.md#router-advertisements
 ipv6 nd ra interval 60 20            ! maximum and minimum seconds between RAs
 ipv6 nd prefix 2001:db8:1::/64 3600 1800 [off-link] [no-autoconfig]   ! lifetimes (or infinite) and flags
 ipv6 nd router-preference high|medium|low
 ipv6 nd ra dns search-list home.example
 ipv6 nd ra route 2001:db8:100::/48 [preference high|medium|low] [lifetime S|infinite]
 ipv6 nd ra suppress [all]            ! no periodic RAs (answer solicitations), or none at all
!
access-list 1 permit 192.168.1.0 0.0.0.255   ! or: ip access-list standard NAME
ip nat inside source list 1 interface eth0 overload
ip nat pool PUBLIC 203.0.113.10 203.0.113.12 netmask 255.255.255.0   ! or prefix-length 24
ip nat pool STICKY 203.0.113.30 203.0.113.39 prefix-length 24 persistent fully-random ! extension: allocation options (nat.md)
ip nat inside source list 2 pool PUBLIC overload
ip nat pool ONE 203.0.113.40 203.0.113.43 prefix-length 24
ip nat inside source list 3 pool ONE                                 ! no overload: one pool address per inside host (nat.md)
ip nat inside source static 192.168.1.20 203.0.113.20                ! one-to-one
ip nat inside source static tcp 192.168.1.5 443 interface eth0 8443  ! port forward
ip nat inside source static tcp 192.168.1.6 80 203.0.113.21 80 extendable
ip nat inside source static udp 192.168.1.7 27015 interface eth0 27015 range 27030 ! a port range, same ports inside
ip access-list extended NAT-OUT                                      ! extended lists and object groups work too
 deny   ip any 10.20.0.0 0.0.255.255                                 ! exemption: to the VPN untranslated
 permit ip 192.168.1.0 0.0.0.255 any
ip nat inside source list NAT-OUT interface eth1 overload            ! a second uplink: one statement per list
route-map NAT permit 10                                              ! policy NAT: the first matching entry decides,
 match ip address NAT-OUT                                            !  permit translates, deny exempts; only match ip address
 match interface eth1                                                !  and match interface are allowed (nat.md)
ip nat inside source route-map NAT interface eth1 overload
ip nat outside source static 10.0.0.5 172.16.0.5 add-route           ! outside host 10.0.0.5 is 172.16.0.5 for the inside (nat.md)
ip nat outside source static tcp 10.0.0.6 8080 172.16.0.6 80         ! one service; then "network GLOBAL LOCAL /24" for a whole network
ip nat outside source list 7 pool PARTNER                            ! an address of the pool per outside host the list permits
ip nat outside source static 10.0.0.5 172.16.0.5 vrf red match-in-vrf ! options: vrf NAME, match-in-vrf, add-route; extendable, no-alias ignored
ip nat hairpin                                                       ! inside hosts reach forwards by the public address
ip nat port-mapping access-list CONSOLES                             ! hosts open ports themselves (UPnP, NAT-PMP, PCP): port-mapping.md
ip nat port-mapping ports 1024 65535                                 !  "ip nat port-mapping" on an inside interface turns it on;
ip nat port-mapping lease 86400                                      !  every global line is optional, these are the defaults
ip nat port-mapping limit host 32
ip nat port-mapping limit total 512
ip nat port-mapping outside eth0                                     !  default: every outside interface of the same table
ip nat port-mapping protocol pcp                                     !  upnp, nat-pmp, pcp; default: all three
ip nat port-mapping ipv6-pinhole                                     !  IPv6 hosts open ports of their own address; default: off
ip nat port-mapping upnp version 2
ip nat port-mapping upnp port 2869
nat source rule 10                                                   ! extension, VyOS-style source rule: no inside/outside needed
 outbound-interface pppoe0                                           !  (or "outbound-interface name pppoe0")
 source address 10.100.0.0/16                                        !  also destination address, !PREFIX, source|destination port
 protocol tcp_udp                                                    !  all (default), tcp, udp, tcp_udp, icmp or 0-255
 translation address masquerade                                      !  or A.B.C.D, A.B.C.D-A.B.C.D; or "exclude"; "disable" (nat.md)
ip nat service ftp                                                   ! conntrack helper (ALG), off by default; also tftp sip h323 pptp irc
ip nat service ftp tcp port 2121                                     ! a helper on another port
ip nat inside source list 1 interface eth0 vrf red overload          ! hosts of VRF red; VRFs may overlap (nat.md)
ip nat inside source static tcp 192.168.1.5 443 interface eth0 9443 vrf red ! also on one-to-one and global-address forms
ip nat translation tcp-timeout 86400                                 ! conntrack timeouts in seconds, for all connections:
ip nat translation udp-timeout 300                                   !  also icmp-timeout, finrst-timeout, syn-timeout,
ip nat translation max-entries 262144                                !  timeout (other protocols); max-entries: table size
ip nat translation max-entries all-host 1000                         !  translations of each inside host (carrier-grade NAT, cgnat.md);
ip nat translation max-entries host 10.0.0.9 5000                    !  also "all-vrf N" and "vrf NAME N"
ip nat settings mode cgn                                             ! carrier-grade NAT (cgnat.md): "pool ... overload" statements
ip nat settings pap limit 120 bpa set-size 512 max-sets 4            !  pair each host with an address and give it port blocks;
                                                                     !  limit 30|60|120|250|500|1000, set-size 64 to 2048, step-size 1, single-set
no ip nat settings support mapping outside                           ! endpoint-independent mapping and filtering
ip nat inside source deterministic 100.64.0.0/20 pool DET            ! address and ports computed (RFC 7422); [vrf NAME] [set-size N]
ip nat log translations syslog                                       ! port blocks and other translations in the log
ip nat log translations flow-export ipfix udp destination 192.0.2.50 4739 vrf MGMT source eth3 ! or v9
ip conntrack exclude access-list NOTRACK                             ! extension: what the list permits is not tracked (notrack)
ipv6 conntrack exclude access-list NOTRACK6                          !  no NAT and no state for it (nat.md)
nat66 prefix inside fd00:10::/64 outside 2001:db8:66::/64            ! with nat66 inside|outside on interfaces
nat66 prefix inside fd00:20::/48 outside 2001:db8:77::/48 checksum-neutral ! stateless RFC 6296 NPTv6 (nat.md)
! the NAT guide, with what each statement does and how to watch it: nat.md
! stateful NAT64, see nat64.md; "nat64 enable" on the IPv6 and IPv4 interfaces
ipv6 access-list LAN6
 permit ipv6 2001:db8:1::/64 any
nat64 prefix stateful 64:ff9b::/96 [vrf NAME]
nat64 v4 pool P64 203.0.113.50 203.0.113.53
nat64 v6v4 list LAN6 interface eth0 [vrf NAME] overload             ! or: pool P64
nat64 v6v4 static 2001:db8:1::80 203.0.113.80 [vrf NAME]

firewall
 input-policy accept|drop
 forward-policy accept|drop
 mss-clamp
 rule input|forward|output accept|drop|reject [in IF] [out IF] [src P] [dst P] [proto tcp|udp|icmp|icmpv6|gre] [dport N[-M]] [log] [comment TEXT]
 rule input drop src 198.51.100.0/24 log comment blocked
 acceleration flowtable [hardware-offload]   ! see firewall-acceleration.md
 acceleration xdp
!
ip access-list extended WAN-IN                 ! or: access-list 100-199|2000-2699 ...
 permit tcp any host 192.168.1.5 eq 443
 permit tcp any any established
 permit udp any eq 53 any
 permit udp any any range 33434 33534
 deny   tcp any any neq 22 log                 ! also: lt N, gt N
 permit icmp any any echo-reply                ! echo, unreachable, time-exceeded, ...
 permit esp any any                            ! gre, esp, ahp, ospf, eigrp, pim, igmp or <0-255>
ipv6 access-list WAN6-IN
 permit icmp any any packet-too-big            ! nd-ns, nd-na, router-advertisement, ...
 permit tcp any 2001:db8:1::/64 eq 443
interface eth0
 ip access-group WAN-IN in                     ! or out
 ipv6 traffic-filter WAN6-IN in
 firewall acceleration flowtable
 firewall acceleration xdp [native|generic]
```

ICMP type names in IPv4 lists: `echo-reply`, `unreachable`, `source-quench`, `redirect`,
`echo`, `router-advertisement`, `router-solicitation`, `time-exceeded`, `parameter-problem`, `timestamp-request`,
`timestamp-reply`. In IPv6 lists: `unreachable`, `packet-too-big`, `time-exceeded`,
`parameter-problem`, `echo-request`, `echo-reply`, `router-solicitation`,
`router-advertisement`, `nd-ns`, `nd-na`. Ports compare with `eq`, `neq`, `lt`, `gt` or
`range`. [firewall-acceleration.md](firewall-acceleration.md) describes the lists and both
acceleration backends.

[home-router.md](home-router.md) explains what each service does.

### Access list sequence numbers, remarks and further matches

```
time-range WORK
 periodic weekdays 08:00 to 18:00
 absolute start 08:00 01 january 2027 end 18:00 31 december 2027
ip access-list extended EDGE
 5 remark ssh from the office
 10 permit tcp 192.0.2.0 0.0.0.255 any eq 22 time-range WORK
 20 permit tcp any any match-all +syn -ack log NEWCONN
 30 deny tcp any any syn fin                     ! also ack psh rst urg, match-any +rst +fin
 40 permit udp any any dscp ef ttl lt 5          ! dscp 0-63 or a name, ttl eq|neq|lt|gt|range
 50 permit ip any any packet-length range 64 1500 log-input
 60 deny ip any any mac-source 0011.2233.4455 inactive
ipv6 access-list EDGE6
 remark web
 sequence 15 permit tcp any any eq 443
firewall
 log-level info                                  ! syslog level of firewall log lines
ip access-list logging interval 500              ! at most one log line per entry per 500 ms
ip access-list extended FROM-WAN
 10 permit tcp any host 192.0.2.10 eq 22 connection-limit 3 per-source
 20 permit tcp any any eq 443 rate-limit 50 second burst 100 per-source
 30 permit tcp any host 192.0.2.11 eq 80 synproxy mss 1460 wscale 7   ! the router answers SYNs (inbound groups only)
mac access-list extended GUEST-L2               ! non-IP frames on layer 2 ports (firewall.md#port-access-lists-bridge-firewall)
 10 deny any host 0180.c200.000e 0x88cc 0x0      ! SRC DST [ETHERTYPE WILDCARD]
 20 permit any any 0x806 0x0
interface eth3
 switchport mode access
 ip access-group GUEST-IN in                     ! on a layer 2 port: a port ACL (bridged IPv4 frames)
 mac access-group GUEST-L2 in
ipv6 access-list EDGE6-HDRS
 deny ipv6 any any routing-type 0                ! also hbh, routing, dest-option
 permit ipv6 any any
```

`ip access-list resequence FROM-WAN 100 10` (or `ipv6 access-list resequence NAME START
STEP`) renumbers a list's entries in their current order; it is an action and is not kept
in the configuration.

[firewall.md](firewall.md#access-lists) explains each option, `remark`, `inactive`,
`resequence` and `time-range`. JSON: entries take `sequence`, `remark` (with action `remark`), `inactive`,
`dscp`, `ttl`, `packet_length`, `tcp_flags`, `time_range`, `log_cookie`, `mac_source`,
`hop_by_hop`, `routing`, `routing_type`, `dest_option`, `rate_limit` (`rate`, `unit`,
`burst`, `per_source`), `connection_limit` (`max`, `per_source`), `synproxy` (`mss`, `wscale`,
[firewall.md](firewall.md#syn-proxy)); `mac_access_lists` (`name`, `entries` of `sequence`,
`action`, `source`, `destination`, `ethertype`, `ethertype_mask`) and `mac_access_groups`
(`interface`, `list`);
`firewall.time_ranges`, `firewall.log_level` and `firewall.acl_log_interval_ms`. Limits
and extension headers are described in [firewall.md](firewall.md#limits-on-entries).

### Object groups

Named groups of addresses, services, MAC addresses or interfaces, used by access lists
(`permit object-group SVC object-group SRC object-group DST`) and by NAT and policy
routing. [firewall.md](firewall.md#object-groups) describes them.

```
object-group network SERVERS          ! IOS XE; IPv6 members allowed
 description web servers
 host 192.0.2.10
 192.0.2.64 255.255.255.192           ! or 192.0.2.64/26
 range 192.0.2.200 192.0.2.203
 2001:db8:1::/64
 group-object MORE-SERVERS            ! nest a group of the same type
object-group service WEB
 tcp eq 443
 tcp-udp range 8000 8010
 udp source range 1000 2000 eq 53
 icmp echo
 icmpv6 echo-request
 esp
object-group network PARTNERS         ! extension (ASA): DNS names, resolved by the router
 fqdn api.partner.example
 fqdn v4 vpn.partner.example          ! v4 or v6: one family only
object-group network BLOCKED          ! extension: a list fetched from a URL, see below
 address-list DROP
object-group mac PRINTERS             ! extension
 0011.2233.4455
object-group interface INSIDE         ! extension
 interface eth1
object-group dynamic SCANNERS         ! extension: filled by add-to-group entries
 description probed telnet
ip access-list extended WAN-IN
 deny ip object-group SCANNERS any
 deny tcp any any eq 23 add-to-group SCANNERS timeout 86400   ! source joins the group; no timeout: until cleared
 permit object-group WEB any object-group SERVERS
```

JSON: a top-level `object_groups` list of `{"name", "type", "description", "entries"}`, each
entry one of `{"address"}`, `{"range": "A-B"}`, `{"group"}`,
`{"protocol", "source_port", "port", "icmp_type"}`, `{"mac"}`, `{"interface"}` or
`{"fqdn", "fqdn_family"}` ([firewall.md](firewall.md#dns-names-in-network-groups)). A
`dynamic` group has no entries; an access-list entry fills it with `add_to_group` and
`add_to_group_timeout` ([firewall.md](firewall.md#dynamic-groups-filled-by-rules)).

#### Address lists

`address-list NAME` fetches addresses from a URL for `address-list NAME` members of network
groups. [firewall.md](firewall.md#address-lists-from-urls) describes the formats, the safety
rules, what an empty list means and how to block countries.

```
address-list DROP
 description known bad networks
 url https://lists.example.com/drop.txt
 format text                          ! default: one address, prefix or range per line
 refresh 3600                         ! seconds, 300-2592000, default 21600
 max-size 64                          ! megabytes, 1-256, default 32
 max-entries 1000000                  ! 1-2000000, default 500000
 shrink-limit 50                      ! percent of the entries in use a new list must have; 0: any
 exclude private                      ! private, loopback, multicast and other special addresses
 exclude connected                    ! the networks on the router's interfaces
 exclude 198.51.100.0/24
 authentication bearer TOKEN          ! or: basic USER PASSWORD | header NAME VALUE | query NAME VALUE
 trustpoint FEEDS                     ! CA certificates that verify the server; default: the system's
 vrf mgmt
 source-interface Loopback0
address-list COUNTRY-BB
 url https://geo.example.com/countries.csv
 format csv column 1 to 2 where 3 BB delimiter semicolon   ! comma (default), semicolon, tab, pipe
address-list CLOUD
 url https://cloud.example.com/ranges.json
 format json prefixes.ipv4Prefix prefixes.ipv6Prefix
```

JSON: a top-level `address_lists` list of `{"name", "description", "url", "refresh",
"max_size", "max_entries", "shrink_limit", "exclude", "trustpoint", "vrf",
"source_interface"}`, with `"auth": {"type", "name", "secret"}` and `"format": {"type",
"column", "end_column", "where_column", "where_value", "delimiter", "paths"}`; an object
group entry `{"address_list": "DROP"}`.

### Zone-based firewall

IOS zone-based policy firewall: zones, zone members, inspect class and policy maps, and
zone-pairs (including `self`, the router). [firewall.md](firewall.md#zone-based-firewall)
describes the rules and the actions.

```
zone security INSIDE
zone security OUTSIDE
interface eth1
 zone-member security INSIDE
interface eth0
 zone-member security OUTSIDE
class-map type inspect match-any WEB      ! match-all is the default
 match protocol https
 match access-group name WEB-SERVERS
parameter-map type inspect LIMITS
 sessions maximum 1000
policy-map type inspect IN-OUT
 class type inspect WEB
  inspect LIMITS                          ! or pass, drop [log], reject [tcp-reset|...]
  police rate 8000000 burst 100000        ! or police rate 100 pps burst 10
 class class-default
  drop log
zone-pair security IN-OUT source INSIDE destination OUTSIDE
 service-policy type inspect IN-OUT
```

JSON: `firewall.zone_firewall` with `zones` (`name`, `description`, `members`),
`class_maps`, `policy_maps`, `parameter_maps` and `zone_pairs`. An interface in a zone is
no longer trusted by `ip nat inside` ([firewall.md](firewall.md#nat-inside-trust-and-zones)).

### Reverse-path and bogon filtering

```
interface eth0
 ip verify unicast source reachable-via rx allow-default    ! strict; any = loose
 ipv6 verify unicast source reachable-via any allow-default
 firewall drop-bogons                                        ! extension
```

`allow-default` is required (the kernel always considers the default route). JSON:
`firewall.verify_unicast` (`interface`, `ipv6`, `mode`, `allow_default`) and
`firewall.drop_bogons` (interface names). Off by default; see
[firewall.md](firewall.md#reverse-path-and-bogon-filtering).

### Firewall logging and counters

`log-level LEVEL` under `firewall` sets the syslog level of the firewall's log lines
(default `warn`). Every rule counts; `show access-lists` and `show policy-map type inspect
zone-pair` print the counts, `clear access-list counters` and `clear zone-pair counter`
reset them ([firewall.md](firewall.md#counters-and-show-commands)).

### TFTP server

`tftp-server PATH [alias NAME] [ACCESS-LIST]` publishes one file, read-only, on UDP port
69 ([home-router.md](home-router.md#tftp-server-tftpgo)). `no tftp-server PATH` withdraws
it. Example:

```
access-list 20 permit 192.168.1.0 0.0.0.255
tftp-server /var/lib/bgprouter/tftp/pxelinux.0
tftp-server /var/lib/bgprouter/tftp/spa525.cfg alias spa525g2.cfg 20
tftp-server vrf voice
```

`tftp-server vrf NAME|default` (repeatable) limits the server to the VRFs named.

### Kernel parameters

`sysctl NAME VALUE` sets a kernel parameter; removing it restores the value it replaced
([system.md](system.md#kernel-parameters-sysctl)). Parameters the router manages
itself are refused. JSON: `sysctls`, a list of `{"name", "value"}`.

```
sysctl net.ipv4.tcp_syncookies 1
sysctl net.ipv4.ip_local_port_range 32768 60999
```

## DNS forwarder and dynamic DNS

[dns.md](dns.md) explains each setting. Every line needs `ip dns server`; all have a
`no` form. Defaults are shown in comments.

```
ip dns server
ip dns server access-group NAME            ! clients allowed (standard ACL / IPv6 ACL); default: LAN subnets
ip dns server view-group LIST              ! split DNS for all clients
ip dns server vrf NAME                     ! answer only in this VRF; repeatable, "default" is the global table
ip dns listen 192.168.1.1 [port 53]        ! replaces the default listeners
ip dns listen interface eth2               ! all addresses of an interface, in its VRF
ip dns cache-size 2000
ip dns cache min-ttl 0                     ! max-ttl 86400, negative-ttl 3600
ip dns cache serve-stale                   ! RFC 8767, off by default
ip dns logging                             ! log every query
ip dns rate-limit 100                      ! queries per second per client (IPv6: per /64)
ip dns rebinding-protection
ip dns rebinding-protection allow corp.example
ip dns dns64 [vrf NAME] [prefix 64:ff9b::/96]   ! default: the VRF's NAT64 prefix
ip dns private-reverse-zones               ! RFC 6303 reverse zones answered locally
ip dns hosts-file /etc/hosts.lan
ip dns dnssec validate                     ! DNSSEC validation, off by default (dns.md#dnssec)
ip dns dnssec trust-anchor corp.example ds 12345 13 2 9A3F...   ! or: dnskey 257 3 13 BASE64KEY
ip dns dnssec negative-trust-anchor broken.example   ! not validated (RFC 7646)
ip dns blocklist ADS                       ! names to block or allow (dns.md#blocklists)
 url https://lists.example.com/ads.txt     ! and the other fetch settings of address-list
 format hosts                              ! domains, hosts, adblock; default: found out
 match subdomains                          ! or exact; default: what the format says
 max-entries 3000000                       ! default 2000000
ip dns blocklist GOOD
 domain shop.example.com                   ! the name and everything below it
 host www.example.net                      ! the name alone
ip dns filter HOME                         ! who is filtered, and how
 order 10                                  ! default 100, lowest first
 restrict source access-group staff        ! default: every client
 restrict source vrf red
 restrict view corp
 block ADS
 allow GOOD                                ! wins over every block line
 answer address 192.168.1.1 fd00::1        ! or null, or nxdomain (default)
 ttl 300                                   ! default 60
 router-lookups                            ! the router's own lookups too
 logging
ip domain name home                        ! local domain, default lan
ip domain list corp.example                ! search list for single-label names
ip domain timeout 2                        ! seconds per attempt
ip domain retry 0
ip domain lookup source-interface eth0
ip name-server 9.9.9.9 2620:fe::fe
ip name-server vrf red 10.9.0.53
ip host nas 192.168.1.5 fd00::5
ip host home. mx 10 mail.home              ! trailing dot: fully qualified (domain apex)
ip host _sip._udp.home srv 10 60 5060 pbx
ip host www cname nas
ip host home. txt v=spf1 mx -all
ip host home. ns ns1.home
ip host 9.1.168.192.in-addr.arpa ptr printer.home
ip host *.dev 192.168.1.50
ip host vrf red files 10.9.0.7
ip host view corp intranet 10.1.1.1
ip dns name-list 1 permit \.corp\.example$
!
ip dns view corp                           ! or: ip dns view vrf NAME VIEW
 dns forwarder 10.1.1.53
 dns forwarder 1.1.1.1 tls one.one.one.one
 dns forwarder 9.9.9.9 port 443 https https://dns.quad9.net/dns-query
 dns forwarder vrf red 10.9.0.53 port 5353
 dns forwarding source-interface eth0
 dns dnssec insecure                       ! this view's answers are not validated
!
ip dns view-list split
 view corp 10
  restrict name-group 1
  restrict source access-group staff
  restrict source vrf red                  ! clients of this VRF, "default" or "any"; repeatable. Default: the view's VRF
 view default 20
!
interface eth3
 ip dns view-group split                   ! overrides the global view group
!
ip ddns update method dyn
 HTTP
  add https://user:pass@dyn.example/nic/update?hostname=<h>&myip=<a>&myipv6=<a6>
 interval maximum 1 0 0 0                  ! days hours minutes seconds
!
ip ddns update method nsu
 DDNS
  server 198.51.100.53 [port 53]
  zone example.net
  ttl 300
  key upd.example.net hmac-sha256 BASE64SECRET   ! or hmac-sha512
 interval minimum 0 0 5 0                  ! default 60 s
!
interface eth0
 ip ddns update hostname home.example.net
 ip ddns update dyn
```

In the CLI, type Ctrl-V before `?` to enter it literally in a URL.

In JSON, the forwarder is `"dns"` (fields `listen`, `listen_interfaces`, `access_group`,
`view_group`, `interface_view_groups`, `upstreams`, `vrf_upstreams`, `domain`, `search`,
`timeout`, `retry`, `source_interface`, `hosts` (name to space-separated addresses),
`records`, `hosts_files`, `name_lists`, `views`, `view_lists`, `cache_size`, `min_ttl`,
`max_ttl`, `negative_ttl`, `serve_stale`, `logging`, `rate_limit`,
`rebinding_protection`, `rebinding_allow`, `dns64`, `private_reverse_zones`) and dynamic
DNS is `"ddns"` (`methods`, `interfaces`).

## Quality of service

QoS uses IOS's Modular QoS CLI; the full guide is [qos.md](qos.md). Nothing happens until
a policy-map is attached with `service-policy`.

| Command | Mode | Meaning |
|---|---|---|
| `class-map [match-any\|match-all] NAME` | global | a class; `match-all` (the default) needs every `match` line |
| `match [not] any\|dscp V...\|precedence V...\|protocol ip\|ipv6\|packet length [min N] [max N]` | class-map | DSCP and precedence take up to 8 values, numbers or names |
| `match access-group name NAME`, `match access-group N` | class-map | packets the IPv4 and/or IPv6 access list of that name permits |
| `match [not] protocol tls server-name NAME` | class-map | connections to a server by [name](qos.md#site-names): `host.example.com`, `*.example.com` or `*example.com` |
| `match input-interface IF`, `match vlan V...`, `match cos V...` | class-map | the port a packet arrived on; VLANs of a trunk (`10 20-29`); the 802.1p priority of received frames |
| `policy-map NAME`, `class NAME`, `class class-default` | global, policy-map | a policy and its classes, in order |
| `bandwidth KBPS`, `bandwidth percent N`, `bandwidth remaining percent N` | policy-map class | guaranteed share |
| `priority KBPS [BURST]`, `priority percent N [BURST]` | policy-map class | low-latency queue capped at its rate |
| `shape average BPS`, `shape average percent N` | policy-map class | ceiling in bit/s; a lone shaped `class-default` shapes the interface |
| `shape average ... account user-defined BYTES [atm]` | policy-map class | [bytes the line adds](qos.md#what-a-packet-costs-on-the-line) to every packet (1-63); `atm` for ADSL cells |
| `excess-priority N` | policy-map class | [who borrows spare bandwidth first](qos.md#who-gets-spare-bandwidth-first): 1 first, 7 last, 4 without the command |
| `police [cir] BPS [bc BYTES] [pir BPS] [be BYTES] [conform-action A] [exceed-action A] [violate-action A]` | policy-map class | policer with two or [three colours](qos.md#three-colour-policers); `A`: `transmit`, `drop`, `set-dscp-transmit DSCP`, `set-prec-transmit P` |
| `police rate N pps [burst N packets] [peak-rate N pps] [peak-burst N packets] [...-action A]` | policy-map class | the same in packets per second |
| `set dscp V`, `set precedence V`, `set cos V` | policy-map class | marking; `set cos` on sent dot1q frames |
| `fair-queue`, `fair-queue cake [nat] [ISOLATION] [overhead BYTES]` | policy-map class | fq_codel, or cake (extension) with its [options](qos.md#cakes-options): `triple-isolate` (default), `dual-srchost`, `dual-dsthost`, `srchost`, `dsthost`, `hosts`, `flows` |
| `queue-limit N [packets]`, `random-detect` | policy-map class | FIFO length; RED |
| `service-policy NAME` | policy-map class | child policy (three levels at most) |
| `service-policy input NAME`, `service-policy output NAME` | interface | attach a policy; an input policy with queues [shapes received traffic](qos.md#shaping-received-traffic) |
| `qos pre-classify` | WireGuard interface, `wireguard mesh` | the policy of the interface below [chooses the class by what is inside the tunnel](qos.md#wireguard-classes-from-inside-a-tunnel) |
| `control-plane`, then `service-policy input NAME` | global, control-plane | police [traffic to the router itself](qos.md#control-plane-policing) |

```
class-map match-any VOICE
 match dscp ef
policy-map CHILD
 class VOICE
  priority 1000
 class class-default
  fair-queue
policy-map WAN
 class class-default
  shape average 20000000
  service-policy CHILD
!
interface eth0
 service-policy output WAN
```

In JSON the section is `qos`:

```json
"qos": {
  "class_maps": [{"name": "VOICE", "match_any": true, "matches": [{"dscp": [46]}]}],
  "policy_maps": [
    {"name": "CHILD", "classes": [{"class": "VOICE", "priority_kbps": 1000}],
     "class_default": {"fair_queue": "fq-codel"}},
    {"name": "WAN", "class_default": {"shape_bps": 20000000, "service_policy": "CHILD"}}
  ],
  "interfaces": [{"name": "eth0", "output": "WAN"}]
}
```

Other keys: `match`: `not`, `any`, `precedence`, `access_group`, `protocol`,
`length_min`, `length_max`, `input_interface`, `vlans`, `cos`; class: `bandwidth_kbps`, `bandwidth_percent`,
`bandwidth_remaining`, `priority_percent`, `priority_burst`, `shape_percent`, `police`
(`cir`, `bc`, `conform`, `conform_dscp`, `exceed`, `exceed_dscp`, `pir`, `be`,
`violate`, `violate_dscp`, `pps`), `set_dscp`, `set_cos`, `set_precedence`, `queue_limit`, `random_detect`; interface: `input`; the
control plane's policy is `control_plane`. Changing the QoS section replaces the nftables table at once and rebuilds the queues of the interfaces
whose plan changed, nothing else.

## VPP dataplane

`dataplane vpp` hands ports to [FD.io VPP](https://fd.io), which forwards for them
(DPDK, or AF_PACKET in labs). Each port is mirrored into Linux under its name, so the
rest of the configuration uses it as an ordinary interface. bgprouter programs VPP's FIB,
the ports' addresses, tables and MTUs, and the labels itself, over VPP's binary API.
Experimental, off by default, and it needs VPP 26.10 installed; see
[vpp.md](vpp.md) for the design, requirements and limits.

```
dataplane vpp
 port eth1 dpdk 0000:00:08.0 rx-queues 2   ! a NIC through DPDK; mirror eth1
 port lab3 af-packet veth3                 ! a kernel device through AF_PACKET; mirror lab3
 cpu main-core 1
 cpu workers 2
 buffers 65536
 hugepages 1024
!
interface eth1
 ip address 10.1.0.1/24
 mpls ip
!
mpls forwarding backend vpp                ! labels on VPP ports are forwarded by VPP
```

- Any change under `dataplane vpp` restarts VPP; a port's addresses, VRF and MTU change
  live.
- A port's MTU, in VPP and on its mirror, is the interface's `mtu`, or 1500 without one
  (VPP itself would report 9000 for an AF_PACKET port). Set `mtu` to what the link and
  its neighbours use: OSPF does not come up across an MTU mismatch.
- Every other feature keeps working ([vpp.md](vpp.md#parity-with-the-kernel-dataplane)).
  Features that need the kernel to see a port's frames put that port in **kernel
  mode**, where the kernel forwards its traffic: VLAN subinterfaces, bridges and
  port-channels, EVPN access ports, PIM, the DHCP server, DHCP relays, PPPoE, a WAN zone, and `mpls ip`
  with a backend other than `vpp`. The firewall features that act on forwarded traffic
  (`forward-policy drop`, forward rules, NAT, NAT66, NAT64, access groups, firewall
  acceleration, MSS clamping) and FlowSpec filtering put every port in kernel mode.
  `show dataplane` says which mode each port is in, and why.
- Routes through interfaces VPP does not forward for (loopbacks, kernel interfaces,
  VXLAN, kernel-mode ports) are handed to the kernel by VPP. Static `nexthop-vrf` routes
  leak between VRFs as without VPP.
- GRE and WireGuard interfaces whose source is on a VPP port are carried by VPP; others
  stay in the kernel ([vpp.md](vpp.md#tunnels-in-vpp)). `tunnel ttl` is refused on a GRE
  tunnel VPP carries.

## JSON format

The JSON keys are the `json:"..."` tags of the structs:
- `Config` and its sections: [config.go](../config.go)
- `VRFConfig`: [vrf_config.go](../vrf_config.go)
- `PolicyConfig` and route-maps: [policy.go](../policy.go)
- `EVPNConfig`: [evpn.go](../evpn.go)
- DHCP, RA, WAN, DNS and firewall: [dhcp.go](../dhcp.go), [dhcp6_config.go](../dhcp6_config.go), [ra.go](../ra.go), [wan.go](../wan.go),
  [dns.go](../dns.go), [firewall.go](../firewall.go)

[lab/gorouter.json](../lab/gorouter.json) is a complete example covering BGP with policy,
OSPF, IS-IS, EVPN and two VRFs. `GET /api/config/raw` returns the running configuration
as JSON.

## Cisco-style exec commands

- `show interfaces [NAME]` shows the detailed view (state, MAC, addresses, MTU, packet counters); `show interfaces brief|status|description` print tables.
- `show ip interface [NAME]`, `show ip protocols`, `show logging`, `show running-config interface NAME`, `show tech-support`.
- `ping [vrf V] DEST [repeat N] [size N] [timeout N] [source ADDR|IFACE] [df-bit]` prints IOS-style `!!!!!` output.
- `enable` and `disable` are accepted and do nothing.

## Saving the configuration

`configure terminal` applies each line to the running router but does **not** write it to
the configuration file; only `write memory` (or `write`, `copy running-config
startup-config`) does. Restarting the daemon or the machine returns to the saved
configuration, so a change that locks you out is undone by a reboot. `show running-config`
shows what runs; `show startup-config` shows what is saved. The web UI and the HTTP API
(`POST /api/config`) still save immediately; the CLI posts with `?save=0` and saves with
`POST /api/config/save`. If an unsaved configuration fails to start, the router goes back
to the one it was running, and to the saved one if that fails too; `configure terminal`
reports the reason as `% Configuration rejected:`.

## CLI macros

Configuration lines under a name, entered with `macro apply`: see [macros.md](macros.md).

```
macro name desk
 switchport mode access
 switchport access vlan $VLAN
 @
macro global description TEXT              ! which macros were applied to the router
interface eth3
 macro description desk                    ! which macros were applied here
```

`macro apply NAME [KEYWORD VALUE]...`, `macro trace`, `macro global apply` and `macro global trace` are
actions of `configure terminal` and never part of the configuration.

## Role-based CLI

Views, superviews and the privilege levels of commands are explained in
[roles.md](roles.md). Without these lines nothing changes: levels 0 to 14 may look, level 15 may
change everything.

```
enable secret [level 1-15] PASSWORD        ! stored as a $6$ hash; the default level is 15
parser view NAME [superview]
 secret PASSWORD                           ! for "enable view NAME"
 commands MODE include|include-exclusive|exclude [all] COMMAND
 view NAME                                 ! in a superview: one of its views
privilege MODE [all] level N COMMAND
username NAME ssh view VIEW
username NAME view VIEW secret PASSWORD
```

MODE is `exec`, `configure`, `interface`, `router`, `vrf`, `vlan`, `route-map` or `line`. `no` in front of a
line removes it; `no parser view NAME` is refused while a user or a superview refers to the view.

```json
"roles": {
  "enable": [{"level": 7, "secret": "$6$..."}],
  "views": [
    {"name": "OPERATOR", "secret": "$6$...",
     "commands": [{"mode": "exec", "action": "include", "all": true, "command": "show"}]},
    {"name": "SHIFT", "superview": true, "views": ["OPERATOR"]}],
  "privileges": [{"mode": "exec", "all": true, "level": 7, "command": "clear ip bgp"}]
}
```

## SSH server

SSH uses the system's OpenSSH (`sshd`, e.g. `apk add openssh-server`); the VM image has it
installed. bgprouter writes `sshd_config`, creates one Linux account per `username ... ssh`
line with the router CLI as its login shell, and restarts the service.

```
ip ssh server                       ! enables SSH (without it the other "ip ssh" lines do nothing)
ip ssh port 2222                    ! default 22
ip ssh listen-address 10.0.0.1      ! repeatable; default all addresses; works in the VRF of its interface
ip ssh authentication-retries 3     ! 1-6
ip ssh time-out 120                 ! seconds to log in, 1-600
no ip ssh password-authentication   ! public keys only
username admin ssh secret PASSWORD  ! plaintext is stored as a SHA-512 ($6$) hash
username admin ssh public-key ssh-ed25519 AAAA... comment
```

`show ip ssh` shows the state. At least one user is required. The accounts are members of
the group `bgprouter`, which is what lets their CLI use the daemon's API socket. Root cannot log in over SSH;
`no ip ssh server` stops the service and removes the accounts bgprouter created. The users
stay in the configuration (JSON: `ssh_users`), and users may be typed before `ip ssh server`:
nobody can log in with them until the server is there. A user that is not valid (no secret or
key, a bad name or key, a parser view that does not exist, a secret that is too short) is not
kept without the server; `configure terminal` warns, and the log says so when a file is loaded. The
existing `username NAME secret PASSWORD` (no `ssh`) is the web UI login and is unchanged.

`ip ssh server vrf NAME` runs sshd only in a VRF (the management VRF): it listens on that
VRF's interfaces and no others ([aaa.md](aaa.md#management-vrf-for-ssh)). Repeat it for more
VRFs; `ip ssh server vrf default` is the global table.

### Services in VRFs

`ip ssh server vrf`, `ip dns server vrf`, `ntp vrf`, `ip http vrf`, `snmp-server vrf` and
`tftp-server vrf`, `ip sla responder vrf` and `vrf` in `ip sla server twamp` each take a VRF name or `default` and can be repeated. Without one, a
service answers everywhere. JSON: a single VRF is the field `vrf` of `ssh`, `web`, `snmp` and
`tftp_server`, as in older releases; several, or `default`, are the list `vrfs` (always
the list for `dns` and `system.ntp`). A VRF that does not exist yet is a warning, not an
error. The guide is [system.md](system.md#services-in-vrfs).

```
ip ssh server vrf mgmt
ip ssh server vrf default
ip dns server vrf guest
ntp vrf guest
```

## AAA: RADIUS and TACACS+

Remote authentication, authorization and accounting for the web UI and for the CLI
sessions of SSH users, with the IOS commands; the guide is [aaa.md](aaa.md). Nothing
happens until `aaa new-model`. SSH logins themselves stay local (keys or local passwords).

```
aaa new-model
radius server RAD1
 address ipv4 192.0.2.10 auth-port 1812 acct-port 1813   ! defaults 1812, 1813
 key s3cret-shared                                        ! hidden in every export
 timeout 5                                                ! seconds per try, default 5
 retransmit 3                                             ! default 3
tacacs server TAC1
 address ipv4 192.0.2.20
 port 49
 key t4cacs-key
 timeout 5
 login-type ascii                                         ! or pap (not an IOS command)
aaa group server tacacs+ TACS
 server name TAC1
 ip vrf forwarding mgmt
 ip tacacs source-interface eth3
aaa group server radius RADS
 server name RAD1
 ip radius source-interface eth3
ip radius source-interface eth0          ! built-in group "radius"
ip tacacs source-interface eth0          ! built-in group "tacacs+"
aaa authentication login default group TACS group RADS local
aaa authorization exec default group TACS if-authenticated
aaa authorization commands 15 default group TACS none
aaa accounting exec default start-stop group RADS
aaa accounting commands 15 default stop-only group TACS
aaa accounting network VPN start-stop group RADS     ! VPN clients, see "VPN clients"
aaa local authentication attempts max-fail 5
ip http authentication aaa [login-authentication LIST | exec-authorization LIST]
line vty 0 4
 authorization exec|commands 15 LIST
 accounting exec|commands 15 LIST
```

Methods: `group NAME` (`radius` and `tacacs+` are every server of the type), `local`,
`if-authenticated` and `none` (authorization only). The next method is used only when the
servers of the one before did not answer, never after a reject. Command lists take
TACACS+ groups only. Root on the console is never subject to AAA.

## Layer 2

VLANs, switch ports, bridge groups, port-channels, spanning tree, the MAC table and LLDP
are configured as in IOS and described in [layer2.md](layer2.md): `vlan N`,
`switchport mode access|trunk`, `switchport access vlan`, `switchport trunk allowed|native vlan`,
`switchport protected`, `switchport port-security [maximum N|violation
shutdown|restrict|protect|mac-address H.H.H]` (see
[layer2.md](layer2.md#port-security)), `bridge N protocol ieee`, `bridge-group N`, `channel-group N mode`,
`port-channel N lacp rate`, `port-channel load-balance`, `port-channel N mode`,
`port-channel N min-links`, `port-channel N link-monitor mii|arp`, `port-channel N arp-target`,
`port-channel N primary`, `lacp system-priority`, `no ip igmp snooping`,
`ip igmp snooping querier`,
`spanning-tree mode stp|rstp|mst|rapid-pvst`, `spanning-tree mst configuration`,
`spanning-tree mst|vlan LIST priority N`, `spanning-tree portfast [bpduguard|bpdufilter] default`,
`spanning-tree loopguard default` (all in [layer2.md](layer2.md#spanning-tree)),
`mac address-table ...`, `lldp run|timer|holdtime`, `no lldp transmit|receive`.

Two switches that share the load of two trunks with MSTP, each the root for half of the
VLANs (the second one has `mst 2 priority 4096` and `mst 1 priority 8192`):

```
vlan 10
vlan 20
spanning-tree mode mst
spanning-tree portfast bpduguard default
spanning-tree mst configuration
 name campus
 revision 1
 instance 1 vlan 10-19
 instance 2 vlan 20-29
spanning-tree mst 0-1 priority 4096
spanning-tree mst 2 priority 8192
interface eth1
 switchport mode trunk
interface eth2
 switchport mode trunk
interface eth3
 switchport access vlan 10
 spanning-tree portfast
```

Port mirroring, storm control, err-disable recovery, private VLANs, CDP, UDLD and voice
VLANs are described, with their defaults and limits, in [switching.md](switching.md). All
are off by default:

| Command | JSON |
|---|---|
| `monitor session N source interface IF\|vlan V [rx\|tx\|both]`, `... filter vlan LIST`, `... destination interface IF [encapsulation replicate]`, `... description TEXT` | `monitor_sessions` |
| `monitor session N type erspan-source\|erspan-destination` with `source`, `filter vlan`, `header-type 3`, `destination` (`erspan-id`, `ip address`, `origin ip address`, `vrf`, `ip ttl`, `ip dscp`, `mtu`), `[no] shutdown` | the same, `erspan` |
| on ports: `storm-control broadcast\|multicast\|unicast level [bps\|pps] RISING [FALLING]`, `storm-control action shutdown\|trap` | `storm_control` |
| `errdisable recovery cause psecure-violation\|storm-control\|udld\|bpduguard\|security-violation\|coa-disable\|oam-remote-failure\|link-monitor-failure\|all`, `errdisable recovery interval S` | `errdisable` |
| in `vlan N`: `private-vlan primary\|isolated\|community`, `private-vlan association LIST` | `l2.vlans[].private`, `private_association` |
| on ports: `switchport mode private-vlan host\|promiscuous`, `switchport private-vlan host-association P S`, `switchport private-vlan mapping P LIST`; on `vlanN`: `private-vlan mapping LIST` | `l2.ports[]`, `l2.private_vlan_svis` |
| `cdp run`, `cdp timer S`, `cdp holdtime S`, `no cdp advertise-v2`; on ports `[no] cdp enable` | `cdp` |
| `udld enable\|aggressive`, `udld message time S`; on ports `udld port [aggressive\|disable]` | `udld` |
| on ports: `switchport voice vlan N\|dot1p\|untagged\|none` | `l2.ports[].voice_vlan` |

```
monitor session 1 source interface eth1
monitor session 1 destination interface eth8
errdisable recovery cause storm-control
cdp run
interface eth1
 switchport mode access
 switchport access vlan 10
 switchport voice vlan 20
 storm-control broadcast level pps 1k
 storm-control action shutdown
 udld port
```

[Ethernet OAM](ethernet-oam.md) watches an Ethernet service from end to end. In JSON it is
`ethernet_cfm`:

| Command | JSON |
|---|---|
| `ethernet cfm global`, `ethernet cfm ieee` | `enabled`, `ieee` |
| `ethernet cfm domain NAME level 0-7`; in it `id null\|dns NAME\|mac H.H.H N`, `mep archive-hold-time MIN`, `mip auto-create [lower-mep-only]` | `domains[]`: `id`, `archive_hold_time`, `mip_auto_create` |
| in a domain `service NAME\|vlan-id N\|vpn-id OUI:N\|icc CODE ID vlan V\|port\|bridge-domain N\|xconnect [direction down]` | `domains[].services[]` |
| in a service `continuity-check`, `continuity-check interval 100ms\|1s\|10s\|1m\|10m`, `continuity-check loss-threshold N`, `continuity-check static rmep`, `mep mpid N`, `maximum meps N`, `mip auto-create [lower-mep-only\|none]`, `cos N` | the same |
| on ports: `ethernet cfm mep domain D mpid N vlan V\|port\|service NAME`, `ethernet cfm mip level N [vlan LIST]` | `meps`, `mips` |
| `ethernet cfm alarm notification KIND`, `ethernet cfm alarm delay\|reset MS` | `alarm` |
| `ethernet cfm traceroute cache size N\|hold-time MIN` | `traceroute_cache_size`, `traceroute_cache_hold` |

```
ethernet cfm global
ethernet cfm domain CUSTOMER level 5
 service S10 vlan 10
  continuity-check
  continuity-check interval 1s
interface eth1
 switchport mode access
 switchport access vlan 10
 ethernet cfm mep domain CUSTOMER mpid 1 vlan 10
```

[Link OAM](ethernet-oam.md#link-oam) (802.3ah) on an interface is `ethernet_oam`, with one entry in `ports` per interface:

| Command | JSON |
|---|---|
| `ethernet oam` | `enabled` |
| `ethernet oam mode active\|passive` | `passive` |
| `ethernet oam max-rate N`, `ethernet oam min-rate S`, `ethernet oam timeout S` | `max_rate`, `min_rate`, `timeout` |
| `no ethernet oam link-monitor on` | `no_monitor` |
| `ethernet oam link-monitor frame\|frame-period\|frame-seconds\|receive-crc window N`, `... threshold low N`, `... threshold high N\|none` | `frame`, `frame_period`, `frame_seconds`, `receive_crc`, each with `window`, `low`, `high` |
| `ethernet oam link-monitor high-threshold action error-disable-interface` | `high_threshold_disable` |
| `ethernet oam remote-failure critical-event\|dying-gasp\|link-fault action error-disable-interface` | `remote_failure_disable` |
| `ethernet oam remote-loopback supported`, `ethernet oam remote-loopback timeout S` | `remote_loopback`, `remote_loopback_timeout` |

```
interface eth1
 ethernet oam
 ethernet oam link-monitor frame threshold high 100
 ethernet oam link-monitor high-threshold action error-disable-interface
 ethernet oam remote-failure dying-gasp action error-disable-interface
```

[Ring protection](ethernet-oam.md#ring-protection) (G.8032) is `ethernet_ring`. VLANs of the ring ports that no line names do not pass:

| Command | JSON |
|---|---|
| `ethernet ring g8032 profile NAME`; in it `timer guard MS`, `timer hold-off S`, `timer wtr MIN`, `non-revertive` | `profiles[]`: `guard_ms`, `hold_off_ms`, `wtr_minutes`, `non_revertive` |
| `ethernet ring g8032 RING`; in it `open-ring`, `tcn-propagation`, `exclusion-list vlan-ids LIST` | `rings[]`: `open_ring`, `tcn_propagation`, `exclusion_vlans` |
| in a ring `port0 interface IF`, `port1 interface IF\|none`; below a port `monitor track N` | `port0`, `port1`: `interface`, `none`, `track` |
| in a ring `instance N`; in it `description TEXT`, `profile NAME`, `rpl port0\|port1 owner\|neighbor`, `inclusion-list vlan-ids LIST` | `instances[]`: `description`, `profile`, `rpl_port`, `rpl_role`, `vlans` |
| in an instance `aps-channel`; in it `vlan N`, `level N` | `aps_vlan`, `aps_level` |

```
ethernet ring g8032 METRO
 port0 interface eth1
 port1 interface eth2
 instance 1
  rpl port1 owner
  inclusion-list vlan-ids 10,20
  aps-channel
   vlan 99
```

Multichassis port-channels, described in [vpc.md](vpc.md). Off by default:

| Command | JSON |
|---|---|
| `vpc domain N` with `peer-keepalive destination A source B [vrf V] [interval MS] [timeout S]`, `key WORD`, `role priority N`, `system-mac H.H.H`, `system-priority N`, `delay restore S`, `[no] auto-recovery [reload-delay S]`, `peer-switch`, `peer-gateway`, `track N`, `[no] graceful consistency-check`, `dual-active exclude interface-vlan LIST`, `peer-link control-vlan N` | `vpc` |
| on port-channels: `vpc N`; on the trunk between the routers: `vpc peer-link`; on switch ports: `vpc orphan-port suspend` | `l2.ports[].vpc`, `vpc_peer_link`, `vpc_orphan_suspend` |

```
interface po1
 switchport access vlan 10
 vpc 1
interface po10
 switchport mode trunk
 vpc peer-link
vpc domain 7
 peer-keepalive destination 192.0.2.2 source 192.0.2.1
 key a-long-shared-secret
```

Protection against rogue hosts on switch and bridge-group ports, described in
[lan-guard.md](lan-guard.md): `ip dhcp snooping [vlan|bridge LIST]`,
`ip dhcp snooping information option allow-untrusted`, `no ip dhcp snooping verify mac-address`,
`ip arp inspection vlan|bridge LIST`, `ip arp inspection validate [src-mac] [dst-mac] [ip [allow zeros]]`,
`ip arp inspection filter NAME vlan|bridge LIST [static]`, `arp access-list NAME`,
`ip source binding H.H.H vlan|bridge N A.B.C.D interface IF`,
`ipv6 neighbor binding vlan|bridge N X:X::X interface IF H.H.H`, the policies
`ipv6 nd raguard|dhcp guard|nd inspection|source-guard policy NAME`, `vlan configuration LIST`
and `first-hop-security monitor [vlan|bridge LIST]`; on interfaces `ip dhcp snooping trust`,
`ip dhcp snooping limit rate N`, `ip arp inspection trust`,
`ip arp inspection limit rate N [burst interval S]`, `ip verify source [port-security|mac-check]` and
`ipv6 nd raguard|dhcp guard|nd inspection|source-guard [attach-policy NAME]`:

```
ip dhcp snooping
ip dhcp snooping vlan 10
ip arp inspection vlan 10
interface eth1
 ip dhcp snooping trust
 ip arp inspection trust
interface eth2
 ip verify source port-security
```

Port access control ([dot1x.md](dot1x.md)): `dot1x system-auth-control`, `dot1x critical eapol`,
`dot1x guest-vlan supplicant`, `authentication critical recovery delay MS`,
`aaa authentication dot1x default group G`, `aaa authorization network default group G`,
`aaa accounting dot1x default start-stop|stop-only group G`,
`aaa accounting update [newinfo] [periodic MINUTES]`, and
`aaa server radius dynamic-author` with `client A [vrf NAME] [server-key KEY]`,
`server-key KEY` and `port N`; on interfaces
`authentication port-control auto|force-authorized|force-unauthorized`,
`authentication host-mode single-host|multi-host|multi-domain|multi-auth`,
`authentication open`, `authentication order|priority dot1x|mab`,
`authentication violation shutdown|restrict|protect|replace`,
`authentication control-direction both|in`, `authentication periodic`,
`authentication timer reauthenticate|inactivity SECONDS|server`,
`authentication timer restart SECONDS`,
`authentication event fail [retry N] action authorize vlan ID|next-method`,
`authentication event no-response action authorize vlan ID`,
`authentication event server dead action authorize [vlan ID|voice]`,
`authentication event server dead action reinitialize vlan ID`,
`authentication event server alive action reinitialize`, `mab`, `dot1x pae authenticator`,
`dot1x timeout tx-period|quiet-period|supp-timeout|server-timeout SECONDS`, `dot1x max-req N`,
`dot1x max-reauth-req N`. The router can also
[log in at its switch itself](dot1x.md#the-router-logs-in-itself): `dot1x credentials NAME` with
`username`, `password` and `anonymous-id`, `eap profile NAME` with `method tls|peap`,
`pki-trustpoint` and `server-name`; on the interface `dot1x pae supplicant`,
`dot1x credentials NAME`, `dot1x supplicant eap profile NAME`,
`dot1x timeout start-period|held-period|auth-period SECONDS` and `dot1x max-start N`. Phones use [`switchport voice vlan`](switching.md#voice-vlan):

```
aaa new-model
aaa authentication dot1x default group radius
aaa authorization network default group radius
aaa server radius dynamic-author
 client 192.0.2.10 server-key s3cret
dot1x system-auth-control
interface eth2
 switchport mode access
 switchport access vlan 10
 switchport voice vlan 20
 authentication host-mode multi-domain
 authentication port-control auto
 mab
 dot1x pae authenticator
```

Subscriber sessions ([subscribers.md](subscribers.md)): `policy-map type control NAME` with
`class type control always event session-start` and in it
`N authorize [aaa [list LIST] [password WORD]] identifier mac-address|remote-id|circuit-id|source-ip-address`;
on interfaces `service-policy type control NAME` and `ip subscriber l2-connected|routed`, with
`initiator dhcp` and `initiator unclassified mac-address|ip-address`. The interface is
closed at once for every host that the servers do not admit, and for the router's own services
on it:

```
aaa new-model
aaa authorization network AUTHOR group radius
aaa accounting network default start-stop group radius
policy-map type control CUSTOMERS
 class type control always event session-start
  10 authorize aaa list AUTHOR password lanpass identifier mac-address
interface eth1
 ip address 10.20.0.1 255.255.255.0
 service-policy type control CUSTOMERS
 ip subscriber l2-connected
  initiator dhcp
  initiator unclassified mac-address
```

MACsec ([macsec.md](macsec.md)): `key chain NAME macsec` with `key HEX` and in it
`key-string HEX`, `cryptographic-algorithm aes-128-cmac|aes-256-cmac` and `lifetime START END`;
`mka policy NAME` with `key-server priority N`, `macsec-cipher-suite gcm-aes-128|gcm-aes-256`,
`sak-rekey interval SECONDS`, `include-icv-indicator` and `confidentiality-offset 0`; on
interfaces `macsec`, `mka policy NAME`,
`mka pre-shared-key key-chain NAME [fallback-key-chain NAME]`,
`macsec access-control must-secure|should-secure` and
`macsec replay-protection window-size N`:

```
key chain WAN macsec
 key 1000
  key-string 0123456789abcdef0123456789abcdef
mka policy FAST
 macsec-cipher-suite gcm-aes-256
interface eth1
 mka policy FAST
 mka pre-shared-key key-chain WAN
 macsec
```

In JSON it is `macsec` with `mka_policies`, `key_chains` and `ports`.

A static active-backup channel with ARP monitoring:

```
port-channel 2 mode active-backup
port-channel 2 primary eth5
port-channel 2 link-monitor arp 200
port-channel 2 arp-target 10.0.0.1
interface eth5
 channel-group 2 mode on
interface eth6
 channel-group 2 mode on
```

## IPv4 and IPv6 multicast DNS reflection

Reflection lets devices on one LAN discover printers, speakers and other
services on another. It is off by default and takes two settings:

1. **Put each LAN in a group**, on the interface: `mdns group N` (1-65535).
   Interfaces with the same number share discovery. An interface is in one group.
2. **To reach other routers**, activate BGP neighbors under
   `address-family mdns`, as for any other address family.

Routers on one LAN segment each need only step 1. Use the same group number on
every router that should share discovery. IPv4 and IPv6 are reflected together.

```text
interface eth1
 mdns group 10
interface eth2
 mdns group 10
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 address-family mdns
  neighbor 192.0.2.2 activate
 exit-address-family
```

### Three-router mDNS example

R1 connects two local LANs to R3's LAN through R2. R2 has no LAN in the group:
it only activates both neighbors and passes discovery between them. These
examples configure discovery only. Ensure separate routing and firewall
policies allow access to the advertised services.

**R1**

```text
hostname R1
router-id 1.1.1.1
interface eth0
 ip address 192.0.2.1 255.255.255.252
interface eth1
 ip address 10.1.1.1 255.255.255.0
 ipv6 address 2001:db8:11::1/64
 mdns group 10
interface eth2
 ip address 10.1.2.1 255.255.255.0
 ipv6 address 2001:db8:12::1/64
 mdns group 10
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 address-family mdns
  neighbor 192.0.2.2 activate
 exit-address-family
end
```

**R2 (transit only)**

```text
hostname R2
router-id 2.2.2.2
interface eth0
 ip address 192.0.2.2 255.255.255.252
interface eth1
 ip address 192.0.2.5 255.255.255.252
router bgp 65002
 neighbor 192.0.2.1 remote-as 65001
 neighbor 192.0.2.6 remote-as 65003
 address-family mdns
  neighbor 192.0.2.1 activate
  neighbor 192.0.2.6 activate
 exit-address-family
end
```

**R3**

```text
hostname R3
router-id 3.3.3.3
interface eth0
 ip address 192.0.2.6 255.255.255.252
interface eth1
 ip address 10.3.1.1 255.255.255.0
 ipv6 address 2001:db8:31::1/64
 mdns group 10
router bgp 65003
 neighbor 192.0.2.5 remote-as 65002
 address-family mdns
  neighbor 192.0.2.5 activate
 exit-address-family
end
```

### Limiting services (service lists)

Without a service list everything is shared. To limit a link, name the allowed
services in a list and apply it `in`, `out` or both:

| Applied to | `in` limits | `out` limits |
|---|---|---|
| interface | what devices on this LAN may advertise | what this LAN is shown |
| neighbor under `address-family mdns` | what is accepted from the neighbor | what is sent to it |

For example, let the guest LAN share only printers while the home LAN stays
unrestricted:

```text
mdns service-list PRINTERS
 match printer
!
interface eth1
 description home: everything
 mdns group 10
interface eth2
 description guests: printers only
 mdns group 10
 mdns service-list PRINTERS in
 mdns service-list PRINTERS out
```

Guests find printers on the home LAN and nothing else, and only guest printers
appear at home. Drop the `in` line to let guests advertise anything while still
seeing only printers.

`match` takes a service type such as `_http._tcp` or `_sleep-proxy._udp`, or one
of these names:

| Name | Service types |
|---|---|
| `printer` | `_ipp._tcp`, `_ipps._tcp`, `_printer._tcp`, `_pdl-datastream._tcp` |
| `scanner` | `_uscan._tcp`, `_uscans._tcp`, `_scanner._tcp` |
| `airplay` | `_airplay._tcp`, `_raop._tcp` |
| `chromecast` | `_googlecast._tcp` |
| `homekit` | `_hap._tcp`, `_hap._udp` |
| `file-share` | `_smb._tcp`, `_afpovertcp._tcp`, `_nfs._tcp` |
| `ssh` | `_ssh._tcp`, `_sftp-ssh._tcp` |

How lists work:

- A list only permits; whatever it does not match is removed. An empty list, or
  `in` with a list that matches nothing, blocks every record.
- Several lists in the same direction add up: `PRINTERS out` plus `TV out`
  allows both.
- A list must be defined before it is applied. Remove a use with
  `no mdns service-list NAME in|out` (or `no neighbor X service-list NAME in|out`)
  before `no mdns service-list NAME`.
- A host's address records pass only if that host was seen offering an allowed
  service. Reverse lookups and record types other than PTR, SRV, TXT, A, AAAA
  and NSEC are removed from a limited link.
- **Queries are never filtered**, so a limited LAN can still ask. It gets
  answers only for allowed services.
- Lists control discovery only. They are **not access control**: a device that
  already knows an address can still connect. Use the firewall for that.
- In JSON: `"mdns_service_lists":[{"name":"PRINTERS","match":["printer"]}]`, and
  `"mdns_in"` / `"mdns_out"` (arrays of names) on an interface, neighbor or peer
  group.

### mDNS options and limits

- An activated neighbor exchanges **all** groups, and a router passes what it
  receives on to its other activated neighbors. A router delivers a group only
  to its own members, but still carries it onwards. Service lists limit *which
  services* cross a neighbor, not which groups.
- `neighbor NAME activate` also takes a peer group, which covers its members and
  the dynamic neighbors of a `bgp listen range`.
- `neighbor all activate` carries mDNS on every session: all neighbors, VRF
  neighbors, dynamic neighbors and direct mesh sessions, now and in future.
  **This crosses VRF and AS boundaries.**
- Member interfaces must be in the default VRF.
- Remove a LAN with `no mdns group` on the interface, a neighbor with
  `no neighbor X activate`, or all neighbors with `no address-family mdns`.
- Ordinary BGP route filters do not filter mDNS. All queries and answers are
  shared within a group. Avoid redundant reflection paths.
- In JSON the settings are `"mdns_group": 10` on an interface, `"mdns": true` on
  a neighbor or peer group, and `"mdns_all": true` under `bgp`.
- The earlier `rd` blocks under `address-family mdns` and the top-level `mdns`
  JSON field are no longer accepted. Replace them **before** upgrading: give
  each former `rd` a group number and move its `interface` lines to
  `mdns group N` on those interfaces.

## Route Target Constraints

Enable RTC on each VPN peer that supports it. Keep the VPN families activated too.

```
router bgp 65001
 neighbor 192.0.2.2 remote-as 65001
 address-family vpnv4 unicast
  neighbor 192.0.2.2 activate
 exit-address-family
 address-family rtfilter unicast
  neighbor 192.0.2.2 activate
  neighbor 192.0.2.2 default-originate
 exit-address-family
```

Omit default-originate on a PE that wants only its own imported targets. A collector or route reflector can use it to request all routes from this neighbor. JSON uses the family `rtfilter` and optional neighbor `rtfilter_default`. See [VRF and VPN](vrf-vpn.md).

### BGP BFD mode and strict startup

```
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 fall-over bfd single-hop strict-mode
```

Use `neighbor X bfd [single-hop|multi-hop] [strict-mode] [profile NAME]` or the equivalent `fall-over bfd` spelling. The mode overrides automatic selection. In JSON set `bfd` to true with optional `bfd_mode` and `bfd_strict`. Without strict-mode, BGP can start before BFD becomes Up.

## BGP origin validation and eBGP policies

```
router bgp 65001
 bgp ebgp-requires-policy
 bgp rpki cache 127.0.0.1:3323
 bgp rpki reject-invalid
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 route-map FROM-UPSTREAM in
 neighbor 192.0.2.2 route-map TO-UPSTREAM out
```

Define both route-maps before using this example. The three BGP switches default off. Their JSON fields are `ebgp_requires_policy`, `rpki_cache` (one IP:port, bracket an IPv6 address), and `rpki_reject_invalid`. A cache alone monitors origins, and a route-map can use the state (`match rpki`, below). Rejection requires a cache. `ebgp-requires-policy` and `reject-invalid` require a BGP restart; caches are added and removed in place (below).

### More than one RPKI cache

```
router bgp 65001
 bgp rpki server tcp 192.0.2.10 port 3323 preference 1
 bgp rpki server tcp 192.0.2.11 port 3323 preference 1
 bgp rpki server tcp 2001:db8::10 port 8282 preference 2
 bgp rpki reject-invalid
```

`bgp rpki server tcp ADDR port PORT [preference <1-255>]` adds a cache; repeat it for more. Lower preference wins; without `preference` it is 1, and `bgp rpki cache IP:port` is the same as a server of preference 1. The router keeps an RTR session to every cache. It validates against the union of the records of all synchronized caches that share the best preference (RFC 8210 section 10). When every cache of that preference is down, the next preference takes over at once; when none is connected, it keeps using the best preference whose data has not passed its Expire Interval. JSON: `rpki_servers`, a list of `{"address", "port", "preference"}`. Adding, removing or re-preferencing a cache changes only that cache's session; no BGP session resets, and routes whose validation state changes are evaluated again. `show ip bgp rpki servers` shows which caches are in use.

### BGP roles and ASPA path validation

```
router bgp 65001
 bgp rpki server tcp 192.0.2.10 port 3323
 bgp rpki aspa validate
 bgp rpki aspa reject-invalid
 neighbor 192.0.2.1 remote-as 65010
 neighbor 192.0.2.1 local-role customer
 neighbor 192.0.2.5 remote-as 65020
 neighbor 192.0.2.5 local-role provider strict-mode
!
route-map FROM-PEER deny 10
 match aspa invalid
route-map FROM-PEER permit 20
 match rpki valid
 match aspa unknown
 set local-preference 110
```

| Command | Meaning |
|---|---|
| `neighbor X local-role provider\|customer\|peer\|rs-server\|rs-client [strict-mode]` | What this router is toward the neighbor (RFC 9234). The neighbor's announced role must fit, and routes are marked and filtered with the Only to Customer attribute. `strict-mode` refuses a neighbor that announces no role. External neighbors, peer groups and session templates, also in VRFs. Changing it resets the session. Default: none. JSON: `local_role`, `local_role_strict` |
| `bgp rpki aspa validate` | Validate the AS paths of neighbors with a `local-role` against ASPA records. The caches are asked for RTR version 2. JSON: `aspa_validate` |
| `bgp rpki aspa reject-invalid` | Validate, and do not use invalid paths. Works without the `validate` line. JSON: `aspa_reject_invalid` |
| `match rpki valid\|invalid\|not-found` | Route-map clause: the origin validation state. JSON: `rpki` in `match` |
| `match aspa valid\|invalid\|unknown` | Route-map clause: the path validation state. JSON: `aspa` in `match` |

All of it is off by default, and `no` in front of a line removes it. The two `match` clauses are for the
route-maps of BGP neighbors (`in`, `out`, advertise-map); a route that was not validated, such as a local or redistributed one, has no state
and matches none of them. The `aspa` lines are applied without a session reset. What the
results mean: [routing.md](routing.md#bgp-roles-and-only-to-customer) and
[routing.md](routing.md#aspa-path-validation).

The policy requirement applies separately to each direction on external neighbors, including route servers. A route-map satisfies its direction. A prefix-list counts only for address families on which prefix filters run. Synthetic defaults also require export policy. Confederation members and iBGP are exempt. Existing sessions can be Established with no exchanged routes when a policy is missing.

## FlowSpec

```
router bgp 65000
 bgp flowspec interface eth2
 bgp flowspec discard 192.0.2.8/32,17,53
 neighbor 10.0.0.2 remote-as 65000
 neighbor 10.0.0.2 flowspec-accept 192.0.2.0/24
 neighbor 10.0.0.2 flowspec-accept 2001:db8:1::/48
 address-family ipv4 flowspec
  neighbor 10.0.0.2 activate
 exit-address-family
 address-family ipv6 flowspec
  neighbor 10.0.0.2 activate
 exit-address-family
```

Enable SAFI 133 in both directions. Each flowspec-accept grants this trusted controller permission to discard traffic to that destination prefix and its more specifics. No grants exist by default. Never grant more than the controller should be able to block. Normal BGP loop checks and route-map filters still apply. This uses explicit authorization in place of inferring authority from unicast routes.

The optional discard statement originates a destination prefix, optionally followed by numeric TCP (6) or UDP (17) and a destination port, separated by commas. A destination alone discards all traffic to it. Without an interface, the router exchanges rules only. An interface enables Linux tc ingress enforcement of both learned and local rules. JSON uses `flowspec_interface`, `flowspec_discard` (array), neighbor `flowspec_accept` (array) and families `ipv4-flowspec` and `ipv6-flowspec`.

## BMP monitoring

```
router bgp 65000
 bgp bmp collector 192.0.2.10:11019
```

Set `bmp_collector` to one IP:port or [IPv6]:port in BGP JSON. This is disabled by default. Changing the collector restarts BGP. Use a protected management network. BMP sends routes, including policy rejects, and peer OPEN messages in plaintext to the configured collector.

## TCP Authentication Option

```
router bgp 65001
 neighbor 192.0.2.2 remote-as 65002
 neighbor 192.0.2.2 tcp-ao hmac-sha-1-96 5 7 example-only-key
```

Configure a neighbor, in the global table, in a VRF or in the peer group of a listen range, on a Linux host with CONFIG_TCP_AO (Linux 6.7 or later). The parameters are algorithm (`hmac-sha-1-96` or `aes-128-cmac-96`), send ID, receive ID and master key. IDs range from 0 to 255. Reverse the two IDs at the far end, use the same algorithm and a shared random key. Replace the example with a private value, 1 to 80 bytes without spaces. JSON uses `tcp_ao` with `algorithm`, `send_id`, `receive_id` and `key`. Treat running configuration and backups as secrets.

AO is off by default. Do not combine AO with the MD5 password command. Mesh peers cannot use this setting. Only one key is active per neighbor. Key replacement resets the session.

# System management

This document covers the router's own housekeeping: host name, time zone and clock, NTP,
the router's own name resolution, banners, users and privilege levels, management access
(access classes and the management VRF), session timeouts, logging and syslog, scheduled
reloads, and the resource and hardware commands. The commands follow Cisco IOS and IOS XE.

Everything here is off until it is configured, except the host name, which IOS also
applies to the system. Removing a command puts back what the router replaced: every file
the router writes outside its own directories (`/etc/hostname`, `/etc/localtime`,
`/etc/motd`, `/etc/issue`, `/etc/resolv.conf`, its block in `/etc/hosts`) is saved first
under `/var/lib/bgprouter/orig/` and restored when the command goes.

## Host name

```
hostname edge1
```

The name is set in the kernel (`sethostname`) and written to `/etc/hostname`, so the
shell prompt, syslog messages and DHCP requests use it. It must be an RFC 1123 label:
letters, digits and `-`, at most 63 characters. In a container without `CAP_SYS_ADMIN` the
kernel call fails; the router logs `hostname not set in the system` and carries on.

## Time zone and clock

```
clock timezone Europe/Berlin
clock timezone CET 1 0          ! fixed offset: name, hours, minutes
```

- A zone name comes from the IANA database built into the binary, so the VM needs no
  tzdata package. The router writes `/etc/localtime` (TZif v2 with the zone's rules up to
  2100), so `date`, the shell and other programs follow it, and uses the zone for its own
  log time stamps and `show clock`.
- The short form with an offset is IOS's: `clock timezone CET 1 0` is one hour east of
  UTC, with no summer time. IOS's `clock summer-time` is not supported; use a zone name.
- `clock set 14:30:00 18 Dec 2026` (exec mode, privilege 15) sets the system clock by
  hand. It is refused while NTP keeps the clock synchronised, or PTP sets it.
- `clock protocol {ntp | ptp}` chooses who sets the system clock: NTP (the default), or
  [PTP](ptp.md#who-sets-the-system-clock) while it follows a master.
- `show clock` prints the time; a leading `*` means, as on IOS, that the time is not
  authoritative (no NTP synchronisation). `show clock detail` names the time source:
  the router's NTP client, PTP, or another NTP client that keeps the kernel clock synchronised.

## NTP

The router has its own NTP client and server (RFC 5905), written in Go. No chrony or ntpd
runs. It is a simple SNTP-style client with the parts of NTP that matter for a router:
several servers, selection with falseticker rejection, authentication, and a clock
discipline that slews small offsets and steps large ones.

```
ntp server 192.0.2.10 prefer iburst
ntp server pool.ntp.org
ntp server vrf mgmt 10.99.0.5 version 3 minpoll 5 maxpoll 8
ntp server 192.0.2.11 source eth1
ntp source Loopback0
ntp authentication-key 1 md5 s3cret
ntp authentication-key 2 sha1 other
ntp authentication-key 3 sha256 third
ntp trusted-key 1
ntp authenticate
ntp server 192.0.2.12 key 1
ntp access-group serve-only 10
ntp master 8
no ntp update-clock
```

| Command | Meaning |
|---|---|
| `ntp server [vrf NAME] HOST [key N] [prefer] [iburst] [version 3\|4] [minpoll N] [maxpoll N] [source IF]` | A time source. `HOST` is an address or a name (resolved in the VRF). `iburst` sends four quick requests at the start. Polls start at `minpoll` (default 6, 64 s) and grow to `maxpoll` (default 10, 1024 s) while the server answers well. |
| `ntp source IF` | Source interface for every server that has no `source` of its own. |
| `ntp authentication-key N md5\|sha1\|sha256 KEY` | A symmetric key (RFC 5905 MAC: digest of key and packet). The key is a secret: it is hidden in `show running-config` exports like other passwords. |
| `ntp trusted-key N` | A key allowed to authenticate a server. |
| `ntp authenticate` | Use only servers whose replies carry a valid MAC from a trusted key. |
| `ntp access-group serve-only ACL` | Answer time requests from the clients the standard or IPv6 access list permits, on UDP port 123. Without it the router does not serve time. The firewall opens port 123 (not on WAN interfaces) when this is set. |
| `ntp master [STRATUM]` | Serve time even when not synchronised, at this stratum (default 8). Without it, an unsynchronised router answers with "unsynchronised" (leap 3), so clients ignore it. |
| `no ntp update-clock` | Measure but never change the system clock (`ntp update-clock` is the default). Use it when another program disciplines the clock. |

How the client works:

- Each server is polled on its own timer. Replies are checked as RFC 5905 requires: the
  origin time stamp must match the request (no replay or spoofing), a server that is not
  synchronised or at stratum 16 is not used, a kiss-o'-death `DENY` or `RSTR` stops
  queries to that server for an hour and `RATE` doubles the interval.
- From the last eight samples of each server the lowest-delay one counts. The servers that
  agree with the median within their error are candidates; the others are falsetickers
  (`x` in `show ntp associations`). The system peer is the `prefer` server if it is a
  candidate, else the lowest stratum, then the smallest root distance. It changes only
  when the old one is no longer usable, so the clock does not flap between servers.
- Offsets up to 128 ms are slewed (`adjtimex`); larger ones are stepped. After the first
  synchronisation a step needs two samples in a row, and an offset over 1000 s is refused
  (fix the clock with `clock set`). Once synchronised, the router tells the kernel the
  clock is synchronised; a kernel built with `CONFIG_RTC_SYSTOHC` then also keeps the
  hardware clock in step.

**Where it serves.** `ntp vrf NAME|default` (repeatable) limits the NTP server to the VRFs
named; see [Services in VRFs](#services-in-vrfs). It does not affect the client, whose
servers take `vrf NAME` themselves.

**With [PTP](ptp.md)** and `clock protocol ptp`, PTP sets the clock while it follows a master. NTP goes on
measuring without changing it, says in `show ntp status` when its servers have another time,
serves PTP's time to its clients, and takes over again when PTP has no master any more.

Show commands: `show ntp associations [detail]` and `show ntp status`. The JSON is at
`GET /api/ntp`.

**What NTP does not do here:** no NTP peering (symmetric active mode), no broadcast or
multicast modes, no Autokey or NTS, no PPS or reference clocks, no frequency estimation
beyond what the kernel's PLL does with the slews. Accuracy is a few milliseconds on a LAN,
which is what logs, certificates and BGP need.

## The router's own name resolution

```
ip domain lookup
ip name-server 192.0.2.53
ip domain name example.net
ip host nas 192.168.1.5
```

`ip domain lookup` makes the router manage `/etc/resolv.conf` for its own programs (`ping`,
`traceroute`, NTP server names, image downloads) and add `ip host` names to `/etc/hosts`:

- When the router's DNS forwarder listens on loopback (`ip dns server`), resolv.conf points
  at `127.0.0.1` and `::1`, so the router resolves exactly like its clients, local records
  and `ip host` names included.
- Without the forwarder, resolv.conf lists the `ip name-server` addresses, else the DNS
  servers learned on the WAN (DHCP, PPPoE, DHCPv6), and follows them when they change.
- `ip domain name` and `ip domain list` become the `search` line. The host name is added to
  `/etc/hosts` as `127.0.1.1`, so it always resolves.

Without `ip domain lookup` the router leaves both files alone, as before.
The name servers themselves are the DNS area's commands; see [dns.md](dns.md).

## Banners

```
banner motd ^CAuthorised access only\nAll use is logged^C
banner login #Who goes there#
banner exec %Welcome%
```

The first character after the keyword is the delimiter, as on IOS; the text ends at the
next one. Write `\n` for a new line (the configuration keeps one line per command).
`motd` is written to `/etc/motd`, shown after an SSH login; `login` goes to `/etc/issue`
and is the SSH pre-authentication banner (sshd `Banner`); `exec` is printed when the CLI
starts.

## Users and privilege levels

```
username admin secret s3cret
username viewer privilege 1 secret look
username ops ssh secret opspass
username ops ssh privilege 1
```

- `username NAME [privilege N] secret PASSWORD` is a web UI user. Several users may be
  configured. Passwords are stored as `$6$` hashes once parsed.
- `username NAME ssh privilege N` sets the CLI privilege of an SSH user (the user itself is
  configured with `username NAME ssh secret|public-key`; see
  [configuration.md](configuration.md#ssh-server)).
- Privilege 15 (the default) may change the router. Privilege 0-14 is read only: the API
  answers every request that is not a GET with `403 privilege level 15 is required to
  change the router`. The CLI shows the `>` prompt instead of `#` and refuses
  `configure`; `show` commands work. The web UI shows the same data but changes fail.
- `root` on the router (the local API socket, owned by root) is always privilege 15.
  An SSH user's CLI talks to the same socket; the router recognises the calling user by
  the socket's peer credentials (`SO_PEERCRED`) and applies its privilege.
- To allow some commands and not others, use a parser view (`username NAME ssh view V`,
  `username NAME view V secret PASSWORD`) or change the level of single commands with
  `privilege`: see [roles.md](roles.md).

## Management access

```
access-list 10 permit 10.99.0.0 0.0.0.255
ipv6 access-list MGMT6
 permit ipv6 fd00:99::/64 any
!
line vty 0 4
 access-class 10 in
 ipv6 access-class MGMT6 in
 exec-timeout 10 0
line console 0
 exec-timeout 5
!
ip http access-class 10
ip http access-class ipv6 MGMT6
ip http vrf mgmt
```

- `access-class` under `line vty` filters SSH logins by source address; `ip http
  access-class` filters the web UI. The lists are standard IPv4 access lists, and for
  IPv6 named IPv6 access lists, whose source addresses count. An address family without
  a list is not filtered.
- They are enforced twice: in nftables (table `inet bgprouter_mgmt`, in the input hook just
  before the main firewall, so a denied source never reaches sshd or the web server) and,
  for the web UI, again in the server, which answers `403 access from this address is not
  permitted`. Loopback is always allowed, so the router cannot lock itself out locally.
  `nft list table inet bgprouter_mgmt` shows the rules with counters.
- `ip http vrf NAME` and `ip ssh server vrf NAME` choose the VRFs the web UI and SSH answer
  in; see [Services in VRFs](#services-in-vrfs).
- `exec-timeout MINUTES [SECONDS]` logs a CLI session out after that long without input;
  `exec-timeout 0` (the default) never does. `line vty` applies to SSH sessions (the
  CLI sees `SSH_CONNECTION`), `line console 0` to the others. The CLI restores the
  terminal and prints `% Session idle timeout expired`.

## Services in VRFs

SSH, the DNS forwarder, the NTP server, the web UI, the SNMP agent and the TFTP server can
each be bound to the VRFs you choose. Every line names one VRF, or `default` for the global
table, and lines add up:

```
ip ssh server vrf mgmt            ! SSH only in VRF mgmt
ip http vrf mgmt
snmp-server vrf mgmt
ip dns server vrf default         ! DNS for the global table and VRF guest
ip dns server vrf guest
ntp access-group serve-only 10
ntp vrf default                   ! time for the global table only
tftp-server vrf voice
```

| Service | Command | Also needs |
|---|---|---|
| SSH | `ip ssh server vrf NAME\|default` | (the line enables `ip ssh server`) |
| DNS forwarder | `ip dns server vrf NAME\|default` | `ip dns server` |
| NTP server | `ntp vrf NAME\|default` | `ntp access-group serve-only ACL` |
| Web UI | `ip http vrf NAME\|default` | `ip http server` |
| SNMP agent | `snmp-server vrf NAME\|default` | a community or user |
| TFTP server | `tftp-server vrf NAME\|default` | a `tftp-server PATH` line |
| IP SLA responder | `ip sla responder vrf NAME\|default` | (the line enables the responder) |
| TWAMP server and reflector | `vrf NAME\|default` in `ip sla server twamp` | `ip sla server twamp` and `ip sla responder twamp` |

- **Without a line nothing changes:** the service answers in the global table and in every
  VRF while the router runs with `net.ipv4.tcp_l3mdev_accept=1` and `udp_l3mdev_accept=1`.
  It turns them on when something needs them (BGP or BFD together with VRFs, a
  `nexthop-vrf` route, WireGuard over a VRF, a service in several VRFs) and restores the
  previous values when nothing does any more; the service then answers only outside the
  VRFs. After a restart of the daemon alone, the values it finds count as the previous ones. The
  DNS forwarder then follows its listen addresses ([dns.md](dns.md#where-it-listens-and-who-may-ask)).
- **With lines, only there,** over IPv4 and IPv6. `vrf default` alone means the global table
  and no VRF. `no ... vrf NAME` takes one VRF away; removing the last line returns the
  service to every VRF. No VRF can be called `default`.
- Everything else still applies in each VRF: access classes, the DNS client ACL and views,
  NTP authentication and access group, `ip ssh listen-address` and the web listen address.
  The accept rules the router adds under `input-policy drop` cover the chosen VRFs only.
- **Changes are made in place.** Adding or removing a VRF does not touch the service's
  sockets in the others. For SSH, only the listening `sshd` process is replaced:
  established sessions stay, also those in a VRF that was just removed.
- **A VRF that does not exist is not an error.** The CLI and the log warn, the service waits,
  and it answers there within a few seconds of the VRF appearing. The same goes for a VRF
  that is deleted and created again. If *all* the VRFs of `ip ssh server vrf` are missing,
  nobody can log in over SSH; the warning says so. Add `ip ssh server vrf default` until the
  VRF works, or keep a console.
- Show commands say where each service answers: `show ip ssh`, `show dns`, `show ntp status`,
  `show ip http server status`, `show snmp`, `show tftp-server` (for example `Answering in: mgmt, lab (waiting: no such VRF)`).
- **Listen addresses:** `ip ssh listen-address A` is used in each chosen VRF that has A;
  without `ip ssh server vrf`, in whatever table the interface with A belongs to, so several
  addresses in several VRFs need no more than their lines. An address that no interface has
  yet is left out and joined when it appears; if none exists, sshd does not run, and the log
  says so. `configure terminal` warns about an address that is not in the configuration, and
  when SSH will no longer answer on the address your own session uses. Nothing is refused:
  use `configure terminal revert timer MINUTES` for such a change. The
  web UI has a single listen address: with `ip http vrf default` it must be `0.0.0.0`, `[::]`
  or an address of the global table; with VRFs only, one that every chosen VRF has.

How it works: with VRFs only, there is one socket per VRF, bound to the VRF device. A socket
cannot be bound to "no VRF", and next to per-VRF listeners an unbound one on the same port is
refused, so with `default` the service has one unbound socket, and the nftables table
`inet bgprouter_svcvrf` drops packets for its port that arrive in a VRF that was not chosen.
The rules match every VRF device, so a VRF created later is closed from its first packet.
Replies leave from the address that was asked, in the VRF the question came from. On
`dataplane vpp` these are router-local sockets behind the mirror interfaces, and work the
same way.

Lab: `bash lab/svcvrf/verify.sh` (a client in the global table and in each VRF, every
service, IPv4 and IPv6, live changes).

## Logging

```
logging console warnings
logging buffered 65536 informational
logging trap notifications
logging facility local5
logging source-interface eth1
logging host 192.0.2.20
logging host ipv6 2001:db8::20 transport tcp port 6514
logging host vrf mgmt 10.99.0.6 transport udp port 1514
logging level bgp debugging
logging persistent url /var/log/bgprouter size 4194304 filesize 262144
```

Severities, as on IOS: `emergencies` (0), `alerts` (1), `critical` (2), `errors` (3),
`warnings` (4), `notifications` (5), `informational` (6), `debugging` (7). The router's
own messages are `errors`, `warnings`, `informational` and `debugging`.

| Command | Meaning |
|---|---|
| `logging console LEVEL` | Messages written to standard error (the daemon's log file in the VM, `docker logs` in a container). Default: the daemon's `-debug` setting. |
| `logging buffered [SIZE] [LEVEL]` | The in-memory buffer `show logging` reads: its size in bytes (default 262144) and level (default debugging). |
| `logging host [vrf NAME] [ipv6] HOST [transport udp\|tcp\|tls [port N] [ca-file PATH \| trustpoint NAME]]` | A syslog server. Messages are RFC 5424; over TCP they are framed with octet counting (RFC 6587). `tls` is RFC 5425 (default port 6514, TLS 1.2 or later, octet counting): the server's certificate must be valid for HOST (a name, or an address in its IP SANs) and chain to the system's CA roots, or to the PEM certificates in `ca-file` (an absolute path on the router; only with `tls`). With `trustpoint NAME` (a [PKI trustpoint](pki.md)) the trustpoint's CA certificates verify the server instead, and its own certificate, if it has one, is presented as a client certificate (mutual TLS; an expired one is refused); with `ca-file` there is no client certificate, so a server that requires one refuses the connection; an untrusted server is never sent anything and `show logging` shows the certificate error. Each server has its own queue of 1000 messages: a slow or absent server never slows the router, and the oldest messages are dropped and counted. TCP reconnects with back-off. |
| `logging trap LEVEL` | Severity sent to syslog servers and the persistent log (default informational). |
| `logging facility local0-7` | Facility of the messages (default local7). |
| `logging source-interface IF` | Source address of syslog packets. |
| `logging level SUBSYSTEM LEVEL` | What a subsystem generates (`bgp`, `ospf`, `isis`, `bfd`, `dhcp`, `dns`, `ssh`, `ntp`, ... the `proto` or `svc` attribute of its messages). Use it to debug one protocol without flooding the log. |
| `logging persistent [url DIR] [size BYTES] [filesize BYTES]` | Keep the log in files that survive a reboot, rotated at `filesize` (default 1 MiB) and kept to `size` in total (default 10 MiB). Default directory `/var/log/bgprouter`. |

`service timestamps log|debug datetime [msec] [localtime] [show-timezone] [year]` and
`service timestamps log|debug uptime [msec]` choose how log lines write their time (`log`
for lines above debug level, `debug` for debug lines): `datetime` is `Dec 19 10:02:03` in UTC
unless `localtime` (the `clock timezone`); `uptime` is the time since the daemon started
(`1d 02:01:01`). Without the command lines carry RFC 3339 times with milliseconds in the
router's time zone. It applies to the buffer, the console, persistent files and the text of
syslog messages; the RFC 5424 header keeps its standard timestamp.

The router never waits for the console or for the disk: up to 1000 lines are kept for each while
it cannot take them (a serial console with flow control, a slow or full disk). Lines beyond that
are dropped, and `log lines lost, the output was blocked` with their number (`lines`) follows
when it goes on. The buffer and the syslog servers have them.

When the router ends, it waits for the lines on their way, a second at most, so that the last one,
which says why, is on the console and in the file. A crash of the program (`panic:` and the stack)
is written to the persistent log too, after the lines before it.

`show logging` prints the destinations with their counters, then the buffer;
`show logging persistent` the last 500 lines of the files; `clear logging` empties the
buffer (privilege 15). JSON: `GET /api/logging`.

## Login policy

```
security passwords min-length 12
login block-for 300 attempts 3 within 60
line vty 0 4
 session-limit 4
```

| Command | Meaning |
|---|---|
| `security passwords min-length 1-64` | New plaintext secrets (`username NAME [privilege N] secret`, `username NAME ssh secret`) shorter than this are refused with an error naming the user. Secrets already stored as `$6$` hashes are not checked again (their length is unknown), as on IOS. |
| `login block-for SECONDS attempts N within SECONDS` | After N failed web UI logins from one source address within the window, that address gets `429 Too Many Requests` for SECONDS, even with the right password. Without the command the web UI already does this with 5 failures a minute and a minute's block. IOS blocks every source ("quiet mode"); here only the offending address, so an attacker cannot lock the operators out. SSH password logins are sshd's (`ip ssh authentication-retries`). `show login` lists the blocked addresses; `aaa local authentication attempts max-fail` locks a user rather than an address (aaa.md). |
| `line vty` / `session-limit 1-64` | At most that many CLI sessions of SSH users at once; another is refused with "N CLI sessions are open". root on the console or the API socket is never counted or refused, so recovery always works. `show users` lists the sessions. |

`exec-timeout` applies to CLI sessions. Web UI logins are HTTP basic authentication: the
browser sends the password with every request, so there is no web session to time out; a
login that has been idle for 10 minutes is checked again (and AAA asked again).

## Watchdog

```
watchdog                        ! /dev/watchdog with the driver's timeout
watchdog device /dev/watchdog1 timeout 30
```

`watchdog` is our own command (IOS has none; VyOS leaves it to systemd). The daemon opens
the device, which arms it, sets the timeout (5-3600 seconds; without `timeout` the driver's,
60 s if the driver cannot tell) and writes a keep-alive every third of the timeout, but only
while its health checks pass:

- the main RIB's lock and the default BGP instance's lock can each be taken within half
  the timeout (a deadlock holds one forever);
- the Go runtime schedules the watchdog goroutine at all (a stuck process sends nothing).

When a check fails, the daemon logs `WATCHDOG: health check failed, keep-alives stopped`
(ERROR) and stops feeding; the hardware (or `softdog`) resets the system when the timeout
runs out, unless the check passes again first. A daemon that crashes or is killed stops
feeding too. `no watchdog` and a clean stop of the daemon close the device with the magic
character `V`, which disarms it, unless the driver was loaded with `nowayout=1` (then the
system resets after the timeout even on a clean stop: load the driver without it, or keep the
daemon running). A changed timeout is applied in place; a changed device reopens.

`show watchdog` (`GET /api/system/watchdog`) shows the device, its identity, the timeout,
the keep-alives and the failing checks. In QEMU add `-device i6300esb` (driver `i6300esb`);
without hardware load `softdog`. In a container there is no watchdog device: the unit
reports the error and the router runs on.

## Scheduled commands (kron)

```
kron policy-list NIGHTLY
 cli write memory
 cli archive config
 cli show tech-support archive
kron occurrence BACKUP at 02:30 recurring
 policy-list NIGHTLY
kron occurrence HOURLY in 1:00 recurring
 policy-list NIGHTLY
kron occurrence ONCE at 23:00 sat oneshot
 policy-list NIGHTLY
```

As IOS kron: a policy list is a list of exec commands (`cli LINE`; `configure` is refused,
as on IOS), an occurrence says when its policy lists run: `in [[DD:]HH:]MM` (an interval
counted from when the occurrence was configured, at most 31 days) or `at HH:MM [DAY]` (a
time of day in the `clock timezone`, every day or one weekday: `sun` ... `sat`), `oneshot`
or `recurring`. IOS's `user NAME` is accepted and ignored. The commands run as one
non-interactive CLI session on the router's own API socket (as root, privilege 15, user
`kron`), at most 5 minutes; a command that asks a question gets no answer and is cancelled.
A run is logged (`kron: running occurrence`, `kron: occurrence done`, or `kron: occurrence
failed` WARN with the last line of output) and its result kept: `show kron schedule
[detail]` shows each occurrence, its next run, runs, failures, the last result and, with
`detail`, its output. Changing a policy list's commands keeps the occurrence's timer;
changing the occurrence restarts it; removing it stops it. A oneshot runs once per
configuration (a restart of the daemon schedules it again).

## Event manager

IOS's Embedded Event Manager, in its applet form: when an event happens, the router runs
a list of actions. Use it to react to the router's own state: run a script when this
router becomes VRRP master (VyOS's `transition-script`), clear NAT translations when an
uplink's track object goes down, write a log line or collect `show` output when a
message appears.

```
event manager applet VRRP-MASTER
 description takeover: start the services that follow the virtual address
 event syslog pattern "VRRP state.* interface=eth1 group=10 .* state=Master" maxrun 60
 action 1.0 syslog msg "now master: $_syslog_msg"
 action 2.0 script /config/scripts/vrrp-master.sh eth1 10
event manager applet UPLINK-DOWN
 event track 1 state down
 action 1.0 cli command "clear ip nat translation *"
 action 2.0 cli command "show wan uplinks"
event manager applet COLLECT
 event none
 action 1 cli command "show tech-support archive"
```

Each applet has **one event**; a new `event` line replaces the old one:

| Event | Runs the applet when |
|---|---|
| `event syslog pattern "REGEXP" [occurs N] [period S]` | One of the router's own log lines (level info or above, as `show logging` prints them, without the time and level: `msg="VRRP state" interface=eth1 group=10 ... state=Master was=Backup ...`) matches the regular expression (Go syntax). With `occurs N`, only at the Nth match; with `period S`, the N matches must fall within S seconds. The event manager's own lines (`eem: ...`) never match; the lines of `action syslog` do, as on IOS. |
| `event track N state up\|down\|any` | Track object N (`track`, [policy-routing.md](policy-routing.md)) changes to that state. |
| `event ipsla operation-id N [reaction-type ELEMENT]` | A [reaction](policy-routing.md#reactions) of IP SLA operation N occurs or clears; its `action-type` must not be `none`. The actions can use `$_ipsla_oper_id`, `$_ipsla_react_type`, `$_ipsla_condition` (`occurred` or `cleared`), `$_ipsla_measured_value`, `$_ipsla_threshold_rising`, `$_ipsla_threshold_falling`, `$_ipsla_dest_ip_address` and `$_ipsla_group_name` (the tag). |
| `event none` | Only by hand: `event manager run NAME`. |

Each event takes `maxrun SECONDS` at the end (default 20): the applet is cancelled after
that long. The **actions** run in the order of their labels, compared as numbers (`2.0`
before `10.0`; IOS compares them as text):

| Action | Does |
|---|---|
| `action L cli command "COMMAND"` | Runs a CLI command as typed at the prompt. Consecutive `cli` actions are one session on the router's API socket, as root with privilege 15 and user `eem`, so `configure terminal`, `interface X`, `shutdown`, `end` work as on IOS. |
| `action L syslog msg "TEXT"` | Writes the log line `EEM applet NAME: TEXT` (level info). |
| `action L wait SECONDS` | Pauses. |
| `action L script PATH [ARG...]` | Extension (VyOS's transition scripts): runs the program as root, with the event in its environment: `EEM_APPLET`, `EEM_EVENT_TYPE` (`syslog`, `track`, `none`), `EEM_SYSLOG_MSG`, `EEM_TRACK_NUMBER`, `EEM_TRACK_STATE`, `EEM_EVENT_PUB_TIME`. A non-zero exit fails the run. |

In any action, `$_syslog_msg`, `$_track_number`, `$_track_state`, `$_event_type` and
`$_event_pub_time` are replaced with the event's values (IOS's built-in variables).

- An applet runs **once at a time**: an event while it runs is counted as *skipped*, not
  queued. The actions stop at the first that fails (a `cli` line that prints `% ...`, a
  script that exits non-zero, maxrun).
- Every run is logged (`eem: running applet`, `eem: applet done`, `eem: applet failed`
  WARN with the last line of output) and kept: `show event manager policy registered`
  lists the applets with their runs, failures, skipped events and last result; `show event
  manager history events [detail]` the last 32 runs with their trigger and (`detail`)
  output.
- Changing an applet's actions or description keeps its counters; changing its event
  starts it afresh; removing it stops watching.
- **Security:** an applet runs commands and programs as root. Only someone who can
  configure the router can create one, and that person can do as much anyway; still,
  keep scripts where only root can write. An applet that reconfigures the router on a log
  line can loop when the change logs a matching line: make patterns specific.
- Log lines are matched as they are written. With `logging` levels above info for a
  subsystem its lines are not written and cannot match; a burst of more than 256 lines
  faster than they can be matched is not matched completely.

## Scheduled reload

```
reload in 30                       ! minutes; or hhh:mm
reload in 1:30 maintenance window
reload at 02:00                    ! the next 02:00, in the router's time zone
reload at 02:00 24 Dec
reload cancel
show reload
```

- The router keeps the schedule itself, so it survives the CLI session ending and a
  restart of the daemon (`/run/bgprouter/reload.json`; a reboot clears it, as it should).
- It logs a warning at 60, 30, 10, 5 and 1 minute before, and `show reload` and the CLI
  banner say when. A schedule is at most 24 days ahead, as on IOS.
- Like `reload`, it asks to save a modified configuration first.
- While a confirmed commit (`configure terminal revert timer`, `commit confirmed`) is on
  trial, scheduling warns that the reload would undo it: the router starts with the saved
  configuration, so the trial is dropped. If the reload fires during a trial, it logs
  that as a warning first; it is never silent.
- It needs the VM or installed image, where the router can reboot the machine; in a
  container the request is refused.

## Resources and hardware

| Command | Shows |
|---|---|
| `show version` | Software version, then system uptime, kernel, platform, memory and CPUs |
| `show processes cpu [sorted]` | CPU use over 5 s, 1 min and 5 min, load average, and per process (Linux processes; the router's own components are `show processes`) |
| `show processes memory` | System memory, swap, and the router's heap and goroutines |
| `show platform` | Vendor, product, board, BIOS, CPU model, memory, kernel (from DMI and `/proc`) |
| `show inventory` | Chassis with serial number, network ports with driver and PCI ID, disks |
| `show environment [all\|temperature]` | Sensors from `/sys/class/hwmon` and thermal zones, with thresholds and state. A virtual machine usually has none. |
| `show file systems` | Mounted file systems, size, free and use |

JSON: `GET /api/system/resources[?top=N]`.

## Kernel parameters (sysctl)

```
sysctl net.ipv4.tcp_syncookies 1
sysctl net.core.rmem_max 8388608
sysctl net.ipv4.ip_local_port_range 32768 60999
sysctl net/ipv4/conf/eth0.100/arp_filter 1      ! slashes when an element has a dot
```

`sysctl NAME VALUE` (an extension; VyOS `system sysctl parameter`) writes a kernel
parameter under `/proc/sys`. Names are dotted (`net.ipv4.tcp_syncookies`) or slashed
(`net/ipv4/conf/eth0.100/arp_filter`, needed when an interface name has a dot) and must
start with `net`, `kernel`, `vm`, `fs`, `dev`, `user` or `abi`. A value may have several
fields (`32768 60999`); it is compared field by field with what the kernel prints. A second
`sysctl` line for the same parameter replaces the first; `no sysctl NAME VALUE` removes it.

- Nothing is changed until a parameter is configured. The value the kernel had before the
  first change is kept in `/run/bgprouter/api.sock.sysctl-saved.json` (next to the `api socket`: each instance has its own file); removing the line writes it
  back, also after a daemon restart (a reboot clears both the file and the parameter).
- Parameters the router manages itself are refused, with the command that owns them:
  forwarding (`ip routing`, `ipv6 unicast-routing`), `rp_filter`, `accept_local`,
  `proxy_arp`, `arp_ignore`/`arp_announce`, `send_redirects`, `accept_ra`, `proxy_ndp`,
  `keep_addr_on_down`, `disable_ipv6`, the `l3mdev_accept` switches, everything under
  `net.mpls` and `net.netfilter` (use `ip nat translation`), `net.core.bpf_jit_enable`,
  `vm.nr_hugepages` (VPP), `kernel.hostname` and `kernel.domainname`.
- The unit applies after the interfaces, so per-interface parameters of configured
  devices can be set. A device created later (a dialer, a tunnel recreated by a change)
  starts from `net.ipv4.conf.default.*`; set the `default` parameter as well when that
  matters. A parameter the kernel refuses (absent, read-only in a container) is logged
  and shown; the others still apply.
- These are kernel settings: on the VPP dataplane they affect the kernel's own traffic
  and kernel-mode ports, not what VPP forwards.

`show sysctl` lists each configured parameter with its configured value, the kernel's
current value, the original that removal restores, and any error; `GET /api/system/sysctl`.

## Lab check

`lab/system.sh` runs two routers in one privileged container (see the comment at its top
for the command) and checks on a real kernel: host name and time zone files, NTP client
against the second router's NTP server, syslog over UDP in RFC 5424, persistent logging,
the access-class rules in nftables (a denied source is dropped, loopback still works),
read-only privilege in the web API, the refused `reload in` in a container, and that
removing the commands restores the files and removes the nft table.

## Shutdown and reboot

`reload` (and a scheduled reload) run the system's `reboot`, so OpenRC stops the router
service the normal way before the machine restarts. There is no separate `shutdown`
command; power off from the hypervisor or with `poweroff` in the shell.

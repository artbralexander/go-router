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
  hand. It is refused while NTP keeps the clock synchronised.
- `show clock` prints the time; a leading `*` means, as on IOS, that the time is not
  authoritative (no NTP synchronisation). `show clock detail` names the time source:
  the router's NTP client, or another NTP client that keeps the kernel clock synchronised.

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
- `ip http vrf NAME` binds the web UI to a VRF (a management VRF): it then only answers on
  that VRF's interfaces. NTP servers and syslog hosts take `vrf NAME` too. sshd cannot be
  bound to a VRF yet: restrict it with `ip ssh listen-address` and `access-class`.
- `exec-timeout MINUTES [SECONDS]` logs a CLI session out after that long without input;
  `exec-timeout 0` (the default) never does. `line vty` applies to SSH sessions (the
  CLI sees `SSH_CONNECTION`), `line console 0` to the others. The CLI restores the
  terminal and prints `% Session idle timeout expired`.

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
| `logging host [vrf NAME] [ipv6] HOST [transport udp\|tcp [port N]]` | A syslog server. Messages are RFC 5424; over TCP they are framed with octet counting (RFC 6587). Each server has its own queue of 1000 messages: a slow or absent server never slows the router, and the oldest messages are dropped and counted. TCP reconnects with back-off. |
| `logging trap LEVEL` | Severity sent to syslog servers and the persistent log (default informational). |
| `logging facility local0-7` | Facility of the messages (default local7). |
| `logging source-interface IF` | Source address of syslog packets. |
| `logging level SUBSYSTEM LEVEL` | What a subsystem generates (`bgp`, `ospf`, `isis`, `bfd`, `dhcp`, `dns`, `ssh`, `ntp`, ... the `proto` or `svc` attribute of its messages). Use it to debug one protocol without flooding the log. |
| `logging persistent [url DIR] [size BYTES] [filesize BYTES]` | Keep the log in files that survive a reboot, rotated at `filesize` (default 1 MiB) and kept to `size` in total (default 10 MiB). Default directory `/var/log/bgprouter`. |

`show logging` prints the destinations with their counters, then the buffer;
`show logging persistent` the last 500 lines of the files; `clear logging` empties the
buffer (privilege 15). JSON: `GET /api/logging`.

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

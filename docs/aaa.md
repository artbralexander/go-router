# AAA: RADIUS, TACACS+, management VRF and sessions

The router can ask RADIUS and TACACS+ servers who may log in, what they may do, and tell
them what was done: authentication, authorization and accounting (AAA), configured with
the IOS commands. It can also run its SSH server only inside a management VRF. Nothing in
this document changes a router until it is configured: without `aaa new-model` the router
behaves exactly as before.

## What AAA covers, and what it does not

| Access | Authentication | Authorization | Accounting |
|---|---|---|---|
| Web UI (with `ip http authentication aaa`) | login list: RADIUS (PAP), TACACS+ (ASCII or PAP), local web users | exec (privilege at login), commands: every change the web UI makes, as `api METHOD PATH` | exec start and stop, commands |
| CLI of an SSH user | **local**: sshd checks the user's key or `$6$` password itself | exec at the start of the CLI (its privilege), commands: each line | exec start and stop, commands |
| [VPN clients](ipsec.md#remote-access) (IKEv2 with EAP) | a named login list: RADIUS (EAP passed through), or `local`, which here means `username NAME password` | what the `crypto ikev2 authorization policy` gives, and what [a user has of his own](ipsec.md#a-users-own-address) | `aaa accounting network` ([ipsec.md](ipsec.md#accounting)), RADIUS only |
| [PPP users](#ppp-users) (PPPoE server, L2TP) | `aaa authentication ppp`: RADIUS with PAP, CHAP or MS-CHAPv2, or `username NAME password` | `aaa authorization network`: addresses, routes, limits | `aaa accounting network` |
| CLI of root (console, `bgprouter cli` as root) | the operating system | none: never subject to AAA | none |
| Hosts on a port (802.1X, MAB) | `aaa authentication dot1x`: RADIUS only ([dot1x.md](dot1x.md)) | `aaa authorization network`: VLAN and access list | `aaa accounting dot1x` |

**SSH logins stay local.** The image's OpenSSH is built without PAM, and without PAM sshd
has no way to hand a password to anything but its own `crypt()` check; users who exist
only on a RADIUS or TACACS+ server also have no Linux account for sshd to start a session
in. So SSH users are still the `username NAME ssh ...` accounts, with keys or local
passwords, and IOS's `login authentication LIST` on `line vty` is not available (it does
not parse, rather than parse and do nothing). What AAA adds for them is everything after
the login: exec authorization (TACACS+ can refuse the CLI, or give it a privilege level),
command authorization of every line, and exec and command accounting. Remote passwords
are for the web UI.

**Root is the recovery path.** Requests from root on the local API socket, which is what
the serial or VGA console and `sudo bgprouter cli` use, are never sent to a server. When
every server is down, a method list has no local fallback, or a server refuses everyone,
log in on the console as root and fix the configuration there.

## Servers

```
aaa new-model
radius server RAD1
 address ipv4 192.0.2.10 auth-port 1812 acct-port 1813
 key s3cret-shared
 timeout 5                 ! seconds per try (default 5)
 retransmit 3              ! tries after the first (default 3; 0: one try)
tacacs server TAC1
 address ipv4 192.0.2.20
 port 49                   ! default 49
 key t4cacs-key
 timeout 5                 ! seconds for the whole exchange (default 5)
 login-type ascii          ! ascii (default) or pap
```

`address ipv6 X:X::X` works for both. The ports default to the RFC ones, 1812 and 1813;
IOS's defaults are the older 1645 and 1646, so give them explicitly to talk to a server
that still listens there. The key is one word (IOS's `key 0`/`key 7` forms are not
accepted). `login-type` is not an IOS command: IOS always sends an ASCII login, which
every TACACS+ server understands; `pap` puts the password in the first packet, for servers
configured for PAP only.

A server is used once it has both an address and a key. Until then (each line you type
takes effect at once) it is skipped like one that is down, `show aaa servers` says
`% not used: no key`, and the log has a warning.

The keys are secrets: `show running-config`, the web UI, the API, exports, diffs and
`show tech-support` show them as `********`, and posting that text back keeps them. No log
line contains one.

## Server groups, VRF and source interface

```
aaa group server radius RADS
 server name RAD1
 server name RAD2
 ip vrf forwarding mgmt              ! reach the servers in VRF mgmt
 ip radius source-interface eth3     ! send from eth3's address
aaa group server tacacs+ TACS
 server name TAC1
 ip vrf forwarding mgmt
 ip tacacs source-interface eth3
ip radius source-interface eth0      ! for the built-in group "radius" (and groups without one)
ip tacacs source-interface eth0      ! for the built-in group "tacacs+"
```

`group radius` and `group tacacs+` in a method list are the built-in groups of every
server of that type, reached in the default VRF. The servers of a group are asked in
order; the next is asked only when one does not answer.

## Method lists

```
aaa authentication login default group TACS group RADS local
aaa authorization exec default group TACS if-authenticated
aaa authorization commands 15 default group TACS none
aaa accounting exec default start-stop group RADS
aaa accounting commands 15 default stop-only group TACS
aaa local authentication attempts max-fail 5
ip http authentication aaa                         ! the web UI logs in through "default"
ip http authentication aaa login-authentication WEB  ! ... or through a named list
ip http authentication aaa exec-authorization WEBX   ! exec authorization of web logins (default "default")
line vty 0 4
 authorization exec VTYEXEC          ! named lists for SSH CLI sessions
 authorization commands 15 VTYCMD
 accounting exec VTYACCT
 accounting commands 15 VTYCMDACCT
```

Methods are tried left to right. **The next method is used only when the one before could
not answer** (every server of the group unreachable, timing out, or answering with an
error or a bad authenticator), never after a reject, as on IOS: a password the server
refuses is refused, even if a local user has it. `local` is the web UI's local users
(`username NAME [privilege N] secret ...`); for exec authorization of an SSH CLI session,
the `username NAME ssh` accounts and their `ssh privilege`.

| List | Methods allowed |
|---|---|
| `aaa authentication login` | `group G`, `local` |
| `aaa authentication ppp` | `group G` (RADIUS only), `local`, `none`: [PPP users](#ppp-users) |
| `aaa authorization network` | `group G` (RADIUS only), and for [PPP users](#ppp-users) `local`, `if-authenticated`, `none` |
| `aaa authorization exec` | `group G`, `local`, `if-authenticated`, `none` |
| `aaa authorization commands N` | `group G` (TACACS+ only), `local` (the session's level is at least N), `if-authenticated`, `none` |
| `aaa accounting exec` | `start-stop` or `stop-only`, then `group G` |
| `aaa accounting commands N` | `start-stop` or `stop-only`, then `group G` (TACACS+ only) |
| `aaa accounting network` | `start-stop` or `stop-only`, then `group G` (RADIUS only): [VPN clients](ipsec.md#accounting) and [PPP users](#ppp-users) |

A list that ends in a server group and has no fallback denies when the servers are
unreachable. That is the safe choice for command authorization, and the reason root is
never subject to AAA.

### Privilege levels

The level decides what a session may do (docs/system.md: 15 changes the router, lower
only looks):

- RADIUS: the Access-Accept's `Cisco-AVPair = "shell:priv-lvl=N"`, else `Service-Type`
  Administrative (15) or NAS-Prompt (1). RADIUS authorizes at login, so `group radius` in
  an exec authorization list answers only for a session RADIUS authenticated (the web UI);
  for an SSH CLI session it cannot answer and the next method is used.
- TACACS+: the `priv-lvl=N` argument of the exec authorization reply.
- A remote login with no level from either: 1 (read only), as on IOS.
- `local`: the user's configured level.

### Views

A server can put a login into a [parser view](roles.md) with `cli-view-name=NAME`: as
`Cisco-AVPair = "shell:cli-view-name=NAME"` from RADIUS, as an attribute of the exec authorization
from TACACS+. The view must be configured on the router: a login with an unknown view is
refused, and the log says so. In a view the privilege level has no meaning.

### Command authorization

Lines are authorized at the level IOS gives them: configuration-mode lines and exec
commands that change something at 15; `show` (except `show running-config`), `ping`,
`traceroute`, `terminal`, `exit` at 1. TACACS+ gets `service=shell cmd=WORD cmd-arg=...
cmd-arg=<cr>`. In configuration mode, `end`, `exit` and `do` are not commands (the command
after `do` is authorized as an exec command). A denied line prints
`% Command authorization failed.` and is not run.

The CLI is a client of the daemon, so the daemon enforces it too: a change (any POST)
from an SSH user's CLI session is refused unless it belongs to the line the daemon last
authorized for that session, and the session is bound to the CLI's process (SO_PEERCRED
user and process ID). Read-only requests are not re-checked, so level-1 command
authorization relies on the CLI asking. The SSH users' login shell is the CLI; they have
no other program to send requests with. A request from a group `bgprouter` member that is
not part of a CLI session (`bgprouter api`) is refused while AAA is on.

The web UI's changes are authorized one by one as `api POST /api/config` and so on.

### Accounting

Exec accounting sends a start record when a session begins and a stop record (with its
duration) when it ends: CLI exit, the CLI process dying, `clear line`, or a web session
left idle for 10 minutes. Command accounting sends a stop record per command, with the
line. Records go to the first server of the list that answers; accounting never delays or
refuses a session, and a record no server took is logged (`aaa: accounting record lost`).

RADIUS accounting (RFC 2866) carries Acct-Session-Id, User-Name, NAS-Identifier (the host
name), NAS-IP-Address, Calling-Station-Id (the client), Acct-Session-Time and
Acct-Terminate-Cause. TACACS+ records carry `task_id`, `start_time`/`stop_time`,
`elapsed_time`, `service=shell`, and for commands `priv-lvl` and `cmd`.

### Lockout

`aaa local authentication attempts max-fail N` locks a local user after N failed logins in
a row, until `clear aaa local user lockout username NAME` (or `all`); `show aaa local user
lockout` lists the counts. It applies to the `local` method of AAA logins. Root on the
console is not a local AAA user and is never locked out. VPN clients of the `local` method
are counted apart, as `vpn/NAME`. Independently, the web UI already
refuses a source address for a minute after 5 failed logins.

## PPP users

The [PPPoE server](configuration.md#pppoe-server-users-pools-and-limits) and the
[L2TP network server](l2tp.md) can ask RADIUS who may dial in and what each user gets. Off
until a list for PPP exists or a server names one.

```
aaa new-model
radius server RAD
 address ipv4 192.0.2.10 auth-port 1812 acct-port 1813
 key Replace-Me-1
aaa authentication ppp default group radius local       ! who may dial in
aaa authorization network default group radius local    ! what each user gets
aaa accounting network ACCT start-stop group radius
aaa accounting update periodic 15                       ! minutes
!
pppoe server eth1 10.20.0.1 pool SUBS
pppoe server eth1 ppp authentication chap               ! the default list
pppoe server eth1 ppp accounting ACCT
!
interface Virtual-Template1                             ! L2TP
 ppp authentication ms-chap-v2 chap VPN                 ! the list "aaa authentication ppp VPN"
 ppp authorization default
 ppp accounting ACCT
```

**Which servers use the lists.** All those without a list of their own, once
`aaa authentication ppp default` exists. Otherwise those that name a list. Then `pppd`'s secrets files
are no longer read for that server. A list that a server names and that is missing lets
nobody in; `show ppp all` says so. The other default lists switch nothing on: a router
with `aaa authorization network default` for switch ports keeps its PPP users as they were.

| List | Methods |
|---|---|
| `aaa authentication ppp` | `group G` (RADIUS), `local` (`username NAME password`), `none` (PAP and CHAP only: over MS-CHAPv2 the client wants proof that the server knows its password) |
| `aaa authorization network` | `group G`: what the server sent with its yes. `local`: the user's `aaa attribute list`; a user the router does not know goes on to the next method. `if-authenticated`, `none`: nothing of his own |
| `aaa accounting network` | as for [VPN clients](ipsec.md#accounting) |

The next method has its turn only when no server of the one before answers. A user whom the
server refuses is not looked up locally.

- **Without an authorization list** users get addresses from the server's pool, and what
  RADIUS sends beside its yes is not applied. (Class and the accounting interval are.)
- **With one**, each user needs a method that can speak for him. RADIUS can only speak for
  those it admitted: for `aaa authentication ppp default group radius local`, end the
  authorization list with `local` or `if-authenticated`, or the local users are refused. The
  log warns.

**When a server is down.** All methods together take at most 18 seconds, because a client
gives up soon after. The servers share that time. One that did not answer lately gets 3 seconds
if there is something to try after it. Then the next method decides, or the user is refused
and `show ppp all` says `no server answers`. Each login waits alone: the others go on.

### What a user can get

| RADIUS attribute | Effect |
|---|---|
| `Framed-IP-Address` | His address, also outside of the pool. 255.255.255.254: one of the pool |
| `Framed-Pool` | An address of this `ip local pool` |
| `Framed-IPv6-Prefix` | The /64 of the link, by router advertisement |
| `Framed-IPv6-Pool` | A /64 of this `ipv6 local pool` |
| `Delegated-IPv6-Prefix`, `Delegated-IPv6-Prefix-Pool` | The prefix that his router gets by DHCPv6 (/16 to /64). It is routed to him as long as he is connected |
| `Framed-Route`, `Framed-IPv6-Route` | Routes to him, `PREFIX [GATEWAY [METRIC]]`, up to 64. The gateway does not matter. A default route is refused |
| `MS-Primary-DNS-Server`, `MS-Secondary-DNS-Server`, `DNS-Server-IPv6-Address` | DNS servers in place of the server's |
| `Framed-MTU` | Lowers the MTU toward him; it never raises it |
| `Session-Timeout`, `Idle-Timeout` | In place of `ppp timeout`. Idle means that nothing comes from the user |
| `Cisco-AVPair = "ip:sub-qos-policy-in=NAME"`, `"ip:sub-qos-policy-out=NAME"` | [His speed](#speed): a `policy-map` of this router for what he sends (`in`) and what he gets (`out`) |
| `WISPr-Bandwidth-Max-Up`, `WISPr-Bandwidth-Max-Down` | His speed as plain rates in bit/s, at least 8000; 0 is no limit |
| `Class`, `Acct-Interim-Interval` | For the accounting |

- `Framed-Protocol` and `Service-Type`, if the server sends them, must be PPP and Framed.
- The IPv6 attributes need a server that gives out IPv6 (`ipv6 POOL`,
  `peer default ipv6 pool`). Elsewhere they are ignored.
- **Ignored**, and listed by `show ppp interface`: `Framed-Interface-Id` (the plugin of
  pppd cannot pass it on), `Framed-IPv6-Address`, `Filter-Id`, and Cisco's other AV pairs.
- An attribute that cannot be used (a malformed one, a pool that does not exist, the router's own address)
  refuses the user. He would otherwise be connected in another way than you meant.
- `aaa attribute list` gives a local user `addr`, `addr-pool`, `dns-servers`,
  `ipv6-dns-servers-addr`, `timeout`, `idletime`, `sub-qos-policy-in` and `sub-qos-policy-out`.

#### Speed

```
class-map match-any VOICE
 match dscp ef
policy-map GOLD-QUEUES
 class VOICE
  priority 1000
 class class-default
  fair-queue
policy-map GOLD                       ! what the user gets
 class class-default
  shape average 50000000
  service-policy GOLD-QUEUES
policy-map GOLD-UP                    ! what he sends
 class class-default
  police 10000000
```

The server names them with `ip:sub-qos-policy-out=GOLD` and `ip:sub-qos-policy-in=GOLD-UP`. Each
session gets queues of its own. The policies need no `service-policy` line.

- What a user gets can be shaped, queued, policed and marked. What he sends can be policed and
  marked, not queued. Match lines for VLANs, 802.1p and input interfaces are not possible, and
  percentages only below a class with `shape average`.
- **A plain rate** shapes what the user gets, with fair queues, and polices what he sends, with a
  burst of a quarter second. If there is a policy for the same direction, the rate is ignored.
- A policy that does not exist, or that a session cannot have, refuses the user.
- **Changing a policy-map changes the sessions that have it.** Their queues are built again, which drops
  what is in them. When the policy is removed, the sessions keep the speed they have, and
  `show ppp interface` says so under `Speed problem`.
- If the kernel refuses the queues, the session goes on **without a limit**. The log warns,
  `Speed problem` has the reason, and the router tries again every 30 seconds.
- **Next to queues for received traffic:** what came in on a port with an
  [input policy with queues](qos.md#shaping-received-traffic) does not meet the classes, `police` and `set` of the policy
  for what the user gets, because the kernel skips the session's egress hook for such packets. They wait in the queue
  of `class-default`, so a rate around the classes and a plain rate hold. `show ppp interface`
  names the port under `Speed note`. Give the uplink an input policy without queues if the
  sessions need their classes.
- `show policy-map interface` lists only `service-policy` lines. The counters of a session are in
  `nft list table netdev bgprouter_sq_DEVICE` and `tc -s class show dev DEVICE`.

**Addresses that are taken.** An address, prefix or delegated prefix is in one session at a
time. A user who dials in again takes his own address over, and his old session ends. If the pool
gave a user's own address to somebody else, that session ends. If it is the own address of
two users, the second one is refused. The router remembers whose own an address was, and
the pool does not give it to others until the router restarts.

**Routes.** `Framed-Route` and the delegated prefix are in the routing table with the code `U`,
in the VRF of the session. `redistribute static` announces them, as on IOS. The user's address
itself is a connected route.

### Accounting and changes by the server

Records go through the same queue as those of [VPN clients](ipsec.md#accounting): nobody
waits for the accounting server, and records are kept and repeated until it answers. They have the
addresses and prefixes, the port (`NAS-Port-Id` is the port or `vtemplateN`, `NAS-Port` the number of the
session there), the MAC address or the L2TP peer in `Calling-Station-Id`, and the counters.

`aaa server radius dynamic-author` ([dot1x.md](dot1x.md)) takes requests about PPP users
too. Name the session by `Acct-Session-Id`, `User-Name`, `Framed-IP-Address`, `Framed-IPv6-Prefix`,
`Delegated-IPv6-Prefix` or `Calling-Station-Id`. `NAS-Port` and `NAS-Port-Id` can narrow it.

- **Disconnect-Request** ends the session.
- **CoA-Request** with `Session-Timeout` or `Idle-Timeout` changes the limit, counted from
  now. Zero removes it. It needs an authorization list.
- **CoA-Request** with one of the speed attributes changes that direction, at once. It needs an authorization list
  too. A speed that is not possible is refused (error 407), and nothing of the request applies.
- A request that fits several sessions is refused (error 508).

### How it works

pppd speaks PPP. Its own plugin `radius.so` (Alpine's `ppp-radius`) hands over what the user
proved, but not to your RADIUS server: it asks the router's daemon, on a UDP port of 127.0.0.1
that is open per PPPoE server or template. The daemon runs the lists, talks to the real server and
answers the plugin with an address or a refusal.

- The plugin is the only way out of pppd for PAP, CHAP and MS-CHAPv2 without code in C.
- Your servers' keys are in no file. The plugin's files have a random secret that is new at
  each start and good for this port only (`/tmp/bgprouter-ppp-*`, mode 0600).
- The plugin alone, asking your server itself, could not fall back to local users, use a VRF, check the
  Message-Authenticator, remember a dead server, give out IPv6 or take requests. It
  would also stop pppd whenever the accounting server is slow.
- The daemon hangs a session up when its time is over. pppd's own `idle` and `maxconnect` are not used,
  so the server can change them.
- The plugin looks up the router's own host name for each request. If `/etc/hosts` has no IPv4
  address for it, the router adds a marked line `127.0.1.1 NAME`, and removes it again when
  no server needs it. Without it every login would wait for the name servers.
- PAP passwords are limited to 48 characters by the plugin.
- When the daemon stops, all PPP sessions end, as without AAA.

Under [VPP](vpp.md) nothing changes: PPPoE ports and L2TP sessions are the kernel's there, and
the routes to users go through the door.

| Command | Shows |
|---|---|
| `show ppp all` | Servers with their lists, sessions, the last 32 refused logins with the reason |
| `show ppp interface DEV`, `show ppp username NAME` | One session: addresses, routes, limits, counters, accounting, ignored attributes |

`/api/ppp/sessions` has the same, with what a program needs that applies a policy to subscribers.
Lab: `bash lab/test.sh ppp-radius`
([operations.md](operations.md#radius-for-ppp-users-lab)).

## Security of the protocols

- RADIUS hides the password with the shared secret (RFC 2865) and signs answers with MD5.
  Against BlastRADIUS (CVE-2024-3596) every Access-Request carries a Message-Authenticator
  (HMAC-MD5, RFC 3579) as its first attribute, and **an answer without a valid
  Message-Authenticator is discarded**: the server counts as unavailable (`show aaa
  servers`: `last error: ... no Message-Authenticator`). FreeRADIUS 3.0.27 / 3.2.5 and
  later send it. Use long random keys.
- TACACS+ obfuscates the body with MD5 of the key (RFC 8907). That hides it from a casual
  observer only: RFC 8907 asks for a protected network. Put the servers in a management
  VRF or behind a tunnel.
- A wrong key looks like a server that does not answer (RADIUS) or answers garbage
  (TACACS+): the next server or method is used, and `show aaa servers` shows the error.

The firewall needs no rule for AAA: the router opens the connections, and the answers are
replies to them (`ct state established`).

## Management VRF for SSH

```
vrf definition mgmt
interface eth3
 vrf forwarding mgmt
 ip address 192.0.2.1 255.255.255.0
ip ssh server
ip ssh server vrf mgmt
```

sshd then listens only in VRF `mgmt` (`ListenAddress 0.0.0.0 rdomain mgmt` and
`ListenAddress :: rdomain mgmt`: OpenSSH binds its sockets to the VRF device). The router
runs with `net.ipv4.tcp_l3mdev_accept=1`, so without the VRF sshd answers on every
interface of every VRF; with it, only on the VRF's interfaces. `ip ssh listen-address`
still narrows the addresses. When the VRF device is created anew, sshd is restarted with
it; established sessions stay. `line vty` access classes keep working. Repeat the line for
more VRFs, and use `vrf default` for the global table
([Services in VRFs](system.md#services-in-vrfs)).

The rest of the management plane already has VRF and source settings, and these are
consistent with the AAA groups:

| Service | VRF | Source |
|---|---|---|
| SSH | `ip ssh server vrf V`, repeatable | `ip ssh listen-address A` |
| Web UI | `ip http vrf V`, repeatable | the listen address |
| DNS forwarder | `ip dns server vrf V`, repeatable | `ip dns listen ...` |
| NTP server | `ntp vrf V`, repeatable | the address asked |
| SNMP agent | `snmp-server vrf V`, repeatable | the address asked |
| TFTP server | `tftp-server vrf V`, repeatable | the address asked |
| IP SLA responder | `ip sla responder vrf V`, repeatable | the address asked |
| RADIUS, TACACS+ | `ip vrf forwarding V` in the server group | `ip radius\|tacacs source-interface IF` (group or global) |
| Syslog | `logging host A vrf V` | `logging source-interface IF` |
| NTP client | `ntp server vrf V A` | `ntp source IF`, `source IF` per server |
| SNMP traps | `snmp-server host A vrf V ...` | `snmp-server trap-source IF` |

## Sessions

`show users` lists every management session: CLI sessions on the console or over SSH
(`con N`, `vty N`) and web UI logins (`http N`), with user, client address, idle time,
privilege and how the user was authenticated; `*` marks your own.

```
router# show users
   Line    User   From         Idle      Priv  Authenticated by
*  con 0   root   -            00:00:00  15    root
   http 0  alice  192.0.2.50   00:01:12  15    group RADS (RAD1)
   vty 0   ops    192.0.2.77   00:00:03  1     ssh
router# clear line vty 0
[OK] 1 session(s) cleared
router# clear users alice
```

`clear line vty|con|http N` ends one session, `clear users NAME` all of a user's.
A CLI session is ended by hanging up its process (SIGHUP), as a dropped line would; a web
session is forgotten and the browser is asked for the password again on its next
request. Both send an accounting stop. Clearing needs privilege 15.

## Show commands

| Command | Shows |
|---|---|
| `show users` | Management sessions |
| `show aaa servers` | Each RADIUS and TACACS+ server: requests, accepts, rejects, timeouts, errors, accounting requests and responses, last answer and round trip, last error; `% not used` when its address or key is missing |
| `show aaa local user lockout` | Local users with failed logins, and whether they are locked |

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `aaa: server is not used` (WARN), `show aaa servers` says `% not used: no key` | `radius server` or `tacacs server` without its `address` or `key` line. |
| Every web login fails, `show aaa servers` shows timeouts | The servers are unreachable: wrong address, VRF or source interface (`ip vrf forwarding`, `ip radius source-interface`), or the server does not know the router as a client. With `local` at the end of the list, local web users still log in. |
| RADIUS logins fail, last error `no Message-Authenticator` | The server is too old to sign its answers (BlastRADIUS). Upgrade it (FreeRADIUS 3.0.27 or later); the router does not accept unsigned answers. |
| Last error `failed its authenticator check` (RADIUS) or `garbled reply` (TACACS+) | The key differs between the router and the server. |
| An SSH user's CLI exits at once with `% authorization failed` | Exec authorization refused the user (the TACACS+ server does not know them, or `local` and the user is not an SSH account). |
| Every line prints `% Command authorization failed.` | The command list's servers refuse, or are down and the list has no fallback. Log in as root on the console (never subject to AAA) and add `none` or `local` at the end of the list, or fix the servers. |
| PPP: every user is refused, `show ppp all` says `nobody is admitted` | The server names a list that does not exist, or `aaa new-model` is missing. |
| PPP: `no server answers` | As for logins: address, VRF, source interface, key. Add `local` to `aaa authentication ppp` for a way in while the server is down. |
| PPP: `aaa authorization network ... has no method for a user whom method local admitted` | End the list with `local` or `if-authenticated`. |
| PPP: `what the server grants cannot be used` | The reason names the attribute. Correct the user on the RADIUS server. |
| PPP: `the speed of the user: no policy-map X` | The server names a policy-map that this router does not have. Names are case sensitive. |
| PPP: a user is too fast | `show ppp interface DEVICE`: without `Speed to him` the server sent none, or there is no authorization list. `Speed problem` says why the kernel does not have it. |
| PPP: `the RADIUS server ... sent no MS-CHAP2-Success` | The server accepted the user without checking MS-CHAPv2 itself: its MS-CHAP module is off. |
| PPP: `the pppd of ... is not found` | The daemon and pppd do not see the same `/run`. |
| `pppd has no plugin radius.so` | Install the package `ppp-radius`; the images have it. |
| Locked out completely | Root on the console: `bgprouter cli`, then `clear aaa local user lockout all`, or in `configure terminal` end the offending list with `none` or `local` (`aaa authorization commands 15 default group TACS none`). `no aaa new-model` alone is refused while method lists exist; remove them too. |
| SSH no longer answers after `ip ssh server vrf` | It answers only on the VRF's interfaces now. Connect through one of them, or remove the line from the console. |
| `bgprouter api` refused as a `bgprouter` group member | While AAA is on, only CLI sessions may use the socket (they carry the session); root may always. |

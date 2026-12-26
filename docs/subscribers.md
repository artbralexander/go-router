# Subscriber sessions on Ethernet (IPoE)

`ip subscriber` closes an interface to every host that a RADIUS server has not admitted. Each
host becomes a session with its own speed, access list, time limits and accounting, as a PPPoE
user has, but over plain Ethernet: the host needs no login and no software. It is what an
access provider, a hotel or a landlord uses to give each customer what he pays for. The
commands are those of the Intelligent Services Gateway (ISG) of IOS XE.

Nothing of this is on by default.

- [Quick start](#quick-start)
- [What begins a session](#what-begins-a-session)
- [Commands](#commands)
- [What the RADIUS server may send](#what-the-radius-server-may-send)
- [Speed](#speed)
- [Requests from the server: CoA and Disconnect](#requests-from-the-server-coa-and-disconnect)
- [Accounting](#accounting)
- [When a session ends](#when-a-session-ends)
- [Floods and forged addresses](#floods-and-forged-addresses)
- [When the router stops or restarts](#when-the-router-stops-or-restarts)
- [Show and clear](#show-and-clear)
- [Differences from IOS, and limits](#differences-from-ios-and-limits)
- [How it works](#how-it-works)

## Quick start

Customers on `eth1` get their address from the router's DHCP server; the RADIUS server at
192.0.2.10 knows them by their MAC address:

```
aaa new-model
radius server RAD1
 address ipv4 192.0.2.10
 key s3cret
!
aaa authorization network AUTHOR group radius
aaa accounting network default start-stop group radius
aaa accounting update periodic 15
!
policy-map type control CUSTOMERS
 class type control always event session-start
  10 authorize aaa list AUTHOR password lanpass identifier mac-address
!
ip dhcp pool CUSTOMERS
 network 10.20.0.0 255.255.255.0
 default-router 10.20.0.1
!
interface eth1
 ip address 10.20.0.1 255.255.255.0
 service-policy type control CUSTOMERS
 ip subscriber l2-connected
  initiator dhcp
```

The matching FreeRADIUS entry (`mods-config/files/authorize`): the user name is the MAC address
as IOS writes it, the password is the one of the `authorize` line.

```
0200.0000.0011  Cleartext-Password := "lanpass"
                WISPr-Bandwidth-Max-Down = 50000000,
                WISPr-Bandwidth-Max-Up = 10000000,
                Session-Timeout = 86400
```

**Before you turn it on: the interface closes at once**, for hosts that use it at that moment
too, and for the router's own services. SSH, the web UI, DNS and ping on this interface work only
for hosts with a session. If you manage the router through it, you lock yourself out: use another
interface, or a [confirmed commit](config-management.md), which takes the change back when you do
not come back. `show subscriber interface` says plainly which interfaces are closed.

## What begins a session

| Command | A session is | It begins with |
|---|---|---|
| `ip subscriber l2-connected`, `initiator dhcp` | a MAC address | a DHCP request that this router serves (a pool) or relays (`ip helper-address`). The host may only use the address that DHCP gives it |
| `ip subscriber l2-connected`, `initiator unclassified mac-address` | a MAC address | any packet: ARP, neighbor discovery, IPv4 or IPv6. For hosts with a fixed address |
| `ip subscriber routed`, `initiator unclassified ip-address` | an IPv4 address or an IPv6 /64 | the first IP packet. For hosts behind another router, whose MAC addresses this router does not see |

- Both initiators of `l2-connected` may be given; a host gets in by whichever it does first.
- **A host without a session gets no answer**: no ARP reply, no ICMP error, no reset. The same
  goes for one that the server refused. It only hears what goes to everybody on the link, such
  as router advertisements and ARP requests.
- ARP and neighbor discovery of an unknown host count as its first packet, for it cannot send
  anything else before it knows the gateway. When the server admits it, the router makes itself
  known to the host at once, so the host does not wait for its next try.
- **IPv6** works on `l2-connected` interfaces: a session has all IPv6 addresses that its host
  uses (up to 16 addresses in total). DHCPv6 requests do not begin a session here: give the interface
  `initiator unclassified mac-address` too, or let the host begin with IPv4.
- An IPv4 address must be in a network of the interface. With `initiator dhcp` alone, a host has
  no IPv4 address besides its lease.

## Commands

| Command | Meaning |
|---|---|
| `ip subscriber l2-connected\|routed` (interface) | Closes the interface, and opens the block with the initiators |
| ` initiator dhcp`, ` initiator unclassified mac-address`, ` initiator unclassified ip-address` | See above. At least one is needed |
| `service-policy type control NAME` (interface) | The control policy that says how a session is authorized |
| `policy-map type control NAME` | A control policy |
| ` class type control always event session-start` | What to do with a new session |
| `  N authorize [aaa [list LIST] [password WORD]] identifier ID` | Ask the servers of `aaa authorization network LIST` (default: `default`), with the password `WORD` (default: `cisco`) |

`ID` is the user name:

| `identifier` | User name | For |
|---|---|---|
| `mac-address` | `0200.0000.0011` | `l2-connected` |
| `source-ip-address` | `10.77.0.130`, or an IPv6 /64 | `routed`; `l2-connected` with `unclassified mac-address` |
| `remote-id`, `circuit-id` | the text (or else the hex digits) that a relay agent put in DHCP option 82 | `initiator dhcp` |

**The first line whose identifier the host has is used**, in the order of the numbers. So `10
... identifier remote-id` and `20 ... identifier mac-address` ask for the line of the access
switch when it is known, and for the MAC address otherwise. A refusal is final: the next line is not tried.

**Option 82 is only worth something when the access switch sets it.** A host can write the option
itself. Let the switch in front remove or replace what hosts send, as switches with DHCP snooping do.

The method list may name server groups, `local` (users of `username NAME`, with the attributes
of their `aaa attribute list`, [aaa.md](aaa.md)) and `none` (everybody gets in).

**Something missing or not supported never opens the interface.** Without a control policy, a
method list or an initiator that works, the interface is closed and nobody is admitted;
`show subscriber interface` and the log name what is missing. Other events, classes and
actions of IOS control policies are kept in the configuration, do nothing, and are listed there too.

`ip subscriber` works on physical ports, port-channels, 802.1Q subinterfaces (`eth1.100`) and VLAN
interfaces (`interface vlan 20`). It does nothing on a tunnel, on a member of the switch or
of a port-channel, or on a port with [802.1X](dot1x.md): the interface is then not closed, and
`show subscriber interface` says why.

## What the RADIUS server may send

| Attribute | Effect |
|---|---|
| `Framed-IP-Address` | The host's IPv4 address: the DHCP server gives it this one, a host with a fixed address must have it |
| `Framed-Pool`, `ip:addr-pool=NAME` | An address of `ip local pool NAME` |
| `Framed-Route` | A network behind the host, `l2-connected`: goes to the routing table (code `U`), and the host may send from it |
| `Filter-Id = "NAME"` or `"NAME.in"` | An access list of this router for what the host sends, [extended or IPv6](firewall.md) |
| Speed attributes | See [below](#speed) |
| `Session-Timeout`, `Idle-Timeout` | Seconds until the session ends; seconds without a packet from the host |
| `Acct-Interim-Interval` | Interval of the accounting records, without `aaa accounting update periodic` |
| `Class` | Goes into every accounting record |

What a session cannot have refuses the host instead of admitting it with less protection: a
Filter-Id without such a list, a policy that does not exist, an address outside the
interface's networks or one that another session has. Attributes without a meaning here (`Framed-MTU`,
DNS servers, IPv6 prefixes) are ignored, logged once and listed in `show subscriber session detail`.

With a DHCP relay the other server gives the address; `Framed-IP-Address` and `Framed-Pool` are
then ignored.

## Speed

The same attributes as for PPP users ([qos.md](qos.md#speed-of-single-users)):
`WISPr-Bandwidth-Max-Down` and `-Up`, `ip:sub-qos-policy-out=NAME` and `-in=NAME`, and the other
spellings listed there.

- What goes to the host is **queued**: the session has a class of its own with fq_codel. When the
  interface has a `service-policy output` itself, or the kernel refuses the queue, it is **policed**. `show subscriber session
  detail` says which.
- What comes from the host is policed.

**A session has one rate per direction.** With thousands of sessions a tree of classes for each is too
much, so a policy-map counts as follows:

| The policy-map has | The session gets |
|---|---|
| only `class-default` with `shape average` or `police cir` | that rate |
| more classes, markings, or a two-rate policer | the closest single rate: the most that the policy lets through in total. The session and the log say so |
| more than that, and no total (a class without a limit) | no speed limit. The session and the log say so |

A changed policy-map changes the running sessions. If the policy is removed they keep the
speed they have. Sessions of PPP users are not limited to one rate.

## Requests from the server: CoA and Disconnect

`aaa server radius dynamic-author` ([dot1x.md](dot1x.md#requests-from-the-server-coa-and-disconnect))
serves these sessions, too. A request names the session with `Acct-Session-Id`, `User-Name`,
`Calling-Station-Id` or `Framed-IP-Address`; if it names several of these, all must fit.

- **Disconnect-Request** ends the session. The host may begin another one at once: change the
  server's entry first.
- **CoA-Request** changes speed, `Filter-Id`, `Session-Timeout` and `Idle-Timeout`, from now on.
  All of it applies or nothing: an unknown list or policy is refused.

## Accounting

`aaa accounting network default start-stop group G` sends a Start when the session has its first
address, interim records and a Stop, with `NAS-Port-Type = Ethernet`, `NAS-Port-Id` (the
interface), `Calling-Station-Id` (the MAC address or the routed address), addresses and counters.

- The octets are those of IP packets, without the Ethernet header.
- **A Stop is not lost.** It is kept in a file until a server has taken it, also when the program
  restarts in between.
- **After a boot of the system the router sends Accounting-On** to the servers of the list, before any
  other record, so that they close the sessions that ended with the power. It is sent only when
  an interface has `ip subscriber`, and only at a boot: after a mere restart of the program the
  sessions still exist. While the servers do not answer, records wait for up to a minute.
- After a crash of the program (not after an orderly restart) up to a minute of a session's
  counters can be missing.

## When a session ends

| Reason | `Acct-Terminate-Cause` |
|---|---|
| The DHCP lease ran out | Lost-Carrier |
| The host released its address | User-Request |
| 90 seconds without an address after the login | User-Error (there is no record: the session never began) |
| `Session-Timeout`, `Idle-Timeout` | Session-Timeout, Idle-Timeout |
| Disconnect-Request, `clear subscriber session`, a changed configuration | Admin-Reset |
| The interface is gone | Lost-Carrier |
| A reboot | Admin-Reboot, or Accounting-On when `/run` is in memory, as in our images |

**Give hosts that begin without DHCP an `Idle-Timeout`.** Nothing else tells the router that such a host was
switched off, and its session would stay, and be charged, until somebody ends it. An interface
that goes down ends nothing: the hosts are often behind a switch, and only the time limits count.

## Floods and forged addresses

- **An address belongs to the session that has it**, until that session ends. Another MAC address that uses it
  does not take it over, whether by a forged ARP or with a fixed address equal to a DHCP lease. The attempt is
  in the notes of the session and in the log. The DHCP server does not offer addresses that a session has.
- The router's own addresses and the virtual ones of VRRP and HSRP can never be a host's.
- In a DHCP request the client's hardware address must be that of the Ethernet frame.
- **Each second, 64 unknown hosts of an interface are looked at.** Beyond that, a host is looked at
  only when it comes a second time within 30 seconds, 192 per second. Invented addresses do not come back, real
  hosts do: during a flood a host gets in after its second or third try. Hosts with a session are not affected.
- At most 512 logins wait for a server, 256 per interface; the log has at most 20 refusals per
  minute, and then their number.
- A refused host is left alone for 60 seconds, or for 10 if no server answered. After you corrected
  its entry, `clear subscriber session identifier mac-address` lets it try at once.
- What hosts of one switch send to each other never comes to the router. A host there can still answer for the
  gateway's address and take its neighbors' traffic to itself: separate the hosts on the access switch (private
  VLANs, port isolation), or let it inspect ARP ([lan-guard.md](lan-guard.md)).

A MAC address is no proof: whoever copies one, while its owner is away, is that customer. Where that matters,
have the access switch bind addresses to ports, use option 82, or use [802.1X](dot1x.md).

## When the router stops or restarts

- **While the program restarts, sessions go on** with speed, access list and counters, and no new
  host gets in. Afterwards they are the same sessions, without a new login.
- **After 120 seconds without the program the interface closes by itself**, for everybody. A
  crashed program is started again within seconds, so this happens only when it cannot start.
- After a reboot every host begins again. DHCP clients do that when their lease is half over,
  or when their link goes down and up: choose short leases (an hour or less).
- **With VRRP or HSRP the other router does not know the sessions.** With `initiator dhcp` alone, hosts have no
  access after a takeover until they ask DHCP again. Add `initiator unclassified mac-address`, so that their next
  packet is enough; `show subscriber interface` and the log remind you.

## Show and clear

```
router# show subscriber session
Current Subscriber Information: Total sessions 2

Type  Interface          Host                 User                     Address                  Up for
IP    eth1               0200.0000.0011       0200.0000.0011           10.20.0.11               1h12m5s
PPP   ppp0               0200.0000.0044       alice                    10.8.0.10                3m2s

Refused lately:
  Dec 25 12:00:01  eth1 0200.0000.0066: refused by the RADIUS server RAD1
```

`show subscriber session detail` has addresses, routes, speed, limits, counters and notes of every session;
`show subscriber session identifier mac-address|source-ip-address|authenticated-username X` one of them; `show subscriber
interface` which interfaces are closed, and what is missing or does nothing. `clear subscriber session all`,
`identifier ...` and `interface IF` end sessions. The API has the same at `/api/subscribers`.

## Differences from IOS, and limits

- **The control policy is only the authorization of new sessions.** Not supported: other events (`session-restart`,
  `account-logon`, `timed-policy-expiry`), `class-map type control`, `service-policy type service`,
  `policy-map type service` and activating services by name, accounting per service, prepaid, `authenticate`.
- No web login (captive portal, L4 redirect) and no port-bundle host key.
- `initiator dhcp class-aware` is accepted and chooses no class. `initiator radius-proxy`, `static` and others do nothing.
- A session stays in the VRF of its interface.
- No access lists from the server itself (`ip:inacl#`), only lists by name, and only for what the host sends.
- No synchronisation of sessions between two routers.
- **At most 16384 sessions** on all interfaces together. PPP sessions do not count. Measured were 5000, not more
  (`bash lab/subscriber/verify.sh scale`): one l2-connected interface, a speed in both directions and accounting
  with interim records every minute for each session, FreeRADIUS beside it; a virtual machine with 28 processors
  of a Xeon E5-2697 v4, busy with other work, Linux 6.12, virtual Ethernet, no hardware port:

  | What | Measured |
  |---|---|
  | 5000 hosts come at once, until the last is in | 26 s; the limits against floods set the pace |
  | Memory of the program | 130 MB, 66 MB of it without sessions |
  | Its processor time at rest | 1 % of one processor |
  | Forwarded from all hosts, one sender | 68000 packets per second of 64 octets, 67000 of 1442: all that the sender sent, so the limit is higher |
  | The program is killed and started | all 5000 sessions taken over, 5 s |
  | All sessions ended at once | 2 s, and 6 s more until the server had each Stop |
- **Forwarding is not accelerated on VLAN interfaces and subinterfaces with subscribers**: the
  [flowtable](firewall-acceleration.md) works on the port below them, where a shortcut would go past the
  programs. On physical ports it is used, except for hardware offload, which is off everywhere as
  soon as one interface has subscribers.
- **On [VPP](vpp.md)** the interface runs in kernel mode (reason `subscriber sessions`).

## How it works

Two eBPF programs per interface, at the kernel's tc ingress and egress, pass only what belongs to a
session; `subscriber_bpf.go` describes them and their maps. They look up the sender's MAC address and
then its IP address, count, police, and mark what the access list has to judge.

- **Closed is what the kernel does without the daemon.** An interface without an entry in the map passes nothing.
  An entry is good until a time that the daemon moves ahead every few seconds. A new device, or one that is made again, stays down until its programs are attached.
- **Unknown hosts** go into a map that the daemon empties ten times a second. The limits against floods are in the program: a flood does not reach the daemon.
- **DHCP requests** pass the program so that the DHCP server or relay agent hears them. It asks the subscriber engine first, which answers *not
  now*, asks the RADIUS server, and hands the same request in again when the host is admitted. The client does not notice the login.
- **The addresses** are in a prefix map with the session's number. The router's own are in it too, marked, so that nobody can claim them.
- **Access lists** are chains in the table `netdev bgprouter_ipoe`, one per list whatever the number of sessions. The
  program says by the packet's priority which chain has to judge it.
- **Queues** are classes of one HTB tree per interface (`4242:`), with the session's number as the class. Until tc has made the class, the program polices.
- **A session's Start** leaves only when the file with the session (`/run/bgprouter/subscribers.json`) is written, so no
  server can have a session open that nobody will close.

Lab: `bash lab/test.sh management:subscriber` ([operations.md](operations.md#subscriber-sessions-lab)).

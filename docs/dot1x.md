# Port access control: 802.1X and MAC authentication

A port with access control passes nothing until the host behind it has authenticated at a
RADIUS server: with IEEE 802.1X (a user name and password, or a certificate), or, for
devices that cannot do that, with its MAC address (MAC authentication bypass, MAB). The
server decides who gets in, and may name the VLAN and the access list for the host. The
commands are those of the authentication manager of IOS.

Nothing of this is on by default, and it works on physical ports: access ports of the
switch, ports of a bridge group, and routed ports.

- [Quick start](#quick-start)
- [What happens on a port](#what-happens-on-a-port)
- [Commands](#commands)
- [What the RADIUS server may send](#what-the-radius-server-may-send)
- [Requests from the server: CoA and Disconnect](#requests-from-the-server-coa-and-disconnect)
- [Accounting](#accounting)
- [When the router stops or restarts](#when-the-router-stops-or-restarts)
- [With port security and the LAN guard](#with-port-security-and-the-lan-guard)
- [From an IBNS 2.0 policy](#from-an-ibns-20-policy)
- [The router logs in itself](#the-router-logs-in-itself)
- [Show and clear](#show-and-clear)
- [Differences from IOS, and limits](#differences-from-ios-and-limits)
- [How it works](#how-it-works)

## Quick start

A RADIUS server at 192.0.2.10; hosts on `eth2` log in with 802.1X, a printer without it is
let in by its MAC address, and everything else ends up in the guest VLAN 99:

```
aaa new-model
radius server RAD1
 address ipv4 192.0.2.10
 key s3cret
!
aaa authentication dot1x default group radius
aaa authorization network default group radius
aaa accounting dot1x default start-stop group radius
!
dot1x system-auth-control
!
vlan 10
vlan 99
interface eth2
 switchport mode access
 switchport access vlan 10
 authentication port-control auto
 authentication event no-response action authorize vlan 99
 dot1x pae authenticator
 dot1x timeout tx-period 7
 mab
```

Four things are needed, and `show dot1x` names the one that is missing: the method list,
`dot1x system-auth-control`, `authentication port-control auto` on the port, and a method
on it (`dot1x pae authenticator`, `mab`, or both).

The matching FreeRADIUS entries (`mods-config/files/authorize`): MAB sends the MAC address
in lower case without separators as user name and password.

```
alice           Cleartext-Password := "wonderland"
                Tunnel-Type = VLAN, Tunnel-Medium-Type = IEEE-802,
                Tunnel-Private-Group-Id = "10"
020000000109    Cleartext-Password := "020000000109"
```

**Before you turn it on:** do not control the port you manage the router through, and test
with one port. `authentication open` lets everybody through while the sessions, the server's
answers and the log show who would have been refused.

## What happens on a port

1. The link comes up. The port is closed in both directions, for everything except EAPOL,
   the protocol of 802.1X, which only the router itself hears and sends. As on IOS, what the
   router itself says to the device on the wire also leaves a closed port, and is heard on
   it, if it is configured: spanning tree, LLDP, CDP and UDLD. A telephone learns its voice
   VLAN that way.
2. The router asks for an identity, or the host asks to be asked. What the two sides of the
   login say to each other passes through the router to the RADIUS server unread, so every
   EAP method works (EAP-TLS, PEAP, TTLS, ...).
3. A host that does not answer (after `max-reauth-req` + 1 requests, `tx-period` seconds
   apart: 90 seconds with the defaults) goes on to MAB. The router needs to see one frame of
   it for that.
4. The server accepts: the port opens **for this MAC address**, in the VLAN and with the
   access list the server named. Other hosts on the same port stay out, or authenticate on
   their own, as the host mode says.
5. The server rejects: nothing opens. The router tries again after `quiet-period`.
6. The session ends when the link goes down, when the host logs off, at the server's word,
   or when a timer says so.

## Commands

### Global

| Command | Effect |
|---|---|
| `dot1x system-auth-control` | Turns 802.1X on. Without it `dot1x pae authenticator` does nothing, as on IOS: a port with `port-control auto` is then **open**, unless it also has `mab`. |
| `dot1x critical eapol` | Sends EAP-Success to hosts that are let in because no server answers. |
| `dot1x guest-vlan supplicant` | Hosts that have spoken 802.1X and then stay silent may get into the guest VLAN too. Without it a port whose hosts speak 802.1X has no guests until its link goes down. |
| `authentication critical recovery delay MS` | When a RADIUS server is back, let the critical hosts authenticate again one after the other, this many milliseconds apart (1-10000), instead of each as soon as it notices. For `event server alive action reinitialize`. |
| `aaa authentication dot1x default group radius\|NAME ...` | The servers that decide. Without it no host gets in. Up to four groups; the next one is asked when no server of the one before answers. TACACS+ and `local` cannot carry EAP. |
| `aaa authorization network default group radius\|NAME` | Follow the VLAN and the access list in the server's answer. **Without it they are ignored**, as on IOS, and a warning is logged. |
| `aaa accounting dot1x default start-stop\|stop-only group radius\|NAME` | Accounting records for the sessions. |
| `aaa accounting update [newinfo] [periodic MINUTES]` | Interim records. |
| `aaa server radius dynamic-author` | [Requests from the server](#requests-from-the-server-coa-and-disconnect). |

Servers and groups are those of [AAA](aaa.md#servers), including `ip vrf forwarding` and
the source interface of a group.

### On an interface

| Command | Effect |
|---|---|
| `authentication port-control auto\|force-authorized\|force-unauthorized` | `auto`: closed until a host authenticates. `force-authorized` (the default): open. `force-unauthorized`: closed for everybody. |
| `dot1x pae authenticator` | Offer 802.1X. |
| `mab` | Offer MAC authentication bypass. |
| `authentication host-mode MODE` | See [below](#host-modes). |
| `authentication open` | Everything passes before authentication too; the access list of the server applies to a host once it has one. For testing, or with an access list on the port ([below](#access-before-the-login)). |
| `authentication order dot1x\|mab ...` | Which method is tried first (default: `dot1x mab`). |
| `authentication priority dot1x\|mab ...` | Which method may replace the other for a host that is already in (default: the order). With `order mab dot1x` and `priority dot1x mab` a host gets in fast by its address and is upgraded when it starts 802.1X. |
| `authentication control-direction both\|in` | `in`: what the network sends to the port passes before authentication too, for example to wake a sleeping PC. |
| `authentication violation shutdown\|restrict\|protect\|replace` | What a host too many does: [err-disables](switching.md#err-disabled-ports) the port, cause `security-violation` (the default), is refused and logged, is refused, or replaces the host that is there. |
| `authentication periodic` | Authenticate again from time to time. The host keeps its access meanwhile. |
| `authentication timer reauthenticate SECONDS\|server` | How often (default 3600). `server`: the Session-Timeout of the answer; with Termination-Action `RADIUS-Request` the host authenticates again then, otherwise the session ends. |
| `authentication timer inactivity SECONDS\|server` | End a session after this time without a frame from the host. `server`: the Idle-Timeout of the answer. |
| `authentication timer restart SECONDS` | When to try a host again that no method let in (default 60). |
| `authentication event fail [retry N] action authorize vlan ID` | The auth-fail VLAN, for hosts the server rejected N + 1 times (default N: 2). |
| `authentication event fail [retry N] action next-method` | After a rejected 802.1X login, try MAB. |
| `authentication event no-response action authorize vlan ID` | The guest VLAN, for hosts that do not speak 802.1X and that MAB, if it is on, does not know. |
| `authentication event server dead action authorize [vlan ID]` | Let hosts in when no RADIUS server answers (critical authentication), in this VLAN or the port's own. |
| `authentication event server dead action authorize voice` | The same for devices that send in the voice VLAN. |
| `authentication event server dead action reinitialize vlan ID` | Hosts that **are** in go to this VLAN as well when no RADIUS server answers. The router finds out when any host has to be asked about; then the hosts of every port with this line move at once, and lose the access list the server gave them. Voice devices stay as they are. Without this line a host that is in keeps its access until the servers are back. Hosts that come new need `action authorize` too. |
| `authentication event server alive action reinitialize` | Authenticate the critical hosts when a server answers again. The router asks every 30 seconds. |
| `dot1x timeout tx-period SECONDS` | Between identity requests (default 30). |
| `dot1x timeout quiet-period SECONDS` | Pause after a rejected login (default 60). |
| `dot1x timeout supp-timeout SECONDS` | For the host's answer to a request of the server (default 30). |
| `dot1x timeout server-timeout SECONDS` | For the servers' answer (default: the timeouts and retries of the servers). |
| `dot1x max-req N` | Repetitions of a request of the server to the host (default 2). |
| `dot1x max-reauth-req N` | Repetitions of the identity request (default 2). |

The guest, auth-fail and critical VLANs need `switchport mode access`.

An err-disabled port comes back with `clear errdisable interface IF`,
`clear authentication sessions interface IF`, `shutdown` and `no shutdown`, or by itself
after `errdisable recovery cause security-violation`; `show interfaces status err-disabled`
lists it.

### Host modes

| Mode | Who gets in |
|---|---|
| `single-host` (default) | One MAC address. A second one is a violation. |
| `multi-host` | The first host opens the port for everybody behind it. For a wireless access point or a switch that checks its own clients. |
| `multi-domain` | One data device, and one voice device that the server marks as such: a PC behind an IP phone. |
| `multi-auth` | Up to 128 hosts (voice devices included), and each authenticates. |

A phone sends in the voice VLAN ([`switchport voice vlan`](switching.md#voice-vlan)) once the
server's answer contains `Cisco-AVPair = "device-traffic-class=voice"`: tagged with the ID,
or, with `dot1p` and `untagged`, in the port's own VLAN. In the other two modes that pair has
no effect.

A port has **one** VLAN for data, that of the first host. In multi-auth mode, a further
host whose answer names another VLAN is refused; one whose answer names none joins the VLAN
the port has.

## What the RADIUS server may send

| Attribute | Effect |
|---|---|
| `Tunnel-Type` VLAN, `Tunnel-Medium-Type` 802, `Tunnel-Private-Group-Id` | The VLAN, by number or by the name of `vlan N` / `name`. It must exist here: defined with `vlan N`, used by an access port, or with an interface `vlanN`. Not a private VLAN. |
| `Filter-Id` | The name of an access list of this router, extended or IPv6 or both. A suffix `.in` is taken off. |
| `Cisco-AVPair = "ip:inacl#N=ENTRY"`, `"ipv6:inacl#N=ENTRY"` | The entries themselves, in the order of N, in the syntax of `ip access-list extended` and `ipv6 access-list`. |
| `Cisco-AVPair = "ACS:CiscoSecure-Defined-ACL=NAME"` | A [downloadable access list](#downloadable-access-lists): the router fetches the entries of NAME from the server. |
| `Cisco-AVPair = "device-traffic-class=voice"` | A voice device. |
| `Session-Timeout`, `Termination-Action`, `Idle-Timeout` | With `authentication timer ... server`. |
| `User-Name` | The name shown and accounted, in place of the one the host gave. |
| `Class` | Goes back in the accounting records. |

**What the router understands and cannot do is a refusal**, never more access than the
server meant: a VLAN that does not exist, a list that does not exist or is empty,
entries that do not parse, `Filter-Id` with `.out`, `ip:outacl`, a VLAN for a routed port,
another VLAN than its own for a [private VLAN](switching.md#private-vlans) port (the pair of
VLANs decides whom its hosts may reach, so the server cannot move it),
and a downloadable list that cannot be fetched in full. The log says
`dot1x: authorization failed` with the reason.

An access list filters what the host sends, and **only its own address family**: with an IPv4
list alone, IPv6 passes unfiltered. Name an IPv6 list too (the same name in `Filter-Id` can
be both) or none of the VLAN's hosts should have IPv6. ARP is not filtered. A frame of such
a host with a further VLAN tag inside is dropped.

### Downloadable access lists

Cisco ISE sends its access lists ("dACL") by name. The Access-Accept has
`ACS:CiscoSecure-Defined-ACL=#ACSACL#-IP-Employees-5f3a9c1b`, and the router asks the server
that sent it for this name: an Access-Request with the name as `User-Name`,
`aaa:service=ip_admission` and `aaa:event=acl-download`, without a password. The server
answers with the entries (`ip:inacl#N=`, `ipv6:inacl#N=`), over several rounds of
Access-Challenge when they do not fit into one packet. `remark` lines are skipped. Nothing
has to be configured on the router beyond `aaa authorization network default`; one list for
IPv4 and one for IPv6 are possible per host.

- The host waits until the list is there. If the server does not have it, does not answer,
  or sends an entry that does not parse, the host is refused, and tried again after
  `authentication timer restart`.
- A name that begins with `#ACSACL#-` ends in a version, which the server changes with the
  list. The router keeps such a list for an hour after its last use. Any other name is
  fetched at every login.
- `show authentication sessions interface IF details` shows the name.

FreeRADIUS can do the same, with these entries in `mods-config/files/authorize`:

```
alice   Cleartext-Password := "wonderland"
        Cisco-AVPair = "ACS:CiscoSecure-Defined-ACL=#ACSACL#-IP-WEB-1"
DEFAULT User-Name == "#ACSACL#-IP-WEB-1", Cisco-AVPair == "aaa:event=acl-download", Auth-Type := Accept
        Cisco-AVPair = "ip:inacl#1=permit tcp any any eq 443", Cisco-AVPair += "ip:inacl#2=deny ip any any"
```

The router sends: `User-Name`, `Service-Type` (`Framed`, for MAB `Call-Check`),
`NAS-Identifier` and address, `NAS-Port-Type` Ethernet, `NAS-Port`, `NAS-Port-Id` (the
interface), `Called-Station-Id` (its MAC address), `Calling-Station-Id` (the host's),
`Framed-MTU`, the EAP message, and `Cisco-AVPair = "audit-session-id=..."`. Every request
is signed with a Message-Authenticator, and an answer without a valid one is ignored.

### Access before the login

A PC that starts from the network, or a phone that fetches its configuration, needs a few
services before it can log in. IOS calls this low-impact mode: the port is open, and its own
access list says what passes until the server gives the host a list.

```
ip access-list extended PRE-AUTH
 permit udp any any eq 67
 permit udp any any eq 53
 permit udp any any eq 69
interface GigabitEthernet0/3
 switchport mode access
 ip access-group PRE-AUTH in
 authentication open
 authentication port-control auto
 dot1x pae authenticator
 mab
```

- On a port with `authentication open`, a host with a list from the server (Filter-Id,
  `inacl` or downloadable) is held to that list **instead of** the port's, for the address
  family the list is for. `ipv6 traffic-filter` works the same way.
- **A host that logs in without a list stays under the port's list.** Let the server send
  `permit ip any any` to hosts that may do everything.
- On a port without `authentication open`, and on routed ports, both lists apply.
- The port must be a layer 2 port. `show access-lists` counts what the port's list matched;
  the hosts that are exempt are in the sets `dot1x4` and `dot1x6` of
  `nft list table bridge bgprouter`.

## Requests from the server: CoA and Disconnect

RFC 5176 lets the server end or change a session at any time:

```
aaa server radius dynamic-author
 client 192.0.2.10 server-key s3cret
 client 192.0.2.11 vrf mgmt server-key other
 port 3799
```

`client ADDRESS [vrf NAME] [server-key KEY]` names who may; `server-key KEY` on its own is
the key of clients without one. The port is 1700 unless set, as on IOS; the RFC's is 3799.
The firewall lets the clients in by itself, in their VRF.

| Request | Effect |
|---|---|
| Disconnect-Request | Ends the session. The host may authenticate again. |
| CoA with a VLAN, `Filter-Id`, `inacl` entries, a downloadable list, `Session-Timeout`, `Idle-Timeout` | Changes the running session; what the request does not mention stays. |
| CoA `subscriber:command=reauthenticate` | Authenticates the host again; with `subscriber:reauthenticate-type=rerun` from the first method on. |
| CoA `subscriber:command=bounce-host-port` | Link down for 10 seconds, so that the host asks for a new address. |
| CoA `subscriber:command=disable-host-port` | [Err-disables](switching.md#err-disabled-ports) the port, cause `coa-disable`: a cause of its own, so that `errdisable recovery cause security-violation` does not undo what the server ordered. |

The same servers may end and limit [VPN sessions](ipsec.md#the-radius-server-ends-or-limits-a-session).

The session is named by `Calling-Station-Id`, `Acct-Session-Id` or
`Cisco-AVPair = "audit-session-id=..."`; all that are given must fit. With FreeRADIUS:

```sh
printf 'Calling-Station-Id = "02-00-00-00-01-09"\n' | radclient 192.0.2.1:3799 disconnect s3cret
```

A refused request is answered with an Error-Cause (503: no such session). Requests from
other addresses, with a wrong key, or with an `Event-Timestamp` more than 300 seconds off
are dropped without an answer and logged once a minute. **Without an `Event-Timestamp`**
a recorded request can be sent again later by somebody on the path; let the server send one.

## Accounting

Each session has a start and a stop record, with frames and bytes in both directions
(broadcasts and multicasts to the port are on no host's account),
the session time and the reason it ended. Guest, auth-fail and critical sessions have none,
since nobody logged in. `newinfo` sends an interim record when a session is authorized again,
`periodic` at an interval. Accounting never delays a host, and a record that no server takes
within a minute is lost, with a log line.

## When the router stops or restarts

A controlled port does not depend on the daemon to stay closed:

- **Crash, `kill` or an orderly stop** (`rc-service bgprouter stop`)**:** the ports keep refusing unknown hosts. Hosts that are authorized keep
  working for two minutes; then their access ends too.
- **Restart, upgrade of the binary:** the sessions go on, without an interruption and without
  asking the hosts, if the link did not change while the router was away and the port has the
  same settings. Otherwise the hosts authenticate again.
- **Reboot:** a port is up only once it is closed.
- **An interface that goes away and comes back** (a driver reload, a hot-plugged adapter) is
  a new device to the kernel: the router puts it back into its bridge or VRF, but leaves it
  down until it is closed. Its hosts authenticate again.
- **During a start** the ports are closed first. Hosts and servers are talked to only when
  the interfaces and VRFs exist, so that a server in a VRF does not seem dead and nobody
  lands in the critical VLAN because of a restart. Accounting records wait until then.
- **An err-disabled port** stays down across restarts and crashes until it is brought back
  or the machine is rebooted. The time of `errdisable recovery` starts again.
- **The kernel refuses the programs:** the port is kept **down** and `show dot1x all` says
  why, rather than being open.

## With port security and the LAN guard

A frame passes the checks in this order, and each may refuse it: port access control, then
the [LAN guard](lan-guard.md), then [port security](layer2.md#port-security) and
[port access lists](layer2.md#port-access-lists).

- A host that is not authorized leaves no trace: no address in the MAC table, no DHCP
  snooping binding, no secure address.
- The [EVPN gateway](evpn-irb.md) learns no address from a host that is not authorized.
- HSRP and VRRP groups on a routed port hear no hello from a host that is not authorized:
  another router on such a port needs an entry for `mab`, for its own MAC address and for
  the virtual one, and the port `authentication host-mode multi-auth`.
- When the server moves the port to another VLAN, the LAN guard follows with the rules of
  that VLAN.
- [Port mirroring](switching.md#port-mirroring) and storm control come after port access
  control: what a closed port refuses is neither mirrored nor counted. A mirroring
  destination cannot have `authentication port-control`.
- [UDLD](switching.md#udld) and BPDU guard work on a closed port too, and may err-disable it.
- IS-IS on a routed port hears nothing from a neighbor that is not authorized.
- Port security is rarely useful in addition: `single-host` does the same with
  authentication.

## From an IBNS 2.0 policy

IOS XE can write port access control as `policy-map type control subscriber` with
`access-session` commands. The router has the `authentication` commands only; both say the
same (on IOS XE, `authentication display legacy` shows a configuration that was not
changed yet in this form). What the usual parts of a policy become:

| Policy or interface command | Here |
|---|---|
| `access-session port-control auto` | `authentication port-control auto` |
| `access-session closed` | Nothing: a port is closed here. **Without** this line the port is open on IOS XE: `authentication open` |
| `access-session host-mode MODE` | `authentication host-mode MODE` |
| `access-session control-direction in` | `authentication control-direction in` |
| `event session-started`: `authenticate using dot1x priority 10`, and `using mab` when it fails | `dot1x pae authenticator` and `mab` (the default order) |
| The same with MAB first | `authentication order mab dot1x`, `authentication priority dot1x mab` |
| `event agent-found`: `terminate mab`, `authenticate using dot1x` | `authentication priority dot1x mab` |
| `authentication-failure`, class `DOT1X_NO_RESP`: `activate service-template GUEST` with a VLAN | `authentication event no-response action authorize vlan ID` |
| `authentication-failure`, class `DOT1X_FAILED`: a template with a VLAN | `authentication event fail action authorize vlan ID` |
| `authentication-failure`, class `AAA_SVR_DOWN_UNAUTHD_HOST`: `activate service-template CRITICAL`, `authorize` | `authentication event server dead action authorize vlan ID` |
| `CRITICAL_VOICE` template with `voice vlan` | `authentication event server dead action authorize voice` |
| `event aaa-available`, class `IN_CRITICAL_AUTH`: `clear-session` | `authentication event server alive action reinitialize` |
| `authentication-restart 60` | `authentication timer restart 60` |
| `event violation`: `restrict`, `protect` or `replace` | `authentication violation ...` |
| `event inactivity-timeout`: `clear-session` | `authentication timer inactivity SECONDS` |
| `event session-started`: `authenticate using dot1x` and `using mab` at once (`do-all`) | Not possible: one method after the other. `order mab dot1x` lets known addresses in without a wait |

## The router logs in itself

When the port at the other end has access control (a switch of the company, a provider), the
router can be the host that logs in, the *supplicant*:

```
crypto pki trustpoint CORP
 enrollment terminal
dot1x credentials UPLINK
 username router1
 password s3cret
eap profile CORP
 method peap
 pki-trustpoint CORP
 server-name radius.example.com
interface GigabitEthernet0/1
 dot1x pae supplicant
 dot1x credentials UPLINK
 dot1x supplicant eap profile CORP
```

Then import the CA of the RADIUS server: `crypto pki import CORP ca terminal`. For
EAP-TLS write `method tls` and give the trustpoint a certificate for the router as well
([pki.md](pki.md)); the username is still needed, and no password.

| Command | Effect |
|---|---|
| `dot1x credentials NAME` | `username NAME`, `password [0] TEXT`, `anonymous-id NAME` (sent instead of the username before the connection is encrypted). |
| `eap profile NAME` | `method tls` and/or `method peap`: the first is preferred, the server chooses; a method that cannot start (no certificate, for example) is declined, and the server may offer the other. `pki-trustpoint NAME`: its CAs must have signed the server's certificate; for EAP-TLS its certificate is the router's. `server-name DNS-NAME`: the name the server's certificate must have (not in IOS). |
| `dot1x pae supplicant` | Log in on this interface: a physical port, routed or not. |
| `dot1x credentials NAME`, `dot1x supplicant eap profile NAME` | On the interface: what to log in with. |
| `dot1x timeout start-period SECONDS` | Between two EAPOL-Starts while nobody answers (default 30). |
| `dot1x max-start N` | After so many (default 3) the switch counts as one without 802.1X. The router then tries once a minute, and answers at any time. |
| `dot1x timeout held-period SECONDS` | Pause after a refused login (default 60). |
| `dot1x timeout auth-period SECONDS` | Time the switch has for its next request (default 30). |

What to know:

- **The server is always checked.** Without a trustpoint with a CA the router does not log in:
  a password given to a server nobody knows is a password given away. Use `server-name` when
  the CA also signs certificates for others, a public CA above all. The certificate must be
  valid now, so a router whose clock is wrong at the start cannot log in. Its
  revocation is not checked: before the login there is no network to ask.
- The router blocks nothing on its own side. `show dot1x supplicant` says whether the switch has
  opened the port. A switch may open it without a login (guest VLAN, MAB): that shows too.
- The router logs in again when the link comes back, when the settings change, and with
  `dot1x supplicant restart [interface IF]`. A restart of the router sends no logoff, so the port
  stays open until it has logged in again. Taking the command away does send one.
- PEAP is version 0 with MSCHAPv2, over TLS 1.2; EAP-TLS runs over TLS 1.2 or 1.3. EAP-MD5,
  EAP-FAST, TTLS and TEAP are not there. A server that insists on *crypto-binding* in PEAP
  (an option of Windows NPS) refuses the router: use EAP-TLS there.
- MACsec with a key from the login is for hosts behind this router's ports. Toward the switch
  use a [pre-shared key](macsec.md).
- A port cannot be on both ends: with `authentication port-control auto` it does not log in.
- With `dataplane vpp` the port stays with the kernel ([vpp.md](vpp.md)).

## Show and clear

```
router# show authentication sessions
Interface    MAC Address      Method  Domain  Status            Session ID
eth2         0200.0000.0109   dot1x   DATA    Auth              1689EF6A5876C9B8C7CCE295
eth2         0200.0000.0115   mab     DATA    Unauth            BA47ED340623833562912090
```

| Command | Shows |
|---|---|
| `show authentication sessions [interface IF] [details]` | The hosts: method, domain, status (`Auth`, `Auth (guest)`, `Running`, `Unauth`); with `details` user, VLAN, access list, timers, server, counters, why a host is refused and when it is tried again |
| `show authentication sessions mac H.H.H` | One host, with details |
| `show dot1x` | Whether 802.1X is on, the CoA listener, and what is missing in the configuration |
| `show dot1x all [details\|statistics]`, `show dot1x interface IF [details\|statistics]` | Settings, state, VLAN and violations per port; clients; EAPOL counters |
| `show aaa servers` | Whether the RADIUS servers answer |
| `clear authentication sessions [interface IF\|mac H.H.H]` | Ends sessions; without `mac` also brings back ports that port access control err-disabled |
| `dot1x re-authenticate interface IF` | Authenticates the hosts of a port again without closing it |

`/api/dot1x` has it all as JSON.

## Differences from IOS, and limits

- **One data VLAN per port**, also in multi-auth mode.
- A host that appears on a second controlled port and authenticates there moves: its old
  session ends. IOS needs `authentication mac-move permit` for that.
- An access list from the server works without a static list on the port.
- Not available: web authentication, `authentication event linksec`, IBNS 2.0 policy maps
  (`access-session`), security group tags, the supplicant role
  (`dot1x pae supplicant`), pre-authentication access lists.
- Not on trunks, members of a port-channel, subinterfaces, tunnels, bridges and VLAN
  interfaces, loopbacks and MPLS interfaces: the configuration is refused.
- **802.1X checks who is there when the link comes up, not every frame.** Who can put a hub
  between a host and the port and copies its MAC address gets in with it. Only
  [MACsec with a key from the login](macsec.md#hosts-keys-from-8021x) prevents that. MAB is weaker still: a MAC address is printed on the device.
- The traffic of a controlled port goes through the kernel, also with `dataplane vpp`
  ([vpp.md](vpp.md)); `show dataplane` gives the reason.

## How it works

Two eBPF programs sit on the ingress and egress hook (`tc`) of each controlled port, in
front of the bridge, the routing and every other filter of the router. A map says which MAC
addresses may pass, with the VLAN tag they use, and **until when**. The daemon moves that time
on every 20 seconds to 120 seconds ahead. That is why ports close by themselves when it
is gone, and why there is no moment in which a port is open by mistake: no entry means
closed. The programs also count the frames and report unknown addresses.

EAPOL never crosses the router, in either direction: the daemon reads it from a packet socket
that sees the frames before the programs, which then drop it.

The steps of an authorization are ordered so that a host never has too much: the access
list is loaded, the port moves to the VLAN, the MAC address is let in, and only then does the
host hear EAP-Success. In the other direction the MAC address goes first.

The access lists are in the nftables table `netdev bgprouter_dot1x`, a chain per port and
host. The VLAN from the server is laid over the configuration ([layer2.md](layer2.md)) while
the session lasts; `show running-config` shows the configured one, `show dot1x interface` the
one in effect. The sessions are saved in `/run/bgprouter/dot1x-sessions.json`, readable by
root only and gone after a reboot.

| File | Part |
|---|---|
| `dot1x_config.go`, `ios_dot1x.go`, `cli_dot1x.go` | Model and validation, grammar, show commands |
| `eapol_msg.go`, `dot1x_radius.go`, `dot1x_dacl.go` | EAPOL and EAP; the RADIUS attributes and the client; downloadable lists |
| `dot1x.go` | The state machine of a host |
| `dot1x_ports.go`, `dot1x_unit.go` | Ports, links, VLANs, saved sessions; units and API |
| `dot1x_bpf.go`, `dot1x_acl.go`, `dot1x_linux.go` | The kernel programs, the access lists, the kernel side |
| `dot1x_coa.go` | Requests from the server |

Tests: `dot1x_test.go` runs whole ports in memory with the programs in an interpreter,
including random sequences of events; `dot1x_linux_test.go` does it in a kernel (root). The
lab, `bash lab/dot1x/verify.sh`, uses wpa_supplicant and FreeRADIUS
([operations.md](operations.md#port-access-control-lab)).

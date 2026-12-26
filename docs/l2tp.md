# L2TP version 2: remote access and forwarded PPPoE

L2TP (RFC 2661) carries PPP sessions over IP: UDP port 1701, a control connection (the
tunnel) and one session per user. bgprouter has both ends:

- **LNS** (`accept-dialin`): users dial in with an L2TP client, or arrive from an access
  provider's concentrator. The router authenticates them and gives them addresses from a pool.
- **LAC** (`request-dialin`): the router takes PPPoE sessions on a port and forwards them,
  without looking into them, to somebody's LNS.

Nothing runs until `vpdn enable` and a complete `vpdn-group` are configured. For new remote
access prefer [WireGuard](wireguard.md) or [IKEv2](ipsec.md#remote-access): L2TP itself does
not encrypt. L2TP version 3, for Ethernet pseudowires, is in
[l2vpn.md](l2vpn.md#l2tpv3-pseudowires); the two share nothing but the name and the codec.

- [LNS](#lns)
- [LAC](#lac-forwarding-pppoe-sessions)
- [With IPsec](#with-ipsec)
- [What runs and what does not](#what-runs-and-what-does-not)
- [Firewall, NAT and VPP](#firewall-nat-and-vpp)
- [Security](#security)
- [Internals](#internals)
- [What is missing](#what-is-missing)

## LNS

```text
username alice password 0 SECRET
ip local pool VPN 10.9.0.10 10.9.0.200
ipv6 local pool VPN6 2001:db8:9::/56 64
!
interface Loopback0
 ip address 10.9.0.1 255.255.255.255
!
interface Virtual-Template1
 ip unnumbered Loopback0
 peer default ip address pool VPN
 peer default ipv6 pool VPN6
 ppp authentication ms-chap-v2 chap
 ppp ipcp dns 10.9.0.53
!
vpdn enable
vpdn-group REMOTE
 accept-dialin
  protocol l2tp
  virtual-template 1
 source-ip 192.0.2.1
 l2tp tunnel password 0 TUNNEL-SECRET
```

A `Virtual-Template` without a `tunnel mode` describes the PPP side; every session gets a
device of its own, `vtN-SLOT`, with the template's address on our side and one of the pool on
the user's. (With `tunnel mode ipsec` the same interface serves
[IKEv2 clients](ipsec.md#remote-access) instead. It cannot do both.)

- **Users** are the `username NAME password` lines that the
  [PPPoE server](configuration.md#pppoe-server-users-pools-and-limits) uses too, or come from
  RADIUS, which can also give each his address, routes and limits: [aaa.md](aaa.md#ppp-users).
- **The pool** limits the number of sessions, unless RADIUS or another method list admits
  the users. It may not contain the router's own address, or
  addresses that another template or PPPoE server gives out, unless method lists admit the
  users of both: then one place gives out the addresses, and they may share a pool.
- **IPv6**: the pool must give out `/64` prefixes, one for each IPv4 address; a session's
  prefix follows its address's place in the pool. The user gets it by router advertisement.
- **The user's address** appears as a connected route within five seconds, so
  `redistribute connected` announces it. To announce the whole pool, add a static route to
  `Null0` for it.
- **`vrf forwarding`** on the template puts the users into a VRF; `vpn vrf` in the group is
  about the tunnel's outer packets. The two are independent.

### Several groups

A tunnel is given to a group whose `terminate-from hostname`
is the name that the client gives, and otherwise to one without that line. Address
(`source-ip`) and VRF (`vpn vrf`) must match in both cases. So one address can serve users
with different templates, secrets or VRFs. Groups may share a template: they then share its
pool, and its default MTU is the one for IPsec if any of them uses that.

`terminate-from` is a name that the client claims. The tunnel password proves it.

## LAC: forwarding PPPoE sessions

```text
vpdn enable
vpdn-group ISP
 request-dialin
  protocol l2tp
 initiate-to ip 192.0.2.1
 initiate-to ip 192.0.2.2
 local name lac.example.com
 l2tp tunnel password 0 TUNNEL-SECRET
!
pppoe server eth1 vpdn-group ISP
```

Each PPPoE session on `eth1` becomes one L2TP session, all in one tunnel per LNS. Users are
authenticated by the LNS; the router needs no `username` and no pool. `pppoe server eth1 ac
name`, `service name` and `sessions per-mac limit` work as usual; the options for sessions
that end here (`ppp authentication`, timeouts, a pool) are refused.

- With several `initiate-to` lines the next address is tried when one does not answer.
- The kernel connects the two sessions directly (`PPPIOCBRIDGECHAN`, Linux 5.11 or later):
  no process touches the packets, and the LAC has no interface for them.
- PPPoE offers 1492 octets for IP, and the tunnel adds 40. Set the client's MTU to 1460,
  or let the underlay carry 1532, or packets of full size are fragmented.

## With IPsec

```text
crypto ikev2 keyring K
 peer ALL
  address 0.0.0.0 0.0.0.0
  pre-shared-key SHARED-SECRET
crypto ikev2 profile P
 match identity remote fqdn domain vpn.example.com
 authentication local pre-share
 authentication remote pre-share
 keyring local K
crypto ipsec transform-set T esp-gcm 256
 mode transport
crypto ipsec profile P
 set transform-set T
 set ikev2-profile P
!
vpdn-group REMOTE
 source-ip 192.0.2.1
 l2tp security crypto-profile P
```

`l2tp security crypto-profile` protects the group's UDP packets with ESP in transport mode
(RFC 3193). From then on **nothing else passes**: L2TP that arrives at `source-ip` in clear is
dropped by the kernel, also while the group is being changed. `source-ip` is needed, and
groups that receive at one address must agree on the protection. A LAC group opens its own
SAs, one per `initiate-to`, and keeps them.

With IPsec the tunnel password is usually left out: `no l2tp tunnel authentication`.

> **Most built-in clients do not work with this.** The "L2TP/IPsec" clients of Windows,
> Android, macOS and iOS use IKE version 1, which bgprouter does not have. What works is a
> client that does IKEv2 in transport mode and L2TP separately, such as strongSwan with
> xl2tpd, and routers. For phones and laptops use [IKEv2 remote access](ipsec.md#remote-access),
> which their built-in clients support.

Behind a NAT the SAs are in UDP 4500. Of several clients behind **one** public address only
one can be connected at a time: after decryption their packets have the same addresses.

## What runs and what does not

A group that is not complete is accepted and does not run. `show vpdn` gives the reason, and
the log has it at start:

```text
router# show vpdn
L2TP tunnels: 1, sessions: 1
UDP port 1701: default (global table)
vpdn-group OLD: not running: Virtual-Template2: not configured
vpdn-group REMOTE: running
```

Tunnel authentication is on unless `no l2tp tunnel authentication` says otherwise, so a group
without `l2tp tunnel password` does not run either.

A changed group keeps its tunnels when the change concerns new ones only (password, hello,
window, name, limit, description): tunnels that are up keep the password they were opened
with, until `clear vpdn`. A changed template, or `source-ip`, VRF and IPsec profile,
ends the sessions of that group. `no vpdn enable` ends all. A stopped or restarted router
tells its peers, waits up to 2.5 s for them to acknowledge, and the users dial again: sessions
do not survive a restart.

## Firewall, NAT and VPP

- With `input-policy drop` or a WAN zone the router opens UDP 1701 for the groups that run: at
  `source-ip`, or for a LAC from its `initiate-to` addresses only. With IPsec it opens IKE and
  ESP instead.
- The sessions' devices come and go, so nothing can be bound to a template: zones, `ip nat
  inside`, access groups, `service-policy`, static routes and routing protocols are refused
  on it. Filter and translate by the pool's addresses, for example with
  [`nat source rule`](nat.md#vyos-style-source-rules-nat-source-rule), or put the users into a
  VRF.
- With `dataplane vpp` the kernel carries L2TP. The ports stay in VPP: packets for the
  router reach Linux through the mirrors, and the users' addresses are written to VPP
  through the [door](vpp.md#parity-with-the-kernel-dataplane). VPP's `l2tp` plugin is for
  version 3 over IPv6. A port with `pppoe server` runs in kernel mode, as always.
- A [control plane policy](qos.md#control-plane-policing) sees the users' packets too, since
  they are addressed to the router. Peers with a tunnel are accepted before the policy up to
  the guard's rate; give UDP 1701 a class with enough room.

## Security

- **Passwords.** The tunnel password authenticates both ends (a CHAP-like digest with MD5,
  which is what the protocol has). `l2tp hidden` also hides values such as the tunnel ID with
  it. Neither encrypts the users' traffic. Use long random passwords, or IPsec.
- **Floods.** The kernel gets a socket only for a tunnel whose client has answered, so a
  forged source address costs little. Limits: 100 new tunnels per second, 256 unfinished
  ones (the oldest goes first), 8 tunnels without sessions per address, 4096 tunnels, and 8
  sessions per address that have not authenticated yet. `show vpdn` counts what was refused.
- **Outgoing calls** that a peer requests are refused.
- `show running-config` hides the passwords, and no log line has them.

## Checking and troubleshooting

`show vpdn`, `show vpdn tunnel`, `show vpdn session`; `clear vpdn all`, `clear vpdn tunnel ID
[session ID]`, `clear vpdn username NAME`.

| Symptom | Look at |
|---|---|
| `not running: ...` | The reason names the missing line |
| No tunnel, and `failed tunnel authentication` counts | The two `l2tp tunnel password` differ, or the client's name meets another group |
| No tunnel, `refused` counts | No group takes the client: `source-ip`, `vpn vrf`, `terminate-from hostname` |
| No tunnel and no counter moves | UDP 1701 does not arrive; with IPsec, `show crypto session`: packets in clear are dropped |
| The session stays `authenticating`, then goes | pppd's messages in the system log: a wrong user password, or the client offers no method of `ppp authentication` |
| `ip local pool X has no address left` | All addresses are in use: `show vpdn session` |
| A PPPoE client behind a LAC hangs up at once and dials again, without a user name in the log | pppd 2.5.1 or 2.5.2 of Alpine as the client, that of older bgprouter VM images (Alpine 3.21) too: it dies when it refuses the `asyncmap` that our pppd offers after the MRU ([operations.md](operations.md)). Other clients refuse it and go on. `mtu 1500` in the template leaves the MRU out |
| Small packets pass, large ones do not | `mtu` of the template (default 1460, with IPsec 1380), or `ip tcp adjust-mss` on the LAN |
| `the kernel has no PPP over L2TP` | Module `l2tp_ppp`; the VM image has it. The router also needs pppd's `pppol2tp.so` (Alpine: `ppp-l2tp`) |
| `bridging PPP channels needs Linux 5.11 or later` | The LAC's kernel is too old |

## Internals

- [l2tp2.go](../l2tp2.go): the protocol, without I/O: messages come in through `Input`, time
  through `Tick`, and everything it wants done goes through `l2tp2Env`. A tunnel or session
  that it orders there is answered later (`TunnelFailed`, `SessionStarted`, `SessionEnd`): the
  engine never waits, because all tunnels' acknowledgements and hellos would wait too. It uses the codec and
  the reliable delivery of L2TPv3 ([l2tp_msg.go](../l2tp_msg.go), [l2tp_chan.go](../l2tp_chan.go)).
  `l2tp2_test.go` runs two engines over a network that loses, doubles and reorders packets.
- [vpdn.go](../vpdn.go): model, validation, the reasons (`vpdnProblem`), grammar.
- [vpdn_run.go](../vpdn_run.go): the runner. A listener per VRF takes the first messages of a
  tunnel. When a tunnel is up it gets a connected UDP socket, which is given to the kernel's
  L2TP code: from then on the kernel takes the data packets and hands us the control
  messages. The slow work (sockets, `modprobe`, starting pppd) runs in a queue per tunnel, in
  order and with no lock held: a kernel that is stuck with one tunnel holds up neither the
  others nor the control messages of that one. Until the work is done a session shows as
  `connecting`, for 20 seconds at most. `vpdnKernel` is faked in `vpdn_test.go`.
- [vpdn_linux.go](../vpdn_linux.go): the sockets (`AF_PPPOX`), pppd, the channel bridge. The
  kernel's tunnel lives as long as our socket: nothing is left when the process dies.
- **pppd** runs one process per session of an LNS, with the options, user files, session
  records and IPv6 of the PPPoE server.
- **PPPoE to L2TP**: pppoe-server starts `bgprouter pppoe-relay` where it would start pppd.
  That process reports the session over a Unix socket and stays as long as the session does.
- **IPsec**: a protected group appears to the IPsec code as a GRE tunnel would, with UDP 1701
  in the place of protocol 47 (`Port` in the selectors, [ipsec_gre.go](../ipsec_gre.go)).

Two tunnels with the same four addresses and ports (two clients behind one NAT that keeps the
port 1701) need Linux 6.11 or later.

Lab: `bash lab/test.sh l2tp` ([operations.md](operations.md#l2tp-version-2-lab)).

## What is missing

- IKEv1, and with it the built-in L2TP/IPsec clients.
- A client in the router (`interface Virtual-PPP`, `pseudowire-class` with `l2tpv2`).
- A speed for each user.
- IPv6 as the transport of the tunnel, prefix delegation to users without RADIUS, multilink PPP.
- The asyncmap is offered to PPPoE clients behind a LAC too, who must refuse it (RFC 2516):
  pppd cannot leave it out without refusing it from others.
- Outgoing calls, and forwarding by user name or domain (`domain`, `vpdn search-order`).

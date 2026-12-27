# GETVPN: group encrypted transport

GETVPN encrypts the traffic between many sites of a private network without tunnels. All
members of a **group** share one set of keys, which a **key server** hands out and renews. A
packet is encrypted by the member it leaves through and keeps its own source and destination
address on the outside, so the network between the sites routes it as before, and any member
can decrypt it: there are no pairs of peers, and no traffic is needed before two sites can talk.

It suits a private WAN (MPLS VPN, leased Ethernet) whose addresses are routed end to end. It
does not suit the internet: inner addresses are visible and must be routable, and NAT between
members breaks it. Use [IPsec tunnels or DMVPN](ipsec.md) there.

**Know this before you use it:**

- **There is no protection against replay.** Somebody on the network between the sites who
  records a packet can send it again, and a member accepts it, until the key has expired. A
  sequence number means nothing when many routers send with one key, and Linux has no
  time-based check such as Cisco's. Keep the key lifetime short, and rely on the
  applications' own protection (TCP, TLS) for the rest.
- **There is no AES-GCM.** With one key and many senders two routers must never use the same
  IV, or GCM is broken, and Linux gives no control over the IV. Groups use AES-CBC with
  HMAC-SHA-2. A key server with a GCM transform set does not start, and a member refuses GCM.
- **Interoperability is untested.** The protocol is G-IKEv2,
  [RFC 9838](https://www.rfc-editor.org/rfc/rfc9838) (November 2025). No free implementation
  was found to test against, and no router of another vendor was tried. There is no GDOI
  (RFC 6407): it needs IKEv1, which this router does not have.
- **Key servers do not cooperate.** Two key servers of a group have different keys: members of
  one cannot talk to members of the other. A second server is a spare for the time when the
  first is gone ([below](#several-key-servers)).

Contents: [key server](#key-server), [member](#member), [what happens
when](#what-happens-when), [firewall, NAT, MTU, routing](#firewall-nat-mtu-and-routing),
[checking](#checking), [limits](#limits), [internals](#internals).

## Key server

```
ip access-list extended PRIVATE
 deny tcp any any eq 22
 deny tcp any eq 22 any
 permit ip 10.0.0.0 0.255.255.255 10.0.0.0 0.255.255.255
!
ip access-list standard SITES
 permit 198.51.100.0 0.0.0.255
!
crypto ikev2 keyring K
 peer sites
  address 198.51.100.0 255.255.255.0
  pre-shared-key TEXT
!
crypto ikev2 profile MEMBERS
 match identity remote address 198.51.100.0 255.255.255.0
 authentication local pre-share
 authentication remote pre-share
 keyring local K
!
crypto ipsec transform-set CBC esp-aes 256 esp-sha256-hmac
!
crypto ipsec profile GETVPN
 set transform-set CBC
 set security-association lifetime seconds 3600
!
crypto gkm group BRANCHES
 identity number 1234
 server local
  gikev2 MEMBERS
  address ipv4 192.0.2.10
  authorization address ipv4 SITES
  sa ipsec 1
   profile GETVPN
   match address ipv4 PRIVATE
```

The access list is the policy of the whole group, in its order: `permit` is encrypted, `deny`
stays in clear, and so does what no line names. Write it symmetrically (both directions of a
connection), as every member uses it for what it sends and, turned around, for what it
receives. Each permitted pair of networks becomes a group SA with its own key, at most 32.

| Command | Meaning |
|---|---|
| `identity number N`, `identity address ipv4 A` | Which group; the same on the server and all members |
| `gikev2 PROFILE` | The [IKEv2 profile](ipsec.md): whom to authenticate and how (pre-shared keys or certificates), the server's own identity |
| `address ipv4 A` | The router's address that members register at. It may be on an interface in a VRF |
| `authorization address ipv4 LIST` | Only members that come from these addresses (standard access list) |
| `authorization identity ...` | Only members with this **authenticated** identity: `address A MASK`, `fqdn NAME`, `fqdn domain NAME`, `email NAME`, `key-id TEXT`. Repeat for more. With both lines a member must pass both. IOS names a `crypto identity` here; bgprouter takes the values themselves |
| `client limit N` | At most this many members (default 1000). Not an IOS command |
| `rekey retransmit S [number N]` | A rekey that a member does not acknowledge is sent again every `S` seconds, `N` times (3 s, 10) |
| `rekey transport unicast` | Accepted and saved: it is the only way there is |
| `sa ipsec N` | `profile` has the algorithms and, with `set security-association lifetime seconds`, the lifetime of the keys (default 3600); `match address ipv4` the access list. Several are read in their order and need the same algorithms |

Without an authorization line every peer that the IKEv2 profile accepts can be a member. With
one pre-shared key for all sites, whoever has it can claim any address as his identity: use a
key for each site or certificates when a site must be kept out one day.

A **removed member** (its identity or address is not authorized any more, or `clear crypto gkm`)
loses its IKE SA at once and never gets another key. The others get new keys immediately, and
the old ones are deleted when all have had time to hear of it: the time of all retransmissions
and 10 seconds, 45 seconds with the defaults. Until then it can still read and send.

## Member

```
crypto ikev2 keyring K
 peer ks
  address 192.0.2.10
  pre-shared-key TEXT
!
crypto ikev2 profile KS
 match identity remote address 192.0.2.10 255.255.255.255
 authentication local pre-share
 authentication remote pre-share
 keyring local K
!
crypto gkm group BRANCHES
 identity number 1234
 server address ipv4 192.0.2.10
 client protocol gikev2 KS
!
crypto map WAN 10 gkm
 set group BRANCHES
!
interface GigabitEthernet0/0
 ip address 198.51.100.1 255.255.255.0
 crypto map WAN
```

The member has no list of what to protect: it learns the policy from the key server.

| Command | Meaning |
|---|---|
| `server address ipv4 A` | A key server; repeat for more, asked in this order |
| `client protocol gikev2 PROFILE` | The IKEv2 profile for the registration |
| `crypto map NAME N gkm` | The map of a group. It has one entry, and none of another kind |
| `set group NAME` | The group |
| `match address LIST` | Optional: what this router leaves in clear although the group encrypts it. Only `deny` lines have a meaning, and they must come first |
| `crypto map NAME local-address IF` | Register from the address of another interface |
| `crypto map NAME gkm fail-close` | What passes before the registration, see below |
| `match address LIST` (fail-close) | `deny` lines pass in clear until the policy is known, for management for example |
| `activate`, `no activate` (fail-close) | Closed (the default, also without this block), or open |

**An interface with a group is closed until the router has registered.** Nothing is forwarded
in either direction. What passes: the router's own key exchange, the router's own control
protocols (OSPF, BGP, LDP, RIP, PIM, IGMP, VRRP, HSRP, BFD,
DHCP), ARP, and what the fail-close list denies. This is stricter than IOS, where fail-close
has to be configured. `no activate` gives IOS's old behaviour: without a key everything passes
**in clear**.

An incomplete member (no such group, no key server, a list that does not exist) is not an error:
the interface stays closed, and the log, `show crypto gkm` and `show crypto gkm gm` say why.

The interface must be in the global table and have an Ethernet header: not a tunnel, not PPPoE,
not in a VRF. On such an interface the group does not work and the interface is closed.

Whoever authenticates to the member as its profile demands is its key server and decides what is
encrypted and with which key. So let `match identity remote` of the member's profile match the key
servers only: with certificates, or one pre-shared key for all sites, a wider match lets another
site stand in for the key server if it can intercept the packets. A member never answers an
IKE_SA_INIT, and takes keys only on an IKE SA on which the key server has authenticated.

## What happens when

| When | What happens |
|---|---|
| Rekey | Well before a key ends (a tenth of its lifetime, at least 60 s) the server sends the next one to every member and repeats it until the member acknowledges. A member accepts it at once, uses it for sending after the activation delay (two thirds of that time), and accepts the old one until its lifetime ends. No packet is lost |
| A member does not hear the rekey | Its keys work to their end. When the retransmissions end it registers again and gets both keys |
| The key server restarts | It has forgotten its keys. The members notice within a minute, register again and get new ones. A member that has a working key goes on sending with it for 90 s, until the others have the new one too |
| The key server is lost | The keys work until their lifetime ends. The member asks the servers in turn all the time. When the last key has expired, protected traffic is dropped; what the policy leaves in clear still passes. With `no activate` protected traffic then passes in clear |
| The member's daemon is killed or restarted for an upgrade | SAs, programs and tables stay in the kernel. After a crash traffic goes on; a regular stop takes the static routes away, as always, and with them the traffic. When the daemon is back it closes the interface, registers and opens it: about a second without traffic |
| The key server refuses the member, or the member cannot use the policy | The member asks again after 1, 2, 4 ... seconds, then once a minute (with several key servers, that is the wait after each round). After you have corrected the configuration of the key server it can take a minute; `clear crypto gkm` on the member asks at once. Other algorithms or another access list are in force only after the activation delay (4 minutes with the default lifetime), as for all members. The key server lists a member that cannot use the policy for the moment until the member has told it |
| The router boots | Closed from before the interface is up until the registration |
| The access list or profile on the key server changes | A rekey with the new policy. While it goes around, members with the old and the new policy can disagree about packets that only one of them protects: these are dropped |
| The interface disappears and comes back | Closed at once, and opened when the programs are on the new device |

### Several key servers

Members ask `server address` lines in their order and go on to the next when one does not
answer. Servers do not know of each other: there is no `redundancy` block (cooperative key
servers), as no standard describes one and IOS's protocol is not published. So:

- While both servers run, keep all members at the first one. A member that cannot reach it but
  reaches the second gets keys that nobody else has.
- When the first server is lost, all members move to the second within a minute or two, each at
  its own time, but they go on with the old key for up to 90 s, which covers the difference.
- Use the second as a cold spare, or put the server's address behind
  [VRRP](vrrp.md), where only one router has it.

## Firewall, NAT, MTU and routing

- **Firewall.** With `input-policy drop` or zones the rules that registration and encrypted
  packets need are made automatically. The firewall sees packets in clear, before encryption
  and after decryption, on the outside interface, as for a crypto map. An access list `in` on
  the outside interface also sees the encrypted packets: it needs `permit esp any any` beside
  the lines for the decrypted ones, and `permit udp any any eq 848`.
- **NAT** comes before the policy. Exempt the traffic between the sites:
  `deny ip 10.0.0.0 0.255.255.255 10.0.0.0 0.255.255.255` in the list of `ip nat inside source`.
- **MTU.** ESP adds up to 90 octets. Packets that may be fragmented are fragmented *before*
  encryption, so that no ESP packet is fragmented by this router; packets with DF that do not
  fit are answered with ICMP "fragmentation needed" and the right size. Many firewalls lose
  that message, therefore set, on the inside interfaces of the members,
  `ip tcp adjust-mss 1360` (for an MTU of 1500 outside).
- **Routing protocols and other multicast between the sites** must stay in clear. If the
  policy's networks include the routers' own addresses, deny them on the key server's list, for
  example `deny ospf any any`, `deny tcp any any eq bgp` and `deny tcp any eq bgp any`.
  Encrypted multicast does not exist: protected packets to a multicast or broadcast address are
  dropped and counted.
- **ESP of others** through a member (an IPsec tunnel between two hosts behind the sites): deny
  it on the key server's list if it should not be encrypted again. Its fragments are taken for
  the group's if the group's list covers their addresses at all.
- **IPv6** is not touched: it passes in clear. Use an access list if it should not.
- **VPP:** the port of a member is forwarded by the kernel, because IPsec runs there;
  `show dataplane` says so.

## Checking

`show crypto gkm` shows both roles, `show crypto gkm ks members` each member of a key server
with the time of its last acknowledgment, `show crypto gkm gm` the member's side with the
counters of its interfaces, `show crypto gkm group NAME` one group. Keys appear nowhere: not in
a show command, log, debug or tech-support archive. `clear crypto gkm [group NAME]` makes a member
register again, and removes the members of a key server, which register again and get new keys.
`crypto gkm ks rekey [group NAME]` sends new keys now, without loss. `debug crypto gkm` logs
the exchanges.

| You see | Cause and remedy |
|---|---|
| `State: registering`, `Last error: no answer from the peer` | UDP 848 to the key server, the route, and the server's own state (`Inactive: ...` in its `show crypto gkm`) |
| `the key server refused the registration: GROUP... ` | `Last refused` on the key server says why: identity or address not authorized, group number, limit |
| `AUTHENTICATION_FAILED` | The pre-shared key or the identities of the two IKEv2 profiles |
| `dropped, leaving: no key` grows | The keys expired: no key server answers |
| `no policy yet` grows | Not registered yet: the interface is closed |
| `arriving: in clear` grows | Somebody sends in clear what the policy protects: a site that is not a member, a member with `no activate`, or a `deny` line on one member only |
| `unknown SPI` grows | A member has keys of another key server, or of before a `clear` |
| `not in the policy` grows | A member encrypts what this one's policy leaves in clear: the policy was just changed, or its version differs |
| `other addresses inside` grows | An ESP packet whose inner addresses are not those outside: NAT between the members, or an attack |
| `the interface stays closed` in the log | The kernel refused a device, program or SA: the message has the reason |

## Limits

At most 32 group SAs and 512 combinations of networks in a policy, 10000 members, 256 interfaces.
Left out: GDOI, multicast rekey (`GSA_REKEY`, KEK), cooperative key servers, anti-replay
(`replay time`), AES-GCM, transport mode, IPv6, encrypted multicast, members in a VRF, on
tunnels and on PPPoE, `authorization identity` by the name of a `crypto identity`, SNMP objects.

## Internals

**Files.** `gkm.go` (hooks of the engine), `gkm_msg.go` (codec), `gkm_ks.go` and `gkm_gm.go`
(the two roles), `gkm_config.go` and `ios_gkm.go` (model, plan, grammar), `gkm_run.go` (units,
sockets, API), `gkm_dp.go`, `gkm_bpf.go` and `gkm_linux.go` (data path), `cli_gkm.go`.

**In the IKE engine.** Group keys have an engine of their own: a second instance of the same
code (`ike_sa.go`), with its own sockets on UDP port 848. Point-to-point SAs, their rekeying and
their kernel state never meet it. A connection of that instance has no child SAs; a hook takes
the group exchanges (`GSA_AUTH`, `GSA_REGISTRATION`, `GSA_INBAND_REKEY`). The IKE SA stays after
the registration: the server sends new keys through it, acknowledged and retransmitted as every
IKEv2 request is. That is the RFC's in-band rekey, and needs no key encryption key for the group.
Keys are wrapped with AES key wrap with padding (RFC 5649) under a key of the IKE SA.

**Where it differs from the RFC, or goes beyond it.**

- The lifetime of a key (`GSA_KEY_LIFETIME`) is sent although the rekey is in-band, which the RFC
  advises against: a member that lost its server must know when to stop.
- The `deny` lines go to the members in a notification of private type 41071. A member that does
  not know it encrypts them, too. Then *it* cannot talk to bgprouter members about them: they
  accept such packets, but answer in clear.

**Group SAs in Linux.** XFRM finds an SA by the exact destination of the ESP packet, and tunnel
mode has one fixed pair of outer addresses. A group SA has neither. So the kernel encrypts in
tunnel mode between two addresses of its own (240.71.N.1 and .2, never on a wire), on a device
`gkmN` for each outside interface, and small eBPF programs put the packets' addresses back:

    out  clear packet -> bgkm_tx (policy) -> gkmN -> XFRM: ESP 240.71.N.1 > 240.71.N.2
                      -> bgkm_enc: the packet's own source > destination -> outside interface
    in   ESP, SPI of the group -> bgkm_rx: destination 240.71.N.1 -> XFRM -> clear packet
                      -> bgkm_rx again: did it come out of the group's SA, are its addresses
                         those it had outside, does the policy cover it? -> forwarded

`bgkm_tx` remembers a packet's addresses, frame header, mark and priority in a slot (a ring of
1024 for each CPU) whose number travels in the mark (`0x47NNssss`); `bgkm_rx` does the same
through `skb->tc_index`. A packet that may be fragmented and is too large passes `gkmN` twice:
first with mark `0x46NNssss` over a route with a locked MTU, where the kernel fragments it, and
each fragment again for the encryption. ip rules with preference 60 and the tables 1191182336 + N
and + 256 + N belong to it, and XFRM policies with priorities from 0x44000000.

What the kernel asks for, each found with a real one (`TestGKMKernel`):

- The outbound SA sets the mark that the packet has already. Without that, the kernel looks for
  the route of the ESP packet as if it had no mark, and it leaves past `gkmN`: encrypted, but
  with the kernel's own addresses.
- The policies for received packets name no interface: the kernel compares it with the one a
  packet *leaves* by. They are the same for all groups and know a group's SA by its source,
  240.71.0.0; `bgkm_rx` looks whether the SA belongs to the interface. They are two halves of
  the address space, because one for everything would replace that of the crypto maps.
- The route through `gkmN` has a gateway, or the hosts get ICMP redirects.
- `gkmN` has `rp_filter` 2: with 0, a strict `conf/all` counts, which refuses the router's own
  addresses on it.

**Fragments of ESP**, which somebody on the way made, are all sent to the kernel's address by
their addresses alone, the first like the others: only the first has the SPI. The kernel puts
them together and then looks for the SA.

**IVs.** The kernel's `echainiv` makes the IV of a CBC packet by encrypting the sequence number,
multiplied by a salt, with the SA's key. The salt has 128 random bits, made when the SA is set
up: each member, and each SA, has its own. So IVs cannot be predicted without the key, and two
members with one key and the same sequence number have different ones. The kernel test
collects the IVs of two members that send with one key and finds none twice.

**Nothing leaves in clear.** Three things close an interface, each without the others: `bgkm_tx`,
which drops what the policy protects while there is no key; the table `inet bgprouter_gkm`, which
drops everything but IKE while the programs are not on the interface (at boot, or when it was
made anew), by interface *index*; and `bgkm_enc`, which lets only ESP out of `gkmN`.

**Order of a rekey.** The server makes a generation of keys, sends it, and names the activation
delay that is left when the message is made, so that a member that hears it late activates at the
same moment. `gkmDP.sync` gives the kernel inbound SAs first, then outbound SAs, then the policy
that uses them; a replaced outbound SA stays 5 s, because other CPUs still have packets for it.

**Tests.** `gkm_engine_test.go` runs a server and members over a network that loses, repeats and
reorders messages, in simulated time, and checks all the time that every member accepts what any
other sends. `gkm_dp_test.go` runs the programs in the interpreter. `gkm_linux_test.go` (root; the
command is in the file) does it in a real kernel and looks at every packet between the members.
Lab with traffic: `bash lab/test.sh getvpn`.

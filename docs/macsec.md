# MACsec

MACsec (IEEE 802.1AE) encrypts and authenticates every frame on an Ethernet link: between
two routers or switches over a fibre somebody else runs, or between a port and the host on
it. It works below IP, so it covers ARP, routing protocols, VLAN tags and everything else.
The two ends agree on the keys with MACsec Key Agreement (MKA, IEEE 802.1X-2020), from a key
that both have configured, or, for a host on an access port, from its 802.1X login.

Nothing of this is on by default. The commands are those of IOS XE.

- [Quick start](#quick-start)
- [Commands](#commands)
- [Hosts: keys from 802.1X](#hosts-keys-from-8021x)
- [What passes and what does not](#what-passes-and-what-does-not)
- [Changing keys](#changing-keys)
- [MTU](#mtu)
- [With the router's other features](#with-the-routers-other-features)
- [Show and clear](#show-and-clear)
- [Limits](#limits)
- [How it works](#how-it-works)

## Quick start

On both routers, with the same key:

```
key chain WAN macsec
 key 1000
  key-string 0123456789abcdef0123456789abcdef
!
interface eth1
 ip address 192.0.2.1 255.255.255.252
 mka pre-shared-key key-chain WAN
 macsec
```

Make a key of your own: `openssl rand -hex 16`, or `openssl rand -hex 32` for a 256-bit one.
`1000` is the key's name (CKN), any even number of hexadecimal digits up to 64; it goes over
the wire in clear, and both sides must use the same.

`show macsec` says `eth1: Secured` after a few seconds. **From the moment `macsec` is there
until then, nothing passes**, so do not try it on the port you reach the router through
unless the other side is ready, or use `macsec access-control should-secure` while you
migrate, or [`configure terminal` with a confirmed commit](config-management.md).

The other side can be any implementation of MKA with pre-shared keys. For a Linux host,
`wpa_supplicant` (driver `macsec_linux`):

```
eapol_version=3
ap_scan=0
network={
    key_mgmt=NONE
    eapol_flags=0
    macsec_policy=1
    macsec_replay_protect=1
    mka_cak=0123456789abcdef0123456789abcdef
    mka_ckn=1000
}
```

When the router is the key server for `wpa_supplicant` 2.10, leave the cipher at
`gcm-aes-128`: that version makes its MACsec device for 128 bits, its kernel then refuses a
256-bit key, and the link shows as secured on the router while nothing passes.

## Commands

| Command | Meaning, default |
|---|---|
| `key chain NAME macsec` | A set of keys for MACsec. It has nothing to do with a `key chain NAME` of the same name for routing protocols |
| `key HEX` | A key's name (CKN), 2 to 64 hexadecimal digits |
| `key-string HEX` | The key (CAK): 32 digits for 128 bits, 64 for 256 |
| `cryptographic-algorithm aes-128-cmac\|aes-256-cmac` | Follows from the length of the key; a key whose length does not fit is not used |
| `lifetime START END` | When the key is used, as in [other key chains](configuration.md); without it, always. All times are UTC |
| `mka policy NAME` | Settings of the key agreement; without a policy, the defaults below |
| `key-server priority N` | The lowest number becomes the key server, which makes the traffic keys; default 0. 255: never this router. Equal priorities: the lower MAC address |
| `macsec-cipher-suite gcm-aes-128\|gcm-aes-256` | What this router chooses as the key server; default `gcm-aes-128`. It takes both from others |
| `sak-rekey interval SECONDS` | Make a new traffic key regularly, 30 to 65535; default only when a member joins and before the packet numbers of a key run out |
| `include-icv-indicator` | For peers that want the integrity check value announced |
| `confidentiality-offset 0` | Accepted and not kept: see [limits](#limits) |

On an interface:

| Command | Meaning, default |
|---|---|
| `macsec` | Encrypt this link |
| `mka pre-shared-key key-chain NAME [fallback-key-chain NAME]` | The keys, and others for when none of those works |
| `mka policy NAME` | The policy |
| `macsec access-control must-secure\|should-secure` | What happens to unencrypted traffic, [below](#what-passes-and-what-does-not); default `must-secure` |
| `macsec replay-protection window-size N` | How many frames late a frame may arrive; default 0: strictly in order. Raise it when something between the two ends reorders frames |

`macsec` works on physical ports: routed ones, access ports and trunks of the switch, ports
of a bridge group, and members of a port-channel (configure each member; the port-channel
itself has no MACsec). It is refused on subinterfaces, VLAN interfaces, bridges, tunnels and
loopbacks: configure the port below them.

A key chain or policy that does not exist (yet) is not an error: `show macsec` names the
problem, and the port stays closed.

## Hosts: keys from 802.1X

On a port with [802.1X](dot1x.md) and without a `mka pre-shared-key` line, each login makes the
key. Without MACsec, whoever puts a hub between a host and the port gets in with the host's MAC
address; with it, only the host that logged in has the key.

```
interface eth2
 switchport mode access
 switchport access vlan 10
 authentication port-control auto
 dot1x pae authenticator
 macsec
```

- The EAP method must make a session key: EAP-TLS, PEAP, TTLS do, EAP-MD5 does not.
- **The RADIUS server must send the name of the login** next to the key (MS-MPPE-Recv-Key and
  MS-MPPE-Send-Key, which it sends anyway). FreeRADIUS does it with these lines in the
  `post-auth` section of its site (they are there as a comment):

  ```
  if (&reply:EAP-Session-Id) {
      update reply {
          EAP-Key-Name := &reply:EAP-Session-Id
      }
  }
  ```
- On the host, `wpa_supplicant` needs the driver `macsec_linux`, and `macsec_policy=1` in a
  network with `key_mgmt=IEEE8021X`.
- Host mode `single-host` (the default) or `multi-host`: a link has one key. With
  `multi-domain` and `multi-auth` there is no key.
- The router is always the key server here. Every new login (`authentication periodic`)
  makes a new key. The router changes to it when the host shows that it works, and goes on
  with the key before it until then, for as long as the host uses it in the same session. So
  a new login does not interrupt traffic.
- `wpa_supplicant` 2.10 stays with the key of its first login: it cannot set up the new one
  while the old one lives (`Can't create SC, discard peer` in its log), and gives up on it.
  `show mka sessions` then shows both, the older one as secured. Traffic keys still change,
  by the interval of the MKA policy. To force a new key, end the session with
  `clear authentication sessions`, which interrupts traffic for some seconds.
- The router cannot notice a host by its encrypted frames when it has no key for them, for
  example after `clear authentication sessions`. The port therefore goes on asking for a
  login, every `authentication timer restart` seconds.
- A host that logged in but does not use its key within 20 seconds is asked to log in again,
  then once a minute.
- A device without 802.1X that gets in by its MAC address (`mab`), or in the guest VLAN, has no
  key. It needs `macsec access-control should-secure`, where the port passes unencrypted
  frames until a host with a key logs in. IOS calls this choice `authentication linksec policy`.
- The keys are in memory only. After a restart of the router the hosts are asked to log in
  again, which takes a second or two.

`show authentication sessions details` says whether a login gave a key, and why not.

## What passes and what does not

| | `must-secure` (default) | `should-secure` |
|---|---|---|
| No agreement with a peer | nothing, in either direction | everything, unencrypted |
| Secured | only encrypted frames | only encrypted frames |
| The peer disappears | closed 6 seconds later | open again 6 seconds later |

EAPOL, the protocol the keys are agreed on with, is always sent and heard unencrypted.
Nothing else is, not even LLDP or spanning tree, which are encrypted like the rest. Refused
frames are counted in `show macsec`.

`should-secure` protects against listening, not against an attacker: whoever suppresses the
key agreement gets an unencrypted link.

When the router stops or its daemon fails, a must-secure port does not open.

## Changing keys

Without interruption: give the new key a `lifetime` that starts later, on both sides, and
remove the old one when the new one is in use.

```
key chain WAN macsec
 key 1000
  key-string 0123456789abcdef0123456789abcdef
 key 1001
  key-string fedcba9876543210fedcba9876543210
  lifetime 02:00:00 1 March 2027 infinite
```

The keys that are valid now are all agreed on side by side (`show mka sessions` lists one
line per key); the traffic keys come from the newest one that both sides have, and the old
traffic key is kept for the frames under way. The same works without a lifetime when the
key is added on one side after the other. The clocks need not agree to the second:
until both have the new key, the old one is used.

A **fallback key chain** is for when the keys of the first chain do not match: its session is
secured only as long as no key of the first chain has a peer.

## MTU

MACsec adds 32 octets to every frame.

- **Routed port:** the interface keeps its MTU, so that it receives full frames, but packets
  are 32 octets smaller: 1468 by default. IPv6 has this as the interface's IPv6 MTU, IPv4 as
  the `mtu` of every route through the port (`ip route` in the kernel shows it), and OSPF,
  OSPFv3 and IS-IS announce and use it. Protocols that compare MTUs need the same on both
  sides; `ip ospf mtu-ignore` or a configured `mtu` helps with a peer that counts
  differently. When the link carries larger frames, `mtu 1532` gives packets of 1500. A
  subinterface is a device of its own and gets the smaller MTU itself.
- **Switch ports, bridge groups and members of a port-channel:** hosts send frames of full size, so the frames on the
  cable get 32 octets larger, and the port's MTU is raised by that. The link and
  the adapter must carry frames of 1532 octets (plus the VLAN tag).

`show macsec` counts frames that were `too long`.

## With the router's other features

- Addresses, VRF, switch port settings, access lists, NAT, QoS, `monitor session`,
  storm control and the rest stay on the port and see the traffic unencrypted.
- [Port access control](dot1x.md) works on the same port, with a key of the login or a
  configured one: MACsec is the layer below, and the host's MAC address is checked in what was
  decrypted.
- XDP programs would see encrypted frames. [Firewall acceleration](firewall-acceleration.md)
  leaves ports with MACsec to nftables, and [MPLS](mpls-ebpf.md) uses its `tc` program.
- **VPP:** a port with MACsec is forwarded by the kernel; `show dataplane` gives the reason
  ([vpp.md](vpp.md)).
- The firewall needs no rule: EAPOL is not IP.

## Show and clear

```
router# show macsec
eth1: Secured
  Secured for                : 2h14m7s
  Access control             : must-secure
  Replay window              : 0
  SCI                        : 0200000001010001
  Cipher                     : GCM-AES-256
  Traffic key                : AN 1, id 3c1f...00000002, for 14m2s
  ...
```

| Command | Shows |
|---|---|
| `show macsec` | Every port: whether it is secured, or what is missing; cipher, traffic key, counters |
| `show macsec interface IF` | One port |
| `show macsec summary` | One line per port |
| `show mka sessions [interface IF]` | One line per key: `Secured` (its traffic key is in use), `Standby` (a peer answers, another key is used), `Init` (nobody answers) |
| `show mka sessions detail` | With the peers |
| `show mka statistics` | Messages sent, received and refused, by reason |
| `clear mka sessions [interface IF]` | Start the agreement again; the port is closed meanwhile |

`GET /api/macsec` has it all as JSON. Keys are never shown: `show running-config` and the API
hide them as they do every secret, and the names of the keys (CKN) stay readable.

What to do when a port does not get secured is in [operations.md](operations.md#troubleshooting).

## Limits

- **No confidentiality offset of 30 or 50**: Linux encrypts whole frames. A key server that
  asks for one is refused, and `show macsec` says so.
- **No extended packet numbers** (`gcm-aes-xpn-128`, `-256`): the key agreement
  distributes a new key after three quarters of the 32-bit numbers instead. At 100 Gbit/s
  with small packets that is every 20 to 30 seconds.
- No `delay-protection`, and no `mka` settings for in-service upgrades.
- The encryption is done by the CPU; offloading to adapters is not used.
- Needs a kernel with `CONFIG_MACSEC`: the VM image and the common distributions have it,
  WSL2 does not. Without it, must-secure ports stay closed and `show macsec` gives the
  reason.

## How it works

Linux does MACsec in a device of its own on top of the port, and all configuration would
have to move from the port to that device. Here the port stays what it is. Small eBPF
programs on its `tc` hooks take the traffic through a MACsec device beside it:

```
sending    port egress, last  -> ms-eth1 (encrypts) -> mi-eth1 ~ mo-eth1 -> port egress -> cable
receiving  cable -> port ingress, first -> mo-eth1 ~ mi-eth1 -> ms-eth1 (decrypts) -> port ingress
```

A frame that has been through it carries a mark that only these programs set; one from the
cable without MACsec has none and is refused before any other program, the bridge or the
routing sees it. `mo-` and `mi-` are the ends of a veth pair, needed because a port of a
bridge cannot carry a MACsec device itself. The three devices are hidden from
`show interfaces`; `ip -s macsec show` displays the kernel's view.

Packet sockets see frames before any program. The router's own (LLDP, STP, CDP, VRRP, ARP
inspection and others) ask the kernel for the mark and ignore what came in clear on a
must-secure port. This needs Linux 5.19.

With 802.1X, both ends derive the key of the key agreement from the login's session key, its
session ID and the two MAC addresses (`macsec_eap.go`).

The key agreement (`mka.go`) runs one participant per valid key and port, with a message
every 2 seconds; a peer is gone after 6. The key server makes a traffic key when a member
joins, wraps it with a key derived from the CAK, and everybody starts to receive with it
before anybody sends with it, so that a change loses nothing. It changes to another
participant only when that one's members list the router among their live peers; as a
potential peer, they may not be able to use a key yet.

# GETVPN: group encrypted transport

GETVPN encrypts the traffic between many sites of a private network without tunnels. All
members of a **group** share one set of keys, which a **key server** hands out and renews. A
packet is encrypted by the member it leaves through and keeps its own source and destination
address on the outside, so the network between the sites routes it as before, and any member
can decrypt it: there are no pairs of peers, and no traffic is needed before two sites can talk.

It suits a private WAN (MPLS VPN, leased Ethernet) whose addresses are routed end to end. It
does not suit the internet: inner addresses are visible and must be routable, and NAT between
members breaks it. Use [IPsec tunnels or DMVPN](ipsec.md) there.

## Design

**Protocol.** G-IKEv2, [RFC 9838](https://www.rfc-editor.org/rfc/rfc9838) (November 2025, the
successor of GDOI, RFC 6407). This router has IKEv2 only, so there is no GDOI, and routers
that only have GDOI cannot be members. No free implementation of G-IKEv2 was found to test
against: **interoperability is untested**.

**Where it is in the IKE engine.** Group keys have an engine of their own: a second instance of
the same code (`ike_sa.go`), with its own sockets on UDP port 848. Point-to-point SAs, their
rekeying and their kernel state never meet it. A connection of that instance has no child SAs;
a hook takes the group exchanges (`GSA_AUTH`, `GSA_REGISTRATION`, `GSA_INBAND_REKEY`) to
`gkm_ks.go` (key server) and `gkm_gm.go` (member). The IKE SA stays after the registration:
the key server sends new keys through it, acknowledged and retransmitted as every IKEv2
request is. That is the RFC's in-band rekey; it needs no key encryption key (KEK) for the
group, as each member's IKE SA protects its own copy.

**Group SAs in Linux.** XFRM finds an SA by the exact destination of the ESP packet, and tunnel
mode has one fixed pair of outer addresses. A group SA has neither. So the kernel encrypts in
tunnel mode between two addresses of its own (240.71.N.1 and .2, never on a wire), on a device
`gkmN` for each outside interface, and small eBPF programs put the packets' addresses back:

    out  clear packet -> gkm_tx (policy) -> gkmN -> XFRM: ESP 240.71.N.1 > 240.71.N.2
                      -> gkm_enc: the packet's own source > destination -> outside interface
    in   ESP, SPI of the group -> gkm_rx: destination 240.71.N.1 -> XFRM -> clear packet
                      -> gkm_rx again: did it come out of the group's SA? -> forwarded

The kernel does the encryption, fragmentation, path MTU and offloads. All members have the same
SPI and key; the inbound and the outbound SA are two entries of the kernel with the same key.

**What Linux cannot do.**

- *Anti-replay.* A sequence number means nothing when many members send with one SA, so the
  window is off. The time-based check of Cisco puts a time in every packet, for which XFRM has
  no place. **A recorded packet can be sent again until its key has expired.** Short key
  lifetimes limit that; the applications' own protection (TCP, TLS) has to do the rest.
- *AES-GCM.* With one key and many senders two members must never use the same IV, or the key is
  broken. RFC 9838 has sender IDs for that, but the kernel chooses the IV itself. Group SAs
  therefore use AES-CBC with HMAC-SHA-2, whose IVs are unpredictable, and a member refuses a
  key server that hands out GCM.
- *Multicast data, IPv6.* Protected multicast is dropped and counted; IPv6 is not touched.

**Nothing leaves in clear.** Three things close an interface, each without the others: the
program `gkm_tx`, which drops what the policy protects while there is no key; an nftables table
that drops everything but IKE while the programs are not on the interface (at boot, or when it
was made anew); and `gkm_enc`, which lets only ESP out of `gkmN`.

| When | What happens |
|---|---|
| Before the registration | Forwarded traffic is dropped, in both directions. The router's own IKE and routing protocols pass, and what the fail-close access list exempts |
| Rekey | The key server sends the new key to every member. It is accepted at once, used for sending after the activation delay, and the old one is removed after the deactivation delay: no packet is lost |
| The key server is lost | The keys work until their lifetime ends. The member registers at the next key server of its list. Without one, traffic stops when the key expires |
| The daemon restarts or crashes | Programs, SAs and shield stay in the kernel; the new daemon registers again and replaces the keys. The kernel drops the SAs at the end of their lifetime |
| The router reboots | Closed from before the interface is up until the registration |

**Left out:** multicast rekey (`GSA_REKEY`) and with it the KEK, and cooperative key servers:
no standard describes them, and IOS's protocol is not published.

# L2VPN interoperability lab

Two bgprouter PEs and a Cisco IOS XE router, the setup behind the results in
[docs/l2vpn-interop.md](../../docs/l2vpn-interop.md). The addresses here are
documentation ranges; use your own.

```
   ce1 ce2 ce30 ce40               ce3 ce30 ce40
      \ |  |  /                      |  |  /
   [PE1 bgprouter] --VLAN 13-- [PE3 bgprouter]
   192.0.2.1  |                 192.0.2.3
       untagged core
              |
   [Cisco IOS XE] 192.0.2.7  -- Gi0/0/0.100: the EoMPLS CE (VLAN 100)
      BDI200 / BDI300 / BDI400: the Cisco's end of each VPLS
```

PE1 is also the P router between PE3 and the Cisco. OSPF and LDP run on every core
link.

| Service | Signalling | PE1 AC | PE3 AC | Cisco AC |
|---|---|---|---|---|
| VC 100 | LDP FEC 128, PW type 5 | `ac-ce1` (port) | - | Gi0/0/0.100 (dot1Q 100) |
| VPLS 200 | manual LDP FEC 128 | `ac-ce2` | `ac-ce3` | BDI200 |
| VPLS 300 | BGP-AD + LDP FEC 129 | `ac-ce30` | `ac-ce30` | BDI300 |
| VPLS 400 | BGP signalling (RFC 4761) | `ac-ce40` | `ac-ce40` | BDI400 |

## Setting it up

1. Configure the PEs from [pe1.cfg](pe1.cfg) and [pe3.cfg](pe3.cfg), and the Cisco
   from [cisco.cfg](cisco.cfg).
2. Make the CEs on each PE with [ce.sh](ce.sh), a network namespace per CE attached by
   a veth pair (`ac-NAME` is the attachment circuit):

   ```sh
   sh ce.sh ce1 192.168.100.2/24 fd00:100::2/64
   sh ce.sh ce2 192.168.200.2/24 fd00:200::2/64     # ce3 / .3 on PE3
   sh ce.sh ce30 192.168.30.2/24 fd00:30::2/64      # .3 on PE3
   sh ce.sh ce40 192.168.40.2/24 fd00:40::2/64      # .3 on PE3
   ```

   The Cisco end of VC 100 needs a CE on the wire, tagged VLAN 100: in this lab a
   VLAN 100 subinterface of a host on the same segment, in a namespace, 192.168.100.1.
3. Over a core with a 1500-byte MTU, set the CEs' MTU to 1478
   (`ip -n ce2 link set ce mtu 1478`). See "Limitations" in
   [docs/l2vpn.md](../../docs/l2vpn.md).

## Checks

```sh
bgprouter cli -c "show l2vpn atom vc" -c "show l2vpn vfi" -c "show bgp l2vpn vpls"
ip netns exec ce2 ping 192.168.200.1          # the Cisco's BDI200, and .3 (PE3)
ip netns exec ce2 ping -6 fd00:200::1
```

[l2probe.go](l2probe.go) sends and counts raw frames (any EtherType, broadcast,
multicast, unknown unicast, a given size or VLAN tag) and measures TCP and UDP:

```sh
GOOS=linux go build -o l2probe lab/l2vpn/l2probe.go
ip netns exec ce3 ./l2probe recv ce 0x88b5 10 &                 # on PE3
ip netns exec ce2 ./l2probe send ce ff:ff:ff:ff:ff:ff 0x88b5 50 100   # on PE1
ip netns exec ce3 ./l2probe tcp-server 5001 &
ip netns exec ce2 ./l2probe tcp-client 192.168.200.3:5001 8
```

On the Cisco: `show l2vpn atom vc`, `show l2vpn vfi`, `show mpls l2transport vc detail`,
`show bgp l2vpn vpls all`, `show bridge-domain`.

## Cisco notes

- A VPLS attachment circuit on the routed core port is not possible: IOS XE refuses an
  EFP on a port with an IP address, and a subinterface supports only point-to-point
  xconnect. The BDIs serve as the Cisco's CE.
- `suppress-signaling-protocol ldp` is needed for BGP signalling (VPLS 400) and turns
  off LDP signalling for BGP-AD (VPLS 300) towards the same neighbor, so test VPLS 300
  with the Cisco without it.

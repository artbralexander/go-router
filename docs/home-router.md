# Home-router services

Besides routing protocols, bgprouter can act as a home or branch gateway: it takes an
address from the ISP, numbers the LAN, hands out addresses, answers DNS, and runs a
stateful firewall with NAT. The syntax is in [configuration.md](configuration.md#home-router-services);
[ios_test.go](../ios_test.go) (`homeRouterIOS`) is a complete example.

## WAN uplink ([wan.go](../wan.go))

- **DHCPv4 client** (`ip address dhcp [hostname NAME]`): the full RFC 2131 state machine
  (INIT, SELECTING, REQUESTING, BOUND, RENEWING, REBINDING). It installs the address,
  the default route (distance 254) and the DNS servers it learns.
- **Static mode** (JSON `wan.mode: "static"`): a fixed address and gateway.
- **IPv6:**
  - `ipv6 address autoconfig` accepts the ISP's router advertisements for the default
    route.
  - `ipv6 dhcp client pd [hint ::/56]` requests a delegated prefix (RFC 8415 IA_PD).
  - Each LAN with `ipv6 address dhcp-pd subnet-id N` gets the N-th /64 of that prefix.
    The RA daemon then advertises it.

## DHCPv4 server ([dhcp.go](../dhcp.go))

- One pool per LAN interface (`ip dhcp pool IF`) with an address range, default router,
  DNS servers, domain and lease time (default 1 hour).
- Static bindings: `address IP hardware-address MAC`.
- Handles DISCOVER/OFFER/REQUEST/ACK/NAK, RELEASE, DECLINE and INFORM.
- `ip dhcp database FILE` keeps leases across restarts. `show ip dhcp binding` lists them.

## IPv6 router advertisements ([ra.go](../ra.go))

- `ipv6 nd ra` on an interface sends RAs: unsolicited ones to `ff02::1` (at most every
  200 s by default), and replies to router solicitations.
- The RAs advertise the interface's /64s for SLAAC, or the prefixes given with
  `ipv6 nd prefix`.
- Options: RDNSS (RFC 8106), MTU, router lifetime, and the M/O flags.
  `no-default-route` advertises the router without making it a default router.

## DNS forwarder ([dns.go](../dns.go))

- `ip dns server` answers on the DHCP interfaces and on 127.0.0.1, unless
  `ip dns listen` says otherwise.
- **Local names:** names of DHCP clients and `ip host` entries are answered under the
  local domain (`ip domain name`, default `lan`), with their reverse PTR records.
- **Everything else** is forwarded to `ip name-server` upstreams, or to the servers
  learned on the WAN, over UDP and TCP.
- Answers are cached for their TTL (`ip dns cache-size`, default 2000 entries).

## Firewall and NAT ([firewall.go](../firewall.go))

The configuration is compiled into an nftables ruleset (tables `inet bgprouter` and
`ip bgprouter_nat`) and loaded atomically with `nft -f`. Filtering is done by the kernel.

- **Zones:** `ip nat inside` marks an interface as LAN and `ip nat outside` as WAN.
  - LAN traffic is trusted.
  - Traffic leaving through the WAN is masqueraded.
  - Traffic arriving on the WAN is dropped, unless it is a reply, a port forward, a DHCP
    client reply or ICMP.
- **Policies:** `input-policy` and `forward-policy` (default `accept`). With
  `input-policy drop`, the router still accepts BGP (TCP 179), OSPF, DHCP, VXLAN (UDP
  4789), ICMP/ND and loopback traffic, so a policy change cannot cut off routing.
- **Rules:** `rule input|forward|output accept|drop|reject [in IF] [out IF] [src P] [dst P] [proto ...] [dport N[-M]] [comment ...]`.
  Rules are evaluated before the zone defaults.
- **Port forwards:** `ip nat inside source static tcp|udp LOCAL-IP LOCAL-PORT interface WAN-IF PORT`.
- **Extra masquerading:** `ip nat masquerade source PREFIX out|out-not IF`.
- **`mss-clamp`:** clamps the TCP MSS to the path MTU, for PPPoE and tunnels.

`show firewall` prints the ruleset as the kernel currently holds it (`nft list table ...`).

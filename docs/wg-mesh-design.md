# WireGuard mesh for MPLS L3VPN over the Internet: design

Status: **reviewed 2026-12-11**. Decisions are below. Implementation follows the
milestones in section 13.

**Implementation update.** Behaviour added after this design (site cache, direct peering, key rotation,
observability, shared-secret certificates) is described in [wg-mesh.md](wg-mesh.md) and
[wg-mesh-internals.md](wg-mesh-internals.md), not in the sections below. See [WireGuard mesh deployment](wg-mesh.md) for the
running configuration, test coverage and current limits. The daemon publishes
signed advertisements, persists key epochs and endpoint sequences, reconciles
control and VRF devices, and gates VPN forwarding on peer health and AllowedIPs.
The sections below preserve the design history. Sections 18 through 21 supersede
the earlier NAT, trust and session proposals.

## Decisions from the review

| | Decision | Effect on this design |
|---|---|---|
| Q1 | Use the existing `nft -f -` path for the MSS clamp and the MPLS egress drop. | Section 8.1. |
| Q2 | AS 203873 and AS 65007 are examples, not defaults. | Nothing is hard-wired: the mesh AS is the configured `router bgp` AS, or `local-as` per neighbor. |
| Q3 | Use `0xFF57` while it stays unassigned. | Section 4.2. Validation rejects the assigned values 0–28. |
| Q4 | One WireGuard key **per site**. | `key_path` is mesh-wide. All `wg-<vrf>` devices use the same key on different ports. |
| Q5 | **BFD over the tunnel, on by default.** | Section 5.4. Per (VRF, site), between the tunnel addresses; `bfd false` turns it off. A VRF without a `wg_tunnel_address` gets one derived from `bfd_subnet` (section 10). |
| Q6 | **One RD per site.** | The examples use a different RD at each site; RTs are shared. |
| Q7 | The 3850s need LDP (no Inter-AS Option B). **Do not implement LDP yet**: there is no working MPLS in the test environment. | **Option A (VRF-lite) is the boundary.** Milestone d2 (iBGP VPN to the RR, with LDP) is deferred. |
| Q8 | Undecided. | `/metrics` is served on the local API (a Unix socket since the API left TCP). An optional `metrics_listen` address exposes it off-box, and is off by default. |
| Q9a | **Superseded by section 16:** sites may have no static IPv4 and may sit behind NAT or CGNAT. No design element may assume a site knows its own public address. | Section 16. Endpoint data moves from sub-TLV 6 into endpoint records. |
| Q9 | Every site has a public IPv4 address; go-router **is** the NAT device; tunnels carry both IPv4 and IPv6. | Assumption 1 holds: each endpoint is a public IPv4 address on go-router itself. The underlay is IPv4 and the overlay is dual-stack, so the default MTU is 1420. go-router's own firewall must accept the WireGuard ports and mesh BGP/BFD on the WAN side, and must not NAT the WireGuard traffic (section 9.4). |

This document proposes how bgprouter extends an MPLS L3VPN fabric across the public
Internet:

- Sites discover each other through BGP and build a full mesh of WireGuard tunnels.
- Tenant traffic crosses the Internet as plain IP inside per-VRF WireGuard interfaces.
- MPLS labels never leave the site.
- MP-BGP VPNv4/VPNv6 stays the control plane for routes and VRF membership.

The first section lists what already exists. The second lists where the brief collides
with the project's rules. Both shape everything after them.

## 1. What exists today

| Area | State | Where |
|---|---|---|
| BGP speaker | One implementation: 4-byte ASN, MP-BGP (IPv4/IPv6 unicast, VPNv4/VPNv6, L2VPN EVPN), ADD-PATH, route reflection, peer groups, `local-as`, `next-hop-self`, conditional advertisement. | `bgp.go`, `bgp_rib.go`, `bgp_msg.go` |
| Unknown attributes | Unknown optional-transitive attributes are kept and re-sent with the Partial bit set. Unknown non-transitive attributes are dropped. | `bgp_msg.go` (`pathAttrs.Unknown`) |
| RFC 9012 | Only the Encapsulation extended community (VXLAN for EVPN). There is no codec for the Tunnel Encapsulation attribute (type 23). | `evpn_msg.go` |
| VRFs | Linux VRF device and table per VRF, a RIB and a BGP instance per VRF. The leaker imports and exports VPNv4/VPNv6 by RT, with import and export route-maps. The router assigns configured addresses after attaching the interface to its VRF. | `vrf.go`, `vrf_config.go` |
| Labels | **One label per VRF** (default 1000 and up, by the VRF's number). There is a `label -> pop, look up in VRF` entry, and imported VPN routes get `encap mpls LABEL via NH`. If the kernel has no MPLS, the routes stay in the RIB without being programmed. | `vrf.go`, `sys_linux.go`, `netlink_msg.go` |
| Transit | Paths imported into a VRF are **never exported again**: there is no transit between PEs. Section 7 has to change this. | `vrf.go` |
| Netlink | Hand-written rtnetlink: links (vrf, vxlan, bridge), addresses, routes with MPLS lwtunnel encap, MPLS routes. **No generic netlink**, so no WireGuard family yet. | `sys_linux.go`, `dp_linux.go`, `netlink_msg.go` |
| Session security | TCP MD5 (RFC 2385), GTSM (`ttl-security hops`), `maximum-prefix` (warning-only and restart variants), BFD. **No TCP-AO.** | `bgp_sockopt.go`, `config.go` |
| nftables | The firewall renders an nft script and runs `nft -f -`. | `firewall.go` |
| IGPs | IS-IS, OSPFv2 and OSPFv3. **No LDP.** | |
| Observability | JSON API on a local listener (now a Unix socket); the Cisco-style CLI is a client of it. **No Prometheus endpoint.** `slog` structured logs. | `web.go`, `cli*.go` |
| Pure planner pattern | `planL2`: config plus kernel state gives a list of operations, which is unit-tested without a kernel. The WireGuard reconciler will copy this pattern. | `l2_plan.go` |

**Lab kernel (Docker Desktop, WSL2 6.6.87):** `ip link add type wireguard` works and VRFs
work. There is no `CONFIG_MPLS_ROUTING`, and there is no TCP-AO, which needs Linux 6.7 or
later. The QEMU VM image (Alpine `linux-virt`) has MPLS and a newer kernel. It is the
place for dataplane MPLS and TCP-AO tests (see section 12).

## 2. Conflicts with the project rules

The repository has hard rules: **standard library only** (`go.mod` has no `require`),
Go 1.24, and one flat `main` package. Three items in the brief collide with these rules.

| Brief | Conflict | Proposal |
|---|---|---|
| Use `golang.zx2c4.com/wireguard/wgctrl` | Third-party module | **Hand-write the WireGuard generic-netlink client**, the same way rtnetlink is done today. This needs `CTRL_CMD_GETFAMILY`, `WG_CMD_GET_DEVICE` (dump) and `WG_CMD_SET_DEVICE` with nested peer and allowed-IP attributes. It is about 400 lines, with portable encoders and unit tests (`wg_msg.go`, no build tag). Key generation uses `crypto/ecdh` (X25519), which is stdlib. |
| nftables via netlink or `google/nftables` | Third-party module, or a large hand-written nf_tables encoder | **Add the MSS clamp rules to the nft script path the firewall already uses** (`nft -f -`). This shells out to `nft`. The brief only forbids `wg` and `ip`, but it does ask for netlink here. A hand-written nf_tables netlink encoder for two rule shapes is possible, but it is a much larger job. **Open question Q1.** |
| Prometheus client library | Third-party module | Write the text exposition format by hand. It is a few dozen lines. |

## 3. Topology and roles

```
  site A                                     Internet                           site B
 ┌──────────── MPLS core (AS 65007) ─────┐                              ┌──── MPLS core ────┐
 │ PE ── P ── 3850 ASBR/PE ──(link)── go-router A ═══ wg-RED / wg-BLUE ═══ go-router B ── … │
 │            RR 10.101.200.5            │      ╲  iBGP AS 203873 (TCP-MD5/AO, GTSM)   ╱     │
 └───────────────────────────────────────┘       ╲────────── go-router C ───────────╱
```

Each BGP neighbor gets a **role**. This is a new neighbor setting, and it can be inherited
from a peer group:

- **`mesh`**: another go-router over the Internet.
  - Families: VPNv4/VPNv6, plus IPv4/IPv6 unicast for the endpoint routes.
  - The Tunnel Encapsulation attribute is accepted and sent **only** on these sessions.
- **`core`**: the local MPLS side (section 8). The attribute is stripped outbound, and
  ignored and not propagated inbound.
- **none**: unchanged behaviour (default).

The roles drive the attribute filtering, the loop-prevention rules and the
re-origination direction. Routers can still be fully meshed, or use a go-router route
reflector as a `mesh` neighbor with `route_reflector_client` (an existing option). See
also the RR signature option in section 9.

**AS numbers.** The mesh is iBGP in AS 203873, so the default instance runs
`router bgp 203873`. Toward the local core, the choice depends on section 8: either eBGP
to AS 65007 (Option A or B), or `local-as 65007 no-prepend replace-as` toward the RR.
**Open question Q2:** is the go-router also the site's Internet edge that originates
203873's public prefixes? If so, the same instance also carries the upstream eBGP
sessions, and the mesh endpoint routes must never be sent upstream. The roles enforce
that.

## 4. Discovery: the endpoint advertisement

### 4.1 Carrier route

Each site has a **site ID**: an address that names the site in the overlay, such as
10.255.0.1/32 or a /128. It does not have to be reachable in the underlay. The site
advertises the site ID in IPv4 (or IPv6) unicast **on `mesh` sessions only**. The route
carries the Tunnel Encapsulation attribute (type 23).

Every VPN route that the site sends into the mesh has **next hop = site ID**. A receiver
resolves a mesh VPN route this way: next hop → site record (from the endpoint route) →
WireGuard peer on the VRF's interface. It does **not** use a lookup in the underlay RIB.

I chose a carrier route over attaching the attribute to every VPN route for three
reasons:

- one advertisement per site, not one per prefix;
- a key rotation or endpoint change does not touch the VPN routes;
- the Cisco side never sees the attribute.

### 4.2 Tunnel type code

The IANA "BGP Tunnel Encapsulation Attribute Tunnel Types" registry is **First Come First
Served across its whole range (0–65535)**. It has **no experimental or private range**,
and no WireGuard entry. Values 0–28 are assigned and 29–65535 are unassigned (checked
2026-12-11).

- **Proposed default: `0xFF57`** (65367, "W"). This value is configurable
  (`tunnel_type_code`).
- An FCFS registration is cheap, and it removes the collision risk for good. I recommend
  registering a value once the format settles. **Open question Q3.**
- Collision handling: a receiver that interprets 0xFF57 differently would, under RFC
  9012, only ignore or misuse that TLV. It is never a session reset (section 4.5).

### 4.3 Sub-TLVs

> **Implemented format (milestone a):** section 16.3 replaced the endpoint and port
> sub-TLVs (6 and 8). The attribute carries **one** TLV of the WireGuard type, holding
> only the container. The container's inner TLVs are:
> 1 public key, 2 epoch, 3 VRF entry, 4 next key, 5 site signature, 6 site ID,
> 7 endpoint record, 8 wg0 listen port.
> The code is in `tunnelencap.go` (generic RFC 9012) and `wgmesh_msg.go`. The original
> proposal follows for reference.

The sub-TLV registry has **experimental codes 126–127 (1-octet length) and 253–254
(2-octet length)**. Where a registered sub-TLV fits, I use it. All WireGuard-specific data
goes in **one experimental container sub-TLV** with its own inner TLV space. This spends
one code instead of five, and the code is configurable.

The attribute carries **one TLV per public endpoint**. RFC 9012 allows several TLVs, and
allows one Tunnel Egress Endpoint per TLV. A site with both IPv4 and IPv6 endpoints
sends two TLVs.

```
Tunnel Encapsulation attribute (type 23, optional transitive)
 └ TLV  type = tunnel_type_code (0xFF57), 2-octet length
    ├ sub-TLV 6   Tunnel Egress Endpoint   public underlay address (v4 or v6)   [RFC 9012]
    ├ sub-TLV 8   UDP Destination Port     mesh-default listen port              [RFC 9012]
    └ sub-TLV 253 WireGuard container (2-octet length, experimental; configurable)
        inner TLVs (1-octet type, 2-octet length):
        1  public key     32 bytes (Curve25519)
        2  epoch          4 bytes, monotonic key-rotation counter
        3  VRF entry      route target (8 bytes) + listen port (2) [+ tunnel addr],  repeated
        4  next key       32 bytes + epoch (4): announced before a rotation (section 9.3)
        5  signature      Ed25519 (64 bytes) over the canonical encoding of 1–4 and the
                          endpoint/port sub-TLVs (section 9.2)
        6  site ID        echoes the carrier prefix, so the signature covers it
```

**VRF membership by route target.** A VRF entry advertises "this site serves the VRF
that exports RT X, and its WireGuard listener for that VRF is on port P". A local VRF
gets a peer for remote site S on `wg-<vrf>` when any RT in S's VRF entries is in the
local VRF's **import** list. This is the same RT semantics as the VPN routes, and it lets
peers come up before any prefix is exchanged.

### 4.4 Why RFC 9012 fits

RFC 9012 carries exactly this kind of data:

- a tunnel type;
- an egress endpoint;
- a UDP port;
- type-specific parameters.

It is propagated as optional transitive, so a route reflector that does not understand
the tunnel type still carries it. A dedicated SAFI would give cleaner separation
(nothing else ever sees it), but it needs a new capability: Cisco and FRR route
reflectors would not reflect it, and the RR option would be lost. A new transitive
attribute would need its own unassigned code, which is also FCFS-free-for-all, and
gains nothing over type 23. **Recommendation: RFC 9012.**

### 4.5 Robustness toward other implementations

- Receiving, the codec follows RFC 9012 section 13:
  - a malformed attribute is discarded (attribute-discard);
  - an unknown tunnel type or sub-TLV is skipped;
  - a session is never reset because of this attribute.
- On `core` sessions the attribute is **stripped outbound**, so Cisco never sees it.
  Inbound it is ignored.
- On sessions with no role, the attribute is re-sent unchanged. This matches today's
  pass-through for unknown transitive attributes, but the attribute is now parsed.
- Test: an FRR peer in the lab receives endpoint routes with type 0xFF57. The test
  checks that the session stays up, and that FRR re-advertises the attribute
  byte-for-byte to a third speaker (milestone a).

## 5. Transport: the WireGuard mesh

### 5.1 Devices

- **Milestone b (no VRFs):** one `wg0` in the main table, for validating discovery and
  reconciliation.
- **Milestone c and later:** one device per VRF, `wg-<vrf>`.
  - The name is truncated to 15 bytes; on a clash the router uses `wg-<vrf6>-<hash4>`.
  - Each device has its own listen port and private key file. One key for all VRFs is
    also allowed (`key_path` per mesh, or per VRF). **Open question Q4.**

A WireGuard device's UDP socket lives in the namespace where the device was created, and
it routes through the **main** table even when the device itself is enslaved to a VRF.
That is exactly the split this design needs:

- the underlay (encrypted UDP) goes through the default table and the Internet;
- the overlay (decrypted packets) goes into the tenant's VRF.

No fwmark or policy routing is needed.

### 5.2 Desired state

Desired state is derived from the RIBs and is never persisted:

```
wgDevice{
  Name, VRF, ListenPort, MTU, PrivateKey(ref), Addrs[]   // from config
  Peers: map[pubkey]wgPeer{
    Endpoint      // chosen from S's TLVs: same family as our default route, v6 preferred if both
    Keepalive     // 25 s (persistent, so that NATed sites stay reachable)
    AllowedIPs    // prefixes (section 6.2) + S's tunnel address in this VRF
  }
}
```

### 5.3 Reconciliation loop

```
              events (RIB best-path change, endpoint route add/withdraw,
              config reload, peer-health change)       every 30 s
                       │                                   │
                       └──► debounce 200 ms ──► plan ◄─────┘
                                                 │
            desired = f(config, site table, VRF best paths)
            actual  = read(kernel: RTM_GETLINK, RTM_GETADDR, WG_CMD_GET_DEVICE, routes)
            ops     = planWG(desired, actual)   ← pure function, unit-tested like planL2
                                                 │
                                              apply ops in order
                                                 │
                                       errors → metric + retry with backoff
```

**Order inside one device. The VRF gotcha is handled here:**

1. Create the link (`RTM_NEWLINK`, kind `wireguard`).
2. **Set the master to the VRF device**.
3. Bring the link up.
4. **Then** add the addresses.
5. Set the private key and listen port (`WG_CMD_SET_DEVICE`).
6. Set the peers. Each peer update uses `WGPEER_F_REPLACE_ALLOWEDIPS`, so it is atomic
   per peer.
7. Add the routes (`PREFIX dev wg-<vrf>`) in the VRF table.

If the planner finds a device with the wrong master, it moves the master and **then
re-adds the addresses**, because the move just stripped them.

**Properties:**
- **Idempotent:** a second run with nothing changed produces no ops.
- **Ownership:** the router touches only devices it marks as its own, with the link
  alias `bgprouter:wg-mesh`. Peers on those devices that are not in the desired state
  are removed.
- **Restart-safe:** keys come from disk, so public keys stay stable. On startup the
  planner reads the existing devices and changes only what differs. Peers whose sites
  have not been re-learned yet are kept during a **startup grace** (default 120 s, about
  BGP convergence time) instead of being torn down, so a restart does not flap the mesh.

### 5.4 Health feedback into BGP

| Signal | Source | Effect |
|---|---|---|
| Endpoint route withdrawn | BGP | Site removed: its peers and AllowedIPs go. |
| Handshake stale | `WG_CMD_GET_DEVICE` last handshake time, polled every 5 s | Site marked **down**. |
| BFD over the tunnel (optional) | existing BFD engine, between the per-VRF tunnel addresses | Site marked **down** within the BFD detect time. |

**When a site is marked down:**
- Its VPN routes' next hops are unresolved, so they fall out of best-path selection,
  exactly as an unresolved next hop does today.
- If another site advertises the same prefix, the AllowedIPs move to that site's peer.
- The core receives withdrawals or updates for the affected routes.

The handshake is considered stale after **180 s with no handshake**. That is WireGuard's
REJECT_AFTER_TIME. With a 25 s persistent keepalive, a healthy peer re-handshakes at
least every 2 minutes. Handshake-only failover is therefore slow, about 3 minutes, so BFD
over the tunnel addresses is the fast path. It is already implemented and needs only a
neighbor-less BFD session per (VRF, site). **Open question Q5:** what failover target
time do you need?

A site that was marked down is marked up again after a successful handshake, with a
hold-down (default 10 s) against flapping.

## 6. VRFs

### 6.1 Per-VRF interfaces

For each VRF with `wg_listen_port` set:

- `wg-<vrf>`, enslaved to the VRF device;
- optional `wg_tunnel_address` (for example 100.64.1.1/24), used for BFD,
  troubleshooting and pinging across the mesh;
- routes to remote prefixes as `PREFIX dev wg-<vrf>` (no gateway), in the VRF table.

Cryptokey routing picks the peer from the AllowedIPs. Overlapping tenant prefixes in
different VRFs are fine, because they are different devices and different tables.

Existing VRF devices are named after the VRF (`RED`), not `vrf-red`. I keep the existing
naming.

### 6.2 AllowedIPs

For the device `wg-V` and the remote site S:

```
AllowedIPs(V, S) = { prefix p | the best path for p in VRF V is an imported mesh VPN path
                                with next hop = siteID(S) }
                   ∪ { S's tunnel address in V }
```

On one WireGuard device, a prefix can belong to **only one peer**. So AllowedIPs follow
the **best path** only:

- no ECMP across sites on one device;
- multihoming is active/standby by BGP best path;
- failover means moving the prefix from one peer to another (one `SET_DEVICE` per
  affected peer).

A default route (0.0.0.0/0, ::/0) in a VRF is allowed. Without it, the AllowedIPs are
the exact prefixes. WireGuard's own source check then enforces tenant isolation: a packet
arriving on `wg-RED` from site S is dropped unless its source is in AllowedIPs(RED, S).

### 6.3 VRF-to-tunnel mapping from route targets

1. A remote VPN route is imported into local VRF V because one of its RTs is in V's
   import list (unchanged leaker logic).
2. Its next hop is S's site ID, so it resolves to peer S on `wg-V`.
3. If S has no VRF entry matching V's import RTs, S has no peer on `wg-V` and the route
   stays unresolved. This is logged once and shown as a reason in `show`. It happens
   when the RTs are misconfigured.

The leak RT (export 203873:999 in the example) works with no extra code: whichever VRF
imports 999 gets the routes, and its own `wg-` device carries them.

### 6.4 Later: one shared tunnel with VRF demux

The control plane emits `(site, VRF) → prefixes` and `(site, VRF) → reachability`
through a `meshDataplane` interface. The per-VRF WireGuard device is one implementation
of it.

A later shared-tunnel implementation can demultiplex by an inner per-VRF tag. Two
candidate tags:
- the per-VRF label that is already carried in the mesh VPN NLRI, used as a VNI in an
  inner VXLAN or GRE key;
- per-VRF tunnel IPs with policy routing.

Neither needs a change to the discovery format or to the RIB logic. Only the VRF entries
gain a "demux id" inner TLV.

## 7. Re-origination, RD/RT handling and loop prevention

Today, imported VRF paths are never exported again. The gateway needs exactly that,
restricted by role:

| Learned from | Imported into VRF V | Re-advertised to | Next hop | Label |
|---|---|---|---|---|
| `core` | yes (by RT) | `mesh` only | self (site ID) | V's local label (informational on the mesh; future demux id) |
| `mesh` | yes (by RT) | `core` only | self | V's local label (core uses it: pop, then lookup in V) |
| local CE / `network` / `redistribute` in V | | both | self | V's label |

- **RD and RT are kept**: the original RD and the route-target extended communities are
  copied, so they stay end to end. The VRF's export map can still add RTs.
- **Caveat:** if two sites export the same prefix with the **same RD** (for example
  203873:100 everywhere), they are a single path at any RR and the backup is invisible.
  I recommend a unique RD per site (203873:100 at A, a type-1 RD siteIP:100 elsewhere).
  The RT stays shared. **Open question Q6.**

**Loop prevention:**
- iBGP split horizon on the mesh, which already exists.
- A **Site-of-Origin extended community** (`SoO site-ID:0`) is added on re-origination
  into the mesh. A route carrying the router's own SoO is never imported. Two go-routers
  at the same site share the SoO.
- The **direction rule** in the table: a route learned from the mesh is never sent back
  to the mesh, and a route learned from the core is never sent back to the core.
- Optionally, a well-known "via-mesh" community for operator visibility.

**Withdrawals:** the existing leaker already propagates withdrawals. Re-origination adds
one rule: a core withdrawal must withdraw the mesh copy even when another core path
remains. The best path then simply moves, which the leaker already handles.

**RT constraint (RFC 4684, optional):** this is a new SAFI 132 and a feature of its own.
It is only useful when sites carry many VRFs they do not import. I propose it as a later
milestone (e+), after measuring update volume.

## 8. Boundary to the MPLS core: Option A or Option B

The brief asks for go-router to peer with the Cisco RR as a VPNv4/VPNv6 speaker,
Option B-style. A labeled packet from a Cisco PE reaches go-router only if the core has
an **LSP to go-router's next-hop address**. The Cisco PEs push
`[LDP label for go-router][VPN label]`. **go-router has no LDP.** That leaves three
options:

| | Option A (VRF-lite) | Option B, eBGP to a directly connected 3850 ASBR | iBGP to RR as a PE ("B-like") |
|---|---|---|---|
| Boundary link | one 802.1Q sub-interface per VRF | one interface, labeled | any |
| BGP to core | eBGP per VRF (IPv4/IPv6 unicast in the VRF), already supported | eBGP VPNv4/VPNv6, next-hop-self, local labels | iBGP VPNv4/VPNv6 with the RR |
| Labels on the boundary link | none | VPN label only (the neighbor is directly connected; Cisco `mpls bgp forwarding` gives the /32 binding) | VPN label plus LDP transport label |
| Needs from go-router | nothing new | kernel MPLS (exists), per-VRF label pop (exists), `encap mpls` (exists) | **a new LDP implementation**, plus the above |
| RD/RT end to end | no: the Cisco PE re-originates with its own RD/RT | yes | yes |
| Scales with VRFs | one sub-interface and one session per VRF | one session | one session |
| Testable in the Docker lab | **yes, end to end** (no MPLS needed) | control plane in Docker; dataplane under QEMU (kernel MPLS) | QEMU only, and an LDP implementation first |
| Cisco-side prerequisite | VRFs on the 3850 PE | **3850 Inter-AS Option B support (please confirm, Q7)** | none beyond LDP |

**Decided in review (Q7):** the 3850s have no Option B, so only Option A and iBGP to the
RR with LDP remain. LDP waits for an MPLS-capable test environment, so the boundary is
**Option A**. The Option B notes below stay as background.

**Original recommendation:**

- **Milestone d1 = Option A.**
  - It works with code that exists today: dot1q sub-interfaces (`ethN.M`) and VRF CE
    neighbors.
  - It is fully testable in the Docker lab, including the "no MPLS frame leaves the
    Internet interface" assertion.
  - It puts mesh, VRF and WireGuard into production without any label work.
- **Milestone d2 = Option B, with eBGP to a directly connected 3850.**
  - It keeps RD/RT end to end, and needs one session.
  - It needs **no LDP**, because the eBGP neighbor is directly connected. Option B uses
    exactly this.
  - Almost all of its dataplane exists: per-VRF label pop to the VRF, and `encap mpls
    LABEL via ASBR`.
  - The new parts are the role-based re-origination (section 7) and next-hop-self with
    the local label on VPN routes to the core.
- **iBGP to the RR only if the 3850s cannot do Option B.** It costs an LDP
  implementation (downstream-unsolicited, liberal retention, implicit-null for our own
  loopback; RFC 5036 plus the IS-IS we already have). That is a sizeable new protocol, and
  I suggest it as its own project.

**Labels:** the existing allocation, **per-VRF**, is enough in both cases. An incoming
label means "pop, look up in the VRF"; the lookup then forwards to `wg-<vrf>` or to the
core. No per-prefix labels are needed. The per-VRF label is advertised to the core as the
VPN label.

**Packet walk (Option B):**

```
core → Internet: Cisco PE —[LDP][VPN]→ … → ASBR —[label L_red]→ go-router:
                 mpls route L_red: pop, lookup in VRF RED → 10.1.2.0/24 dev wg-RED
                 → WireGuard → UDP to site B's public endpoint (main table)
Internet → core: wg-RED decrypts, packet is in VRF RED →
                 10.9.0.0/16 encap mpls <ASBR's label> via <ASBR link addr> dev eth1
```

**Kernel requirements (documented in `docs/operations.md`):**

- Modules: `wireguard`, `vrf`, `mpls_router` and `mpls_iptunnel` (Option B only).
- Sysctls:
  - `net.mpls.platform_labels=1048575`;
  - `net.mpls.conf.<core-if>.input=1` (Option B);
  - `net.ipv4.tcp_l3mdev_accept=1` (existing, for VRF BGP);
  - `net.ipv4.ip_forward=1` and `net.ipv6.conf.all.forwarding=1`.
- **No MPLS frame ever reaches the Internet interface,** for two reasons:
  - the only routes with `encap mpls` point at core interfaces;
  - `wg-*` devices carry IP only.

  An nft rule on the Internet interface drops ethertype 0x8847/0x8848 egress as a belt
  and braces.

### 8.1 MTU and MSS

- WireGuard overhead is 60 bytes over IPv4 (20 IP + 8 UDP + 32 WireGuard) and 80 over
  IPv6.
- Each device's MTU is set once for all its peers:
  - with a 1500-byte underlay: 1440 if every endpoint in use is IPv4, else 1420;
  - the brief's defaults of 1420 and 1400 keep 20 bytes of headroom for PPPoE or VLANs,
    and I adopt them as defaults;
  - `mtu` per VRF overrides them.
- **MSS clamping per VRF** uses `tcp flags syn tcp option maxseg size set rt mtu` on
  `iifname/oifname "wg-<vrf>"`, in a separate table `inet bgprouter_wgmesh` that the
  firewall code does not own (see Q1).

## 9. Security

### 9.1 Sessions

| Item | State |
|---|---|
| TCP MD5 | Exists (`password`). |
| TCP-AO (RFC 5925) | **New.** `TCP_AO_ADD_KEY` socket options, on Linux 6.7 and later. The lab's WSL2 kernel (6.6) lacks it, so the test runs on the QEMU VM. If the kernel refuses, the session does not start and logs why. It never falls back to no authentication. Key and key-ID per neighbor, with send/receive key IDs for rotation. |
| GTSM | Exists (`ttl_security_hops`). For Internet mesh sessions (multihop) it is useful only where the hop count is stable, so it is documented as optional. |
| Maximum prefix | Exists. Recommended on every mesh session, and separately per family (**new: per-family limits**). |

### 9.2 Accepting and signing advertisements

- Endpoint routes are **accepted only on `mesh` sessions**. They are dropped and counted
  on any other session.
- **Optional signatures** (`require_signatures`):
  - Each site has an Ed25519 signing key (`crypto/ed25519`, stdlib), separate from its
    WireGuard key.
  - Each site configures the trusted sites' public keys: `trusted_sites: {siteID:
    ed25519-pub}`.
  - The signature covers a canonical encoding of site ID, tunnel type, endpoints, ports,
    public key, next key, epoch and the VRF entries.
  - An unsigned or wrongly signed advertisement is ignored, and counted. A compromised RR
    therefore cannot inject a peer or redirect an endpoint.
- **Replay:** the epoch must not go backwards for a site. A lower epoch is ignored.

### 9.3 Key rotation with an epoch

A WireGuard device holds one private key, and a peer's AllowedIPs can belong to only one
public key. Rotation is therefore make-before-break on acceptance, then switch:

1. Site B generates K2 and advertises `next key = K2, epoch n+1` next to `key = K1`.
2. Every other site adds a second peer K2 on the affected devices, with **no AllowedIPs**
   except B's tunnel address. Inbound handshakes from K2 are now accepted.
3. After `rotation_delay` (default 5 min, or once all trusted sites have been seen), B
   switches its devices to K2 and advertises `key = K2, epoch n+1`.
4. Receivers move B's AllowedIPs from K1 to K2 when K2 is the current key **or** has a
   newer handshake than K1, then remove K1.

The outage is at most one handshake, typically under a second.

**Keys at rest:**
- private keys are stored in `key_path`, mode 0600, and created with `O_EXCL`;
- the router refuses to start if the file is group- or world-readable;
- private keys are never logged or sent over the API: the API shows only the public key
  and a fingerprint (first 8 bytes of SHA-256, base64);
- the `wgKey` type implements `slog.LogValuer` and `String()` as `[redacted]`, so an
  accidental log line cannot leak a key.

### 9.4 go-router as the site's NAT and firewall

The WireGuard endpoints are go-router's own WAN addresses, so the mesh must work with the
home-router firewall and NAT (`firewall.go`):

- **Input on the WAN:**
  - accept UDP to `listen_port` and to every `wg_listen_port`;
  - accept TCP 179 and BFD only from configured mesh neighbors.

  These rules are generated from the mesh config. The operator does not have to write
  them.
- **NAT:** the WireGuard sockets are local, so masquerade (postrouting on the WAN) does
  not touch their traffic. Tenant traffic leaves through `wg-<vrf>`, which is not a WAN
  interface, so it is **not** masqueraded.
- **Forwarding:** the `wg-*` devices are treated as inside interfaces of their VRF. The
  firewall's forward policy does not drop VRF-to-tunnel traffic.

## 10. Configuration

Configuration stays in the existing model: JSON, plus IOS grammar and rendering with
round-trip tests.

### 10.1 Schema

```jsonc
{
  "wg_mesh": {
    "enabled": true,
    "site_id": "10.255.0.1",                 // carrier prefix /32 (or IPv6 /128)
    "local_endpoints": ["198.51.100.10", "2001:db8:a::1"],
    "listen_port": 51820,                    // sub-TLV 8; also the wg0 port in milestone b
    "key_path": "/etc/bgprouter/wg.key",     // X25519, generated if absent, 0600
    "tunnel_type_code": 65367,               // 0xFF57, see section 4.2
    "container_subtlv_code": 253,            // experimental range 253–254
    "keepalive": 25,
    "stale_after": 180,                      // seconds without a handshake → site down
    "startup_grace": 120,
    "mtu_v4": 1420, "mtu_v6": 1400,
    "bfd": true,                             // BFD per (VRF, site) over the tunnel (default on)
    "bfd_profile": "",                       // optional, names a bfd profile
    "bfd_subnet": "100.64.0.0/16",           // tunnel addresses for VRFs without wg_tunnel_address:
                                             // a /24 per VRF (position), host = site index
    "metrics_listen": "",                    // e.g. "10.0.0.1:9100"; empty = API listener only
    "signing_key_path": "/etc/bgprouter/sign.key",      // optional Ed25519
    "require_signatures": false,
    "trusted_sites": { "10.255.0.2": "base64-ed25519-pub" },
    "rotation_delay": 300
  },
  "neighbors": [
    { "address": "192.0.2.1", "remote_as": 203873, "wg_mesh": "discovery",
      "families": ["ipv4"],
      "password": "…" ,               // or "tcp_ao": {"key": "…", "send_id": 1, "recv_id": 1}
      "maximum_prefix": 10000 }
  ],
  "vrfs": [
    { "name": "RED", "rd": "10.255.0.1:100",          // one RD per site (Q6)
      "import_rt": ["203873:100"], "export_rt": ["203873:100", "203873:999"],
      "wg_listen_port": 51821, "wg_tunnel_address": "100.64.1.1/24",
      "mtu": 0 }                      // 0 = derive (section 8.1)
  ]
}
```

New fields: `wg_mesh.*`, `neighbors[].wg_mesh` (`discovery` or `vpn`, section 10.3), `neighbors[].tcp_ao`, and the per-VRF
`wg_listen_port`, `wg_tunnel_address` and `mtu`. `rd`, `import_rt` and `export_rt`
already exist.

**Validation** (in `parseConfig`):
- listen ports are unique, and do not collide with the BFD, BGP or DNS ports;
- `site_id` is not inside any VRF prefix that is configured or connected;
- `tunnel_type_code` is not one of the IANA-assigned values 0–28;
- the container code is 126, 127, 253 or 254, unless forced;
- `require_signatures` needs a `signing_key_path` and at least one trusted site.

### 10.2 Example: two sites, VRF RED (milestone d1, Option A to the core)

> Superseded by section 17 (target grammar). This section is kept for the reasoning.


Site A (`router bgp 203873`, Internet 198.51.100.10, core link eth1):

```
hostname site-a
wg-mesh
 site-id 10.255.0.1
 endpoint 198.51.100.10
 endpoint 2001:db8:a::1
 listen-port 51820
 key-path /etc/bgprouter/wg.key
!
vrf definition RED
 rd 10.255.0.1:100
 route-target import 203873:100
 route-target export 203873:100
 route-target export 203873:999
 wg listen-port 51821
 wg tunnel-address 100.64.1.1/24
!
interface GigabitEthernet0/1.100            ! eth1.100, VRF-lite to the 3850 PE
 encapsulation dot1Q 100
 vrf forwarding RED
 ip address 172.16.100.1 255.255.255.252
!
router bgp 203873
 ! discovery: public Internet, to the anchors only, IPv4 unicast only
 neighbor 192.0.2.1 remote-as 203873
 neighbor 192.0.2.1 wg-mesh discovery
 neighbor 192.0.2.1 password <secret>
 neighbor 192.0.2.1 maximum-prefix 1000
 ! VPN: between overlay loopbacks (site IDs), inside wg0
 neighbor 10.255.255.1 remote-as 203873
 neighbor 10.255.255.1 update-source 10.255.0.1
 neighbor 10.255.255.1 wg-mesh vpn
 neighbor 10.255.255.1 maximum-prefix 10000
 address-family ipv4 unicast
  neighbor 192.0.2.1 activate
  no neighbor 10.255.255.1 activate
 address-family vpnv4 unicast
  neighbor 10.255.255.1 activate
 address-family vpnv6 unicast
  neighbor 10.255.255.1 activate
 address-family ipv4 vrf RED
  neighbor 172.16.100.2 remote-as 65007     ! 3850 PE, VRF RED (Option A)
```

Site B is the same, with `site-id 10.255.0.2`, `endpoint 203.0.113.20`, the neighbor
the same anchor neighbors, `update-source 10.255.0.2`, `rd 10.255.0.2:100`, `wg tunnel-address 100.64.1.2/24` and its own
sub-interface. The JSON form is a direct transcription of
section 10.1. Section 7 explains why `role` is needed even for Option A: the VRF-lite
CE neighbor counts as `core` for the direction rule.

### 10.3 Coexistence with MPLS VPNv4/VPNv6

> Superseded by section 17 (target grammar). This section is kept for the reasoning.


The first draft marked mesh neighbors with `neighbor X role mesh`, and activated the
public address directly in `vpnv4 unicast`. That clashes with the existing MPLS VPN
behaviour in five ways:

1. **The same address family means MPLS today.** A VPN route learned under `vpnv4
   unicast` is installed as `encap mpls LABEL via NEXT-HOP`. A mesh route's next hop is
   a site ID, so the VRF FIB would program an MPLS route toward the site ID instead of
   `dev wg-<vrf>`. On a kernel with MPLS, that sends labeled packets out of whatever
   interface reaches the site ID. That is exactly what must never happen.
2. **`role` is already taken.** FRR's `neighbor X local-role` is the RFC 9234 BGP role
   (provider, customer, peer, rs-server, rs-client). A `role mesh` keyword would read
   like that, and would collide if RFC 9234 support is added later.
3. **One neighbor did two jobs.** After section 16, discovery runs over the Internet to
   the anchors, and VPN runs between site IDs inside `wg0`. One public-address neighbor
   with every family active was both.
4. **The transit rule.** Today, imported paths are never exported again. Mesh
   re-origination (section 7) has to be keyed to something explicit, not to the address
   family.
5. **A later MPLS core session (milestone d2) uses the same families.** Both kinds of VPN
   neighbor must be able to live in one `router bgp` without ambiguity.

**Fix: the transport belongs to the neighbor, and is explicit:**

| Neighbor setting | Allowed families | VPN routes received are resolved | VPN routes sent carry |
|---|---|---|---|
| (none) | any | MPLS, as today (`encap mpls` via the next hop) | the VRF label, next hop as today |
| `wg-mesh discovery` | IPv4/IPv6 unicast only; activating VPN is a configuration error | (no VPN) | site-ID routes with the tunnel attribute only. Other unicast routes are not sent, and are not accepted. |
| `wg-mesh vpn` | VPNv4/VPNv6 (IPv4/IPv6 unicast is an error) | **only through the site table, to `dev wg-<vrf>`, never as MPLS.** Unresolved if the site is unknown or down. | next hop = own site ID; the label field carries the VRF label (unused on the wire, reserved as the future demux id) |

- **Validation:** a `wg-mesh vpn` neighbor's address must be a site ID, or an anchor's
  site ID. Its `update-source` must be the local site ID. The session runs inside `wg0`.
- **Mixing:** a VRF may import the same RT from both an MPLS neighbor and a mesh
  neighbor. The best path decides, and each path keeps its own forwarding type. A
  route's forwarding type comes from the neighbor it was learned from, never from the
  address family.
- **The tunnel attribute** is sent only to `wg-mesh discovery` neighbors, and stripped
  toward all others.

`neighbor X wg-mesh {discovery|vpn}` replaces `role mesh` in sections 3, 7 and 10. The
role names in section 7 map like this:
- `mesh` means `wg-mesh vpn`;
- `core` means any other VPN or VRF neighbor (the VRF-lite CE neighbor in Option A).

## 11. Observability

**CLI** (each command has an API endpoint under `/api/wgmesh/...`):

```
show wg-mesh                          local site: id, endpoints, public-key fingerprint, epoch
show wg-mesh peers [vrf NAME]         site, endpoint, key fp, epoch, last handshake, rx/tx,
                                      state (up/stale/down/grace), VRFs, signed y/n
show wg-mesh vrf NAME allowed-ips     peer → prefixes, plus unresolved routes with reasons
show mpls label bindings              local label → VRF; per VRF, remote labels (Option B)
show bgp ipv4 unicast 10.255.0.2/32 detail    decodes the tunnel-encap attribute
```

**Prometheus** (`GET /metrics` on the API listener; text format written by hand):

```
bgprouter_wgmesh_peers{vrf,state}                gauge
bgprouter_wgmesh_handshake_age_seconds{vrf,site} gauge
bgprouter_wgmesh_reconcile_total{result}         counter (ok|error)
bgprouter_wgmesh_reconcile_errors_total{op}      counter
bgprouter_wgmesh_adverts_rejected_total{reason}  counter (role|signature|epoch|malformed)
bgprouter_vrf_routes{vrf,afi,source}             gauge
bgprouter_wgmesh_peer_bytes_total{vrf,site,dir}  counter
```

The API listens on 127.0.0.1 today. Scraping from outside needs a
`metrics_listen` address. **Open question Q8.**

**Logs:** `slog` with the fields `site`, `vrf`, `peer_fp` and `op`. Keys always appear as
fingerprints (section 9.3).

## 12. Testing

### Tests available now

From the repository root, run `go test -count=1 -run 'WG|WireGuard|RouteServer|TunnelEncap' .`.
`TestWGSiteViaRouteServer` passes a signed site through the anchor export policy
and BGP UPDATE codec, then verifies the original site identity and certificate.
It supplies the route directly to the test RIB. It does not start discovery sessions.

For the Linux client, use PowerShell with Docker Desktop and a WireGuard-capable kernel.

```powershell
docker run --rm --network none --cap-add NET_ADMIN -v "${PWD}:/src:ro" -w /src golang:1.24 go test -count=1 -v -run '^TestWGKernel' .
```

Check that both tests print PASS. They can skip on hosts without WireGuard or
network administration privileges. `TestWGKernel` covers device ownership, VRF
attachment and large AllowedIPs updates. `TestWGKernelHandshake` configures two
devices on loopback and checks the handshake time and bidirectional counters.
This test needs no external network and does not exercise VRF payload forwarding.

### Test plan

| Layer | What | Where |
|---|---|---|
| Unit | Tunnel Encapsulation codec: encode/decode round trip, RFC 9012 malformed cases (truncated TLV, bad length, duplicate egress endpoint), unknown types skipped; **fuzz** (`testing.F`, stdlib) on decode, with re-encode of whatever decodes. | `tunnelencap_test.go` |
| Unit | WireGuard genetlink encoders (bytes compared with captured `wg` netlink messages); X25519 keys against RFC 7748 vectors; key file permission checks. | `wg_msg_test.go` |
| Unit | `planWG`: create order (master before address), master move re-adds addresses, idempotency, ownership, startup grace, AllowedIPs moving on best-path change, key rotation steps. | `wg_plan_test.go` |
| In-process | Three `BGP` instances in `mesh` role on 127.0.0.x (as `live_test.go` does), two VRFs with overlapping prefixes, re-origination rules, SoO loop, signature and epoch rejection. | `wgmesh_live_test.go` |
| Docker lab `lab/wgmesh` | 3 go-router sites, VRFs RED and BLUE with **overlapping** prefixes, one FRR per site as the core-side PE (Option A, VRF-lite), and one FRR in the mesh as a pass-through RR for the unknown-tunnel-type test. Checks: mesh forms; VRF isolation (RED host cannot reach BLUE's identical address); failover when a site's container is paused (stale handshake / BFD); `tcpdump -i <internet-if>` sees only UDP to the wg ports and **no 0x8847 frames**; restart of one router does not flap the others. | WSL2 kernel: WireGuard and VRF available |
| QEMU lab `lab/wgmesh-mpls` | Option B dataplane: go-router VM with kernel MPLS, FRR as the ASBR stand-in with VPNv4/VPNv6 labels (FRR in a QEMU guest or a container on the VM bridge); label pop to VRF to wg, and wg to `encap mpls`; TCP-AO sessions. | follows the `lab/rstp` QEMU pattern |

There is no containerlab: the labs use the project's existing docker-compose and QEMU
patterns.

## 13. Milestones

Each milestone ends with: tests, `gofmt`, `go vet` on Windows, Linux and darwin, the full
`go test`, the relevant lab, docs, a commit and push, and a VM rebuild.

| | Content | New files (approx.) |
|---|---|---|
| a | RFC 9012 attribute codec, WireGuard container sub-TLV, signature canonical form; pass-through on non-mesh sessions; FRR pass-through test | `tunnelencap.go` |
| b | `wg_mesh` config, `role`, site table, endpoint route origination and acceptance, generic netlink plus WireGuard client, X25519 keys, `planWG`, `wg0` mesh in the main table, health polling | `wg_msg.go`, `wg_linux.go`, `wg_plan.go`, `wgmesh.go` |
| c | Per-VRF `wg-<vrf>`, VRF entries by RT, AllowedIPs from best paths, `dev wg-<vrf>` routes, MTU, MSS clamp, BFD over tunnel addresses | |
| d1 | Option A boundary: role-based re-origination (section 7), SoO, lab `lab/wgmesh` | |
| d2 | **Deferred (Q7).** iBGP VPNv4/VPNv6 to the RR with LDP and labels, once an MPLS-capable test environment exists | |
| e | TCP-AO, per-family max-prefix, signatures and epoch, key rotation, MPLS egress drop rule | `bgp_tcpao.go` |
| f | CLI, API, `/metrics`, docs (`docs/wg-mesh.md` replaces this design doc) | |

## 14. Assumptions

1. **Every site's go-router has at least one public, reachable endpoint, or is behind
   NAT with port forwarding.** WireGuard does no NAT traversal between two NATed peers.
   With a 25 s keepalive, a NATed site can reach public sites; two NATed sites cannot
   reach each other directly, and there is no relay in this design.
2. Each site has its own MPLS island (AS 65007 with its own RR), not one core stretched
   across sites. If it is one core, the loop rules change: the core would already see
   remote routes.
3. One go-router per site. Two per site (redundancy) works with a shared SoO, but has not
   been designed in detail.
4. Tenant prefixes are unique within a VRF across sites, except for deliberate
   multihoming.
5. VPLS (L2VPN on the RR) is out of scope. Only VPNv4/VPNv6 is carried.

## 15. Open questions

All of these were answered in the review; the answers are in the table at the top of this
document.

- **Q1.** MSS clamp and the MPLS egress drop: is it acceptable to use the existing
  `nft -f -` path, or do you need a hand-written nf_tables netlink encoder? The
  standard-library rule rules out `google/nftables`.
- **Q2.** Is the go-router also the site's Internet edge for AS 203873? Should the
  default instance be AS 203873?
- **Q3.** Should the tunnel type be registered with IANA (FCFS)? Until then, is 0xFF57
  acceptable as the default?
- **Q4.** One WireGuard key per site, or one per VRF?
- **Q5.** What is the failover target? Handshake-only takes about 3 minutes; BFD over the
  tunnel takes about 1 second.
- **Q6.** One RD per VRF for all sites (203873:100), or one per site? A per-site RD is
  needed for visible backup paths.
- **Q7.** Do the 3850s (IOS-XE version?) support Inter-AS Option B (`mpls bgp
  forwarding`, eBGP VPNv4)? If not, d2 becomes iBGP to the RR, which needs LDP.
- **Q8.** Should `/metrics` be reachable off-box, and on which address?
- **Q9.** The brief left the site details blank: how many sites, which have IPv4 and
  IPv6, and which are behind NAT. This decides the endpoint selection and whether
  assumption 1 holds.

## 16. Dynamic and NATed sites (added 2026-12-11)

Some sites have no static IPv4 address, and may be behind NAT or CGNAT. This section
changes sections 3–5. **Rule: no site assumes it knows its own public address.**

### 16.1 Anchors and sites

- **Anchors** are configured static nodes. Each anchor is three things at once:
  - the route reflector for discovery and VPN routes;
  - the rendezvous point that observes the NAT mappings of the sites;
  - the relay of last resort.

  Anchors have static public endpoints, and every site has them configured:
  `anchors: [{endpoint, public_key, signing_key}]`.
- **Sites** always initiate: BGP sessions to the anchors are active-only, and WireGuard
  keepalives start at the site. A site never needs an inbound port forward.
- **Anchors accept sites as dynamic neighbors** (listen range `0.0.0.0/0` and `::/0`),
  authenticated by key rather than by address.
  - This needs **prefix-scoped TCP keys**: MD5 with `TCP_MD5SIG_EXT`/`tcpm_prefixlen`, or
    TCP-AO prefix keys. Today MD5 is configured per peer address only, so this is new
    work.
  - The kernel picks a prefix key by address, before it knows who the peer is. So the TCP
    key is a **mesh-wide shared secret**. Per-site authenticity comes from the Ed25519
    signatures (section 9.2), which are therefore **mandatory** whenever anchors are in
    use.

### 16.2 Two kinds of session

| Session | Runs over | Families | Purpose |
|---|---|---|---|
| Discovery | the public Internet, site to anchor | IPv4/IPv6 unicast (site-ID routes with the tunnel attribute) | find peers, learn endpoints |
| VPN | **inside the control tunnel `wg0`**, between site IDs (overlay loopbacks) | VPNv4/VPNv6 | tenant routes |

- `wg0` is a star from every site to every anchor, in the main table. Its AllowedIPs are
  the peers' site IDs.
- An underlay address change only re-points the WireGuard endpoint. The TCP session
  between the loopbacks keeps running, so **VPN sessions do not reset**.
- Anchors reflect VPN routes over these sessions. Sites do not need VPN sessions with
  each other: a mesh VPN route's next hop is still the originating site's ID, and the
  dataplane goes site to site (section 16.4).
- The BGP hold time must exceed the worst path switch (relay fallback, about 30 s);
  default 90 s.

### 16.3 Endpoint records (replaces the use of sub-TLV 6)

A new inner TLV in the WireGuard container, **endpoint record** (inner type 7), may
appear several times:

```
flags (1)       0x01 static   (configured)
                0x02 dynamic  (a public address read from a local interface)
                0x04 nat      (this site is behind NAT; the address may be absent)
                0x08 observed (seen by an anchor; observer set)
local port (2)  the site's listen port of the device this record describes (wg0 or wg-<vrf>)
address length (1): 0, 4 or 16;  address;  port (2)
sequence (8)    Unix time in milliseconds at the originator
observer (4|16) observing anchor's site ID (observed records only)
signature (64)  observed records only: Ed25519 by the observer over the record and the
                site ID; site-originated records are covered by the site's own signature
```

**Who writes which records:**
- **A site** writes records only for what it actually knows:
  - configured addresses (`static`);
  - public addresses on its own WAN interface (`dynamic`). Addresses in RFC 1918, CGNAT
    100.64/10, ULA, link-local and loopback ranges do not count.
  - Otherwise it writes one `nat` record without an address.
- **An anchor** reads each site's endpoint from its own `wg0` peer state
  (`WG_CMD_GET_DEVICE`): that is the NAT mapping. When it reflects the site's route, it
  appends an `observed` record that the anchor itself signs. The anchors are go-routers,
  so modifying reflected routes is under our control. Cisco never sees these routes.
- **Newer sequence numbers win** per (family, kind). Sequence numbers are timestamps, so
  records from different originators compare correctly when clocks are roughly in step
  (NTP). A record more than 10 minutes in the future is ignored.

### 16.4 Path selection per site pair

Candidates are tried in this order. The first with a handshake wins:

1. **IPv6 direct:** both ends have IPv6 underlay, and the remote has a static, dynamic or
   observed IPv6 endpoint.
2. **IPv4 direct:** the remote has a static or dynamic public IPv4 endpoint.
3. **Coordinated hole punch:** both ends have observed endpoints.
   - A site asks an anchor, over a small **mesh control protocol** (UDP between site IDs
     inside `wg0`), to punch.
   - The anchor sends both sides the peer's observed endpoint and a start time.
   - Both set the peer endpoint at that time, and use a 1 s keepalive for 10 s.
   - With endpoint-independent NAT mapping, this works; with symmetric NAT it does not.
4. **Relay via an anchor:** the anchor runs a UDP relay.
   - The relay allocates one port per site pair and per device, and forwards the
     **still-encrypted** datagrams between the two registered sources. The keys stay end
     to end, and the anchor cannot read tenant traffic.
   - Both sites set that peer's endpoint to `anchor:port`. WireGuard's roaming keeps it
     there.
   - Relay ports are registered over the mesh control protocol. A per-pair rate limit is
     configurable.

**Success and re-probing:**
- Success means a handshake within 5 s (10 s for a punch).
- A working path is kept. Every `reprobe_interval` (default 10 min, backing off up to 1 h
  after failures), a better candidate is tried.
- WireGuard has one endpoint per peer, so a probe **briefly moves the peer**, and moves
  it back if there is no handshake within 5 s. Traffic can stall for up to 5 s per
  failed probe. Re-probing can be turned off.

`show wg-mesh peers` gains a `path` column (`v6-direct`, `v4-direct`, `punched`,
`relay:<anchor>`) and the time of the last probe.

### 16.5 Per-VRF devices behind NAT

**Decided 2026-12-11: keep per-VRF devices.** The consequences are listed after the
comparison below.

Every WireGuard device has its own UDP socket, so it has **its own NAT mapping**. With
per-VRF devices (section 6), each site pair needs, per VRF:
- an observed endpoint, so anchors need a device per VRF to observe it;
- a hole punch;
- a relay channel.

The NAT work is multiplied by the number of VRFs.

**Alternative: one WireGuard device per site, VRF demux by VXLAN inside it.**

| | Per-VRF devices (current design) | One device plus VXLAN VNI per VRF |
|---|---|---|
| NAT mappings, punches, relay channels per site pair | one per VRF | **one** |
| Anchors | a device per VRF | `wg0` only |
| Overlapping prefixes | separate devices | separate VNIs and VRF tables (same as today's L3VNI) |
| Code reuse | new per-VRF reconciler | **existing L3VNI code** (`l3br`/`l3vx` devices, routes via the remote VTEP), with the site ID as VTEP, reached through `wg0` |
| Control plane | VPNv4/VPNv6 | still VPNv4/VPNv6: the label field carries the VNI, plus the VXLAN encapsulation extended community (RFC 9012 section 4) |
| Tenant isolation | AllowedIPs per VRF device | VNI per VRF, plus an nft rule on `wg0` that admits VNI v from site S only if S advertises VRF v |
| Inner MTU (IPv4 underlay) | 1420 (configurable) | 1370 (WireGuard 60 + VXLAN 50 = 110 bytes overhead) |
| Per-VRF listen port in config | needed | not needed |

The key is per site in both cases (Q4), so neither gives per-VRF cryptographic
isolation. The shared device is the "single shared tunnel with VRF demux" that the brief
names as a later option. **Under NAT I recommend doing it now.** If per-VRF devices stay,
the NAT machinery is built once per device, and the anchors need every VRF's device.

**What per-VRF devices mean for NAT traversal:**
- **Endpoint records are scoped to a device.** Each record carries the site's **local
  listen port** of the device it describes: `wg0` or one `wg-<vrf>`. An observed record
  therefore says "the site's device listening on port P is seen as A:Q".
- **Anchors run an observer device per VRF port.** It is not enslaved to anything, has
  no addresses or routes, and its peers have no AllowedIPs. Each site's `wg-<vrf>` has
  the anchor as a keepalive-only peer, so the anchor can read that device's NAT mapping.
  The anchor never carries tenant traffic in plaintext.
- **One punch request covers all VRFs of a site pair.** The anchor answers with the
  observed endpoint of every device they share, and both sides switch all of those peers
  at the same start time.
- **Relay channels are allocated per (site pair, VRF device).** Path selection runs per
  (site pair, VRF), so RED can be punched while BLUE is relayed if their mappings differ.
  `show wg-mesh peers` shows the path per VRF.

### 16.6 WAN address changes

- The router watches address changes over netlink (`RTM_NEWADDR`/`RTM_DELADDR`; the
  netlink subscription already exists).
- When a public address appears or vanishes, the site re-advertises with a new sequence
  number.
- WireGuard's roaming re-learns the new source address from the first authenticated
  packet, usually before BGP converges. The re-advertisement fixes the sites that have
  not heard from the new address yet.
- PersistentKeepalive (default 25 s, configurable) is set on every peer where either end
  is dynamic, behind NAT, or an anchor.

### 16.7 Tests for this section

The Docker lab (`lab/wgmesh-nat`) has:
- two anchors with static addresses;
- site A with a public dynamic address;
- **site B behind NAT:** a netns with `nft ... masquerade`, which keeps ports and so
  behaves like endpoint-independent mapping, so the punch works;
- **site C behind symmetric NAT:** `masquerade fully-random`, so the punch fails and the
  relay is used.

Assertions:
- the chosen paths are A–B `punched` or direct, and B–C and A–C via `relay:anchor`;
- traffic flows in VRFs RED and BLUE, which have overlapping prefixes;
- the **WAN address change during traffic** test: site B's outer address is changed while
  a ping runs. The VPN BGP sessions (over `wg0`) **stay Established, with uptime not
  reset**, and traffic recovers within **N = 10 s** for a direct or punched path, and
  30 s when falling back to the relay.
- `tcpdump` on every Internet-facing interface sees only UDP to WireGuard or relay ports
  and BGP to the anchors. There are no MPLS frames, and no plaintext tenant traffic
  through the relay.

### 16.8 Effect on the milestones

- **a.** The endpoint records replace sub-TLVs 6 and 8, so the attribute carries one
  TLV holding only the container. Endpoint records are scoped by the local listen port,
  and observed records carry their own signature.
- **b.** It gains anchors, `wg0` as the control tunnel, VPN sessions over `wg0`, and
  prefix-scoped TCP keys.
- **New b2.** Path selection, the mesh control protocol, hole punching, the relay, and WAN
  address watching.
- **c.** Per-VRF devices (decided), plus observer devices on the anchors.

## 17. Target configuration grammar (review 2026-12-11)

This replaces the IOS examples in sections 10.2 and 10.3. Their JSON fields stay, renamed
to match. Below is the site B configuration from the review, with notes.

```
hostname site-b
mpls label range 16000 23999
!
interface Loopback0
 ip address 10.255.0.2 255.255.255.255
 ipv6 address 2a06:a005:128f::2/128
interface Dialer0
 description Internet (dynamic v4, static v6)
 ip address negotiated
 ipv6 address 2a0a:6040:fc0a::1/64
interface GigabitEthernet0/0/1
 description to local MPLS core
 ip address 10.0.0.1 255.255.255.252
 mpls ip
!
vrf definition RED
 rd 203873:100
 address-family ipv4
  route-target export 203873:100
  route-target import 203873:100
  route-target export 203873:999
 exit-address-family
 address-family ipv6
  route-target export 203873:100
  route-target import 203873:100
 exit-address-family
 wireguard-overlay
  listen-port 51901
  tunnel-address unnumbered Loopback0
  mtu auto
  tcp adjust-mss auto
  keepalive 25
!
wireguard mesh
 local-identity key MESH-B
 signing key SIGN-B
 site-id 10.255.0.2
 role spoke
 tunnel-type 65000
 source-interface Dialer0
 endpoint advertise ipv4 dynamic
 endpoint advertise ipv6 static
 nat-traversal
  hole-punch
  relay fallback
 path-preference ipv6-direct ipv4-direct hole-punch relay
 path probe-interval 60
 anchor 95.179.224.115 port 51820 key <base64>
 anchor 2a06:a005:128f::1 port 51820 key <base64>
!
router bgp 203873
 bgp router-id 10.255.0.2
 neighbor MESH-DISCOVERY peer-group
 neighbor MESH-DISCOVERY remote-as 203873
 neighbor MESH-DISCOVERY ao MESH-AO
 neighbor 95.179.224.115 peer-group MESH-DISCOVERY
 neighbor 2a06:a005:128f::1 peer-group MESH-DISCOVERY
 neighbor MESH-VPN peer-group
 neighbor MESH-VPN remote-as 203873
 neighbor MESH-VPN update-source Loopback0
 neighbor MESH-VPN transport overlay
 neighbor 10.255.0.1 peer-group MESH-VPN
 neighbor 10.0.0.5 remote-as 65100
 neighbor 10.0.0.5 ebgp-multihop 4
 neighbor 10.0.0.5 update-source GigabitEthernet0/0/1
 address-family ipv4 unicast
  neighbor MESH-DISCOVERY activate
  neighbor MESH-DISCOVERY tunnel-encapsulation wireguard send receive
  network 10.255.0.2 mask 255.255.255.255
 address-family vpnv4
  neighbor MESH-VPN activate
  neighbor MESH-VPN send-community extended
  neighbor MESH-VPN next-hop wireguard-overlay
  neighbor 10.0.0.5 activate
  neighbor 10.0.0.5 send-community extended
  neighbor 10.0.0.5 inter-as option-b
  neighbor 10.0.0.5 next-hop-self
 address-family vpnv6
  ! same as vpnv4
```

### 17.1 What each part means

| Command | Meaning |
|---|---|
| `wireguard-overlay` under a VRF | This VRF gets `wg-<vrf>`. **Only VRFs with this block use the mesh.** |
| `tunnel-address unnumbered Loopback0` | No address of its own. Loopback0's addresses are added as host routes on the **VRF device**, so that packets the router itself originates in the VRF (BFD, ping) have a source. They must not overlap the VRF's prefixes (validated). |
| `mtu auto` | The MTU of `source-interface` minus 80 if any IPv6 underlay is in use, else minus 60. Over PPPoE (1492) that gives 1412. |
| `tcp adjust-mss auto` | MSS = MTU − 40 (IPv4) and MTU − 60 (IPv6), set by the nft clamp on `wg-<vrf>`. |
| `local-identity key NAME`, `signing key NAME` | Named keys in the key store (section 17.4). They are never inline. |
| `role spoke` / `role anchor` | Mesh role. This lives under `wireguard mesh`, so it does not collide with RFC 9234 BGP roles. |
| `tunnel-type 65000` | Unassigned in the IANA registry (29–65535 are free), so it is accepted. 0–28 are refused. |
| `source-interface Dialer0` | The underlay. Dynamic endpoints are read from it, and WAN address changes are watched on it. |
| `endpoint advertise ipv4 dynamic` / `ipv6 static` | Which endpoint records the site writes (section 16.3). The site advertises only what it can see on `source-interface`. Anchors add the observed mappings. |
| `nat-traversal` / `path-preference` | The candidates of section 16.4, in the configured order. |
| `anchor ADDR port P key K` | An anchor's underlay endpoint and WireGuard public key. Lines with the same key are one anchor with several endpoints. |
| `neighbor … transport overlay` | The session runs between loopbacks inside the control tunnel (section 17.2). It must have `update-source` set to a loopback. |
| `tunnel-encapsulation wireguard send receive` | Per family: send our site-ID route with the attribute, accept others' attributes. Only allowed together with discovery neighbors. |
| `next-hop wireguard-overlay` | VPN routes from this neighbor are resolved only through the site table to `wg-<vrf>`, never as MPLS. Our own next hop toward it is our site ID. Neighbors without it (10.0.0.5) keep the MPLS behaviour. This replaces `wg-mesh vpn` from section 10.3. |

### 17.2 The default VRF never forwards over the mesh

Correction from the review: **traffic in the default VRF must never use the mesh.**

- **No device for the default VRF.** A `wg-<vrf>` device exists only for VRFs with a
  `wireguard-overlay` block, and the default VRF cannot have one.
- **The control tunnel `wg-ctl`** (formerly `wg0`) carries only the router's own traffic
  between loopbacks:
  - VPN BGP sessions (`transport overlay`);
  - BFD for those sessions;
  - the mesh control protocol (punch coordination, relay registration).

  It is fenced in three ways:
  - **AllowedIPs:** only the peer's Loopback0 /32 and /128.
  - **Routes:** only those host routes, `dev wg-ctl`. Nothing else in the default table
    points at `wg-ctl`.
  - **nft:** the forward chain drops everything entering or leaving `wg-ctl`. The input
    and output chains allow only loopback-to-loopback BGP (179), BFD (3784/3785) and the
    mesh control port. A remote site therefore cannot route through us, and we cannot
    route default-VRF traffic to it.
- **Discovery sessions carry only site-ID routes:**
  - Inbound, only host routes carrying a valid WireGuard tunnel attribute are accepted.
    Everything else is dropped and counted.
  - Accepted site-ID routes feed only the site table. They are **never installed** in the
    default RIB/FIB via the underlay next hop, which would route loopback traffic in
    plaintext over the Internet.
  - Outbound, only our own site-ID route is sent, whatever else is in the default table.
    The operator does not need a prefix list for this.
- **Re-origination (section 7) only happens between VRFs that have a
  `wireguard-overlay` block and the core.** A route that is in no such VRF never reaches
  the mesh.

The control tunnel is in the default VRF because Loopback0 is. A dedicated hidden VRF
for it would isolate it more strongly, but BGP sessions in the default instance cannot
be bound to another VRF today. The nft fence gives the same guarantee for forwarding.

### 17.3 Grammar and model work this needs

| Item | Today | Needed |
|---|---|---|
| `interface LoopbackN` | done: a dummy device `LoopbackN` (`lo` is left alone), see [configuration](configuration.md#loopback-interfaces) | nothing |
| `interface DialerN`, `ip address negotiated` | [PPPoE](configuration.md#pppoe) uses `source interface` on the dial interface and negotiates IPv4 automatically | accept `ip address negotiated` as an explicit spelling |
| `address-family ipv4\|ipv6` under `vrf definition` with per-family RTs | route targets are flat (one list for both families) | per-family import/export RTs in the model, with the grammar, rendering and round trip. The flat form stays accepted. |
| `mpls label range A B` | fixed per-VRF labels from 1000 | label allocator range; per-VRF labels are taken from it unless set with `mpls label` |
| `mpls ip` on an interface | none | sets `net.mpls.conf.<if>.input=1`. **LDP is not implemented** (see 17.5). |
| `key chain NAME tcp` (TCP-AO) and `neighbor X ao NAME` | MD5 only | TCP-AO (RFC 5925) on Linux 6.7+, IOS-XE-style key chain (key ID, send-id, recv-id, cryptographic-algorithm, key-string). It refuses to start on an older kernel, with a clear error. |
| `neighbor X inter-as option-b` | none | next-hop-self plus a local label for re-originated VPN routes (control plane). Dataplane: see 17.5. |
| `neighbor X transport overlay`, `next-hop wireguard-overlay`, `tunnel-encapsulation wireguard send receive` | none | as in 17.1 |

### 17.4 Key store

- **Exec commands:**
  - `crypto key generate wireguard NAME` creates an X25519 key;
  - `crypto key generate ed25519 NAME` creates a signing key;
  - `crypto key import NAME ...` imports a key;
  - `show crypto key NAME` shows the public key and fingerprint only.
- **Storage:** `/etc/bgprouter/keys/NAME`, mode 0600, directory 0700.
- **The configuration names keys and never contains them.** `show running-config` and
  the API cannot leak private keys.
- **TCP-AO key strings** in a key chain are secrets like today's MD5 password. They are
  rendered in `show running-config` the same way the existing `password` is.

### 17.5 Open points this configuration raises

1. **`mpls ip` plus `inter-as option-b` to 10.0.0.5 with `ebgp-multihop 4`.** For Option
   B, the core has to deliver labeled packets to our next hop. With a multihop neighbor,
   that needs an LSP to us, which means LDP. This conflicts with Q7 (the 3850s have no
   Option B, and LDP waits). Directly connected (no multihop), Option B works without
   LDP. I can implement the grammar and the control plane (labels, next-hop-self,
   re-origination). Forwarding will not work against a multihop core until LDP exists.
   **Question:** is Option A (VRF-lite) still the first boundary, with this as the
   target for later?
2. **`rd 203873:100` at site B.** Q6 chose one RD per site. Is this example value meant
   to be per site (for example `10.255.0.2:100`), or should every site share the RD?
3. **(Decided in 18.3: offline root and certificates, not anchor vouching.)** **Trusting signing keys.** The spoke configuration names only the anchors' WireGuard
   keys. Verifying other sites' signatures needs their signing keys.
   - **Proposal:** each anchor holds the list of authorized sites (`authorized-site
     10.255.0.1 signing-key <b64>`). Spokes trust only the anchors, through a new
     `anchor ... signing-key <b64>`. Anchors add a signed **attestation** record to each
     site advertisement they accept.
   - **Effect:** spokes never need each other's keys, and an anchor is the trust root,
     as it already is for relaying.
   - **Question:** is that trust model acceptable?
4. **`path probe-interval 60`.** A probe moves the peer's endpoint briefly, and a failed
   probe can stall that pair's traffic for up to 5 s. At 60 s, a pair stuck on the relay
   (symmetric NAT) would stall about every minute. Proposal: probe at the configured
   interval, double it after each failure up to 1 h, and reset it on any underlay
   change. `path probe-interval 60 fixed` turns the backoff off.
5. **VPN sessions spoke to spoke (`neighbor 10.255.0.1`).** These need `wg-ctl` between
   every pair, with NAT traversal per pair. VPN sessions only to the anchors' loopbacks
   (anchors as VPN route reflectors) also work. Both are supported; the doc no longer
   assumes either.

## 18. Decisions from the second review (2026-12-11)

### 18.1 Boundary: Option A first, Option B experimental

- **Option A (VRF-lite) is the first boundary:** one dot1Q sub-interface per VRF toward
  the core PE, with eBGP in `address-family ipv4 vrf RED`. This already works today.
- **Option B is built now, behind an experimental marker.** The grammar and control plane
  (next-hop-self, local labels, re-origination) are implemented, and
  `neighbor X inter-as option-b` is accepted with a warning at commit:

  ```
  % experimental: inter-as option-b
  ```

- **Option B never fails silently.** When a VPN route from an `inter-as option-b`
  neighbor has a next hop with no label path, it is kept in the BGP table and not
  installed. Commit and `show bgp vpnv4 unicast` say so:

  ```
  % routes accepted, not installed: no LSP to 10.101.200.7 (12 routes)
  ```

  A next hop has a label path when it is directly connected (a single-hop Option B peer
  that does Option B itself), or when a labeled route to it exists (LDP or BGP-LU, both
  later). With `ebgp-multihop` to a route reflector, the next hops are the core PEs'
  loopbacks, and there is no LSP to them until LDP exists.

### 18.2 Route distinguishers

- **One RD per site, type 1, built from the site ID. The RT is shared.** Examples: site
  B `10.255.0.2:100`, site C `10.255.0.3:100`, and RT `203873:100` everywhere.
- **`rd auto`** derives the RD as `<site-id>:<n>`. n is the assigned number of the VRF's
  first export route target (100 for `203873:100`). n must fit the type-1 RD's 2-octet
  field (0–65535), otherwise `rd auto` is a configuration error and an explicit `rd` is
  needed. `rd auto` needs `wireguard mesh site-id`.

### 18.3 Trust: an offline root and site certificates (replaces anchor vouching)

Anchor vouching (section 17.5) would undo the point of signing: anchors are the route
reflectors, so a compromised anchor could inject a rogue WireGuard peer again. v1 uses
an offline root instead:

- **Spokes trust one thing:** `trust root-key <b64>` (Ed25519) under `wireguard mesh`.
  Several root keys may be configured, for rotating the root.
- **Each site, anchors included, holds a certificate** signed by the root. It contains:
  - serial number;
  - site ID;
  - WireGuard public key;
  - signing public key;
  - role (spoke or anchor);
  - allowed VRFs (route targets);
  - not-before and not-after times.

  Certificates are issued offline with `bgprouter mesh cert issue ...` on the machine that
  holds the root key. Sites load theirs with `crypto cert import NAME`.
- **The certificate rides in the advertisement** (container inner TLV 9). Anchors only
  distribute certificates; they cannot create one.
- **Accepting a site advertisement requires all of the following:**
  - a valid certificate (root signature, time window, serial not revoked);
  - the advertisement's site ID and WireGuard key match the certificate;
  - the advertisement is signed by the certificate's signing key;
  - every VRF entry's RT is in the certificate's allowed VRFs.
- **Observed endpoints** stay signed by the anchor that saw them. A spoke accepts them
  only if both of these hold:
  - the observed site has a valid certificate;
  - the observer's certificate is valid and has the anchor role.
- **The worst a bad anchor can do** is advertise a wrong endpoint. WireGuard's handshake
  then fails, and the connection drops. It cannot be intercepted, because the peer key
  comes from the root-signed certificate.
- **Key rotation:** a new certificate is issued for the new key, and the `next key`
  record (section 9.3) must match a valid certificate as well.
- **Revocation:** short expiry, plus an optional `trust revoke serial N` list. A signed
  CRL can be added later as another inner TLV, without a protocol change.

The container already skips unknown inner TLVs, so certificates, and any later trust
data, extend the wire format without a version change.

### 18.4 Path probing

- **Syntax:**
  - `path probe-interval BASE max MAX` (default `60 max 3600`) doubles the interval after
    each failed probe, up to MAX;
  - `path probe-interval BASE fixed` never backs off.
- **Jitter:** ±20% on every interval, so pairs do not probe in step after an anchor
  restart.
- **Reset to BASE** on events that make a better path likely:
  - the local WAN address changes;
  - the peer's endpoint advertisement changes (a new sequence number with different
    content);
  - the peer's NAT flag changes.
- **Fast revert:** a probe that has no handshake within 3 × the current path's RTT is
  reverted. The timeout is at least 500 ms and at most 2 s, instead of a flat 5 s. The RTT
  is measured by BFD between the tunnel addresses where it runs, otherwise by the mesh
  control protocol's echo over `wg-ctl`.
- **Show:** `show wireguard mesh paths` lists, per site pair and VRF: the current path,
  the RTT, the next probe time, the current backoff, and the last probe result.
- **Why not a side-channel probe:** WireGuard has one endpoint per peer, so a probe has to
  move live traffic. A separate probe interface and key would not help hole-punching,
  because NAT mappings depend on the source port. Backoff plus a fast revert is the
  practical answer.

## 19. Scope change: no NAT for now (2026-12-11)

**Assumption for v1: every site has a public IP address, but it may be dynamic.** No site
is behind NAT or CGNAT. This takes out of scope:

- hole punching, the relay, and the mesh control protocol's punch and relay messages
  (sections 16.4 and 16.5);
- anchor observer devices per VRF.

It keeps:

- **Anchors** with static addresses, as the discovery route reflectors and the point
  every site dials. Dynamic sites cannot be configured by address on the others.
- **Endpoint records**:
  - `static` for configured addresses;
  - `dynamic` for an address read from `source-interface`;
  - newer sequence numbers win.
- **WAN address watching** (section 16.6): re-advertise on change. WireGuard roaming
  usually recovers before BGP converges.
- **Path choice:** only IPv6 direct, then IPv4 direct, in `path-preference` order.
  Probing (section 18.4) only moves a pair back to the preferred family after it has
  fallen back.
- **The control tunnel `wg-ctl`**, and VPN sessions between loopbacks, so a dynamic
  address change never resets a VPN session.

**The wire format does not change.** The `nat` and `observed` flags and anchor-signed
observed records stay defined and tested, and can be enabled later without a protocol
change. The `nat-traversal` block is rejected for now:

```
% not supported yet
```

Milestone b2 shrinks to WAN watching and the IPv6/IPv4 path choice.

## 20. One ASN per site, eBGP between sites (2026-12-11)

**Decision:** every site, and every anchor, has its own ASN (private 4-byte ASNs, for
example 4200000001 and up). Every mesh session is eBGP. This replaces the iBGP mesh in
AS 203873 from sections 3 and 17. 203873 stays only as the RT's administrator field.

### 20.1 Discovery for dynamic addresses (unchanged in purpose)

- **Anchors keep static addresses.** They are the only addresses a site has to know.
- **Each site dials every anchor:** an eBGP multihop discovery session over the Internet,
  with TCP-AO or MD5, IPv4/IPv6 unicast. It carries only the site-ID route with the
  WireGuard tunnel attribute (endpoint records with sequence numbers, the certificate,
  the site signature).
- **Anchors pass site-ID routes on to every other site** as ordinary eBGP transit. The AS
  path gains the anchor's ASN, and that is harmless: discovery routes never reach a FIB
  (section 17.2). Attribute 23 is optional transitive, so it crosses eBGP unchanged.
- **A dynamic address change:**
  1. the site sees it on `source-interface` and re-advertises with a newer sequence
     number;
  2. the anchors pass it on;
  3. peers re-point their WireGuard endpoints.

  WireGuard roaming usually recovers first. Nothing else about the site has to change.
- **Anchors accept sites they cannot know by address or ASN:**
  - **`remote-as external`** on dynamic neighbors: accept any ASN other than our own.
    It is new; listen ranges take a fixed `remote-as` today.
  - **The ASN goes into the certificate** (cert field 10, non-critical). An anchor or
    site accepts a site advertisement only if the advertising AS matches the
    certificate's ASN. For a route passed on by an anchor, the advertising AS is the
    origin AS of the path. A site therefore cannot impersonate another site's AS, and a
    rogue ASN on a dynamic session is refused.
  - TCP keys stay mesh-wide (prefix keys, section 16.1). Identity comes from the
    certificate.

### 20.2 VPN sessions: eBGP between site loopbacks

- VPN sessions run **site to site** over `wg-ctl`, between Loopback0 addresses. They are
  eBGP, with `ebgp-multihop 2` (loopback to loopback) and `update-source Loopback0`.
- **eBGP sets next-hop-self by default**, so a site's VPN routes carry its own site ID as
  next hop. That is exactly what `next-hop wireguard-overlay` resolves.
- **Neighbors can be created automatically:** `neighbor MESH-VPN auto-discover` creates a
  VPN neighbor for every accepted site advertisement:
  - its address is the site ID;
  - its remote AS is the certificate's ASN;
  - it is removed when the site's discovery route is withdrawn.

  This avoids listing every other site on every site. A static `neighbor 10.255.0.1
  peer-group MESH-VPN` still works.
- **Anchors do not carry VPN routes** in this model. They would need
  `next-hop-unchanged` (it exists) and would add their AS to every VPN path. They stay
  discovery-only, which also keeps tenant routes off them.
- **Route-target filtering:** as on any eBGP VPN speaker, a site keeps only the VPN
  routes whose RTs one of its VRFs imports. There is no transit of VPN routes between
  sites, so nothing more is needed.

### 20.3 Loop prevention and the core

- **The AS path does the work** that SoO and the direction rules did in section 7:
  - a route from site A (AS 4200000001) that comes back to A is dropped;
  - routes between sites never loop through a third site.
- **Option A cores with the same ASN at every site** (for example every core PE in AS
  65100): site B's PE would drop routes from site A's core, because 65100 is already in
  the path. Use the existing `neighbor <PE> as-override` on the go-router's VRF neighbor
  toward its PE, as on a hub-and-spoke CE. Or use `allowas-in` on the PEs. **SoO stays
  on as a safety net** against a route going back into the core it came from at
  multi-homed sites.
- **Mesh paths compare by AS path length** like any eBGP paths. A prefix reachable at
  two sites is preferred at the nearer AS path unless policy says otherwise. Per-site
  RDs (section 18.2) keep both paths visible.

### 20.4 Configuration, site B

```
router bgp 4200000002
 bgp router-id 10.255.0.2
 neighbor MESH-DISCOVERY peer-group
 neighbor MESH-DISCOVERY remote-as external
 neighbor MESH-DISCOVERY ebgp-multihop 255
 neighbor MESH-DISCOVERY ao MESH-AO
 neighbor 95.179.224.115 peer-group MESH-DISCOVERY
 neighbor 2a06:a005:128f::1 peer-group MESH-DISCOVERY
 !
 neighbor MESH-VPN peer-group
 neighbor MESH-VPN remote-as external
 neighbor MESH-VPN ebgp-multihop 2
 neighbor MESH-VPN update-source Loopback0
 neighbor MESH-VPN transport overlay
 neighbor MESH-VPN auto-discover
 !
 address-family ipv4 unicast
  neighbor MESH-DISCOVERY activate
  neighbor MESH-DISCOVERY tunnel-encapsulation wireguard send receive
  network 10.255.0.2 mask 255.255.255.255
 address-family vpnv4
  neighbor MESH-VPN activate
  neighbor MESH-VPN send-community extended
  neighbor MESH-VPN next-hop wireguard-overlay
 address-family ipv4 vrf RED
  neighbor 10.0.100.2 remote-as 65100
  neighbor 10.0.100.2 as-override
  neighbor 10.0.100.2 activate
```

The anchor is the same with `bgp listen range 0.0.0.0/0 peer-group MESH-DISCOVERY` (and
`::/0`), and no VPN or VRF parts.

### 20.5 New grammar from this section

- `neighbor X remote-as external`, on static and dynamic neighbors.
- `neighbor PG auto-discover`.
- Certificate field 10: ASN. `bgprouter mesh cert issue --asn N`.
- Prefix-scoped TCP-AO/MD5 keys on listen ranges.

## 21. Site ASN inside the site, anchors as route servers (2026-12-11)

This refines section 20. Where the two differ, this section wins.

### 21.1 One ASN per site, inside and out

- **A site is one AS.** The go-router at the Internet edge and the site's own switches
  and routers (core PEs, RR) share the site's ASN, and run iBGP among themselves.
- **There is no shared core ASN.** Every site's AS is different, so routes from site A's
  core reach site B's core with an AS path like `4200000001`, and nothing drops them.
  Section 20.3's `as-override` advice is withdrawn. SoO stays only for sites with two
  edge routers.
- **Option A inside one AS:** the per-VRF session between go-router and its PE is
  **iBGP**:
  - **go-router side:** `next-hop-self` toward the PE, because remote site IDs are not
    reachable inside the site. Mesh routes (learned over eBGP) go to the iBGP PE as
    usual.
  - **PE side (3850):**
    - the go-router neighbor in the VRF address family must be a
      `route-reflector-client`. Otherwise the PE will not send it VPN routes it learned
      over iBGP from other PEs (iBGP split horizon). This is the PE-side setting to
      document.
    - `internal-vpn-client` (RFC 6368), where IOS-XE supports it, keeps the site-internal
      attributes clean. It is optional.
  - A site whose core uses a different ASN than its edge works too: the session is then
    eBGP, and none of the above is needed.

### 21.2 Anchors are route servers (RFC 7947)

Anchors carry the discovery routes **and** the VPN routes. Each site has its VPN sessions
with the anchors over `wg-ctl`, instead of with every other site, so
`auto-discover` (section 20.2) is no longer needed.

**Transparent by default:** toward a route-server client, the anchor
- **does not prepend its ASN**;
- **leaves the next hop unchanged**: the originating site's ID;
- leaves MED and communities unchanged.

So a VPN route from site A reaches site C looking as if A had sent it directly, and **C
sends the traffic straight to A** over their WireGuard pair. The anchor only carries
routes. It is never in the data path.

**In the path only when traffic really passes through it.** A pair of sites with no
direct path still needs to talk. The case that remains without NAT is **no common
address family**: for example, site A is IPv4-only and site C is IPv6-only.

For such a pair, the anchor serves **per-client views**. Toward C only, A's routes are
sent with:
- **next hop = the anchor's site ID**;
- **the anchor's ASN prepended**, so the path shows the extra hop and its length counts
  in best-path selection.

The anchor then forwards that traffic itself: it has `wg-<vrf>` for the VRFs its
certificate allows, decrypts from A and re-encrypts to C. Every other client still gets
A's routes transparently.

**Deciding direct versus through the anchor:**
- **v1, from the endpoint records:** a pair is direct when the two sites have a common
  address family that `path-preference` allows.
- **Later, from data-plane feedback:** sites report to the anchor (mesh control
  protocol) when a pair's handshake fails although a family matches, for example
  because of an ISP filtering IPv6. The anchor then moves that pair into the relayed
  view, and moves it back once the sites report the direct path working again.

**Several anchors:** each one is an independent route server. A client keeps one path
per anchor. Because the RDs are per site (section 18.2), the same prefix from two sites
stays two routes and is never hidden.

**Trust impact:** a relaying anchor sees the plaintext of the pairs it relays. Its
certificate's allowed VRFs limit this. An anchor whose certificate allows no VRFs can
still be a route server, but cannot relay; its unreachable pairs then stay unreachable,
and say so in `show wireguard mesh paths`.

### 21.3 What the client must accept

- **First-AS check:** a route from a route server starts with the originating site's AS,
  not the anchor's. FRR and Cisco reject that by default (enforce-first-as). Neighbors
  marked as route servers skip the check: `neighbor X route-server` on the client side,
  which go-router sets automatically for `wireguard mesh` anchors.
- **Next hop:** the next hop is not the session peer. That is fine, because
  `next-hop wireguard-overlay` resolves it through the site table, never through the
  session.

### 21.4 Configuration

Site B (AS 4200000002):

```
router bgp 4200000002
 neighbor ANCHORS peer-group
 neighbor ANCHORS remote-as external
 neighbor ANCHORS route-server               ! no first-AS check, keep next hops
 neighbor ANCHORS ebgp-multihop 2
 neighbor ANCHORS update-source Loopback0
 neighbor ANCHORS transport overlay
 neighbor 10.255.255.1 peer-group ANCHORS     ! anchor site IDs, inside wg-ctl
 neighbor 10.255.255.2 peer-group ANCHORS
 ! discovery peers (public anchor addresses) as in section 20.4
 address-family vpnv4
  neighbor ANCHORS activate
  neighbor ANCHORS send-community extended
  neighbor ANCHORS next-hop wireguard-overlay
 address-family ipv4 vrf RED
  neighbor 10.0.100.2 remote-as 4200000002     ! site core PE, iBGP
  neighbor 10.0.100.2 next-hop-self
```

Anchor (AS 4200000100):

```
router bgp 4200000100
 bgp listen range 10.255.0.0/16 peer-group SITES-VPN   ! site IDs, over wg-ctl
 neighbor SITES-VPN peer-group
 neighbor SITES-VPN remote-as external
 neighbor SITES-VPN route-server-client
 neighbor SITES-VPN transport overlay
 address-family vpnv4
  neighbor SITES-VPN activate
  neighbor SITES-VPN next-hop wireguard-overlay
```

### 21.5 New work from this section

| Item | Where |
|---|---|
| `neighbor X route-server-client`: no AS prepend, next hop, MED and communities unchanged (RFC 7947) | `bgp_rib.go` export |
| Per-client views on the anchor for pairs without a direct path (next-hop-self plus prepend for those clients only) | export, using the site table |
| `neighbor X route-server` on clients: skip the first-AS check (adding that check for normal eBGP neighbors as well, as FRR and Cisco do) | `bgp.go` receive |
| Anchor `wg-<vrf>` relaying for its allowed VRFs | milestone c |
| Pair-failure feedback from sites to anchors | later, with the mesh control protocol |

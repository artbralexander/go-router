# LISP

LISP, the Locator/ID Separation Protocol (RFC 9300, RFC 9301), gives a site addresses that do
not depend on where it is connected. Hosts have *endpoint IDs* (EIDs); the site's routers have
*routing locators* (RLOCs) in the network between the sites, the underlay. A *mapping system*
knows which locators an EID prefix is behind. A router asks it when traffic needs an answer
and keeps the answer in its *map cache*. The underlay carries no EID routes, and a site with
two providers, or one that moves, changes its mapping and not its addresses.

`router lisp` is off until it is configured, and every role is turned on by itself:

| Role | Commands | Does |
|---|---|---|
| ITR | `itr`, `itr map-resolver` | Finds the locators of a destination and sends into the tunnel |
| ETR | `etr`, `etr map-server ... key` | Registers our prefixes, answers for them, takes packets out of the tunnel |
| Proxy ITR | `proxy-itr` | An ITR for sources that are not in LISP sites |
| Proxy ETR | `proxy-etr` | Takes packets of LISP sites to everybody else out of the tunnel |
| Map server | `map-server`, `site` | Accepts registrations, passes requests on to the ETRs or answers for them |
| Map resolver | `map-resolver` | Accepts the requests of ITRs |

A router with `itr` and `etr` is an *xTR*. EIDs and locators can each be IPv4 or IPv6, in any
combination.

## A site and a map server

The map server, at 192.0.2.100:

```
router lisp
 service ipv4
  map-server
  map-resolver
 exit-service-ipv4
 site BRANCH1
  authentication-key s3cret
  eid-record 10.1.0.0/16 accept-more-specifics
  eid-record 2001:db8:a::/48
 exit-site
exit-router-lisp
```

The site's router, with locator 192.0.2.1 and as a spare the IPv6 address of eth1:

```
router lisp
 locator-set WAN
  192.0.2.1 priority 1 weight 100
  IPv6-interface eth1 priority 2 weight 100
 exit-locator-set
 service ipv4
  itr map-resolver 192.0.2.100
  itr
  etr map-server 192.0.2.100 key s3cret
  etr
 exit-service-ipv4
 instance-id 0
  service ipv4
   eid-table default
   database-mapping 10.1.0.0/16 locator-set WAN
  exit-service-ipv4
 exit-instance-id
exit-router-lisp
```

The `exit-...` lines are how IOS XE closes a block. They are accepted and not needed.

`service ipv4|ipv6` right under `router lisp` holds what all instances use. The same block
under `instance-id N` has the prefixes and the table of that instance, and a setting there
replaces the common one of its kind (its map servers replace all common map servers, for
example). The *instance ID* keeps EIDs of different tables apart; both ends must use the same.

## Commands

In `router lisp`:

| Command | Default | Meaning |
|---|---|---|
| `locator-table vrf NAME` | default table | Table with the locators: the control socket is bound to it |
| `locator-set NAME` | | Block of locators: `ADDRESS`, `IPv4-interface IF` or `IPv6-interface IF`, each with `priority P weight W`. The lowest priority is used; equal ones share traffic by weight; 255 means never |
| `loc-reach-algorithm rloc-probing` | off | Asks every locator in the map cache each 60 s; three questions without an answer make it *down* until it answers again |
| `service ipv4`, `service ipv6` | | Block of common settings, see below |
| `instance-id N` | | Block of one instance (0 to 16777215) |
| `site NAME` | | Block of the map server, see below |
| `shutdown` | | Stops LISP, withdraws the registrations and keeps the configuration |

In a service block:

| Command | Default | Meaning |
|---|---|---|
| `itr` | off | Ingress tunnel router |
| `itr map-resolver ADDRESS` | | Whom to ask. With several, each try (one a second) goes to the next one |
| `etr` | off | Egress tunnel router |
| `etr map-server ADDRESS key KEY [hash-function sha1\|sha2\|hkdf]` | sha2 | Whom to register with. IOS XE and lispers.net know `sha1` and `sha2`, Open Overlay Router only `sha1`; `hkdf` is RFC 9301's HMAC-SHA256-128+HKDF-SHA256 |
| `etr map-server ADDRESS proxy-reply` | off | Asks the map server to answer for us |
| `etr map-cache-ttl MINUTES` | 1440 | How long others may keep our mappings |
| `map-cache-limit N` | 1000 | Entries of the map cache per instance and family, at most 100000 |
| `proxy-itr V4LOCATOR [V6LOCATOR]`, `proxy-etr` | off | Proxy roles |
| `use-petr ADDRESS [priority P weight W]` | | Where packets go whose destination is in no LISP site; without it they are routed as usual |
| `map-server`, `map-resolver` | off | The roles of the mapping system, for the family of the block |

Only in a service block of an instance:

| Command | Meaning |
|---|---|
| `eid-table default`, `eid-table vrf NAME` | The table the EIDs of the instance are in; one instance per table |
| `database-mapping PREFIX locator-set NAME` | Our EID prefix and its locators. Instead of a set, repeat `database-mapping PREFIX ADDRESS priority P weight W` (or an interface) for each locator |
| `map-cache PREFIX ADDRESS priority P weight W` | A static mapping; repeat it for more locators |
| `map-cache PREFIX map-request\|native-forward\|drop` | What happens to destinations inside it that have no better entry. A proxy ITR needs `map-request` lines for the EID space it serves |

In a site block:

| Command | Meaning |
|---|---|
| `authentication-key KEY [hash-function ...]` | The key of the site's ETRs. With a hash function only that one is accepted |
| `eid-record [instance-id N] PREFIX [accept-more-specifics]` | A prefix the site may register; with the option also prefixes inside it |
| `description TEXT` | |
| `nonce-check strict` | Accept a registration only with a higher nonce than the last, see [Security](#security) |

Keys are hidden from users below privilege 15 and in redacted output, like other secrets.

A locator that has no address, or whose interface is down, is left out of our mapping. The map
servers get the changed mapping at once, and the routers that recently sent us traffic or
requests get a Solicit-Map-Request (SMR), so that they ask again. The same happens for a prefix
that is new or comes back: they may still hold the answer that nobody has it.

## Looking at it

```
router# show ip lisp map-cache
LISP IPv4 Mapping Cache for EID-table default (IID 0), 3 entries
0.0.0.0/0, uptime: 00:00:08, expires: never, via static-send-map-request
  Negative cache entry, action: send-map-request
10.2.0.0/16, uptime: 00:00:05, expires: 23:59:55, via map-reply, complete
  Locator          Uptime    State      Pri/Wgt
  192.0.2.2        00:00:05  up           1/100
  2001:db8::2      00:00:05  up           2/100
128.0.0.0/1, uptime: 00:00:05, expires: 00:14:55, via map-reply, complete
  Negative cache entry, action: natively-forward
```

| Command | Shows |
|---|---|
| `show lisp` | Whether packets are forwarded and by what, counters of each instance's device, roles, map resolvers, map servers with the state of the registration, probed locators |
| `show ip lisp`, `show ipv6 lisp` | The same for one address family |
| `show ip lisp map-cache`, `show ipv6 lisp map-cache` | Mappings of other sites, with `instance-id N` of one instance |
| `show ip lisp database` | Our prefixes and the state of their locators |
| `show lisp statistics` | Counters of messages, errors and limits |
| `show lisp instance-id N ipv4\|ipv6 ...`, `show lisp service ipv4\|ipv6 ...` | The same by instance or family |
| `show lisp site`, `show lisp site NAME`, `show lisp site detail` | Map server: who registered what, when and how |
| `lig EID [instance-id N] [to RESOLVER]`, `lig self ipv4\|ipv6` | Asks the mapping system, prints the answer and changes nothing |
| `clear ip lisp map-cache [instance-id N]`, `clear ipv6 lisp map-cache`, `clear lisp map-cache` | Forgets learned mappings |
| `clear lisp site NAME`, `clear lisp site *` | Map server: forgets registrations until the ETRs repeat them, within a minute |

`lig` for LISP is what `ping` is for IP: `lig self ipv4` shows whether our own registration
arrived and is found.

The same is in the API: `/api/lisp`, `/api/lisp/map-cache`, `/api/lisp/sites`.

## Forwarding

An instance forwards when its service block has an `eid-table`. Both services of an instance must
name the same table; `show lisp` says so when one does not.

**Which packets go into LISP.** As on IOS, a packet does when

- its source is in one of our `database-mapping` prefixes, and
- the table has no route to its destination, or only a default route.

A more specific route always wins: a destination that BGP or a static route knows is reached
without LISP. Everything else is looked up in the map cache:

| Map cache | The packet |
|---|---|
| mapping | is encapsulated to a locator of the lowest priority that is up. Each flow keeps its locator; flows are shared by weight |
| nothing, or a `map-request` entry | waits (the last packet of each address) while the mapping system is asked, and goes on when the answer comes |
| `natively-forward` | takes the default route as if there were no LISP, or goes to the `use-petr` router |
| `drop`, or no locator that is up | is dropped and counted |

Packets of the router itself follow the same rule by their source address:
`ping 10.2.0.1 source 10.1.0.1` goes through LISP, `ping 10.2.0.1` does not.
Policy routing and multi-WAN rules come before LISP and can lead packets around it.

**What comes out.** An ETR takes packets for its own prefixes, a proxy ETR for every destination.
Packets to somebody else, packets whose source is one of our own prefixes, unknown instances and
encrypted packets (lispers.net's `data-plane-security`) are dropped and counted. DSCP and TTL are copied into the
outer header; the inner ones are not changed at the end of the tunnel.

**Proxies.** A proxy ITR attracts traffic of other networks to EIDs. Each `map-cache PREFIX
map-request` line, or static mapping, becomes a route of the router (code `l`, distance 250), so
that BGP can advertise it:

```
router lisp
 instance-id 0
  service ipv4
   eid-table default
   itr map-resolver 192.0.2.100
   proxy-itr 192.0.2.5
   proxy-etr
   map-cache 10.0.0.0/8 map-request
  exit-service-ipv4
 exit-instance-id
exit-router-lisp
!
router bgp 64500
 network 10.0.0.0/8
```

**VRFs.** One instance ID for each VRF keeps the tables of several customers apart over one
underlay, with overlapping addresses if need be:

```
router lisp
 instance-id 7
  service ipv4
   eid-table vrf red
   database-mapping 10.7.1.0/24 locator-set WAN
  exit-service-ipv4
 exit-instance-id
exit-router-lisp
```

The map server has the same instance in its site: `eid-record instance-id 7 10.7.1.0/24`. The
locators are in the default table or in the one that `locator-table vrf NAME` names. In a VRF with a LISP instance,
packets of sources outside the `database-mapping` prefixes that have no route are dropped without
an ICMP message. When the VRF has a default route of its own, kernels from 5.19 until the fix of 2025
send the *router's own* packets in the VRF (a `ping vrf`, a BGP session) by that route instead of
through LISP; the hosts' packets are not affected.

**MTU.** The tunnel costs 36 octets with IPv4 locators and 56 with IPv6 ones. The device `lispN`
of instance N has the MTU of the locator interfaces less that (at least 1280), so hosts are told
to send smaller packets. Where a smaller link follows in the underlay, routers in between
fragment the outer packets. `ip tcp adjust-mss` on the LAN avoids both for TCP.

**In the kernel.** Linux has no LISP device. The kernel's VXLAN-GPE device (`lisp-encap`) writes the
same UDP and tunnel headers with other flag bits. eBPF programs look destinations up in the map cache
and tell the device where to send each packet, others turn received LISP headers into the form
the device takes, and one nftables rule (table `inet bgprouter_lisp`) clears the GPE flag on the way
out. Only packets without a mapping come to the router's process, through the TUN device `lispN`.
So established flows cost no process switch, and fragmentation, segmentation offload and the
firewall work as for any tunnel of the kernel. The alternatives were a TUN device for all packets
(two copies and a process switch each) and eBPF that writes the headers itself (it would have to do
path MTU and offloads again). It needs a kernel with eBPF and VXLAN-GPE (4.18 or later), which the
VM image has; otherwise `show lisp` says *unavailable* and why.

Tunnels stop while the daemon restarts: device, rules and routes go with it.

**On VPP** the kernel does LISP too: the ports of the locator table and of the EID tables are in kernel
mode (`show dataplane` says *LISP*). VPP 26.10 has a LISP plugin, but a packet without a mapping goes
to the plugin's own control plane, which cannot be replaced by another.

**The firewall** opens UDP 4342, and 4341 when an instance is an ETR or proxy ETR. Decapsulated packets
arrive on `lispN` for zones, forward rules and access groups.

## How the protocol is done

- All control messages leave from and go to UDP port 4342. The firewall opens it, in the locator
  table, when a role is on. [Control plane policing](qos.md) lets the configured map servers and
  resolvers and the registered ETRs pass; requests from others are policed.
- An ETR registers every 60 seconds and asks for a Map-Notify. A registration ends at the map
  server three minutes after the last message, at once when an ETR withdraws it (TTL 0).
- RFC 9301 cuts the authentication code to 12 or 16 octets. Open Overlay Router and lispers.net
  send and expect the whole digest. The map server accepts both. An ETR starts with the whole
  digest and alternates until the first Map-Notify comes.
- Routers of one site that register the same prefix are merged when they send their xTR-ID, as
  bgprouter does; the answer has the locators of all.
- The map server answers requests for its own ETR prefixes first, then for sites that asked for
  `proxy-reply`, and passes the others on to an ETR of the site. A request for a hole between the
  sites gets a negative answer for the largest prefix that contains no site, for 15 minutes; for
  a configured prefix that nobody has registered, for 1 minute.
- A mapping that is in use is asked for again before it expires. An entry that was not used
  expires.

Not implemented: the delegated database (LISP-DDT, RFC 8111; one map server, or several with
the same sites, are the whole mapping system), LISP-SEC (RFC 9303), publish/subscribe
(RFC 9437), NAT traversal, map versioning, echo-nonce and locator status bits, multicast EIDs,
unsolicited Map-Notify messages. Mappings with other locator types than addresses are kept, and
the unknown locators are not used.

## Security

LISP protects one thing: registrations, with a key shared by map server and site. **Map-Requests
and Map-Replies are not authenticated, and the data packets are neither authenticated nor
encrypted.** What that means, and what bgprouter does about it:

| Threat | What limits it, and what does not |
|---|---|
| Forged Map-Reply (sends our traffic to somebody else) | Only a reply with the 64-bit random nonce of a request that is waiting is taken, once, and only if it covers the address that was asked for. **Somebody on the path between us and the mapping system sees the nonce and can forge an answer.** LISP-SEC would cover this and is not implemented |
| An ETR claims more than its prefix | Such an answer is taken for what it says, as in every LISP without LISP-SEC. Use `proxy-reply` toward sites that you do not trust: then the map server, which checked the registration, answers |
| Forged registration | HMAC with the site's key, and only prefixes in the site's `eid-record` lines. Use a long random key for each site: a weak one can be guessed offline from one captured message |
| Replayed registration | A nonce that was seen in the last 24 hours is refused. RFC 9301 wants nonces that increase, but several ETRs send random ones, and lispers.net sends the same one every time. **The registrations of an ETR that has only ever sent one nonce are taken again and again, so they can be replayed**; the log names such a router once, and as soon as it sends another nonce the old ones are refused. When all ETRs of a site increase theirs (bgprouter does), `nonce-check strict` closes the rest of the gap. The highest nonces are kept across restarts |
| Forged SMR (makes us ask again) | An SMR never changes the cache. It causes a request to our own map resolver, for entries we have, one in 3 seconds for each |
| Scans: traffic to many addresses, each causing a request | At most 200 new questions a second and 1024 waiting; an address without an answer is asked for 10 times and then left alone for 30 seconds; one packet waits for each address, 256 in all |
| Filling the map cache | `map-cache-limit`. When it is full only entries unused for a minute make room; otherwise new ones are refused and counted |
| Using us to flood a third party (a small request with a forged source, a larger answer) | 20 answers a second (burst 60) to one address, 1000 in all, 16 records in one answer. Do not open port 4342 to the whole internet when the sites are known |
| Forwarding loops between map servers | A request is passed on at most 5 times |
| Forged data packets | **Nothing in LISP stops them**: whoever can send to a locator can send packets with any inner source. Limit UDP 4341 to the underlay with an access list or a firewall rule, and use [IPsec](ipsec.md) between locators where the underlay is not trusted |

All messages go through parsers that are tested with random input, and anything malformed is
counted (`show lisp statistics`) and dropped.

## Peers it was tested with

`lab/lisp/verify.sh` runs bgprouter against four implementations. None of them covers everything:

| Peer | Tested with it | What it does differently |
|---|---|---|
| Open Overlay Router | Both roles, as xTR and as map server: registration, requests, proxy replies, probing, SMR, negative answers, packets both ways | SHA-1 only. When a negative answer replaces a mapping, it keeps the old mapping's TTL, so it can believe for a day that a prefix is gone unless an SMR tells it otherwise. A map server that has just restarted gives such answers until the sites register again (within a minute): restart OOR or clear its cache if it asked in that time |
| lispers.net | Both roles, with SHA-2; packets both ways | Its map server stops when a SHA-1 registration arrives. It refuses authentication codes cut as in the RFC, so bgprouter falls back to whole ones. Its registrations always use the same nonce (see [Security](#security)). It does not act on an SMR, so it keeps an old mapping until the TTL ends |
| freeRtr | The tunnel only: it has no control plane, so its side is a static `map-cache` entry | Accepts packets only from source port 4341 |
| VPP's LISP plugin | Packets both ways, its requests through bgprouter's map resolver, probing | Its registrations in VPP 26.10 carry a wrong authentication code (the plugin gives the crypto engine no data to compute it over), so a map server refuses them and its prefixes have to be a static `map-cache` entry or registered by somebody else. Sends LISP-GPE headers from source port 4341, without an instance ID, which bgprouter takes as instance 0 |

These parts have only been tested between bgprouter routers, for lack of a peer: `hash-function
hkdf`, authentication codes cut as in the RFC, merged registrations of several routers,
`nonce-check strict`, and instances whose EID table is a VRF. SMR has been tested with one
other implementation, Open Overlay Router.

There is no layer 2 LISP (`service ethernet`): Open Overlay Router and freeRtr do not have it,
and no other peer was found that a test could run against.

## Troubleshooting

| Symptom | Look at |
|---|---|
| `lig` finds the other site, but no packet arrives | `show lisp`: *Forwarding* must be *kernel*, and the instance needs `itr` and an `eid-table`. Is the source in a `database-mapping` prefix (`ping ... source`)? Does `show ip route` have a route to the destination that is more specific than the default one? UDP 4341 between the locators |
| Packets arrive (`show lisp` counts *decapsulated*) and are not forwarded | The table's route to the destination, a firewall zone or forward rule without `lispN` |
| Large packets are lost, small ones pass | The path MTU of the underlay, see [Forwarding](#forwarding) |
| `show lisp` says a map server gives *no answer* | Key and hash function on both sides, `show lisp statistics` on the map server (*Authentication failures*, *prefixes not allowed*), UDP 4342 between the locators |
| Registered, but `lig` finds nothing | The instance ID must be the same on both sides; `show lisp site` on the map server; does the site's locator answer (`lig EID to LOCATOR`)? |
| *No locator has an address* in `show ip lisp database` | The interface of the locator is down or has no address of that family, or it is not in the locator table |
| `Negative cache entry, action: natively-forward` for a LISP destination | Nobody had registered it when it was asked for. The entry ends by itself, `clear ip lisp map-cache` forgets it now |
| *Requests without an answer* grows | The map resolver, or the ETR it passes the request to, does not answer; try `lig` |
| Replies *that do not cover the EID* or *without a request* | Forged or very late answers |
| *Registrations seen twice* on the map server | A replay, or with `nonce-check strict` an ETR that sends random nonces or whose clock went back |

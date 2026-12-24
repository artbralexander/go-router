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
requests get a Solicit-Map-Request (SMR), so that they ask again.

## Looking at it

```
router# show ip lisp map-cache
LISP IPv4 Mapping Cache for EID-table default (IID 0), 2 entries
10.2.0.0/16, uptime: 00:00:05, expires: 23:59:55, via map-reply, complete
  Locator          Uptime    State      Pri/Wgt
  192.0.2.2        00:00:05  up           1/100
  2001:db8::2      00:00:05  up           2/100
198.0.0.0/8, uptime: 00:00:05, expires: 00:14:55, via map-reply, complete
  Negative cache entry, action: natively-forward
```

| Command | Shows |
|---|---|
| `show lisp` | Roles, map resolvers, map servers with the state of the registration, probed locators |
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

## Encapsulation

This release has the control plane only: mappings are registered, answered, requested with
`lig` and kept, but packets are not encapsulated yet.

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
| Replayed registration | A nonce that was seen in the last 24 hours is refused. RFC 9301 wants nonces that increase, but several ETRs send random ones. When all ETRs of a site increase theirs (bgprouter does), `nonce-check strict` closes the rest of the gap. The highest nonces are kept across restarts |
| Forged SMR (makes us ask again) | An SMR never changes the cache. It causes a request to our own map resolver, for entries we have, one in 3 seconds for each |
| Scans: traffic to many addresses, each causing a request | At most 200 new questions a second and 1024 waiting; an address without an answer is asked for 10 times and then left alone for 30 seconds; one packet waits for each address, 256 in all |
| Filling the map cache | `map-cache-limit`. When it is full only entries unused for a minute make room; otherwise new ones are refused and counted |
| Using us to flood a third party (a small request with a forged source, a larger answer) | 20 answers a second (burst 60) to one address, 1000 in all, 16 records in one answer. Do not open port 4342 to the whole internet when the sites are known |
| Forwarding loops between map servers | A request is passed on at most 5 times |
| Forged data packets | **Nothing in LISP stops them**: whoever can send to a locator can send packets with any inner source. Limit UDP 4341 to the underlay with an access list or a firewall rule, and use [IPsec](ipsec.md) between locators where the underlay is not trusted |

All messages go through parsers that are tested with random input, and anything malformed is
counted (`show lisp statistics`) and dropped.

## Peers it was tested with

`lab/lisp/verify.sh` runs bgprouter with Open Overlay Router and lispers.net, each as xTR and as
map server: registrations with SHA-1 and SHA-2 and their acknowledgement, requests through each
map server, answers in both directions, proxy replies, probing, SMR and negative answers.
These parts have only been tested between bgprouter routers, for lack of a peer: `hash-function
hkdf`, authentication codes cut as in the RFC, merged registrations of several routers and
`nonce-check strict`.

## Troubleshooting

| Symptom | Look at |
|---|---|
| `show lisp` says a map server gives *no answer* | Key and hash function on both sides, `show lisp statistics` on the map server (*Authentication failures*, *prefixes not allowed*), UDP 4342 between the locators |
| Registered, but `lig` finds nothing | The instance ID must be the same on both sides; `show lisp site` on the map server; does the site's locator answer (`lig EID to LOCATOR`)? |
| *No locator has an address* in `show ip lisp database` | The interface of the locator is down or has no address of that family, or it is not in the locator table |
| `Negative cache entry, action: natively-forward` for a LISP destination | Nobody had registered it when it was asked for. The entry ends by itself, `clear ip lisp map-cache` forgets it now |
| *Requests without an answer* grows | The map resolver, or the ETR it passes the request to, does not answer; try `lig` |
| Replies *that do not cover the EID* or *without a request* | Forged or very late answers |
| *Registrations seen twice* on the map server | A replay, or with `nonce-check strict` an ETR that sends random nonces or whose clock went back |

# DNS forwarder and dynamic DNS

The router runs a caching DNS forwarder for its LANs and, optionally, a dynamic DNS
client that publishes its WAN addresses. Both are off until configured: nothing here
runs without `ip dns server` or `ip ddns update method`.

- Code: [dns.go](../dns.go) (plan, views, resolution), [dns_msg.go](../dns_msg.go)
  (message codec), [dns_cache.go](../dns_cache.go), [dns_upstream.go](../dns_upstream.go)
  (UDP, TCP, DoT, DoH), [dns_local.go](../dns_local.go) (local zone),
  [dns_listen.go](../dns_listen.go) (sockets, client ACL, rate limit),
  [dns_config.go](../dns_config.go) (model and validation), [ios_dns.go](../ios_dns.go)
  (grammar), [dns_ddns.go](../dns_ddns.go) and [dns_tsig.go](../dns_tsig.go) (dynamic
  DNS), [dns_unit.go](../dns_unit.go) (reconciler units, HTTP API),
  [cli_dns.go](../cli_dns.go) (show and clear), DNSSEC validation in
  [dns_dnssec.go](../dns_dnssec.go) (validator), [dns_dnssec_msg.go](../dns_dnssec_msg.go)
  (records and cryptography), [dns_dnssec_config.go](../dns_dnssec_config.go),
  [ios_dns_dnssec.go](../ios_dns_dnssec.go), [dns_dnssec_api.go](../dns_dnssec_api.go);
  blocklists in [dns_block.go](../dns_block.go) (filters, answers, counters, unit),
  [dns_block_list.go](../dns_block_list.go) (formats and storage),
  [dns_block_config.go](../dns_block_config.go), [ios_dns_block.go](../ios_dns_block.go),
  [cli_dns_block.go](../cli_dns_block.go).
- Lab: [lab/dns/verify.sh](../lab/dns/verify.sh), DNSSEC: [lab/dnssec/verify.sh](../lab/dnssec/verify.sh),
  blocklists: [lab/dnsblock/verify.sh](../lab/dnsblock/verify.sh).

## Quick start

```
interface eth1
 ip address 192.168.1.1 255.255.255.0
!
ip dhcp pool eth1
 address range 192.168.1.100 192.168.1.199
 default-router 192.168.1.1
 dns-server 192.168.1.1
!
ip dns server
ip domain name home
ip name-server 9.9.9.9
ip name-server 2620:fe::fe
ip host nas 192.168.1.5 fd00::5
```

LAN clients now resolve `nas.home` locally, get the names of DHCP clients under
`home`, and everything else through Quad9, cached.

## Where it listens, and who may ask

**Listeners.** Without `ip dns listen`, the forwarder listens on:

- `127.0.0.1` and `::1`;
- every address of the interfaces that run a DHCPv4 pool, a DHCPv6 server or router
  advertisements (link-local addresses excluded), so IPv6 clients that learned the
  router's address from an RA (RDNSS) get an answer;
- the address of each DHCP pool that is given by address.

`ip dns listen A.B.C.D|X:X::X [port N]` and `ip dns listen interface IFNAME` replace
those defaults (both may be repeated). The router announces itself as DNS server in its
router advertisements (RDNSS) only on interfaces the forwarder listens on: every RA
interface with the default listeners, and with explicit ones only those named in
`ip dns listen interface`. With `ip dns listen ADDRESS` only, set
`ipv6 nd ra dns server X:X::X` yourself. The announced address (an interface address
in an advertised prefix, or `<delegated prefix>::1`) is an interface address, so a
listener is opened on it at the next rescan when the prefix changes; the cache is kept.
The forwarder never binds the wildcard `::` or `0.0.0.0`. Interface listeners follow address changes:
the forwarder rescans every 5 s and binds or closes sockets. An interface in a VRF is
served with sockets bound to that VRF, so clients of a VRF are answered in it.

**VRFs.** `ip dns server vrf NAME|default` (repeatable; `default` is the global table)
chooses the tables the forwarder answers in, and no others. In each of them it listens on
the `ip dns listen` addresses and interfaces that are in it; in a table with none, on the
addresses of its configured interfaces, the WAN excepted. Without the line, the listeners
above decide. The router does not offer itself as DNS server (DHCP, RDNSS) in a VRF where it
does not answer. See [Services in VRFs](system.md#services-in-vrfs).

**One address in several tables.** The same address, for example a shared loopback, may
exist in the global table and in any number of VRFs. `ip dns listen` opens a listener for
each copy, and clients of each table are answered in it, over UDP and TCP. Removing one copy
does not affect the others.

**Firewall.** With `input-policy drop` (or a WAN zone), port 53 (UDP and TCP) is opened
on the listening interfaces. Each listener's sockets are bound to its interface
(or to its VRF), so a guest LAN cannot reach the forwarder through another LAN's
address: the query finds no socket. Explicit listen
addresses are opened on non-WAN interfaces.

**Loopback addresses.** A DNS server address on a loopback (`interface LoopbackN`, for
example one address that DHCP hands out to every subnet and that OSPF advertises) is
reached through the other interfaces, never through the loopback device itself. Its
listener is therefore bound only to its VRF (nothing in the global table), so a query to
it is answered whichever interface it arrives on; who may ask is up to the client ACL
below. With `ip dns listen interface LoopbackN` the firewall opens the loopback's
addresses on every non-WAN interface, as for explicit listen addresses. Before this, such
a listener was bound to the loopback device and answered nothing. A WAN interface is opened only if you name
it in `ip dns listen interface`.

**Client ACL: never an open resolver.** A query is answered only if it comes from

- the router itself (loopback), or
- with `ip dns server access-group NAME`: an address permitted by the standard
  access list `NAME` (IPv4) or the IPv6 access list of the same name (source only);
- without an access group: an address inside a subnet of a non-WAN interface. The WAN
  interface (`ip address dhcp`, the firewall's WAN zone, PPPoE) never counts as LAN.

Everyone else gets REFUSED, counted as `refused` in `show dns`. A refused query is
never forwarded. `TestDNSNotAnOpenResolver` checks this.

**Rate limit.** `ip dns rate-limit N` allows each client N queries per second, with a
burst of 2N; IPv6 clients are counted per /64. Excess queries are dropped silently
(`rate_limited`). Loopback is never limited. Default: no limit.

## Upstream servers

- `ip name-server A [B ...]` (IPv4 or IPv6, several per line or several lines) are the
  default upstreams. Without any, the servers learned on the WAN (DHCPv4, DHCPv6, PPPoE)
  are used, in the WAN's VRF.
- `ip name-server vrf NAME A` gives the clients of VRF `NAME` their own upstreams,
  reached through that VRF.
- `ip domain timeout S` (default 2 s) is the wait for one answer; `ip domain retry N`
  (default 0) is how many more rounds through the servers are tried.
- `ip domain lookup source-interface IFNAME` sends upstream queries from that
  interface's address.
- **Health.** Servers are tried in order. A server that fails three times in a row is
  held down for 30 s and tried last; `show dns` shows it as `down`. A SERVFAIL or
  REFUSED answer moves on to the next server.
- **EDNS.** Upstream queries carry EDNS(0) with a 1232-byte buffer (the DNS flag day
  value) and the client's DO bit. A server that answers FORMERR or NOTIMP to EDNS is
  asked again without it.
- **Truncation.** A truncated UDP answer is fetched again over TCP.
- **Spoofing.** Each upstream query has a random ID and source port of its own; an
  answer is taken only from the server asked, with that ID and the same question.

### Encrypted upstreams: DoT and DoH

Configure them as forwarders of a view (the default view for everyone):

```
ip dns view default
 dns forwarder 1.1.1.1 tls one.one.one.one                    ! DNS over TLS, port 853
 dns forwarder 9.9.9.9 port 443 https https://dns.quad9.net/dns-query
 dns forwarder vrf red 10.9.0.53 port 5353                    ! plain, through VRF red
 dns forwarding source-interface eth0
```

- `tls NAME`: RFC 7858. The server's certificate must be valid for `NAME` (SNI and
  verification against the system roots). Connections are kept open and reused.
- `https URL`: RFC 8484, POST with `application/dns-message` and message ID 0, over
  HTTP/2 when the server offers it. The URL's host is used for SNI and verification;
  the connection goes to the configured address, so no bootstrap DNS is needed.
- A certificate error is shown in `show dns` as the server's last error. There is no
  fallback to plain DNS.

## Local names

- **Local domain**: `ip domain name NAME` (default `lan`). DHCP clients' host names are
  published under it (`laptop.home`), with their PTR records. Names a client may not
  claim (`wpad`, `isatap`, `localhost`) are ignored, and a static entry wins over a
  DHCP client of the same name. A new or released lease
  counts at once; one that expires, within a second.
- **Search list**: `ip domain list NAME` (repeatable). A single-label query (`nas`) is
  answered from the local domain and then each search domain, as a CNAME to the full
  name plus its records. The DHCP and RA services hand the domain to clients through
  their own settings.
- **Records** (`ip host`, all repeatable, all with a `no` form):

  | Command | Record |
  |---|---|
  | `ip host NAME A.B.C.D [X:X::X ...]` | A and AAAA (up to 8 addresses), with automatic PTR |
  | `ip host NAME cname TARGET` | CNAME; followed locally up to 8 steps, or forwarded |
  | `ip host NAME mx PREF HOST` | MX |
  | `ip host NAME srv PRIO WEIGHT PORT TARGET` | SRV |
  | `ip host NAME txt TEXT` | TXT (split into 255-byte strings) |
  | `ip host NAME ns HOST` | NS |
  | `ip host REVERSE-NAME ptr HOST` | PTR, overrides the automatic one |
  | `ip host *.NAME ADDRESS` | wildcard: any name under `NAME` |

  A name without a dot is under the local domain (`nas` is `nas.home`); a name with a
  dot is taken as is; a trailing dot (`home.`) means fully qualified, which is how to
  put records at the domain apex. Names under a local zone that do not exist get
  NXDOMAIN with an SOA, names that exist without the type get NODATA.
- **Per VRF or view**: `ip host vrf NAME ...` answers only clients in that VRF;
  `ip host view VIEW ...` only clients whose query selects that view.
- **Hosts files**: `ip dns hosts-file PATH` (absolute path, repeatable) reads
  `/etc/hosts`-format files. They are re-read when their modification time changes
  (checked every 5 s); a missing file is logged and serves nothing. `show dns`
  shows the names read and the lines skipped.
- **Private reverse zones**: `ip dns private-reverse-zones` answers reverse lookups
  for RFC 1918, link-local, ULA and the other RFC 6303 zones locally (NXDOMAIN unless
  a local name has the address) instead of leaking them upstream.

## Split DNS: views (IOS XE)

A view is a set of forwarders and hosts. A view list chooses the view per query:

```
ip dns name-list 1 permit \.corp\.example$
ip access-list standard staff
 permit 192.168.1.0 0.0.0.127
!
ip dns view corp
 dns forwarder 10.1.1.53
!
ip dns view-list split
 view corp 10
  restrict name-group 1
  restrict source access-group staff
 view default 20
!
ip dns server view-group split           ! for all clients
interface eth3
 ip dns view-group guests                ! for the clients of one interface
```

- Entries are tried in order of their number; an entry matches when all its
  restrictions match (name list: the first matching regular expression decides,
  case-insensitive; access list: the client's source). The first match chooses the
  view; with no match, the client's VRF default view is used.
- An interface view group overrides the global one.
- **Views and VRFs.** As on IOS, an entry serves the clients of its view's own VRF:
  `view corp 10` those of the global table, `view vrf red corp 10` those of VRF `red`
  (`ip dns view vrf NAME VIEW`). A client of another VRF skips the entry. To let one view
  serve other clients, add `restrict source vrf NAME|default|any` (an extension,
  repeatable) to the entry; it replaces the view's own VRF as the condition:

  ```
  ip dns view corp
   dns forwarder vrf red 10.9.0.53          ! the servers are reached through VRF red
  ip dns view-list split
   view corp 10
    restrict name-group 1
    restrict source vrf any                 ! clients of every VRF and the global table
   view default 20
  ```

  Mind the difference: `dns forwarder vrf` says where the *servers* are, `restrict source
  vrf` where the *clients* are. When a client's VRF makes it skip an entry whose name list
  matches, the query goes to that VRF's default view, whose upstreams may be public. The
  router then logs a warning (`a name of a split DNS view was asked from another vrf`, at most every ten minutes per entry and VRF), counts
  `view_vrf_mismatch`, and `show dns` warns about view lists that have nothing for a VRF.
  The view group applies to the clients of every VRF. A client counts as one of the VRF
  whose listener answers it: without `ip dns server vrf` lines, a query from a VRF for an
  address that only the global table listens on is served like one of the global table.
- **A chosen view is final.** When none of its forwarders answers, the client gets SERVFAIL
  (or a stale answer, with `ip dns cache serve-stale`). The query is never sent to another
  view's or to the public upstreams.
- The cache is separate per view, so the same name can have different answers.
- A view without forwarders uses the upstreams of its VRF (`ip name-server vrf`),
  then the global ones.

## Cache

- `ip dns cache-size N` (default 2000 entries, LRU).
- `ip dns cache min-ttl S` / `max-ttl S` (defaults 0 and 86400) clamp the TTLs of
  cached answers.
- **Negative caching (RFC 2308)**: NXDOMAIN and NODATA answers are cached for the
  smaller of the SOA's TTL and MINIMUM, capped by `ip dns cache negative-ttl S`
  (default 3600). A negative answer without an SOA is not cached.
- **Serve stale (RFC 8767)**: with `ip dns cache serve-stale`, when every upstream
  fails, an expired answer up to 24 hours old is served with TTL 30 instead of
  SERVFAIL (`served_stale`). Off by default: without it, upstream failure is SERVFAIL.
- `show dns cache [NAME]` lists entries; `clear dns cache [NAME]` empties it.
- **Live reconfiguration keeps the cache.** A change of hosts, listeners, ACLs, rate
  limit, logging or views other than a cached view's forwarders keeps the cache.
  Changes that could make cached answers wrong flush it: other upstream servers,
  TTL limits, rebinding protection or DNS64 (all views), a view's forwarders (that
  view).

## Security

- **Rebinding protection**: `ip dns rebinding-protection` removes private, loopback,
  link-local and ULA addresses from answers for public names (`rebinding_blocked`, a
  warning in the log). Names under the local domain, and domains allowed with
  `ip dns rebinding-protection allow DOMAIN`, keep them. This applies to every
  upstream, including a view's corporate forwarder and a VRF's own servers: allow the
  internal domains they serve, or their private answers are removed too.
- **Query logging**: `ip dns logging` logs every query (client, view, name, type,
  rcode, where the answer came from, time). It is verbose; use it to debug.
- **Malformed input**: messages that do not parse get FORMERR when the header can be
  read and are dropped otherwise; responses (QR set) are dropped; opcodes other than
  QUERY get NOTIMP; zone transfers (AXFR, IXFR) and non-IN classes are REFUSED; an
  EDNS version other than 0 gets BADVERS. A fuzz test sends 20000 random and mangled
  messages.

## Blocklists

The forwarder can refuse names itself: advertising, tracking, malware, or whatever else a
list holds. A **blocklist** is a list of names, fetched from a URL, written in the
configuration, or both. A **filter** says which clients' queries are held against which
lists, and what a blocked name is answered with. Nothing is blocked until a filter has a
`block` line.

```
ip dns server
ip dns blocklist ADS
 url https://lists.example.com/ads.txt
 refresh 86400
!
ip dns blocklist GOOD
 domain shop.example.com
!
ip dns filter HOME
 block ADS
 allow GOOD
```

`show ip dns blocklist` tells whether the list arrived, and `show ip dns blocklist lookup
ads.example.net` which list blocks a name. The router does not come with lists: choose
your own, and read their terms of use.

### Lists

| Command under `ip dns blocklist NAME` | Meaning |
|---|---|
| `url URL` | `http://` or `https://`; a `.gz` file is unpacked |
| `domain NAME` | Adds a name and everything below it. `*.NAME`: only what is below it |
| `host NAME` | Adds a name alone |
| `format domains\|hosts\|adblock` | What the document is. Default: found out from its first 200 lines |
| `match exact\|subdomains` | What an entry of the document covers, whatever its format says |
| `max-entries N` | Refuse a larger list (default 2000000, at most 5000000) |
| `refresh`, `max-size`, `shrink-limit`, `authentication`, `trustpoint`, `vrf`, `source-interface` | As for [address lists](firewall.md#address-lists-from-urls). `max-size` is 32 MB by default |

The formats:

| Format | An entry | Covers |
|---|---|---|
| `domains` | `ads.example.net`, `.ads.example.net` | the name and everything below it |
| | `*.ads.example.net` | only what is below it |
| `hosts` | `0.0.0.0 ads.example.net www.ads.example.net` (or `127.0.0.1`, `::`, `::1`) | these names alone |
| `adblock` | `\|\|ads.example.net^` | the name and everything below it |
| | `@@\|\|ok.ads.example.net^` | an exception: this list does not block the name or what is below it |

Everything else is **counted as skipped and not guessed at**: adblock rules with a path or
options, rules that hide parts of a page, addresses, names with characters other than
letters, digits, `-` and `_` (international names must be in their `xn--` form), hosts lines
with another address, and names of one label, which would block a whole top-level domain
(`domain zip` in the configuration does that). `show ip dns blocklist NAME` has the number
and the first such line. Lists in the formats of dnsmasq, Unbound or RPZ are refused.

Some lists have every name as `*.name` and mean the name too: the router warns, and `match
subdomains` reads them that way.

**What may replace the list in use** is decided as for
[address lists](firewall.md#address-lists-from-urls): a document that cannot be fetched
whole, is empty, is an error page, is too large, or has fewer than half the entries of the
list in use (`shrink-limit`) is refused, and the list in use stays. In `domains` and `hosts`
lists more than 10 % of skipped lines also means refusal; an adblock list needs only one
entry that DNS can apply. The last good list is kept on disk and in use from the first
query after a restart. `dns blocklist refresh NAME force` accepts the server's list
however small it is.

**A list that never arrived blocks nothing**, and the forwarder does not wait for lists.
The list's server may be resolved through this same forwarder: names are answered while the
list is missing, and the router's own lookups are not filtered.

### Filters

| Command under `ip dns filter NAME` | Meaning |
|---|---|
| `block LIST`, `allow LIST` | The lists. Repeat for more |
| `answer nxdomain` | The name does not exist (default) |
| `answer null` | `0.0.0.0` and `::` |
| `answer address A.B.C.D [X:X::X]` | Your own address, IPv4, IPv6 or both |
| `ttl SECONDS` | How long clients keep the answer (default 60) |
| `restrict source access-group ACL` | Only for clients that the list permits (a standard access list for IPv4, an `ipv6 access-list` for IPv6) |
| `restrict source vrf NAME` | Only for clients of these VRFs, `default` for the global table |
| `restrict view [vrf NAME] VIEW` | Only for queries answered in these [views](#split-dns-views-ios-xe) |
| `order N` | Default 100. A query meets **the first filter, lowest order first, whose restrictions it meets**, and no other |
| `router-lookups` | Filter the router's own lookups too |
| `logging` | Log every blocked query |

A filter without `block` lines exempts its clients:

```
ip access-list standard CHILDREN
 permit 192.168.1.128 0.0.0.127
ip dns filter CHILDREN
 order 10
 restrict source access-group CHILDREN
 block ADS
 block GAMES
 answer null
ip dns filter CORP
 order 20
 restrict view corp
ip dns filter REST
 block ADS
```

VRF clients that reach the forwarder through a listener of the global table count as clients of
the global table unless `ip dns server vrf` lines exist, as for
[view lists](#split-dns-views-ios-xe).

### What is blocked, and what never is

- **Allow lists win** over every blocklist of the filter, whatever is longer: `allow` with
  `example.com` answers `ads.example.com` too. An exception (`@@`) in a list counts for that
  list alone. In an allow list, both kinds of entry allow.
- **Aliases are checked.** When an answer leads to a listed name (CNAME, DNAME, or the target
  of an HTTPS or SVCB record), the whole answer is blocked. An allowed name is answered
  whatever it is an alias of.
- **Local names are never blocked**: `ip host`, hosts files, DHCP clients, everything under
  the local domain, and what an `ip host ... cname` leads to.
- **The router's own lookups** (from its loopback or one of its own addresses) are not
  filtered. With `router-lookups` they are, except for the servers of the configured lists,
  which a list could otherwise cut off.
- **With an address as the answer**, a record type without one (IPv6 for `answer address
  A.B.C.D`, HTTPS, MX) gets an empty answer, not NXDOMAIN.
- **DNSSEC**: a blocked name is not asked for, so it is never bogus and changes no validation
  counter. The answer has no AD bit and no signatures: a client that validates by itself
  calls it bogus, and does not reach the name either.
- Clients that use EDNS see why: extended error 15 (Blocked) with NXDOMAIN, 4 (Forged Answer)
  with an address, and the name of the list.
- The cache holds what the servers said and not what was blocked. A change of a list, a
  filter or a pause therefore works on the next query; clients keep what they have for its TTL.

A client that does not ask this forwarder is not filtered: block outgoing ports 53 and 853 in the
firewall if it matters. DNS over HTTPS to an outside resolver looks like any other web
traffic; browsers that ask for `use-application-dns.net` first turn it off by themselves when that
name is blocked (`host use-application-dns.net` in a list, with `answer nxdomain`).

### Pausing, and finding out what is blocked

- `dns blocklist pause MINUTES [filter NAME]` lets every name through, up to 1440 minutes;
  blocking comes back by itself, or with `dns blocklist resume`. A restart ends a pause.
- `show ip dns blocklist lookup NAME`: the lists that hold a name, the entry, and what each
  filter does with it. It does not resolve the name: for a name blocked as an alias, look
  up the names in the answer to a query from the router (`test ip dns dnssec NAME`, or `dig`
  at 127.0.0.1).
- `show ip dns blocklist top [N]`: the names blocked most often. At most 4096 names are
  counted; when there are more, the rarest are dropped. Clients are not recorded.
- `show ip dns filter`: queries, blocked, and let through by an allow list.
  `clear dns blocklist` zeroes the counters.
- `logging` under the filter writes `name blocked` with the name, type, list and entry; `ip
  dns logging` shows `blocked by LIST` as the source of the answer.

### Memory and speed

A list is kept as a sorted table of 64-bit keyed hashes, 8 bytes for each name however long it
is (a million names: 8 MB). While it is being read, the document is in memory as well. Reading a
million names takes about 0.3 s, and a lookup in three such lists about 1 µs, on a desktop
processor. A name outside the lists is blocked by accident with a chance of about 1 in 10^13
for each query with a million names; the key changes at every start.

Measured in the lab with a document of a million names (42 MB): it was fetched, read and in use
after about 1 s. The router's memory rose from 32 MB to a peak of 161 MB, most of it for the
document, which the Go runtime gives back to the system only later; plan for about four times
the size of the largest document. 400 queries answered from the cache took 160 ms with the filter
and 156 ms without.

## DNS64

`ip dns dns64 [vrf NAME] [prefix X:X::X/M]` (RFC 6147) synthesizes AAAA records from
A records when a name has no AAAA, for IPv6-only clients behind [NAT64](nat64.md).
Without `prefix`, the VRF's `nat64 prefix stateful` is used; the configuration is
rejected if there is none. With the well-known prefix `64:ff9b::/96`, private IPv4
addresses are not synthesized (RFC 6052). PTR queries for synthesized addresses are
answered with a CNAME to the IPv4 reverse name. A client that sets both DO and CD gets
no synthesis (it validates itself).

## DNSSEC

Without `ip dns dnssec validate` the forwarder does **not validate**: it passes the
client's DO and CD bits upstream, returns RRSIG, NSEC and DS records unchanged (DO is
part of the cache key), and sets AD only when the client asked for it (AD or DO) and
the upstream set it. AD then means "the upstream says it validated": trust it only if
the path to the upstream is trusted (DoT or DoH to a validating resolver).

### Validation

```
ip dns server
ip dns dnssec validate
ip dns dnssec negative-trust-anchor broken.example     ! optional
```

With validation on, the forwarder checks every forwarded answer itself (RFC 4033,
4034, 4035, NSEC3 RFC 5155, clarifications RFC 6840):

- It asks the upstream servers with DO and CD set, so it gets the DNSSEC records even
  for data the upstream considers bogus, and fetches the DS and DNSKEY records it needs
  **through the same upstream servers** of the client's view (a forwarder, not a
  recursive resolver: there is no recursive mode).
- **Chain of trust.** From the closest trust anchor (the root unless configured) it
  walks down the name's labels: a DS RRset signed by the parent's keys starts a signed
  child zone, whose DNSKEY RRset must be signed by a key that matches one of the DS
  records; a proven absence of DS (NSEC or NSEC3, with the NS bit, or an NSEC3 opt-out
  span) is an unsigned delegation and everything below is **insecure**. It walks only as
  far as the zone that signed the answer, and caches each zone and each delegation
  (`show ip dns dnssec` shows the size; `clear dns cache` empties it).
- **Signatures.** Each RRset of the answer (the CNAME and DNAME chain too) must carry an
  RRSIG by its zone's key, valid now: a signature counts from its inception until its
  expiration, with a clock skew allowance of a tenth of that period (at least one
  minute, at most one hour). The answer's TTLs are capped by the original TTL and the
  time left until the signature expires (RFC 4035 5.3.3).
- **Algorithms** (RFC 8624): RSA/SHA-256 (8), RSA/SHA-512 (10), ECDSA P-256 (13) and
  P-384 (14), Ed25519 (15), with the Go standard library only. DS digests SHA-256 and
  SHA-384, and SHA-1 only when a DS set offers nothing better (RFC 4509). A zone whose
  DS records name only other algorithms (RSA/SHA-1, Ed448, GOST) is treated as
  **insecure** (RFC 4035 5.2), as are RSA keys shorter than 1024 bits, which the
  standard library refuses.
- **Denial of existence.** NXDOMAIN and NODATA answers need an NSEC proof (a covering
  record for the name and for the wildcard at the closest encloser, or the matching
  record whose type bitmap lacks the type) or an NSEC3 proof (closest encloser, next
  closer name covered, wildcard covered). Answers expanded from a wildcard need the
  proof that the name itself does not exist. NSEC records from the parent side of a
  delegation, or from above a DNAME, prove nothing below them (RFC 6840 4.1). An
  NXDOMAIN in an NSEC3 opt-out span is insecure. NSEC3 with more than 100 iterations is
  insecure (RFC 9276 3.2; extended error 27).
- **States.** *Secure*: AD is set for clients that set DO or AD (RFC 6840 5.7).
  *Insecure*: the answer is returned without AD. *Indeterminate* (no trust anchor
  covers the name, possible only with anchors below the root that replace nothing):
  returned without AD. *Bogus*: SERVFAIL with an extended DNS error (RFC 8914) for
  clients that sent EDNS: 6 (bogus), 7 (signature expired), 8 (not yet valid), 9
  (DNSKEY missing, including a DS that matches no key), 10 (RRSIG missing), 12 (NSEC
  missing), 22 (no reachable authority: the DS or DNSKEY lookup failed); insecure
  answers carry 1, 2 or 27 when an unsupported algorithm, digest or iteration count
  made them insecure. The log says `DNSSEC validation failed` with the reason.
- **DO and CD from clients.** A client without DO gets the answer without the RRSIG,
  NSEC and NSEC3 records (unless it asked for those types); a client with DO gets them.
  A client with **CD** gets the upstream's answer unvalidated (bogus data included),
  never with AD: it validates itself.
- **Cache.** The validated answer is cached with its DNSSEC records and its state, so
  DO and non-DO clients share one entry. Bogus results are cached for 30 s, so a broken
  domain is not fetched again for each query. Changing anything under `ip dns dnssec`
  or a view's `dns dnssec insecure` flushes the cache.
- **A bogus answer is asked again** from each other upstream server of the view before
  SERVFAIL is returned (a broken or lying upstream; counted as `retries`). Validation
  lookups move on to the next server on a timeout, SERVFAIL or REFUSED like any query.
- **DNS64** (RFC 6147 5.5): a client that sets both DO and CD gets no synthesis. Others
  get synthesized AAAA records when the name's (validated) AAAA answer is empty; a
  bogus A or AAAA answer stays SERVFAIL; synthesized answers never carry AD.
- **Rebinding protection** changes answers; a secure answer it changed is returned as
  insecure (no AD).
- **Local names** (`ip host`, DHCP clients, hosts files, private reverse zones) are
  answered without validation and without AD.

### Trust anchors

- Built in: the IANA root zone KSKs, KSK-2017 (key tag 20326) and KSK-2024 (key tag
  38696), as DS records (SHA-256). `show ip dns dnssec trust-anchors` lists them.
- `ip dns dnssec trust-anchor ZONE ds TAG ALGORITHM DIGEST-TYPE HEX` or
  `ip dns dnssec trust-anchor ZONE dnskey FLAGS 3 ALGORITHM BASE64` adds an anchor
  (repeat for several keys). An anchor for `.` **replaces** the built-in root keys (a lab
  or a private root); anchors for other zones are used for names under them in place of
  the chain from the root (an island of trust, or a private signed zone).
- **No automatic rollover** (RFC 5011 is not implemented). The built-in keys cover the
  root until the next KSK rollover; after one, update the software or add the new key
  with `ip dns dnssec trust-anchor . ds ...`. Configured anchors are yours to update.
- `ip dns dnssec negative-trust-anchor DOMAIN` (RFC 7646) turns validation off for a
  domain and the names below it, for example a broken domain you must reach, or an
  internal zone whose forwarder strips signatures. Use `.` to disable it everywhere.
- **Views** (conditional forwarding): in `ip dns view NAME`, `dns dnssec insecure`
  passes that view's answers on without validation (insecure, never SERVFAIL). Use it
  for a corporate forwarder that serves unsigned internal zones under a signed public
  name. Validation lookups of other views use their own upstream servers.

### Status and debugging

- `show ip dns dnssec` (and `trust-anchors`, `statistics`): state, anchors, counters.
- `test ip dns dnssec NAME [TYPE]` validates a name from scratch, bypassing every cache,
  and prints the state, the reason, and each lookup and signature of the chain:

  ```
  www.example.com. A (view default): secure
  Answer to clients: NOERROR
    www.example.com. 300 A 93.184.215.14
  Chain of trust:
    query www.example.com. A to 9.9.9.9:53: NOERROR, 2 answer and 0 authority records
    trust anchor .: 2 DS, 0 DNSKEY
      lookup . DNSKEY from 9.9.9.9:53: NOERROR, 4 answer and 0 authority records
      . DNSKEY: RRSIG by . key 38696 (RSASHA256) verified
    zone . secure, keys: ...
  ```

### Design and limits

- Validation runs on the query path, synchronously, with at most 64 DS and DNSKEY
  lookups for one answer; a cold cache costs one lookup per zone cut and label on the
  way (each cached after). Clients wait for the lookups, bounded by `ip domain timeout`.
- The forwarder validates; it does not iterate from the root servers. If no upstream
  server returns DNSSEC records (RRSIGs), every signed name is bogus: use upstreams
  that support DNSSEC.
- Not supported: RSA/SHA-1 (5, 7: deprecated), Ed448 (16, not in the Go standard
  library), GOST, RFC 5011 automatic trust anchor updates, aggressive use of the
  DNSSEC-validated cache (RFC 8198), validation of local records (they are unsigned),
  DNSSEC towards clients over DoT/DoH (the forwarder has no such listeners).
- The clock must be right: see the troubleshooting rows in
  [operations.md](operations.md#troubleshooting).
- Both dataplanes: this is a service of the router itself, so nothing changes under
  `dataplane vpp` (see [VPP dataplane](#vpp-dataplane)).

## Dynamic DNS

The client publishes an interface's current IPv4 and global IPv6 address under a host
name, with IOS's `ip ddns update method` syntax:

```
ip ddns update method dyn
 HTTP
  add https://user:pass@members.example/nic/update?hostname=<h>&myip=<a>
 interval maximum 1 0 0 0                 ! days hours minutes seconds: refresh daily
!
ip ddns update method nsu
 DDNS                                     ! RFC 2136 update signed with TSIG
  server 198.51.100.53 port 53
  zone example.net
  ttl 120
  key upd.example.net hmac-sha256 BASE64SECRET
 interval minimum 0 0 5 0
!
interface eth0
 ip ddns update hostname home.example.net
 ip ddns update dyn
 ip ddns update nsu
```

- **HTTP** (dyndns2 and similar): `<h>` is replaced by the host name, `<a>` by the
  IPv4 address and `<a6>` by the IPv6 address (an extension). A URL needs `<a>` or
  `<a6>`. Answers `badauth`, `nohost`, `notfqdn`, `badagent`, `abuse`, `!donator`,
  `!yours`, `numhost` and HTTP 401/403 are permanent: the method stops until its
  configuration changes. Other errors are retried after 1, 2, 4 ... minutes, at
  most 30. Passwords in the URL never appear in logs or `show`.
- **DDNS** (RFC 2136): the host's A and AAAA RRsets are replaced; a family that lost
  its address has its RRset deleted (only families this client set). TSIG
  (RFC 8945) with HMAC-SHA256 (default) or HMAC-SHA512; the answer's signature is
  checked. REFUSED, NOTAUTH and NOTZONE are permanent. Truncated answers are retried
  over TCP.
- **Changed settings**: a method that a configuration change leaves as it is keeps its state
  and sends nothing. When the server, zone, key or host name of a DDNS method changes, the new
  settings are used at once. The record written with the earlier ones is deleted with those,
  and only that record, once the interface has lost its address; it is tried for about
  8 hours. This memory does not survive a restart, or the removal of the method.
- **When**: the interface is checked every 30 s; an update is sent when an address
  changes, but not more often than `interval minimum` (default 60 s), and again after
  `interval maximum` (default: only on change). Updates leave through the interface's
  VRF.
- `show ip ddns update` shows each interface, the addresses, what was published, the
  last result and the next attempt.
- The TSIG secret and HTTP password are stored in the configuration in clear, like
  other keys; restrict who can read `show running-config`.

## VPP dataplane

DNS is a service of the router itself. Under `dataplane vpp`, packets for the router's
addresses reach the kernel through the mirror interfaces, so the forwarder and the
dynamic DNS client work unchanged; nothing is programmed in VPP. The firewall rule for
port 53 applies on the mirror interfaces as on kernel ports.

## Status and troubleshooting

- `show dns`: domain, listeners, upstream servers with health, views, search list,
  ACL, statistics (`queries`, `local`, `cache_hits`, `forwarded`, `servfail`,
  `nxdomain`, `refused`, `formerr`, `rate_limited`, `rebinding_blocked`,
  `dns64_synthesized`, `served_stale`, `truncated`, `tcp`, `malformed`, `blocked`), hosts files.
- `show hosts`: every local name with its type, data, scope and source.
- `show ip dns blocklist`, `show ip dns filter`: see [blocklists](#pausing-and-finding-out-what-is-blocked).
- Log lines: `dns listening`, `dns listener` (bind failure), `dns listener closed`,
  `upstreams learned on the WAN`, `upstream failed` (debug), `possible DNS rebinding`,
  `hosts file`, `query` (with `ip dns logging`), `dynamic DNS updated`,
  `dynamic DNS update failed`, `dynamic DNS update refused`, `DNSSEC validation failed`
  (warning, with the name, view and reason), `name blocked` (with `logging` under a
  filter), `blocklists paused`, `blocklists resumed`, and `dns blocklist updated`, `dns
  blocklist: fetch failed` and the others of a list from a URL.
- See the troubleshooting rows in [operations.md](operations.md#troubleshooting).

## Limits

- DNSSEC: see [its limits](#design-and-limits); no authoritative zones beyond local records, no
  zone transfers, no DNS over TLS/HTTPS towards clients (only upstream).
- `ip dns server` is required for any `ip dns`, `ip domain` or `ip host` line;
  `ip name-server` alone (without the server) still only sets the router's own
  resolver as before.
- DHCPv6 leases carry no host names, so only DHCPv4 clients are published by name.

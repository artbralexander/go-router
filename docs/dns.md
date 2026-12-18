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
  [cli_dns.go](../cli_dns.go) (show and clear).
- Lab: [lab/dns/verify.sh](../lab/dns/verify.sh).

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

**Firewall.** With `input-policy drop` (or a WAN zone), port 53 (UDP and TCP) is opened
on the listening interfaces. Each listener's sockets are bound to its interface
(or to its VRF), so a guest LAN cannot reach the forwarder through another LAN's
address: the query finds no socket. Explicit listen
addresses are opened on non-WAN interfaces. A WAN interface is opened only if you name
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
  DHCP client of the same name. The lease list is re-read at most once a second.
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
- Views in VRFs: `ip dns view vrf NAME VIEW`. The default view of a VRF serves that
  VRF's clients.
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

## DNS64

`ip dns dns64 [vrf NAME] [prefix X:X::X/M]` (RFC 6147) synthesizes AAAA records from
A records when a name has no AAAA, for IPv6-only clients behind [NAT64](nat64.md).
Without `prefix`, the VRF's `nat64 prefix stateful` is used; the configuration is
rejected if there is none. With the well-known prefix `64:ff9b::/96`, private IPv4
addresses are not synthesized (RFC 6052). PTR queries for synthesized addresses are
answered with a CNAME to the IPv4 reverse name. A client that sets both DO and CD gets
no synthesis (it validates itself).

## DNSSEC

The forwarder does **not validate** DNSSEC. What it does:

- It passes the client's DO bit upstream and returns RRSIG, NSEC and DS records
  unchanged; DO is part of the cache key.
- It sets AD in an answer only when the client asked for it (AD or DO set) and the
  upstream set it. AD then means "the upstream says it validated": trust it only if
  the path to the upstream is trusted (DoT or DoH to a validating resolver).
- CD is passed upstream so validating clients can do their own checks.
- Local records are unsigned; DNS64 synthesis and rebinding filtering change answers,
  so a validating client must set CD (DNS64 is skipped then) or not use those features.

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
  `dns64_synthesized`, `served_stale`, `truncated`, `tcp`, `malformed`), hosts files.
- `show hosts`: every local name with its type, data, scope and source.
- Log lines: `dns listening`, `dns listener` (bind failure), `dns listener closed`,
  `upstreams learned on the WAN`, `upstream failed` (debug), `possible DNS rebinding`,
  `hosts file`, `query` (with `ip dns logging`), `dynamic DNS updated`,
  `dynamic DNS update failed`, `dynamic DNS update refused`.
- See the troubleshooting rows in [operations.md](operations.md#troubleshooting).

## Limits

- No DNSSEC validation (see above), no authoritative zones beyond local records, no
  zone transfers, no DNS over TLS/HTTPS towards clients (only upstream).
- `ip dns server` is required for any `ip dns`, `ip domain` or `ip host` line;
  `ip name-server` alone (without the server) still only sets the router's own
  resolver as before.
- DHCPv6 leases carry no host names, so only DHCPv4 clients are published by name.

# RESTCONF and model-driven telemetry

[RESTCONF](https://www.rfc-editor.org/rfc/rfc8040) gives management systems the router's
configuration and state as YANG data over HTTPS. [Telemetry](#model-driven-telemetry) sends
the same data by itself, at a period or when it changes. Both are off by default.

For scripts and Ansible, the router's own API with its merge, check and confirm functions
([automation.md](automation.md)) can do more. RESTCONF is for tools that expect a standard.

## Turn it on

```
ip http server 192.0.2.1:443
ip http secure-server
username netops privilege 15 secret S3cret
restconf
```

```sh
curl --cacert web.crt -u netops https://192.0.2.1/restconf/data/ietf-interfaces:interfaces
```

`show restconf` says whether it answers. It is part of the web server, so these all apply
to it as to the HTTP API: the listen address and `ip http vrf`, `ip http access-class`, the
certificate, AAA, lockouts, privilege levels. Without `ip http secure-server` it answers
nothing (403).

| Login | May |
|---|---|
| Privilege 15 | Read and change. Passwords and keys are shown as `********` |
| Below 15 | Read; SNMP write communities are hidden too |
| With a parser view, or a level whose commands `privilege` changes | Nothing: use the CLI ([roles.md](roles.md)) |

With AAA command authorization a change is authorized as the command `api METHOD PATH`.
A browser cannot be made to send a change by another site: requests with a foreign
`Origin` or `Sec-Fetch-Site` are refused.

## Resources

| Resource | What |
|---|---|
| `/.well-known/host-meta` | Discovery: the root is `/restconf` |
| `/restconf/data/...` | The datastore: configuration and state |
| `/restconf/operations/bgprouter-operations:save-config` | `write memory`, for changes made by others |
| `/restconf/streams/subscription-N` | Updates of a telemetry subscription as [server-sent events](#event-stream) |
| `/restconf/yang/NAME@REVISION.yang` | The router's own modules, as the YANG library names them |
| `/restconf/yang-library-version` | Revision of `ietf-yang-library` |

JSON (`application/yang-data+json`) is the default; `Accept: application/yang-data+xml`
gives XML, and bodies can be either. An XML answer holds one instance: ask for a list entry
by its key, or for the container around it.

A path names list entries by key: `interface=eth0`, several keys with commas, special
characters percent-encoded (`route=198.51.100.0%2F24`).

| Query (GET) | Meaning |
|---|---|
| `content=config`, `nonconfig`, `all` | Configuration, state, or both (default) |
| `depth=N` | N levels |
| `fields=a;b/c;d(e;f)` | Only these nodes; the keys of list entries are always there |

`with-defaults` is not supported: defaults are not reported, except `enabled` of interfaces.
`filter`, `start-time` and `stop-time` are not either.

## Models

| Module | What | Changes |
|---|---|---|
| `ietf-interfaces`, `ietf-ip` | Interfaces, status, counters, addresses | description, `enabled`, addresses; loopbacks can be created and deleted |
| `ietf-routing`, `ietf-ipv4-unicast-routing`, `ietf-ipv6-unicast-routing` | Router ID, static routes of the default table, the routing tables of every VRF | router ID, static routes |
| `ietf-system` | Host name, time zone, NTP servers, version, clock | host name, time zone, NTP servers |
| `bgprouter-native` | The whole configuration, as in the JSON format of [configuration.md](configuration.md) | everything |
| `bgprouter-state` | What the show endpoints of the HTTP API answer ([cli-reference.md](cli-reference.md)): BGP neighbors, OSPF, IS-IS, EVPN, DHCP leases, VRRP, ... `vrf=NAME/` holds those that exist per VRF | read only |

**The published models are not complete.** Module `bgprouter-deviations` lists, as YANG
deviations, everything of them that the router does not support, and the YANG library names
it; a client that reads the library knows what it gets. A node that is not supported is
refused in a change, not ignored. `openconfig-bgp` is not offered: too much of it would be
deviations. BGP is in the two modules of the router's own.

What to know about them:

- Interfaces have the names of the Linux side (`eth0`, `po1`), not `GigabitEthernet0/0`.
- The first IPv4 address of an interface is the primary one. An address that DHCP gave is
  state, not configuration.
- Static routes are in one instance: type `ietf-routing:static`, name `default`. A prefix
  shows the routes with the lowest distance; floating backups, distances, tracking and BFD are
  only in `bgprouter-native`, and stay when another part of the route changes.
- An NTP server's `name` must be its address.
- A routing table larger than 50,000 routes per address family is cut off there.
- `DELETE` of a physical port removes its settings; the port stays.

`bgprouter-native` follows the configuration's JSON. An array whose entries have no
natural key is a list with the key `index`, the position from 1: deleting an entry moves the
ones after it, so read again before the next change. A new release can add nodes, and gives
the module a new revision.

## Changing the configuration

```sh
# add a loopback
curl -u netops --cacert web.crt -X POST -H 'Content-Type: application/yang-data+json' \
  https://192.0.2.1/restconf/data/ietf-interfaces:interfaces -d '{"ietf-interfaces:interface": [{
    "name": "Loopback7", "type": "iana-if-type:softwareLoopback",
    "ietf-ip:ipv4": {"address": [{"ip": "198.51.100.7", "prefix-length": 32}]}}]}'

# a static route
curl -u netops --cacert web.crt -X PUT -H 'Content-Type: application/yang-data+json' \
  'https://192.0.2.1/restconf/data/ietf-routing:routing/control-plane-protocols/control-plane-protocol=ietf-routing:static,default/static-routes/ietf-ipv4-unicast-routing:ipv4/route=203.0.113.0%2F24' \
  -d '{"ietf-ipv4-unicast-routing:route": [{"destination-prefix": "203.0.113.0/24", "next-hop": {"next-hop-address": "192.0.2.9"}}]}'

# something only the native model has
curl -u netops --cacert web.crt -X PATCH -H 'Content-Type: application/yang-data+json' \
  https://192.0.2.1/restconf/data/bgprouter-native:native -d '{"bgprouter-native:native": {"hostname": "edge1"}}'
```

| Method | Effect |
|---|---|
| `POST` | Creates a child of the resource; 409 if it exists |
| `PUT` | Creates or replaces the resource |
| `PATCH` | Merges into it |
| `DELETE` | Removes it; 404 if it is not there |

> **RESTCONF saves every change at once. NETCONF does not**: there a change is lost at the next
> restart unless `copy-config` or `save-config` saves it ([netconf.md](netconf.md#changes-are-not-saved)).

- **A change is saved to the startup configuration at once**, as RFC 8040 requires of a
  server with this datastore. **What is saved is the whole running configuration, so changes
  that somebody else made and had not saved (no `write memory` yet) are saved with it** and
  survive a restart.
- To keep RESTCONF out while you try something, work in a session with
  `configure terminal lock`: until the session ends, every RESTCONF change is refused with 409
  `in-use` and nothing is saved by one. The first change after that saves what you
  left unsaved. The lock does not stop `write memory` or the operation `save-config`: these
  change nothing, but they save what is running.
- One request is one change: it is validated as a whole, applied, or refused with nothing
  changed. It takes the configuration lock and is in the archive with the source `restconf`
  ([config-management.md](config-management.md)), so it can be rolled back.
- `ETag` stands for the whole configuration. Send it back as `If-Match` and the change is
  refused with 412 if anybody changed anything meanwhile.
- A `PUT` of what a `GET` gave changes nothing: `********` keeps the secret that was there.
- One request changes either the published models or the native one, not both: they are two
  views of the same configuration. A `PUT` on `/restconf/data` replaces the modules in the
  body and leaves the others.
- `insert` and `point` place entries of the native lists that the user orders.

Limits: 1 MB per body, 48 levels, 200,000 elements, 4096 characters of URL, 2 minutes
per request, 4 requests worked on at a time (others wait).

Errors have RFC 8040's form. `error-type: application` means that the router's validation
refused the configuration; the message is the one the CLI would print.

| Error | Cause |
|---|---|
| 403 `RESTCONF needs HTTPS` | `ip http secure-server` is missing |
| 404 `RESTCONF is off` | `restconf` is missing |
| 400 `unknown-element`, "this router does not support" | A node the deviations list |
| 409 `in-use` | Somebody holds the configuration lock, or a change waits for its confirmation |
| 409 `data-missing` | The parent does not exist: create it first, or `PATCH` further up |
| 412 | The configuration is not the one of `If-Match` |
| 500 "the native model cannot hold" | Never expected: use the CLI and report it with the configuration |

## Model-driven telemetry

```
telemetry ietf subscription 101
 encoding encode-kvgpb
 filter xpath /ietf-interfaces:interfaces/interface/statistics
 stream yang-push
 update-policy periodic 1000
 source-address 192.0.2.1
 receiver ip address 192.0.2.10 57500 protocol grpc-tcp
telemetry ietf subscription 102
 filter xpath /bgprouter-state:state/bgp-neighbors
 update-policy on-change
 receiver ip address 192.0.2.11 443 protocol https profile COLLECTOR-CA path /telemetry
```

| Line | Meaning |
|---|---|
| `filter xpath PATH` | What to send, from the same data as RESTCONF. An absolute path with module names (or the modules' prefixes) and conditions `[NAME='VALUE']`; no other XPath |
| `update-policy periodic N` | Every N hundredths of a second, from 100 |
| `update-policy on-change` | Everything at first, then what changes |
| `receiver ip address A PORT protocol P` | Up to 4. `grpc-tcp` and `grpc-tls`: Cisco's dial-out (`gRPCMdtDialout`), as Telegraf's `cisco_telemetry_mdt` and similar collectors take it. `http` and `https`: a POST per update |
| `profile TRUSTPOINT` | For TLS: the trustpoint whose CA signed the receiver's certificate, and whose own certificate, if any, is shown to it. Without it, the system's CAs. The certificate must name the receiver's address |
| `encoding` | `encode-kvgpb` for gRPC, `encode-json` for HTTP. Can be left out |
| `source-vrf NAME`, `source-address A` | Where the connections come from |

`show telemetry ietf subscription all`, `N detail` and `N receiver` show the state, what is
wrong, and what was sent and dropped. A subscription without a filter or policy, or with a
path that this version does not know, is accepted and shown as *Invalid* with the reason.

**On change** is found by looking once a second and comparing. What changes and changes
back within that second is not reported, and a filter that includes counters or ages
sends an update every second: name the node you mean.

**A slow receiver never slows the router.** Each has a queue of 16 updates and at most 16 MB; an
update that does not fit is dropped and counted. After a drop, an on-change receiver
gets everything again. A receiver that takes nothing for 30 seconds is disconnected, and a
lost one is tried again after 1 second, then with growing pauses up to a minute. An update larger
than 8 MB is not sent: narrow the filter.

Building an update costs CPU time (`last took` in `detail`), above all for routing tables.
Give large tables long periods.

### Event stream

Every subscription is also a stream of server-sent events at
`/restconf/streams/subscription-N`, with or without receivers:

```sh
curl -N -u netops --cacert web.crt https://192.0.2.1/restconf/streams/subscription-102
```

At most 8 clients at a time. A stream ends when the subscription changes, when users or
access classes change and when the login's session is ended (within 20 seconds): connect
again.

### Formats

JSON is a YANG push notification ([RFC 8641](https://www.rfc-editor.org/rfc/rfc8641)) in
an `ietf-restconf:notification`: `push-update` with `datastore-contents`, or
`push-change-update` with a YANG patch whose edits are `create`, `replace` or `delete`.

Key-value GPB has a row per list entry, its keys (those of the lists around it too) under
`keys` and the rest under `content`. The format cannot say that something is gone, so a
deletion is not reported; use JSON on change if that matters. The encoding path is the YANG
path with its module.

## What is not there

| | |
|---|---|
| `ietf-subscribed-notifications` over RESTCONF | Subscriptions are configured, not made by clients |
| Replay of streams, NMDA datastores (RFC 8527), YANG patch as an edit (RFC 8072) | Not supported, and not in the capabilities |
| `config-false` conditions beyond equality, `or`, `*`, functions in a filter | Use several subscriptions |

## How it works

- [yang.go](../yang.go) has the schema and data trees and the JSON reader,
  [yang_xml.go](../yang_xml.go) XML. Bodies are read strictly, with limits, and a DOCTYPE is refused.
- [yang_native.go](../yang_native.go) makes the native and state modules from the Go types
  of the configuration and of the API's answers. A new setting needs nothing; a new list
  whose entries have a natural key needs a line in `yKeys`, before a release has it with `index`.
  A test writes every configuration of the repository into the model and back.
- [yang_ietf.go](../yang_ietf.go) has the published models in one table, in which `!` marks what
  is not supported. The deviations, what is refused and what is served all come from it. A
  change there becomes configuration lines and goes through the same merge as the CLI's, so
  a value cannot turn into another command.
- [yang_lib.go](../yang_lib.go) builds the tree, the YANG library and the module texts. The
  published modules' texts are not in the router: get them from the IETF.
- [restconf.go](../restconf.go) is the protocol. A change of the native model becomes a new
  configuration through `parseConfig` and `changeConfig`.
- [telemetry.go](../telemetry.go) runs a goroutine per subscription,
  [telemetry_send.go](../telemetry_send.go) one per receiver, and
  [telemetry_msg.go](../telemetry_msg.go) has the filter, the comparison and the encodings. gRPC runs on
  the HTTP/2 client of Go's standard library; the protocol buffers are written by hand.

`bash lab/test.sh management:restconf` tests it with independent clients
([operations.md](operations.md#restconf-lab)).

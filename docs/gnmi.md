# gNMI

[gNMI](https://github.com/openconfig/reference/blob/master/rpc/gnmi/gnmi-specification.md) lets
collectors and automation tools (gnmic, Telegraf's `gnmi` input, Ansible's gRPC connection)
read, change and follow the router over gRPC. The data are the
[YANG models of RESTCONF](restconf.md#models). It is off by default.

## Turn it on

```
username netops secret PASSWORD                  ! the users of the web UI
gnxi
gnxi secure-server                               ! TLS, port 9339
gnxi secure-trustpoint GNMI                      ! optional: a certificate that clients can verify
gnxi access-class 10                             ! recommended: who may connect
```

```sh
gnmic -a 192.0.2.1:9339 --tls-ca ca.pem -u netops -p PASSWORD capabilities
gnmic -a 192.0.2.1:9339 --tls-ca ca.pem -u netops -p PASSWORD -e json_ietf \
  get --path "/interfaces/interface[name=GigabitEthernet0/0]/oper-status"
gnmic ... -e json_ietf set --update-path /system/hostname --update-value r1
gnmic ... -e json_ietf subscribe --stream-mode on-change --path /interfaces/interface/oper-status
```

| Command | Does | Default |
|---|---|---|
| `gnxi` | Turns gNMI on. It answers only with one of the two servers | off |
| `gnxi secure-server` | Answers with TLS 1.2 or newer on all addresses | off |
| `gnxi secure-port N` | Its port | 9339 |
| `gnxi secure-trustpoint NAME` | Its certificate ([pki.md](pki.md)) | The web UI's self-signed one |
| `gnxi server` | Answers **without TLS**, on 127.0.0.1 and ::1 only, for programs on the router or an SSH tunnel | off |
| `gnxi port N` | Its port | 50052 |
| `gnxi access-class ACL`, `gnxi access-class ipv6 ACL` | Source addresses that may use the secure server | all |
| `gnxi vrf NAME` | Answers in this VRF only; repeat it for more, `default` is the global table | everywhere |

The commands are those of IOS XE; `access-class` and `vrf` are additions. On IOS XE `gnxi server`
answers without TLS to everybody; here it never leaves the router, because the password would be
readable on the way.

A firewall with `input-policy drop` or a zone needs a rule for the port, as the web UI does:
the router does not open it by itself.

## Who may do what

A client sends the metadata `username` and `password` with each call, or HTTP Basic
`authorization`. They are checked as in the web UI: local users (`username NAME secret PASSWORD`)
or, with `aaa new-model`, the login method list of the web UI ([aaa.md](aaa.md)). Five wrong passwords from one address
block it for a while. `ip http server` is not needed: **with gNMI on, users who had no web
server to log in to can log in through gNMI.**

| User | May |
|---|---|
| Privilege 15 | Everything. Passwords and keys are shown as `********`; sent back like that they stay as they are |
| Below 15 | `Capabilities`, `Get`, `Subscribe`; SNMP write communities are hidden too |
| With a parser view, or a level whose commands `privilege` changes | Nothing: use the CLI ([roles.md](roles.md)) |

With AAA command authorization a `Set` is authorized as the command `gnmi set`. Open
subscriptions end with `UNAUTHENTICATED` when the users, AAA or the access class change:
clients log in again by themselves.

Client certificates are not asked for. Passwords, values that are set, and the keys in paths
are never written to the log, to `show gnxi state` or to the tech-support archive.

## Paths

`/interfaces/interface[name=GigabitEthernet0/0]/ipv4/address[ip=192.0.2.1]`

- A name may carry its module (`ietf-interfaces:interfaces`). Without one, the parent's module is
  meant, or the only module that has the name.
- `origin` may be empty, `rfc7951`, or the module of the first element.
- `*` as a name or a key value, `...` once for any number of levels, and leaving keys out are
  wildcards in `Get`, `Subscribe` and `delete`. A wildcard that finds nothing is no error; a path without
  one is `NOT_FOUND`.
- An interface that is not in the configuration yet needs its `type` in the same `Set` as anything else
  about it (`iana-if-type:ethernetCsmacd`), because the model makes it mandatory.
- Lists without keys can be asked for only as a whole.

## Get and Set

The encodings are `JSON_IETF`, `JSON` and `PROTO`. `PROTO` sends one update per leaf, with the scalar
types of gNMI: use it or `JSON_IETF` for graphs. `type` can be `CONFIG`, `STATE`
or `OPERATIONAL` (the same as `STATE`).

A `Set` is **one change**: deletes, then replaces, then updates, all or nothing. It is checked like
a change in the CLI, applied without restarting what it does not concern, **saved to the startup
configuration**, and recorded in the archive with the user (`gnmi:NAME`). A `Set` that changes nothing records nothing.

| | |
|---|---|
| `update` | Merges the value: what it leaves out stays. For a leaf-list the values are added |
| `replace` | The value is what is there afterwards. On `/` it replaces the top-level containers that the value has and leaves the others |
| `delete` | Removes what is there. The whole configuration cannot be deleted |

While somebody holds the configuration lock or a confirmed change waits, a `Set` ends with
`ABORTED` and can be tried again. gNMI has no confirmed commit here: use
[NETCONF](netconf.md#confirmed-commit) for changes that could cut you off.

## Subscribe

| Mode | |
|---|---|
| `ONCE` | All data, `sync_response`, end |
| `POLL` | All data, again at each poll |
| `STREAM` `SAMPLE` | All data every `sample_interval` (at least 1 s; 0 means 1 s). `suppress_redundant` leaves out what did not change |
| `STREAM` `ON_CHANGE` | Changes and deletes, noticed within a second |
| `STREAM` `TARGET_DEFINED` | On change for paths that hold only configuration, else a sample every 10 s |

`heartbeat_interval` (at least 1 s) sends everything that often as well. `updates_only` leaves out the data at the start.

The router looks at the data once a second. A value that changes and changes back within that
second is not seen, and counters are better sampled than followed on change. A client that reads slowly gets
fewer updates, each with the values of its time; nothing piles up in the router. One that
reads nothing for 30 seconds is disconnected.

## Limits

| | |
|---|---|
| Connections | 64, at most 16 from one address, closed after 30 seconds without a successful login |
| Calls | 16 at once on a connection, 32 in all, 8 of them `Subscribe` |
| Request | 256 KB, a `Set` 4 MB, headers 16 KB, 30 seconds to arrive. With gzip the limit is for the unpacked message |
| Answer | 32 MB a message: ask for less, or use `Subscribe` `ONCE`, which sends parts of about 512 KB |
| In a request | 256 paths, 4096 operations, 48 elements in a path |

Nothing of a request is read before the login is good.

## Commands

| Command | Shows |
|---|---|
| `show gnxi state` | Whether it answers, where, and what is missing |
| `show gnxi state detail` | Counters per method, and the subscriptions with user, address and paths (without keys) |

## Differences from the specification

It implements gNMI 0.8.0. A request that uses something else is refused with
`UNIMPLEMENTED` rather than answered without it.

- Not supported: extensions (also master arbitration, commit confirmed, history), `use_models`,
  `union_replace`, origin `cli` and `openconfig`, encodings `BYTES` and `ASCII`, client certificates, gRPC reflection.
- There are no OpenConfig models ([why](feature-tracker.md#missing-parts-of-finished-features)).
- The deprecated fields `element` of a path and `value` of an update are refused.
- `JSON` answers are written like `JSON_IETF`: with module names, and 64-bit numbers as strings.
  Requests in `JSON` may have such numbers without quotes.
- `allow_aggregation` and `qos` are ignored.
- `ON_CHANGE` is accepted for every path, and works by comparing once a second.
- A list without keys is one value, a JSON array, also in `PROTO`.
- Deleted data are reported with the path of the highest element that is gone.

## When it does not work

| Symptom | Cause |
|---|---|
| Connection refused | `show gnxi state`: `gnxi secure-server` is missing, or `gnxi vrf` names another VRF |
| The connection is closed at once | The access class, a firewall, or 16 connections from this address |
| `x509: certificate signed by unknown authority` | Give the client the CA of the trustpoint. Without `gnxi secure-trustpoint` the certificate is self-signed |
| `UNAUTHENTICATED` | Wrong password, or the user has none: SSH keys do not work here |
| `PERMISSION_DENIED` | A `Set` below privilege 15, a parser view, the access class, or no user at all |
| `RESOURCE_EXHAUSTED` | A limit above, or too many wrong passwords from this address: wait |
| `INVALID_ARGUMENT: there is no "x" in ...` | The path is not in the models: `gnmic capabilities` lists them |
| `ABORTED` | `show configuration lock` says who holds the configuration |

## How it works

[gnmi.go](../gnmi.go) has the connections, the login and `Get` and `Set`; [gnmi_sub.go](../gnmi_sub.go) `Subscribe`;
[gnmi_data.go](../gnmi_data.go) paths, selections, differences and edits, without any I/O; [gnmi_msg.go](../gnmi_msg.go)
gRPC framing and the messages; [gnmi_unit.go](../gnmi_unit.go) unit, listeners, status and grammar.

- HTTP/2 is Go's `net/http`; gRPC is a frame of five bytes and trailers on top. After `ONCE`
  the server must end the call, or gnmic waits forever.
- gRPC sends the credentials with every call, so they are taken out of the request's headers before
  anything else looks at it. Errors for a client may quote its values: never log them.
- A subscription is one goroutine that builds, compares and sends. It builds again only when the
  client has taken the last message, so the state of a subscription is one tree.
- A path is resolved against the schema into the nodes it can mean at each level, so a wrong path is an
  error at once and not an empty answer.
- `Set` makes a merge or replace of it on the configuration tree with NETCONF's editor, and one
  `changeConfig`.

Tests: [gnmi_test.go](../gnmi_test.go) (`TestGNMIDiff` applies random differences and compares with a
new subscription). Lab: `bash lab/test.sh management:gnmi`, with gnmic.

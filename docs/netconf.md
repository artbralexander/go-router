# NETCONF

[NETCONF](https://www.rfc-editor.org/rfc/rfc6241) lets management systems (ncclient,
Ansible's `netconf` connection, Cisco NSO and others) read and change the router over SSH, with a
candidate configuration, commits that undo themselves unless confirmed, locks and
notifications. The data are the [YANG models of RESTCONF](restconf.md#models). It is off by
default.

## Turn it on

```
ip ssh server
username netops ssh public-key ssh-ed25519 AAAA... netops
username netops ssh privilege 15
netconf-yang
netconf-yang feature candidate-datastore         ! optional, see below
```

```sh
ssh -p 830 -s netops@192.0.2.1 netconf
```

```python
from ncclient import manager
with manager.connect(host="192.0.2.1", port=830, username="netops", key_filename="id_ed25519") as m:
    print(m.get_config("running").data_xml)
```

NETCONF uses the router's SSH server and its users, so without `ip ssh server` and an SSH
user nothing answers; `show netconf-yang status` says so. It is the SSH subsystem
`netconf` on the normal SSH port, and on a port of its own that takes nothing else: 830, or
`netconf-yang ssh port N`. What limits SSH limits NETCONF on both ports: listen addresses, `ip ssh
server vrf`, the `access-class` of `line vty`, AAA, lockouts. A firewall with `input-policy drop`
or a zone needs a rule for the port, as SSH does: the router does not open it by itself.

| User | May |
|---|---|
| Privilege 15 | Everything. Passwords and keys are shown as `********`; sent back like that they stay as they are |
| Below 15 | `get`, `get-config`, `get-schema`, `create-subscription`; SNMP write communities are hidden too |
| With a parser view, or a level whose commands `privilege` changes | Nothing: use the CLI ([roles.md](roles.md)) |

With AAA command authorization each operation that changes something is authorized as the
command `netconf OPERATION`, for example `netconf edit-config`. The rights are looked up again for
every request and every 5 seconds: a session ends when its user is removed or `clear line` ends the login.

## Datastores: with a candidate or without

As on IOS XE, one line decides how the configuration changes:

| | Without (default) | `netconf-yang feature candidate-datastore` |
|---|---|---|
| `edit-config` on | `running`, at once | `candidate`; takes effect with `commit` |
| Confirmed commit, `discard-changes` | no | yes |
| Capability | `:writable-running` | `:candidate`, `:confirmed-commit:1.1` |

Changing the line ends the open sessions, because what they were told is no longer true.

## Changes are not saved

> **NETCONF does not save: after a restart, a change is gone unless it was saved. RESTCONF saves
> every change at once.** The protocols are defined that way: NETCONF has the datastore `startup`
> (capability `:startup`, as on IOS XE), RESTCONF has not ([restconf.md](restconf.md#changing-the-configuration)).

`running` is what the router runs, `startup` is what it boots. End a series of changes with
`copy-config` from `running` to `startup`, or the operation `save-config` of `bgprouter-operations`:
both are `write memory`. A RESTCONF change by somebody else also saves what NETCONF left unsaved.

Rules of an edit:

- An edit is applied as a whole or not at all, whatever `error-option` says
  (`continue-on-error` is refused). `test-option` can be `test-only`.
- The candidate is **one for all sessions**, and an edit that would make it an invalid
  configuration is refused at once, not at the commit. So put lines that need each other
  into one `edit-config`. Lock the candidate if several clients work at the same time.
- When somebody else changed the running configuration since the candidate was begun, for
  example in the CLI, `commit` is refused rather than undoing that change: `discard-changes`
  and edit again. Clients that lock `running` first never see this.
- `copy-config` and `validate` with a `<config>` in the request take a *whole*
  configuration: it must have `native`, because the published models do not hold
  everything and the rest would be deleted.
- `delete-config` works on `startup` only and is `erase startup-config`: the router boots with
  the factory default. The erased configuration stays in the archive.

## Confirmed commit

```xml
<commit><confirmed/><confirm-timeout>120</confirm-timeout></commit>
```

The router goes back to the configuration from before unless a second `<commit/>` comes within the
time (600 seconds by default). It also goes back **when the session ends**, so a change that cuts
the client off undoes itself when SSH notices the loss (about 2 minutes on NETCONF's own port) or the time is up. With
`<persist>TOKEN</persist>` it outlives the session, and any session confirms it with
`<persist-id>TOKEN</persist-id>`, or takes it back with `cancel-commit`.

It is the same as the CLI's confirmed commit ([config-management.md](config-management.md)):
`show configuration lock` shows it, `configure confirm` and `configure revert now` end it, and while
it waits nobody else can change or save the configuration.

## Locks

| `lock` of | Stops |
|---|---|
| `running` | Everybody else: it is `configure terminal lock`. The CLI, the web UI and RESTCONF cannot change anything |
| `candidate` | Other NETCONF sessions. Refused while the candidate has changes; `unlock` or the end of the session discards what was not committed |
| `startup` | `write memory` and every change that saves |

A session's locks end with it. A lock that is held by something other than a NETCONF session is
refused with session 0 and a text that names the holder. `show netconf-yang datastores` shows the locks,
`clear netconf-yang session N` or `kill-session` ends a session that hangs.

## Notifications

`create-subscription` (RFC 5277) starts the stream `NETCONF`, with the events of RFC 6470:
configuration changes of `running` and `startup` by anybody (CLI, web UI, RESTCONF; `changed-by`
says who), sessions that start and end, and confirmed commits. A subtree filter chooses. Other
requests can go on in the same session. Old events are not kept, so `startTime` is refused. A client
that does not read has its session ended after 64 events. For
counters and state use [telemetry](restconf.md#model-driven-telemetry).

## What it supports

| | |
|---|---|
| Versions | base:1.0 (`]]>]]>`) and base:1.1 (chunks) |
| Capabilities | `:rollback-on-error`, `:validate:1.1`, `:startup`, `:notification`, `:interleave`, `:yang-library:1.1`, and those of the table above |
| Operations | All of RFC 6241, `get-schema`, `create-subscription`, `save-config` |
| Filters | Subtree |
| Edits | `merge`, `replace`, `create`, `delete`, `remove`, `none`; `insert` with `key` or `value` for lists that the user orders |
| Monitoring | `ietf-netconf-monitoring`; `get-schema` has the router's own modules. Get the published ones from the IETF |
| Not supported | XPath filters, `:url`, partial locks (RFC 5717), replay, NMDA operations (RFC 8526), NACM (privilege levels decide), call home (RFC 8071) |

Limits: 16 sessions, 8 MB a message, 2 minutes for a message to arrive, 60 seconds for the client's `hello`.

## Commands

| Command | Shows |
|---|---|
| `show netconf-yang status` | Whether it answers, the port, the datastores |
| `show netconf-yang sessions` | Sessions with user, address and counters |
| `show netconf-yang statistics` | Counters over all sessions |
| `show netconf-yang datastores` | Locks, and whether the candidate has changes |
| `clear netconf-yang session N` | Ends a session |

## When it does not work

| Symptom | Cause |
|---|---|
| Connection refused on port 830 | `show netconf-yang status`: no `ip ssh server`, no SSH user, or `ip ssh server vrf` names another VRF |
| Logged in, then closed at once without a `<hello>` | `show logging` has `netconf: session refused` with the user and the reason: `netconf-yang` is missing, the user has a parser view, or 16 sessions are open. The client cannot show the reason, because sshd drops what a subsystem writes to standard error |
| `lock-denied` with session 0 | The CLI's `configure terminal lock`, a confirmed commit on trial, or a candidate with changes. The text says which |
| `operation-failed`: changed by somebody else since this candidate was begun | `discard-changes`, then edit again |
| Vendor clients set edits aside that need two steps | The candidate must be valid after every edit: send both in one |

## How it works

sshd runs the user's login shell, the CLI, with the command `netconf-session`: as subsystem, and for
everything on NETCONF's port (`ForceCommand`). That process only carries bytes to the daemon's API
socket, where [netconf.go](../netconf.go) takes the connection over. The daemon knows the user from
the socket and the CLI's AAA session, not from what the client says. [netconf_msg.go](../netconf_msg.go) has framing,
messages, subtree filters and errors; everything in it is limited in size and depth.
[netconf_edit.go](../netconf_edit.go) applies the operations to a tree and turns it into a
configuration: a changed `native` through `parseConfig`, a changed published model through the
lines an operator would type. [netconf_notif.go](../netconf_notif.go) is fed by the configuration
manager. Sessions belong to the process, not to a router instance, because the session has to survive the
restart that its own confirmed commit causes.

`bash lab/test.sh management:netconf` tests it with ncclient, OpenSSH and libyang
([operations.md](operations.md#netconf-lab)).

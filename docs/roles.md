# Role-based CLI: views and command privileges

By default a user either may change everything (privilege level 15) or may only look
(levels 0 to 14). This document covers what is between: a user who may use some commands and
not others.

- A **parser view** is a list of commands. A user in a view has these commands and no others:
  the rest is refused, and neither `?` nor Tab shows it.
- A **privilege level for a command** gives a command to all users of a level and above, or
  takes it from those below.

Both follow Cisco IOS. Nothing here is on until it is configured.

## Views

```
enable secret STRONG-PASSWORD               ! the way from a view back to everything
!
parser view OPERATOR
 secret VIEW-PASSWORD                       ! for "enable view OPERATOR"
 commands exec include all show
 commands exec exclude show running-config
 commands exec include all ping
 commands exec include configure terminal
 commands exec include write memory
 commands configure include interface
 commands interface include description
 commands interface include shutdown
!
parser view DNS
 commands exec include all clear dns
!
parser view NIGHT-SHIFT superview
 secret OTHER-PASSWORD
 view OPERATOR
 view DNS
!
ip ssh server
username olga ssh secret PASSWORD
username olga ssh view OPERATOR             ! SSH: the CLI
username peter view NIGHT-SHIFT secret PW   ! web login
```

`commands MODE ACTION [all] COMMAND`:

| Word | Meaning |
|---|---|
| `include COMMAND` | These words, followed by parameters only: `include show ip route` gives `show ip route` and `show ip route 192.0.2.1`, but not `show ip route summary` |
| `include all COMMAND` | Everything that begins with these words |
| `include-exclusive [all] COMMAND` | The same, and no other view has it, whatever its own lines say. A superview has it through this view |
| `exclude COMMAND` | Not these words, nor anything that begins with them |

The longest matching line decides; of two equally long ones, `exclude`. A command that no
line speaks of is not in the view. The words may be abbreviated: the router writes them in
full. A command that this release does not know is kept, with a note, and matches nothing.

MODE is `exec`, `configure` (global configuration), `interface`, `router` (BGP, OSPF, IS-IS,
with their address families), `vrf`, `vlan`, `route-map` or `line`. For configuration:

- The line that opens a block must be permitted, and each line in it. `commands configure
  include interface` with `commands interface include description` allows descriptions only.
- `commands configure include all interface` allows everything in interface blocks, except
  what `commands interface exclude ...` takes away. Blocks of every other kind are reached in this
  way.
- `no` needs the same permission as the line itself. Removing a block needs permission for
  everything in it.
- `commands exec include configure terminal` is needed too.

A **superview** has the commands of its views together. It has no commands of its own.

In a view, `show running-config` and `show startup-config` show only the lines that the view
may configure, and never a secret. What shows or replaces the configuration as a whole does not
work there even when it is included: `configure replace`, `rollback`, copying files, `more`, `show archive`,
the support archive, `monitor capture NAME export` and `api`. `exit`, `enable`, `disable`, `show privilege` and `show parser view`
always work. A [macro](macros.md) gives a view nothing: each line is checked when it is applied.

A name in `username ... view` must exist, and a view that a user has cannot be removed.

### Entering and leaving

| Command | |
|---|---|
| `enable view NAME` | Enter a view. Asks for its `secret`; a view without one can only be given to users. An unrestricted user is not asked, which is the way to try a view: `exit` returns |
| `enable`, `enable view` | Leave the view for level 15. Asks for the `enable secret` |
| `show parser view` | The view of this session (`root`: none) |
| `show parser view all` | All views, their users, and lines that match no command. Unrestricted users only |

`show users` shows the view of each session, in a column that appears when there is one. A change of a view applies to the sessions in it at once.

## Privilege levels of commands

```
enable secret level 7 PASSWORD
privilege exec level 7 clear counters
privilege exec all level 7 clear ip bgp
privilege exec level 7 configure terminal
privilege configure all level 7 interface   ! all of the interface blocks
privilege exec level 10 show logging        ! takes it from levels 1 to 9
username olga ssh privilege 7
```

`all` has the meaning it has in views. Without `all`, a line changes that command; if it raises the
level, what is beneath it is raised too. By default `show`, `ping`, `traceroute`, `mtr`
and `terminal` need level 1, and everything else, configuration included, level 15. A command can have one
line: remove the old one before giving it another level.

`enable N` asks for `enable secret level N` (`enable`: 15) and raises the session;
`disable [N]` lowers it (default 1). Without a secret for the level, `enable` answers `No password
set`.

As before, `show running-config` at levels below 15 shows everything except secrets.
Use a view, or `privilege exec level 15 show running-config`, to change that.

## Users from RADIUS and TACACS+

A server puts a login into a view with the attribute that IOS uses:

- RADIUS: `Cisco-AVPair = "shell:cli-view-name=OPERATOR"` in the Access-Accept (web logins).
- TACACS+: `cli-view-name=OPERATOR` in the answer to exec authorization.

The view itself is configured on the router. **A login with a view that does not exist is refused.** If the
server names none, the view in the user's own `username` line applies to SSH sessions, and to
web logins that the `local` method decided. Command authorization and accounting
([aaa.md](aaa.md)) still apply to each line, after the view. For AAA a command keeps its usual level:
`aaa authorization commands 15` is asked for `clear counters` also where a `privilege` line gives it
to level 7.

## Automation and the web UI

A user in a view cannot use the HTTP API, except to run commands:

```sh
curl -u peter:PW -H 'X-Requested-With: bgprouter' \
  -d '{"lines":["show ip route","configure terminal","interface eth0","description uplink"]}' \
  https://192.0.2.1/api/cli/run
```

answers `{"output":"...","failed":false}`. Each line is decided on as if it were typed.
It works for every login; at most 1000 lines and 4 MB of output. Commands that only the router's own socket
answers (ping, captures, upgrades) are refused there. The pages of the web UI need the API, so they stay empty for such a user.

The same holds for users below level 15 as soon as a `privilege` line needs more than their
level: what it takes away could otherwise be read through the API.

## Security

What a view does and does not protect:

- **The daemon decides, not the CLI program.** For a restricted user the CLI program is only a
  terminal; the commands run inside the daemon. Whoever goes around the program, to
  the API socket or the web API, gets nothing but the same command lines. SSH forwarding to the socket
  is off.
- A change is compared with the configuration before it: if any line outside the
  permitted ones differs, it is refused, however it came about.
- **Some commands are as good as level 15.** Do not include these in a view, nor lower their level:
  `username`, `enable`, `parser`, `privilege`, `aaa`, `radius`, `tacacs`; `event manager` and `kron`, which run
  commands without limits; `archive`, `crypto`, `sysctl`, `snmp-server`, and exec commands such as `install` and
  `event manager run`. `include all configure` is level 15.
- `show` commands show what they show: `include all show` also gives addresses, users, logs and
  neighbors. Secrets are hidden.
- `enable` slows down guessing: after three wrong passwords, in any session of the user, every
  further one doubles the wait, up to five minutes. Each is logged as `cli: enable failed, wrong
  password`, and each success as `cli: enable`.
- **root is never limited**: the console, and `bgprouter cli` run by root. That is the way back
  when a view locks everyone out.

## Differences from IOS

- `aaa new-model` is not needed, and views work without `enable view` first.
- There is no lawful intercept view, and no `privilege` mode for every kind of block: use `all`.
- `privilege exec level 15 show ip route` does not move `show` and `show ip` along.
- Level 0 is like level 1.
- A command that was refused in the view reads `% Invalid input`, as one that does not exist.

## How it works

| Part | File |
|---|---|
| Model, validation, the decision | `roles.go` |
| What a session may see and change of the configuration text | `role_change.go` |
| The HTTP API: who may not use it, what a hosted command may ask for | `role_guard.go` |
| CLI sessions in the daemon, their transport, `/api/cli/...` | `cli_host.go` |
| The terminal side | `cli_attach.go` |
| `enable`, passwords, `show parser view` | `cli_roles.go` |
| Grammar | `ios_roles.go` |

When a CLI starts it registers with the daemon (`POST /api/aaa/session`). The answer says
`hosted` when the user is in a view, or below level 15 while there are `enable secret` or `privilege` lines. Then the
program opens the session with `POST /api/cli/open` and sends each line with
`/api/cli/line`; the answer is a stream of JSON lines with the output, and at the end the prompt. The daemon
finds the session by its number **and** the peer's user and process (`SO_PEERCRED`), so a number
alone is worth nothing.

A session runs the CLI's own code in a goroutine. Before a line is parsed, the words that the session cannot use
are left out of the grammar; after it is parsed, the full command is decided on again. The API
requests of the command go to the same handlers without a connection, marked in the request's context as
coming from this session. They run with level 15 only if a view or a `privilege` line gave the
command. The configuration handlers know the mark: they hide secrets, filter the
text, and give `changeConfig` the check of the change.

New code has to respect two things, and tests watch both: a CLI command must not use files,
processes or the environment of its own process (`TestCLIFilesTouchNothingLocal`), and an endpoint
is closed to restricted users unless `roleGuard` names it (`TestViewUserOnTheSocket` asks all of them).

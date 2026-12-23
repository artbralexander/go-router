# Configuration management and recovery

How the router keeps, compares, rolls back, locks, saves and recovers its configuration.
The commands follow Cisco IOS (`archive`, `configure replace`, `configure confirm`,
`configure terminal revert timer`, `configure terminal lock`, `show archive`) and IOS XR
(`commit confirmed`, `commit comment`, `rollback configuration`,
`show configuration commit list`). [reconfiguration.md](reconfiguration.md) says what each
change interrupts; [cli-reference.md](cli-reference.md#configuration-management) lists every
command and endpoint.

## Running, startup and candidate

| Configuration | What it is | Shown by |
|---|---|---|
| Running | What the router does now | `show running-config` |
| Startup | The file the router starts from (`-config`, default `/etc/bgprouter/config.json`) | `show startup-config` |
| Candidate | In [commit mode](reconfiguration.md#commit-mode), what `configure terminal` has built and not committed | `show configuration` in configuration mode |
| Revisions | Every running configuration the router has had, in the archive | `show archive` |

A change from the CLI changes the running configuration only. `write memory` (or `copy
running-config startup-config`) saves it. Restarting the daemon or the machine goes back to
the startup configuration. The web UI and `POST /api/config` save at once unless they ask
not to (`?save=0`).

## The archive

Every change to the running configuration is recorded as a revision: the whole
configuration as IOS text, the time, the user, the session, how it was made (`cli`,
`commit`, `web`, `api`, `rollback`, `replace`, `merge`, `revert`, `boot`, `sighup`,
`write-memory`, `copy`, `erase`), a comment and whether it was saved. A line typed in
configuration mode without commit mode is one change; a paste or a `commit` is one change.

```
router# show archive
The maximum archive configurations allowed is 100.
Archive directory: /etc/bgprouter/archive
The next archive revision will be 8
Rev  Time                 User   Source        Saved  Comment
1    2026-12-18 09:12:01  boot   boot          yes
...
7    2026-12-18 10:40:13  alex   commit               <- running new uplink
```

`show configuration commit list [detail]` lists the same, newest first.

Revisions are files `config-N.cfg` in the archive directory (default: `archive` next to
the configuration file; mode 0700, files 0600, with the secrets). Each starts with two `!`
comment lines holding its metadata and a hash of its content; a file whose content does not
match is ignored. Each file is itself a configuration: `configure replace
/etc/bgprouter/archive/config-5.cfg` works. Upgrades carry the archive to the new version
with the rest of `/etc/bgprouter`.

```
archive
 path /var/lib/bgprouter/revisions
 maximum 50
```

The oldest revisions beyond `maximum` (default 100, at most 1000) are deleted. The newest
saved revision, the running one and the one a change on trial goes back to are always kept.

## Comparing

```
router# show archive config differences
!Contextual Config Diffs:
- hostname r1
+ hostname r2
interface GigabitEthernet0/0/1
 + description uplink
router bgp 65000
 - neighbor 10.0.0.2 password ********
 + neighbor 10.0.0.2 password ********
```

Without arguments it compares the startup configuration with the running one. Give one or
two of `running-config`, `startup-config`, a revision number or a file path. A block in both
is printed once with its changes under it; a removed or added block is printed whole. A
changed secret shows as a removed and an added line, hidden.

| Command | Compares |
|---|---|
| `show archive config differences [A [B]]` | A (default startup) with B (default running) |
| `show configuration commit changes ID` | Revision ID with the one before it: what that change did |
| `show configuration rollback changes last N` / `to ID` | Running with what a rollback would give |
| `show configuration` (configuration mode) | The candidate with what it started from |
| `commit check` (commit mode) | Validates the candidate and lists the units it restarts |

## Rolling back and replacing

```
router# rollback configuration last 1
router# rollback configuration to 5
router# configure replace startup-config
router# configure replace /root/known-good.cfg list force
```

Each replaces the whole running configuration, through the same reconciler as any other
change: only what differs is touched, sessions and routes elsewhere stay, and a target that
fails to start is refused and leaves the running configuration as it was. The result is
recorded as a new revision and, like any CLI change, is not saved until `write memory`.

`rollback configuration last N` goes back N revisions in the list (revision current-N);
`to ID` makes the running configuration that revision. `configure replace` asks first
unless `force` is given; `list` prints the lines that change. Its source is
`startup-config`, a revision number, or an absolute file path on the router (IOS text or
JSON). A file must be a complete configuration; to add lines, merge (below).

## Confirmed changes: never lose the router

A change that might cut you off (a firewall rule, an address, a route, the SSH listener)
can be made on trial. Unless confirmed in time, the router goes back by itself.

```
router(config)# commit confirmed 120 comment new firewall    ! commit mode, seconds
router(config)# commit confirmed minutes 5
router# configure terminal revert timer 5                      ! line-by-line mode, minutes
router# configure replace /root/new.cfg time 5
router# configure confirm                                      ! keep it
router# configure revert now                                   ! roll back at once
router# configure revert timer 10                              ! more time
```

- The timer runs in the daemon, not in the CLI. Closing the session, losing the SSH
  connection or the network does not stop it. If the change cut you off, wait: the router
  restores the configuration from before the trial and you can connect again.
- During the trial only the session that started it may change the configuration. Others
  are refused (`a confirmed commit by alex is on trial until 10:42:13`), and nobody can save
  it: `write memory` and the web UI's save are refused until it is confirmed. Anyone may
  `configure confirm` or `configure revert now`.
- More changes from the same session join the trial: the rollback still goes back to where
  it began. A further `commit confirmed` moves the deadline. In commit mode a plain `commit`
  confirms, as on IOS XR; with nothing to commit it confirms the waiting change whoever
  started it, so `configure terminal`, `commit`, `end` from a new session confirms too.
- If the daemon or the machine restarts during the trial, the router starts the saved
  configuration, which is the one from before the trial because a trial cannot be saved. A
  marker file (`<config>.confirm-pending`) makes it say so: in the log (`UNCONFIRMED
  CONFIGURATION ROLLED BACK BY RESTART`) and in `show archive`.
- A confirmation that arrives when the rollback has already begun is refused (`too late: the
  change is being rolled back`).
- The rollback is recorded as revision source `revert` with the reason; the log line is
  `confirmed commit not confirmed in time: rolling back`.

`show archive` and `show configuration lock` show a trial and its deadline.

## Several operators

Each `configure terminal` registers a session with the router for as long as it lasts
(`show configuration sessions`).

- **Conflicts.** The CLI sends, with every change, the hash of the running configuration
  its candidate was built on. If someone else changed the router in the meantime, the change
  is refused instead of silently undoing theirs. Line by line, the CLI then enters the
  refused lines again on top of the new running configuration and applies them, so both
  changes are kept. In commit mode the commit is refused; the CLI enters your lines again on
  top of the new configuration and asks you to check them (`show configuration`) and commit
  again. A line that no longer applies (its interface was removed, say) is reported.
- **Locking.** `configure terminal lock` takes the exclusive lock for the session;
  `configuration mode exclusive` makes every session take it. While it is held, changes
  from every other session, the web UI and the API are refused (`the configuration is
  locked by alex (session 3f2a..., since ...)`), and another session cannot take the lock.
  It is released when the session ends, also when the CLI dies or its connection drops.
  `show configuration lock` shows the holder; `clear configuration lock` takes it away, and
  the holder is told.

The web UI and the API do not send a base hash unless they choose to (`X-Config-Base`), so
they replace the whole configuration as before. `POST /api/config/merge` changes only the
lines it is given ([automation.md](automation.md)).

## Saving, backups, import and export

| Command | Does |
|---|---|
| `write memory`, `copy running-config startup-config` | Save the running configuration. The previous file becomes `<config>.bak`. |
| `copy running-config /root/backup.cfg` | A backup with the secrets, mode 0600 |
| `copy startup-config /root/startup.cfg` | The same for the startup configuration |
| `copy /root/snippet.cfg running-config` | Merge: the file's lines are entered as one paste, as on IOS; nothing else changes |
| `copy startup-config running-config` | Merge the startup configuration into the running one |
| `copy /root/new.cfg startup-config` | Validate and save it without running it |
| `configure replace /root/backup.cfg` | Restore a backup |

File paths are absolute paths on the router; JSON files are accepted wherever IOS text is.
Over HTTP, `GET /api/config/export` downloads the running configuration (`?format=json`;
`?secrets=1` only on the local socket, for backups), and `POST /api/config/replace` with a
configuration in the body imports one. Files are read and written by the daemon, so these
commands and endpoints work only on the router's local API socket, never from the web
listener.

A configuration backup never contains private keys, nor the certificates that ACME got:
[docs/pki.md](pki.md#backup-and-restore) says what else to keep and what to do after a
restore.

### Remote backups

`archive` / `path URL` copies the running configuration off the router: at `write memory`
(`write-memory`), every `time-period MINUTES` when it changed since the last copy (an
unchanged configuration is not uploaded again; IOS uploads every period), and when
`archive config` is typed. Schemes: `https`/`http` (PUT, standard library, system CA
roots, basic authentication with the password from the URL, which is stored as a secret),
`scp` and `sftp` (the system's OpenSSH client: `BatchMode=yes`, root's keys,
`StrictHostKeyChecking=accept-new`, so the first upload learns the host key and later
ones check it; there is no SSH code in the router and no password is passed to it).
`vrf NAME` sends through a VRF (`ip vrf exec` for scp/sftp). `$h` and `$t` in the file
name are the host name and the UTC time.

Secrets: the local revisions keep them (files mode 0600, as the startup configuration).
Uploads are redacted unless the `path` line ends in `include-secrets`; a redacted copy
restores everything but the secrets, which `configure replace` then asks for (posting the
placeholder is refused). Choose `include-secrets` only for a server as trusted as the
router's own disk. `show archive` shows the destination, the triggers, the counters and
the last attempt with its error; failures are logged as `configuration backup failed`
(WARN). The upload is the router's own traffic, so on the VPP dataplane it leaves through
the kernel like SSH or NTP and needs nothing from VPP.

`configure replace archive:N` (or just `N`) restores revision N.

Every file write (startup configuration, `.bak`, revisions, the trial marker, copies) goes to
a temporary file in the same directory, is flushed to disk, renamed over the old name, and
the directory is flushed: a crash or power cut leaves the old file or the new one, never a
torn or empty one.

## Secrets

`show running-config`, `show startup-config`, `show archive revision`, the differences, the
configuration API and exports show these as `********`: BGP neighbor passwords and TCP-AO
keys, LDP neighbor passwords, OSPF authentication and message-digest keys, key chain
`key-string`s, OSPFv3
authentication keys, IS-IS area, domain and interface passwords, dynamic DNS TSIG keys
(`key NAME hmac-... SECRET`) and the web login hash. The password in a dynamic DNS update
URL (`add https://user:PASSWORD@...`) is hidden in IOS text; the JSON model keeps the URL as
one string and shows it whole, so read the configuration as IOS text where that matters. SSH
user secrets are crypt(3) hashes and stay visible, as IOS shows `secret 9`. Users below
privilege 15 and in a [parser view](roles.md) see neither of the two, nor read-write SNMP
communities. WireGuard keys are names in the key store, not secrets.

Posting the hidden text back is safe: each `********` is replaced with the secret the
running configuration has on the same line, and a configuration that still holds one (a new
neighbor, a renamed one) is refused: type the secret. The placeholder never becomes a
password.

The startup file, `.bak` and the archive keep the secrets. To see or save them:
`more system:running-config`, `copy running-config FILE`, `GET /api/config/ios?secrets=1`
or `/api/config/export?secrets=1` on the local socket. Treat those as secrets.

## Startup recovery

If the startup configuration does not load at boot (a damaged file, a hand edit with a
typo, a command the version no longer knows), the router does not stay down. It starts the
newest of:

1. the newest archived revision that was saved;
2. the previous saved file, `<config>.bak`;
3. the newest archived revision that loads.

It logs `STARTUP CONFIGURATION FAILED TO LOAD: running the last known good configuration
instead` with the error, keeps a copy of the broken file as `<config>.failed` and leaves the
file itself in place. `show archive` says `WARNING: the startup configuration did not load
at boot (...)`, `show startup-config` shows the broken file, and `/api/system` carries
`config_boot.startup_error`. Fix it with `write memory` (saves what runs) or `copy FILE
startup-config`. With nothing to fall back to, the daemon exits with the error, as before.

The upgrade trial check (`bgprouter system boot-check`) reads the startup configuration
itself, so a new version that cannot load it is not kept: the router goes back to the old
version.

## Factory reset

```
router# erase startup-config
Erasing the startup configuration returns the router to its factory default at the next restart. The erased configuration is kept in the archive. Continue? [confirm]
```

`erase startup-config` (or `write erase`) writes the factory default (the configuration the
VM image ships: hostname `bgprouter`, Cisco interface names, router ID 10.255.255.1) as the
startup configuration. The running configuration is unchanged until the next restart, the
erased startup configuration is archived first, and the previous file is `.bak`. Refused
while a change is on trial. After the restart only the console reaches the router: the
default has no addresses and no web UI or SSH.

## Configurations from older versions

Configuration files are kept loadable across versions:

- A command or JSON field is never removed or renamed without the parser still accepting
  the old form. An obsolete setting is accepted and ignored with a warning (as `api listen`
  is), or translated to its replacement.
- `TestOlderConfigurationsStillLoad` loads the configurations kept in
  `testdata/config-compat/` (one per release) and fails if one stops loading or changes
  meaning. Add the lab configuration of each release there.
- New settings are off by default and change nothing until configured, so an old file
  means the same on a new version.
- An upgrade copies `/etc/bgprouter` (configuration, archive, keys) to the new slot. If the
  new version cannot load the configuration anyway, startup recovery and the upgrade trial
  check above take over.

Going back to an older version with `install previous` starts the configuration that
version had: its slot kept its own copy.

## Limitations

- A revision records who made a change as the CLI reports it (`$SUDO_USER`, `$USER`, the
  SSH client address) or the web login. The API socket's permissions are the access
  control; anyone who can use it can claim any name.
- Revisions are whole configurations. A comparison or rollback works on configuration
  text; state (sessions, leases, learned routes) is not part of it.
- The trial timer starts with the first change of a `configure terminal revert timer`
  session, not when the session starts.
- Remote backups are uploads only: `configure replace` reads local files and revisions,
  not URLs, and old copies on the server are never pruned (`maximum` is local).

## Testing it

`bash lab/cfgmgmt/verify.sh` (about 4 minutes, in your private Docker daemon after
`docker compose build gorouter`) runs one router with a management host in a network
namespace and checks, with real packets and restarts: a confirmed change through the web
UI that drops its own access (`input-policy drop`) is rolled back by the router; a
confirmed one stays until `rollback configuration`; a restart during a trial starts the
saved configuration and says so; the lock refuses other sessions and the web UI until
`clear configuration lock`; the web listener never gets the secrets; `configure replace`,
`rollback` and a reboot leave the same addresses, routes and nftables rules as a fresh
start of the same configuration; a broken or empty startup file boots the last good
configuration; `erase startup-config` boots the factory default, and the archive brings
the old configuration back. `TestIncrementalChangesEqualAFreshStart` checks the same
equivalence for every unit of the router, and `TestEveryConfigFieldIsRendered` that no
configuration field is lost when it is saved as IOS text.
- File paths must be absolute; `flash:` names are for system images.

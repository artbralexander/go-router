# Automation

How to manage bgprouter from tools: the configuration API made for it, its OpenAPI
description, and the Ansible collection in [ansible/](../ansible/). The archive, confirmed
changes and locks it builds on are in [config-management.md](config-management.md).

## Two ways in

| | SSH | HTTPS |
|---|---|---|
| Turn on | `ip ssh server`, `username NAME ssh public-key ...` | `ip http server ADDRESS:443`, `ip http secure-server`, `username NAME secret ...` |
| Read | `ssh ops@router 'api get /api/bgp/neighbors'` | `curl --cacert router.crt -u ops https://router/api/bgp/neighbors` |
| Change | `ssh ops@router 'api post /api/config/merge' < lines.cfg` | `curl ... -H 'X-Requested-With: bgprouter' --data-binary @lines.cfg https://router/api/config/merge` |
| Show commands | yes | no, read the endpoints |

Both reach the same endpoints with the same answers. The CLI command `api get|post PATH`
takes a request's body from standard input, so it works in `ssh ROUTER 'api ...'` and
`bgprouter cli -c 'api ...'`, not in an interactive session. It prints the answer (always
JSON when the request is refused) and exits with 1 for a refusal.

**Give a tool its own user**, with the privilege it needs: `username monitor privilege 1
secret ...` (web) or `username monitor ssh privilege 1` (SSH) can read and change nothing.
Remove the user to revoke it. There are no separate API tokens: a token would be a second kind
of password that AAA, access classes and lockouts do not know.

**What a tool cannot reach.** Endpoints marked "local socket" and secrets stay on the router:
`api get` over SSH gets exactly what a web login gets. With AAA command authorization, every
line of `api post /api/config/merge` is authorized as if it were typed; other requests are
authorized as the `api` command itself, so permit `api post /api/config` and
`api post /api/config/replace` only to who may change everything.

### CLI lines over HTTP

`POST /api/cli/run` with `{"lines": ["show ip route", ...]}` runs lines as the CLI would and answers
`{"output", "failed"}`. It is the only call that a user in a [parser view](roles.md#automation-and-the-web-ui) may
make, and so the way to give a script a few commands and no more.

## Changing the configuration

`POST /api/config/merge` takes lines as you would type them, blocks indented as in
`show running-config`, `no` lines included:

```
interface eth0
 description uplink
 no ip proxy-arp
no router isis
```

- **One change.** All lines are applied together or none: a refused line answers 400 with
  `lines`, each with its reason. `do` and other exec commands are refused.
- **Repeat it safely.** The answer's `changed` is false when the result is what already
  runs, and then no revision is made. A password in plain text equals the hash the router
  stored for it. The exception is a line that means something else the second time, such as an
  access-list entry without a sequence number: give the number.
- **Look first.** `?check=1` answers the same and changes nothing. `refused` says why the change
  would be refused at the moment (a lock, somebody's trial). `/api/config`,
  `/api/config/replace` and `/api/config/rollback` take `check=1` too. A check validates and
  compares; it does not start anything, so it cannot see that a service would fail to start.
- **Not saved** unless `?save=1`. `saved` says whether the startup configuration is what runs.
- **On trial** with `?confirm=SECONDS`: rolled back unless `POST /api/config/confirm`
  comes in time. A value that is not a positive number is refused.

| Field | Meaning |
|---|---|
| `changed` | The configuration is, or would be, another one |
| `diff` | The lines that change, `+` and `-`, secrets hidden |
| `changes` | The parts of the router touched, and whether they are updated in place or restarted |
| `notes` | Remarks on the lines, such as "Nothing to remove" |
| `hash` | Identifies the running configuration; send it as `X-Config-Base` to be refused with 409 if somebody else changes it first |
| `saved`, `revision`, `trial`, `refused`, `check`, `reloading` | See above, and [config-management.md](config-management.md) |

Without `X-Config-Base`, lines are merged into whatever runs: a change by somebody else in
the same moment is kept. While another session holds the lock the answer is 423, and during
another one's trial 409.

## OpenAPI

`GET /api/openapi.json` describes every endpoint of the running version (OpenAPI 3.0.3):
parameters, bodies and the schemas of the answers. `x-local-only` marks what only the local
socket answers.

```sh
ssh ops@router 'api get /api/openapi.json' > bgprouter.json
```

It is made from the table of registered endpoints ([api_mux.go](../api_mux.go)), the texts in
[openapi_doc.go](../openapi_doc.go) and the Go types that are encoded, so a new endpoint
without a description, a description without an endpoint, and an answer that its schema does
not allow each fail a test (`go test -run OpenAPI .`). The configuration's JSON model may gain
fields in any release, and IOS text is the format that old versions of a file keep loading in.

## Ansible

The collection `bgprouter.router` needs ansible-core 2.15 or later on the control node and
nothing else: no paramiko, no netcommon, no Python on the router.

```sh
ansible-galaxy collection install ./ansible     # from a checkout of this repository
```

Inventory, over SSH and over HTTPS:

```ini
[routers]
r1 ansible_host=192.0.2.1 ansible_user=ops
r2 ansible_host=192.0.2.2 ansible_user=ops ansible_connection=bgprouter.router.https ansible_https_ca_path=files/r2.crt
```

```yaml
- hosts: routers
  gather_facts: false
  tasks:
    - name: Uplink
      bgprouter.router.config:
        parents: [interface eth0]
        lines:
          - description uplink
        save_when: changed

    - name: The whole configuration from a template, on trial for a minute
      bgprouter.router.config:
        src: router.cfg.j2
        replace: true
        confirm: 60
        save_when: modified

    - name: Wait for BGP
      bgprouter.router.command:
        commands: [/api/bgp/neighbors]
      register: bgp
      until: bgp.json[0] | rejectattr('state', 'equalto', 'Established') | list | length == 0
      retries: 12
      delay: 5
```

- **`config`** merges `lines` (under `parents`) or a template `src`, or replaces everything
  with `replace: true`. `--check` and `--diff` show what the router says it would do. With
  `confirm`, the module logs in again after the change and confirms only if that works;
  when it does not, the task fails and the router goes back by itself. `save_when` is `never` by default.
- **`command`** runs show commands (SSH) and API paths (both). Other commands report a change and
  are skipped in check mode.
- **`facts`** returns `bgprouter.system`, `.config`, `.interfaces`, `.bgp`, ...
  Set `gather_facts: false` in the play: Ansible's own fact gathering needs Python on the
  router and fails.

`ansible-doc bgprouter.router.config` has every option, and `ansible-doc -t connection
bgprouter.router.https` the connection's variables.

| Variable | Use |
|---|---|
| `bgprouter_cli` | SSH to an account whose login shell is not the router's CLI: `bgprouter cli -c`, or `sudo bgprouter cli -c` |
| `ansible_https_ca_path` | The CA or the router's own certificate (`/var/lib/bgprouter/web.crt`; its names must include the address used: give one in `ip http server ADDRESS:443`, or use a [trustpoint](pki.md)) |
| `ansible_https_validate_certs` | `false` skips the check: the password then goes to whoever answers |

**Secrets:** put them in Ansible Vault and set `no_log: true` on the task. The router hides
secrets in differences, but Ansible prints a task's input at high verbosity, and an error
quotes a refused line as it was given.

| Symptom | Cause |
|---|---|
| `the configuration is locked by ...` | Somebody holds the lock: `show configuration lock` |
| `applied but not confirmed` | The router could not be reached after the change, and has rolled it back or soon will |
| A task reports a change every time | The router renders the line differently or drops it: compare `difference` with `show running-config` |
| `the router did not answer` over SSH | The login shell is not the CLI: set `bgprouter_cli` |
| `refused the login` | The user has no `secret` (SSH keys do not work over HTTPS), or is locked out |

## Why not NETCONF, RESTCONF or gNMI yet

The router is written with Go's standard library alone, which decides the cost.

| | What it takes | What it gives |
|---|---|---|
| NETCONF | An sshd subsystem, XML framing and RFC 6241's operations with candidate, validate and confirmed commit, which exist already: about 1,500 lines. Then YANG models | Clients expect `ietf-` or OpenConfig models. With only our own model it is this API in XML |
| gNMI | HTTP/2 is in the standard library, but gRPC framing, a protobuf codec and OpenConfig paths would be written by hand | Streaming telemetry, the one thing missing here. Until then: Prometheus metrics, SNMP and sFlow ([monitoring.md](monitoring.md)) |
| RESTCONF | HTTP and JSON are there | The cheapest of the three, for the same YANG models |

The work in all three is mapping the configuration to standard YANG models, not the protocol.
What exists now covers the same operations (merge, replace, validate, confirmed commit, lock,
structured state) for any tool that speaks HTTP or SSH. If a management system needs a
standard protocol, start with RESTCONF and the `ietf-interfaces` and `ietf-routing` models.

## Testing it

`bash lab/test.sh management:automation` runs a real ansible-core against a router over SSH and
HTTPS: check mode, differences, repeated runs, secrets, templates, a confirmed change that
cuts the control node off, read-only users, the lock and a wrong certificate.

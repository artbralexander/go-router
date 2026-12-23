DOCUMENTATION = """
module: config
short_description: Change the configuration of a bgprouter
description:
  - Merges configuration lines into the running configuration, or replaces it, as one change.
    When one line is refused, nothing is changed.
  - The router compares the result with what runs, so a task that has nothing to change
    reports C(ok), also with passwords, which the router stores as hashes.
  - Check mode asks the router what the change would do. C(--diff) shows the difference, with
    secrets hidden.
author: The bgprouter authors
options:
  lines:
    description: Configuration lines as typed in C(configure terminal), C(no) lines included. Lines of a block are indented under it.
    type: list
    elements: str
  parents:
    description: Blocks the lines belong to, outermost first.
    type: list
    elements: str
  src:
    description: Template file on the control node with the lines, looked up in C(templates/).
    type: str
  replace:
    description: The input is the whole configuration. Whatever it lacks is removed.
    type: bool
    default: false
  confirm:
    description:
      - Make the change on trial for this many seconds, log in again, and only then confirm it.
        When the login fails, the task fails and the router goes back by itself.
    type: int
    default: 0
  save_when:
    description:
      - When to write the startup configuration. C(never) leaves the change to be lost at a
        restart, C(changed) saves after a change, C(modified) also when what runs was not saved before.
    type: str
    choices: [never, changed, modified]
    default: never
  comment:
    description: Text for the router's configuration history (C(show archive)).
    type: str
notes:
  - Set C(no_log) on tasks whose lines hold secrets. The router hides secrets in differences,
    but Ansible prints a task's own input at high verbosity, and a refused line as it was given.
attributes:
  check_mode:
    support: full
    description: Asks the router and changes nothing.
  diff_mode:
    support: full
    description: Shows the router's own difference.
"""

EXAMPLES = """
- name: Uplink
  bgprouter.router.config:
    parents: [interface eth0]
    lines:
      - description uplink
      - ip address 192.0.2.2 255.255.255.0
    save_when: changed

- name: Whole configuration from a template, safe against locking ourselves out
  bgprouter.router.config:
    src: router.cfg.j2
    replace: true
    confirm: 60
    save_when: modified
"""

RETURN = """
difference:
  description: Lines that change, with C(+) and C(-).
  returned: changed
  type: list
  elements: str
notes:
  description: What the router remarked about the lines.
  returned: when it did
  type: list
  elements: str
refused_lines:
  description: Each refused line with the reason.
  returned: when lines are refused
  type: list
  elements: dict
revision:
  description: Number of the revision in the router's archive.
  returned: when one was made
  type: int
hash:
  description: Hash of the running configuration.
  returned: with lines or src
  type: str
saved:
  description: The startup configuration holds what runs.
  returned: success
  type: bool
"""

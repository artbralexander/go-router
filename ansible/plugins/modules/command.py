DOCUMENTATION = """
module: command
short_description: Run commands on a bgprouter
description:
  - Runs CLI commands (SSH only) or reads API paths (SSH and HTTPS).
  - Commands other than show, ping and the like report a change, and are not run in check mode.
author: The bgprouter authors
options:
  commands:
    description: CLI commands, or paths such as C(/api/bgp/neighbors), whose answer is JSON.
    type: list
    elements: str
    required: true
attributes:
  check_mode:
    support: partial
    description: Only commands that read are run.
  diff_mode:
    support: none
"""

EXAMPLES = """
- name: Wait for the BGP sessions
  bgprouter.router.command:
    commands: [/api/bgp/neighbors]
  register: bgp
  until: bgp.json[0] | rejectattr('state', 'equalto', 'Established') | list | length == 0
  retries: 12
  delay: 5
"""

RETURN = """
stdout:
  description: Output of each command.
  returned: always
  type: list
  elements: str
stdout_lines:
  description: The same, split into lines.
  returned: always
  type: list
  elements: list
json:
  description: Decoded answer of each API path, and null for a CLI command.
  returned: always
  type: list
  elements: raw
"""

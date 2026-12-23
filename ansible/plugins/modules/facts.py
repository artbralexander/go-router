DOCUMENTATION = """
module: facts
short_description: Read the state of a bgprouter
description:
  - Returns system data and the chosen subsets as facts under C(bgprouter).
  - Plays need C(gather_facts=false), because fact gathering of Ansible itself runs Python on the router.
author: The bgprouter authors
options:
  gather_subset:
    description:
      - C(min) for system data only, C(all), or some of config, interfaces, routes, bgp, ospf, isis,
        bfd, vrfs, dhcp, vrrp, archive. One that is not configured is null.
    type: list
    elements: str
    default: [config, interfaces]
attributes:
  check_mode:
    support: full
    description: Only reads.
  diff_mode:
    support: none
"""

EXAMPLES = """
- bgprouter.router.facts:
    gather_subset: [bgp]
- debug:
    msg: "{{ ansible_net_version }}: {{ bgprouter.bgp | map(attribute='state') | list }}"
"""

RETURN = """
ansible_facts:
  description: C(bgprouter), and C(ansible_net_hostname), C(ansible_net_version), C(ansible_net_config).
  returned: success
  type: dict
"""

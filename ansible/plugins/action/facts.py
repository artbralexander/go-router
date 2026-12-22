from __future__ import annotations

from ansible.errors import AnsibleActionFail
from ansible.plugins.action import ActionBase

from ansible_collections.bgprouter.router.plugins.plugin_utils.router import Router, RouterError

# subset: endpoint. "system" is always read.
SUBSETS = {
    "config": "/api/config/ios",
    "interfaces": "/api/interfaces",
    "routes": "/api/routes",
    "bgp": "/api/bgp/neighbors",
    "ospf": "/api/ospf",
    "isis": "/api/isis",
    "bfd": "/api/bfd",
    "vrfs": "/api/vrfs",
    "dhcp": "/api/dhcp/leases",
    "vrrp": "/api/vrrp",
    "archive": "/api/config/archive",
}
DEFAULT = ["config", "interfaces"]


class ActionModule(ActionBase):
    _requires_connection = True
    _supports_check_mode = True

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        # gather_facts passes options of the setup module, which mean nothing here
        given = self._task.args.get("gather_subset") or DEFAULT
        if isinstance(given, str):
            given = [s.strip() for s in given.split(",")]
        wanted = []
        for s in given:
            if s == "all":
                wanted += list(SUBSETS)
            elif s in SUBSETS:
                wanted.append(s)
            elif s not in ("min", "system"):
                raise AnsibleActionFail("gather_subset %s: one of min, all, %s" % (s, ", ".join(SUBSETS)))
        router = Router(self._connection, task_vars)
        try:
            system = router.request("GET", "/api/system")
            facts = {"system": {k: v for k, v in system.items() if k == k.lower()}}
            for s in dict.fromkeys(wanted):
                try:
                    facts[s] = router.request("GET", SUBSETS[s])
                except RouterError as e:
                    if e.answer.get("status") != 404:
                        raise
                    facts[s] = None  # not configured
        except RouterError as e:
            result.update(failed=True, msg=e.message)
            return result
        result.update(changed=False, ansible_facts={
            "bgprouter": facts,
            "ansible_network_os": "bgprouter.router.bgprouter",
            "ansible_net_hostname": system.get("hostname"),
            "ansible_net_version": system.get("version"),
            "ansible_net_system": "bgprouter",
        })
        if "config" in facts:
            result["ansible_facts"]["ansible_net_config"] = facts["config"]
        return result

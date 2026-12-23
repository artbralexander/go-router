from __future__ import annotations

import json

from ansible.plugins.action import ActionBase

from ansible_collections.bgprouter.router.plugins.plugin_utils.router import Router, RouterError

READS = ("show", "ping", "traceroute", "mtr", "dir", "more", "test", "verify")


class ActionModule(ActionBase):
    _requires_connection = True
    _supports_check_mode = True

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        _validation, args = self.validate_argument_spec(argument_spec=dict(commands=dict(type="list", elements="str", required=True)))
        router = Router(self._connection, task_vars)
        result.update(changed=False, stdout=[], stdout_lines=[], json=[])
        for command in args["commands"]:
            command, answer = command.strip(), None
            words = command.split()
            if words and words[0] in READS or command.startswith("/api/"):
                pass
            elif self._task.check_mode:
                result.setdefault("warnings", []).append("not run in check mode: " + command)
                result["stdout"].append("")
                result["stdout_lines"].append([])
                result["json"].append(None)
                continue
            else:
                result["changed"] = True
            try:
                if command.startswith("/api/"):
                    answer = router.request("GET", command)
                    text = answer if isinstance(answer, str) else json.dumps(answer, indent=2)
                else:
                    rc, text, err = router.cli(command)
                    if rc:
                        raise RouterError("%s: %s" % (command, (text + err).strip() or "exit status %d" % rc))
            except RouterError as e:
                result.update(failed=True, msg=e.message)
                break
            result["stdout"].append(text)
            result["stdout_lines"].append(text.splitlines())
            result["json"].append(None if isinstance(answer, str) else answer)
        return result

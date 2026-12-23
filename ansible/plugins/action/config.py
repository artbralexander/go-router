from __future__ import annotations

import time
import uuid
from urllib.parse import urlencode

from ansible.errors import AnsibleActionFail, AnsibleConnectionFailure, AnsibleError
from ansible.module_utils.common.text.converters import to_text
from ansible.plugins.action import ActionBase

from ansible_collections.bgprouter.router.plugins.plugin_utils.router import Router, RouterError


class ActionModule(ActionBase):
    _requires_connection = True
    _supports_check_mode = True

    def run(self, tmp=None, task_vars=None):
        result = super().run(tmp, task_vars)
        _validation, args = self.validate_argument_spec(
            argument_spec=dict(
                lines=dict(type="list", elements="str"),
                parents=dict(type="list", elements="str"),
                src=dict(type="str"),
                replace=dict(type="bool", default=False),
                confirm=dict(type="int", default=0),
                save_when=dict(type="str", default="never", choices=["never", "changed", "modified"]),
                comment=dict(type="str"),
            ),
            mutually_exclusive=[("lines", "src"), ("parents", "src"), ("parents", "replace")],
            required_by=dict(parents="lines"),
        )
        if args["replace"] and not args["src"] and not args["lines"]:
            raise AnsibleActionFail("replace needs a whole configuration in src or lines")
        if args["confirm"] and args["confirm"] < 10:
            raise AnsibleActionFail("confirm: give at least 10 seconds to log in again")
        body = self._body(args, task_vars)
        router = Router(self._connection, task_vars)
        try:
            result.update(self._apply(router, args, body))
        except RouterError as e:
            result.update(failed=True, msg=to_text(e.message))
            for k in ("conflict", "lines"):
                if e.answer.get(k):
                    result[{"lines": "refused_lines"}.get(k, k)] = e.answer[k]
        return result

    def _body(self, args, task_vars):
        if args["src"]:
            path = self._find_needle("templates", args["src"])
            with open(self._loader.get_real_file(path), encoding="utf-8") as f:
                text = f.read()
            templar = self._templar
            if hasattr(templar, "copy_with_new_env"):
                templar = templar.copy_with_new_env(available_variables=task_vars)
            try:
                from ansible.template import trust_as_template  # ansible-core 2.19: a file is not trusted by itself
                text = trust_as_template(text)
            except ImportError:
                pass
            return to_text(templar.template(text, escape_backslashes=False)).rstrip("\n") + "\n"
        out, depth = [], 0
        for p in args["parents"] or []:
            out.append(" " * depth + p.strip())
            depth += 1
        for line in args["lines"] or []:
            out.extend(" " * depth + l for l in line.split("\n"))
        return "\n".join(out) + "\n" if out else ""

    def _apply(self, router, args, body):
        check, save_when = self._task.check_mode, args["save_when"]
        res = {"changed": False}
        answer = None
        if body:
            session = uuid.uuid4().hex[:16]
            query = {}
            if check:
                query["check"] = 1
            elif args["confirm"]:
                query["confirm"] = args["confirm"]
            if args["comment"]:
                query["comment"] = args["comment"]
            path = "/api/config/replace" if args["replace"] else "/api/config/merge"
            answer = router.request("POST", path + ("?" + urlencode(query) if query else ""), body)
            res.update(changed=answer["changed"], saved=answer["saved"], hash=answer["hash"])
            if answer.get("revision"):
                res["revision"] = answer["revision"]
            if answer.get("notes"):
                res["notes"] = answer["notes"]
            if answer["changed"]:
                res["difference"] = answer["diff"]
                if self._task.diff:
                    res["diff"] = {"prepared": "\n".join(answer["diff"]) + "\n"}
            if answer.get("refused"):
                res["warnings"] = ["the router would refuse this change now: " + answer["refused"]]
            if answer.get("trial"):
                self._confirm(router, args["confirm"])
            elif answer.get("reloading"):
                self._settle(router, 120)
        elif save_when == "modified":
            running = router.request("GET", "/api/config/diff?from=startup&to=running")
            res["saved"] = not str(running).strip()
        else:
            raise AnsibleActionFail("nothing to do: give lines, src, or save_when: modified")
        if res["changed"]:
            res["saved"] = False
        if save_when == "modified" and not res["saved"] or save_when == "changed" and res["changed"]:
            if not check:
                saved = router.request("POST", "/api/config/save" + ("?" + urlencode({"comment": args["comment"]}) if args["comment"] else ""))
                res["revision"] = saved.get("revision", res.get("revision"))
            res.update(changed=True, saved=True)
        return res

    def _settle(self, router, seconds):
        """Wait until the router answers and has applied the change."""
        end, last = time.monotonic() + seconds, "it is still restarting its parts"
        while True:
            try:
                router.new_session()
                state = router.request("GET", "/api/system")
                if not state.get("reloading"):
                    return state
            except (AnsibleConnectionFailure, RouterError) as e:
                last = to_text(e)
            if time.monotonic() >= end:
                raise AnsibleActionFail(last)
            time.sleep(1)

    def _confirm(self, router, seconds):
        """Log in again, and only then keep the change that is on trial."""
        try:
            self._settle(router, max(seconds - 5, 5))
            router.request("POST", "/api/config/confirm")
        except AnsibleError as e:
            raise AnsibleActionFail("the change was applied but not confirmed, and the router rolls it back %d seconds after it was made: %s" % (seconds, to_text(e)))

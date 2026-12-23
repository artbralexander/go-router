"""One way to reach the router's HTTP API, over SSH or HTTPS."""

import json
import shlex

from ansible.errors import AnsibleConnectionFailure, AnsibleError
from ansible.module_utils.common.text.converters import to_bytes, to_text


class RouterError(AnsibleError):
    """The router refused a request; answer is what it said."""

    def __init__(self, message, answer=None):
        super().__init__(message)
        self.answer = answer or {}


class Router:
    """Requests to the router's API through an Ansible connection.

    With the connection bgprouter.router.https they are HTTPS requests. With any other
    one (ssh) they are the CLI command "api get|post PATH" with the body on standard input.
    """

    def __init__(self, connection, task_vars):
        self.connection = connection
        self.https = hasattr(connection, "api_request")
        self.wrapper = task_vars.get("bgprouter_cli") or ""

    def cli(self, command, body=None):
        """Run one CLI command over SSH: (exit status, output, messages)."""
        if self.https:
            raise AnsibleError("CLI commands need an SSH connection; over HTTPS give an API path such as /api/bgp/neighbors")
        if self.wrapper:  # the login shell is not the router's CLI
            command = "%s %s" % (self.wrapper, shlex.quote(command))
        rc, out, err = self.connection.exec_command(command, in_data=to_bytes(body) if body else None, sudoable=False)
        return rc, to_text(out), to_text(err)

    def request(self, method, path, body=None):
        """Return the answer: decoded JSON, or text. RouterError when it is refused."""
        if self.https:
            status, text = self.connection.api_request(method, path, body)
            ok = status < 300
        else:
            if any(c.isspace() for c in path):
                raise AnsibleError("a path without spaces is needed: %r" % path)
            # the CLI has no quotes or escapes: what the path must not hold is encoded
            rc, text, err = self.cli("api %s %s" % (method.lower(), path), body)
            ok = rc == 0
            if not ok and not text.strip():
                raise RouterError("the router did not answer %s: %s" % (path, err.strip() or "exit status %d" % rc))
        try:
            answer = json.loads(text)
        except ValueError:
            if ok:
                return text
            answer = {"error": text.strip()}
            if self.https:
                answer["status"] = status
        if not ok:
            answer = answer if isinstance(answer, dict) else {"error": text}
            message = answer.get("error") or "request refused"
            for line in answer.get("lines") or []:
                message += "\n  %s: %s" % (line.get("line"), " ".join(line.get("error", "").split()))
            raise RouterError(message, answer)
        return answer

    def new_session(self):
        """Forget a kept connection, so that the next request shows that a new one works."""
        if not self.https and hasattr(self.connection, "reset"):
            try:
                self.connection.reset()
            except AnsibleConnectionFailure:
                pass

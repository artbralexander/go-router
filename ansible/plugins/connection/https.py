from __future__ import annotations

DOCUMENTATION = """
name: https
author: The bgprouter authors
short_description: Reach bgprouter through its HTTPS API
description:
  - Sends the requests of the bgprouter.router modules to the router's web listener
    (C(ip http secure-server)) with the login of a web user.
  - Only the modules of this collection work over it, and show commands need SSH.
options:
  remote_addr:
    description: Address of the router.
    default: inventory_hostname
    vars:
      - name: inventory_hostname
      - name: ansible_host
  port:
    description: Port of the web listener.
    type: int
    default: 443
    vars:
      - name: ansible_port
  remote_user:
    description: Web user (C(username NAME privilege N secret ...)).
    vars:
      - name: ansible_user
  password:
    description: Its password.
    vars:
      - name: ansible_password
  validate_certs:
    description: Check the router's certificate.
    type: bool
    default: true
    vars:
      - name: ansible_https_validate_certs
  ca_path:
    description: File with the CA certificate, or the router's self-signed one, in PEM form.
    vars:
      - name: ansible_https_ca_path
  use_ssl:
    description: C(false) sends the password in clear text over HTTP. For tests.
    type: bool
    default: true
    vars:
      - name: ansible_https_use_ssl
  request_timeout:
    description: Seconds to wait for an answer.
    type: int
    default: 120
    vars:
      - name: ansible_https_timeout
"""

from urllib.error import HTTPError

from ansible.errors import AnsibleConnectionFailure, AnsibleError
from ansible.module_utils.common.text.converters import to_bytes, to_text
from ansible.module_utils.urls import open_url
from ansible.plugins.connection import ConnectionBase


class Connection(ConnectionBase):
    transport = "bgprouter.router.https"
    has_pipelining = False

    def _connect(self):
        self._connected = True
        return self

    def close(self):
        self._connected = False

    def reset(self):
        self.close()

    def api_request(self, method, path, body=None):
        """Return (HTTP status, answer text)."""
        host = self.get_option("remote_addr")
        if ":" in host and not host.startswith("["):
            host = "[%s]" % host
        url = "%s://%s:%d%s" % ("https" if self.get_option("use_ssl") else "http", host, self.get_option("port"), path)
        try:
            resp = open_url(
                url,
                method=method,
                data=to_bytes(body or "") if method == "POST" else None,
                headers={"X-Requested-With": "bgprouter", "Content-Type": "text/plain"},
                url_username=self.get_option("remote_user"),
                url_password=self.get_option("password"),
                force_basic_auth=True,
                validate_certs=self.get_option("validate_certs"),
                ca_path=self.get_option("ca_path"),
                timeout=self.get_option("request_timeout"),
                follow_redirects="none",  # the password goes to this router and nowhere else
                use_proxy=False,
            )
            return resp.status, to_text(resp.read())
        except HTTPError as e:
            text = to_text(e.read())
            if e.code == 401:
                raise AnsibleConnectionFailure("%s refused the login of %s" % (host, self.get_option("remote_user")))
            return e.code, text or "HTTP status %d" % e.code
        except Exception as e:  # ssl, socket and urllib errors
            raise AnsibleConnectionFailure("%s: %s" % (url, to_text(e)))

    def exec_command(self, cmd, in_data=None, sudoable=True):
        raise AnsibleError("the connection bgprouter.router.https runs the modules of bgprouter.router only (set gather_facts: false)")

    def put_file(self, in_path, out_path):
        self.exec_command("")

    def fetch_file(self, in_path, out_path):
        self.exec_command("")

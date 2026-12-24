#!/usr/bin/env python3
"""The web interface without a browser, run by inside.sh: web.py CERT [guess]. Login, the page, the
header against requests of other sites, the command line, and what errors look like: the
web handler answers RESTCONF too, and each must keep its own form."""
import base64
import http.client
import json
import ssl
import sys

ctx = ssl.create_default_context(cafile=sys.argv[1])
ADMIN, VIEWER, OPS = ("admin", "adminpass"), ("viewer", "viewerpass"), ("opsweb", "opspass12")


def ask(method, path, user=ADMIN, body=None, own=True, **headers):
    c = http.client.HTTPSConnection("10.8.0.1", 443, context=ctx, timeout=30)
    h = {k.replace("_", "-"): v for k, v in headers.items()}
    if user:
        h["Authorization"] = "Basic " + base64.b64encode(":".join(user).encode()).decode()
    if own:
        h["X-Requested-With"] = "bgprouter"
    c.request(method, path, body, h)
    r = c.getresponse()
    text = r.read().decode("utf-8", "replace")
    c.close()
    return r.status, text, r.headers


def check(name, ok, seen=""):
    print(("  PASS  " if ok else "  FAIL  ") + name + ("" if ok else "\n        " + str(seen)[:500]), flush=True)


def plain(r):
    """An error of the web interface: a line of text, not RESTCONF's document, not a page."""
    s, t, h = r
    return h["Content-Type"].startswith("text/plain") and "ietf-restconf" not in t and "<" not in t and h["X-Content-Type-Options"] == "nosniff" and len(t.strip()) > 3


def run(user, *lines):
    s, t, _ = ask("POST", "/api/cli/run", user, json.dumps({"lines": lines}))
    return (s, json.loads(t)["output"]) if s == 200 else (s, t)


if sys.argv[2:] == ["guess"]:
    codes = [ask("GET", "/", ("admin", "guess%d" % i))[0] for i in range(12)]
    check("guessing is stopped", codes[0] == 401 and codes[-1] == 429, codes)
    r = ask("GET", "/")
    check("also with the right password then", r[0] == 429 and plain(r), r[:2])
    sys.exit()

# login
for path in ("/", "/app.js", "/api/system", "/api/cli/run", "/no/such"):
    r = ask("GET", path, None)
    check("without a login %s asks for one" % path, r[0] == 401 and "Basic" in (r[2]["WWW-Authenticate"] or "") and plain(r), r[:2])
r = ask("GET", "/", ("admin", "wrong"))
check("a wrong password is refused", r[0] == 401 and "<html" not in r[1], r[:2])
r = ask("GET", "/")
check("the page comes with the login", r[0] == 200 and "<html" in r[1].lower() and r[2]["Content-Type"].startswith("text/html"), r[:2])
check("and says that nobody may frame it", r[2]["X-Frame-Options"] == "DENY" and "default-src 'self'" in r[2]["Content-Security-Policy"] and r[2]["Cache-Control"] == "no-store", r[2])
for f, t in (("app.js", "javascript"), ("history.js", "javascript"), ("app.css", "css")):
    r = ask("GET", "/" + f)
    check("its " + f, r[0] == 200 and t in r[2]["Content-Type"] and len(r[1]) > 200, r[0])
s, t, h = ask("GET", "/api/system", own=False)
check("data for it", s == 200 and h["Content-Type"].startswith("application/json") and json.loads(t), (s, t))

# requests of other sites: a page elsewhere can send neither the header nor JSON
before = ask("GET", "/api/config/ios")[1]
for name, kw in (("a form of another site", {"Content_Type": "application/x-www-form-urlencoded", "Origin": "https://evil.example.net"}),
                 ("a request without the header", {"Content_Type": "text/plain"})):
    r = ask("POST", "/api/config", ADMIN, "hostname forged\n", own=False, **kw)
    check(name + " changes nothing", r[0] == 403 and "X-Requested-With" in r[1] and plain(r), r[:2])
    r = ask("POST", "/api/cli/run", ADMIN, '{"lines":["configure terminal","hostname forged","end"]}', own=False, **kw)
    check(name + " runs no command", r[0] == 403 and plain(r), r[:2])
check("the configuration is as before", ask("GET", "/api/config/ios")[1] == before)

# the command line
s, t = run(ADMIN, "show version", "show privilege")
check("commands run", s == 200 and "level is 15" in t, t)
s, t = run(ADMIN, "show nonsense")
check("an error of a command is its output", s == 200 and "%" in t, (s, t))
s, t = run(ADMIN, "configure terminal", "interface Loopback1", "description by-web", "end")
check("the configuration can be changed", s == 200 and "description by-web" in run(ADMIN, "show running-config")[1], t)
s, t = run(VIEWER, "show privilege", "configure terminal", "hostname pwned", "end")
check("privilege 1 cannot", s == 200 and "level is 1\n" in t + "\n" and "pwned" not in run(ADMIN, "show running-config")[1], (s, t))
r = ask("POST", "/api/config", VIEWER, "hostname pwned\n")
check("nor through the API", r[0] == 403 and plain(r), r[:2])
s, t = run(OPS, "show version", "show ip route")
check("a parser view has its commands only", s == 200 and "Invalid input" in t, (s, t))
for p in ("/api/config/ios", "/api/netconf", "/restconf/data"):
    r = ask("GET", p, OPS)
    check("and no " + p, r[0] == 403, r[:2])

# errors
for name, r, code in (("an unknown endpoint", ask("GET", "/api/no/such"), 404), ("an unknown page", ask("GET", "/no/such.html"), 404),
                      ("a command line that is no JSON", ask("POST", "/api/cli/run", ADMIN, "{"), 400),
                      ("a configuration that is wrong", ask("POST", "/api/config", ADMIN, "interface <script>\n"), 400),
                      ("a session of the local socket", ask("POST", "/api/cli/open", ADMIN, "{}"), 403),
                      ("NETCONF's local endpoint", ask("POST", "/api/netconf/session", ADMIN, "", Upgrade="netconf", Connection="Upgrade"), 403)):
    ok = r[0] == code and r[2]["X-Content-Type-Options"] == "nosniff" and "ietf-restconf" not in r[1] and not r[2]["Content-Type"].startswith("text/html")
    check("%s: %d as text" % (name, code), ok, (r[0], r[2]["Content-Type"], r[1]))
r = ask("DELETE", "/api/netconf")
check("a method that an endpoint does not have: refused as text", r[0] in (404, 405) and plain(r), r[:2])
r = ask("DELETE", "/api/system")
check("/api/system only reads", r[0] == 405 and plain(r), r[:2])
r = ask("GET", "/restconf/data/no:such")
check("RESTCONF's errors keep their form", "ietf-restconf:errors" in r[1], r[:2])
check("no secret in what the page reads", all(x not in ask("GET", p)[1] for x in ("peerpass", "adminpass") for p in ("/api/config", "/api/config/ios")))
print("done")

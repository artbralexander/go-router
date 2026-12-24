"""RESTCONF as a client sees it, written from RFC 8040 with Python's standard library only."""
import base64
import http.client
import json
import ssl
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET

HOST, DATA = "10.8.0.1", "/restconf/data"
IFS = DATA + "/ietf-interfaces:interfaces"
V4 = DATA + ("/ietf-routing:routing/control-plane-protocols/control-plane-protocol=ietf-routing:static,default"
             "/static-routes/ietf-ipv4-unicast-routing:ipv4")
JSON, XML = "application/yang-data+json", "application/yang-data+xml"
ctx = ssl.create_default_context(cafile=sys.argv[1])


def call(method, path, body=None, user="admin:adminpass", **headers):
    c = http.client.HTTPSConnection(HOST, 443, context=ctx, timeout=30)
    h = {"Authorization": "Basic " + base64.b64encode(user.encode()).decode()}
    if body is not None:
        h["Content-Type"] = XML if isinstance(body, str) and body.startswith("<") else JSON
        body = body if isinstance(body, str) else json.dumps(body)
    h.update({k.replace("_", "-"): v for k, v in headers.items()})
    c.request(method, path, body, h)
    r = c.getresponse()
    text = r.read().decode()
    c.close()
    return r.status, r.headers, text


def check(name, good, detail=""):
    print("  PASS  " + name if good else "  FAIL  " + name + "\n        " + str(detail)[:600])


def want(name, code, method, path, body=None, **kw):
    r = call(method, path, body, **kw)
    good = r[0] == code
    if code >= 400 and good and kw.get("Accept") != XML and method != "HEAD":
        try:
            e = json.loads(r[2])["ietf-restconf:errors"]["error"][0]
            good = "error-type" in e and "error-tag" in e
        except (ValueError, KeyError):
            good = False
    check(name, good, r)
    return r


def running():
    return subprocess.run(["bgprouter", "cli", "-c", "show running-config"], capture_output=True, text=True).stdout


# discovery
s, h, t = call("GET", "/.well-known/host-meta")
root = [e.get("href") for e in ET.fromstring(t).iter() if e.tag.endswith("Link") and e.get("rel") == "restconf"]
check("host-meta names the root", root == ["/restconf"], t)
r = want("the root resource", 200, "GET", "/restconf")
check("has data, operations and the library's revision", set(json.loads(r[2])["ietf-restconf:restconf"]) == {"data", "operations", "yang-library-version"}, r)
r = want("capabilities", 200, "GET", DATA + "/ietf-restconf-monitoring:restconf-state/capabilities")
check("depth and fields are announced", "capability:depth:1.0" in r[2] and "capability:fields:1.0" in r[2], r)

# reading
r = want("an interface", 200, "GET", IFS + "/interface=d0")
d = json.loads(r[2])["ietf-interfaces:interface"][0]
check("with its text as it is", d["description"] == 'uplink "one" & <two>', d)
check("its status and addresses", d["oper-status"] == "up" and [a["ip"] for a in d["ietf-ip:ipv4"]["address"]][:2] == ["10.8.0.1", "10.8.0.10"], d)
check("and 64-bit counters as strings", isinstance(d["statistics"]["in-octets"], str), d)
r = want("the same in XML", 200, "GET", IFS + "/interface=d0", Accept=XML)
check("with the same text", ET.fromstring(r[2]).findtext("{urn:ietf:params:xml:ns:yang:ietf-interfaces}description") == d["description"], r[2])
r = want("fields", 200, "GET", IFS + "?fields=interface(name;oper-status)")
check("only those", all(set(i) <= {"name", "oper-status"} for i in json.loads(r[2])["ietf-interfaces:interfaces"]["interface"]), r[2])
r = want("depth", 200, "GET", IFS + "?depth=1")
check("nothing below", json.loads(r[2]) == {"ietf-interfaces:interfaces": {}}, r[2])
r = want("the kernel's routes", 200, "GET", DATA + "/ietf-routing:routing/ribs")
check("in the RIBs", "203.0.113.0/24" in r[2] and "192.0.2.0/24" in r[2], r[2])
want("an unknown entry", 404, "GET", IFS + "/interface=nothing")
want("a bad query", 400, "GET", IFS + "?depth=x")

# secrets and users
r = want("the whole configuration", 200, "GET", DATA + "/bgprouter-native:native")
check("without a secret", "peerpass" not in r[2] and "adminpass" not in r[2] and "$6$" not in r[2] and "********" in r[2])
want("written back as it was read", 204, "PUT", DATA + "/bgprouter-native:native", r[2])
check("it keeps the secrets", "neighbor 10.8.0.2 password" in running())
r = want("a reader may read", 200, "GET", DATA + "/bgprouter-native:native", user="viewer:viewerpass")
check("not the write community", '"writer"' not in r[2])
want("and not write", 403, "PUT", DATA + "/ietf-system:system/hostname", {"ietf-system:hostname": "x"}, user="viewer:viewerpass")
want("a wrong password", 401, "GET", DATA, user="admin:wrong")
want("another site's page", 403, "PUT", DATA + "/ietf-system:system/hostname", {"ietf-system:hostname": "x"}, Origin="https://evil.example.net")

# changes
lo = {"name": "Loopback7", "type": "iana-if-type:softwareLoopback", "ietf-ip:ipv4": {"address": [{"ip": "198.51.100.7", "prefix-length": 32}]}}
r = want("POST creates a loopback", 201, "POST", IFS, {"ietf-interfaces:interface": [lo]})
loc = r[1]["Location"].replace("https://" + HOST, "")
r = want("Location leads to it", 200, "GET", loc)
check("and the kernel has it", "198.51.100.7" in r[2] and '"if-index"' in r[2], r[2])
want("twice is a conflict", 409, "POST", IFS, {"ietf-interfaces:interface": [lo]})
want("PATCH merges, in XML", 204, "PATCH", loc,
     '<interface xmlns="urn:ietf:params:xml:ns:yang:ietf-interfaces"><name>Loopback7</name><description>a &amp; b</description></interface>')
check("into what was there", " description a & b" in running() and "198.51.100.7" in running())
want("DELETE of the description", 204, "DELETE", loc + "/description")
want("DELETE of the loopback", 204, "DELETE", loc)
want("it is gone", 404, "GET", loc)
want("a route", 201, "PUT", V4 + "/route=198.51.100.128%2F25", {"ietf-ipv4-unicast-routing:route": [
    {"destination-prefix": "198.51.100.128/25", "next-hop": {"next-hop-address": "10.8.0.2"}}]})
check("in the configuration", "ip route 198.51.100.128 255.255.255.128 10.8.0.2" in running())
want("removed", 204, "DELETE", V4 + "/route=198.51.100.128%2F25")
want("a node of the deviations", 400, "PATCH", IFS + "/interface=d0", {"ietf-interfaces:interface": [{"name": "d0", "ietf-ip:ipv4": {"mtu": 1400}}]})
want("a refused configuration", 400, "PATCH", DATA + "/bgprouter-native:native", {"bgprouter-native:native": {"router_id": "nonsense"}})
want("a line in a value", 400, "PUT", DATA + "/ietf-system:system/hostname", {"ietf-system:hostname": "a\nhostname evil"})
want("saved at once", 200, "GET", DATA + "/ietf-system:system")
want("the save operation", 204, "POST", "/restconf/operations/bgprouter-operations:save-config")

# ETags with two clients at once: no change may be lost
tag = call("GET", DATA + "/ietf-system:system/hostname")[1]["ETag"]
codes = []
ts = [threading.Thread(target=lambda n=n: codes.append(call("PUT", DATA + "/ietf-system:system/hostname", {"ietf-system:hostname": "host%d" % n}, If_Match=tag)[0])) for n in range(6)]
[x.start() for x in ts], [x.join() for x in ts]
check("If-Match lets one of six through", sorted(codes) == [204] + [412] * 5, codes)
want("the name back", 204, "PUT", DATA + "/ietf-system:system/hostname", {"ietf-system:hostname": "lab1"})
want("too large a body", 413, "PUT", DATA + "/ietf-system:system/hostname", '{"a": "' + "x" * (1 << 20) + '"}')
want("an XML bomb", 400, "PUT", DATA + "/ietf-system:system/hostname", '<!DOCTYPE a [<!ENTITY b "bb">]><hostname xmlns="urn:ietf:params:xml:ns:yang:ietf-system">&b;</hostname>')
r = call("OPTIONS", IFS)
check("OPTIONS", "PATCH" in r[1]["Allow"] and JSON in r[1]["Accept-Patch"], r)
print("done")

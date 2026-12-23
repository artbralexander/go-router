"""Compares link-state tables. A table is a file: JSON of bgprouter (/api/bgp/link-state)
or of FRR (show bgp link-state link-state json).

  ls.py count FILE INSTANCE                 number of objects of an IGP domain
  ls.py same FILE FILE INSTANCE             the same objects, and the attributes both know
  ls.py domain FILE INSTANCE FILE INSTANCE  the same IGP described by two producers
  ls.py own - INSTANCE                      the objects this router made itself (JSON on stdin)
  ls.py attr FILE NLRI NAME                 the value of an attribute
Prints the differences; the exit status is 1 when there are any."""
import json
import re
import sys

FRR = {"nodeName": "name", "isisAreaId": "isis_area", "routerIdLocal": "local_router_id",
       "igpMetric": "igp_metric", "teMetric": "te_metric", "prefixMetric": "metric",
       "forwardingAddr": "forwarding_address", "forwardingAddrV6": "forwarding_address",
       "maxLinkBandwidth": "max_bandwidth", "adminGroup": "admin_group", "tags": "route_tag"}


def table(path):
    """{NLRI text without the length: {attribute: value}} of the best paths"""
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    out = {}
    if "sources" in d:
        for r in d["routes"]:
            if r.get("best"):
                out[re.sub(r"/\d+$", "", r["prefix"])] = {a["name"]: a["value"] for a in r.get("attributes") or []}
        return out
    for key, paths in d.get("routes", {}).items():
        for p in paths:
            if p.get("bestpath"):
                attr = next((v for k, v in p.items() if k == "linkStateAttrs"), {})
                out[re.sub(r"/\d+$", "", key)] = {FRR[k]: frr(k, v) for k, v in attr.items() if k in FRR}
    return out


def frr(k, v):
    if k == "tags":
        return " ".join(str(t["tag"]) for t in v)
    if k == "adminGroup":
        return "0x%08x" % v
    if k == "maxLinkBandwidth":
        return "%.0f kbit/s" % (v * 8 / 1000)
    return str(v)


def instance(t, n):
    return {k: v for k, v in t.items() if "[I0x%x]" % int(n) in k}


def compare(a, b):
    bad = 0
    for k in sorted(set(a) | set(b)):
        if k not in a or k not in b:
            print("only in the %s table: %s" % ("first" if k in a else "second", k))
            bad += 1
            continue
        for x in sorted(set(a[k]) & set(b[k])):
            if a[k][x] != b[k][x]:
                print("%s: %s is %s and %s" % (k, x, a[k][x], b[k][x]))
                bad += 1
    print("%d and %d objects, %d differences" % (len(a), len(b), bad))
    return bad == 0 and len(a) > 0


def plain(t):
    """without what names the domain rather than the topology: instance-id and AS"""
    return {re.sub(r"\[I0x[0-9a-f]+\]|\[c\d+\]", "", k): v for k, v in t.items()}


def main(cmd, *a):
    if cmd == "count":
        print(len(instance(table(a[0]), a[1])))
        return True
    if cmd == "same":
        return compare(instance(table(a[0]), a[2]), instance(table(a[1]), a[2]))
    if cmd == "domain":
        return compare(plain(instance(table(a[0]), a[1])), plain(instance(table(a[2]), a[3])))
    if cmd == "own":
        for r in json.load(sys.stdin)["routes"]:
            if r["from"] == "local" and r["instance_id"] == a[1]:
                print(r["prefix"], [(x["name"], x["value"]) for x in r.get("attributes") or []])
        return True
    if cmd == "attr":
        v = table(a[0]).get(a[1])
        print("no such object" if v is None else v.get(a[2], "no such attribute"))
        return v is not None and a[2] in v
    raise SystemExit(__doc__)


sys.exit(0 if main(*sys.argv[1:]) else 1)

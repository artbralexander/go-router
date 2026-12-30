"""Compares link-state tables. A table is a file: JSON of bgprouter (/api/bgp/link-state)
or of FRR (show bgp link-state link-state json).

  ls.py count FILE INSTANCE                 number of objects of an IGP domain
  ls.py same FILE FILE INSTANCE             the same objects, and the attributes both know
  ls.py own - INSTANCE                      the objects this router made itself (JSON on stdin)
  ls.py attr FILE NLRI NAME                 the value of an attribute
  ls.py list FILE INSTANCE                  every object with its attributes, one per line
Prints the differences; the exit status is 1 when there are any."""
import json
import re
import sys

FRR = {"nodeName": "name", "isisAreaId": "isis_area", "routerIdLocal": "local_router_id",
       "igpMetric": "igp_metric", "teMetric": "te_metric", "prefixMetric": "metric",
       "forwardingAddr": "forwarding_address", "forwardingAddrV6": "forwarding_address",
       "maxLinkBandwidth": "max_bandwidth", "adminGroup": "admin_group", "tags": "route_tag",
       "srCapabilities": "sr_capabilities", "prefixSid": "prefix_sid"}


def table(path, every=False):
    """{NLRI text without the length: {attribute: value}} of the best paths. An attribute that is
    there several times has its first value, as in FRR, or with every all of them."""
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    out = {}
    if "sources" in d:
        for r in d["routes"]:
            if r.get("best"):
                attr = out[re.sub(r"/\d+$", "", r["prefix"])] = {}
                for a in r.get("attributes") or []:
                    if every and a["name"] in attr:
                        attr[a["name"]] += " %s=%s" % (a["name"], a["value"])
                    attr.setdefault(a["name"], a["value"])
        return out
    for key, paths in d.get("routes", {}).items():
        for p in paths:
            if p.get("bestpath"):
                attr = next((v for k, v in p.items() if k == "linkStateAttrs"), {})
                out[frr_nlri(re.sub(r"/\d+$", "", key), p["nlri"])] = {FRR[k]: frr(k, v, "[L" in key) for k, v in attr.items() if k in FRR}
    return out


ROUTE_TYPE = ["intraArea", "interArea", "externalType1", "externalType2", "nssaType1", "nssaType2"]


def frr_nlri(text, nlri):
    """FRR's NLRI text as bgprouter writes it. The text lacks area 0 and the OSPF route type, so
    these come from what FRR decoded."""
    def node(m, side):
        area = nlri.get(side + "NodeDescriptors", {}).get("ospfAreaId")
        s = m.group(0)
        if area is not None and "[a" not in s:
            s = s.replace("[r", "[a%s][r" % area)
        return re.sub(r"\[r([\d.]+):([\d.]+)\]", r"[r\1][d\2]", s)
    text = re.sub(r"\[N(\[[^\[\]]*\])+\]", lambda m: node(m, "local"), text)
    text = re.sub(r"\[R(\[[^\[\]]*\])+\]", lambda m: node(m, "remote"), text)
    text = re.sub(r"\[l(\d+)/(\d+)\]", r"[l\1.\2]", text)
    text = text.replace("[S[sd", "[S[s")  # FRR's letters for a SID
    typ = nlri.get("prefixDescriptors", {}).get("ospfRouteType")
    if typ is not None:
        text = text.replace("[P[", "[P[o0x%02x][" % (ROUTE_TYPE.index(typ) + 1))
    return text


def flags(value, names):
    f = int(value, 16)
    return ",".join(n for i, n in enumerate(names.split()) if f & (0x80 >> i) and n != "-") or "none"


def frr(k, v, isis):
    if k == "srCapabilities":
        s = "%d-%d" % (v["lowerBound"], v["lowerBound"] + v["rangeSize"] - 1)
        return s + " flags " + flags(v["flags"], "I V") if isis else s
    if k == "prefixSid":
        names = "R N P E V L" if isis else "- NP M E V L"
        return "%s %d algorithm %d flags %s" % ("label" if int(v["flags"], 16) & 8 else "index", v["sid"], v["algo"], flags(v["flags"], names))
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


def main(cmd, *a):
    if cmd == "count":
        print(len(instance(table(a[0]), a[1])))
        return True
    if cmd == "same":
        return compare(instance(table(a[0]), a[2]), instance(table(a[1]), a[2]))
    if cmd == "list":
        for k, v in sorted(instance(table(a[0], True), a[1]).items()):
            print(k, " ".join("%s=%s" % x for x in v.items()))
        return True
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

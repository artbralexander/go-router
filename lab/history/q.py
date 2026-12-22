"""q.py QUERY EXPRESSION: true if the expression holds for GET /api/history/data?QUERY.

s(metric, object) is a series with .avg and .max (None: nothing recorded), d the answer,
ev(kind, up) the texts of the events, total(metric, object) the sum over time."""
import json, subprocess, sys

d = json.loads(subprocess.run(["curl", "-s", "--unix-socket", "/run/bgprouter/api.sock",
                               "http://r/api/history/data?" + sys.argv[1]], capture_output=True, text=True).stdout)


class S:
    def __init__(self, x):
        self.avg, self.max, self.vrf, self.label = x["avg"], x["max"], x.get("vrf", ""), x.get("label", "")
        self.have = [v for v in self.avg if v is not None]


def s(metric, obj=""):
    return next((S(x) for x in d["series"] if x["metric"] == metric and x.get("object", "") == obj), S({"avg": [], "max": []}))


def ev(kind, up=None):
    return [e["text"] for e in d["events"] if e["kind"] == kind and up in (None, e["up"])]


def total(metric, obj=""):
    return sum(s(metric, obj).have) * d["step"]


r = eval(sys.argv[2])
print(r)
sys.exit(0 if r else 1)

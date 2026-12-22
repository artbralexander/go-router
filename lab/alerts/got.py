# Queries the receiver's file: got.py FILE EXPRESSION, true if EXPRESSION is.
# In EXPRESSION: posts (what recv.py wrote, with .doc, the parsed body), alerts (all alerts
# of the posts, each with "arrived"), one(group, object, status) -> list of alerts.
import calendar, json, sys, time

posts = []
try:
    for l in open(sys.argv[1]):
        p = json.loads(l)
        try:
            p["doc"] = json.loads(p["body"])
        except ValueError:
            p["doc"] = None
        posts.append(p)
except FileNotFoundError:
    pass
alerts = []
for p in posts:
    for a in (p["doc"] or {}).get("alerts", []) if isinstance(p["doc"], dict) else []:
        a["arrived"] = p["t"]
        a["happened"] = calendar.timegm(time.strptime(a["time"][:19], "%Y-%m-%dT%H:%M:%S"))
        alerts.append(a)

def one(group, obj="", status=""):
    return [a for a in alerts if a["group"] == group and obj in a["object"] and a["status"].startswith(status)]

r = eval(sys.argv[2])
if not isinstance(r, bool):
    print(r)
sys.exit(0 if r else 1)

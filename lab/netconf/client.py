#!/usr/bin/env python3
"""NETCONF through ncclient, run by inside.sh: client.py running|candidate|cutoff|hold."""
import os
import subprocess
import sys
import time

from lxml import etree
from ncclient import manager
from ncclient.operations import RPCError

IF = "urn:ietf:params:xml:ns:yang:ietf-interfaces"
IP = "urn:ietf:params:xml:ns:yang:ietf-ip"
SYS = "urn:ietf:params:xml:ns:yang:ietf-system"
NAT = "urn:bgprouter:yang:native"
NC = "urn:ietf:params:xml:ns:netconf:base:1.0"


def connect(user="ops", port=830):
    return manager.connect(host="10.8.0.1", port=port, username=user, key_filename="/tmp/k/" + user, hostkey_verify=False,
                           allow_agent=False, look_for_keys=False, timeout=60)


def check(name, f):
    try:
        r = f()
        why = "" if r or r is None else "false"
    except Exception as e:  # noqa: BLE001 - every failure is a result
        why = "%s: %s" % (type(e).__name__, e)
    print(("  PASS  " if not why else "  FAIL  ") + name + ("\n        " + why[:500] if why else ""), flush=True)


def refused(tag, f, text=""):
    def g():
        try:
            f()
        except RPCError as e:
            assert e.tag == tag and text in (e.message or ""), "%s: %s" % (e.tag, e.message)
            return True
        raise AssertionError("not refused")
    return g


def cfg(inner):
    return '<config xmlns="%s" xmlns:nc="%s">%s</config>' % (NC, NC, inner)


def host(name):
    return cfg('<system xmlns="%s"><hostname>%s</hostname></system>' % (SYS, name))


def loop(name, more="", op=""):
    return cfg('<interfaces xmlns="%s"><interface%s><name>%s</name><type xmlns:t="urn:ietf:params:xml:ns:yang:iana-if-type">t:softwareLoopback</type>%s</interface></interfaces>'
               % (IF, ' nc:operation="%s"' % op if op else "", name, more))


def hostname(m, ds="running"):
    x = m.get_config(ds, filter=("subtree", '<system xmlns="%s"><hostname/></system>' % SYS)).data_ele
    return x.findtext(".//{%s}hostname" % SYS)


def ping(addr):
    return subprocess.run(["ping", "-c1", "-W2", addr], capture_output=True).returncode == 0


def running():
    m = connect()
    caps = list(m.server_capabilities)
    check("writable-running, no candidate", lambda: ":writable-running" in m.server_capabilities and ":candidate" not in m.server_capabilities)
    check("the models are in the hello", lambda: any("module=ietf-interfaces&" in c for c in caps) and any("module=bgprouter-native&" in c for c in caps))
    check("base:1.1 is used", lambda: any(c.endswith("base:1.1") for c in caps))
    check("a filter", lambda: hostname(m) == "lab1")
    check("text with markup survives", lambda: m.get_config("running").data_ele.findtext(".//{%s}interface[{%s}name='d0']/{%s}description" % (IF, IF, IF)) == 'uplink "one" & <two>')
    check("an interface with an address", lambda: m.edit_config(target="running", config=loop(
        "Loopback7", '<ipv4 xmlns="%s"><address><ip>198.51.100.7</ip><prefix-length>32</prefix-length></address></ipv4>' % IP)))
    subprocess.run(["ip", "route", "replace", "198.51.100.0/24", "via", "10.8.0.1"], check=True)
    time.sleep(1)
    check("it answers a ping", lambda: ping("198.51.100.7"))
    check("state of it", lambda: m.get(filter=("subtree", '<interfaces xmlns="%s"><interface><name>Loopback7</name><oper-status/></interface></interfaces>' % IF))
          .data_ele.findtext(".//{%s}oper-status" % IF) in ("up", "unknown"))
    check("create of what exists", refused("data-exists", lambda: m.edit_config(target="running", config=loop("Loopback7", op="create"))))
    check("delete", lambda: m.edit_config(target="running", config=cfg('<interfaces xmlns="%s"><interface nc:operation="delete"><name>Loopback7</name></interface></interfaces>' % IF)))
    time.sleep(1)
    check("it answers no more", lambda: not ping("198.51.100.7"))
    check("delete of what is not there", refused("data-missing", lambda: m.edit_config(target="running", config=cfg(
        '<interfaces xmlns="%s"><interface nc:operation="delete"><name>Loopback7</name></interface></interfaces>' % IF))))
    check("half an edit is no edit", refused("invalid-value", lambda: m.edit_config(target="running", config=cfg(
        '<system xmlns="%s"><hostname>half</hostname></system><native xmlns="%s"><router_id>nonsense</router_id></native>' % (SYS, NAT)))))
    check("nothing of it stayed", lambda: hostname(m) == "lab1")
    n = connect()
    check("lock", lambda: m.lock("running"))
    check("denied to a second session", refused("lock-denied", lambda: n.lock("running")))
    check("and its edits too", refused("in-use", lambda: n.edit_config(target="running", config=host("other"))))
    out = subprocess.run(["bgprouter", "cli", "-c", "show netconf-yang datastores"], capture_output=True, text=True).stdout
    check("show netconf-yang datastores has the lock", lambda: "running" in out and m.session_id in out)
    check("edit under the lock", lambda: m.edit_config(target="running", config=host("nc-running")))
    check("kill", lambda: n.kill_session(m.session_id))
    time.sleep(1)
    check("the killed session is gone", lambda: not m.connected)
    check("its lock is free", lambda: n.lock("running") and n.unlock("running"))
    check("startup is unchanged", lambda: hostname(n, "startup") == "lab1")
    check("copy running to startup", lambda: n.copy_config(source="running", target="startup"))
    check("startup has it", lambda: hostname(n, "startup") == "nc-running")
    whole = n.get_config("running", filter=("subtree", '<native xmlns="%s"/>' % NAT)).data_ele
    body = "".join(etree.tostring(k).decode() for k in whole)
    check("a whole configuration goes back unchanged", lambda: n.copy_config(
        source=etree.fromstring("<source xmlns='%s'><config>%s</config></source>" % (NC, body)), target="running"))
    check("with its secrets", lambda: "peerpass" in open("/work/router.conf").read() and "writer" in subprocess.run(
        ["bgprouter", "cli", "-c", "show running-config"], capture_output=True, text=True).stdout)
    check("dispatch of save-config", lambda: n.dispatch(etree.fromstring('<save-config xmlns="urn:bgprouter:yang:operations"/>')))
    check("get-schema", lambda: "module bgprouter-native {" in n.get_schema("bgprouter-native").data)
    v = connect("viewer")
    check("privilege 1 reads", lambda: hostname(v) == "nc-running")
    check("and cannot lock", refused("access-denied", lambda: v.lock("running")))
    for x in (n, v):
        x.close_session()


def candidate():
    m, n = connect(), connect()
    check("candidate, no writable-running", lambda: ":candidate" in m.server_capabilities and ":writable-running" not in m.server_capabilities
          and ":confirmed-commit" in m.server_capabilities)
    m.create_subscription()
    with n.locked("running"), n.locked("candidate"):
        check("edit", lambda: n.edit_config(target="candidate", config=host("nc-cand")))
        check("running is as before", lambda: hostname(n) == "nc-running")
        check("validate", lambda: n.validate("candidate"))
        check("commit", lambda: n.commit())
    check("running has it", lambda: hostname(n) == "nc-cand")
    check("edit and discard", lambda: n.edit_config(target="candidate", config=host("gone")) and n.discard_changes() and hostname(n, "candidate") == "nc-cand")
    n.edit_config(target="candidate", config=host("nc-short"))
    check("commit confirmed", lambda: n.commit(confirmed=True, timeout="3"))
    check("it is in effect", lambda: hostname(n) == "nc-short")
    time.sleep(5)
    check("and undone after its time", lambda: hostname(n) == "nc-cand")
    n.edit_config(target="candidate", config=host("nc-keep"))
    n.commit(confirmed=True, timeout="60")
    check("confirmed in time", lambda: n.commit())
    time.sleep(1)
    check("it stays", lambda: hostname(n) == "nc-keep")
    n.edit_config(target="candidate", config=host("nc-persist"))
    n.commit(confirmed=True, timeout="60", persist="tok-1")
    n.close_session()
    time.sleep(1)
    n = connect()
    check("persist outlives its session", lambda: hostname(n) == "nc-persist")
    check("cancel-commit with the token", lambda: n.cancel_commit(persist_id="tok-1"))
    check("undone", lambda: hostname(n) == "nc-keep")
    names = []
    while True:
        x = m.take_notification(block=True, timeout=1)
        if x is None:
            break
        names.append(etree.QName(x.notification_ele[1]).localname)
        open("/tmp/notif-%d.xml" % len(names), "w").write(x.notification_xml)
    check("notifications arrived", lambda: {"netconf-config-change", "netconf-confirmed-commit", "netconf-session-start", "netconf-session-end"} <= set(names)
          or (_ for _ in ()).throw(AssertionError(names)))
    m.close_session()
    n.close_session()


def cutoff():
    m = connect()
    m.edit_config(target="candidate", config=host("nc-cutoff"))
    m.commit(confirmed=True, timeout="600")
    time.sleep(6)
    os._exit(0)  # no close-session, as when the client dies


def hold():
    m = connect(port=2830)
    m.lock("running")
    while m.connected:
        time.sleep(0.2)
    print("ended", flush=True)


{"running": running, "candidate": candidate, "cutoff": cutoff, "hold": hold}[sys.argv[1]]()
print("done")

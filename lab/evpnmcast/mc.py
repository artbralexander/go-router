#!/usr/bin/env python3
"""Multicast hosts and counters for the selective multicast lab.

  mc.py recv IFACE GROUP[,SOURCE] PORT   joins, counts numbered packets
  mc.py hear IFACE GROUP PORT            counts them on the wire, without joining
  mc.py send IFACE GROUP PORT PPS SECONDS
  mc.py wire IFACE                       VXLAN frames that leave through IFACE: per inner
                                         group, and how many IGMP and MLD messages

recv, hear and wire print "ready", and on SIGTERM what they counted:
  recv, hear: got=N dup=N lost=N gap=MS (the longest time without a packet) first=MS (from
  the start to the first one) at=TIME (when the longest gap began)
"""
import collections, select, signal, socket, struct, sys, time

stop = False


def stopped(*_):
    global stop
    stop = True


signal.signal(signal.SIGTERM, stopped)
MAGIC = b"MCLB"


class Count:
    def __init__(self):
        self.seen, self.last, self.gap, self.at = collections.Counter(), None, 0, 0
        self.t0, self.first = time.monotonic(), None

    def add(self, b):
        if b[:4] != MAGIC:
            return
        now = time.monotonic()
        if self.last is None:
            self.first = now - self.t0
        else:
            if now - self.last > self.gap:
                self.gap, self.at = now - self.last, time.time() - (now - self.last)
        self.last = now
        self.seen[struct.unpack("!I", b[4:8])[0]] += 1

    def show(self):
        s = self.seen
        lost = max(s) - min(s) + 1 - len(s) if s else 0
        first = -1 if self.first is None else int(self.first * 1000)
        print(f"got={len(s)} dup={sum(s.values()) - len(s)} lost={lost} gap={int(self.gap * 1000)} first={first} at={time.strftime('%H:%M:%S', time.gmtime(self.at))}.{int(self.at * 1000 % 1000):03d}", flush=True)


def recv(iface, group, port):
    group, _, src = group.partition(",")
    idx, v6 = socket.if_nametoindex(iface), ":" in group
    fam = socket.AF_INET6 if v6 else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind((group, port))
    g = socket.inet_pton(fam, group)
    if v6 and src:  # MCAST_JOIN_SOURCE_GROUP
        ss = lambda a: struct.pack("=HHI16sI100x", socket.AF_INET6, 0, 0, socket.inet_pton(fam, a), 0)
        s.setsockopt(41, 46, struct.pack("=I4x", idx) + ss(group) + ss(src))
    elif v6:
        s.setsockopt(41, socket.IPV6_JOIN_GROUP, g + struct.pack("=I", idx))
    elif src:
        a = [x for x in local4(iface)][0]
        s.setsockopt(0, 39, g + socket.inet_aton(a) + socket.inet_aton(src))  # IP_ADD_SOURCE_MEMBERSHIP
    else:
        s.setsockopt(0, socket.IP_ADD_MEMBERSHIP, g + struct.pack("=4sI", b"\0" * 4, idx))
    s.settimeout(0.1)
    c = Count()
    print("ready", flush=True)
    while not stop:
        try:
            c.add(s.recv(2048))
        except socket.timeout:
            pass
    c.show()


def local4(iface):
    import subprocess
    for w in subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", iface], capture_output=True, text=True).stdout.split():
        if w.count(".") == 3 and "/" in w:
            yield w.split("/")[0]


def raw(iface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    s.bind((iface, 0))
    s.setsockopt(263, 1, struct.pack("IHH8s", socket.if_nametoindex(iface), 1, 0, b""))  # promiscuous
    return s


def inner(b):
    """The group, the protocol and the payload of an Ethernet frame with IP multicast."""
    if b[12:14] == b"\x08\x00":
        p = b[14:]
        return socket.inet_ntop(socket.AF_INET, p[16:20]), p[9], p[(p[0] & 15) * 4:]
    if b[12:14] == b"\x86\xdd":
        p = b[14:]
        n, q = p[6], p[40:]
        if n == 0:
            n, q = q[0], q[8:]
        return socket.inet_ntop(socket.AF_INET6, p[24:40]), n, q
    return "", 0, b""


def hear(iface, group, port):
    s, c = raw(iface), Count()
    print("ready", flush=True)
    while not stop:
        if select.select([s], [], [], 0.1)[0]:
            b, addr = s.recvfrom(4096)
            g, proto, p = inner(b)
            if addr[2] != socket.PACKET_OUTGOING and g == group and proto == 17 and struct.unpack("!H", p[2:4])[0] == port:
                c.add(p[8:])
    c.show()


def wire(iface):
    s, c, m = raw(iface), collections.Counter(), collections.Counter()
    print("ready", flush=True)
    while not stop:
        if not select.select([s], [], [], 0.1)[0]:
            continue
        b, addr = s.recvfrom(4096)
        # one VTEP is behind the interface: what goes out is for it
        if addr[2] != socket.PACKET_OUTGOING or b[12:14] != b"\x08\x00" or b[23] != 17 or b[36:38] != b"\x12\xb5":
            continue
        g, proto, p = inner(b[50:])
        if proto == 17 and p[8:12] == MAGIC:
            c[g] += 1
        elif proto == 2:
            m["igmp"] += 1
        elif proto == 58 and p[:1] and p[0] in (130, 131, 132, 143):
            m["mld"] += 1
    for k in sorted(c):
        print(f"{k}={c[k]}", flush=True)
    print(f"igmp={m['igmp']} mld={m['mld']}", flush=True)


def send(iface, group, port, pps, seconds):
    v6 = ":" in group
    s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)
    idx = socket.if_nametoindex(iface)
    if v6:
        s.setsockopt(41, socket.IPV6_MULTICAST_IF, struct.pack("=I", idx))
        s.setsockopt(41, socket.IPV6_MULTICAST_HOPS, 8)
        to = (group, port, 0, idx)
    else:
        s.setsockopt(0, socket.IP_MULTICAST_IF, struct.pack("=4s4sI", b"\0" * 4, b"\0" * 4, idx))
        s.setsockopt(0, socket.IP_MULTICAST_TTL, 8)
        to = (group, port)
    t0 = time.monotonic()
    for i in range(pps * seconds):
        d = t0 + i / pps - time.monotonic()
        if d > 0:
            time.sleep(d)
        try:
            s.sendto(MAGIC + struct.pack("!I", i) + bytes(60), to)
        except OSError:
            pass


a = sys.argv
if a[1] == "send":
    send(a[2], a[3], int(a[4]), int(a[5]), int(a[6]))
elif a[1] == "wire":
    wire(a[2])
else:
    {"recv": recv, "hear": hear}[a[1]](a[2], a[3], int(a[4]))

#!/usr/bin/env python3
"""Frames and flows for the EVPN multihoming lab, counted one by one.

  probe.py send IFACE DSTMAC TAG COUNT PPS
      COUNT Ethernet frames (IPv4/UDP inside, a new source port each, so that a bond
      and VXLAN spread them) with a tag and a number
  probe.py count IFACE[,IFACE...] SECONDS TAG...
      what arrives on the wire of the interfaces: per tag "TAG got=N dup=N"
  probe.py flows DSTIP PORT FLOWS PPS SECONDS
      UDP flows at PPS packets a second each, numbered
  probe.py sink PORT SECONDS
      per flow and in total: received, lost, duplicated, reordered, longest gap
"""
import collections, fcntl, os, select, signal, socket, struct, sys, time

MAGIC = b"EVMH"


def mac(s):
    return bytes(int(x, 16) for x in s.split(":"))


def pace(n, pps, step):
    t0 = time.monotonic()
    for i in range(n):
        d = t0 + i / pps - time.monotonic()
        if d > 0:
            time.sleep(d)
        step(i)


def send(iface, dst, tag, count, pps):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    src = s.getsockname()[4]

    def one(i):
        pay = MAGIC + tag.encode().ljust(8) + struct.pack("!I", i) + bytes(40)
        udp = struct.pack("!HHHH", 20000 + i % 20000, 9999, 8 + len(pay), 0) + pay
        ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                         socket.inet_aton("192.0.2.1"), socket.inet_aton("192.0.2.255"))
        c = sum(struct.unpack("!10H", ip))
        c = (c & 0xFFFF) + (c >> 16)
        ip = ip[:10] + struct.pack("!H", ~(c + (c >> 16)) & 0xFFFF) + ip[12:]
        s.send(mac(dst) + src + b"\x08\x00" + ip + udp)

    pace(count, pps, one)


def count(ifaces, seconds, tags):
    socks = []
    for i in ifaces.split(","):
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
        s.bind((i, 0))
        # promiscuous: unknown unicast is for another address
        s.setsockopt(263, 1, struct.pack("IHH8s", socket.if_nametoindex(i), 1, 0, b""))
        socks.append(s)
    print("ready", flush=True)
    seen = {t: collections.Counter() for t in tags}
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        for s in select.select(socks, [], [], 0.2)[0]:
            b, addr = s.recvfrom(2048)
            if addr[2] == socket.PACKET_OUTGOING or b[42:46] != MAGIC:
                continue
            t = b[46:54].decode().strip()
            if t in seen:
                seen[t][struct.unpack("!I", b[54:58])[0]] += 1
    for t in tags:
        c = seen[t]
        print(f"{t} got={len(c)} dup={sum(c.values()) - len(c)}", flush=True)


def flows(dst, port, n, pps, seconds):
    ss = []
    for i in range(n):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(("", 30000 + i))
        ss.append(s)

    def one(k):
        i = k % n
        try:
            ss[i].sendto(struct.pack("!III", i, k // n, pps) + bytes(100), (dst, port))
        except OSError:
            pass

    pace(n * pps * seconds, n * pps, one)


def sink(port, seconds):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind(("", port))
    s.settimeout(0.2)
    print("ready", flush=True)
    got, last, order, pps = collections.defaultdict(collections.Counter), {}, 0, 1
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            b = s.recv(2048)
        except socket.timeout:
            continue
        f, q, pps = struct.unpack("!III", b[:12])
        got[f][q] += 1
        order += q < last.get(f, 0)
        last[f] = max(q, last.get(f, 0))
    total = lost = dup = hit = 0
    worst = 0
    top = max(last.values(), default=0)
    for f, c in got.items():
        total += len(c)
        dup += sum(c.values()) - len(c)
        prev, miss = -1, 0
        for q in sorted(c) + [top + 1]:
            miss += q - prev - 1
            worst = max(worst, q - prev - 1)
            prev = q
        lost += miss
        hit += miss > 0
    print(f"flows={len(got)} received={total} lost={lost} dup={dup} reordered={order} flows_hit={hit} "
          f"longest_gap_ms={round(worst * 1000 / pps)}", flush=True)


a = sys.argv[1:]
if a[0] == "send":
    send(a[1], a[2], a[3], int(a[4]), float(a[5]))
elif a[0] == "count":
    count(a[1], float(a[2]), a[3:])
elif a[0] == "flows":
    flows(a[1], int(a[2]), int(a[3]), int(a[4]), int(a[5]))
elif a[0] == "sink":
    sink(int(a[1]), float(a[2]))
else:
    sys.exit(__doc__)

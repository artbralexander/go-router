#!/usr/bin/env python3
"""Multicast sender, receiver and wire counter of lab/multicast.

  mc.py send GROUP IFNAME LABEL [RATE [SOURCE]]   numbered packets until killed
  mc.py recv FILE GROUP IFNAME [SOURCE]    joins, and appends "SOURCE LABEL SEQ" per packet
  mc.py wire IFNAME GROUP SECONDS          what the link carries: every packet and its copies
  mc.py asserts IFNAME SECONDS             the PIM Asserts on a link
  mc.py report FILE [SKIP]                 packets, lost, dup and labels of a receiver's file
"""
import collections, glob, ipaddress, os, socket, struct, sys, time

PORT = 5000
SENT = "/tmp/mc-sent-%s-"  # each sender's log, "TIME LABEL SEQ": wire compares the link with it


def sock(group):
    v6 = ":" in group
    return v6, socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_DGRAM)


def send(group, ifn, label, rate="20", source=None):
    v6, s = sock(group)
    if source:
        s.bind((source, 0))
    idx = socket.if_nametoindex(ifn)
    if v6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, idx)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 16)
    else:
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, struct.pack("4s4si", b"\0" * 4, b"\0" * 4, idx))
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 16)
    n, start = 0, time.monotonic()
    with open(SENT % group + str(os.getpid()), "w", buffering=1) as log:
        while True:
            now = time.monotonic()
            try:
                s.sendto(b"%s %d" % (label.encode(), n), (group, PORT))
                log.write("%.6f %s %d\n" % (now, label, n))
            except OSError:
                pass
            n += 1
            # by the clock, so that a loaded machine does not lower the rate
            time.sleep(max(0, start + n / float(rate) - time.monotonic()))


def sent(group, start, end):
    """What the senders of this machine sent to a group in that time: {(label, seq): time}."""
    out = {}
    for path in glob.glob(SENT % group + "*"):
        with open(path) as f:
            for line in f:
                t, row = line.rstrip("\n").split(" ", 1)
                if line.endswith("\n") and start <= float(t) <= end:
                    label, n = row.rsplit(" ", 1)
                    out[label, int(n)] = float(t)
    return out


def recv(path, group, ifn, source=None):
    v6, s = sock(group)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((group, PORT))
    idx = socket.if_nametoindex(ifn)

    def ss(a):  # struct sockaddr_storage
        if v6:
            b = struct.pack("=HHI16sI", socket.AF_INET6, 0, 0, socket.inet_pton(socket.AF_INET6, a), 0)
        else:
            b = struct.pack("=HH4s", socket.AF_INET, 0, socket.inet_aton(a))
        return b.ljust(128, b"\0")

    level = socket.IPPROTO_IPV6 if v6 else socket.IPPROTO_IP
    if source:  # MCAST_JOIN_SOURCE_GROUP
        s.setsockopt(level, 46, struct.pack("=I4x", idx) + ss(group) + ss(source))
    else:  # MCAST_JOIN_GROUP
        s.setsockopt(level, 42, struct.pack("=I4x", idx) + ss(group))
    with open(path, "a", buffering=1) as f:
        while True:
            data, src = s.recvfrom(2048)
            f.write("%s %s\n" % (src[0], data.decode()))


def wire(ifn, group, seconds):
    g = ipaddress.ip_address(group).packed
    proto = 0x86DD if len(g) == 16 else 0x0800
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(proto))
    s.bind((ifn, proto))
    s.settimeout(0.2)
    log = []
    start = time.monotonic()
    end = start + float(seconds)
    while time.monotonic() < end + 0.5:  # what was sent at the very end may still be under way
        try:
            p, a = s.recvfrom(4096)
        except socket.timeout:
            continue
        if a[2] == socket.PACKET_OUTGOING:
            continue
        if proto == 0x0800:
            if p[16:20] != g or p[9] != 17:
                continue
            k = p[(p[0] & 15) * 4 + 8:]
        else:
            if p[24:40] != g or p[6] != 17:
                continue
            k = p[48:]
        log.append((time.monotonic() - start, k.decode(errors="replace"), a[4].hex(":")))
    # Leave out what was sent after the end. The last packet may be here before its line is in
    # the sender's log (or has no log at all): then its arrival counts.
    known = sent(group, 0, float("inf"))
    rows = []
    for t, row, _ in log:
        label, n = row.rsplit(" ", 1)
        if known.get((label, int(n)), start + t) <= end:
            rows.append(row)
    show(rows, {k: t for k, t in known.items() if start <= t <= end})
    oddities(log)


def oddities(log):
    """Tells on stderr when packets are missing, repeated or late, and who sent them."""
    last, first = {}, {}
    for t, row, mac in log:
        label, n = row.rsplit(" ", 1)
        n = int(n)
        if label in last and n != last[label] + 1:
            print("        %.2fs %s: %d after %d, from %s%s" % (t, label, n, last[label], mac,
                  " (first seen from %s)" % first[row] if row in first else ""), file=sys.stderr)
        last[label] = max(n, last.get(label, n))
        first.setdefault(row, mac)


def asserts(ifn, seconds):
    """Every PIM Assert on the link: sender, tree, preference/metric, and time."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
    s.bind((ifn, 0x0800))
    s.settimeout(0.2)
    start = time.time()
    while time.time() < start + float(seconds):
        try:
            p = s.recv(4096)
        except socket.timeout:
            continue
        b = p[(p[0] & 15) * 4:]
        if p[9] != 103 or b[0] & 15 != 5 or len(b) < 26:
            continue
        pref, metric = struct.unpack("!II", b[18:26])
        print("%.1fs assert from %s (%s, %s) %s %d/%d" % (time.time() - start, socket.inet_ntoa(p[12:16]), socket.inet_ntoa(b[14:18]),
              socket.inet_ntoa(b[8:12]), "rpt" if pref >> 31 else "spt", pref & 0x7FFFFFFF, metric), flush=True)


def show(rows, sent=None):
    """The counts. With the senders' log, a packet that was sent and is not in rows is lost
    also before the first and after the last one seen, and "sent" and "pause" (the longest
    time between two packets of a sender) tell a slow sender from a stream that paused."""
    by = collections.defaultdict(list)
    for r in rows:
        label, n = r.rsplit(" ", 1)
        by[label].append(int(n))
    total = lost = dup = 0
    missing = []
    for label, v in by.items():
        total += len(v)
        dup += len(v) - len(set(v))
        want = {n for l, n in sent or {} if l == label}
        gone = sorted((set(range(min(v), max(v) + 1)) | want) - set(v))
        lost += len(gone)
        missing += ["%s-%d/%d" % (label, n, max(v)) for n in gone[:5]]
    source = ""
    if sent:
        pause = 0
        for label in by:
            t = sorted(t for (l, _), t in sent.items() if l == label)
            pause = max([pause] + [b - a for a, b in zip(t, t[1:])])
        source = " sent=%d pause=%.2fs" % (sum(l in by for l, _ in sent), pause)
    print("packets=%d lost=%d dup=%d from=%s%s%s" % (total, lost, dup, ",".join(sorted(k.replace(" ", ":") for k in by)), source,
          " missing=" + ",".join(missing) if missing else ""))


def report(path, skip="0"):
    try:
        with open(path) as f:
            show([r.strip() for r in f][int(skip):])
    except FileNotFoundError:
        show([])


if __name__ == "__main__":
    globals()[sys.argv[1]](*sys.argv[2:])

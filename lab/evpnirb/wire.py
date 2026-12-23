#!/usr/bin/env python3
"""ARP, neighbor discovery and router advertisements on a host's wire.

  wire.py gw IFACE SRCIP GWIP      ask for the gateway once: "replies=N macs=..."
  wire.py gw6 IFACE SRCIP GWIP     the same with a neighbor solicitation
  wire.py watch IFACE SECONDS IP   what arrives about an address: "asked=N answered=N ra=N
                                   askers=MAC,..." (ra: router advertisements, whatever
                                   the address)
"""
import socket, struct, sys, time


def sock(iface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind((iface, 0))
    s.settimeout(0.1)
    return s


def frames(s, seconds):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            b, a = s.recvfrom(2048)
        except socket.timeout:
            continue
        if a[2] != socket.PACKET_OUTGOING:
            yield b


def mac(b):
    return ":".join("%02x" % x for x in b)


def csum(b):
    t = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while t >> 16:
        t = (t & 0xFFFF) + (t >> 16)
    return ~t & 0xFFFF


def about(b, ip):
    """'ask', 'answer' or None"""
    if b[12:14] == b"\x08\x06" and len(ip) == 4:
        if b[21] == 1 and b[38:42] == ip:
            return "ask"
        if b[28:32] == ip:
            return "answer"
    if b[12:14] == b"\x86\xdd" and b[20] == 58 and len(ip) == 16 and b[62:78] == ip:
        return {135: "ask", 136: "answer"}.get(b[54])


a = sys.argv[1:]
s = sock(a[1])
me = s.getsockname()[4]
if a[0] == "watch":
    ip = socket.inet_pton(socket.AF_INET6 if ":" in a[3] else socket.AF_INET, a[3])
    print("ready", flush=True)
    n = {"ask": 0, "answer": 0}
    ra = 0
    askers = set()
    for b in frames(s, float(a[2])):
        k = about(b, ip)
        if k:
            n[k] += 1
            if k == "ask":
                askers.add(mac(b[6:12]))
        ra += b[12:14] == b"\x86\xdd" and b[20] == 58 and b[54] == 134
    print(f"asked={n['ask']} answered={n['answer']} ra={ra} askers={','.join(sorted(askers))}")
    sys.exit()
if a[0] == "gw":
    src, gw = socket.inet_aton(a[2]), socket.inet_aton(a[3])
    s.send(b"\xff" * 6 + me + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x800, 6, 4, 1) + me + src + bytes(6) + gw)
else:
    src, gw = (socket.inet_pton(socket.AF_INET6, x) for x in a[2:4])
    grp = bytes.fromhex("ff0200000000000000000001ff") + gw[13:]
    icmp = struct.pack("!BBHI", 135, 0, 0, 0) + gw + b"\x01\x01" + me
    c = csum(src + grp + struct.pack("!II", len(icmp), 58) + icmp)
    icmp = icmp[:2] + struct.pack("!H", c) + icmp[4:]
    s.send(b"\x33\x33" + grp[12:] + me + b"\x86\xdd" + struct.pack("!IHBB", 6 << 28, len(icmp), 58, 255) + src + grp + icmp)
got = [mac(b[6:12]) for b in frames(s, 1.5) if about(b, gw) == "answer"]
print(f"replies={len(got)} macs={','.join(sorted(set(got)))}")

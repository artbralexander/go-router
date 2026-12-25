#!/usr/bin/env python3
"""Many hosts on one link.

hosts.py flood IF SECONDS PER_SECOND        packets of invented hosts, each a new MAC address
hosts.py many IF COUNT SECONDS              COUNT hosts that ask for the gateway once a second
                                            until they get in; prints who was answered when
hosts.py talk IF COUNT SECONDS SIZE         the same hosts send UDP as fast as they can
Host n has the MAC address 02:10:00:00:hh:ll and the address 10.64.0.0/16 + 256 + n.
"""
import os, select, socket, struct, sys, time

mode, dev = sys.argv[1], sys.argv[2]
a = [int(x) for x in sys.argv[3:]]
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
s.bind((dev, 0))
GW = bytes([10, 64, 0, 1])


def csum(b):
    n = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    n = (n >> 16) + (n & 0xFFFF)
    return ~(n + (n >> 16)) & 0xFFFF


def arp(mac, ip, gw):
    return b"\xff" * 6 + mac + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x800, 6, 4, 1) + mac + ip + b"\0" * 6 + gw


def udp(to, mac, ip, dst, size):
    h = struct.pack("!BBHHHBBH", 0x45, 0, 28 + size, 0, 0, 64, 17, 0) + ip + dst
    h = h[:10] + struct.pack("!H", csum(h)) + h[12:]
    return to + mac + b"\x08\x00" + h + struct.pack("!HHHH", 7, 9, 8 + size, 0) + b"x" * size


def host(n):
    return b"\x02\x10\0\0" + struct.pack("!H", n), struct.pack("!I", 0x0A400100 + n)


if mode == "flood":
    end, per = time.time() + a[0], a[1]
    n = 0
    t0 = time.time()
    while time.time() < end:
        while n < (time.time() - t0) * per:
            mac = b"\x06" + os.urandom(5)
            # not the gateway's: its neighbors on the switch would believe an ARP request
            # from it, and what they send then never comes to the router
            ip = bytes([10, 20, 0, 2 + os.urandom(1)[0] % 253])
            s.send(arp(mac, ip, bytes([10, 20, 0, 1])) if n % 2 else udp(b"\xff" * 6, mac, ip, bytes([10, 9, 0, 2]), 18))
            n += 1
        time.sleep(0.002)
    print("sent", n)
elif mode == "many":
    count, secs = a
    # drop what is not ARP in the kernel: ethertype 0x0806
    f = struct.pack("HBBIHBBIHBBIHBBI", 0x28, 0, 0, 12, 0x15, 0, 1, 0x806, 6, 0, 0, 128, 6, 0, 0, 0)
    import ctypes
    buf = ctypes.create_string_buffer(f)
    s.setsockopt(socket.SOL_SOCKET, 26, struct.pack("HL", 4, ctypes.addressof(buf)))
    s.setsockopt(socket.SOL_SOCKET, 33, 16 << 20)  # SO_RCVBUFFORCE
    s.setblocking(False)
    waiting = set(range(count))
    t0 = time.time()
    marks = {count // 4, count // 2, count * 3 // 4, count * 95 // 100, count}
    nxt = t0
    todo = []
    while waiting and time.time() - t0 < secs:
        if not todo and time.time() >= nxt:
            nxt = time.time() + 1
            todo = sorted(waiting)
        for n in todo[:50]:
            mac, ip = host(n)
            s.send(arp(mac, ip, GW))
        todo = todo[50:]
        select.select([s], [], [], 0 if todo else 0.02)
        while True:
            try:
                b = s.recv(128)
            except BlockingIOError:
                break
            if b[:4] == b"\x02\x10\0\0" and b[12:14] == b"\x08\x06":  # to one of us, from the router
                n = struct.unpack("!H", b[4:6])[0]
                if n in waiting:
                    waiting.discard(n)
                    if count - len(waiting) in marks:
                        print("%d hosts are in after %.1f s" % (count - len(waiting), time.time() - t0), flush=True)
    print("missing", len(waiting))
elif mode == "talk":
    count, secs, size = a
    gwmac = bytes.fromhex(open("/tmp/gwmac").read().strip().replace(":", ""))
    p = [udp(gwmac, *host(n), bytes([10, 9, 0, 2]), size) for n in range(count)]
    end, n = time.time() + secs, 0
    t0 = time.time()
    while time.time() < end:
        for b in p[n % count : n % count + 64]:
            s.send(b)
            n += 1
    print("sent %d packets, %.0f per second" % (n, n / (time.time() - t0)))

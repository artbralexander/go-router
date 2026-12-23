#!/usr/bin/env python3
"""Frames of the switching lab.

send IF DST MARKER [COUNT] [VLAN] [PER_SECOND]   test frames (EtherType 88b5)
listen IF FILE                                   writes "MARKER VLAN" per test frame that arrives
phone IF                                         asks for the voice VLAN over CDP, prints it
"""
import socket, struct, sys, time

ETH_P_ALL = 3
SOL_PACKET, PACKET_AUXDATA, PACKET_OUTGOING = 263, 8, 4


def open_if(name):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.setsockopt(SOL_PACKET, PACKET_AUXDATA, 1)
    s.bind((name, ETH_P_ALL))
    return s, s.getsockname()[4]


def mac(t):
    return bytes.fromhex(t.replace(":", ""))


def send(ifname, dst, marker, count="1", vlan="0", rate="0"):
    s, src = open_if(ifname)
    tag = struct.pack("!HH", 0x8100, int(vlan)) if int(vlan) else b""
    f = mac(dst) + src + tag + b"\x88\xb5" + marker.encode() + b"\0" + bytes(60)
    start = time.time()
    for i in range(int(count)):
        s.send(f)
        if float(rate):
            time.sleep(max(0, start + (i + 1) / float(rate) - time.time()))


def listen(ifname, path):
    s, _ = open_if(ifname)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    # promiscuous: struct packet_mreq
    s.setsockopt(SOL_PACKET, 1, struct.pack("iHH8s", socket.if_nametoindex(ifname), 1, 0, b""))
    with open(path, "w", buffering=1) as out:
        out.write("ready\n")
        while True:
            f, aux, _, addr = s.recvmsg(2048, 128)
            if addr[2] == PACKET_OUTGOING:
                continue
            vlan = 0
            for level, typ, d in aux:
                if level == SOL_PACKET and typ == PACKET_AUXDATA:
                    st, _, _, _, _, tci, _ = struct.unpack("IIIHHHH", d[:20])
                    if st & 0x10:
                        vlan = tci & 0xFFF
            p = f[12:]
            if p[:2] == b"\x81\x00":
                vlan, p = struct.unpack("!H", p[2:4])[0] & 0xFFF, p[4:]
            if p[:2] == b"\x88\xb5":
                out.write("%s %d\n" % (p[2:].split(b"\0")[0].decode(), vlan))


def checksum(b):
    if len(b) % 2:  # what Cisco does with the last octet
        v = b[-1]
        b = b[:-1] + (bytes([0, v]) if v < 0x80 else bytes([0xFF, v - 1]))
    n = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while n > 0xFFFF:
        n = (n & 0xFFFF) + (n >> 16)
    return ~n & 0xFFFF


def phone(ifname):
    s, src = open_if(ifname)
    s.settimeout(1.5)
    tlv = lambda t, v: struct.pack("!HH", t, 4 + len(v)) + v
    body = tlv(1, b"SEP020000000099") + tlv(3, b"Port 1") + tlv(4, struct.pack("!I", 0x90)) + tlv(5, b"SIP test phone") + tlv(6, b"Test IP Phone") + tlv(0xF, b"\x20\x02\x00")
    m = b"\x02\xb4\0\0" + body
    m = m[:2] + struct.pack("!H", checksum(m)) + m[4:]
    llc = b"\xaa\xaa\x03\x00\x00\x0c\x20\x00" + m
    s.send(mac("01000ccccccc") + src + struct.pack("!H", len(llc)) + llc)
    end = time.time() + 1.5
    while time.time() < end:
        try:
            f, addr = s.recvfrom(2048)
        except socket.timeout:
            break
        if addr[2] == PACKET_OUTGOING or f[14:22] != b"\xaa\xaa\x03\x00\x00\x0c\x20\x00":
            continue
        p = f[22 : 14 + struct.unpack("!H", f[12:14])[0]]
        assert checksum(p[:2] + b"\0\0" + p[4:]) == struct.unpack("!H", p[2:4])[0], "checksum"
        p = p[4:]
        while p:
            t, n = struct.unpack("!HH", p[:4])
            if t == 0xE:
                print("voice", struct.unpack("!H", p[5:7])[0])
                return
            p = p[n:]
        print("voice none")
        return
    print("no answer")


globals()[sys.argv[1]](*sys.argv[2:])

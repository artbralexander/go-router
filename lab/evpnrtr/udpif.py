#!/usr/bin/env python3
"""udpif.py IFACE PORT PEER ...: the interfaces of freeRtr, which reads and writes frames as
UDP datagrams: what arrives on IFACE goes from PORT to PEER on 127.0.0.1, and back."""
import select, socket, struct, sys

pairs, args = {}, sys.argv[1:]
while args:
    iface, port, peer, args = args[0], int(args[1]), int(args[2]), args[3:]
    p = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    p.bind((iface, 0))
    p.setsockopt(263, 1, struct.pack("IHH8s", socket.if_nametoindex(iface), 1, 0, b""))  # promiscuous
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.bind(("127.0.0.1", port))
    pairs[p] = lambda b, a, u=u, peer=peer: a[2] != socket.PACKET_OUTGOING and u.sendto(b, ("127.0.0.1", peer))
    pairs[u] = lambda b, a, p=p: p.send(b)
while True:
    for s in select.select(list(pairs), [], [])[0]:
        try:
            pairs[s](*s.recvfrom(9000))
        except OSError as e:
            print(e, flush=True)

#!/usr/bin/env python3
"""ntpq.py ADDRESS: one SNTP request; prints the stratum when the reply comes from
the address asked (a connected socket takes no other)."""
import socket, sys
a = sys.argv[1]
s = socket.socket(socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2)
s.connect((a, 123))
s.send(b"\x23" + b"\0" * 39 + b"bgproute")
r = s.recv(512)
if len(r) < 48 or r[24:32] != b"bgproute":
    sys.exit("bad reply")
print("stratum", r[1])

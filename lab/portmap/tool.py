#!/usr/bin/env python3
"""Small clients and servers for lab/portmap/inside.sh.

  serve ADDR PORT NAME       answer TCP and UDP on ADDR:PORT with NAME and the peer
  ask tcp|udp ADDR PORT      print what the server answers; fails when nothing comes
  pcp SERVER OP [k=v...]     one PCP request (RFC 6887): prints "code N port P life L epoch E"
  pmp SERVER HEX             one NAT-PMP request in hex: prints the answer in hex
  ssdp [SOURCE]              one search: prints the answers
  listen SECONDS             print what arrives on 224.0.0.1:5350
  events ADDR PORT SECONDS   an HTTP server that prints the NOTIFY requests it gets
"""
import socket, struct, sys, threading, time, os

def fam(a): return socket.AF_INET6 if ':' in a else socket.AF_INET

def serve(addr, port, name):
    port = int(port)
    u = socket.socket(fam(addr), socket.SOCK_DGRAM); u.bind((addr, port))
    t = socket.socket(fam(addr), socket.SOCK_STREAM); t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    t.bind((addr, port)); t.listen(16)
    def udp():
        while True:
            b, a = u.recvfrom(2000); u.sendto(f"{name} {a[0]} {a[1]}\n".encode(), a)
    threading.Thread(target=udp, daemon=True).start()
    while True:
        c, a = t.accept(); c.sendall(f"{name} {a[0]} {a[1]}\n".encode()); c.close()

def request(s, m, wait):
    """Send m and again while nothing comes, as clients do (RFC 6886 3.1, RFC 6887 8.1.1).
    A slow answer is told: the router should not need that on an idle machine."""
    t0 = time.time()
    for w in wait:
        s.settimeout(w); s.send(m)
        try: b = s.recv(1500)
        except socket.timeout: continue
        if time.time() - t0 > 2: print(f"answer after {time.time() - t0:.1f} s", file=sys.stderr)
        return b
    sys.exit("no answer")

def ask(proto, addr, port):
    s = socket.socket(fam(addr), socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM)
    s.settimeout(4); s.connect((addr, int(port)))
    if proto == 'udp': s.send(b'x')
    b = s.recv(200)
    if not b: sys.exit(1)
    print(b.decode().strip())

def pcp(server, op, *kv):
    k = dict(x.split('=', 1) for x in kv)
    s = socket.socket(fam(server), socket.SOCK_DGRAM)
    if 'source' in k: s.bind((k['source'], 0))
    s.connect((server, 5351))
    v16 = lambda a: socket.inet_pton(socket.AF_INET6, a if ':' in a else '::ffff:' + a)
    client = v16(k.get('client', s.getsockname()[0]))
    m = struct.pack('!BBHI', 2, {'announce': 0, 'map': 1, 'peer': 2}[op], 0, int(k.get('life', 600))) + client
    if op != 'announce':
        m += k.get('nonce', 'lab-nonce-01').encode()[:12].ljust(12, b'0')
        m += struct.pack('!B3xHH', int(k.get('proto', 6)), int(k.get('port', 0)), int(k.get('outside', 0))) + v16('0.0.0.0')
    if 'third' in k: m += struct.pack('!BxH', 1, 16) + v16(k['third'])
    if 'prefer' in k: m += struct.pack('!BxH', 2, 0)
    b = request(s, m, (2, 4))
    code, life, epoch = b[3], *struct.unpack('!II', b[4:12])
    out = struct.unpack('!H', b[42:44])[0] if len(b) >= 60 else 0
    print(f"code {code} port {out} life {life} epoch {epoch}")

def pmp(server, hexes):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((server, 5351)); print(request(s, bytes.fromhex(hexes), (0.5, 1, 2, 4)).hex())

def libnatpmp(server, op, proto='tcp', private=0, public=0, life=0):
    """NAT-PMP through libnatpmp: "address", or "map PROTO PRIVATE PUBLIC LIFETIME". Its
    command natpmpc stops at an outside address of a documentation range."""
    import ctypes as c
    class Resp(c.Structure):
        _fields_ = [('type', c.c_uint16), ('code', c.c_uint16), ('epoch', c.c_uint32), ('u', c.c_ubyte * 8)]
    lib = c.CDLL('libnatpmp.so.1'); p = c.create_string_buffer(1024); r = Resp()
    gw = struct.unpack('=I', socket.inet_aton(server))[0]
    if (e := lib.initnatpmp(p, 1, c.c_uint32(gw))) != 0: sys.exit('initnatpmp %d' % e)
    if op == 'address': n = lib.sendpublicaddressrequest(p)
    else: n = lib.sendnewportmappingrequest(p, {'udp': 1, 'tcp': 2}[proto], c.c_uint16(int(private)), c.c_uint16(int(public)), c.c_uint32(int(life)))
    if n < 0: sys.exit('send %d' % n)
    end = time.time() + 8
    while (e := lib.readnatpmpresponseorretry(p, c.byref(r))) == -100 and time.time() < end: time.sleep(0.02)
    if e != 0: sys.exit('answer %d' % e)
    if op == 'address': print('address', socket.inet_ntoa(bytes(r.u[:4])))
    else: print('%s private %d public %d life %d' % ((proto,) + struct.unpack('=HHI', bytes(r.u))))

def ssdp(source=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(2.5)
    if source: s.bind((source, 0))
    s.sendto(b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 1\r\nST: upnp:rootdevice\r\n\r\n', ('239.255.255.250', 1900))
    n = 0
    try:
        while True: print(s.recv(2000).decode()); n += 1
    except socket.timeout: sys.exit(0 if n else 1)

def listen(seconds):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('', 5350)); s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack('4sl', socket.inet_aton('224.0.0.1'), 0))
    end = time.time() + float(seconds)
    while time.time() < end:
        s.settimeout(max(0.1, end - time.time()))
        try: print(s.recv(1500).hex(), flush=True)
        except socket.timeout: pass

def events(addr, port, seconds):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((addr, int(port))); s.listen(8)
    end = time.time() + float(seconds)
    while time.time() < end:
        s.settimeout(max(0.1, end - time.time()))
        try: c, _ = s.accept()
        except socket.timeout: break
        c.settimeout(2); b = b''
        try:
            while b'</e:propertyset>' not in b:
                x = c.recv(4096)
                if not x: break
                b += x
            c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n')
        except OSError: pass
        c.close(); print(b.decode(), flush=True)

globals()[sys.argv[1]](*sys.argv[2:])

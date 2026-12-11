#!/usr/bin/env python3
r"""Generates the multi-router "real network" lab: docker-compose.yml and one config per node.

    python labnet/gen.py [PREFIXES_PER_ISP]

Topology (AS 65000 core; Go routers marked G, FRR marked F):

    ISP1(F, AS65100)          ISP2(F, AS65200)
        |                         |
       E1(G) --- CUST(G) --- E2(F)          CUST = AS65300, dual-homed
       /  \                    /  \
     C1(G)--C2(F)            C3(G)--C4(F)   core ring C1-C2-C3-C4-C1
   (route reflectors C1,C2; everything else is a client)
"""
import json, os, sys

N = int(sys.argv[1]) if len(sys.argv) > 1 else 2000
HERE = os.path.dirname(os.path.abspath(__file__))

NODES = {  # name: (kind, asn, loopback index)
    "c1": ("go", 65000, 1), "c2": ("frr", 65000, 2), "c3": ("go", 65000, 3), "c4": ("frr", 65000, 4),
    "e1": ("go", 65000, 5), "e2": ("frr", 65000, 6),
    "isp1": ("frr", 65100, 11), "isp2": ("frr", 65200, 12), "cust": ("go", 65300, 21),
    "i1": ("go", 65400, 31), "i2": ("frr", 65400, 32), "i3": ("go", 65400, 33),   # IS-IS branch (AS 65400)
}
EXT = ("isp1", "isp2", "cust", "i1")
BRANCH = ["i1", "i2", "i3"]
CORE = ["c1", "c2", "c3", "c4", "e1", "e2"]
LINKS = [("c1", "c2"), ("c2", "c3"), ("c3", "c4"), ("c4", "c1"), ("e1", "c1"), ("e1", "c2"), ("e2", "c3"),
         ("e2", "c4"), ("e1", "isp1"), ("e2", "isp2"), ("e1", "cust"), ("e2", "cust"),
         ("e1", "i1"), ("i1", "i2"), ("i2", "i3"), ("i3", "i1")]
RRS = ["c1", "c2"]


def lo(n): return f"10.255.0.{NODES[n][2]}"
def lo6(n): return f"fd00:255::{NODES[n][2]}"


addr = {n: {} for n in NODES}      # node -> {peer: ip}
addr6 = {n: {} for n in NODES}
link_of = {}                       # (a,b) -> link number
for i, (a, b) in enumerate(LINKS, 1):
    addr[a][b], addr[b][a] = f"10.100.{i}.11", f"10.100.{i}.12"
    addr6[a][b], addr6[b][a] = f"fd00:100:{i}::11", f"fd00:100:{i}::12"
    link_of[(a, b)] = link_of[(b, a)] = i


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="") as f:
        f.write(text)


def ibgp_peers(n):
    if n in RRS:
        return [m for m in CORE if m != n]
    return RRS


# ---------------------------------------------------------------- Go routers

def go_config(n):
    kind, asn, idx = NODES[n]
    cfg = {"router_id": lo(n), "api": "127.0.0.1:8179"}
    bgp = {"asn": asn, "hold_time": 30, "graceful_restart": True, "networks": [], "neighbors": [], "redistribute": []}
    nbrs = bgp["neighbors"]
    policy = {}
    if n in CORE:
        for m in ibgp_peers(n):
            nb = {"address": lo(m), "remote_as": 65000, "local_address": lo(n), "description": m, "families": ["ipv4"]}
            if n in RRS and m != "c1" and m != "c2":
                nb["route_reflector_client"] = True
            if n in ("e1", "e2"):
                nb["next_hop_self"] = True
            nbrs.append(nb)
            nb6 = dict(nb, address=lo6(m), local_address=lo6(n), families=["ipv6"])
            nbrs.append(nb6)
        if n in RRS:
            bgp["cluster_id"] = "10.255.0.100"
        ospf = {"area": "0.0.0.0", "interfaces": [], "redistribute": []}
        for m, a in addr[n].items():
            if m in EXT:
                continue
            ospf["interfaces"].append({"address": a, "cost": 10, "bfd": True})
        ospf["interfaces"].append({"address": lo(n), "passive": True})
        cfg["ospf"] = ospf
        o6 = {"area": "0.0.0.0", "interfaces": [], "redistribute": []}
        for m, a in addr6[n].items():
            if m not in EXT:
                o6["interfaces"].append({"name": a, "network": "broadcast", "cost": 10, "bfd": True})
        o6["interfaces"].append({"name": lo6(n), "passive": True})
        cfg["ospf6"] = o6
    if n == "e1":
        nbrs.append({"address": addr["e1"]["isp1"] and addr["isp1"]["e1"], "remote_as": 65100, "description": "isp1",
                     "families": ["ipv4"], "route_map_in": "ISP1-IN"})
        nbrs.append({"address": addr["cust"]["e1"], "remote_as": 65300, "description": "cust", "families": ["ipv4"]})
        nbrs.append({"address": addr6["isp1"]["e1"], "remote_as": 65100, "description": "isp1-v6", "families": ["ipv6"], "route_map_in": "ISP1-IN"})
        nbrs.append({"address": addr6["cust"]["e1"], "remote_as": 65300, "description": "cust-v6", "families": ["ipv6"]})
        nbrs.append({"address": addr["i1"]["e1"], "remote_as": 65400, "description": "i1", "families": ["ipv4"]})
        nbrs.append({"address": addr6["i1"]["e1"], "remote_as": 65400, "description": "i1-v6", "families": ["ipv6"]})
        policy = {"route_maps": {"ISP1-IN": [{"seq": 10, "action": "permit", "set": {"local_preference": 200}}]}}
    if n == "cust":
        for e in ("e1", "e2"):
            nbrs.append({"address": addr[e]["cust"], "remote_as": 65000, "description": e, "families": ["ipv4"]})
            nbrs.append({"address": addr6[e]["cust"], "remote_as": 65000, "description": e + "-v6", "families": ["ipv6"]})
        bgp["networks"] = ["198.51.100.0/24", "2001:db8:300::/48"]
    if n in BRANCH:
        isis = {"net": f"49.0001.0000.0000.{idx:04d}.00", "hostname": n, "is_type": "level-1-2" if n == "i1" else "level-1",
                "redistribute": [], "interfaces": []}
        if n == "i1":
            isis["set_attached_bit"] = True      # L1 routers in the branch install a default route towards us
            isis["redistribute"] = []
        for m, a in addr[n].items():
            if m in BRANCH:
                isis["interfaces"].append({"address": a, "metric": 10, "network": "point-to-point", "bfd": True})
        isis["interfaces"].append({"address": lo(n), "passive": True})
        cfg["isis"] = isis
    if n == "i1":
        for m, a in (("e1", addr["e1"]["i1"]),):
            nbrs.append({"address": a, "remote_as": 65000, "description": "e1", "families": ["ipv4"]})
            nbrs.append({"address": addr6["e1"]["i1"], "remote_as": 65000, "description": "e1-v6", "families": ["ipv6"]})
        bgp["networks"] = [f"{lo(n)}/32", f"{lo6(n)}/128"]
        bgp["redistribute"] = ["isis"]
    if n in BRANCH and n != "i1":
        bgp = None
    if bgp:
        for nb in bgp["neighbors"]:
            if nb["address"].startswith(("10.100.", "fd00:100:")):    # directly connected eBGP/edge sessions
                nb["bfd"] = True
        cfg["bgp"] = bgp
    if policy:
        cfg["policy"] = policy
    return json.dumps(cfg, indent=2) + "\n"


# ---------------------------------------------------------------- FRR routers

def frr_config(n):
    kind, asn, idx = NODES[n]
    o = [f"frr defaults traditional", f"hostname {n}", "log stdout informational", "service integrated-vtysh-config", "!",
         "interface lo", f" ip address {lo(n)}/32", f" ipv6 address {lo6(n)}/128"]
    if n in ("isp1", "isp2"):
        o.append(f" ip address 100.{1 if n == 'isp1' else 2}.255.1/24")  # test host address
        o.append(f" ipv6 address 2001:db8:{1 if n == 'isp1' else 2}:ffff::1/64")
    o.append("!")
    if n == "i2":   # IS-IS branch router (level 1 only), no BGP
        o[o.index("interface lo") + 3:o.index("interface lo") + 3] = [" ip router isis BR", " ipv6 router isis BR", " isis passive"]
        for m in addr[n]:
            o += [f"interface l{link_of[(n, m)]}", " ip router isis BR", " ipv6 router isis BR", " isis network point-to-point",
                  " isis circuit-type level-1", " isis bfd", "!"]
        o += ["router isis BR", f" net 49.0001.0000.0000.{idx:04d}.00", " is-type level-1", " metric-style wide", "!"]
        return "\n".join(o) + "\n"
    if n in CORE:
        o += ["router ospf", f" ospf router-id {lo(n)}", f" network {lo(n)}/32 area 0"]
        for m, a in addr[n].items():
            if m not in EXT:
                o.append(f" network 10.100.{link_of[(n, m)]}.0/24 area 0")
        o += [" passive-interface lo", "!"]
        o += ["interface lo", " ipv6 ospf6 area 0.0.0.0", " ipv6 ospf6 passive", "!"]
        for m in addr[n]:
            if m not in EXT:
                o += [f"interface l{link_of[(n, m)]}", " ipv6 ospf6 area 0.0.0.0", " ipv6 ospf6 network broadcast", " ipv6 ospf6 bfd", " ip ospf bfd", "!"]
        o += ["router ospf6", f" ospf6 router-id {lo(n)}", "!"]
    o += [f"router bgp {asn}", f" bgp router-id {lo(n)}", " no bgp ebgp-requires-policy", " no bgp network import-check", " no bgp default ipv4-unicast",
          " bgp graceful-restart"]
    nbrs, af, af6 = [], [], []
    if n in CORE:
        if n in RRS:
            o.append(" bgp cluster-id 10.255.0.100")
        for m in ibgp_peers(n):
            nbrs += [f" neighbor {lo(m)} remote-as 65000", f" neighbor {lo(m)} update-source lo"]
            af.append(f"  neighbor {lo(m)} activate")
            if n in RRS and m not in RRS:
                af.append(f"  neighbor {lo(m)} route-reflector-client")
            if n in ("e1", "e2"):
                af.append(f"  neighbor {lo(m)} next-hop-self")
            nbrs += [f" neighbor {lo6(m)} remote-as 65000", f" neighbor {lo6(m)} update-source lo"]
            af6.append(f"  neighbor {lo6(m)} activate")
            if n in RRS and m not in RRS:
                af6.append(f"  neighbor {lo6(m)} route-reflector-client")
            if n in ("e1", "e2"):
                af6.append(f"  neighbor {lo6(m)} next-hop-self")
    if n == "e2":
        nbrs += [f" neighbor {addr['isp2']['e2']} remote-as 65200", f" neighbor {addr['cust']['e2']} remote-as 65300"]
        af += [f"  neighbor {addr['isp2']['e2']} activate", f"  neighbor {addr['cust']['e2']} activate"]
        nbrs += [f" neighbor {addr6['isp2']['e2']} remote-as 65200", f" neighbor {addr6['cust']['e2']} remote-as 65300"]
        af6 += [f"  neighbor {addr6['isp2']['e2']} activate", f"  neighbor {addr6['cust']['e2']} activate"]
    if n in ("isp1", "isp2"):
        e = "e1" if n == "isp1" else "e2"
        nbrs.append(f" neighbor {addr[e][n]} remote-as 65000")
        af.append(f"  neighbor {addr[e][n]} activate")
        k = 1 if n == "isp1" else 2
        af += ["  redistribute static", f"  network 100.{k}.255.0/24"]
        nbrs.append(f" neighbor {addr6[e][n]} remote-as 65000")
        af6 += [f"  neighbor {addr6[e][n]} activate", "  redistribute static", f"  network 2001:db8:{k}:ffff::/64"]
    for nl in list(nbrs):
        p = nl.split()
        if len(p) > 3 and p[2] == "remote-as" and (p[1].startswith("10.100.") or p[1].startswith("fd00:100:")):
            nbrs.append(f" neighbor {p[1]} bfd")
    o += nbrs + [" !", " address-family ipv4 unicast"] + af + [" exit-address-family", " !",
                 " address-family ipv6 unicast"] + af6 + [" exit-address-family", "!"]
    if n in ("isp1", "isp2"):
        k = 1 if n == "isp1" else 2
        o.append(f"ip route 203.0.113.0/24 Null0")             # announced by both: selection by local-pref
        o.append("ipv6 route 2001:db8:ffff::/48 Null0")
        for i in range(N):
            o.append(f"ipv6 route 2001:db8:{k * 16 + (i >> 12)}:{i & 0xfff:x}::/64 Null0")
        for i in range(N):
            o.append(f"ip route 100.{k * 16 + (i >> 8) % 16}.{i & 255}.0/24 Null0")
        # NB: second octet 16..47; keeps the two ISPs' blocks apart
        o.append("!")
    return "\n".join(o) + "\n"


# ---------------------------------------------------------------- compose

def compose():
    y = ["name: bgpnet", "",
         "x-frr: &frr", "  image: quay.io/frrouting/frr:10.2.1", "  privileged: true",
         "  entrypoint: [\"/bin/sh\", \"/frr-start.sh\"]", "  command: []",
         "  sysctls: [net.ipv4.ip_forward=1, net.ipv6.conf.all.disable_ipv6=0, net.ipv6.conf.all.forwarding=1]", "",
         "x-go: &go", "  image: bgplab-gorouter", "  cap_add: [NET_ADMIN, NET_RAW, SYS_ADMIN]",
         "  entrypoint: [\"/bin/sh\", \"/go-start.sh\"]",
         "  sysctls: [net.ipv4.ip_forward=1, net.ipv4.conf.all.rp_filter=0, net.ipv6.conf.all.disable_ipv6=0, net.ipv6.conf.all.forwarding=1]", "",
         "services:"]
    for n, (kind, asn, idx) in NODES.items():
        y += [f"  {n}:", f"    <<: *{'go' if kind == 'go' else 'frr'}", f"    container_name: n-{n}", f"    hostname: {n}"]
        if kind == "go":
            extra = "198.51.100.1/24 2001:db8:300::1/48 " if n == "cust" else ""
            y += ["    environment:", f"      LO_ADDRS: \"{lo(n)}/32 {lo6(n)}/128 {extra}\"".replace(" \"", "\"").replace("S:", "S: ").rstrip(),
                  "    volumes:", f"      - ./{n}/config.json:/etc/bgprouter/config.json:ro", "      - ./go-start.sh:/go-start.sh:ro"]
        else:
            ifmap = " ".join(f"{addr[n][m]}:l{link_of[(n, m)]}" for m in addr[n])
            y += ["    environment:", f"      IFMAP: \"{ifmap}\"".replace("P:", "P: "),
                  "    volumes:", "      - ./frr-start.sh:/frr-start.sh:ro", "      - ../lab/daemons:/etc/frr/daemons", "      - ../lab/vtysh.conf:/etc/frr/vtysh.conf",
                  f"      - ./{n}/frr.conf:/etc/frr/frr.conf"]
        y.append("    networks:")
        for m, a in addr[n].items():
            y.append(f"      l{link_of[(n, m)]}: {{ipv4_address: {a}, ipv6_address: \"{addr6[n][m]}\"}}")
        y.append("")
    y.append("networks:")
    for i, (a, b) in enumerate(LINKS, 1):
        y += [f"  l{i}:", "    enable_ipv6: true", f"    ipam: {{config: [{{subnet: 10.100.{i}.0/24}}, {{subnet: \"fd00:100:{i}::/64\"}}]}}"]
    return "\n".join(y) + "\n"


write(f"{HERE}/docker-compose.yml", compose())
write(f"{HERE}/frr-start.sh", """#!/bin/sh
# Docker does not order interfaces reliably: name each after its link (l<N>) using its IPv4 address.
for m in $IFMAP; do
	ip4=${m%%:*}; want=${m##*:}
	cur=$(ip -o -4 addr show | awk -v n="$ip4" '$4 ~ "^"n"/" {print $2}' | head -1)
	cur=${cur%%@*}
	[ -n "$cur" ] && [ "$cur" != "$want" ] || continue
	v6=$(ip -o -6 addr show dev "$cur" scope global | awk '{print $4}')
	ip link set "$cur" down
	ip link set "$cur" name "tmp$want"
	ip link set "tmp$want" up
	for a in $v6; do ip addr add "$a" dev "tmp$want" nodad 2>/dev/null || true; done
done
for m in $IFMAP; do want=${m##*:}; ip link set "tmp$want" name "$want" 2>/dev/null || true; ip link set "$want" up; done
exec /sbin/tini -- /usr/lib/frr/docker-start
""")
write(f"{HERE}/go-start.sh", """#!/bin/sh
# Loopback addresses, then run the router from a writable copy of its configuration.
for a in $LO_ADDRS; do ip addr add "$a" dev lo 2>/dev/null; done
mkdir -p /var/lib/bgprouter
cp /etc/bgprouter/config.json /var/lib/bgprouter/config.json
exec bgprouter -config /var/lib/bgprouter/config.json "$@"
""")
for n, (kind, _, _) in NODES.items():
    if kind == "go":
        write(f"{HERE}/{n}/config.json", go_config(n))
    else:
        write(f"{HERE}/{n}/frr.conf", frr_config(n))
print(f"generated {len(NODES)} nodes, {N} prefixes per ISP")

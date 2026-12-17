# WireGuard interfaces

`interface wg0` is an ordinary WireGuard tunnel: a router key pair and a list of
peers that you configure by hand, as with `wg-quick`. Use it for remote access
(phones and laptops dialling in), for a link between two sites, or to connect to
a VPN provider. For many sites that find each other through BGP, use the
[WireGuard mesh](wg-mesh.md) instead. The two can run on the same router.

No interface, key, peer or route exists until you configure it.

## Set up a tunnel

First create this router's key. Keys live in the key store (`keys/` next to the
configuration file, mode 0600) and the configuration refers to them by name.

```
router# crypto key generate wireguard HOME
Key HOME stored. Public key: 7Xo...=
```

Give that public key to the other end, and configure the interface with theirs:

```
configure terminal
 interface wg0
  ip address 10.9.0.1 255.255.255.0
  wireguard private-key HOME
  wireguard listen-port 51820
  wireguard peer laptop
   public-key Lk3...=
   allowed-ips 10.9.0.2/32
   exit
  wireguard peer branch
   public-key mR8...=
   allowed-ips 10.9.0.3/32
   allowed-ips 192.168.5.0/24
   endpoint 203.0.113.5 port 51820
   persistent-keepalive 25
   exit
 ip route 192.168.5.0 255.255.255.0 10.9.0.3
 end
write memory
```

`configure terminal` applies each change as you go, but holds a new interface
until it has its private key, and a new peer until it has its public key.

## Commands

Under `interface wgN` (N from 0 to 9999; the name must have this form):

| Command | Meaning | Default |
|---|---|---|
| `wireguard private-key NAME` | This router's key, from the key store. Required | none |
| `wireguard listen-port <1-65535>` | UDP port to receive on. Set it on the end that others dial | random |
| `wireguard mtu <68-65455>` | Inner MTU, at least 1280 with IPv6 | 1420 (kernel) |
| `wireguard peer NAME` | Enters the peer sub-mode; `no wireguard peer NAME` removes the peer | |

`ip address`, `ipv6 address`, `vrf forwarding` and `description` work as on any
other interface. `no interface wg0` removes the tunnel.

In `wireguard peer NAME`:

| Command | Meaning | Default |
|---|---|---|
| `public-key BASE64` | The peer's public key. Required | |
| `allowed-ips PREFIX` | Addresses sent to this peer, and the only source addresses accepted from it. One per line | none |
| `endpoint ADDRESS port PORT` | Where to reach the peer. IPv4 or IPv6 address, not a host name | learned from the peer's packets |
| `persistent-keepalive <1-65535>` | Send a packet this often, so a NAT or firewall keeps the path open. 25 is usual | off |
| `preshared-key NAME` | An extra symmetric key from the key store, the same on both ends | none |

## Routes

`allowed-ips` chooses the peer, but **adds no route** (unlike `wg-quick`). The
interface's own subnet is connected. For anything else behind a peer, add a
static route to the peer's tunnel address, or run BGP across the tunnel:

```
ip route 192.168.5.0 255.255.255.0 10.9.0.3
```

The route must be covered by that peer's `allowed-ips`, or WireGuard drops the
packet (`ping` reports "Required key not available"). The same prefix cannot be
on two peers of one interface.

For a default route through a VPN provider, use `allowed-ips 0.0.0.0/0`, keep a
host route to the provider's endpoint through the real uplink, and then point the
default route at the provider's tunnel address.

## Keys

```
crypto key generate wireguard NAME                    new private key
crypto key import wireguard NAME BASE64               keep the key of an existing peer
crypto key import wireguard-preshared NAME BASE64     preshared key
crypto key zeroize wireguard NAME                     delete (refused while in use)
show crypto key wireguard                             names and public keys
```

Private and preshared keys are never shown again, and are not part of the running
or saved configuration, so **a configuration backup does not contain them**. Copy
the `keys/` directory too. VM upgrades carry it across. To make a preshared key,
run `wg genpsk` or `openssl rand -base64 32` on the other end and import the same
value on both. An imported key typed on the command line can remain in your
terminal's scrollback.

Keys are created and removed only from the router itself (console or SSH), not
through the web UI's listener.

## Checking a tunnel

```
router# show wireguard
interface: wg0
  public key: 7Xo...=
  listening port: 51820

  peer: laptop
    public key: Lk3...=
    endpoint: 198.51.100.7:40312
    allowed ips: 10.9.0.2/32
    latest handshake: 41s ago
    transfer: 5120 bytes received, 7340 bytes sent
```

`show wireguard interface wg0` shows one interface. WireGuard is silent until
there is traffic: `latest handshake: never` is normal on an idle tunnel without
`persistent-keepalive`.

## JSON

```json
{"name":"wg0","addresses":["10.9.0.1/24"],
 "wireguard":{"private_key":"HOME","listen_port":51820,"peers":[
  {"name":"laptop","public_key":"Lk3...=","allowed_ips":["10.9.0.2/32"],
   "endpoint":"203.0.113.5:51820","keepalive":25,"preshared_key":"LINK"}]}}
```

## Behaviour and limits

- Devices made here carry the link alias `bgprouter:wireguard`. Other WireGuard
  devices are not touched, and a device of the same name that the router did not
  make blocks startup.
- A configuration change keeps the device and updates it, so peers keep their
  sessions, including a session you are managing the router through. Removing
  `wireguard listen-port` takes effect only when the daemon next restarts.
- Stopping the daemon removes the devices. After it starts again, a peer without
  an `endpoint` is unreachable until it makes a new handshake: within about 15
  seconds once it sends traffic, and up to about two minutes if it only sends
  keepalives.
- The encrypted packets always use the default VRF's routing table. `vrf
  forwarding` places only the inner side of the tunnel in a VRF.
- `listen-port` is opened automatically under `input-policy drop`. Traffic that
  arrives through the tunnel is filtered like traffic on any interface.
- A tunnel whose key has gone missing is left out at startup and logged
  (`WireGuard interface left out`); the rest of the router starts.
- The kernel needs WireGuard. The VM image loads it.
- Static routes and BGP are the tested ways to route over a tunnel. OSPF, IS-IS
  and OSPFv3 over `wgN` are not tested.

## With the VPP dataplane

With `dataplane vpp`, VPP carries a WireGuard interface when one of its ports in the
global table has an address to send from ([vpp.md](vpp.md#tunnels-in-vpp)):

- The tunnel is VPP's, and Linux has a TUN device of the same name (`wg0`) for the
  router's own traffic. `ip link` shows no WireGuard device, and `wg show` knows nothing
  of it.
- `show wireguard` says `forwarded by VPP`, and per peer `session: established` (or
  not) instead of the latest handshake and the byte counts, which VPP does not keep per
  peer. `show dataplane vpp interfaces` has the tunnel's counters.
- Without `listen-port`, the port is 51820 + N for `wgN` rather than a random one.
- Peers change in place, as with the kernel. A change of the private key, the listen
  port or the address the tunnel sends from creates the tunnel again, and every peer
  makes a new handshake.
- VPP needs its crypto engines (package `vpp-crypto-engines`).
- Without such an address, the tunnel stays a kernel device, and VPP hands the routes
  through it to the kernel.

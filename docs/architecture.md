# Architecture

bgprouter is one Go process, built from one package with the standard library only. This
document explains how its parts fit together; the per-file code map is in
[AGENTS.md](../AGENTS.md#code-map).

## Process structure

```
                         ┌────────────────────────── HTTP API :8179 ──── CLI (bgprouter cli), web UI, curl
                         │
 config file ─► parseConfig / parseIOS ─► run()
                         │
     ┌───────────┬───────┴─────┬─────────────┬──────────────┐
     ▼           ▼             ▼             ▼              ▼
   BGP        OSPF          IS-IS        services      VRFs (one RIB + one BGP
 (default)   (raw IP 89)   (raw L2)      DHCP/RA/DNS/   instance each) + leaker
     │           │             │         WAN/firewall        │
     └─────┬─────┴──────┬──────┘                             │
           ▼            ▼                                    ▼
      MainRIB (default)  ◄── redistribution            MainRIB per VRF
           │                                                 │
           ▼                                                 ▼
      netlink FIB (table main)                     netlink FIB (VRF table; MPLS next hops
                                                   resolved through the default RIB)
   EVPN ◄─► BGP (l2vpn evpn) ─► bridge / VXLAN / FDB over netlink
```

- **Startup.** `main` loads the configuration and calls `run()`, which builds everything
  and blocks. After Layer 2 setup, `startRouterLinks` creates all VRF devices
  before GRE so a tunnel can reference any transport VRF. It attaches interfaces
  and assigns addresses before the connected route scans start. `startVRFs`
  builds the per-VRF routing instances. The WAN uses its interface's RIB.
  PPP links appear later, so pppd attaches them before address negotiation.
- **Restart.** A non-policy configuration change makes `run()` return with "reload";
  `main` then loads the new file and calls `run()` again. If `run()` fails, `main` falls
  back to `<config>.bak` once.
- **Concurrency.** Each protocol runs in its own goroutines and reports errors on a shared
  channel. Shutdown cancels one context.

## The RIB is the meeting point

Protocols never talk to each other directly. They offer routes to a `MainRIB`:
- `Set` / `Delete` for a single route;
- `Replace(proto, set)` to swap a protocol's whole route set at once.

The RIB selects routes by distance and programs the FIB. Protocols that redistribute
subscribe to RIB changes (`Subscribe`) and re-read the selected routes of the protocols
they import (`RedistSet`).

## BGP inside

- **Instances.** A `BGP` value holds peers, sessions and the Loc-RIB: a map from
  NLRI to destination, each destination holding its paths and its best path.
- **Sessions.** Each session has a reader goroutine and a writer goroutine fed by a
  queue.
- **Updates.** A received UPDATE runs through the inbound policy into the Loc-RIB.
  `recompute(n)` then picks the best path and:
  - syncs IPv4/IPv6 best paths into the instance's `MainRIB`;
  - calls the hooks: `onEVPN` (EVPN), `onVPN` (VPN families and type-5), `onBest` (VRF
    instances);
  - queues the change to every eligible session through `exportAttrs` and the outbound
    policy.
- **Consumers of the hooks.** EVPN (MAC/flood programming) and the VRF leaker. Hooks run
  under the BGP lock, so the consumers only queue work and process it in their own
  goroutines.

## Configuration pipeline

```
IOS text ─parseCfgTree─► cfgLine tree ─walk grammar (iosGrammar per mode)─► Config ─JSON─► parseConfig (validate, defaults)
JSON ──────────────────────────────────────────────────────────────────────────────────► parseConfig
Config ─renderIOS─► IOS text                        (parseIOS(renderIOS(c)) == c)
```

The same grammar tree drives four things:
- parsing configuration files;
- `configure terminal` (abbreviations, `?` help, Tab completion, `no` forms);
- validation of what the user types;
- help text.

## Kernel interface

All kernel access goes through rtnetlink, written by hand:
[sys_linux.go](../sys_linux.go), [dp_linux.go](../dp_linux.go), and
[netlink_msg.go](../netlink_msg.go) for portable message encoding. It covers:
- routes in any table, onlink, MPLS encapsulation;
- addresses;
- links: bridge, VXLAN, VRF, enslaving;
- neighbors and the FDB;
- the AF_MPLS label table.

The firewall is the one exception: it pipes an nftables script to `nft -f -`.

On non-Linux systems, [sys_other.go](../sys_other.go) stubs out the kernel side, so the
code builds and the unit tests run on Windows and macOS. Only Linux is supported as a
real router.

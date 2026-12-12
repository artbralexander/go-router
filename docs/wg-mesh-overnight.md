# WireGuard mesh: overnight work

Written on branch `wg-mesh-overnight` (from `main` at `b2dd8b1`) and merged into `main` as `0c72c74` at your
request ("Merge with main"). Each goal is a small number of commits ending with the Opus 5.5 co-author line.
This report describes the **final** behaviour; behaviour that changed on the way is listed under "What
failed or changed along the way".

## Result

| Goal | State |
|---|---|
| 0. FRR interop wrap-up | Done on `main` before the branch (`b2dd8b1`); `verify-frr.sh` and `V6=1 verify-frr.sh` re-run on the branch: pass. |
| 1. Survive loss of all anchors | Done, in the form decision 1 describes: sites are cached and direct sessions survive; routes die with their session. |
| 2. Automatic direct eBGP | Done. Literal "tear down when stale" is not met, deliberately (decision 1). |
| 3. Coordinated key rotation | Done. |
| 4. Observability | Done. |
| Added later: shared-secret mode | Done (decision 12). |

## What passed, with the commands

Run on the final code (the same list after each change; the labs grew with the goals):

- `gofmt -l .` prints nothing.
- `go vet .`, `GOOS=linux go vet .`, `GOOS=darwin go vet .`: clean.
- `go test -count=1 .`: ok (about 215 s).
- `docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 go test -race -count=1 .`: ok
  (about 225 s), including the kernel tests. Set `MSYS_NO_PATHCONV=1` under Git Bash.
- `bash lab/wgmesh/verify.sh`: pass (anchor and two spokes).
- `SHARED=1 bash lab/wgmesh/verify.sh`: pass (the same scenario with no root, signing key or certificate
  configured).
- `DIRECT=1 bash lab/wgmesh/verify.sh`: pass. Three spokes open direct sessions between every pair; the
  anchor is stopped and the sessions stay up; a spoke restarted with no anchor learns the routes again
  through its direct sessions; revoking a site on one spoke ends that session and keeps the others; the
  metrics endpoint and `show wireguard mesh sites` describe the stopped-anchor state.
- `DIRECT=1 DROP=1 bash lab/wgmesh/verify.sh`: pass (grace 5 s). With the anchor stopped the 2-4 session
  stays up; after site 3 is stopped the 2-3 session is removed.
- `CACHE=1 bash lab/wgmesh/verify.sh`: pass. With every anchor stopped and no direct peering the VPN routes
  are withdrawn at once and the ping fails; the 7-day certificate warning appears in the logs; the cached
  site is dropped after the grace; an anchor returning restores sites and routes.
- `ROTATE=1 bash lab/wgmesh/verify.sh`: pass. Site 3 announces a new key, the anchor is stopped, site 3
  switches while sites 2 and 4 ping it: **0 of 294** pings lost at each. The direct sessions stay up. When
  the anchor returns, the new key is advertised at epoch 2.
- `V6=1 bash lab/wgmesh/verify.sh`, and `V6=1` with `CACHE=1`, `DIRECT=1`, `ROTATE=1`: pass. These were run
  on an earlier revision, **before** the final stale and shared-secret changes; they were not repeated after.
- `docker compose up -d --force-recreate gorouter`, then `bash lab/verify.sh`: `passed: 141  failed: 0`.
- `bash vm/build.sh` (exit 0) and `bash lab/wgmesh/vm-boot.sh`: `RESULT PASS`.

The unit tests added cover: the site cache and its persistence, routes dying with their session, the
direct-peering TLV, unknown inner TLVs, the OPEN capability, the certificate-derived ASN, teardown, best-path
preference, the stale-site rule (`keepSites`), rotation epoch/sequence/delay, the receiver's overlap window,
metrics and the expiry warning, shared-secret issuing, renewal and rejection, and `mesh key import`.

## What failed or changed along the way

- The first `CACHE=1` run failed at the restart step: the cache stored the site's own AS where the live
  check uses the sending peer's AS. Fixed (the cache stores the peer AS).
- Two early lab runs died for harness reasons (a detached subshell, then a leftover network from the killed
  run). I removed what I had created (`bgp-wg-*`); no containers, networks or volumes remain.
- **`ROTATE=1` failed once** in one full sequence: the script ended right after the control-tunnel ping
  check, before its first PASS line. I never found the cause. Run alone straight after, and in every run
  since, it passed. The step that configures the next key now retries and prints the CLI output, so a repeat
  would show why; whether that changes anything is unconfirmed.
- Goal 1 first kept stale VPN routes for the cache hold. On your direction ("only keep direct connections;
  routes without an active BGP session should be destroyed") that was removed: routes now die with their
  session and the `CACHE=1` scenario was rewritten. Its certificate-expiry and revocation steps are no
  longer in the lab (they need a session to matter); they remain unit-tested, and `DIRECT=1` still revokes.
- A `stale-sites` option went through three forms (keep/drop, a 900 s grace, then the current rule that
  an established session is never dropped for staleness and the grace is 60 s).

## Not run, or only partly

- Shared-secret mode combined with `DIRECT=1`, `CACHE=1`, `ROTATE=1` or FRR in the lab; its next-certificate
  path is unit-tested only.
- The IPv6 and FRR labs were not re-run after the final stale-site and shared-secret changes.
- Direct sessions between bgprouter sites are the only tested case. No FRR is a direct peer, and FRR
  does not relay the discovery attribute (unchanged from Goal 0).
- Unit tests that need no kernel were not run on macOS, only vetted (`GOOS=darwin go vet`).
- Rotating an *anchor* was not tested.
- No NAT, relay or TCP-AO work (out of scope, as before).

## Decisions for you to review

1. **Survivability rests on direct sessions; routes never outlive their session.** An established direct
   eBGP session to a stale site (no anchor vouches for it) stays up. A stale site with no established
   session is dropped, with its tunnels, after `direct-peering stale-sites drop-after` seconds (default 60;
   a restart gets the same time from its start so it can dial from the cache); `stale-sites keep` never drops
   one for staleness. Expiry, revocation and the end of the cache hold end a site at once. VPN routes are
   withdrawn the moment their BGP session drops: the earlier stale-route retention for overlay sessions
   (`BGP.meshKeeps`) was removed. **Plan text not met to the letter:** Goal 2c says to tear a session down
   "when the site goes stale", but Goal 2e requires sessions to stay up after the anchor stops, which makes
   every site stale. Following your direction, "stale" alone does not end an established session; the
   session's own health does.
2. **Unknown inner TLVs are now kept and re-signed.** Before, the signature re-encoded only known fields,
   so a site adding TLV 11 would not have verified at an older build. `wgSiteAdvert.Extra` keeps unknown
   TLVs raw, before the signature, so *later* versions can add fields. Builds from before this change
   cannot verify an advertisement carrying TLV 11, so turn `direct-peering` on only when every site runs
   this version. This is in the docs.
3. **Capability code 249**, configurable 132-254 (`direct-peering capability-code`), avoiding the
   assigned and Cisco codes. Value: version byte 1, then an (AFI, SAFI) per family. A direct session
   without it, or with no shared family, is closed with NOTIFICATION 2/7. I chose a private-use code
   rather than registering one.
4. **`max-sessions` limits the sessions this site starts** (lowest site IDs first). The far end has its
   own limit, so an attempt can be refused there; it retries quietly. The TLV carries the limit as a
   hint only.
5. **Only spokes get direct sessions**, and only when the certificate names an AS that is not ours. A
   certificate with no AS gets none (the AS must come from the certificate).
6. **The site cache trusts a live session only after 20 s** (`wgCacheSettle`). A site that an anchor
   withdraws in its first 20 s still shows (as stale) for those seconds. Beyond that withdrawals
   remove the site at once.
7. **The site cache no longer keeps routes.** It keeps sites, so that direct sessions can be dialed and kept
   without an anchor. VPN routes are not persisted and need a BGP session. `site-cache disable` drops sites
   as soon as the last anchor goes.
8. **Key rotation is operator-driven**: next key and certificate in the config, switch after
   `rotation-delay` (default 300 s, counted from the first announcement and persisted). The old key stays
   configured until you replace it; the state remembers the switch. A receiver follows the switch as soon
   as the next key handshakes, without a new advertisement. That is why it works from the cache, and it
   rests on the next key being named in the root-signed next certificate. Rotating an anchor needs the
   `anchor ... key` line updated at every spoke.
9. **`metrics listen` is unauthenticated.** It is off by default and documented as loopback or management
   only. It lives under `wireguard mesh`, not in a global setting.
10. **Rejected-advertisement reasons are a fixed set of labels** (`rejectCategory`), not the free text of the
    log, to keep the metric bounded.
11. **The new lab modes** `CACHE=1`, `DIRECT=1`, `ROTATE=1` run instead of the BFD and endpoint failure
    tests, each in its own run (about 3 to 6 minutes). The plain run is unchanged.
12. **Shared-secret mode is a deliberate security reduction.** `shared-secret key NAME`: every site and anchor
    holds one secret (an ed25519 key's seed, imported with `bgprouter mesh key import ed25519 NAME`),
    derives the same root from it and issues its own 30-day certificates. Anyone with the secret can mint a
    certificate for any site, role, ASN or route target, and the only remedy is changing the secret on every
    site. It replaces `trust root-key`, `signing key` and `certificate`.

## Where things are

- Cache: `wgmesh_cache.go`; direct sessions: `wgmesh_direct.go`; rotation: `wgmesh_rotate.go` and the
  planner (`wgmesh_plan.go`); shared-secret mode: `wgmesh_shared.go`; metrics and `show wireguard mesh sites`: `wgmesh_metrics.go`.
- Docs: `docs/wg-mesh-internals.md` (site cache, direct peering, key rotation, observability),
  `docs/wg-mesh.md` (operating), `docs/configuration.md` (every new command), `AGENTS.md` (code map).

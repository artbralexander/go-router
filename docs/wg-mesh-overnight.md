# WireGuard mesh: overnight work

Branch `wg-mesh-overnight`, from `main` at `b2dd8b1`. Nothing was merged or pushed to `main`. The
branch is pushed; each goal is a small number of commits ending with the Opus 5.5 co-author line.

## Result

| Goal | State |
|---|---|
| 0. FRR interop wrap-up | Done on `main` before the branch (`b2dd8b1`). Not re-run on the branch: the code is identical. |
| 1. Survive loss of all anchors | Done, all checks below pass. |
| 2. Automatic direct eBGP | Done, all checks below pass. |
| 3. Coordinated key rotation | Done, all checks below pass. |
| 4. Observability | Done, all checks below pass. |

The VM images were rebuilt and boot-tested at the end.

## What passed, with the commands

Run after Goals 1, 2, 3 and 4 (the same list each time; the labs grew with the goals). The
the final run on the last code is described under "Re-run" below.

- `gofmt -l .` prints nothing.
- `go vet .`, `GOOS=linux go vet .`, `GOOS=darwin go vet .`: clean.
- `go test -count=1 .`: ok (212 s).
- `docker run --rm --privileged -v "$(pwd -W):/src" -w /src golang:1.24 go test -race -count=1 .`:
  ok (219 s), including the kernel tests (`TestWGKernel`, `TestWGKernelHandshake`).
  Run with `MSYS_NO_PATHCONV=1`: without it Git Bash rewrites `/src`, and the first Goal 1 attempt
  failed for that reason before any test ran (rerun, then passed).
- `bash lab/wgmesh/verify.sh`: pass (anchor and two spokes).
- `DIRECT=1 bash lab/wgmesh/verify.sh`: pass. Three spokes open direct sessions between every pair; the
  anchor is stopped and the sessions stay up; a spoke restarted with no anchor learns the routes again
  through its direct sessions; revoking a site on one spoke ends that session and keeps the others; the
  metrics endpoint and `show wireguard mesh sites` describe the stopped-anchor state.
- `CACHE=1 bash lab/wgmesh/verify.sh`: pass. With every anchor stopped: sites and VPN routes stay (marked
  stale) and 25 pings lose none; a restart with no anchor rebuilds the tunnels from the cache; an
  anchor returning replaces the stale entries; a revoked certificate stops working; an expired
  certificate stops working (site 3's certificate is generated to live 420 s).
- `ROTATE=1 bash lab/wgmesh/verify.sh`: pass. Site 3 announces a new key, the anchor is stopped, site 3
  switches while sites 2 and 4 ping it. Both lost **0 of 294** pings. The direct sessions stayed
  established. When the anchor came back, the new key was advertised at epoch 2.
- `docker compose up -d --force-recreate gorouter` then `bash lab/verify.sh`: `passed: 141  failed: 0`.
- `bash vm/build.sh` (exit 0) and `bash lab/wgmesh/vm-boot.sh`: `RESULT PASS`.

The final `go test` run includes the new tests: the site cache and its persistence, VPN retention,
the direct-peering TLV, unknown inner TLVs, the OPEN capability, the certificate-derived ASN,
teardown, best-path preference, rotation epoch/sequence/delay, the receiver's overlap window, metrics
and the expiry warning.

## Re-run after the first report (gaps found on review)

Run on the branch after Goal 4, with the final code:

- `bash lab/wgmesh/verify-frr.sh` and `V6=1 bash lab/wgmesh/verify-frr.sh`: pass.
- `V6=1 bash lab/wgmesh/verify.sh`, and `V6=1` with `CACHE=1`, `DIRECT=1` and `ROTATE=1`: all pass (IPv6
  site IDs, 0 of 294 pings lost in the rotation).
- After adding `direct-peering stale-sites` and two new lab checks, the **whole checklist was run again on
  the final code**: `gofmt`, `go vet` on three platforms, `go test -count=1 .` (212 s), the privileged
  `-race` run (224 s), plain `verify.sh`, `DIRECT=1`, `DIRECT=1 DROP=1`, `CACHE=1`, `ROTATE=1`, and
  `bash lab/verify.sh` on a fresh gorouter (`passed: 141  failed: 0`). All pass. The VM images were rebuilt
  and `vm-boot.sh` run again on that code: `RESULT PASS`.
- New lab checks: `DIRECT=1 DROP=1` (drop-after 5 s) shows the sessions end after the last anchor is stopped; the `CACHE=1` scenario shows the 7-day certificate warning in the logs of the site
  that knows site 3 (its certificate lives 420 s) and of site 3 itself.

## What failed along the way

- The first `CACHE=1` run failed at the restart step. A restarted site dropped every cached site with
  "does not match the configured anchor": the cache stored the site's own AS where the live check uses the
  sending peer's AS. Fixed (the cache now stores the peer AS) and re-run.
- Before that, stale VPN routes would have been dropped about three minutes after the anchor went away,
  because they still required the control tunnel to the dead anchor. They now need only the sender's site
  to be known (`vpnPath`).
- Two lab runs died for harness reasons (a detached subshell, then a leftover network from the killed
  run holding the subnet). I removed what I had created (`bgp-wg-*`); none remains.

## Not run, or only partly

- Direct sessions between bgprouter sites are the only tested case. No FRR is a direct peer, and FRR
  does not relay the discovery attribute (unchanged from Goal 0).
- Unit tests that need no kernel were not run on macOS, only vetted (`GOOS=darwin go vet`).
- Rotating an *anchor* was not tested.
- No NAT, relay or TCP-AO work (out of scope, as before).

## Decisions for you to review

1. **Stale sites and direct sessions: survivability is the direct session.** Per your direction, an
   established direct eBGP session is not ended because the anchors are gone: the session itself is the
   liveness signal. A site that is stale (only the cache vouches for it) and whose direct session is not
   established is dropped after `direct-peering stale-sites drop-after` seconds (default 60), and no
   session starts to it. `stale-sites keep` never drops for staleness. Expiry, revocation and the end of the
   cache hold still end a session at once.
   **Routes never outlive their BGP session** (your later direction): the stale-route retention for overlay
   sessions (`BGP.meshKeeps`) is gone, so VPN routes are withdrawn the moment a session drops. The site cache
   now only lets direct sessions be dialed and kept without an anchor. This replaces the earlier Goal 1
   behaviour ("VPN routes stay, marked stale"); the `CACHE=1` lab now checks that routes are withdrawn and the
   stale site dropped after the grace.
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
7. **VPN routes are kept, stale, when an overlay session drops** (any overlay session, not just anchors),
   for as long as `site-cache hold` (default 24 h) and while the sender's site is known. A direct peer
   going away therefore also leaves stale routes for up to the hold time unless its site leaves the view.
   `site-cache disable` restores the old behaviour. VPN routes are **not persisted**: after a restart
   with no anchor and no direct session, tunnels return but routes need a BGP session.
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

## Where things are

- Cache: `wgmesh_cache.go`; direct sessions: `wgmesh_direct.go`; rotation: `wgmesh_rotate.go` and the
  planner (`wgmesh_plan.go`); metrics and `show wireguard mesh sites`: `wgmesh_metrics.go`.
- Docs: `docs/wg-mesh-internals.md` (site cache, direct peering, key rotation, observability),
  `docs/wg-mesh.md` (operating), `docs/configuration.md` (every new command), `AGENTS.md` (code map).

## Final run of the stale-grace change

On the final code (stale sites drop their direct sessions after `drop-after`, default 900 s): gofmt, vet
(Windows, Linux, macOS), `go test`, the privileged `-race` run, `verify.sh`, `DIRECT=1`, `DIRECT=1 DROP=1`,
`CACHE=1`, the main lab (141 passed, 0 failed), `vm/build.sh` and `vm-boot.sh` (PASS) all passed.
`ROTATE=1` **failed once** in that sequence: the script ended right after the control-tunnel ping check, before
its first PASS line, and I did not find the cause. Run alone straight after, it passed (0 of 295 and 0 of 294
pings lost). That is one failure and one pass; the failure is unexplained and may be a flaky lab start.

The `ROTATE=1` step that configures the next key on site 3 now retries and prints the CLI output instead of
discarding it, so a failure there is visible. After that change `ROTATE=1` passed (0 of 294 pings lost at
sites 2 and 4). The earlier unexplained failure was not reproduced, so whether this retry addresses it is
unconfirmed.

## Direct-session survivability (final change)

`directWanted` now keeps a stale site's session while it is established (`BGP.directUp`) and applies the
grace only when it is not. The `DIRECT=1 DROP=1` lab now checks that, with the anchor stopped, the 2-4
session stays up, and after site 3 is stopped the 2-3 session is removed (grace 5 s). The full checklist is
re-run below.

Full checklist re-run on this change: gofmt, vet (Windows/Linux/macOS), `go test`, privileged `-race`, `verify.sh`
plain/`DIRECT=1`/`DIRECT=1 DROP=1`/`CACHE=1`/`ROTATE=1`, main lab (141 passed, 0 failed), `vm/build.sh` and
`vm-boot.sh` (PASS) all passed.

## Final run: routes die with their session

After removing the stale-route retention and adding `keepSites`, the whole checklist passed: gofmt, vet
(Windows/Linux/macOS), `go test`, privileged `-race`, `verify.sh` plain, `DIRECT=1`, `DIRECT=1 DROP=1`,
`CACHE=1` (rewritten: routes withdrawn, stale site dropped after the grace), `ROTATE=1`, the main lab
(141 passed, 0 failed), `vm/build.sh` and `vm-boot.sh` (PASS). Earlier sections of this report that describe
stale VPN routes surviving the loss of every anchor describe the previous behaviour. The certificate
expiry and revocation checks that lived in the old `CACHE=1` scenario are no longer in the lab (they need
a session to matter); they remain covered by unit tests, and `DIRECT=1` still revokes a site.

## Shared-secret mode (added on request)

`shared-secret key NAME` is a less secure alternative to the offline root: every site and anchor holds one
secret (an ed25519 key's seed, imported with `bgprouter mesh key import ed25519 NAME`), derives the same root
from it and issues its own certificates. Anyone with the secret can mint a certificate for any site, role,
ASN or route target; the only remedy is changing the secret everywhere. Unit tests cover issuing and
verifying across two key stores, a wrong secret refused, renewal, a new identity key, the next key, config
validation and round trip, and the key import tool. `SHARED=1 bash lab/wgmesh/verify.sh` runs the base mesh
scenario with no root, signing key or certificate configured, and passed. The full checklist, now including
`SHARED=1`, passed on this change. Not covered: shared-secret mode combined with `DIRECT=1`, `CACHE=1`,
`ROTATE=1` or FRR in the lab (rotation's next-certificate path is unit-tested only).

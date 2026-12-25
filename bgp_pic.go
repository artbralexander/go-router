package main

// BGP prefix independent convergence: "bgp additional-paths select backup" computes a
// backup path beside the best one, "bgp additional-paths install" also hands it to the
// RIB, which switches to it by itself when the best path's next hop, link or BFD session
// fails (rib_pic.go). In a VRF the backup may be a route of another PE, or the CE route
// behind a preferred remote one. For VPN routes with the same route distinguisher only
// the best reaches a VRF; with the option in "address-family vpnv4", which holds for
// every VRF, the backup is imported beside it.

import (
	"net/netip"
	"slices"
)

// pathExit identifies where a path sends packets: two paths with the same exit fail
// together, so one is no backup for the other.
type pathExit struct {
	addr    netip.Addr
	ifindex int
}

func (x *bgpPath) exit() pathExit {
	if x.overlay() {
		return pathExit{addr: x.vpn.Gateway}
	}
	if x.vpn != nil {
		return pathExit{addr: x.vpn.PE.Unmap()}
	}
	nh := x.Attrs.NextHop
	if nh.IsValid() && !nh.IsLinkLocalUnicast() && (x.src == nil || x.src.peer.unnum == nil) {
		return pathExit{addr: nh.Unmap()}
	}
	if x.Attrs.LinkLocal.IsValid() {
		nh = x.Attrs.LinkLocal
	}
	if x.src != nil {
		return pathExit{nh, x.src.ifindex}
	}
	return pathExit{addr: nh}
}

// forwardable reports whether a path stands for a route BGP installs.
func (x *bgpPath) forwardable() bool {
	return x != nil && !x.isLocal() && (x.vpn == nil || x.vpn.SrcVRF == "")
}

// backupPath picks the best of the paths that leave through another exit than best and
// those installed with it. Caller holds mu.
func (b *BGP) backupPath(n nlri, usable []*bgpPath, best *bgpPath, multi []*bgpPath) *bgpPath {
	o := b.cfg.afOptions(n.Fam)
	if !o.Install && !o.SelectBackup || !best.forwardable() || !n.Fam.isPrefix() && !isVPN(n.Fam) {
		return nil
	}
	exits := []pathExit{best.exit()}
	for _, m := range multi {
		exits = append(exits, m.exit())
	}
	var rest []*bgpPath
	for _, x := range usable {
		if x == best || !x.forwardable() || slices.Contains(multi, x) || slices.Contains(exits, x.exit()) {
			continue
		}
		rest = append(rest, x)
	}
	return b.selectBest(rest)
}

func (b *BGP) installsBackup(n nlri) bool { return b.cfg.afOptions(n.Fam).Install }

// peerOf is the neighbor whose BFD session tells about the path.
func (x *bgpPath) peerOf() *Peer {
	switch {
	case x.src != nil:
		return x.src.peer
	case x.vpn != nil:
		return x.vpn.Peer
	}
	return nil
}

// addBackup completes r, the RIB's route for best, with the backup of the destination.
// Caller holds mu.
func (b *BGP) addBackup(p netip.Prefix, r *Route, best *bgpPath, multi []*bgpPath) {
	n := prefixNLRI(p)
	if !b.installsBackup(n) {
		return
	}
	if r.from = best.peerOf(); r.from == nil {
		return
	}
	i := 0
	for _, m := range multi {
		if i < len(r.Alt) {
			r.Alt[i].from = m.peerOf()
			i++
		}
	}
	d := b.dests[n]
	if d == nil || d.backup == nil {
		return
	}
	if q := b.pathRoute(p, d.backup); q != nil {
		q.from = d.backup.peerOf()
		b.applyRIBPolicy(q, d.backup)
		r.Backup = q
	}
}

// offerVPNBackup gives the VRFs the backup of a VPN route, when it changed. Caller holds
// mu.
func (b *BGP) offerVPNBackup(n nlri, d *bgpDest) {
	if !isVPN(n.Fam) || b.onVPNBackup == nil {
		return
	}
	x := d.backup
	if !b.installsBackup(n) {
		x = nil
	}
	if x != d.vpnBackup {
		d.vpnBackup = x
		b.onVPNBackup(n, x)
	}
}

func (b *BGP) eachVPNBackup(f func(n nlri, x *bgpPath)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for n, d := range b.dests {
		if d.vpnBackup != nil {
			f(n, d.vpnBackup)
		}
	}
}

// peerDead marks the neighbor's routes as failed before its session is torn down (BFD),
// or takes that back. The RIBs that hold them switch at once.
func (p *Peer) peerDead(dead bool) {
	if p.dead.Swap(dead) == dead {
		return
	}
	go p.bgp.failPaths(p.name(), dead) // BFD's receive path must not wait for the kernel
}

func (b *BGP) failPaths(peer string, dead bool) {
	n := 0
	if b.mrib != nil {
		n = b.mrib.FailPaths()
	}
	if f := b.vrfRIBs.Load(); f != nil {
		for _, m := range (*f)() {
			n += m.FailPaths()
		}
	}
	if n > 0 {
		b.log.Info("backup paths: forwarding changed", "peer", peer, "failed", dead, "prefixes", n)
	}
}

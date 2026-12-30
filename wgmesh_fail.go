package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// What the mesh does when something fails (docs/wg-mesh-internals.md, "When something fails").
//
// A failure concerns the device, the peer or the file it happens to. It is noted, shown in
// "show wireguard mesh paths" and logged once, and the next pass tries again. The others keep
// forwarding. The whole mesh stops only when it must not run: wgWorker.tick says when.

// wgProblemForget is how long something must have worked before its next failure is news.
const wgProblemForget = time.Minute

type wgProblem struct {
	text string
	now  bool // seen in this pass
	last time.Time
}

// note records that something failed in this pass. what stays the same while it goes on.
func (w *wgWorker) note(what string, err error) {
	p := w.problems[what]
	if p == nil {
		p = &wgProblem{}
		w.problems[what] = p
		slog.Warn("wireguard mesh: a part does not work, the rest goes on", "part", what, "err", err)
	}
	p.text, p.now = what+": "+err.Error(), true
}

// noteDP is note for an error of the WireGuard netlink client, whose sockets are opened again.
func (w *wgWorker) noteDP(what string, err error) {
	w.reopen = true
	w.note(what, err)
}

// settleProblems ends a pass: it returns what failed in it.
func (w *wgWorker) settleProblems(now time.Time) []string {
	var out []string
	for what, p := range w.problems {
		switch {
		case p.now:
			out = append(out, p.text)
			p.now, p.last = false, now
		case now.Sub(p.last) >= wgProblemForget:
			delete(w.problems, what)
			slog.Info("wireguard mesh: a part works again", "part", what)
		}
	}
	slices.Sort(out)
	return out
}

// wgInForce is the advertisement the other sites have, and the identity it was made with.
type wgInForce struct {
	site     *wgSiteAdvert
	identity string
}

// advert returns our advertisement and the private key of our devices. When no new one can be
// made, or its number cannot be stored, the last one stays in force: the address of the WAN
// port, a file or a full disk come back, and the tunnels do not need any of them. It ends with
// what gives us the right to be in the mesh: the certificate, the identity key and the
// configuration.
func (w *wgWorker) advert(path string, now time.Time) (*wgSiteAdvert, *secretKey, error) {
	eff := w.effective(now)
	st, local := prepareMesh(eff, w.keys, now, w.sys().addresses)
	if local != nil {
		if w.rotHeld && w.rot != nil {
			w.rot.Since = now // announced from now on, not since it was refused
		}
		w.rotHeld = false
	} else if st.incomplete {
		return nil, nil, errors.New(strings.Join(st.Reasons, ", "))
	} else if w.rot != nil && !w.rot.Done {
		// a next key with a bad certificate: go on with the current one alone
		cp, mm := *eff, *eff.WGMesh
		mm.NextIdentityKey, mm.NextCertificate = "", ""
		cp.WGMesh = &mm
		if _, plain := prepareMesh(&cp, w.keys, now, w.sys().addresses); plain != nil {
			w.note("next-identity key", errors.New(strings.Join(st.Reasons, ", ")))
			local, w.rotHeld = plain, true
		}
	}
	err := errors.New(strings.Join(st.Reasons, ", "))
	if local != nil {
		w.identity = eff.WGMesh.IdentityKey
		if err = w.sequence(path, local, now); err == nil {
			w.last = &wgInForce{local, eff.WGMesh.IdentityKey}
		}
	}
	if err != nil {
		if w.last == nil {
			return nil, nil, err
		}
		if _, e := w.trust.verifyCert(w.last.site.Cert, now); e != nil {
			return nil, nil, fmt.Errorf("own %w", e)
		}
		w.note("advertisement", err)
	}
	key, err := w.keys.wireguardKey(w.last.identity)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) && !errors.Is(err, fs.ErrNotExist) {
			w.note("identity key", err) // the disk does not answer: the devices have the key
			return w.last.site, nil, nil
		}
		return nil, nil, fmt.Errorf("identity key unavailable: %w", err)
	}
	if pub, err := wgPublicKey(key); err != nil || pub != w.last.site.PublicKey {
		return nil, nil, errors.New("the identity key is not that of the advertisement")
	}
	return w.last.site, &key, nil
}

// wgStuckPasses is how often the kernel may refuse to take a peer away before its device goes.
const wgStuckPasses = 3

// configure gives a device its change. What takes something away goes first and by itself, so
// that nothing else can hold it up. When the kernel refuses the rest, the settings and each
// peer are tried alone: refused has the peers that failed. ok is false after any failure:
// the caller must then look at what the kernel has.
func (w *wgWorker) configure(p *wgPlan, c *wgDeviceChange) (refused map[[32]byte]error, ok bool) {
	ok = true
	refused = map[[32]byte]error{}
	alone := func(peers ...wgPeerChange) error {
		return w.dp.Configure(&wgDeviceChange{Name: p.name, Peers: peers})
	}
	var less, more []wgPeerChange
	for _, q := range c.Peers {
		if q.Remove || q.ReplaceIPs && len(q.AllowedIPs) == 0 && q.UpdateOnly {
			less = append(less, q)
		} else {
			more = append(more, q)
		}
	}
	if len(less) > 0 && alone(less...) != nil {
		ok = false
		var last error
		for _, q := range less {
			if err := alone(q); err != nil {
				last = err
			}
		}
		if last != nil && !w.mustGo(p.name, last) {
			return refused, false
		}
		if last == nil {
			delete(w.stuck, p.name)
		}
	} else {
		delete(w.stuck, p.name)
	}
	rest := *c
	rest.Peers = more
	settings := c.PrivateKey != nil || c.ListenPort != nil || c.FwMark != nil
	if !settings && len(more) == 0 {
		return refused, ok
	}
	whole := w.dp.Configure(&rest)
	if whole == nil {
		return refused, ok
	}
	w.reopen = true
	if settings {
		rest.Peers = nil
		if err := w.dp.Configure(&rest); err != nil {
			w.note(p.name+" settings", err)
		}
	}
	for _, q := range more {
		if err := alone(q); err != nil {
			refused[q.PublicKey] = err
		}
	}
	if len(refused) == len(more) && len(more) > 1 {
		w.note(p.name+" peers", whole)
		return refused, false
	}
	for _, set := range []map[netip.Addr]*wgPeerChange{p.peers, p.spare} {
		for id, q := range set {
			if err := refused[q.PublicKey]; err != nil {
				w.note(p.name+" site "+id.String(), err)
			}
		}
	}
	return refused, false
}

// mustGo is called when the kernel does not take away a peer that has no right any more. After
// some passes the device goes instead, with its other peers: it is made again without that
// one. It returns false when the device went.
func (w *wgWorker) mustGo(name string, err error) bool {
	w.noteDP(name+" removal of a peer", err)
	if w.stuck[name]++; w.stuck[name] < wgStuckPasses {
		return true
	}
	slog.Warn("wireguard mesh: the kernel keeps a peer that must go, making the device again", "device", name, "err", err)
	delete(w.stuck, name)
	w.removeDevice(name)
	w.signal()
	return w.devices[name] != 0
}

// removeDevice takes a device and its routes away. One that cannot be removed stays in
// w.devices for the next pass.
func (w *wgWorker) removeDevice(name string) {
	w.unready(name)
	if err := w.dp.DeleteDevice(name); err != nil {
		w.noteDP(name+" removal", err)
		return
	}
	delete(w.devices, name)
	delete(w.seen, name)
	delete(w.stuck, name)
	for route := range w.routes {
		if route.device == name {
			delete(w.routes, route)
		}
	}
}

// unready takes the routes through a VRF's device out of the FIB.
func (w *wgWorker) unready(name string) {
	if v := w.vrfs.lookup(strings.TrimPrefix(name, "wg-")); v != nil && v.mrib != nil {
		v.mrib.wgReady(0, nil)
	}
}

// carry goes on with a device the kernel does not tell about: what worked at the last look
// goes on, as long as BFD or the last handshake vouch for it. Peers that are not in the plan
// any more are removed without having seen that they are there.
func (w *wgWorker) carry(p *wgPlan, v *wgView, now time.Time, active map[string]bool) {
	index, seen := w.devices[p.name], w.seen[p.name]
	link, err := w.sys().link(index)
	if index == 0 || seen == nil || link != nil && link.Name != p.name || err != nil && strings.Contains(err.Error(), "no such network interface") {
		w.unready(p.name)
		delete(w.devices, p.name) // it is made again
		w.devices[p.name] = 0
		return
	}
	planned := map[[32]byte]bool{}
	for _, set := range []map[netip.Addr]*wgPeerChange{p.peers, p.spare} {
		for _, q := range set {
			planned[q.PublicKey] = true
		}
	}
	keep, had := map[netip.Prefix]netip.Addr{}, wgHas(seen)
	view := w.view.Load()
	linked := map[netip.Addr]int{}
	for _, row := range view.paths {
		id, _ := netip.ParseAddr(row.Site)
		q := p.peers[id]
		if row.Device != p.name || q == nil || row.Fingerprint != keyFingerprint(q.PublicKey[:]) {
			continue
		}
		name := p.name + "/" + row.Site
		active[name] = true
		for route := range w.routes {
			if route.device == p.name {
				w.routes[route] = true
			}
		}
		fresh := now.Sub(row.LastHandshake) < 180*time.Second
		if watch, ok := w.watches[name]; ok {
			fresh = w.b.bfd.IsUp(watch.key.peer, watch.key.local, watch.key.iface, false)
		}
		if view.links[p.vrf][id] == index && fresh {
			linked[id] = index
			if asn := view.control[id]; p.vrf == "" && asn != 0 {
				v.control[id] = asn
			}
			for _, prefix := range q.AllowedIPs {
				if had(q.PublicKey, prefix) {
					keep[prefix] = id
				}
			}
		} else if row.State == "up" {
			row.State = "stale"
		}
		row.Problem = "the device cannot be read"
		v.paths = append(v.paths, row)
	}
	v.links[p.vrf] = linked
	if x := w.vrfs.lookup(p.vrf); x != nil && x.mrib != nil {
		x.mrib.wgKeep(index, keep)
	}
	var less []wgPeerChange
	for _, q := range seen.Peers {
		if !planned[q.PublicKey] {
			less = append(less, wgPeerChange{PublicKey: q.PublicKey, Remove: true})
		}
	}
	if len(less) == 0 {
		return
	}
	if err := w.dp.Configure(&wgDeviceChange{Name: p.name, Peers: less}); err != nil {
		if !w.mustGo(p.name, err) {
			delete(v.links, p.vrf)
		}
		return
	}
	left := *seen
	left.Peers = slices.DeleteFunc(slices.Clone(seen.Peers), func(q wgPeerState) bool { return !planned[q.PublicKey] })
	w.seen[p.name] = &left
}

// wgHas answers whether a peer of a device has a prefix.
func wgHas(d *wgDeviceState) func(key [32]byte, p netip.Prefix) bool {
	type owned struct {
		key [32]byte
		p   netip.Prefix
	}
	m := map[owned]bool{}
	for _, q := range d.Peers {
		for _, p := range q.AllowedIPs {
			m[owned{q.PublicKey, p}] = true
		}
	}
	return func(key [32]byte, p netip.Prefix) bool { return m[owned{key, p}] }
}

// wgRouteGone: "ip route del" of a route that went with its device or address.
func wgRouteGone(err error) bool {
	return strings.Contains(err.Error(), "No such process") || strings.Contains(err.Error(), "Cannot find device")
}

// settleOwners leaves each prefix of a device to one peer: the one the kernel has it for, else
// the site with the lowest ID. Two sites with one tunnel address, or one that has another's
// customer prefix as its own address, must not stop the other peers, and a newcomer must not
// take a prefix from the site that uses it. It returns what the others lost.
func (p *wgPlan) settleOwners(d *wgDeviceState) map[netip.Addr][]netip.Prefix {
	owner := map[netip.Prefix]netip.Addr{}
	holds := wgHas(d)
	conflict := false
	ids := slices.SortedFunc(maps.Keys(p.peers), netip.Addr.Compare)
	for _, id := range ids {
		for _, prefix := range p.peers[id].AllowedIPs {
			if old, ok := owner[prefix]; ok && old != id {
				conflict = true
				if !holds(p.peers[id].PublicKey, prefix) {
					continue
				}
			}
			owner[prefix] = id
		}
	}
	if !conflict {
		return nil
	}
	lost := map[netip.Addr][]netip.Prefix{}
	for _, id := range ids {
		q := p.peers[id]
		q.AllowedIPs = slices.DeleteFunc(q.AllowedIPs, func(prefix netip.Prefix) bool {
			if owner[prefix] == id {
				return false
			}
			lost[id] = append(lost[id], prefix)
			return true
		})
	}
	return lost
}

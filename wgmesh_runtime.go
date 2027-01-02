package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"
)

type wgTunnelRoute struct {
	device      string
	table       uint32
	peer, local netip.Addr
}

func (r wgTunnelRoute) apply(sys wgOS, op string) error {
	return sys.run("", "ip", "route", op, wgHost(r.peer), "table", fmt.Sprint(r.table), "dev", r.device, "src", r.local.String(), "proto", "196", "metric", "196")
}

type wgWatch struct {
	key    bfdKey
	cancel func()
}

// All OS changes run in this worker. There is no BGP lock across a kernel call.
type wgWorker struct {
	began      time.Time // first tick, for the stale-site grace
	graceUntil time.Time
	inherited  map[string]map[[32]byte]bool
	watches    map[string]wgWatch
	*wgMesh
	os       wgOS
	dp       wgDataplane
	fence    string // the nftables script that is loaded
	mark     string // the rules the kernel made of it (wgOS.fenceMark); "" = not known
	devices  map[string]int
	routes   map[wgTunnelRoute]bool
	choices  map[string]*wgChoice
	previous []byte
	pathPart []byte // previous without what does not concern any path
	state    wgDiskState
	loaded   bool
	rot      *wgRotation // the rotation in progress; persisted by sequence
	rotHeld  bool        // the next key cannot be announced: do not switch to it
	identity string      // name of the identity key that sequence works with
	last     *wgInForce
	problems map[string]*wgProblem // what fails now (wgmesh_fail.go)
	seen     map[string]*wgDeviceState
	stuck    map[string]int // passes in which a device kept a peer that had to go
	reopen   bool           // the netlink sockets are opened again after an error

	enrolled map[netip.Addr]enrolledPeer // in this pass
	renewed  map[netip.Addr]uint64       // enrolledPeer.Renew as the kernel has it
	called   map[netip.Addr]time.Time    // the answer of an anchor after which we called it
	changed  map[string]wgCall           // devices whose own key has changed
	ctlKeys  map[netip.Addr]wgCut        // the key of each peer in wg-ctl, and when it replaced another
	priv     *secretKey                  // of our devices, for when the key store cannot be read
	told     *Config                     // its warnings were logged
	warnings []string

	// wgmesh_nat_mesh.go; helped and helpless are of this pass, by "DEVICE/SITE"
	helped   map[string]mnPairKey      // peers with a pair in the punching engine
	helpless map[string]string         // peers behind NAT that get no help, and why
	bfdWas   map[string]bool           // BFD was up over the path in use
	offers   map[netip.Addr]mnAnchor   // relays of enrolled anchors, also while their sessions are down
	relayed  map[netip.Addr][]mnDevice // the devices of the sites enrolled here

	paths  wgPathStore              // wgmesh_resume.go
	shaken map[netip.Addr]time.Time // the last handshake of each peer in wg-ctl

	cacheKey   string // what the site cache file holds, without the last-seen times
	cacheSaved time.Time
}

type wgDiskState struct {
	Local    wgVersion
	Highest  map[netip.Addr]wgVersion
	Rotation *wgRotation `json:",omitempty"`
	Identity string      `json:",omitempty"` // name of the key in Local
	Retired  *wgRetired  `json:",omitempty"`
	// Lists has the number of the newest revocation list seen of each root
	Lists map[string]uint64 `json:",omitempty"`
}

// wgRetired is the identity key before the last change. An anchor still takes enrollments
// with it for a while (enrollRetired), as long as the key is in the key store.
type wgRetired struct {
	Name  string
	Key   [32]byte
	Until int64 // Unix time
}

// wgRotation is a key rotation in progress. It is persisted, so a restart neither forgets
// that the next key was announced nor restarts the delay, and a site that has switched
// stays on the new key until its configuration names it as the identity.
type wgRotation struct {
	Next     [32]byte // public key being rotated to
	KeyName  string   // key store names of the next key and its certificate
	CertName string
	Since    time.Time // when the next key was first announced
	Done     bool      // the site has switched
}

func (r *wgRotation) clone() *wgRotation {
	if r == nil {
		return nil
	}
	c := *r
	return &c
}

func newWGWorker(m *wgMesh, now time.Time) *wgWorker {
	return &wgWorker{graceUntil: now.Add(120 * time.Second), inherited: map[string]map[[32]byte]bool{}, watches: map[string]wgWatch{}, wgMesh: m, devices: map[string]int{}, routes: map[wgTunnelRoute]bool{}, choices: map[string]*wgChoice{},
		problems: map[string]*wgProblem{}, seen: map[string]*wgDeviceState{}, stuck: map[string]int{}, renewed: map[netip.Addr]uint64{}, called: map[netip.Addr]time.Time{}, ctlKeys: map[netip.Addr]wgCut{}, changed: map[string]wgCall{},
		bfdWas: map[string]bool{}, relayed: map[netip.Addr][]mnDevice{}}
}

func (m *wgMesh) run(ctx context.Context, done chan struct{}) {
	defer close(done)
	if addr := m.cfg.WGMesh.MetricsListen; addr != "" {
		go m.serveMetrics(ctx, addr)
	}
	w := newWGWorker(m, time.Now())
	defer w.cleanup()
	defer func() { w.stopping(time.Now()) }()
	defer m.startEnrollment(ctx)()
	defer m.nat.start(ctx)()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		w.pass(time.Now())
		var soon <-chan time.Time
		if m.nat.e.changing(time.Now()) {
			soon = time.After(200 * time.Millisecond)
		}
		select {
		case <-soon:
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-ticker.C:
		}
	}
}

// pass is one look at everything: configuration, sites, devices. An error of tick means that
// the mesh must not run: nothing of it stays. All other failures are notes (wgmesh_fail.go).
func (w *wgWorker) pass(now time.Time) {
	m := w.wgMesh
	m.takeConfig(w)
	w.followConfig()
	w.listPass()
	w.certPass(now)
	v := &wgView{control: map[netip.Addr]uint32{}, members: map[netip.Addr]wgMember{}, links: map[string]map[netip.Addr]int{}}
	if err := w.tick(v, now); err != nil {
		v = &wgView{problem: err.Error()}
		if v.problem != m.view.Load().problem {
			slog.Warn("wireguard mesh idle", "reason", v.problem)
		}
		m.enroll.configure(nil, now)
		m.nat.e.configure(nil, now)
		m.nat.set(nil)
		m.setRelay(nil)
		m.exchange(nil, now)
		m.b.syncDirect(nil)
		m.warnExpiry(now)
		w.cleanup()
	}
	v.problems = w.settleProblems(now)
	m.publish(v)
}

func (m *wgMesh) publish(v *wgView) {
	old := m.view.Swap(v)
	m.callNew(old, v)
	if !reflect.DeepEqual(old.pins, v.pins) {
		m.b.mu.Lock()
		m.b.askDiscovery() // an advertisement refused for its key may be good now
		m.b.mu.Unlock()
	}
	sitesChanged := !maps.Equal(old.control, v.control) || !maps.Equal(old.sites, v.sites) || !maps.Equal(old.members, v.members)
	if !sitesChanged && reflect.DeepEqual(old.links, v.links) {
		return
	}
	b := m.b
	b.mu.Lock()
	defer b.mu.Unlock()
	for s := range b.sessions {
		if !sitesChanged || !s.peer.cfg.overlay() {
			continue
		}
		id := s.peer.addr
		if !m.member(id, s.peer.remoteAS()) || old.control[id] != 0 && v.control[id] == 0 {
			if s.conn != nil {
				go s.close()
			}
			continue
		}
		for f := range s.families {
			if !isVPN(f) {
				continue
			}
			b.resendFamily(s, f)
			if s.refresh {
				s.enqueue(encodeRouteRefresh(f))
			}
		}
	}
	for n, d := range b.dests {
		if !isVPN(n.Fam) {
			continue
		}
		for _, p := range slices.Clone(d.paths) {
			if p.src != nil && p.src.peer.cfg.overlay() && !m.vpnPath(p) {
				b.removePathID(n, p.src, p.rid)
			}
		}
		if b.onVPN != nil && d.best != nil && d.best.src != nil && d.best.src.peer.cfg.overlay() {
			b.onVPN(n, d.best)
		}
	}
}

func meshCommand(input string, name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func wgFence(id netip.Addr, vrfs []VRFConfig) string {
	family := "ip"
	if id.Is6() {
		family = "ip6"
	}
	var b strings.Builder
	b.WriteString("add table inet bgprouter_wg\ndelete table inet bgprouter_wg\ntable inet bgprouter_wg {\n")
	b.WriteString("chain forward { type filter hook forward priority -10; policy accept; iifname \"wg-ctl\" drop; oifname \"wg-ctl\" drop; }\n")
	b.WriteString("chain mss { type filter hook forward priority -140; policy accept;\n")
	for _, v := range vrfs {
		if v.WG == nil || v.WG.NoMSSClamp || v.WG.ListenPort == 0 || v.RD == "" {
			continue
		}
		for _, dir := range []string{"iifname", "oifname"} {
			fmt.Fprintf(&b, "%s %q tcp flags syn ", dir, "wg-"+v.Name)
			if v.WG.MSS == 0 {
				b.WriteString("tcp option maxseg size set rt mtu\n")
			} else {
				fmt.Fprintf(&b, "tcp option maxseg size > %d tcp option maxseg size set %d\n", v.WG.MSS, v.WG.MSS)
			}
		}
	}
	b.WriteString("}\n")
	for _, dir := range []string{"input", "output"} {
		iface, addr := "iifname", "daddr"
		if dir == "output" {
			iface, addr = "oifname", "saddr"
		}
		fmt.Fprintf(&b, "chain %s { type filter hook %s priority -10; policy accept;\n", dir, dir)
		for _, port := range []string{"tcp dport 179", "tcp sport 179", "udp dport { 3784, 3785, 4784 }"} {
			fmt.Fprintf(&b, "%s \"wg-ctl\" %s %s %s %s accept\n", iface, family, addr, id, port)
		}
		fmt.Fprintf(&b, "%s \"wg-ctl\" drop\n}\n", iface)
	}
	return b.String() + "}\n"
}

// keepFence loads the nftables table when the configuration wants another one, and when
// somebody has deleted or changed it. The script replaces the table in one transaction, so
// that wg-ctl is never without its rules, and a script that nft refuses leaves the old ones.
// Without a table nothing starts; what runs already goes on, and each pass tries again.
func (w *wgWorker) keepFence() error {
	want := wgFence(w.id, w.cfg.VRFs)
	if w.fence == want {
		mark, err := w.sys().fenceMark()
		if err != nil || mark == w.mark && mark != "" {
			return nil // as it should be, or nothing is known about it
		}
		if mark != "" && w.mark == "" {
			w.mark = mark // it could not be read after it was loaded
			return nil
		}
		w.note("nftables", errors.New("somebody has changed or deleted the table inet bgprouter_wg, loading it again"))
	}
	if err := w.sys().run(want, "nft", "-f", "-"); err != nil {
		if w.fence == "" {
			return err
		}
		w.note("nftables", err)
		return nil
	}
	w.fence = want
	w.mark, _ = w.sys().fenceMark()
	return nil
}

// cleanup removes everything the worker made. What cannot be removed stays in devices, and the
// next pass tries again.
func (w *wgWorker) cleanup() {
	for k, b := range w.watches {
		b.cancel()
		delete(w.watches, k)
	}
	if w.dp == nil && len(w.devices) > 0 {
		dp, err := w.sys().open()
		if err != nil {
			w.note("remove devices", err)
		} else {
			w.dp = dp
		}
	}
	if w.dp != nil {
		for name := range w.devices {
			w.removeDevice(name)
		}
		w.dp.Close()
		w.dp = nil
	}
	if w.fence != "" && len(w.devices) == 0 {
		if err := w.sys().run("", "nft", "delete", "table", "inet", "bgprouter_wg"); err != nil {
			slog.Warn("wireguard mesh: nftables table not removed", "err", err)
		}
		w.fence, w.mark = "", ""
	}
	w.last = nil
	clear(w.routes)
	clear(w.choices)
	clear(w.inherited)
}

func (w *wgWorker) loadState(path string) {
	data, err := readMeshFile(path)
	if err == nil && data != nil {
		err = json.Unmarshal(data, &w.state)
	}
	if err != nil {
		// Our own versions go on rising without it (sequence), and those of the others are in
		// the site cache too.
		w.state = wgDiskState{}
		meshFileDamaged(path, err)
	} else if data != nil {
		w.rot = w.state.Rotation.clone()
		w.b.mu.Lock()
		for id, v := range w.state.Highest {
			cur, ok := w.highest[id]
			if !ok || cur.Epoch < v.Epoch || cur.Epoch == v.Epoch && cur.Seq < v.Seq {
				w.highest[id] = v
			}
		}
		w.b.mu.Unlock()
	}
	w.loaded = true
}

// Store only public key versions. Persist a fresh sequence before publication,
// including after a restart with a clock behind its previous value.
func (w *wgWorker) sequence(path string, s *wgSiteAdvert, now time.Time) error {
	w.b.mu.Lock()
	boundHighest(w.highest, w.view.Load().sites)
	highest := maps.Clone(w.highest)
	w.b.mu.Unlock()
	s.Extra = w.trust.listExtra()
	next := wgDiskState{Local: w.state.Local, Highest: highest, Rotation: w.rot.clone(), Identity: w.identity, Retired: w.state.Retired, Lists: w.trust.listNumbers(w.state.Lists)}
	if next.Local.Key != s.PublicKey {
		if w.state.Identity != "" {
			next.Retired = &wgRetired{w.state.Identity, next.Local.Key, now.Add(enrollRetired).Unix()}
		}
		if next.Local.Epoch++; w.state.Local.Epoch == 0 {
			// Nothing is known of an earlier life of this site. The others may know a key and an
			// epoch of it, which must be older than ours.
			next.Local.Epoch = uint32(max(now.Unix(), 1))
		}
		if next.Local.Epoch == 0 {
			return fmt.Errorf("mesh key epoch exhausted")
		}
		// A site that joined again with new keys begins above what the others remember of it.
		if c, _, _, err := parseCert(s.Cert); err == nil && !c.joined().IsZero() {
			next.Local.Epoch = max(next.Local.Epoch, uint32(c.joined().Unix()))
		}
		next.Local.Key = s.PublicKey
	}
	s.Epoch = next.Local.Epoch
	if s.NextKey != nil {
		s.NextKeyEpoch = s.Epoch + 1
	}
	for i := range s.Endpoints {
		s.Endpoints[i].Seq = next.Local.Seq
	}
	changed := w.previous == nil || !bytes.Equal(w.previous, s.container(false, false))
	if changed {
		next.Local.Seq = max(next.Local.Seq+1, uint64(now.UnixMilli()))
		for i := range s.Endpoints {
			s.Endpoints[i].Seq = next.Local.Seq
		}
	}
	sign, err := w.keys.signingKey(w.cfg.WGMesh.signKeyName())
	if err != nil {
		return fmt.Errorf("signing key unavailable")
	}
	s.sign(sign, w.cfg.WGMesh.tunnelType())
	if _, err := w.trust.acceptSite(s, w.cfg.WGMesh.tunnelType(), now); err != nil {
		return err
	}
	if !reflect.DeepEqual(next, w.state) {
		data, err := json.Marshal(next)
		if err == nil {
			err = w.sys().save(path, data)
		}
		if err != nil {
			return fmt.Errorf("cannot store %s: %w", filepath.Base(path), err)
		}
		w.state = next
	}
	if part := s.pathPart(); !bytes.Equal(w.pathPart, part) { // a renewed certificate moves no tunnel
		w.pathPart = part
		clear(w.choices)
	}
	w.previous = s.container(false, false)
	return nil
}

// tick does one pass. It returns an error only when nothing of the mesh may run: without a
// valid certificate or identity of our own, without a configuration, or at the start, when
// there is nothing yet to keep.
func (w *wgWorker) tick(v *wgView, now time.Time) error {
	dir := filepath.Dir(w.keys.dir)
	if !w.loaded {
		w.loadState(filepath.Join(dir, "wg-mesh-state.json"))
	}
	if !w.paths.loaded {
		w.paths.load(w.pathsFile(), now)
	}
	cachePath := filepath.Join(dir, "wg-site-cache.json")
	if !w.cacheOK {
		w.loadCache(cachePath, now)
	}
	local, key, err := w.advert(filepath.Join(dir, "wg-mesh-state.json"), now)
	if err != nil {
		return err
	}
	if own, err := w.trust.verifyCert(local.Cert, now); err == nil {
		w.own.Store(own)
	}
	w.warnExpiry(now)
	if w.dp == nil || w.reopen {
		switch dp, err := w.sys().open(); {
		case err == nil:
			if w.dp != nil {
				w.dp.Close()
			}
			w.dp, w.reopen = dp, false
		case w.dp == nil:
			return err
		default:
			w.note("netlink", err)
		}
	}
	if err := w.keepFence(); err != nil {
		return err
	}
	v.sites = w.exchange(local, now)
	if err := w.paths.keep(w.pathsFile(), w.sys().save, now, false); err != nil {
		w.note("wg-paths.json", err)
	}
	if err := w.saveCache(cachePath, now); err != nil {
		w.note("wg-site-cache.json", err)
	}
	if w.began.IsZero() {
		w.began = now
	}
	w.keepSites(v.sites, w.began, now, w.b.directUp)
	w.enrollPass(v, local, key, now)
	w.b.syncDirect(append(w.anchorWanted(w.enrolled), w.directWanted(v.sites, w.enrolled, local)...))
	plans := w.plans(local, v.sites, w.enrolled)
	w.setMembers(v, plans[0])
	w.natPass(plans, v, local, now)
	w.relayPass(v, local, now)
	for route := range w.routes {
		w.routes[route] = false
	}
	active := map[string]bool{}
	planned := map[string]bool{}
	// the control tunnels last: they go where BFD is up in the VRFs' tunnels
	for _, p := range append(slices.Clone(plans[1:]), plans[0]) {
		planned[p.name] = true
		w.apply(p, v, local, key, now, active)
	}
	for name := range w.devices {
		if !planned[name] { // its VRF or its overlay is gone from the configuration
			w.removeDevice(name)
		}
	}
	for k, b := range w.watches {
		if !active[k] {
			b.cancel()
			delete(w.watches, k)
		}
	}
	for k := range w.choices {
		if !active[k] {
			delete(w.choices, k)
		}
	}
	for route, used := range w.routes {
		if !used {
			if err := route.apply(w.sys(), "del"); err != nil && !wgRouteGone(err) {
				w.note("remove route "+route.device+" "+route.peer.String(), err)
				continue
			}
			delete(w.routes, route)
		}
	}
	return nil
}

func (w *wgWorker) ensureHost(route wgTunnelRoute) error {
	if _, ok := w.routes[route]; !ok {
		if err := route.apply(w.sys(), "replace"); err != nil {
			return err
		}
	}
	w.routes[route] = true
	return nil
}

func wgHost(id netip.Addr) string { return netip.PrefixFrom(id, id.BitLen()).String() }

// apply brings one device in line with its plan. What fails is noted and concerns only this
// device or one of its peers. Whatever fails, the peers that are no longer in the plan lose
// their AllowedIPs, and a route is in the FIB only while the kernel has its AllowedIP.
func (w *wgWorker) apply(p *wgPlan, v *wgView, local *wgSiteAdvert, priv *secretKey, now time.Time, active map[string]bool) {
	made := w.dp.CreateDevice(p.name)
	if made != nil {
		w.noteDP(p.name, made)
	}
	d, err := w.dp.Device(p.name)
	if err != nil {
		if made == nil { // otherwise that says why: another interface has the name
			w.noteDP(p.name, err)
		}
		w.carry(p, v, now, active)
		return
	}
	known := w.devices[p.name] == d.Index
	if made != nil && !known {
		w.unready(p.name) // not ours, or not marked as ours
		return
	}
	if !known {
		w.devices[p.name] = d.Index // from now on it is ours to remove
	}
	link, err := w.sys().link(d.Index)
	if err != nil {
		w.note(p.name+" link", err)
		if !known {
			w.unready(p.name)
			delete(w.devices, p.name)
			w.devices[p.name] = 0 // set up next time
			return
		}
	}
	outside := false
	if !known || link != nil && (link.Flags&net.FlagUp == 0 || link.MTU != p.mtu) || w.sys().master(p.name) != p.vrf {
		if !known && w.seen[p.name] == nil && now.Before(w.graceUntil) && d.PublicKey == local.PublicKey {
			keys := map[[32]byte]bool{}
			for _, peer := range d.Peers {
				keys[peer.PublicKey] = true
			}
			w.inherited[p.name] = keys
		}
		for route := range w.routes {
			if route.device == p.name {
				delete(w.routes, route)
			}
		}
		if err := w.dp.SetLink(p.name, p.master, p.mtu); err != nil {
			w.noteDP(p.name, err)
			if w.sys().master(p.name) != p.vrf {
				// the customers' packets would go through another table: nobody may send any
				outside = true
				for _, q := range p.peers {
					q.AllowedIPs = nil
				}
			}
		}
	}
	w.seen[p.name] = d
	if p.vrf == "" {
		w.placeID()
	}
	if p.address.IsValid() && !slices.Contains(w.sys().addresses(p.name), p.address.Addr()) {
		if err := w.sys().addAddress(p.name, p.address); err != nil {
			w.note(p.name+" address", err)
		}
	}
	old := map[[32]byte]wgPeerState{}
	for _, q := range d.Peers {
		old[q.PublicKey] = q
	}
	lost := p.settleOwners(d)
	for id, prefixes := range lost {
		w.note(p.name+" site "+id.String(), fmt.Errorf("another site has %v too", prefixes))
	}
	v.links[p.vrf] = map[netip.Addr]int{}
	// A next key that has completed a handshake more recently than the current key has
	// taken over: the site switched. Move the AllowedIPs to it on the next tick instead of
	// waiting for an advertisement, which may never come when the anchors are gone.
	for id, key := range p.switched(old) {
		if c, ok := w.cut[wgTunnel{p.name, id}]; ok && now.Sub(c.at) < wgFlip {
			continue // two that have its keys must not move the tunnel at every pass
		}
		w.cut[wgTunnel{p.name, id}] = wgCut{key, now}
		msg := "wireguard mesh: site switched to its next key"
		if r := v.sites[id]; r != nil && r.site.PublicKey == key {
			msg = "wireguard mesh: site went back to the key before"
		}
		slog.Info(msg, "site", id, "device", p.name)
		w.signal()
	}
	if p.vrf == "" {
		w.enrollHeard(p, old, now)
	}
	type peerRow struct {
		id, remote netip.Addr
		up         bool
		rekeying   bool // up only because the tunnel gets the time for a handshake with a new key
		wgPathStatus
	}
	var rows []*peerRow
	var pokes [][32]byte
	for id, q := range p.peers {
		r := v.sites[id]
		if r == nil { // enrolled, and not advertised yet
			r = &wgLearned{site: &wgSiteAdvert{}}
		}
		port, remote := w.remotePort(p, r.site)
		opts := w.cfg.WGMesh.choices(local, r.site, port)
		name := p.name + "/" + id.String()
		row := &peerRow{id: id, remote: remote, wgPathStatus: wgPathStatus{Site: id.String(), Device: p.name, VRF: p.vrf, Fingerprint: keyFingerprint(q.PublicKey[:]), Epoch: r.site.Epoch, State: "no common endpoint", Stale: r.stale}}
		if sp := p.spare[id]; sp != nil && r.site.NextKey != nil && sp.PublicKey == *r.site.NextKey {
			row.NextKey = keyFingerprint(sp.PublicKey[:])
		}
		own, calls, why := w.pathByEnrollment(p, id, local, r.site, len(opts) > 0)
		_, helped := w.helped[name]
		if s := w.helpless[name]; s != "" {
			why = s
		}
		if len(opts) == 0 && !own.IsValid() && !calls && !helped {
			row.State = why
			delete(p.peers, id)
			delete(p.spare, id)
			v.paths = append(v.paths, row.wgPathStatus)
			continue
		}
		rows = append(rows, row)
		active[name] = true
		state := old[q.PublicKey]
		conflict := remote.IsValid() && slices.Contains(lost[id], netip.PrefixFrom(remote, remote.BitLen()))
		mine := p.vrf != "" && remote.IsValid() && p.address.IsValid() && remote == p.address.Addr()
		var sense wgSense
		if p.vrf != "" && !conflict && !mine && w.b.bfd != nil && p.address.IsValid() && remote.IsValid() && remote.Is4() == p.address.Addr().Is4() && !w.vrfs.byName[p.vrf].cfg.WG.NoBFD {
			k := bfdKey{peer: remote, local: p.address.Addr(), iface: p.name}
			watch, ok := w.watches[name]
			if !ok || watch.key != k {
				if ok {
					watch.cancel()
				}
				w.watches[name] = wgWatch{key: k, cancel: w.b.bfd.Watch(k.peer, k.local, k.iface, false, "", func(bool) { w.signal() })}
			}
			sense.bfd = true
			sense.up, sense.detect = w.b.bfd.pathState(k)
		} else if watch, ok := w.watches[name]; ok {
			watch.cancel()
			delete(w.watches, name)
		}
		var ch *wgChoice
		var ep netip.AddrPort
		var up bool
		if helped {
			ch, ep, up, row.NAT = w.natPath(name, p, id, state, sense, now)
		} else if own.IsValid() || calls { // no choice: the address that it enrolled us at, or it calls us
			ch = &wgChoice{fixed: true}
			w.choices[name] = ch
			if ep = own; !ep.IsValid() && !state.Endpoint.IsValid() {
				ep = w.paths.last(name, q.PublicKey, now) // it need not wait for the site's call
			}
			up = !state.LastHandshake.IsZero() && now.Sub(state.LastHandshake) < wgFresh && (!sense.bfd || sense.up)
		} else {
			if state.LastHandshake.IsZero() {
				sense.last = w.paths.last(name, q.PublicKey, now)
			}
			ch, ep, up = wgChoose(w.choices, w.cfg.WGMesh, p.name, id.String(), opts, state, sense, now)
		}
		if ch.poke {
			pokes = append(pokes, q.PublicKey)
			if !ch.probing {
				slog.Info("wireguard mesh: path changed", "site", id, "device", p.name, "endpoint", ep, "reason", ch.why)
			}
		}
		q.Endpoint = ep
		if sp := p.spare[id]; sp != nil {
			sp.Endpoint = ep
		}
		if !ep.IsValid() {
			ep = state.Endpoint // where it called from
		}
		row.Endpoint, row.AllowedIPs, row.LastHandshake, row.RxBytes, row.TxBytes = wgEndpointText(ep), q.AllowedIPs, state.LastHandshake, state.RxBytes, state.TxBytes
		row.NextProbe, row.Backoff, row.Result = ch.next, ch.backoff, ch.result
		row.State = "waiting"
		if sense.bfd && !sense.up {
			row.State = "bfd down"
		}
		if conflict { // BFD would talk to the other site
			row.State, row.Problem = "address conflict", "another site has the tunnel address "+remote.String()+" too"
			up = false
		}
		if mine { // everything to the site would stay here
			row.State, row.Problem, up = "address conflict", "this router has the tunnel address "+remote.String()+" too", false
		}
		if outside {
			row.State, row.Problem, up = "device not in its VRF", "the device is not in vrf "+p.vrf, false
		}
		if up && !helped && (ch.fixed || !ch.worked.IsZero()) {
			w.paths.works(name, p.name, id, q.PublicKey, state.Endpoint, now)
		}
		if p.vrf == "" {
			w.heardAgain(id, state.LastHandshake, now)
			row.rekeying = w.rekeying(id, q.PublicKey, up, now)
			up = up || row.rekeying
		}
		row.up = up
	}
	if now.Before(w.graceUntil) {
		p.inherited = w.inherited[p.name]
	}
	refused := map[[32]byte]error{}
	have := func(key [32]byte, _ netip.Prefix) bool { return true }
	change, err := p.diff(d, priv, local.PublicKey)
	if err != nil {
		w.note(p.name, err) // settleOwners has left nothing for it to complain about
		change = nil
		have = wgHas(d)
	}
	if change != nil {
		if p.vrf != "" {
			keep, had := map[netip.Prefix]netip.Addr{}, wgHas(d)
			for id, q := range p.peers {
				for _, prefix := range q.AllowedIPs {
					if had(q.PublicKey, prefix) {
						keep[prefix] = id
					}
				}
			}
			if v := w.vrfs.lookup(p.vrf); v != nil && v.mrib != nil {
				v.mrib.wgKeep(d.Index, keep)
			}
		}
		var ok bool
		if refused, ok = w.configure(p, change); !ok {
			if w.devices[p.name] == 0 { // it had to go
				delete(v.links, p.vrf)
				return
			}
			now, err := w.dp.Device(p.name)
			if err != nil {
				w.noteDP(p.name, err)
				now = &wgDeviceState{}
				for _, q := range d.Peers {
					// what no message has touched is as it was
					if !slices.ContainsFunc(change.Peers, func(c wgPeerChange) bool { return c.PublicKey == q.PublicKey }) {
						now.Peers = append(now.Peers, q)
					}
				}
			} else {
				w.seen[p.name] = now
			}
			have = wgHas(now)
		}
	}
	if change != nil && change.PrivateKey != nil && d.HasKey {
		w.changed[p.name] = wgCall{now, w.changed[p.name].last} // when it fails, it does so at every pass
	}
	w.poke(p, append(pokes, w.callAll(p, old, now)...))
	allowed := map[netip.Prefix]netip.Addr{}
	for _, row := range rows {
		q := p.peers[row.id]
		if err := refused[q.PublicKey]; err != nil {
			row.Problem = err.Error()
		}
		if row.remote.IsValid() && p.address.IsValid() && p.address.Addr().Is4() == row.remote.Is4() && !p.address.Contains(row.remote) && row.State != "address conflict" {
			route := wgTunnelRoute{device: p.name, table: w.vrfs.byName[p.vrf].p.table, peer: row.remote, local: p.address.Addr()}
			if err := w.ensureHost(route); err != nil { // BFD tells whether the peer is reached without it
				w.note(p.name+" route to "+row.remote.String(), err)
				row.Problem = err.Error()
			}
		}
		// An enrolled site has its route before its first handshake was seen here: its call
		// must be answered through the tunnel.
		if e, enrolled := w.enrolled[row.id]; p.vrf == "" && (row.up || enrolled) {
			if !have(q.PublicKey, netip.PrefixFrom(row.id, row.id.BitLen())) || refused[q.PublicKey] != nil {
				row.up = false
			} else if err := w.ensureHost(wgTunnelRoute{device: "wg-ctl", table: rtTableMain, peer: row.id, local: w.id}); err != nil {
				w.note(p.name+" route to "+row.id.String(), err)
				row.Problem, row.up = err.Error(), false
			} else if enrolled {
				w.renewed[row.id] = e.Renew
				kept := !row.LastHandshake.IsZero() && now.Sub(row.LastHandshake) < wgFresh && !p.renew[q.PublicKey]
				w.enroll.installed(row.id, e.Renew, kept)
			}
		}
		if row.up {
			if !row.rekeying {
				row.State = "up"
			}
			v.links[p.vrf][row.id] = d.Index
			if p.vrf == "" {
				v.control[row.id] = v.members[row.id].ASN
			}
			for _, prefix := range q.AllowedIPs {
				if have(q.PublicKey, prefix) {
					allowed[prefix] = row.id
				}
			}
		} else if !row.LastHandshake.IsZero() && row.State == "waiting" {
			row.State = "stale"
		}
		v.paths = append(v.paths, row.wgPathStatus)
	}
	if v := w.vrfs.lookup(p.vrf); v != nil && v.mrib != nil {
		v.mrib.wgReady(d.Index, allowed)
	}
}

// wgRekey is the time that a control tunnel gets for its first handshake after a change of the
// site's key. WireGuard repeats an unanswered one every 5 seconds.
const wgRekey = 30 * time.Second

// wgFlip is the shortest time between two changes of the key that a tunnel uses for a site.
const wgFlip = 10 * time.Second

// wgCall is a change of a device's own key, and when its peers were called last because of it.
type wgCall struct{ at, last time.Time }

// callAll lists the peers of a device that have to hear that our key has changed. The kernel
// says nothing: it makes a handshake with the next packet, and until then what the others
// send to the old key is lost. A call within 5 seconds of a handshake that the kernel has
// begun before is not sent, so those who did not answer are called again.
func (w *wgWorker) callAll(p *wgPlan, old map[[32]byte]wgPeerState, now time.Time) (keys [][32]byte) {
	c, ok := w.changed[p.name]
	switch {
	case !ok:
		return nil
	case now.Sub(c.at) >= wgRekey: // from here on the keepalives do it
		delete(w.changed, p.name)
		return nil
	case now.Sub(c.last) < 5*time.Second:
		return nil
	}
	for _, peers := range []map[netip.Addr]*wgPeerChange{p.peers, p.spare} {
		for _, q := range peers {
			if !old[q.PublicKey].LastHandshake.After(c.at) {
				keys = append(keys, q.PublicKey)
			}
		}
	}
	c.last = now
	w.changed[p.name] = c
	return keys
}

// rekeying tells whether a control tunnel that worked has a new key and may still be on its
// way to the first handshake with it. Meanwhile the BGP session in it stays.
func (w *wgWorker) rekeying(id netip.Addr, key [32]byte, up bool, now time.Time) bool {
	k, ok := w.ctlKeys[id]
	if !ok {
		k.key = key
	}
	if k.key != key {
		k = wgCut{key, now}
	}
	if up {
		k.at = time.Time{}
	}
	w.ctlKeys[id] = k
	return !up && !k.at.IsZero() && now.Sub(k.at) < wgRekey && w.view.Load().control[id] != 0
}

// poke makes peers send a keepalive now, over the endpoint they just got: the kernel does so
// when the interval changes from 0.
func (w *wgWorker) poke(p *wgPlan, keys [][32]byte) {
	if len(keys) == 0 {
		return
	}
	if err := w.dp.Configure(wgPoke(p.name, p.keepalive, keys)); err != nil {
		w.noteDP(p.name+" keepalive", err)
	}
}

func wgPoke(device string, keepalive int, keys [][32]byte) *wgDeviceChange {
	off := 0
	c := &wgDeviceChange{Name: device}
	for _, key := range keys {
		c.Peers = append(c.Peers, wgPeerChange{PublicKey: key, UpdateOnly: true, Keepalive: &off},
			wgPeerChange{PublicKey: key, UpdateOnly: true, Keepalive: &keepalive})
	}
	return c
}

// A selected VPN route cannot reach the FIB until the kernel has accepted
// the corresponding AllowedIP for this exact peer and device generation.
func (m *MainRIB) wgReady(index int, owners map[netip.Prefix]netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.wgIndex, m.wgAllowed = index, owners
	for prefix, r := range m.selSet["bgp"] {
		if r.Encap == "wireguard" {
			m.syncFIB(m.table[prefix], prefix, r)
		}
	}
}

// wgKeep takes back the routes whose AllowedIP is about to go: only what the kernel has
// now and keeps stays in the FIB.
func (m *MainRIB) wgKeep(index int, keep map[netip.Prefix]netip.Addr) {
	m.mu.Lock()
	owners := map[netip.Prefix]netip.Addr{}
	if m.wgIndex == index {
		for p, id := range m.wgAllowed {
			if keep[p] == id {
				owners[p] = id
			}
		}
	}
	same := m.wgIndex == index && len(owners) == len(m.wgAllowed)
	m.mu.Unlock()
	if !same {
		m.wgReady(index, owners)
	}
}

// reconfigure hands the worker a new configuration. It compares what it wants with what
// the kernel has, so tunnels and peers the change does not concern are left alone.
func (m *wgMesh) reconfigure(c *Config, keys *keyStore) {
	m.next.Store(&wgNext{c, c.WGMesh.trustFor(keys)})
	m.signal()
}

// takeConfig switches the worker to a configuration handed to reconfigure.
func (m *wgMesh) takeConfig(w *wgWorker) {
	n := m.next.Swap(nil)
	if n == nil {
		return
	}
	m.b.mu.Lock()
	n.trust.keepLists(m.trust.Lists)
	trust := !reflect.DeepEqual(m.trust, n.trust)
	m.cfg, m.trust = n.cfg, n.trust
	if trust {
		m.b.askDiscovery() // what the old trust refused may be good now
	}
	m.b.mu.Unlock()
	for _, v := range m.vrfs.list() {
		if v.cfg.WG != nil && v.mrib != nil {
			v.mrib.mu.Lock()
			if !slices.Contains(v.mrib.subs, m.wake) {
				v.mrib.subs = append(v.mrib.subs, m.wake)
			}
			v.mrib.mu.Unlock()
		}
	}
}

type wgNext struct {
	cfg   *Config
	trust meshTrust
}

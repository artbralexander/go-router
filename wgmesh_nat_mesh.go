package main

// Relay and hole punching in the running mesh (docs/wg-mesh-internals.md, "Sites behind
// NAT"): which peers need help, what the engines get from the worker, the site's raw socket, and
// what the operator sees. The engines are in wgmesh_punch.go and wgmesh_relay.go.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	wgNoOffer = "no direct path: both sites are behind NAT, and no anchor offers a relay"
	wgNATOff  = "no direct path: both sites are behind NAT, and \"no nat-traversal\" is configured"
	wgNoNeed  = "no direct path: both sites are behind NAT, and nothing needs this one without \"direct-peering\" at both"
)

// natSite is a site's side: the engine, and the raw socket on the ports of its devices.
type natSite struct {
	e    *mnPunch
	kick chan struct{}

	mu     sync.Mutex
	want   *natSocket // nil: no pair needs one
	err    string     // why there is no socket
	raw    *mnRaw
	device string
	mark   uint32
}

type natSocket struct {
	device string
	mark   uint32
}

func newNATSite(wake func()) *natSite {
	n := &natSite{kick: make(chan struct{}, 1)}
	n.e = newMNPunch(n.send)
	n.e.wake = wake
	return n
}

func (n *natSite) send(port uint16, to netip.AddrPort, b []byte) {
	n.mu.Lock()
	raw := n.raw
	n.mu.Unlock()
	if raw != nil {
		if err := raw.send(port, to, b); err != nil {
			slog.Debug("wireguard mesh: message to a relay or site not sent", "to", to, "err", err)
		}
	}
}

func (n *natSite) problem() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.err
}

// set says which socket is needed.
func (n *natSite) set(s *natSocket) {
	n.mu.Lock()
	n.want = s
	n.mu.Unlock()
	n.look()
}

func (n *natSite) look() {
	select {
	case n.kick <- struct{}{}:
	default:
	}
}

func (n *natSite) run(ctx context.Context) {
	defer n.closeRaw()
	var heard []mnKeyID
	var tried time.Time
	t := time.NewTimer(0)
	defer t.Stop()
	for {
		now := time.Now()
		n.mu.Lock()
		want, raw := n.want, n.raw
		same := want != nil && raw != nil && *want == natSocket{n.device, n.mark}
		n.mu.Unlock()
		if raw != nil && !same {
			n.closeRaw()
			raw, heard, tried = nil, nil, time.Time{}
		}
		if want != nil && raw == nil && now.Sub(tried) >= 5*time.Second {
			tried, heard = now, nil
			raw = n.open(*want)
		}
		next := now.Add(time.Second)
		if raw != nil {
			if ids := n.e.keyIDs(); heard == nil || !slices.Equal(ids, heard) {
				if err := raw.hear(ids); err != nil {
					slog.Warn("wireguard mesh: hole punching", "err", err)
				} else if heard = ids; heard == nil {
					heard = []mnKeyID{}
				}
			}
			next = n.e.tick(now)
		}
		t.Reset(max(time.Until(next), 10*time.Millisecond))
		select {
		case <-ctx.Done():
			return
		case <-n.kick:
		case <-t.C:
		}
	}
}

func (n *natSite) open(want natSocket) *mnRaw {
	raw, err := openMNRaw(want.device, want.mark)
	n.mu.Lock()
	defer n.mu.Unlock()
	if err != nil {
		if n.err != err.Error() {
			slog.Warn("wireguard mesh: no socket for relay and hole punching", "err", err)
		}
		n.err = err.Error()
		return nil
	}
	n.raw, n.device, n.mark, n.err = raw, want.device, want.mark, ""
	go raw.serve(func(port uint16, from netip.AddrPort, b []byte) bool {
		good := n.e.input(port, from, b, time.Now())
		if good {
			n.look()
		}
		return good
	})
	return raw
}

func (n *natSite) closeRaw() {
	n.mu.Lock()
	raw := n.raw
	n.raw = nil
	n.mu.Unlock()
	if raw != nil {
		raw.Close()
	}
}

// start runs the site's side until the result is called.
func (n *natSite) start(ctx context.Context) func() {
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		n.run(ctx)
	}()
	return func() {
		cancel()
		<-done
	}
}

// ---------------------------------------------------------------- worker

// remotePort is the listen port of a site's device that belongs to p.
func (w *wgWorker) remotePort(p *wgPlan, site *wgSiteAdvert) (port uint16, addr netip.Addr) {
	if p.vrf == "" {
		return site.Port, netip.Addr{}
	}
	entry, _ := wgRemoteVRF(site, w.vrfs.byName[p.vrf].p.importRT)
	return entry.Port, entry.TunnelAddr.Addr()
}

// natPass gives the engine the peers that no path leads to but one that an anchor helps to,
// and notes for the others behind NAT why they have none.
func (w *wgWorker) natPass(plans []*wgPlan, v *wgView, local *wgSiteAdvert, now time.Time) {
	c := w.cfg.WGMesh
	w.helped = map[string]mnPairKey{}
	w.helpless = map[string]string{}
	pub := [32]byte{}
	if w.priv != nil {
		pub, _ = wgPublicKey(*w.priv)
	}
	conf := &mnSiteConf{ID: w.id, Pub: local.PublicKey, RelayOnly: c.NATRelayOnly}
	// An anchor's session may end while its relay works, so its last word counts until it says
	// something else. Whether the relay lives is for the engine to find out.
	was := w.offers
	w.offers = map[netip.Addr]mnAnchor{}
	for id, e := range w.enrolled {
		if !e.Client {
			continue
		}
		r := v.sites[id]
		if r == nil || r.site.Epoch == 0 { // known from its enrollment only
			if a, ok := was[id]; ok && a.Key == e.Key {
				w.offers[id] = a
				conf.Anchors = append(conf.Anchors, a)
			}
			continue
		}
		if r.site.Relay == nil || r.site.Relay.Port == 0 {
			continue
		}
		at := e.Endpoint.Addr()
		for _, ep := range r.site.Endpoints { // it listens at the address that it advertises
			if ep.Addr.IsValid() && ep.Addr.Is4() == at.Is4() {
				at = ep.Addr
			}
		}
		w.offers[id] = mnAnchor{ID: id, Key: e.Key, Addr: netip.AddrPortFrom(at, r.site.Relay.Port)}
		conf.Anchors = append(conf.Anchors, w.offers[id])
	}
	for _, p := range plans {
		for id, q := range p.peers {
			r := v.sites[id]
			if r == nil {
				continue
			}
			port, _ := w.remotePort(p, r.site)
			if len(c.choices(local, r.site, port)) > 0 {
				continue
			}
			name := p.name + "/" + id.String()
			own, calls, why := w.pathByEnrollment(p, id, local, r.site, false)
			if own.IsValid() || calls || why != wgNoOffer {
				continue
			}
			pc := mnPairConf{Device: p.name, Port: uint16(p.port), Peer: id, PeerKey: q.PublicKey, PeerPort: port}
			switch {
			case c.NATOff:
				why = wgNATOff
			case p.vrf == "" && (local.Direct == nil || r.site.Direct == nil):
				why = wgNoNeed
			case len(conf.Anchors) == 0 && !w.nat.e.punchedNow(pc.key()): // a direct path needs no anchor
			case w.priv == nil || pub != local.PublicKey:
				why = "the identity key cannot be read"
			default:
				conf.Pairs = append(conf.Pairs, pc)
				w.helped[name] = pc.key()
				continue
			}
			w.helpless[name] = why
		}
	}
	if len(conf.Pairs) == 0 {
		w.nat.e.configure(nil, now)
		w.nat.set(nil)
		return
	}
	conf.Priv = *w.priv
	if c.SourceInterface != "" {
		for _, a := range w.sys().addresses(c.SourceInterface) {
			if a.IsGlobalUnicast() && a.Zone() == "" {
				conf.Local = append(conf.Local, a.Unmap())
			}
		}
	}
	w.nat.e.configure(conf, now)
	w.nat.set(&natSocket{c.VRF, w.underlay.Load()})
	if s := w.nat.problem(); s != "" {
		w.note("relay and hole punching", errors.New(s))
	}
}

// natPath is wgChoose for a peer that an anchor helps with. The engine changes the endpoint
// only when a path works.
func (w *wgWorker) natPath(name string, p *wgPlan, id netip.Addr, state wgPeerState, sense wgSense, now time.Time) (ch *wgChoice, ep netip.AddrPort, up bool, st *punchStatus) {
	ch = &wgChoice{fixed: true}
	w.choices[name] = ch
	key := w.helped[name]
	e := w.nat.e
	e.observe(key, state, now)
	switch {
	case !sense.bfd:
		delete(w.bfdWas, name)
	case sense.up:
		w.bfdWas[name] = true
	case w.bfdWas[name] && e.lost(p.name, id, "BFD is down", now):
		delete(w.bfdWas, name) // said once
		w.nat.look()
	}
	fresh := !state.LastHandshake.IsZero() && now.Sub(state.LastHandshake) < wgFresh
	at := e.endpoint(key, now)
	if ep = at.Addr; at.Wait && !fresh {
		ep = netip.AddrPort{}
	}
	ch.poke = ep.IsValid() && netip.AddrPortFrom(state.Endpoint.Addr().Unmap(), state.Endpoint.Port()) != ep
	ch.probing = true // the engine has said what changed
	return ch, ep, fresh && (!sense.bfd || sense.up), e.pair(key, now)
}

// relayPass tells the relay of an anchor who may use it: the sites that are enrolled here and
// whose certificates are valid now, with the devices that they advertise. A site keeps its
// devices while its session is down, as its tunnels go on, too.
func (w *wgWorker) relayPass(v *wgView, local *wgSiteAdvert, now time.Time) {
	if local.Relay == nil || w.priv == nil || w.cfg.WGMesh.Relay == nil {
		w.setRelay(nil)
		clear(w.relayed)
		return
	}
	if pub, err := wgPublicKey(*w.priv); err != nil || pub != local.PublicKey {
		return // the identity is about to change: what runs goes on
	}
	rc := w.cfg.WGMesh.Relay
	first, count := rc.ports()
	conf := &mnRelayConf{Priv: *w.priv, Pub: local.PublicKey, FirstPort: uint16(first), Ports: count, Forward: !rc.RendezvousOnly, Limits: rc.limits(), VRF: w.cfg.WGMesh.VRF}
	for _, ep := range local.Endpoints {
		if ep.Addr.IsValid() {
			conf.Addrs = append(conf.Addrs, ep.Addr)
		}
	}
	for id, e := range w.enrolled {
		if e.Client || !w.trust.holds(e.Cert, now) {
			continue
		}
		if r := v.sites[id]; r != nil {
			w.relayed[id] = mnDevices(r.site)
		}
		if d := w.relayed[id]; len(d) > 0 {
			conf.Sites = append(conf.Sites, mnRelaySite{ID: id, Key: e.Key, Devices: d})
		}
	}
	for id := range w.relayed {
		if _, ok := w.enrolled[id]; !ok {
			delete(w.relayed, id)
		}
	}
	slices.SortFunc(conf.Sites, func(a, b mnRelaySite) int { return a.ID.Compare(b.ID) })
	w.setRelay(conf)
}

func mnDevices(s *wgSiteAdvert) []mnDevice {
	out := []mnDevice{{Port: s.Port, Groups: []uint64{mnControl}}}
	for _, e := range s.VRFs {
		if e.Port != 0 && !slices.ContainsFunc(out, func(d mnDevice) bool { return d.Port == e.Port }) {
			out = append(out, mnDevice{Port: e.Port, Groups: []uint64{mnOverlay}})
		}
	}
	return out
}

// ---------------------------------------------------------------- show and metrics

func (c *cliCtx) showNATPath(n *punchStatus, now time.Time) {
	since := func(t time.Time) string { return now.Sub(t).Round(time.Second).String() }
	switch n.Path {
	case "punched":
		fmt.Fprintf(c.out, "    Hole punched: direct since %s\n", since(n.Since))
	case "relay":
		fmt.Fprintf(c.out, "    Relayed by anchor %s since %s: its operator sees how much is sent and when, not what\n", n.Anchor, since(n.Since))
	default:
		fmt.Fprintf(c.out, "    No path yet: %s\n", n.Result)
	}
	if n.Path == "relay" {
		switch {
		case n.Trying:
			fmt.Fprintf(c.out, "    Hole punching: trying now, attempt %d\n", n.Attempts)
		case n.Result == "":
			fmt.Fprintf(c.out, "    Hole punching: not tried yet\n")
		default:
			fmt.Fprintf(c.out, "    Hole punching: %s", n.Result)
			if n.Attempts > 0 {
				fmt.Fprintf(c.out, ", %d attempts, %d worked", n.Attempts, n.Successes)
			}
			if !n.NextTry.IsZero() {
				fmt.Fprintf(c.out, ", next try in %s", max(0, n.NextTry.Sub(now)).Round(time.Second))
			}
			fmt.Fprintln(c.out)
		}
	}
	if n.Public.IsValid() {
		other := ""
		if n.PeerNATVaries {
			other = "; the other site's gives another port per destination"
		}
		fmt.Fprintf(c.out, "    Our public address %s, our NAT: %s%s\n", n.Public, n.NAT, other)
	}
}

func (c *cliCtx) showWGRelay() error {
	var st wgRelayStatus
	if err := c.get("/api/wgmesh/relay", &st); err != nil {
		return err
	}
	if !st.Configured {
		fmt.Fprintln(c.out, "WireGuard mesh relay: not configured. An anchor with \"relay\" connects sites that are both behind NAT.")
		return nil
	}
	state := "running"
	if !st.Running {
		state = "not running"
	} else if !st.Forward {
		state = "running, for hole punching only: nothing is forwarded"
	}
	fmt.Fprintf(c.out, "WireGuard mesh relay: %s\n", state)
	if st.Problem != "" {
		fmt.Fprintf(c.out, "  %s\n", st.Problem)
	}
	fmt.Fprintf(c.out, "  UDP ports %d-%d, the sites register at the first\n", st.FirstPort, st.FirstPort+st.Ports-1)
	if l := st.Limits; l != nil {
		fmt.Fprintf(c.out, "  Limits in kbit/s: total %.0f, site %.0f, pair %.0f; pairs: total %d, site %d\n", l.TotalBytes/125, l.SiteBytes/125, l.PairBytes/125, l.Pairs, l.SitePairs)
	}
	if !st.Running {
		return nil
	}
	fmt.Fprintf(c.out, "  %d sites may use it, %d pairs, %d packets and %d octets forwarded\n", st.Sites, len(st.Pairs), st.Packets, st.Bytes)
	for _, p := range st.Pairs {
		seen := func(a netip.AddrPort) string {
			if !a.IsValid() {
				return "not registered"
			}
			return a.String()
		}
		fmt.Fprintf(c.out, "  %s port %d (%s) and %s port %d (%s): %s\n", p.SiteA, p.PortA, seen(p.SeenA), p.SiteB, p.PortB, seen(p.SeenB), p.State)
		fmt.Fprintf(c.out, "    Octets %d and %d, %d packets dropped by a rate limit\n", p.BytesAB, p.BytesBA, p.Dropped)
	}
	var counts []string
	for _, k := range sortedKeys(st.Counts) {
		counts = append(counts, fmt.Sprintf("%s %d", k, st.Counts[k]))
	}
	if len(counts) > 0 {
		fmt.Fprintf(c.out, "  Messages: %s\n", strings.Join(counts, ", "))
	}
	return nil
}

func (m *wgMesh) natMetrics(b *strings.Builder, head func(name, typ, help string), now time.Time) {
	head("bgprouter_wg_nat_path", "gauge", "The path to a site that is behind NAT as this one is: relay, punched or down (1 for the current one).")
	for _, s := range m.nat.e.status4show(now) {
		fmt.Fprintf(b, "bgprouter_wg_nat_path{device=\"%s\",site=\"%s\",path=\"%s\"} 1\n", esc(s.Device), s.Site, s.Path)
	}
	head("bgprouter_wg_punch_total", "counter", "Hole punching: attempts, those that worked or failed, and direct paths that were lost again.")
	n := m.nat.e.results()
	for _, k := range []string{"attempts", "successes", "failures", "lost"} {
		fmt.Fprintf(b, "bgprouter_wg_punch_total{result=\"%s\"} %d\n", k, n[k])
	}
	s, _ := m.relayStatus()
	if s == nil {
		return
	}
	pairs := map[string]int{}
	for _, p := range s.Pairs {
		pairs[p.State]++
	}
	head("bgprouter_wg_relay_pairs", "gauge", "Pairs of WireGuard devices registered at this anchor's relay, by state.")
	for _, k := range []string{"waiting", "relaying", "direct"} {
		fmt.Fprintf(b, "bgprouter_wg_relay_pairs{state=\"%s\"} %d\n", k, pairs[k])
	}
	head("bgprouter_wg_relay_packets_total", "counter", "Packets this anchor has forwarded.")
	fmt.Fprintf(b, "bgprouter_wg_relay_packets_total %d\n", s.Packets)
	head("bgprouter_wg_relay_bytes_total", "counter", "Octets this anchor has forwarded.")
	fmt.Fprintf(b, "bgprouter_wg_relay_bytes_total %d\n", s.Bytes)
	head("bgprouter_wg_relay_messages_total", "counter", "Messages to the relay and packets it did not forward, by result.")
	for _, k := range sortedKeys(s.Counts) {
		fmt.Fprintf(b, "bgprouter_wg_relay_messages_total{result=\"%s\"} %d\n", esc(k), s.Counts[k])
	}
}

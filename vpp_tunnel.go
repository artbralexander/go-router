package main

// Tunnels VPP forwards itself ("dataplane vpp"): GRE and WireGuard interfaces
// are created in VPP over the binary API and paired with a Linux TUN mirror of
// the configured name (linux-cp), as ports are with their TAP mirrors. From
// then on a tunnel is a port for everything else: its VRF table, addresses,
// MTU, multicast punts and the routes through it. The protocols run on the
// mirror; VPP encapsulates, encrypts and decapsulates.
//
// The writer creates a tunnel in stages, because each step needs what the
// one before returned: the tunnel (VPP returns its interface), the mirror
// (the pair), and for WireGuard the peers (VPP returns their indices). A tunnel
// VPP cannot carry stays in the kernel (vppTunnelModes says why), and VPP
// hands the routes through it to the kernel like any other.
//
// See docs/vpp.md.

import (
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// vppTunnel is a tunnel as VPP should have it.
type vppTunnel struct {
	Kind       string // "gre" or "wireguard"
	Src, Dst   netip.Addr
	Key        uint32 // GRE key, 0: none
	OuterTable uint32 // GRE: the table the outer packets are routed in
	PrivateKey [32]byte
	Port       uint16
	Peers      []vppWGPeer
	MTU        int // the mirror's (and VPP's) inner MTU
}

type vppWGPeer struct {
	PublicKey  [32]byte
	PSK        [32]byte
	HasPSK     bool
	Endpoint   netip.AddrPort
	Keepalive  uint16
	AllowedIPs []netip.Prefix
	Table      uint32 // VPP table the endpoint is reached in: the underlay VRF's
}

func (p vppWGPeer) equal(q vppWGPeer) bool {
	return p.PublicKey == q.PublicKey && p.PSK == q.PSK && p.HasPSK == q.HasPSK && p.Endpoint == q.Endpoint &&
		p.Keepalive == q.Keepalive && slices.Equal(p.AllowedIPs, q.AllowedIPs) && p.Table == q.Table
}

// sameBase: the same tunnel apart from its peers and MTU, which change in place.
func (t *vppTunnel) sameBase(o *vppTunnel) bool {
	return t.Kind == o.Kind && t.Src == o.Src && t.Dst == o.Dst && t.Key == o.Key && t.OuterTable == o.OuterTable &&
		t.PrivateKey == o.PrivateKey && t.Port == o.Port
}

// vppTunState is a tunnel VPP has.
type vppTunState struct {
	t      vppTunnel // as created; Peers unused
	sw     uint32
	host   uint32
	paired bool
	peers  map[[32]byte]vppTunPeer
}

type vppTunPeer struct {
	idx uint32
	cfg vppWGPeer
}

// setTunnel creates, changes or (t nil) removes a tunnel, and waits until VPP
// has it and its mirror exists, so that the caller can configure the mirror.
// With VPP not connected it returns at once: the tunnel is created when VPP is.
func (d *vppDP) setTunnel(name string, t *vppTunnel) error {
	if !d.enabled.Load() {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if t == nil {
		if _, ok := d.tuns[name]; !ok {
			return nil
		}
		delete(d.tuns, name)
	} else {
		cp := *t
		cp.Peers = slices.Clone(t.Peers)
		d.tuns[name] = &cp
		d.ports[name] = true
	}
	delete(d.tunErr, name)
	d.ifDirty = true
	d.gen++
	d.poke()
	deadline := time.AfterFunc(vppCallTimeout, func() { d.mu.Lock(); d.cond.Broadcast(); d.mu.Unlock() })
	defer deadline.Stop()
	start := time.Now()
	for d.api != nil && d.tunPending(name) && time.Since(start) < vppCallTimeout {
		d.cond.Wait()
	}
	if e := d.tunErr[name]; e != "" {
		return fmt.Errorf("vpp %s: %s", name, e)
	}
	return nil
}

// tunnelNames lists the tunnels of a kind the router has put in VPP.
func (d *vppDP) tunnelNames(kind string) []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []string
	for n, t := range d.tuns {
		if t.Kind == kind {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

// tunPending: the writer still has work for the tunnel. Caller holds mu.
func (d *vppDP) tunPending(name string) bool {
	if d.tunErr[name] != "" {
		return false
	}
	w, st := d.tuns[name], d.tunSt[name]
	if w == nil {
		return st != nil
	}
	if st == nil || !st.paired || !st.t.sameBase(w) {
		return true
	}
	if len(st.peers) != len(w.Peers) {
		return true
	}
	for _, p := range w.Peers {
		if h, ok := st.peers[p.PublicKey]; !ok || !h.cfg.equal(p) {
			return true
		}
	}
	return false
}

// waitTunnels waits until every tunnel is in VPP (or failed), at most a while.
func (d *vppDP) waitTunnels() {
	d.mu.Lock()
	defer d.mu.Unlock()
	deadline := time.AfterFunc(vppCallTimeout, func() { d.mu.Lock(); d.cond.Broadcast(); d.mu.Unlock() })
	defer deadline.Stop()
	start := time.Now()
	for d.api != nil && time.Since(start) < vppCallTimeout && slices.ContainsFunc(slices.Collect(maps.Keys(d.tuns)), d.tunPending) {
		d.cond.Wait()
	}
}

// tunnelOps queues the next step of every tunnel that is not as wanted, and
// reports whether another round is needed. Caller holds mu.
func (d *vppDP) tunnelOps(ops []vppOp, after []func(error)) ([]vppOp, []func(error), bool) {
	more := false
	add := func(op vppOp, f func(error)) {
		ops = append(ops, op)
		after = append(after, f)
	}
	failed := func(name, what string) func(error) {
		return func(err error) {
			if err != nil {
				d.writeErrs++
				d.tunErr[name] = what + ": " + err.Error()
				d.lastErr = name + ": " + d.tunErr[name]
				slog.Warn("vpp tunnel", "proto", "vpp", "if", name, "op", what, "err", err)
			}
		}
	}
	// removals first: a changed tunnel is deleted and created again
	for _, name := range slices.Sorted(maps.Keys(d.tunSt)) {
		st, w := d.tunSt[name], d.tuns[name]
		if w != nil && st.t.sameBase(w) {
			continue
		}
		more = true
		sw := st.sw
		if st.paired {
			add(vppOp{Desc: "mirror del " + name, Msg: vppMsgLCPPairAddDel, Reply: vppMsgLCPPairAddDelRply,
				Build: func(id uint16, c, ctx uint32) []byte { return vppLCPPairMsg(id, c, ctx, false, sw, name, vppHostTun) }}, func(error) {})
		}
		t := st.t
		del := vppOp{Desc: "tunnel del " + name, Msg: vppMsgGREAddDel, Reply: vppMsgGREAddDelReply,
			Build: func(id uint16, c, ctx uint32) []byte { return vppGREMsg(id, c, ctx, false, &t) }}
		if t.Kind == "wireguard" {
			del = vppOp{Desc: "tunnel del " + name, Msg: vppMsgWGDelete, Reply: vppMsgWGDeleteReply,
				Build: func(id uint16, c, ctx uint32) []byte { return vppSwIfMsg(id, c, ctx, sw) }}
		}
		add(del, func(err error) {
			if err != nil && err != vppErrno(-60) {
				failed(name, "delete")(err)
			}
			delete(d.tunSt, name)
			delete(d.swIf, name)
			delete(d.tapIf, name)
			delete(d.ifsHave, name)
			if d.tuns[name] == nil {
				delete(d.ports, name)
			}
			d.relayout()
		})
	}
	for _, name := range slices.Sorted(maps.Keys(d.tuns)) {
		w, st := d.tuns[name], d.tunSt[name]
		if d.tunErr[name] != "" || st != nil && !st.t.sameBase(w) {
			continue
		}
		switch {
		case st == nil:
			more = true
			var sw uint32
			t := *w
			op := vppOp{Desc: "tunnel add " + name, Msg: vppMsgGREAddDel, Reply: vppMsgGREAddDelReply,
				Build: func(id uint16, c, ctx uint32) []byte { return vppGREMsg(id, c, ctx, true, &t) }}
			if t.Kind == "wireguard" {
				op = vppOp{Desc: "tunnel add " + name, Msg: vppMsgWGCreate, Reply: vppMsgWGCreateReply,
					Build: func(id uint16, c, ctx uint32) []byte { return vppWGCreateMsg(id, c, ctx, &t) }}
			}
			op.Done = func(b []byte) { sw = (&vppDec{b: b}).u32() }
			add(op, func(err error) {
				if err != nil {
					failed(name, "create")(err)
					return
				}
				t.Peers = nil
				d.tunSt[name] = &vppTunState{t: t, sw: sw, peers: map[[32]byte]vppTunPeer{}}
			})
		case !st.paired:
			more = true
			var host uint32
			sw := st.sw
			add(vppOp{Desc: "mirror add " + name, Msg: vppMsgLCPPairAddDel, Reply: vppMsgLCPPairAddDelRply,
				Build: func(id uint16, c, ctx uint32) []byte { return vppLCPPairMsg(id, c, ctx, true, sw, name, vppHostTun) },
				Done:  func(b []byte) { host = (&vppDec{b: b}).u32() }}, func(err error) {
				if err != nil {
					failed(name, "mirror")(err)
					return
				}
				st.paired, st.host = true, host
				d.swIf[name], d.tapIf[name] = sw, host
				d.mirrorUp(name, w.MTU)
				d.ifDirty = true
				d.relayout()
			})
		default:
			// peers change in place: the others keep their sessions
			want := map[[32]byte]vppWGPeer{}
			for _, p := range w.Peers {
				want[p.PublicKey] = p
			}
			for _, pk := range slices.SortedFunc(maps.Keys(st.peers), func(a, b [32]byte) int { return strings.Compare(string(a[:]), string(b[:])) }) {
				h := st.peers[pk]
				if p, ok := want[pk]; ok && p.equal(h.cfg) {
					continue
				}
				more = true
				idx := h.idx
				add(vppOp{Desc: "peer del " + name, Msg: vppMsgWGPeerRemove, Reply: vppMsgWGPeerRemoveReply,
					Build: func(id uint16, c, ctx uint32) []byte { return vppU32Msg(id, c, ctx, idx) }}, func(err error) {
					if err != nil && err != vppErrno(-60) {
						failed(name, "peer remove")(err)
						return
					}
					delete(st.peers, pk)
				})
			}
			for _, p := range w.Peers {
				if h, ok := st.peers[p.PublicKey]; ok && h.cfg.equal(p) {
					continue
				}
				more = true
				var idx uint32
				sw := st.sw
				add(vppOp{Desc: "peer add " + name, Msg: vppMsgWGPeerAdd, Reply: vppMsgWGPeerAddReply,
					Build: func(id uint16, c, ctx uint32) []byte { return vppWGPeerMsg(id, c, ctx, sw, &p) },
					Done:  func(b []byte) { idx = (&vppDec{b: b}).u32() }}, func(err error) {
					if err != nil {
						failed(name, "peer "+base64.StdEncoding.EncodeToString(p.PublicKey[:]))(err)
						return
					}
					st.peers[p.PublicKey] = vppTunPeer{idx: idx, cfg: p}
				})
			}
		}
	}
	return ops, after, more
}

// relayout rewrites every route: the interfaces routes go through changed.
// Caller holds mu.
func (d *vppDP) relayout() {
	d.layout++
	for k := range d.routes {
		d.dirty[k] = true
	}
	for k := range d.have {
		d.dirty[k] = true
	}
}

// wgPort: a WireGuard tunnel in VPP. Caller holds mu.
func (d *vppDP) wgPort(name string) bool {
	t := d.tuns[name]
	return t != nil && t.Kind == "wireguard"
}

// tunnelStatus: per tunnel, its VPP interface, or why it is not there yet.
// Caller holds mu.
func (d *vppDP) tunnelStatus() map[string]string {
	out := map[string]string{}
	for n := range d.tuns {
		st := d.tunSt[n]
		switch {
		case d.tunErr[n] != "":
			out[n] = "failed: " + d.tunErr[n]
		case st == nil || !st.paired:
			out[n] = "pending"
		default:
			out[n] = fmt.Sprintf("sw_if_index %d", st.sw)
		}
	}
	return out
}

// wgStatus reports a WireGuard tunnel VPP forwards, as "show wireguard" shows
// a kernel one. VPP keeps no handshake times or byte counts per peer: it says
// whether the session is up.
func (d *vppDP) wgStatus(ic InterfaceConf) wgIfStatus {
	st := wgIfStatus{Interface: ic.Name, Dataplane: "vpp", UnderlayVRF: ic.WireGuard.VRF}
	d.mu.Lock()
	t, s, api := d.tuns[ic.Name], d.tunSt[ic.Name], d.api
	d.mu.Unlock()
	if t == nil || s == nil || api == nil {
		st.Problem = "not in VPP yet"
		return st
	}
	if k, err := ecdh.X25519().NewPrivateKey(t.PrivateKey[:]); err == nil {
		st.PublicKey = base64.StdEncoding.EncodeToString(k.PublicKey().Bytes())
	}
	st.ListenPort = int(t.Port)
	peers, err := api.WGPeers()
	if err != nil {
		st.Problem = err.Error()
		return st
	}
	names := map[string]string{}
	for _, p := range ic.WireGuard.Peers {
		names[p.PublicKey] = p.Name
	}
	for _, p := range peers {
		if p.SwIfIndex != s.sw {
			continue
		}
		key := base64.StdEncoding.EncodeToString(p.PublicKey[:])
		up := p.Established
		ps := wgIfPeerStatus{Name: names[key], PublicKey: key, Keepalive: int(p.Keepalive), Established: &up}
		if p.Endpoint.Addr().IsValid() && !p.Endpoint.Addr().IsUnspecified() {
			ps.Endpoint = p.Endpoint.String()
		}
		for _, a := range p.AllowedIPs {
			ps.AllowedIPs = append(ps.AllowedIPs, a.String())
		}
		st.Peers = append(st.Peers, ps)
	}
	return st
}

// ---------------------------------------------------------------- from the configuration

// Inner MTUs Linux gives the tunnels by default, used for VPP's.
const (
	vppGREMTU = 1476
	vppWGMTU  = 1420
)

// vppTunnelModes says, for each GRE and WireGuard interface, why the kernel
// carries it rather than VPP; "" means VPP does. VPP sends a tunnel's packets
// from an address it owns, so the source must be on a VPP-forwarded port.
func vppTunnelModes(c *Config) map[string]string {
	if c.VPP == nil {
		return nil
	}
	out := map[string]string{}
	for _, ic := range c.Interfaces {
		switch {
		case ic.GRE != nil:
			out[ic.Name] = ""
			if why := tunnelKernelReason(ic); why != "" {
				out[ic.Name] = why
			} else if _, why := vppGRESource(c, ic.GRE); why != "" {
				out[ic.Name] = why
			}
		case ic.WireGuard != nil:
			out[ic.Name] = ""
			if _, why := vppWGSource(c, ic.WireGuard); why != "" {
				out[ic.Name] = why
			}
		}
	}
	return out
}

// vppPortAddrs lists the addresses of the VPP-forwarded ports in a VRF.
func vppPortAddrs(c *Config, vrf string) []netip.Prefix {
	return vppPortAddrsIn(c, vrf, vppPortModes(c))
}

// vppPortAddrsIn is vppPortAddrs with the port modes given.
func vppPortAddrsIn(c *Config, vrf string, modes map[string]string) []netip.Prefix {
	var out []netip.Prefix
	for _, ic := range c.Interfaces {
		if _, ok := c.VPP.port(ic.Name); !ok || modes[ic.Name] != "" || ic.VRF != vrf {
			continue
		}
		for _, a := range ic.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

func vppGRESource(c *Config, g *GREConfig) (netip.Addr, string) {
	src, err := g.resolveSource(c.Interfaces)
	if err != nil {
		return netip.Addr{}, err.Error()
	}
	a, err := netip.ParseAddr(src)
	if err != nil {
		return netip.Addr{}, "tunnel source " + src
	}
	if !slices.ContainsFunc(vppPortAddrs(c, g.VRF), func(p netip.Prefix) bool { return p.Addr() == a }) {
		return a, "tunnel source " + src + " is not an address of a VPP port"
	}
	return a, ""
}

// vppWGSource picks the address a WireGuard tunnel's packets leave from: the
// one of the VPP port on a peer's subnet, else the first of the endpoints'
// IP version on a VPP port in the underlay's table ("wireguard vrf", else the
// global table).
func vppWGSource(c *Config, w *WireGuardConfig) (netip.Addr, string) {
	addrs := vppPortAddrs(c, w.VRF)
	v6, families := false, map[bool]bool{}
	for _, p := range w.Peers {
		if ep, err := netip.ParseAddrPort(p.Endpoint); err == nil {
			v6 = ep.Addr().Unmap().Is6()
			families[v6] = true
			for _, a := range addrs {
				if a.Contains(ep.Addr().Unmap()) {
					return a.Addr(), ""
				}
			}
		}
	}
	if len(families) > 1 {
		return netip.Addr{}, "peer endpoints of both IP versions"
	}
	for _, a := range addrs {
		if a.Addr().Is6() == v6 {
			return a.Addr(), ""
		}
	}
	if w.VRF != "" {
		return netip.Addr{}, "no VPP port in vrf " + w.VRF + " has an address to send from"
	}
	return netip.Addr{}, "no VPP port in the global table has an address to send from"
}

// vppGRETunnel is a GRE interface as VPP should have it.
func vppGRETunnel(c *Config, ic InterfaceConf, table func(vrf string) uint32) *vppTunnel {
	src, _ := vppGRESource(c, ic.GRE)
	dst, _ := netip.ParseAddr(ic.GRE.Destination)
	t := &vppTunnel{Kind: "gre", Src: src, Dst: dst, OuterTable: table(ic.GRE.VRF), MTU: vppTunnelMTU(ic)}
	if ic.GRE.Key != nil {
		t.Key = *ic.GRE.Key
	}
	return t
}

// vppWGTunnel is a WireGuard interface as VPP should have it, keys included.
func vppWGTunnel(c *Config, ic InterfaceConf, keys *keyStore, table func(vrf string) uint32) (*vppTunnel, error) {
	w := ic.WireGuard
	change, err := w.deviceChange(ic.Name, keys)
	if err != nil {
		return nil, err
	}
	src, _ := vppWGSource(c, w)
	outer := table(w.VRF)
	t := &vppTunnel{Kind: "wireguard", Src: src, PrivateKey: [32]byte(*change.PrivateKey), Port: vppWGPort(ic.Name, w), MTU: vppTunnelMTU(ic), OuterTable: outer}
	for _, p := range change.Peers {
		vp := vppWGPeer{PublicKey: p.PublicKey, Endpoint: p.Endpoint, AllowedIPs: p.AllowedIPs, Table: outer}
		if p.Keepalive != nil {
			vp.Keepalive = uint16(*p.Keepalive)
		}
		if p.PresharedKey != nil && *p.PresharedKey != (secretKey{}) {
			vp.PSK, vp.HasPSK = [32]byte(*p.PresharedKey), true
		}
		t.Peers = append(t.Peers, vp)
	}
	return t, nil
}

// vppWGPort: the configured listen port, else 51820 + N for wgN (VPP needs
// one; the kernel would pick a random port).
func vppWGPort(name string, w *WireGuardConfig) uint16 {
	if w.ListenPort != 0 {
		return uint16(w.ListenPort)
	}
	var n int
	_, _ = fmt.Sscanf(name, "wg%d", &n)
	return uint16(51820 + n)
}

// vppTunnelMTU: the interface's mtu, the tunnel's own, or Linux's default.
func vppTunnelMTU(ic InterfaceConf) int {
	switch {
	case ic.MTU != 0:
		return ic.MTU
	case ic.GRE != nil && ic.GRE.MTU != 0:
		return ic.GRE.MTU
	case ic.WireGuard != nil && ic.WireGuard.MTU != 0:
		return ic.WireGuard.MTU
	case ic.GRE != nil && ic.GRE.Key != nil:
		return vppGREMTU - 4
	case ic.GRE != nil:
		return vppGREMTU
	}
	return vppWGMTU
}

// vppValidateTunnels refuses what VPP cannot do for a tunnel it carries.
func vppValidateTunnels(c *Config) error {
	modes := vppTunnelModes(c)
	for _, ic := range c.Interfaces {
		if ic.GRE != nil && modes[ic.Name] == "" && ic.GRE.TTL != 0 {
			return errors.New("dataplane vpp: interface " + ic.Name + ": VPP sends a GRE tunnel it carries with its own TTL (254): remove \"tunnel ttl\", or use a tunnel source that is not on a VPP port")
		}
		if err := vppValidateTunnelOptions(ic, modes); err != nil { // tunnels area (tcp_mss.go)
			return err
		}
	}
	return nil
}

// setOSI says whether VPP loads the osi plugin, which the IS-IS punt needs.
func (d *vppDP) setOSI(on bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.osi = on
}

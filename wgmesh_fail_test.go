package main

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// wgFakeOS is a kernel with WireGuard devices, host routes and one nftables table, whose
// every operation can be made to fail. It checks after each change of a device that no
// route in a FIB lacks its AllowedIP.
type wgFakeOS struct {
	t       *testing.T
	now     func() time.Time
	devs    map[string]*wgFakeDev
	next    int
	wan     []netip.Addr
	routes  map[string]bool
	table   string // the loaded nftables script
	loads   int
	files   map[string][]byte
	fail    func(op string) error // op is "create NAME", "ip route replace ...", "save FILE"
	asked   map[string]int        // failed operations, by op
	ribs    map[string]*MainRIB   // by device
	deleted []string
}

type wgFakeDev struct {
	wgDeviceState
	mtu, master int
	up          bool
	addrs       []netip.Addr
	calls       map[[32]byte]int // keepalives sent because the interval was set, by peer
}

func (k *wgFakeOS) try(op string) error {
	if k.fail != nil {
		if err := k.fail(op); err != nil {
			k.asked[op]++
			return fmt.Errorf("%s: %w", op, err)
		}
	}
	return nil
}

func (k *wgFakeOS) open() (wgDataplane, error) { return k, k.try("open") }
func (k *wgFakeOS) run(input, name string, args ...string) error {
	op := strings.Join(append([]string{name}, args...), " ")
	if err := k.try(op); err != nil {
		return err
	}
	switch {
	case name == "ip":
		key := strings.Join(args[2:], " ")
		if args[1] == "del" {
			if !k.routes[key] {
				return errors.New("ip: exit status 2 RTNETLINK answers: No such process")
			}
			delete(k.routes, key)
		} else {
			k.routes[key] = true
		}
	case op == "nft -f -":
		if !strings.HasPrefix(input, "add table inet bgprouter_wg\ndelete table inet bgprouter_wg\n") {
			k.t.Error("the nftables table is not replaced in one transaction")
		}
		k.table = input
		k.loads++
	case op == "nft delete table inet bgprouter_wg":
		k.table = ""
	default:
		k.t.Errorf("unexpected command %q", op)
	}
	return nil
}
func (k *wgFakeOS) fenceMark() (string, error) { return k.table, k.try("mark") }
func (k *wgFakeOS) link(index int) (*net.Interface, error) {
	for n, d := range k.devs {
		if d.Index == index {
			i := &net.Interface{Index: index, Name: n, MTU: d.mtu}
			if d.up {
				i.Flags = net.FlagUp
			}
			return i, k.try("link " + n)
		}
	}
	return nil, errors.New("no such network interface")
}
func (k *wgFakeOS) master(name string) string {
	if d := k.devs[name]; d != nil && d.master != 0 {
		return strings.TrimPrefix(name, "wg-")
	}
	return ""
}
func (k *wgFakeOS) addresses(name string) []netip.Addr {
	if name == "Dialer0" {
		return k.wan
	}
	if d := k.devs[name]; d != nil {
		return d.addrs
	}
	return nil
}
func (k *wgFakeOS) addAddress(name string, p netip.Prefix) error {
	if err := k.try("address " + name); err != nil {
		return err
	}
	k.devs[name].addrs = append(k.devs[name].addrs, p.Addr())
	return nil
}
func (k *wgFakeOS) save(path string, data []byte) error {
	if err := k.try("save " + filepath.Base(path)); err != nil {
		return err
	}
	k.files[filepath.Base(path)] = data
	return nil
}
func (k *wgFakeOS) CreateDevice(name string) error {
	if err := k.try("create " + name); err != nil {
		return err
	}
	if k.devs[name] == nil {
		k.next++
		k.devs[name] = &wgFakeDev{wgDeviceState: wgDeviceState{Name: name, Index: 100 + k.next}}
	}
	return nil
}
func (k *wgFakeOS) DeleteDevice(name string) error {
	if err := k.try("delete " + name); err != nil {
		return err
	}
	if k.devs[name] != nil {
		k.deleted = append(k.deleted, name)
		delete(k.devs, name)
	}
	return nil
}
func (k *wgFakeOS) SetLink(name string, master, mtu int) error {
	if err := k.try("setlink " + name); err != nil {
		return err
	}
	d := k.devs[name]
	d.up, d.master, d.mtu = true, master, mtu
	return nil
}
func (k *wgFakeOS) Device(name string) (*wgDeviceState, error) {
	if err := k.try("device " + name); err != nil {
		return nil, err
	}
	d := k.devs[name]
	if d == nil {
		return nil, errors.New("no such device")
	}
	c := d.wgDeviceState
	c.Peers = slices.Clone(c.Peers)
	for i := range c.Peers {
		c.Peers[i].AllowedIPs = slices.Clone(c.Peers[i].AllowedIPs)
	}
	return &c, nil
}
func (k *wgFakeOS) Configure(c *wgDeviceChange) error {
	d := k.devs[c.Name]
	if d == nil {
		return errors.New("no such device")
	}
	if err := k.try("configure " + c.Name); err != nil {
		return err
	}
	defer k.check(c.Name)
	if c.PrivateKey != nil {
		d.PublicKey, _ = wgPublicKey(*c.PrivateKey)
		d.HasKey = true
	}
	if c.ListenPort != nil {
		if err := k.try("port " + c.Name); err != nil {
			return err
		}
		d.ListenPort = *c.ListenPort
	}
	if c.FwMark != nil {
		d.FwMark = *c.FwMark
	}
	for _, p := range c.Peers { // like the kernel: what stood before a peer that fails is done
		verb := "peer "
		if p.Remove {
			verb = "remove "
		}
		if err := k.try(verb + c.Name + " " + keyFingerprint(p.PublicKey[:])); err != nil {
			return err
		}
		i := slices.IndexFunc(d.Peers, func(q wgPeerState) bool { return q.PublicKey == p.PublicKey })
		if p.Remove {
			if i >= 0 {
				d.Peers = slices.Delete(d.Peers, i, i+1)
			}
			continue
		}
		if i < 0 {
			if p.UpdateOnly {
				continue
			}
			d.Peers = append(d.Peers, wgPeerState{PublicKey: p.PublicKey})
			i = len(d.Peers) - 1
		}
		q := &d.Peers[i]
		if p.Endpoint.IsValid() {
			q.Endpoint = p.Endpoint
		}
		if p.Keepalive != nil {
			if q.Keepalive == 0 && *p.Keepalive != 0 {
				if d.calls == nil {
					d.calls = map[[32]byte]int{}
				}
				d.calls[p.PublicKey]++
			}
			q.Keepalive = *p.Keepalive
		}
		if p.ReplaceIPs {
			q.AllowedIPs = nil
		}
		for _, a := range p.AllowedIPs {
			for j := range d.Peers {
				d.Peers[j].AllowedIPs = slices.DeleteFunc(d.Peers[j].AllowedIPs, func(x netip.Prefix) bool { return x == a })
			}
			q.AllowedIPs = append(q.AllowedIPs, a)
		}
	}
	return nil
}
func (k *wgFakeOS) Owned() ([]string, error) { return slices.Sorted(maps.Keys(k.devs)), nil }
func (k *wgFakeOS) Close() error             { return nil }

// allowed is who has a prefix in a device.
func (k *wgFakeOS) allowed(dev string, p netip.Prefix) (key [32]byte, ok bool) {
	d := k.devs[dev]
	if d == nil {
		return key, false
	}
	for _, q := range d.Peers {
		if slices.Contains(q.AllowedIPs, p) {
			return q.PublicKey, true
		}
	}
	return key, false
}

func (k *wgFakeOS) check(dev string) {
	k.t.Helper()
	rib := k.ribs[dev]
	if rib == nil {
		return
	}
	for p, r := range rib.fib.(*fakeFIB).routes {
		if _, ok := k.allowed(dev, p); !ok {
			k.t.Errorf("%s: route %v of %v is in the FIB without its AllowedIP", dev, p, r.wgPeer)
		}
	}
}

// shake completes a handshake with every peer of every device.
func (k *wgFakeOS) shake() {
	for _, d := range k.devs {
		for i := range d.Peers {
			d.Peers[i].LastHandshake = k.now()
			d.Peers[i].RxBytes += 100
		}
	}
}

type wgFailSite struct {
	id     netip.Addr
	key    [32]byte
	serial uint64
	attrs  *pathAttrs
}

func (s wgFailSite) lan(vrf int) netip.Prefix {
	b := s.id.As4()
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(40 + vrf), b[3], 0}), 24)
}

// wgFailRig is a spoke with the VRFs RED and BLUE and the remote sites 11 and 12, all up,
// each with a customer prefix in each VRF.
type wgFailRig struct {
	t     *testing.T
	k     *wgFakeOS
	w     *wgWorker
	m     *wgMesh
	s     *session
	b     *BGP
	keys  *keyStore
	now   time.Time
	sites []wgFailSite
	dual  bool // the remote sites have an IPv6 endpoint too
}

func newWGFailRig(t *testing.T, opts ...func(r *wgFailRig, c *Config)) *wgFailRig {
	t.Helper()
	e, keys, now := localSiteRig(t)
	c := e.r.config()
	b, s, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{WGOverlay: true, WGDiscovery: []string{"ipv4"}, RouteServer: true})
	b.cfg.ASN = c.BGP.ASN
	b.sessions[s] = struct{}{}
	s.as4, s.refresh = true, true
	r := &wgFailRig{t: t, s: s, b: b, keys: keys, now: now}
	r.k = &wgFakeOS{t: t, now: func() time.Time { return r.now }, devs: map[string]*wgFakeDev{}, routes: map[string]bool{},
		files: map[string][]byte{}, asked: map[string]int{}, ribs: map[string]*MainRIB{}, wan: []netip.Addr{ip("198.51.100.7")}}
	vs := newVRFs(b, b.pol, nil, ip("10.255.0.2"))
	for i := range c.VRFs {
		vc := &c.VRFs[i]
		vc.num = i + 1
		p, err := vc.params(c.BGP.ASN, ip("10.255.0.2"))
		if err != nil {
			t.Fatal(err)
		}
		vb, _, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
		vb.vrf = vc.Name
		vs.add(&VRF{cfg: vc, p: p, name: vc.Name, idx: 50 + i, mrib: vb.mrib, bgp: vb})
		r.k.ribs["wg-"+vc.Name] = vb.mrib
	}
	for _, f := range opts {
		f(r, c)
	}
	r.m = newWGMesh(c, b, vs, keys)
	b.mesh = r.m
	r.w = newWGWorker(r.m, now)
	r.w.os = r.k
	for _, n := range []byte{11, 12} {
		r.sites = append(r.sites, r.learn(n, 1))
	}
	r.pass(2)
	r.k.shake()
	r.pass(2)
	for i, v := range vs.list() {
		for _, x := range r.sites {
			r.route(v.name, x.lan(i), x.id)
		}
	}
	r.pass(2)
	if !r.dual { // see wgPathRig
		r.healthy("at the start", "")
	}
	return r
}

// learn receives the advertisement of a remote site from the discovery session.
func (r *wgFailRig) learn(n byte, seq uint64, change ...func(ad *wgSiteAdvert)) wgFailSite {
	r.t.Helper()
	sign := testKey(100 + n)
	key, err := wgPublicKey(secretKey(testKey(150 + n).Seed()))
	if err != nil {
		r.t.Fatal(err)
	}
	id := netip.AddrFrom4([4]byte{10, 255, 0, n})
	cert := testCert(id.String(), key, sign, certRoleSpoke, "65550:100", "65550:200")
	cert.Serial, cert.ASN = uint64(100+int(n)), 4200000000+uint32(n)
	cert.NotBefore, cert.NotAfter = r.now.Add(-time.Hour), r.now.Add(time.Hour)
	conf := r.m.cfg.WGMesh
	ad := &wgSiteAdvert{SiteID: id, Port: 51820, Epoch: 1, PublicKey: key, Cert: issueCert(cert, testKey(11)), VRFs: []wgVRFEntry{
		{RT: mustRT("65550:100"), Port: 51901, TunnelAddr: netip.PrefixFrom(id, 32)},
		{RT: mustRT("65550:200"), Port: 51902, TunnelAddr: netip.PrefixFrom(netip.AddrFrom4([4]byte{100, 64, 2, n}), 24)},
	}, Endpoints: []wgEndpoint{{Flags: wgEPStatic, Addr: netip.AddrFrom4([4]byte{192, 0, 2, n}), LocalPort: 51820, Port: 51820, Seq: seq}}}
	if r.dual {
		a := ip("2001:db8:1::").As16()
		a[15] = n
		ad.Endpoints = append(ad.Endpoints, wgEndpoint{Flags: wgEPStatic, Addr: netip.AddrFrom16(a), LocalPort: 51820, Port: 51820, Seq: seq})
	}
	for _, f := range change {
		f(ad)
	}
	ad.sign(sign, conf.tunnelType())
	raw, err := ad.attr(conf.tunnelType(), conf.containerCode())
	if err != nil {
		r.t.Fatal(err)
	}
	a := &pathAttrs{Origin: originIGP, TunnelEncap: raw}
	a.prepend(cert.ASN)
	r.m.receive(r.s, prefixNLRI(netip.PrefixFrom(id, 32)), a, r.now)
	if r.s.wgIn[id] == nil {
		r.t.Fatal("advertisement of the remote site refused")
	}
	return wgFailSite{id, key, cert.Serial, a}
}

// route is what the VRF leaker does with a VPN route whose next hop is a site.
func (r *wgFailRig) route(vrf string, p netip.Prefix, id netip.Addr) {
	r.k.ribs["wg-"+vrf].Set(&Route{Prefix: p, Proto: "bgp", Encap: "wireguard", wgPeer: id, Ifindex: r.k.devs["wg-"+vrf].Index, Distance: distIBGP})
}

func (r *wgFailRig) pass(n int) {
	for range n {
		r.now = r.now.Add(time.Second)
		r.w.pass(r.now)
	}
}

// forwards tells whether a VRF's customer prefix of a site goes through its tunnel.
func (r *wgFailRig) forwards(vrf int, x wgFailSite) bool {
	dev := []string{"wg-RED", "wg-BLUE"}[vrf]
	key, ok := r.k.allowed(dev, x.lan(vrf))
	_, fib := r.k.ribs[dev].fib.(*fakeFIB).routes[x.lan(vrf)]
	return ok && key == x.key && fib
}

func (r *wgFailRig) control(x wgFailSite) bool {
	key, ok := r.k.allowed("wg-ctl", netip.PrefixFrom(x.id, 32))
	return ok && key == x.key && r.m.view.Load().control[x.id] != 0
}

// healthy checks everything but what except names: a device, or "DEVICE SITE".
func (r *wgFailRig) healthy(when, except string) {
	r.t.Helper()
	if len(r.k.deleted) != 0 {
		r.t.Fatalf("%s: devices deleted: %v (%s)", when, r.k.deleted, r.m.view.Load().problem)
	}
	for _, x := range r.sites {
		skip := func(dev string) bool { return except == dev || except == dev+" "+x.id.String() }
		if !skip("wg-ctl") && !r.control(x) {
			r.t.Errorf("%s: the control tunnel to %v is gone", when, x.id)
		}
		for i, dev := range []string{"wg-RED", "wg-BLUE"} {
			if !skip(dev) && !r.forwards(i, x) {
				r.t.Errorf("%s: %s does not forward to %v", when, dev, x.id)
			}
		}
	}
	if r.k.table == "" {
		r.t.Errorf("%s: no fence", when)
	}
}

// configure gives the worker another configuration, as a commit does.
func (r *wgFailRig) configure(f func(c *Config)) {
	c := *r.m.cfg
	mm := *c.WGMesh
	c.WGMesh = &mm
	c.VRFs = slices.Clone(c.VRFs)
	f(&c)
	r.m.reconfigure(&c, r.keys)
}

func (r *wgFailRig) revoke(x wgFailSite) {
	r.configure(func(c *Config) { c.WGMesh.Revoked = append(slices.Clone(c.WGMesh.Revoked), x.serial) })
}

func failOps(prefixes ...string) func(string) error {
	return func(op string) error {
		for _, p := range prefixes {
			if strings.HasPrefix(op, p) {
				return errors.New("does not work")
			}
		}
		return nil
	}
}

type wgFailCase struct {
	name   string
	fail   []string           // operations that fail
	change func(r *wgFailRig) // what makes the worker try them
	except string             // what may be affected
	says   string             // in the status
}

func wgFailCases() []wgFailCase {
	x11 := keyFingerprint(func() []byte { k, _ := wgPublicKey(secretKey(testKey(161).Seed())); return k[:] }())
	return []wgFailCase{
		{name: "create a device", fail: []string{"create wg-BLUE"}, says: "wg-BLUE"},
		{name: "read a device", fail: []string{"device wg-BLUE"}, says: "wg-BLUE"},
		{name: "read the control device", fail: []string{"device wg-ctl"}, says: "wg-ctl"},
		{name: "find a link", fail: []string{"link wg-BLUE"}, except: "wg-BLUE", says: "wg-BLUE"},
		{name: "set a link", fail: []string{"setlink wg-BLUE"}, change: func(r *wgFailRig) { r.k.devs["wg-BLUE"].mtu = 1300 }, says: "wg-BLUE"},
		{name: "a device out of its VRF", fail: []string{"setlink wg-BLUE"}, change: func(r *wgFailRig) { r.k.devs["wg-BLUE"].master = 0 }, except: "wg-BLUE", says: "wg-BLUE"},
		{name: "add an address", fail: []string{"address wg-BLUE"}, change: func(r *wgFailRig) { r.k.devs["wg-BLUE"].addrs = nil }, says: "wg-BLUE"},
		{name: "configure a device", fail: []string{"configure wg-BLUE"}, change: func(r *wgFailRig) { r.k.devs["wg-BLUE"].FwMark = 7 }, says: "wg-BLUE"},
		{name: "configure a port", fail: []string{"port wg-BLUE"}, change: func(r *wgFailRig) { r.k.devs["wg-BLUE"].ListenPort = 7 }, says: "wg-BLUE"},
		{name: "configure one peer", fail: []string{"peer wg-RED " + x11}, change: func(r *wgFailRig) {
			r.route("RED", pfx("10.77.0.0/24"), r.sites[0].id)
			r.route("RED", pfx("10.78.0.0/24"), r.sites[1].id)
		}, says: "wg-RED"},
		{name: "a host route", fail: []string{"ip route replace 10.255.0.11/32 table 254"}, change: func(r *wgFailRig) {
			r.k.devs["wg-ctl"].up = false
		}, except: "wg-ctl 10.255.0.11", says: "wg-ctl"},
		{name: "remove a host route", fail: []string{"ip route del"}, change: func(r *wgFailRig) {
			r.w.routes[wgTunnelRoute{device: "wg-ctl", table: rtTableMain, peer: ip("10.255.0.99"), local: r.m.id}] = true
		}, says: "10.255.0.99"},
		{name: "the state file, own change", fail: []string{"save wg-mesh-state.json"}, change: func(r *wgFailRig) { r.k.wan = []netip.Addr{ip("198.51.100.99")} }, says: "wg-mesh-state.json"},
		{name: "the state file, another site's change", fail: []string{"save wg-mesh-state.json"}, change: func(r *wgFailRig) { r.learn(11, 2) }, says: "wg-mesh-state.json"},
		{name: "the site cache", fail: []string{"save wg-site-cache.json"}, change: func(r *wgFailRig) { r.learn(11, 2) }, says: "wg-site-cache.json"},
		{name: "nftables", fail: []string{"nft"}, change: func(r *wgFailRig) {
			r.configure(func(c *Config) { wg := *c.VRFs[1].WG; wg.NoMSSClamp, wg.MSS = false, 1234; c.VRFs[1].WG = &wg })
		}, says: "nft"},
		{name: "the WAN address", change: func(r *wgFailRig) {
			r.k.wan = nil
			r.configure(func(c *Config) { c.WGMesh.Endpoints = []WGEndpointConf{{Family: "ipv4", Mode: "dynamic"}} })
		}, says: "endpoint address"},
		{name: "the signing key", change: func(r *wgFailRig) { noErr(r.t, r.keys.remove("SIGN-B")) }, says: "signing key"},
		{name: "the certificate file", change: func(r *wgFailRig) { noErr(r.t, r.keys.remove("CERT-B")) }, says: "certificate"},
		{name: "a VRF the certificate does not allow", change: func(r *wgFailRig) {
			r.configure(func(c *Config) {
				c.VRFs[0].RouteTargets = append(slices.Clone(c.VRFs[0].RouteTargets), "65550:777")
				c.VRFs[0].ExportRT = append(slices.Clone(c.VRFs[0].ExportRT), "65550:777")
			})
		}, says: "not allowed"},
	}
}

func noErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// TestWGFailureStaysLocal: whatever fails, only that is affected, and it is tried again.
func TestWGFailureStaysLocal(t *testing.T) {
	for _, tc := range wgFailCases() {
		t.Run(tc.name, func(t *testing.T) {
			r := newWGFailRig(t)
			if p := r.m.view.Load().problems; len(p) != 0 {
				t.Fatalf("problems at the start: %v", p)
			}
			logged := wgCountWarnings(t)
			if tc.change != nil {
				tc.change(r)
			}
			r.k.fail = failOps(tc.fail...)
			r.pass(5)
			r.healthy("while it fails", tc.except)
			st := r.m.status()
			if st.Problem != "" || !strings.Contains(strings.Join(st.Problems, "\n"), tc.says) {
				t.Errorf("status: idle %q, problems %q, want one with %q", st.Problem, st.Problems, tc.says)
			}
			if n := logged(); n < 1 || n > len(st.Problems) {
				t.Errorf("logged %d times in 5 passes for %d problems", n, len(st.Problems))
			}
			if tc.fail != nil && len(r.k.asked) == 0 {
				t.Fatal("nothing failed: the case tests nothing")
			}
			r.k.fail = nil
			r.pass(3)
			if tc.fail != nil {
				r.healthy("afterwards", "")
				if p := r.m.view.Load().problems; len(p) != 0 {
					t.Errorf("problems left: %v", p)
				}
			}
		})
	}
}

// wgCountWarnings counts the failures the mesh logs from now on.
func wgCountWarnings(t *testing.T) func() int {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return func() int { return strings.Count(buf.String(), "a part does not work") }
}

// TestWGForeignInterface: when an interface of another kind has the name of a device, the
// problem says so, and not that the kernel cannot read it as a WireGuard device.
func TestWGForeignInterface(t *testing.T) {
	r := newWGFailRig(t)
	delete(r.k.devs, "wg-BLUE")
	r.k.fail = func(op string) error {
		switch op {
		case "create wg-BLUE":
			return errors.New("an interface of that name exists and is not managed by the router")
		case "device wg-BLUE":
			return errors.New("operation not supported")
		}
		return nil
	}
	r.pass(3)
	r.healthy("beside a foreign interface", "wg-BLUE")
	if p := strings.Join(r.m.view.Load().problems, "\n"); !strings.Contains(p, "not managed by the router") || strings.Contains(p, "not supported") {
		t.Errorf("problems: %s", p)
	}
	if slices.Contains(r.k.deleted, "wg-BLUE") {
		t.Error("the foreign interface was deleted")
	}
	r.k.fail = nil
	r.pass(2)
	r.k.shake() // the device is new: it has no handshake yet
	r.pass(1)
	for _, x := range r.sites {
		if r.m.view.Load().links["BLUE"][x.id] != r.k.devs["wg-BLUE"].Index {
			t.Errorf("the VRF is not told the new device to %v", x.id)
		}
		r.route("BLUE", x.lan(1), x.id) // which makes the leaker write the route again
	}
	r.pass(1)
	r.healthy("after it is gone", "")
}

// TestWGOwnerConflict: two sites that claim one address do not stop the others, and the one
// that uses it keeps it.
func TestWGOwnerConflict(t *testing.T) {
	r := newWGFailRig(t)
	// site 12 gets a customer prefix that is the tunnel address of site 11
	taken := netip.PrefixFrom(r.sites[0].id, 32)
	r.route("RED", taken, r.sites[1].id)
	r.pass(3)
	r.healthy("with a conflict", "")
	if key, _ := r.k.allowed("wg-RED", taken); key != r.sites[0].key {
		t.Error("the tunnel address went to the other site")
	}
	if _, ok := r.k.ribs["wg-RED"].fib.(*fakeFIB).routes[taken]; ok {
		t.Error("a route to an address the site does not own is in the FIB")
	}
	if p := strings.Join(r.m.view.Load().problems, " "); !strings.Contains(p, "10.255.0.12") {
		t.Errorf("problems %q", p)
	}
}

// TestWGRevokeRefused: when the kernel keeps a peer that must go, the device goes.
func TestWGRevokeRefused(t *testing.T) {
	r := newWGFailRig(t)
	gone := r.sites[0]
	r.k.fail = failOps("remove wg-RED " + keyFingerprint(gone.key[:]))
	r.revoke(gone)
	r.pass(1)
	if !r.forwards(0, r.sites[1]) || r.forwards(0, gone) {
		t.Fatal("at first only the revoked site may be concerned")
	}
	r.pass(wgStuckPasses)
	if !slices.Equal(r.k.deleted, []string{"wg-RED"}) {
		t.Fatalf("deleted %v", r.k.deleted)
	}
	if _, ok := r.k.allowed("wg-RED", gone.lan(0)); ok {
		t.Fatal("the revoked site is back")
	}
	if !r.control(r.sites[1]) || !r.forwards(1, r.sites[1]) {
		t.Fatal("the other devices were disturbed")
	}
}

// TestWGNextKeyRefused: a next key with a bad certificate is not announced, and the site does
// not switch to a key that nobody knows.
func TestWGNextKeyRefused(t *testing.T) {
	r := newWGFailRig(t)
	noErr(t, r.keys.write("NEXT", keyKindWireGuard, testKey(77).Seed()))
	cert, err := r.keys.certificate("CERT-B")
	noErr(t, err)
	noErr(t, r.keys.write("NEXT-CERT", keyKindCert, cert)) // for another key
	r.configure(func(c *Config) {
		c.WGMesh.NextIdentityKey, c.WGMesh.NextCertificate, c.WGMesh.RotationDelay = "NEXT", "NEXT-CERT", 5
	})
	r.pass(20)
	r.healthy("with a bad next key", "")
	if r.w.rot == nil || r.w.rot.Done || !strings.Contains(strings.Join(r.m.view.Load().problems, " "), "next") {
		t.Fatalf("rotation %+v, problems %v", r.w.rot, r.m.view.Load().problems)
	}
}

// TestWGFailureStillRevokes: a site whose certificate is revoked, or expires, loses its
// AllowedIPs and routes whatever else fails at that moment.
func TestWGFailureStillRevokes(t *testing.T) {
	for _, tc := range wgFailCases() {
		t.Run(tc.name, func(t *testing.T) {
			r := newWGFailRig(t)
			if tc.change != nil {
				tc.change(r)
				r.w.takeConfigNow()
			}
			r.k.fail = failOps(tc.fail...)
			r.pass(2)
			gone, stays := r.sites[0], r.sites[1]
			r.revoke(gone)
			r.pass(8)
			for dev := range r.k.devs {
				for _, q := range r.k.devs[dev].Peers {
					if q.PublicKey == gone.key && len(q.AllowedIPs) != 0 {
						t.Errorf("%s: the revoked site still has %v", dev, q.AllowedIPs)
					}
				}
			}
			if r.forwards(0, gone) || r.forwards(1, gone) || r.m.view.Load().control[gone.id] != 0 {
				t.Error("the revoked site is still used")
			}
			if tc.fail == nil || !strings.HasPrefix(tc.fail[0], "configure") { // see TestWGRevokeRefused
				r.sites = []wgFailSite{stays}
				r.healthy("the other site", tc.except)
			}
		})
	}
}

func (w *wgWorker) takeConfigNow() { w.wgMesh.takeConfig(w) }

// TestWGIdleForSecurity: without a valid certificate or identity of our own nothing stays.
func TestWGIdleForSecurity(t *testing.T) {
	for name, f := range map[string]func(r *wgFailRig){
		"certificate expired": func(r *wgFailRig) {
			r.now = r.now.Add(time.Hour)
		},
		"certificate revoked": func(r *wgFailRig) {
			r.configure(func(c *Config) { c.WGMesh.Revoked = []uint64{42} })
		},
		"root removed": func(r *wgFailRig) {
			r.configure(func(c *Config) { c.WGMesh.TrustRoots = nil })
		},
		"identity key gone": func(r *wgFailRig) { noErr(r.t, r.keys.remove("MESH-B")) },
		"unconfigured": func(r *wgFailRig) {
			r.configure(func(c *Config) { c.WGMesh.Endpoints = nil })
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newWGFailRig(t)
			f(r)
			r.k.fail = failOps("delete wg-RED") // and what cannot be removed now is removed later
			r.pass(2)
			if len(r.k.devs) != 1 || r.k.table == "" {
				t.Fatalf("left %v, fence %v", slices.Collect(maps.Keys(r.k.devs)), r.k.table != "")
			}
			r.k.fail = nil
			r.pass(1)
			if len(r.k.devs) != 0 || r.k.table != "" || r.m.view.Load().problem == "" {
				t.Fatalf("left %v, fence %v, problem %q", slices.Collect(maps.Keys(r.k.devs)), r.k.table != "", r.m.view.Load().problem)
			}
			for dev, rib := range r.k.ribs {
				if n := len(rib.fib.(*fakeFIB).routes); n != 0 {
					t.Errorf("%s: %d routes left", dev, n)
				}
			}
		})
	}
}

// TestWGSequenceNotStored: a number that is not on the disk is not sent to anybody.
func TestWGSequenceNotStored(t *testing.T) {
	r := newWGFailRig(t)
	before := slices.Clone(r.s.wgOut[r.m.id])
	if len(before) == 0 {
		t.Fatal("own site not sent")
	}
	r.k.fail = failOps("save wg-mesh-state.json")
	r.k.wan = []netip.Addr{ip("198.51.100.99")}
	r.pass(3)
	if string(r.s.wgOut[r.m.id]) != string(before) {
		t.Fatal("the advertisement changed, or was withdrawn, while its number could not be stored")
	}
	r.k.fail = nil
	r.pass(1)
	if string(r.s.wgOut[r.m.id]) == string(before) || !strings.Contains(string(r.k.files["wg-mesh-state.json"]), "Highest") {
		t.Fatal("the new advertisement was not sent when the disk worked again")
	}
}

// TestWGRemovedOverlay: the device of a VRF that has no overlay any more goes.
func TestWGRemovedOverlay(t *testing.T) {
	r := newWGFailRig(t)
	r.configure(func(c *Config) { c.VRFs[1].WG = nil })
	r.m.vrfs.byName["BLUE"].cfg.WG = nil
	r.pass(1)
	if r.k.devs["wg-BLUE"] != nil || r.k.devs["wg-RED"] == nil || len(r.k.ribs["wg-BLUE"].fib.(*fakeFIB).routes) != 0 {
		t.Fatalf("devices %v", slices.Collect(maps.Keys(r.k.devs)))
	}
	if !r.forwards(0, r.sites[0]) || !r.control(r.sites[0]) {
		t.Fatal("the other VRF was disturbed")
	}
}

// TestWGFenceFollows: the nftables table follows the configuration and comes back when
// somebody deletes it, always by one transaction, and is not loaded without a reason.
func TestWGFenceFollows(t *testing.T) {
	r := newWGFailRig(t)
	loads := r.k.loads
	r.pass(5)
	if loads != 1 || r.k.loads != 1 {
		t.Fatalf("loaded %d times", r.k.loads)
	}
	mss := func(f func(wg *VRFWGConf)) {
		r.configure(func(c *Config) { wg := *c.VRFs[1].WG; f(&wg); c.VRFs[1].WG = &wg })
		r.pass(1)
	}
	mss(func(wg *VRFWGConf) { wg.NoMSSClamp, wg.MSS = false, 1234 })
	if !strings.Contains(r.k.table, "size set 1234") {
		t.Fatal("a new MSS is not in the table")
	}
	mss(func(wg *VRFWGConf) { wg.MSS = 1111 })
	if strings.Contains(r.k.table, "1234") || !strings.Contains(r.k.table, "size set 1111") {
		t.Fatal("a changed MSS is not in the table")
	}
	mss(func(wg *VRFWGConf) { wg.NoMSSClamp, wg.MSS = true, 0 })
	if strings.Contains(r.k.table, "wg-BLUE") {
		t.Fatal("a removed MSS is still in the table")
	}
	want := r.k.table
	r.k.table = ""
	r.pass(1)
	if r.k.table != want {
		t.Fatal("the deleted table did not come back")
	}
	r.k.table = strings.ReplaceAll(want, "drop", "accept") // edited
	r.pass(1)
	if r.k.table != want {
		t.Fatal("the edited table was not replaced")
	}
	r.healthy("afterwards", "")
}

// TestWGRulesMark: the mark is made of the rules of our table only.
func TestWGRulesMark(t *testing.T) {
	rule := func(table, body string) []byte {
		return rtattr(rtattr([]byte{1, 0, 0, 9}, nftaRuleTable, []byte(table+"\x00")), 4, []byte(body))
	}
	mark := func(rules ...[]byte) string {
		m, err := wgRulesMark(rules)
		noErr(t, err)
		return m
	}
	a, b, other := rule(wgFenceTable, "a"), rule(wgFenceTable, "b"), rule("filter", "c")
	if mark() != "" || mark(other) != "" {
		t.Error("a mark without rules")
	}
	if mark(a, b) == "" || mark(a, other, b) != mark(a, b) || mark(a) == mark(a, b) || mark(b, a) == mark(a, b) {
		t.Error("the mark does not stand for the rules")
	}
	if _, err := wgRulesMark([][]byte{{1}}); err == nil {
		t.Error("a truncated rule passed")
	}
}

package main

// "test wireguard mesh" (docs/wg-mesh.md, "Troubleshooting"): the whole chain of the mesh in
// order, from the configuration to the customers' routes, and the first thing that is wrong.
//
// A cause is named only when something shows it: an error of the kernel, an ICMP answer, a
// refusal that this router has recorded, a rule of its own firewall. Everything else is
// "unknown", with what was measured and what it can be. The command changes nothing. What it
// sends goes through wgTestEnv and is counted there. This file has no I/O of its own.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// The states of a check. wgTestUnknown: it does not work, and nothing here can tell why.
const (
	wgTestOK      = "ok"
	wgTestFailed  = "failed"
	wgTestUnknown = "unknown"
	wgTestWarning = "warning" // it works, or concerns only a part
	wgTestSkipped = "skipped" // it needs something that does not work, or is not used here
)

// wgTestCheck is one link of the chain.
type wgTestCheck struct {
	Step  string   `json:"step"`
	State string   `json:"state"`
	Found string   `json:"found"`         // what it is
	How   []string `json:"how,omitempty"` // how the command knows: what it read or measured
	Do    string   `json:"do,omitempty"`  // what to do about it
}

// wgTestReport is the answer of POST /api/wgmesh/test.
type wgTestReport struct {
	Site   string        `json:"site"`             // this site
	Role   string        `json:"role,omitempty"`   // anchor or spoke
	Target string        `json:"target,omitempty"` // the site that was asked about
	Result string        `json:"result"`           // ok, failed or unknown: that of the first check that is not good
	First  int           `json:"first"`            // its place in checks; -1: there is none
	Checks []wgTestCheck `json:"checks"`
	Sent   []string      `json:"sent,omitempty"` // what the command sent
}

// wgTestEnv is what the command asks the system; the tests have another one. Each may be nil.
type wgTestEnv struct {
	route     func(vrf string, to netip.Addr) (FwdLookup, error)
	linkMTU   func(name string) int // 0: not known
	knock     func(ctx context.Context, vrf string, to netip.AddrPort) error
	ping      func(ctx context.Context, vrf string, from, to netip.Addr, size int, df bool) (bool, string, error)
	ntp       func() *NTPStatus
	firewall  func(FWPacket) (*FWExplain, error)
	fence     func() (string, error)
	addresses func(name string) []netip.Addr
	inVRF     func(name string) string
}

var errKnockSilent = errors.New("no answer")

const (
	wgTestAnchors = 8 // anchors that get packets
	wgTestClock   = time.Minute
	wgTestQuiet   = 3 * time.Minute // a handshake older than this is no tunnel: wgFresh
)

type wgTester struct {
	wgTestEnv
	c      *Config
	m      *wgMesh // nil: the mesh does not run
	keys   *keyStore
	now    time.Time
	id     netip.Addr
	target netip.Addr
	r      wgTestReport

	// of the running mesh, read once
	view   *wgView
	trust  meshTrust
	enroll *wgEnrollStatus
	bgp    map[netip.Addr]BGPNeighborStatus
	shots  map[netip.AddrPort]error // what knocking gave
	pinged map[netip.Addr]string
	sentTo map[netip.Addr]bool
}

func (t *wgTester) add(step, state, found, do string, how ...string) {
	how = slices.DeleteFunc(how, func(s string) bool { return s == "" })
	t.r.Checks = append(t.r.Checks, wgTestCheck{Step: step, State: state, Found: found, How: how, Do: do})
}

func (t *wgTester) ok(step, found string, how ...string) { t.add(step, wgTestOK, found, "", how...) }
func (t *wgTester) skip(step, found string, how ...string) {
	t.add(step, wgTestSkipped, found, "", how...)
}

// bad: the chain has a fault already.
func (t *wgTester) bad() bool {
	return slices.ContainsFunc(t.r.Checks, func(c wgTestCheck) bool { return c.State == wgTestFailed || c.State == wgTestUnknown })
}

func (t *wgTester) ago(at time.Time) string {
	if at.IsZero() {
		return "never"
	}
	return max(0, t.now.Sub(at)).Round(time.Second).String() + " ago"
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// wgMeshTest goes through the chain. target is a site ID, or the zero address for this site and
// a look at each of the others.
func wgMeshTest(ctx context.Context, env wgTestEnv, c *Config, m *wgMesh, keys *keyStore, target netip.Addr, now time.Time) wgTestReport {
	t := &wgTester{wgTestEnv: env, c: c, m: m, keys: keys, now: now, target: target, view: &wgView{},
		shots: map[netip.AddrPort]error{}, pinged: map[netip.Addr]string{}, sentTo: map[netip.Addr]bool{}}
	if target.IsValid() {
		t.r.Target = target.String()
	}
	t.chain(ctx)
	t.r.First, t.r.Result = -1, wgTestOK
	for i, x := range t.r.Checks {
		if x.State == wgTestFailed || x.State == wgTestUnknown {
			t.r.First, t.r.Result = i, x.State
			break
		}
	}
	return t.r
}

func (t *wgTester) chain(ctx context.Context) {
	if !t.configuration() {
		return
	}
	if t.m != nil {
		t.view = t.m.view.Load()
		t.m.b.mu.Lock()
		t.trust = t.m.trust
		t.m.b.mu.Unlock()
		t.enroll = t.m.enroll.status(t.now)
		t.bgp = map[netip.Addr]BGPNeighborStatus{}
		for _, n := range t.m.b.NeighborStatus() {
			if a, err := netip.ParseAddr(n.Address); err == nil {
				t.bgp[a] = n
			}
		}
	} else {
		t.trust = t.c.WGMesh.trustFor(t.keys)
	}
	t.clock()
	if !t.certificate() {
		t.skip("mesh", "not looked at: without a valid certificate of its own the mesh is idle")
		return
	}
	if !t.running() {
		return
	}
	t.ownFirewall()
	t.underlay()
	anchor := t.c.WGMesh.role() == wgRoleAnchor
	if anchor {
		t.enrollPort()
	}
	if len(t.c.WGMesh.Anchors) > 0 {
		t.anchors(ctx)
	}
	if t.target.IsValid() {
		t.site(ctx, t.target, true)
		return
	}
	t.others()
}

// ---------------------------------------------------------------- this site

func (t *wgTester) configuration() bool {
	const step = "configuration"
	m := t.c.WGMesh
	if m == nil {
		t.add(step, wgTestFailed, "there is no \"wireguard mesh\" in the configuration", "configure it: docs/wg-mesh.md, \"Configure the routers\"")
		return false
	}
	t.r.Site, t.r.Role = m.SiteID, m.role()
	t.id, _ = netip.ParseAddr(m.SiteID)
	why, vrfs := t.c.wgMeshInactive()
	if t.c.BGP == nil {
		why = append(why, "no BGP instance: \"router bgp ASN\" is missing")
	}
	if len(m.TrustRoots) == 0 && m.SharedSecretKey == "" {
		why = append(why, "no trust root-key")
	}
	if len(m.Endpoints) == 0 {
		why = append(why, "no advertised endpoint: \"endpoint advertise\" is missing")
	}
	if len(why) > 0 {
		t.add(step, wgTestFailed, "the configuration is incomplete: "+strings.Join(why, "; "), "add what is missing under \"wireguard mesh\": nothing of the mesh runs before", "running configuration")
		return false
	}
	if t.target.IsValid() && t.target == t.id {
		t.target, t.r.Target = netip.Addr{}, ""
	}
	t.ok(step, fmt.Sprintf("site %s, %s, control port %d, %s", m.SiteID, m.role(), m.listenPort(), plural(len(m.Anchors), "anchor line", "anchor lines")))
	for _, v := range t.c.VRFs {
		if r := vrfs[v.Name]; len(r) > 0 {
			t.add(step, wgTestWarning, "vrf "+v.Name+" takes no part in the mesh: "+strings.Join(r, "; "), "complete its \"wireguard-overlay\", or remove the block", "running configuration")
		}
	}
	for _, w := range t.c.wgMeshWarnings() {
		t.add(step, wgTestWarning, w, "", "running configuration")
	}
	return true
}

// clock: wrong time makes good certificates invalid. Nothing here knows the right time, so
// only three things count: what NTP says, what this router itself has written down, and what
// others have signed.
func (t *wgTester) clock() {
	const step = "clock"
	says := "the clock says " + t.now.UTC().Format(time.RFC3339)
	var st *NTPStatus
	if t.ntp != nil {
		st = t.ntp()
	}
	ntp := "no NTP is configured: there is nothing to compare it with"
	synced := false
	if st != nil {
		switch {
		case st.ClockError != "":
			ntp = "NTP cannot set the clock: " + st.ClockError
		case st.Synchronized:
			synced = true
			ntp = fmt.Sprintf("NTP is synchronized with %s, offset %.0f ms", st.Reference, st.OffsetMS)
		default:
			ntp = "NTP is configured and not synchronized"
		}
	}
	if synced {
		t.ok(step, says+", and NTP agrees", ntp)
		return
	}
	set := "set the clock (\"clock set\") and configure \"ntp server\""
	if t.m != nil {
		if last := t.m.enroll.lastClock(); last.Sub(t.now) > wgTestClock {
			t.add(step, wgTestFailed, fmt.Sprintf("the clock went back by %s at least", last.Sub(t.now).Round(time.Second)), set, says, "this router used the time "+last.UTC().Format(time.RFC3339)+" for an enrollment before", ntp)
			return
		}
		t.m.b.mu.Lock()
		var ahead netip.Addr
		var by time.Duration
		n := 0
		for id, v := range t.m.highest {
			if d := time.UnixMilli(int64(min(v.Seq, 1<<53))).Sub(t.now); d > wgTestClock {
				n++
				if d > by {
					ahead, by = id, d
				}
			}
		}
		all := len(t.m.highest)
		t.m.b.mu.Unlock()
		if n > 1 && n*2 > all {
			t.add(step, wgTestFailed, fmt.Sprintf("the clock is behind: %d of %d sites have signed their advertisement at a later time, %s by %s", n, all, ahead, by.Round(time.Second)), set, says, ntp)
			return
		}
		if n > 0 {
			t.add(step, wgTestWarning, fmt.Sprintf("site %s has signed its advertisement %s after now: its clock is ahead, or ours is behind", ahead, by.Round(time.Second)), "compare the clocks of both routers", says, ntp)
			return
		}
	}
	t.ok(step, says+". Nothing speaks against it", ntp)
}

// certificate checks our own, and the root.
func (t *wgTester) certificate() bool {
	const step, rootStep = "own certificate", "root"
	m := t.c.WGMesh
	conf, err := t.c, error(nil)
	if m.SharedSecretKey != "" {
		if t.m == nil || t.m.own.Load() == nil {
			if _, err = sharedRoot(t.keys, m.SharedSecretKey); err != nil {
				t.add(step, wgTestFailed, err.Error(), "import the mesh's shared secret under that name: \"crypto key import\"", "key store")
				return false
			}
		}
		cp, mm := *t.c, *m
		mm.SigningKey, mm.Certificate = sharedSignName, sharedCertName
		cp.WGMesh, conf = &mm, &cp
	}
	own := (*wgCert)(nil)
	if t.m != nil {
		own = t.m.own.Load()
	}
	if own == nil || t.view.problem != "" {
		c, found, do := t.readOwn(conf.WGMesh)
		if found != "" {
			t.add(step, wgTestFailed, found, do, "key store")
			return false
		}
		own = c
	}
	root := slices.IndexFunc(t.trust.Roots, func(r ed25519.PublicKey) bool { return rootKeyID(r) == own.RootID })
	how := fmt.Sprintf("certificate %d of site %s, signed by the root %x, valid from %s to %s", own.Serial, own.SiteID, own.RootID, own.NotBefore.UTC().Format(time.RFC3339), own.NotAfter.UTC().Format(time.RFC3339))
	says := "the clock says " + t.now.UTC().Format(time.RFC3339)
	renew := "issue a new certificate with the root key (docs/wg-mesh.md, \"Provision each site\") and import it with \"crypto key import\""
	var want string
	switch {
	case t.now.Before(own.NotBefore):
		t.add(step, wgTestFailed, fmt.Sprintf("the certificate is not valid yet: it starts in %s", own.NotBefore.Sub(t.now).Round(time.Second)), "if the clock is behind, set it; otherwise wait, or issue the certificate again", how, says)
		return false
	case !t.now.Before(own.NotAfter):
		t.add(step, wgTestFailed, fmt.Sprintf("the certificate expired %s", t.ago(own.NotAfter)), renew+". If the clock is ahead, set it instead", how, says)
		return false
	case t.trust.Revoked[own.Serial]:
		t.add(step, wgTestFailed, "the certificate is revoked in this router's own configuration", renew+", or remove the \"trust revoke serial\" line if it is a mistake", how)
		return false
	case own.SiteID != t.id:
		want = fmt.Sprintf("the certificate is for the site %s, and this is the site %s", own.SiteID, t.id)
	case (own.Role == certRoleAnchor) != (m.role() == wgRoleAnchor):
		want = fmt.Sprintf("the certificate is for the role %s, and the configuration says %s", certRoleName(own.Role), m.role())
	case own.ASN != 0 && own.ASN != t.c.BGP.ASN:
		want = fmt.Sprintf("the certificate is for AS %d, and \"router bgp\" says %d", own.ASN, t.c.BGP.ASN)
	default:
		for _, v := range t.c.VRFs {
			if v.WG == nil || v.WG.ListenPort == 0 {
				continue
			}
			rts, _ := parseRTs(v.RouteTargets, v.ExportRT)
			for _, rt := range rts {
				if !slices.Contains(own.RTs, rt) {
					want = fmt.Sprintf("the certificate does not allow the route target %s of vrf %s", rtStrings([]uint64{rt})[0], v.Name)
				}
			}
		}
	}
	if want != "" {
		t.add(step, wgTestFailed, want, "make the configuration and the certificate say the same: "+renew, how)
		return false
	}
	if left := own.NotAfter.Sub(t.now); left < certWarnWindow && m.SharedSecretKey == "" {
		t.add(step, wgTestWarning, fmt.Sprintf("the certificate is valid, but only for %s more", left.Round(time.Minute)), renew, how)
	} else {
		t.ok(step, "valid until "+own.NotAfter.UTC().Format(time.RFC3339), how)
	}
	if root < 0 {
		var ids []string
		for _, r := range t.trust.Roots {
			ids = append(ids, fmt.Sprintf("%x", rootKeyID(r)))
		}
		t.add(rootStep, wgTestFailed, "the certificate was signed by a root key that this router does not trust", "write the public key of the mesh's root in \"trust root-key\", or have the certificate signed by the root of this mesh", how, "trusted roots: "+strings.Join(ids, ", "))
		return false
	}
	t.ok(rootStep, fmt.Sprintf("the certificate is signed by the trusted root %x", own.RootID))
	return true
}

// readOwn reads the keys as the mesh does. found says what is wrong.
func (t *wgTester) readOwn(m *WGMeshConfig) (c *wgCert, found, do string) {
	again := "generate or import it: docs/wg-mesh.md, \"Provision each site\""
	priv, err := t.keys.wireguardKey(m.IdentityKey)
	if err != nil {
		return nil, fmt.Sprintf("the WireGuard key %q of \"local-identity\" cannot be read: %v", m.IdentityKey, err), again
	}
	pub, err := wgPublicKey(priv)
	if err != nil {
		return nil, fmt.Sprintf("the WireGuard key %q is unusable: %v", m.IdentityKey, err), again
	}
	sign, err := t.keys.signingKey(m.SigningKey)
	if err != nil {
		return nil, fmt.Sprintf("the signing key %q cannot be read: %v", m.SigningKey, err), again
	}
	raw, err := t.keys.certificate(m.Certificate)
	if err != nil {
		return nil, fmt.Sprintf("the certificate %q cannot be read: %v", m.Certificate, err), "import the certificate that the root has issued for this site"
	}
	c, _, _, err = parseCert(raw)
	if err != nil {
		return nil, fmt.Sprintf("the certificate %q is damaged: %v", m.Certificate, err), "import it again"
	}
	reissue := "issue the certificate for the keys that this router has now"
	if c.WGKey != pub {
		return nil, fmt.Sprintf("the certificate is for the WireGuard key %s, and this router's key %q is %s", keyFingerprint(c.WGKey[:]), m.IdentityKey, keyFingerprint(pub[:])), reissue
	}
	if !slices.Equal(c.SignKey[:], sign[32:]) {
		return nil, fmt.Sprintf("the certificate is for another signing key than %q", m.SigningKey), reissue
	}
	if _, err := t.trust.verifyCert(raw, t.now); err != nil && strings.Contains(err.Error(), "bad signature") {
		return nil, "the signature of the certificate is wrong: it was changed after it was issued", "import it again, or issue a new one"
	}
	return c, "", ""
}

func (t *wgTester) running() bool {
	const step = "mesh"
	if t.m == nil {
		t.add(step, wgTestFailed, "the mesh does not run although its configuration is complete", "see \"show processes\" and the log for the unit wireguard-mesh", "the unit wireguard-mesh is not started")
		return false
	}
	if p := t.view.problem; p != "" {
		t.add(step, wgTestFailed, "the mesh is idle: "+p, t.advice(p), "the worker of the mesh says so")
		return false
	}
	if t.view.sites == nil && t.view.paths == nil && t.view.control == nil {
		t.add(step, wgTestUnknown, "the mesh has just started and has not finished its first pass", "run the test again in some seconds")
		return false
	}
	for _, p := range t.view.problems {
		t.add(step, wgTestWarning, "a part does not work, the rest goes on: "+p, t.advice(p), "the kernel or the file system refused it in the last pass")
	}
	if len(t.view.problems) == 0 {
		t.ok(step, "running, its devices and rules are as they should be")
	}
	if t.fence != nil {
		if mark, err := t.fence(); err == nil && mark == "" {
			t.add("firewall", wgTestWarning, "the nftables table inet bgprouter_wg is missing: somebody has deleted it", "find out what deletes it; the mesh loads it again within a second", "nftables has no such table")
		}
	}
	return true
}

// advice says what to do about an error of the system.
func (t *wgTester) advice(p string) string {
	for _, a := range []struct{ has, do string }{
		{"operation not supported", "the kernel has no WireGuard: load the module, or use a kernel with CONFIG_WIREGUARD"},
		{"not supported", "the kernel lacks it: load the module, or use another kernel"},
		{"permission denied", "the router needs the right to change the network (root, or CAP_NET_ADMIN)"},
		{"operation not permitted", "the router needs the right to change the network (root, or CAP_NET_ADMIN)"},
		{"no space left", "make room on the disk"},
		{"read-only", "make the directory of the configuration writable"},
		{"address already in use", "another program has the UDP port: stop it, or choose another \"listen-port\""},
		{"executable file not found", "install the program that it names"},
		{"no usable endpoint address", "the \"source-interface\" has no public address of the family: see \"show interfaces\""},
		{"cannot store", "the router must be able to write beside its configuration"},
	} {
		if strings.Contains(strings.ToLower(p), a.has) {
			return a.do
		}
	}
	return "see the log for more"
}

// ownFirewall asks this router's firewall rules about the mesh's own packets.
func (t *wgTester) ownFirewall() {
	const step = "own firewall"
	if t.firewall == nil || t.c.Firewall == nil {
		t.ok(step, "this router filters nothing: no firewall is configured")
		return
	}
	in, own := t.outside()
	if in == "" || !own.IsValid() {
		t.skip(step, "not looked at: the interface toward the Internet is not known")
		return
	}
	peer := netip.MustParseAddr("198.51.100.1")
	if own.Is6() {
		peer = netip.MustParseAddr("2001:db8::1")
	}
	type port struct {
		port int
		what string
	}
	ports := []port{{t.c.WGMesh.listenPort(), "the control tunnel"}}
	if t.c.WGMesh.role() == wgRoleAnchor {
		ports = append(ports, port{t.c.WGMesh.enrollPort(), "enrollment"})
		if t.c.WGMesh.Relay != nil && t.c.wgRelayProblem() == "" {
			first, _ := t.c.WGMesh.Relay.ports()
			ports = append(ports, port{first, "the relay"})
		}
	}
	for _, v := range t.c.VRFs {
		if v.WG != nil && v.WG.ListenPort != 0 {
			ports = append(ports, port{v.WG.ListenPort, "vrf " + v.Name})
		}
	}
	good := 0
	for _, p := range ports {
		x, err := t.firewall(FWPacket{In: in, Proto: 17, Src: peer, Dst: own, SPort: 51820, DPort: p.port, Time: t.now})
		if err != nil {
			t.add(step, wgTestWarning, "the firewall rules cannot be evaluated: "+err.Error(), "")
			return
		}
		if x.Verdict == "accept" {
			good++
			continue
		}
		rule := "the last step says " + x.Verdict
		if n := len(x.Steps); n > 0 {
			rule = x.Steps[n-1].Stage + ": " + x.Steps[n-1].Rule
		}
		t.add(step, wgTestFailed, fmt.Sprintf("this router's own firewall drops packets to UDP port %d (%s)", p.port, p.what), fmt.Sprintf("permit UDP port %d in that rule", p.port), rule,
			fmt.Sprintf("evaluated for a packet from %s on %s; \"show firewall explain\" does the same", peer, in))
	}
	if good == len(ports) {
		t.ok(step, fmt.Sprintf("lets the mesh's %s in on %s", plural(good, "UDP port", "UDP ports"), in), "the configured rules, evaluated for such packets")
	}
}

// outside is the interface toward the Internet, and our address on it.
func (t *wgTester) outside() (string, netip.Addr) {
	m := t.c.WGMesh
	global := func(as []netip.Addr) netip.Addr {
		for _, a := range as {
			if a.IsGlobalUnicast() && a.Zone() == "" {
				return a
			}
		}
		return netip.Addr{}
	}
	if m.SourceInterface != "" && t.addresses != nil {
		return m.SourceInterface, global(t.addresses(m.SourceInterface))
	}
	if t.route == nil {
		return "", netip.Addr{}
	}
	for _, to := range t.anchorAddrs() {
		if l, err := t.route(m.VRF, to); err == nil && l.Error == "" && l.Iface != "" {
			src, _ := netip.ParseAddr(l.PrefSrc)
			return l.Iface, src
		}
	}
	for _, ep := range m.Endpoints {
		if a, err := netip.ParseAddr(ep.Address); err == nil {
			to := netip.MustParseAddr("192.0.2.1")
			if a.Is6() {
				to = netip.MustParseAddr("2001:db8::1")
			}
			if l, err := t.route(m.VRF, to); err == nil && l.Error == "" && l.Iface != "" {
				return l.Iface, a
			}
		}
	}
	return "", netip.Addr{}
}

func (t *wgTester) anchorAddrs() (out []netip.Addr) {
	for _, a := range t.c.WGMesh.Anchors {
		if ip, err := netip.ParseAddr(a.Address); err == nil && !slices.Contains(out, ip.Unmap()) {
			out = append(out, ip.Unmap())
		}
	}
	return out
}

func (t *wgTester) underlay() {
	const step = "underlay"
	m := t.c.WGMesh
	n := len(t.r.Checks)
	if m.VRF != "" && t.inVRF != nil && !slices.ContainsFunc(t.c.VRFs, func(v VRFConfig) bool { return v.Name == m.VRF }) {
		t.add(step, wgTestFailed, "the underlay vrf "+m.VRF+" does not exist", "create it, or correct the \"vrf\" line of the mesh", "running configuration")
		return
	}
	if m.SourceInterface != "" && t.addresses != nil {
		as := t.addresses(m.SourceInterface)
		for _, ep := range m.Endpoints {
			if ep.Address != "" || ep.Mode == wgEndpointModeNAT {
				continue
			}
			if !slices.ContainsFunc(as, func(a netip.Addr) bool {
				return a.IsGlobalUnicast() && a.Zone() == "" && a.Is4() == (ep.Family == "ipv4")
			}) {
				t.add(step, wgTestFailed, fmt.Sprintf("the interface %s has no %s address", m.SourceInterface, familyName(ep.Family)), "bring the uplink up: see \"show interfaces\" and \"show ip interface brief\" (a cable, a PPPoE session or a DHCP lease may be missing)",
					fmt.Sprintf("its addresses: %v", as))
			}
		}
		if t.inVRF != nil && len(as) > 0 {
			if in := t.inVRF(m.SourceInterface); in != m.VRF {
				t.add(step, wgTestFailed, fmt.Sprintf("the interface %s is in %s, and the mesh sends in %s", m.SourceInterface, tableText(in), tableText(m.VRF)), "correct \"vrf\" under \"wireguard mesh\", or the interface's VRF", "the kernel's interface table")
			}
		}
	}
	if t.route != nil {
		for _, to := range t.anchorAddrs() {
			l, err := t.route(m.VRF, to)
			if err != nil {
				l.Error = err.Error()
			}
			bad := l.Error
			if bad == "" && slices.Contains([]string{"unreachable", "blackhole", "prohibit"}, l.Type) {
				bad = fmt.Sprintf("the route %s is %s", l.Prefix, l.Type)
			}
			if bad == "" && strings.HasPrefix(l.Iface, "wg-") {
				bad = fmt.Sprintf("the route %s leads into the mesh's own tunnel %s", l.Prefix, l.Iface)
			}
			if bad != "" {
				t.add(step, wgTestFailed, fmt.Sprintf("there is no route to the anchor %s in %s", to, tableText(m.VRF)), "check the uplink and the default route: \"show ip route\"", "the kernel's answer to a route lookup: "+bad)
				continue
			}
			via := "directly"
			if l.Gateway != "" {
				via = "via " + l.Gateway
			}
			t.ok(step, fmt.Sprintf("the anchor %s is reached %s, %s", to, via, l.Iface), fmt.Sprintf("the kernel's route %s, source %s", l.Prefix, l.PrefSrc))
		}
	}
	if len(t.r.Checks) == n {
		var eps []string
		for _, ep := range m.Endpoints {
			eps = append(eps, strings.TrimSpace(strings.Join([]string{ep.Family, ep.Mode, ep.Address}, " ")))
		}
		t.ok(step, "advertises "+strings.Join(eps, ", "))
	}
	if m.role() == wgRoleAnchor && t.addresses != nil {
		for _, ep := range m.Endpoints {
			if a, err := netip.ParseAddr(ep.Address); err == nil && len(t.addresses("")) > 0 && !slices.Contains(t.addresses(""), a) {
				t.add(step, wgTestWarning, fmt.Sprintf("the advertised address %s is on no interface of this host", a), fmt.Sprintf("good if the provider translates it to this host; then its firewall must let in UDP %d and %d", m.listenPort(), m.enrollPort()), "the host's addresses")
			}
		}
	}
}

func familyName(f string) string {
	if f == "ipv6" {
		return "global IPv6"
	}
	return "IPv4"
}

func tableText(vrf string) string {
	if vrf == "" {
		return "the global table"
	}
	return "vrf " + vrf
}

// ---------------------------------------------------------------- anchors

// enrollPort: this anchor's own port, and whom it refused.
func (t *wgTester) enrollPort() {
	const step = "enrollment port"
	m := t.c.WGMesh
	problem := ""
	if run := t.m.runner.Load(); run != nil {
		problem = run.problem()
	}
	if problem != "" {
		t.add(step, wgTestFailed, fmt.Sprintf("UDP port %d is not open: %s", m.enrollPort(), problem), t.advice(problem), "the error of the socket")
		return
	}
	n := t.enroll.Requests["accepted"]
	total := uint64(0)
	for _, v := range t.enroll.Requests {
		total += v
	}
	found := fmt.Sprintf("UDP port %d is open, %d of at most %d sites are enrolled", m.enrollPort(), len(t.enroll.Sites), t.enroll.Maximum)
	how := fmt.Sprintf("%d requests arrived since the start, %d were accepted", total, n)
	if total == 0 {
		t.add(step, wgTestWarning, found+". No request has arrived since the start", fmt.Sprintf("if sites should be enrolling: does a firewall in front of this host (the provider's, too) let in UDP %d and %d?", m.enrollPort(), m.listenPort()), how)
	} else {
		t.ok(step, found, how)
	}
	if t.target.IsValid() {
		return // site() says it
	}
	rows := t.m.enroll.refusals.list("enrollment")
	rows = slices.DeleteFunc(rows, func(r wgRefusal) bool { return t.now.Sub(r.At) > time.Hour })
	for _, r := range rows[:min(len(rows), 5)] {
		t.add("enrollment", wgTestWarning, "refused: "+r.Reason, enrollAdvice(r.Result), fmt.Sprintf("a request from %s, %s, %s", r.From, t.ago(r.At), plural(r.Count, "time", "times")))
	}
}

// enrollAdvice says what to do about a refused enrollment, on the anchor's side.
func enrollAdvice(result string) string {
	switch result {
	case "certificate":
		return "on the site: \"test wireguard mesh\" checks its certificate. Issue it again if this is its real state"
	case "replayed":
		return "if the site's clock was wrong before or went back: \"clear wireguard mesh enrollment SITE\" here. Otherwise somebody sends recorded requests, which do no harm"
	case "clock":
		return "set the clock of the site"
	case "duplicate-key":
		return "two sites have a copy of one key or site ID: give each its own, with a certificate of its own"
	case "full":
		return "raise \"enrollment maximum-sites\", or remove sites that are gone with \"clear wireguard mesh enrollment SITE\""
	case "undecryptable", "other-key":
		return "the site's \"anchor\" line has another key than this anchor: compare it with \"show crypto key wireguard\""
	case "rate-limited":
		return "too many requests from one address, or in all"
	}
	return "see the log at debug level"
}

func (t *wgTester) anchors(ctx context.Context) {
	up := 0
	rows := t.enroll.Anchors
	probe := rows
	var ports []netip.AddrPort
	conf := t.m.enroll.anchorPorts()
	for i, a := range probe {
		if i < wgTestAnchors && !t.anchorUp(a) && i < len(conf) {
			ports = append(ports, conf[i].Asks...)
			ports = append(ports, conf[i].Tunnel...)
		}
	}
	t.shoot(ctx, ports)
	for i, a := range rows {
		c := enrollAnchorConf{}
		if i < len(conf) {
			c = conf[i]
		}
		if t.anchor(ctx, a, c) {
			up++
		}
	}
	// one anchor is enough: the faults of the others are no end of the chain
	if up > 0 && up < len(rows) {
		for i := range t.r.Checks {
			if x := &t.r.Checks[i]; strings.HasPrefix(x.Step, "anchor ") && (x.State == wgTestFailed || x.State == wgTestUnknown) {
				x.State = wgTestWarning
				x.How = append(x.How, "another anchor works: the mesh goes on with it")
			}
		}
	}
	if len(rows) == 0 {
		t.add("anchors", wgTestUnknown, "no anchor line is in use yet", "run the test again in some seconds: the mesh has just started, or the lines name this router itself")
	}
}

func (t *wgTester) anchorUp(a wgAnchorStatus) bool {
	return a.Session && t.now.Sub(a.LastHandshake) < wgTestQuiet
}

// anchor checks one anchor: whether UDP gets there, enrollment, the control tunnel, BGP.
func (t *wgTester) anchor(ctx context.Context, a wgAnchorStatus, c enrollAnchorConf) bool {
	step := "anchor " + a.Address
	at, _ := netip.ParseAddrPort(a.Address)
	onIt := "on the anchor, run its test for this site: \"test wireguard mesh site " + t.id.String() + "\" on a router, \"bgprouter anchor test -site " + t.id.String() + "\" on a small anchor. It tells what it refuses, which it never does over the network"
	if a.Line != "" {
		t.add(step, wgTestWarning, a.Line, "change the line as it says", "the anchor's own certificate")
	}
	state := fmt.Sprintf("%s, last answer %s, last handshake %s, %s without success", a.State, t.ago(a.Answered), t.ago(a.LastHandshake), plural(a.Tries, "request", "requests"))
	ask, reach := t.shots[at], ""
	if ask != nil && ask != errKnockSilent {
		reach = ask.Error()
	}
	hs := t.now.Sub(a.LastHandshake) < wgTestQuiet
	switch {
	case t.anchorUp(a):
		t.ok(step, fmt.Sprintf("enrolled with %s, the control tunnel and the BGP session are up", a.Site), state)
		return true
	case a.Site == "" && a.Reason != "" && a.Reason != enrollNoAnswer && !strings.Contains(a.Reason, "the tunnel is up"):
		// our own refusal of its answer, or our own socket
		do := "the anchor needs a valid certificate of this mesh's root: run its test there"
		if slices.ContainsFunc([]string{"unreachable", "no route", "not permitted", "does not exist", "refused", "cannot save"}, func(s string) bool { return strings.Contains(a.Reason, s) }) {
			do = t.advice(a.Reason)
			if strings.Contains(a.Reason, "does not exist") {
				do = "create the VRF, or correct the \"vrf\" line of the mesh"
			}
		}
		t.add(step, wgTestFailed, "enrollment fails: "+a.Reason, do, state)
	case errors.Is(ask, syscall.ECONNREFUSED):
		t.add(step, wgTestFailed, fmt.Sprintf("the host %s answers that its UDP port %d is closed: no anchor listens there", at.Addr(), at.Port()), "start the anchor, or correct address and port in the \"anchor\" line", "ICMP port unreachable, in answer to one datagram", state)
	case reach != "":
		t.add(step, wgTestFailed, fmt.Sprintf("packets to %s do not arrive: %s", at.Addr(), reach), "check the way there with \"traceroute\" and the address in the \"anchor\" line", "the answer to one datagram", state)
	case !hs && a.Answered.IsZero():
		t.silent(ctx, step, at, onIt, state)
	case !hs:
		port := "?"
		var shot error
		for i, x := range c.Asks {
			if x == at && i < len(c.Tunnel) {
				port, shot = fmt.Sprint(c.Tunnel[i].Port()), t.shots[c.Tunnel[i]]
			}
		}
		how := []string{state, t.traffic(a.Site, "wg-ctl")}
		if errors.Is(shot, syscall.ECONNREFUSED) {
			t.add(step, wgTestFailed, fmt.Sprintf("the anchor answers enrollments, but its UDP port %s for the tunnel is closed", port), "correct \"port\" in the \"anchor\" line, or look at the anchor's device wg-ctl", append(how, "ICMP port unreachable, in answer to one datagram")...)
			break
		}
		if t.now.Sub(a.Answered) > wgTestQuiet {
			t.silent(ctx, step, at, onIt, append(how, "it has answered before")...)
			break
		}
		t.add(step, wgTestUnknown, fmt.Sprintf("the anchor answers enrollments, but no WireGuard handshake completes on UDP port %s", port), fmt.Sprintf("let UDP %s through every firewall between the two, in both directions. WireGuard says nothing to packets that it refuses, so it can also be a key: %s", port, onIt), how...)
	case !a.Session:
		t.session(ctx, step, at, a, state, onIt)
	}
	return false
}

// silent: nothing answers. An anchor that refuses a request is silent, too.
func (t *wgTester) silent(ctx context.Context, step string, at netip.AddrPort, onIt string, how ...string) {
	how = append(how, fmt.Sprintf("one datagram to UDP port %d had no answer either: an anchor does not answer what is not a valid request, so this does not tell whether the port is open", at.Port()))
	alive, text := t.echo(ctx, at.Addr())
	how = append(how, text)
	can := fmt.Sprintf("either a firewall drops UDP %d, the anchor is not running, or it got the requests and refuses them (certificate, clock, another key in the \"anchor\" line)", at.Port())
	if !alive {
		can = fmt.Sprintf("either the host is down or the address is wrong, a firewall drops UDP %d and ping, or the anchor refuses the requests", at.Port())
	}
	t.add(step, wgTestUnknown, "the anchor does not answer. From here nobody can tell why: "+can, onIt, how...)
}

func (t *wgTester) echo(ctx context.Context, to netip.Addr) (alive bool, text string) {
	if t.ping == nil {
		return false, ""
	}
	if s, ok := t.pinged[to]; ok {
		return strings.Contains(s, "answers ping"), s
	}
	got, _, err := t.ping(ctx, t.c.WGMesh.VRF, netip.Addr{}, to, 100, false)
	text = fmt.Sprintf("the host %s does not answer ping", to)
	if err != nil {
		text = "ping could not be sent: " + err.Error()
	} else if got {
		text = fmt.Sprintf("the host %s answers ping", to)
	}
	t.r.Sent = append(t.r.Sent, fmt.Sprintf("1 ICMP echo to %s", to))
	t.pinged[to] = text
	return got, text
}

// shoot sends a datagram to each port, all at the same time.
func (t *wgTester) shoot(ctx context.Context, ports []netip.AddrPort) {
	if t.knock == nil {
		return
	}
	ports = ports[:min(len(ports), 4*wgTestAnchors)]
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, to := range ports {
		t.r.Sent = append(t.r.Sent, fmt.Sprintf("1 datagram of 1 octet to %s (UDP)", to))
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := t.knock(ctx, t.c.WGMesh.VRF, to)
			mu.Lock()
			t.shots[to] = err
			mu.Unlock()
		}()
	}
	wg.Wait()
}

func (t *wgTester) traffic(site, dev string) string {
	for _, p := range t.view.paths {
		if p.Site == site && p.Device == dev {
			return fmt.Sprintf("%s: %d octets sent to %s, %d received", dev, p.TxBytes, p.Endpoint, p.RxBytes)
		}
	}
	return ""
}

// session: the tunnel is there and BGP is not.
func (t *wgTester) session(ctx context.Context, step string, at netip.AddrPort, a wgAnchorStatus, state, onIt string) {
	id, _ := netip.ParseAddr(a.Site)
	n, ok := t.bgp[id]
	how := []string{state, t.traffic(a.Site, "wg-ctl")}
	tunnel := "the control tunnel is up"
	if !strings.Contains(strings.ToLower(n.LastError), "refused") { // that is an answer from inside of it
		// A handshake says that it worked then. The anchor may have gone since.
		tunnel = "the control tunnel worked " + t.ago(a.LastHandshake)
		if alive, text := t.echo(ctx, at.Addr()); alive {
			how = append(how, text)
		} else if ok {
			t.silent(ctx, step, at, onIt, append(how, fmt.Sprintf("the BGP session with %s is gone: %s", a.Site, orStr(n.LastError, n.State)))...)
			return
		}
	}
	switch {
	case !ok:
		t.add(step, wgTestUnknown, tunnel+", but this router has no BGP neighbor "+a.Site+" yet", "run the test again in some seconds", how...)
	case n.LastError != "":
		t.add(step, wgTestFailed, fmt.Sprintf("%s, but the BGP session with %s is not up (%s): %s", tunnel, a.Site, n.State, n.LastError), bgpAdvice(n.LastError, onIt), append(how, "the last error of the session")...)
	default:
		t.add(step, wgTestUnknown, fmt.Sprintf("%s, but the BGP session with %s is not up (%s), and no error is known", tunnel, a.Site, n.State), onIt, how...)
	}
}

func bgpAdvice(e, onIt string) string {
	l := strings.ToLower(e)
	switch {
	case strings.Contains(l, "refused"):
		return "the other side has no neighbor for this site yet, or its BGP does not run: " + onIt
	case strings.Contains(l, "timeout"), strings.Contains(l, "no route"), strings.Contains(l, "unreachable"):
		return "packets pass in the tunnel's handshake but not inside of it: does another route or interface have the site ID? " + onIt
	case strings.Contains(l, "as number"), strings.Contains(l, "bad peer as"), strings.Contains(l, "2/2"):
		return "the AS numbers do not fit: every site needs one of its own, the one in its certificate"
	case strings.Contains(l, "maximum"), strings.Contains(l, "prefix"):
		return "the site has sent more routes than \"automatic-sessions maximum-prefix\" allows"
	}
	return onIt
}

// ---------------------------------------------------------------- another site

// others looks at every other site without sending anything, and says what its first fault is.
func (t *wgTester) others() {
	ids := map[netip.Addr]bool{}
	for id := range t.view.sites {
		ids[id] = true
	}
	for _, s := range t.enroll.Sites {
		if id, err := netip.ParseAddr(s.Site); err == nil {
			ids[id] = true
		}
	}
	delete(ids, t.id)
	clients := map[string]bool{}
	for _, a := range t.enroll.Anchors {
		clients[a.Site] = true
	}
	good, bad := 0, 0
	for _, id := range slices.SortedFunc(maps.Keys(ids), netip.Addr.Compare) {
		if clients[id.String()] {
			continue // said above
		}
		sub := *t
		sub.knock, sub.ping, sub.r = nil, nil, wgTestReport{}
		sub.site(context.Background(), id, false)
		i := slices.IndexFunc(sub.r.Checks, func(c wgTestCheck) bool { return c.State == wgTestFailed || c.State == wgTestUnknown })
		if i < 0 {
			good++
			continue
		}
		if bad++; bad > 20 {
			continue
		}
		c := sub.r.Checks[i]
		c.Step = "site " + id.String() + ": " + c.Step
		c.How = append(c.How, "\"test wireguard mesh site "+id.String()+"\" has more")
		t.r.Checks = append(t.r.Checks, c)
	}
	for _, r := range t.refused("") {
		t.r.Checks = append(t.r.Checks, r)
	}
	switch {
	case good+bad == 0 && t.bad():
		t.skip("sites", "no other site is known: first what is above")
	case good+bad == 0:
		t.add("sites", wgTestWarning, "no other site is known yet", "enroll another site, or ask with \"test wireguard mesh site ID\" about one that should be here")
	case bad > 20:
		t.add("sites", wgTestWarning, fmt.Sprintf("%d of %d sites have a fault, 20 are listed", bad, good+bad), "")
	default:
		t.ok("sites", fmt.Sprintf("%d of %d other sites are in order", good, good+bad))
	}
	if why := t.view.noRoutes; why != "" {
		t.add("VPN routes", wgTestFailed, why, "configure \"direct-peering\" on the sites, or use an anchor without \"discovery-only\"", "the anchors say so when a site enrolls")
	}
}

// refused lists the advertisements refused lately: of a site, or of all.
func (t *wgTester) refused(site string) (out []wgTestCheck) {
	for _, r := range t.m.refusals.list("advertisement") {
		if site != "" && r.Site != site || t.now.Sub(r.At) > time.Hour || r.Reason == "our own site" {
			continue
		}
		if len(out) == 5 {
			break
		}
		out = append(out, wgTestCheck{Step: "advertisement", State: wgTestWarning, Found: fmt.Sprintf("the advertisement of site %s from %s is refused: %s", r.Site, r.From, r.Reason), Do: advertAdvice(r.Reason),
			How: []string{fmt.Sprintf("%s, %s", t.ago(r.At), plural(r.Count, "time", "times"))}})
	}
	return out
}

// advertAdvice says what to do about a refused advertisement.
func advertAdvice(why string) string {
	switch rejectCategory(why) {
	case "expired":
		if strings.Contains(why, "not valid before") {
			return "the site's certificate starts later: is the clock of this router behind?"
		}
		return "issue a new certificate for the site. If it is good for another year, this router's clock is ahead"
	case "certificate":
		if strings.Contains(why, "unknown root") {
			return "the site belongs to another mesh, or one of the two routers has another \"trust root-key\""
		}
		if strings.Contains(why, "not valid before") {
			return "the site's certificate starts later: is the clock of this router behind?"
		}
		return "issue the certificate of the site again, for its site ID and its keys of now"
	case "revoked":
		return "the serial is revoked here (\"trust revoke serial\"). The site needs a new certificate if it is to come back"
	case "bad-signature":
		return "the site signs with another key than its certificate names, or the advertisement was changed on the way"
	case "asn-mismatch", "as-path", "first-as":
		return "give the site the AS number of its certificate; every site needs one of its own"
	case "old-version":
		return "another router uses the same site ID, or the site has come back with an older key. If it was installed again, give it a new key and certificate"
	case "route-target":
		return "the site has a VRF that its certificate does not allow: issue the certificate with that route target"
	case "anchor-mismatch":
		return "the key in the \"anchor\" line is not the anchor's: compare it with \"show crypto key wireguard\" there"
	case "no-attribute", "bad-attribute":
		return "a BGP router between the sites removes or changes the attribute: the session must run from site to anchor directly"
	case "max-prefix":
		return "raise \"automatic-sessions maximum-prefix\""
	case "bad-advertisement", "bad-endpoint", "next-key":
		return "the site runs a version that speaks another format: bring both to the same release"
	}
	return "see the log at debug level on this router"
}

// site goes through what belongs to one other site. send: packets may be sent.
func (t *wgTester) site(ctx context.Context, id netip.Addr, send bool) {
	name := id.String()
	e, enrolled := t.m.enroll.peers()[id]
	there := "\"test wireguard mesh site " + t.id.String() + "\" on the other site tells its side"
	if t.c.WGMesh.role() == wgRoleAnchor && send {
		t.enrollment(id, enrolled)
	}
	r := t.view.sites[id]
	if r == nil {
		t.unheard(id, enrolled)
		return
	}
	if r.stale {
		t.add("advertisement", wgTestWarning, fmt.Sprintf("no BGP session vouches for the site since %s: what is known comes from the site cache", t.ago(r.staleSince)), "its tunnels go on. Bring an anchor back before its certificate or the cache's time ends", fmt.Sprintf("epoch %d", r.site.Epoch))
	} else {
		t.ok("advertisement", fmt.Sprintf("received from %s %s", r.from, t.ago(r.at)), fmt.Sprintf("key %s, epoch %d, AS %d", keyFingerprint(r.site.PublicKey[:]), r.site.Epoch, r.asn))
	}
	cert := fmt.Sprintf("certificate %d, role %s, valid from %s to %s", r.cert.Serial, certRoleName(r.cert.Role), r.cert.NotBefore.UTC().Format(time.RFC3339), r.cert.NotAfter.UTC().Format(time.RFC3339))
	switch {
	case !t.trust.holds(r.cert, t.now):
		t.add("certificate", wgTestFailed, "the certificate of the site is no longer valid here", "issue a new one for the site", cert)
		return
	case r.cert.NotAfter.Sub(t.now) < certWarnWindow:
		t.add("certificate", wgTestWarning, fmt.Sprintf("valid, but only for %s more", r.cert.NotAfter.Sub(t.now).Round(time.Minute)), "issue a new one for the site in time", cert)
	default:
		t.ok("certificate", "valid, and signed by the root", cert)
	}

	var ctl *wgPathStatus
	var rows []wgPathStatus
	for i, p := range t.view.paths {
		switch {
		case p.Site != name:
		case p.Device == "wg-ctl":
			ctl = &t.view.paths[i]
		default:
			rows = append(rows, p)
		}
	}
	shared := t.sharedVRFs(r.site)
	if ctl == nil {
		for other, o := range t.view.sites {
			if other != id && o.site.PublicKey == r.site.PublicKey {
				t.add("key", wgTestFailed, fmt.Sprintf("the sites %s and %s have the same WireGuard key: neither gets a tunnel", id, other), "give each site a key of its own, with a certificate for it", "both advertisements name the key "+keyFingerprint(r.site.PublicKey[:]))
				return
			}
		}
		t.add("tunnel", wgTestUnknown, "the site is known, but has no tunnel here yet", "run the test again in some seconds", "no row in \"show wireguard mesh paths\"")
		return
	}
	anchorPeer := r.cert.Role == certRoleAnchor || t.c.WGMesh.role() == wgRoleAnchor
	if len(shared) == 0 && !anchorPeer {
		var ours, its []string
		for _, v := range t.c.VRFs {
			if v.WG != nil && v.WG.ListenPort != 0 {
				rts, _ := parseRTs(v.RouteTargets, v.ImportRT)
				ours = append(ours, v.Name+" imports "+strings.Join(rtStrings(rts), " "))
			}
		}
		for _, v := range r.site.VRFs {
			its = append(its, rtStrings([]uint64{v.RT})...)
		}
		t.add("VRFs", wgTestFailed, "the two sites have no VRF in common, so no customer traffic can pass", "import a route target in a VRF that the other site exports", "here: "+orStr(strings.Join(ours, "; "), "no overlay VRF"), "the site exports: "+orStr(strings.Join(its, " "), "nothing"))
		return
	}
	use := rows
	needCtl := enrolled || e.Client || t.bgp[id].Address != ""
	if needCtl || len(rows) == 0 {
		use = append([]wgPathStatus{*ctl}, rows...)
	}
	worked := false
	for _, p := range use {
		if t.tunnel(ctx, p, r.site, there, send) {
			worked = true
		}
	}
	if !worked {
		t.skip("MTU", "not looked at: no tunnel to the site works")
		return
	}
	if n, ok := t.bgp[id]; ok {
		if n.State == "Established" {
			t.ok("BGP session", "established with the site itself", "up for "+n.Uptime)
		} else {
			state, do := wgTestWarning, "the routes come over the anchors meanwhile. "+there
			if enrolled {
				state, do = wgTestFailed, there
			}
			t.add("BGP session", state, fmt.Sprintf("the session with the site is not up (%s)", n.State), do, orStr(n.LastError, "no error is known"))
		}
	}
	if len(shared) > 0 {
		t.mtu(ctx, rows, r.site, send)
		t.routes(id, shared, there)
	}
}

// enrollment, on an anchor: has the site enrolled here, and if not, what was refused?
func (t *wgTester) enrollment(id netip.Addr, enrolled bool) {
	const step = "enrollment"
	how := ""
	for _, s := range t.enroll.Sites {
		if s.Site == id.String() {
			how = fmt.Sprintf("enrolled %s, last handshake %s", t.ago(s.Enrolled), t.ago(s.LastSeen))
		}
	}
	rows := slices.DeleteFunc(t.m.enroll.refusals.list("enrollment"), func(r wgRefusal) bool { return r.Site != id.String() })
	if enrolled {
		if len(rows) > 0 && t.now.Sub(rows[0].At) < 10*time.Minute {
			t.add(step, wgTestWarning, "the site is enrolled, but a later request was refused: "+rows[0].Reason, enrollAdvice(rows[0].Result), how, fmt.Sprintf("from %s, %s", rows[0].From, t.ago(rows[0].At)))
			return
		}
		t.ok(step, "the site is enrolled here", how)
		return
	}
	if len(rows) > 0 {
		t.add(step, wgTestFailed, "the site asks to enroll and is refused: "+rows[0].Reason, enrollAdvice(rows[0].Result), fmt.Sprintf("%s from %s, the last %s", plural(rows[0].Count, "request", "requests"), rows[0].From, t.ago(rows[0].At)))
		return
	}
	// those that do not say who they are
	var odd []string
	for _, r := range t.m.enroll.refusals.list("enrollment") {
		if r.Site == "" && t.now.Sub(r.At) < time.Hour {
			odd = append(odd, fmt.Sprintf("from %s, %s: %s", r.From, t.ago(r.At), r.Reason))
		}
	}
	if len(t.view.sites) > 0 && t.view.sites[id] != nil {
		t.skip(step, "the site is not enrolled at this anchor, but at another one")
		return
	}
	how = fmt.Sprintf("%d requests have arrived since the start, none names the site", t.requests())
	do := "on the site, run \"test wireguard mesh\": does its \"anchor\" line have this host's address, UDP port and key? Does a firewall in front of this host let the port in?"
	if len(odd) > 0 {
		t.add(step, wgTestUnknown, "no enrollment of the site has arrived, but some whose sender could not be read", do+" Compare the key in its line with this anchor's", append([]string{how}, odd[:min(3, len(odd))]...)...)
		return
	}
	t.add(step, wgTestUnknown, "no enrollment of the site has arrived here since the start", do, how)
}

func (t *wgTester) requests() (n uint64) {
	for _, v := range t.enroll.Requests {
		n += v
	}
	return n
}

// unheard: there is no advertisement of the site.
func (t *wgTester) unheard(id netip.Addr, enrolled bool) {
	const step = "advertisement"
	for _, r := range t.refused(id.String()) {
		r.State = wgTestFailed
		t.r.Checks = append(t.r.Checks, r)
		return
	}
	n := t.bgp[id]
	switch {
	case enrolled && n.State != "Established":
		t.add(step, wgTestFailed, fmt.Sprintf("the site is enrolled, but has sent nothing: there is no BGP session with it (%s)", orStr(n.State, "no neighbor")), "run \"test wireguard mesh\" on the site", orStr(n.LastError, "no error is known"), t.traffic(id.String(), "wg-ctl"))
	case enrolled:
		t.add(step, wgTestUnknown, "the session with the site is up, but no advertisement has arrived", "run \"test wireguard mesh\" on the site: is its mesh idle?")
	case t.bad():
		t.skip(step, "no advertisement of the site is here: first what is above")
	default:
		up := 0
		for _, a := range t.enroll.Anchors {
			if t.anchorUp(a) {
				up++
			}
		}
		if t.c.WGMesh.role() == wgRoleAnchor {
			t.add(step, wgTestFailed, "the site is not known here, and no other anchor has passed it on", "enroll the site: run \"test wireguard mesh\" there")
			return
		}
		t.add(step, wgTestFailed, fmt.Sprintf("no anchor knows the site: the sessions with %s are up, and none has sent it or had it refused here", plural(up, "anchor", "anchors")), "is the site ID right? If so, run \"test wireguard mesh\" on that site, and on an anchor \"test wireguard mesh site "+id.String()+"\"",
			fmt.Sprintf("%s known: %s", plural(len(t.view.sites), "site is", "sites are"), siteList(t.view.sites)))
	}
}

func siteList(m map[netip.Addr]*wgLearned) string {
	ids := slices.SortedFunc(maps.Keys(m), netip.Addr.Compare)
	var out []string
	for _, id := range ids[:min(len(ids), 10)] {
		out = append(out, id.String())
	}
	if len(ids) > 10 {
		out = append(out, fmt.Sprintf("and %d more", len(ids)-10))
	}
	return strings.Join(out, ", ")
}

// sharedVRFs are our overlay VRFs that the site is in, too.
func (t *wgTester) sharedVRFs(s *wgSiteAdvert) (out []string) {
	if t.m.vrfs == nil {
		return nil
	}
	for _, v := range t.m.vrfs.list() {
		if v.cfg.WG != nil && v.cfg.WG.ListenPort != 0 {
			if _, ok := wgRemoteVRF(s, v.p.importRT); ok {
				out = append(out, v.name)
			}
		}
	}
	return out
}

// tunnel checks one device's tunnel to the site: endpoint, NAT, handshake, BFD.
func (t *wgTester) tunnel(ctx context.Context, p wgPathStatus, s *wgSiteAdvert, there string, send bool) bool {
	step := "tunnel " + p.Device
	hs := "last handshake " + t.ago(p.LastHandshake)
	bytes := fmt.Sprintf("%d octets sent, %d received", p.TxBytes, p.RxBytes)
	fresh := !p.LastHandshake.IsZero() && t.now.Sub(p.LastHandshake) < wgTestQuiet
	if n := p.NAT; n != nil {
		t.natPath(n)
	}
	var eps []string
	for _, ep := range s.Endpoints {
		if ep.Flags == wgEPNAT {
			eps = append(eps, "behind NAT")
		} else {
			eps = append(eps, netip.AddrPortFrom(ep.Addr, ep.Port).String())
		}
	}
	its := "the site advertises: " + strings.Join(eps, ", ")
	switch {
	case p.State == wgNATOff:
		t.add("NAT", wgTestFailed, p.State, "remove \"no nat-traversal\", or give one of the two sites a public address", its)
	case p.State == wgNoNeed && p.Device == "wg-ctl":
		t.skip(step, p.State)
	case strings.HasPrefix(p.State, "no direct path"):
		t.add("NAT", wgTestFailed, p.State, "configure \"relay\" on an anchor that both sites enroll with, or give one of the two a public address", its)
	case p.State == "no common endpoint":
		t.add("endpoint", wgTestFailed, "the two sites have no address family in common", "advertise an endpoint of a family that both have (\"endpoint advertise ipv4|ipv6\")", its, "this site advertises: "+t.ownEndpoints())
	case p.Problem != "":
		do := t.advice(p.Problem)
		if p.State == "address conflict" {
			do = "give each site a \"tunnel-address\" of its own in the VRF"
		}
		t.add(step, wgTestFailed, p.State+": "+p.Problem, do, hs, bytes)
	case p.State == "up":
		t.ok(step, "works, over "+p.Endpoint, hs, bytes)
		return true
	case fresh && p.State == "bfd down":
		t.add(step, wgTestFailed, "the keys agree, but BFD is down inside the tunnel, so no routes use it", "a tunnel that lost its path recovers within seconds. If it stays: is BFD off at the other site (\"no bfd\"), or is its \"tunnel-address\" another one? "+there, hs, bytes, "endpoint "+p.Endpoint)
	case fresh:
		t.add(step, wgTestUnknown, "a handshake has completed, but the path is not in use yet: "+p.State, "run the test again in some seconds", hs, bytes, "endpoint "+p.Endpoint)
	case p.NAT != nil && p.NAT.Path == "down":
		return false // said above
	case p.Endpoint == wgEndpointText(netip.AddrPort{}):
		t.add(step, wgTestFailed, "the site is behind NAT and has not called this router yet", "this router cannot call it. On the site: does a firewall drop its UDP packets to this router's address? "+there, its)
	default:
		t.silentTunnel(ctx, step, p, there, send, hs, bytes, its)
	}
	return false
}

// silentTunnel: packets go out and nothing comes back.
func (t *wgTester) silentTunnel(ctx context.Context, step string, p wgPathStatus, there string, send bool, how ...string) {
	to, err := netip.ParseAddrPort(p.Endpoint)
	if err != nil {
		t.add(step, wgTestUnknown, "no handshake with the site", there, how...)
		return
	}
	how = append(how, "endpoint "+p.Endpoint)
	if t.route != nil {
		if l, err := t.route(t.c.WGMesh.VRF, to.Addr()); err != nil || l.Error != "" {
			t.add(step, wgTestFailed, fmt.Sprintf("there is no route to the site's address %s in %s", to.Addr(), tableText(t.c.WGMesh.VRF)), "check the uplink: \"show ip route\"", append(how, "the kernel's answer to a route lookup: "+orStr(l.Error, errText(err)))...)
			return
		}
	}
	if send && t.knock != nil {
		t.shoot(ctx, []netip.AddrPort{to})
		if e := t.shots[to]; errors.Is(e, syscall.ECONNREFUSED) {
			t.add(step, wgTestFailed, fmt.Sprintf("the host %s answers that its UDP port %d is closed", to.Addr(), to.Port()), "is the site's mesh running, and is it still behind this address? If a NAT or firewall is in front of it, the port must lead to the site", append(how, "ICMP port unreachable, in answer to one datagram")...)
			return
		} else if e != nil && e != errKnockSilent {
			t.add(step, wgTestFailed, fmt.Sprintf("packets to %s do not arrive: %v", to.Addr(), e), "check the way there with \"traceroute\"", append(how, "the answer to one datagram")...)
			return
		}
		_, text := t.echo(ctx, to.Addr())
		how = append(how, text)
	}
	if p.NAT != nil && p.NAT.Path == "punched" {
		t.add(step, wgTestUnknown, fmt.Sprintf("a hole through the NATs is punched, but no handshake completes through it yet (%s)", to),
			"run the test again in some seconds: a path that stays silent is given up, and the relay carries the traffic meanwhile. "+there, how...)
		return
	}
	t.add(step, wgTestUnknown, fmt.Sprintf("the site does not answer at %s: no handshake completes. Either UDP port %d is blocked on the way in one direction, the site is down, or it does not know this site", to.Addr(), to.Port()),
		fmt.Sprintf("let UDP %d in at the site's firewall and at this one. %s", to.Port(), there), how...)
}

func (t *wgTester) ownEndpoints() string {
	st := localMeshStatus(t.c, t.keys, t.now, func(n string) []netip.Addr {
		if t.addresses == nil {
			return nil
		}
		return t.addresses(n)
	})
	return orStr(strings.Join(st.Endpoints, ", "), "nothing")
}

// natPath says how two sites behind NAT are joined.
func (t *wgTester) natPath(n *punchStatus) {
	const step = "NAT"
	how := []string{}
	if n.Public.IsValid() {
		how = append(how, fmt.Sprintf("the anchor sees this site at %s", n.Public))
	}
	how = append(how, "this site's NAT: "+n.NAT)
	if n.PeerNATVaries {
		how = append(how, "the other site's NAT gives another port per destination")
	}
	how = append(how, fmt.Sprintf("%s to punch a hole, %d worked", plural(n.Attempts, "attempt", "attempts"), n.Successes))
	switch n.Path {
	case "punched":
		t.ok(step, fmt.Sprintf("%s: a hole is punched, direct since %s", n.Device, t.ago(n.Since)), how...)
	case "relay":
		if n.Result != "" {
			how = append(how, "the last attempt: "+n.Result)
		}
		t.ok(step, fmt.Sprintf("%s: joined by the relay of anchor %s since %s. It works; a direct path would be faster", n.Device, n.Anchor, t.ago(n.Since)), how...)
	default:
		do := "let UDP out to the relay ports of the anchors; on an anchor see \"show wireguard mesh relay\""
		switch {
		case strings.Contains(n.Result, "not registered"):
			do = "run the test on the other site: it does not reach the relay, or is down"
		case strings.Contains(n.Result, "not enrolled"):
			do = "both sites must be enrolled at the anchor with the relay"
		case strings.Contains(n.Result, "limit"), strings.Contains(n.Result, "no port"):
			do = "raise the limits under \"relay\" on the anchor"
		}
		t.add(step, wgTestFailed, n.Device+": both sites are behind NAT, and nothing joins them: "+n.Result, do, how...)
	}
}

// wgOverhead is what WireGuard adds to a packet.
func wgOverhead(outer netip.Addr) int {
	if outer.Is6() {
		return 80
	}
	return 60
}

func (t *wgTester) mtu(ctx context.Context, rows []wgPathStatus, s *wgSiteAdvert, send bool) {
	const step = "MTU"
	for _, p := range rows {
		if p.State != "up" || t.linkMTU == nil {
			continue
		}
		inner := t.linkMTU(p.Device)
		to, err := netip.ParseAddrPort(p.Endpoint)
		if inner == 0 || err != nil {
			continue
		}
		how := []string{fmt.Sprintf("%s has the MTU %d, and WireGuard adds %d octets", p.Device, inner, wgOverhead(to.Addr()))}
		if t.route != nil {
			if l, err := t.route(t.c.WGMesh.VRF, to.Addr()); err == nil && l.Iface != "" {
				if out := t.linkMTU(l.Iface); out > 0 {
					how = append(how, fmt.Sprintf("the way out, %s, has the MTU %d", l.Iface, out))
					if inner+wgOverhead(to.Addr()) > out {
						t.add(step, wgTestFailed, fmt.Sprintf("full packets do not fit: %s lets in packets of %d octets, and %s carries %d with them wrapped", p.Device, inner, l.Iface, out-wgOverhead(to.Addr())),
							fmt.Sprintf("set \"mtu %d\" under the VRF's \"wireguard-overlay\"", out-wgOverhead(to.Addr())), how...)
						continue
					}
				}
			}
		}
		v := t.m.vrfs.lookup(p.VRF)
		if !send || t.ping == nil || v == nil {
			t.ok(step, p.Device+": full packets fit into the first link", how...)
			continue
		}
		remote, _ := wgRemoteVRF(s, v.p.importRT)
		peer := remote.TunnelAddr.Addr()
		if !peer.IsValid() {
			t.ok(step, p.Device+": full packets fit into the first link. The rest of the way was not measured: the site has no tunnel address in the VRF", how...)
			continue
		}
		t.r.Sent = append(t.r.Sent, fmt.Sprintf("up to 3 ICMP echoes to %s in vrf %s, the largest with %d octets", peer, p.VRF, inner))
		small, _, err := t.ping(ctx, p.VRF, netip.Addr{}, peer, 100, true)
		if err != nil || !small {
			t.add(step, wgTestWarning, fmt.Sprintf("%s: the site does not answer ping at its tunnel address %s, so the largest packet cannot be measured", p.Device, peer), "allow ICMP there, if you want it measured", append(how, errText(err))...)
			continue
		}
		big, why, _ := t.ping(ctx, p.VRF, netip.Addr{}, peer, inner, true)
		if !big {
			big, why, _ = t.ping(ctx, p.VRF, netip.Addr{}, peer, inner, true) // one may get lost
		}
		if big {
			t.ok(step, fmt.Sprintf("%s: packets of %d octets reach the site", p.Device, inner), append(how, "ICMP echoes that may not be fragmented")...)
			continue
		}
		t.add(step, wgTestFailed, fmt.Sprintf("%s: small packets reach the site, those of %d octets do not. A link on the way carries less, and does not say so", p.Device, inner),
			"set a smaller \"mtu\" under the VRF's \"wireguard-overlay\" at both sites: 1380 and 1280 are good tries", append(how, "an ICMP echo of 100 octets was answered, two full ones were not"+ifText(why, ": ", ""))...)
	}
}

func ifText(s, before, after string) string {
	if s == "" {
		return ""
	}
	return before + s + after
}

// routes: the customers' routes of the site, per VRF.
func (t *wgTester) routes(id netip.Addr, vrfs []string, there string) {
	const step = "VPN routes"
	if t.view.noRoutes != "" {
		t.add(step, wgTestFailed, t.view.noRoutes, "configure \"direct-peering\" on both sites, or use an anchor without \"discovery-only\"", "the anchors say so when a site enrolls")
		return
	}
	got := map[uint64]int{}
	all := 0
	b := t.m.b
	here := map[nlri]bool{}
	b.mu.Lock()
	for n, d := range b.dests {
		if !isVPN(n.Fam) {
			continue
		}
		for _, p := range d.paths {
			if p.src != nil && p.Attrs != nil && p.Attrs.NextHop == id {
				all++
				here[n] = true
				for _, c := range p.Attrs.ExtCommunities {
					got[c]++
				}
				break
			}
		}
	}
	b.mu.Unlock()
	var lost []wgRefusal
	for _, r := range t.m.refusals.list("route") {
		if r.Site == id.String() && !here[r.n] && t.now.Sub(r.At) < time.Hour {
			lost = append(lost, r)
		}
	}
	if len(lost) > 0 {
		r := lost[0]
		do := "run the test on the site, and compare the route targets of the VRF there with its certificate"
		if strings.Contains(r.Reason, "not known") {
			do = "first its advertisement: see above"
		}
		t.add(step, wgTestFailed, fmt.Sprintf("%s of the site refused, for example %s: %s", plural(len(lost), "route", "routes"), r.n.String(), r.Reason), do, fmt.Sprintf("received from %s %s", r.From, t.ago(r.At)))
	}
	for _, name := range vrfs {
		v := t.m.vrfs.lookup(name)
		if v == nil || v.mrib == nil {
			continue
		}
		offered := 0
		for rt := range v.p.importRT {
			offered = max(offered, got[rt])
		}
		selected, allowed := 0, 0
		for _, r := range v.mrib.Selected() {
			if r.Encap == "wireguard" && r.wgPeer == id {
				selected++
			}
		}
		v.mrib.mu.Lock()
		for p, who := range v.mrib.wgAllowed {
			if r := v.mrib.selSet["bgp"][p]; who == id && r != nil && r.Encap == "wireguard" {
				allowed++
			}
		}
		v.mrib.mu.Unlock()
		how := fmt.Sprintf("vrf %s: %d routes received from the site, %d selected, %d of them allowed in the tunnel and in the kernel's table", name, offered, selected, allowed)
		switch {
		case offered == 0 && len(lost) > 0:
		case offered == 0:
			t.add(step, wgTestWarning, "the site announces no customer routes in vrf "+name, "does the VRF there have connected or redistributed networks, and an export route target that vrf "+name+" imports? "+there, how, fmt.Sprintf("%d routes of the site in all VRFs", all))
		case selected == 0:
			t.add(step, wgTestWarning, "the site's routes in vrf "+name+" are not used: others are better, or the \"import map\" refuses them", "see \"show ip route vrf "+name+"\" and \"show bgp vpnv4\"", how)
		case allowed < selected:
			t.add(step, wgTestFailed, fmt.Sprintf("%d selected routes are not in the kernel: their tunnel does not take them", selected-allowed), "see \"Problem\" in \"show wireguard mesh paths\"", how)
		default:
			t.ok(step, fmt.Sprintf("vrf %s: %s of the site in use", name, plural(selected, "route", "routes")), how)
		}
		t.forwarding(name, id)
	}
}

// forwarding asks the router's firewall about a customer's packet.
func (t *wgTester) forwarding(vrf string, id netip.Addr) {
	if t.firewall == nil || t.c.Firewall == nil {
		return
	}
	v := t.m.vrfs.lookup(vrf)
	var lan, far netip.Prefix
	var port string
	for _, r := range v.mrib.Selected() {
		switch {
		case r.Encap == "wireguard" && r.wgPeer == id && !far.IsValid():
			far = r.Prefix
		case r.Proto == "connected" && ifNameOf(r.Ifindex) != "wg-"+vrf && !lan.IsValid():
			lan, port = r.Prefix, ifNameOf(r.Ifindex)
		}
	}
	if !lan.IsValid() || !far.IsValid() || lan.Addr().Is4() != far.Addr().Is4() || port == "" {
		return
	}
	icmp := 1
	typ := 8
	if lan.Addr().Is6() {
		icmp, typ = 58, 128
	}
	dev := "wg-" + vrf
	for _, k := range []FWPacket{
		{In: port, Out: dev, Proto: icmp, ICMPType: typ, Src: lan.Addr().Next(), Dst: far.Addr().Next(), Time: t.now},
		{In: dev, Out: port, Proto: icmp, ICMPType: typ, Src: far.Addr().Next(), Dst: lan.Addr().Next(), Time: t.now},
	} {
		x, err := t.firewall(k)
		if err != nil || x.Verdict == "accept" {
			continue
		}
		rule := x.Verdict
		if n := len(x.Steps); n > 0 {
			rule = x.Steps[n-1].Stage + ": " + x.Steps[n-1].Rule
		}
		t.add("firewall", wgTestWarning, fmt.Sprintf("this router's firewall drops ping from %s to %s (%s to %s)", k.Src, k.Dst, k.In, k.Out), "if customers should pass, permit it there; \"show firewall explain\" tells about other packets", rule)
		return
	}
}

// ---------------------------------------------------------------- what was refused

// wgRefusal is something that came from outside and was not taken.
type wgRefusal struct {
	What   string // enrollment, renewal, join token; advertisement, route, list
	Site   string // whom it was about; for an enrollment as the sender says; "" = it does not tell
	From   string // the neighbor, or the address
	Result string // an enrollment's: as in the counters
	Reason string
	At     time.Time
	Count  int
	n      nlri // the route
}

// wgRefusals keeps the last refusals, for the operator's question why something is missing. It
// is bounded, and what anybody can send (no valid certificate) does not crowd out the rest.
type wgRefusals struct {
	mu   sync.Mutex
	rows [2][]wgRefusal // [1]: of senders without a valid certificate
}

const (
	wgRefusalsKept = 64
	wgRefusalsWeak = 16
)

func (l *wgRefusals) add(r wgRefusal) {
	l.mu.Lock()
	defer l.mu.Unlock()
	k, limit := 0, wgRefusalsKept
	if r.Result != "" && (r.Site == "" || strings.Contains(r.Reason, "another root") || strings.Contains(r.Reason, "unknown root") || strings.Contains(r.Reason, "signature") || strings.Contains(r.Reason, "malformed")) {
		k, limit = 1, wgRefusalsWeak
	}
	r.Count = 1
	rows := l.rows[k]
	if i := slices.IndexFunc(rows, func(o wgRefusal) bool {
		return o.What == r.What && o.Site == r.Site && o.From == r.From && o.Result == r.Result && o.n == r.n
	}); i >= 0 {
		r.Count = rows[i].Count + 1
		rows = slices.Delete(rows, i, i+1)
	}
	if len(rows) >= limit {
		rows = slices.Delete(rows, 0, len(rows)-limit+1)
	}
	l.rows[k] = append(rows, r)
}

// taken forgets what was refused of a site: now it was accepted.
func (l *wgRefusals) taken(what, site, from string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for k := range l.rows {
		l.rows[k] = slices.DeleteFunc(l.rows[k], func(r wgRefusal) bool { return r.What == what && r.Site == site && (from == "" || r.From == from) })
	}
}

// list returns the refusals of one kind, the newest first.
func (l *wgRefusals) list(what string) (out []wgRefusal) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, rows := range l.rows {
		for _, r := range rows {
			if r.What == what {
				out = append(out, r)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b wgRefusal) int { return b.At.Compare(a.At) })
	return out
}

// enrollClaim is the site that a certificate names, whoever signed it: for a message.
func enrollClaim(raw []byte) string {
	if c, _, _, err := parseCert(raw); err == nil {
		return "site " + c.SiteID.String() + ": "
	}
	return ""
}

// refusalKind is what a request was for, by its result.
func refusalKind(res string) string {
	switch res {
	case "not-renewed", "no-issuer":
		return "renewal"
	case "not-joined":
		return "join token"
	}
	return "enrollment"
}

// enrollRefusal makes the record of a refused enrollment; its reason begins with the site.
func enrollRefusal(from netip.AddrPort, res, why string, now time.Time) wgRefusal {
	r := wgRefusal{What: refusalKind(res), From: from.Addr().String(), Result: res, Reason: why, At: now}
	if s, ok := strings.CutPrefix(why, "site "); ok {
		if id, _, ok := strings.Cut(s, ": "); ok {
			if a, err := netip.ParseAddr(id); err == nil {
				r.Site = a.String()
			}
		}
	}
	return r
}

// lastClock is the latest time that our clock had when this router sent an enrollment.
func (e *wgEnroll) lastClock() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return time.UnixMilli(int64(min(e.real, 1<<53))) // not e.clock, which every restart puts ahead
}

// anchorPorts are the addresses of the anchors, in the order of status().
func (e *wgEnroll) anchorPorts() (out []enrollAnchorConf) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, a := range e.anchors {
		out = append(out, a.conf)
	}
	return out
}

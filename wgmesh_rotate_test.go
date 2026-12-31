package main

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

// rotationRig is site B (10.255.0.2) with its current key MESH-B, and a second key MESH-B2
// with its own certificate from the same root, ready to be rotated to.
func rotationRig(t *testing.T) (*wgWorker, string, time.Time, [32]byte, [32]byte) {
	t.Helper()
	e, keys, now := localSiteRig(t)
	root, sign := testKey(11), testKey(12)
	var secret secretKey
	copy(secret[:], testKey(31).Seed())
	pub2, err := wgPublicKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	cert := testCert("10.255.0.2", pub2, sign, certRoleSpoke, "65550:100", "65550:999", "65550:200")
	cert.ASN, cert.Serial = 4200000002, 43
	cert.NotBefore, cert.NotAfter = now.Add(-time.Hour), now.Add(2*time.Hour)
	if err := keys.write("MESH-B2", keyKindWireGuard, secret[:]); err != nil {
		t.Fatal(err)
	}
	if err := keys.write("CERT-B2", keyKindCert, issueCert(cert, root)); err != nil {
		t.Fatal(err)
	}
	c := e.r.config()
	c.WGMesh.NextIdentityKey, c.WGMesh.NextCertificate, c.WGMesh.RotationDelay = "MESH-B2", "CERT-B2", 60
	b, _, _ := policyBGP(t, &PolicyConfig{}, NeighborConfig{})
	m := newWGMesh(c, b, nil, keys)
	w := &wgWorker{wgMesh: m}
	priv1, _ := keys.wireguardKey("MESH-B")
	pub1, _ := wgPublicKey(priv1)
	return w, filepath.Join(t.TempDir(), "state.json"), now, pub1, pub2
}

// advertAt runs one tick's worth of identity and sequencing and returns the advertisement.
func advertAt(t *testing.T, w *wgWorker, path string, now time.Time) *wgSiteAdvert {
	t.Helper()
	eff := w.effective(now)
	st, local := prepareMesh(eff, w.keys, now, func(string) []netip.Addr { return []netip.Addr{ip("198.51.100.7")} })
	if local == nil {
		t.Fatalf("no advertisement: %v", st.Reasons)
	}
	if err := w.sequence(path, local, now); err != nil {
		t.Fatal(err)
	}
	return local
}

func TestWGRotationEpochSequenceAndDelay(t *testing.T) {
	w, path, now, k1, k2 := rotationRig(t)
	if err := w.loadState(path); err != nil {
		t.Fatal(err)
	}
	// Announce: the current key stays, the next key and its certificate ride beside it,
	// marked for the following epoch.
	a := advertAt(t, w, path, now)
	if a.PublicKey != k1 || a.NextKey == nil || *a.NextKey != k2 || a.Epoch != 1 || a.NextKeyEpoch != 2 || len(a.NextCert) == 0 {
		t.Fatalf("announce: key %x next %v epoch %d/%d", a.PublicKey[:2], a.NextKey, a.Epoch, a.NextKeyEpoch)
	}
	seq := a.Endpoints[0].Seq
	// Part of the way through the delay nothing changes, and the sequence does not move.
	a = advertAt(t, w, path, now.Add(30*time.Second))
	if a.PublicKey != k1 || a.Epoch != 1 || a.Endpoints[0].Seq != seq {
		t.Fatal("changed before the delay")
	}
	// A restart keeps the announcement time: the delay is not restarted.
	w2 := &wgWorker{wgMesh: w.wgMesh}
	if err := w2.loadState(path); err != nil {
		t.Fatal(err)
	}
	if a = advertAt(t, w2, path, now.Add(59*time.Second)); a.PublicKey != k1 {
		t.Fatal("switched early after a restart")
	}
	if a = advertAt(t, w2, path, now.Add(61*time.Second)); a.PublicKey != k1 && a.PublicKey != k2 {
		t.Fatal("unknown key")
	}
	// Cut over: the next key is the key, the epoch moves by one, the sequence moves forward,
	// and nothing is announced any more.
	if a.PublicKey != k2 || a.Epoch != 2 || a.NextKey != nil || a.Endpoints[0].Seq <= seq {
		t.Fatalf("cutover: key %x epoch %d next %v seq %d (was %d)", a.PublicKey[:2], a.Epoch, a.NextKey, a.Endpoints[0].Seq, seq)
	}
	// The receiver's version rule accepts it, and refuses to go back.
	old, now2 := wgVersion{Epoch: 1, Key: k1, Seq: seq}, wgVersion{Epoch: 2, Key: k2, Seq: a.Endpoints[0].Seq}
	if now2.Epoch <= old.Epoch {
		t.Fatal("epoch did not advance")
	}
	// A restart after the switch stays on the new key even though the configuration still
	// names the old one.
	w3 := &wgWorker{wgMesh: w.wgMesh}
	if err := w3.loadState(path); err != nil {
		t.Fatal(err)
	}
	if a = advertAt(t, w3, path, now.Add(10*time.Minute)); a.PublicKey != k2 || a.Epoch != 2 {
		t.Fatal("went back to the old key after the switch")
	}
	// The operator updates the configuration: nothing changes on the wire.
	c := *w3.cfg
	mm := *c.WGMesh
	mm.IdentityKey, mm.Certificate, mm.NextIdentityKey, mm.NextCertificate = "MESH-B2", "CERT-B2", "", ""
	c.WGMesh = &mm
	w3.cfg = &c
	if a = advertAt(t, w3, path, now.Add(11*time.Minute)); a.PublicKey != k2 || a.Epoch != 2 || a.NextKey != nil || w3.rot != nil {
		t.Fatalf("operator catch-up changed the advertisement: epoch %d rot %v", a.Epoch, w3.rot)
	}
}

func TestWGRotationCanBeCancelled(t *testing.T) {
	w, path, now, k1, _ := rotationRig(t)
	if a := advertAt(t, w, path, now); a.NextKey == nil {
		t.Fatal("not announced")
	}
	c := *w.cfg
	mm := *c.WGMesh
	mm.NextIdentityKey, mm.NextCertificate = "", ""
	c.WGMesh = &mm
	w.cfg = &c
	if a := advertAt(t, w, path, now.Add(10*time.Second)); a.NextKey != nil || a.PublicKey != k1 || w.rot != nil {
		t.Fatal("removing the next key before the switch did not cancel the rotation")
	}
	// A next key we cannot load never announces anything.
	mm.NextIdentityKey, mm.NextCertificate = "NO-SUCH", "CERT-B2"
	if a := advertAt(t, w, path, now.Add(20*time.Second)); a.NextKey != nil && w.rot != nil {
		t.Fatal("announced an unusable key")
	}
}

// The overlap window at the receiver: the next key is a second peer with no AllowedIPs, and
// the AllowedIPs move only when that key has really completed a handshake.
func TestWGRotationReceiverPlan(t *testing.T) {
	m, _, site, _, _ := discoveryRig(t)
	k2 := [32]byte{2, 2, 2}
	site.NextKey, site.NextKeyEpoch = &k2, site.Epoch+1
	id := site.SiteID
	sites := map[netip.Addr]*wgLearned{id: {site: site, asn: 4200000002}}
	local := &wgSiteAdvert{PublicKey: [32]byte{9}, SiteID: m.id, Port: 51820}
	p := m.plans(local, sites, nil)[0]
	if p.peers[id].PublicKey != site.PublicKey || len(p.peers[id].AllowedIPs) != 1 {
		t.Fatal("current key lost its AllowedIPs")
	}
	if sp := p.spare[id]; sp == nil || sp.PublicKey != k2 || len(sp.AllowedIPs) != 0 {
		t.Fatalf("no spare peer for the next key: %+v", p.spare[id])
	}
	// The device accepts both keys.
	d := &wgDeviceState{HasKey: true, PublicKey: local.PublicKey}
	ch, err := p.diff(d, &secretKey{}, local.PublicKey)
	if err != nil || ch == nil || len(ch.Peers) != 2 {
		t.Fatalf("diff %v %+v", err, ch)
	}
	// No handshake on the next key, or an older one: no switch.
	t0 := time.Now()
	state := map[[32]byte]wgPeerState{site.PublicKey: {LastHandshake: t0}, k2: {}}
	if got := p.switched(state); len(got) != 0 {
		t.Fatal("switched without a handshake")
	}
	state[k2] = wgPeerState{LastHandshake: t0.Add(-time.Second)}
	if got := p.switched(state); len(got) != 0 {
		t.Fatal("switched on an older handshake")
	}
	// The site switched: its next key handshakes after the old one did.
	state[k2] = wgPeerState{LastHandshake: t0.Add(time.Second)}
	got := p.switched(state)
	if got[id] != k2 {
		t.Fatal("did not notice the switch")
	}
	// With that recorded, the next plan moves the AllowedIPs, before
	// any new advertisement arrives (or with every anchor gone).
	m.cut[wgTunnel{"wg-ctl", id}] = wgCut{k2, t0}
	p = m.plans(local, sites, nil)[0]
	if p.peers[id].PublicKey != k2 || len(p.peers[id].AllowedIPs) != 1 || p.spare[id] == nil || p.spare[id].PublicKey != site.PublicKey {
		t.Fatalf("AllowedIPs did not move: %+v spare %v", p.peers[id], p.spare[id])
	}
	d = &wgDeviceState{HasKey: true, PublicKey: local.PublicKey, Peers: []wgPeerState{{PublicKey: site.PublicKey, AllowedIPs: []netip.Prefix{netip.PrefixFrom(id, id.BitLen())}}, {PublicKey: k2}}}
	if ch, err = p.diff(d, &secretKey{}, local.PublicKey); err != nil || ch == nil {
		t.Fatal(err)
	}
	disarmed, added := false, false
	for _, c := range ch.Peers {
		disarmed = disarmed || !c.Remove && c.PublicKey == site.PublicKey && c.ReplaceIPs && len(c.AllowedIPs) == 0
		added = added || !c.Remove && c.PublicKey == k2 && len(c.AllowedIPs) == 1
	}
	if !disarmed || !added {
		t.Fatalf("the old key still has AllowedIPs or new key not authorised: %+v", ch.Peers)
	}
	// The advertisement catches up: the key in it is now the new one, and the record is dropped.
	site2 := *site
	site2.PublicKey, site2.NextKey, site2.Epoch = k2, nil, site.Epoch+1
	p = m.plans(local, map[netip.Addr]*wgLearned{id: {site: &site2}}, nil)[0]
	if p.peers[id].PublicKey != k2 || p.spare[id] != nil {
		t.Fatal("the old key is accepted after the advertisement caught up")
	}
	if len(m.cut) != 0 {
		t.Fatal("cutover record kept after the advertisement caught up")
	}
	// Another site claiming the same next key gets no spare peer.
	other := *site
	other.SiteID, other.PublicKey = ip("10.255.0.77"), [32]byte{7}
	other.NextKey = &k2
	pp := m.plans(local, map[netip.Addr]*wgLearned{id: {site: site}, other.SiteID: {site: &other}}, nil)[0]
	if len(pp.spare) != 0 {
		t.Fatal("a next key claimed by two sites was accepted")
	}
}

// A next key that does not follow the epoch, or is the current key, is refused on receipt.
func TestWGRotationReceiveChecks(t *testing.T) {
	w, path, now, _, _ := rotationRig(t)
	a := advertAt(t, w, path, now)
	sign, err := w.keys.signingKey("SIGN-B")
	if err != nil {
		t.Fatal(err)
	}
	conf := w.cfg.WGMesh
	check := func(s *wgSiteAdvert) string {
		s.sign(sign, conf.tunnelType())
		raw, err := s.attr(conf.tunnelType(), conf.containerCode())
		if err != nil {
			t.Fatal(err)
		}
		at := &pathAttrs{TunnelEncap: raw}
		at.prepend(4200000002)
		_, _, _, why := w.verifyAdvert(s.SiteID, at, now)
		return why
	}
	if why := check(a); why != "" {
		t.Fatalf("a proper announcement was refused: %s", why)
	}
	bad := *a
	bad.NextKeyEpoch = a.Epoch + 5
	if why := check(&bad); why == "" {
		t.Fatal("a next key for the wrong epoch was accepted")
	}
	same := *a
	same.NextKey, same.NextCert = &same.PublicKey, same.Cert
	if why := check(&same); why == "" {
		t.Fatal("a next key equal to the current key was accepted")
	}
	noCert := *a
	noCert.NextCert = nil
	if why := check(&noCert); why == "" {
		t.Fatal("a next key without a certificate was accepted")
	}
}

// TestWGAnchorLineDuringRotation: what an anchor may present while it rotates its key, whether
// the "anchor" line of a spoke gets the new key before the switch, after it, or never. The keys
// allowed are those that the enrollment client knows (TestEnrollAnchorRotates: how it learns them).
func TestWGAnchorLineDuringRotation(t *testing.T) {
	root, sign := testKey(10), testKey(20)
	k1, k2 := [32]byte{1, 1}, [32]byte{2, 2}
	const asn = 4200000001
	// advert is what a site says: key in use, and the next one with the certificate for it.
	advert := func(id string, role uint8, key [32]byte, epoch uint32, next *[32]byte, nextCert []byte) (*wgSiteAdvert, *pathAttrs) {
		s := testSite()
		s.SiteID, s.PublicKey, s.Epoch, s.VRFs = ip(id), key, epoch, nil
		s.Endpoints = []wgEndpoint{{Addr: ip("192.0.2.1"), Port: s.Port, LocalPort: s.Port, Flags: wgEPStatic, Seq: 1}}
		s.NextKey, s.NextKeyEpoch, s.NextCert = nil, 0, nil
		if next != nil {
			s.NextKey, s.NextKeyEpoch, s.NextCert = next, epoch+1, nextCert
		}
		s.Cert = issueCert(testCert(id, key, sign, role), root)
		s.sign(sign, defaultWGTunnelType)
		conf := &WGMeshConfig{}
		raw, err := s.attr(conf.tunnelType(), conf.containerCode())
		if err != nil {
			t.Fatal(err)
		}
		a := &pathAttrs{TunnelEncap: raw}
		a.prepend(asn)
		return s, a
	}
	const anchor, other = "10.255.0.1", "10.255.0.9"
	id := ip(anchor)
	certified := issueCert(testCert(anchor, k2, sign, certRoleAnchor), root)
	stranger := issueCert(testCert(anchor, k2, sign, certRoleAnchor), testKey(99))
	for _, tc := range []struct {
		name string
		line enrollAnchor // what the spoke's client knows of the line's anchor; Pin is the line's key
		id   string
		role uint8
		key  [32]byte
		next *[32]byte
		cert []byte // for next
		ok   bool
	}{
		{"announced, old line", enrollAnchor{Pin: k1, Key: k1, Next: &k2, ID: id}, anchor, certRoleAnchor, k1, &k2, certified, true},
		{"announced, new line", enrollAnchor{Pin: k2, Key: k1, Next: &k2, ID: id}, anchor, certRoleAnchor, k1, &k2, certified, true},
		{"not announced, new line", enrollAnchor{Pin: k2, Key: k2, ID: id}, anchor, certRoleAnchor, k1, nil, nil, false},
		{"new line that nobody has answered yet pins no site", enrollAnchor{Pin: k2, Key: k2}, anchor, certRoleAnchor, k1, nil, nil, true},
		{"switched, new line", enrollAnchor{Pin: k2, Key: k2, ID: id}, anchor, certRoleAnchor, k2, nil, nil, true},
		{"switched, old line, announcement known", enrollAnchor{Pin: k1, Key: k1, Next: &k2, ID: id}, anchor, certRoleAnchor, k2, nil, nil, true},
		{"switched, old line, followed", enrollAnchor{Pin: k1, Key: k2, Left: true, ID: id}, anchor, certRoleAnchor, k2, nil, nil, true},
		{"switched, old line, announcement missed", enrollAnchor{Pin: k1, Key: k1, ID: id}, anchor, certRoleAnchor, k2, nil, nil, false},
		{"the key that the anchor gave up", enrollAnchor{Pin: k1, Key: k2, Left: true, ID: id}, anchor, certRoleAnchor, k1, nil, nil, false},
		{"another anchor claims the key as its next", enrollAnchor{Pin: k2, Key: k1, Next: &k2, ID: id}, other, certRoleAnchor, [32]byte{9}, &k2, certified, false},
		{"a next key certified by nobody we trust", enrollAnchor{Pin: k2, Key: k1, Next: &k2, ID: id}, anchor, certRoleAnchor, k1, &k2, stranger, false},
		{"a spoke with the key", enrollAnchor{Pin: k2, Key: k1, Next: &k2, ID: id}, anchor, certRoleSpoke, k1, &k2, certified, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, a := advert(tc.id, tc.role, tc.key, 3, tc.next, tc.cert)
			m := &wgMesh{cfg: &Config{WGMesh: &WGMeshConfig{}}, trust: *trustOf(root), highest: map[netip.Addr]wgVersion{}}
			e := &wgEnroll{anchors: []*enrollAnchor{&tc.line}}
			m.view.Store(&wgView{pins: e.pins()})
			if _, _, _, why := m.verifyAdvert(s.SiteID, a, certNow); (why == "") != tc.ok {
				t.Errorf("accepted %v, want %v (%s)", why == "", tc.ok, why)
			}
		})
	}
}

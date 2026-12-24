package main

// MACsec with keys from 802.1X logins (macsec_eap.go).

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

const access1xMACsec = access1x + " macsec\n"

func TestMACsecEAPRadius(t *testing.T) {
	secret := []byte("k")
	q := dot1xAsk{User: "u", Port: "eth1", EAP: eapPacket{eapResponse, 1, eapIdentity, []byte("u")}.encode()}
	_, p, err := dot1xRequest(q, "r", netip.MustParseAddr("192.0.2.254"), secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.get(radEAPKeyName); ok {
		t.Error("EAP-Key-Name is asked for without MACsec")
	}
	q.Key = true
	_, p, err = dot1xRequest(q, "r", netip.MustParseAddr("192.0.2.254"), secret)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := p.get(radEAPKeyName); !ok || !bytes.Equal(v, []byte{0}) {
		t.Errorf("EAP-Key-Name %x", v)
	}
	msk := bytes.Repeat([]byte{1, 2}, 32)
	name := append([]byte{13}, bytes.Repeat([]byte{7}, 64)...)
	acc := &radiusPacket{Code: radAccessAccept, Attrs: []radiusAttr{
		msVSA(radMSSendKey, radiusHideMPPE(msk[32:], p.Auth, secret)), msVSA(radMSRecvKey, radiusHideMPPE(msk[:32], p.Auth, secret)), {radEAPKeyName, name}}}
	if m, n, err := macsecReadKey(acc, p.Auth, secret); err != nil || !bytes.Equal(m, msk) || !bytes.Equal(n, name) {
		t.Errorf("%x %x %v", m, n, err)
	}
	acc.Attrs[2].Value = []byte{0}
	if _, _, err := macsecReadKey(acc, p.Auth, secret); err == nil || !strings.Contains(err.Error(), "EAP-Key-Name") {
		t.Errorf("without a name: %v", err)
	}
	acc.Attrs = acc.Attrs[2:]
	if _, _, err := macsecReadKey(acc, p.Auth, secret); err == nil || !strings.Contains(err.Error(), "MS-MPPE") {
		t.Errorf("without a key: %v", err)
	}
}

// keyServer adds a session key to what the rig's server accepts, a new one each time.
type keyServer struct {
	r     *dot1xRig
	n     byte
	asked int // questions that wanted a key
	err   string
}

func (k *keyServer) answer(q dot1xAsk) dot1xAnswer {
	a := k.r.radius(q)
	if q.Key {
		k.asked++
	}
	if q.Key && a.Code == radAccessAccept {
		if a.KeyErr = k.err; k.err == "" {
			k.n++
			a.MSK, a.KeyName = bytes.Repeat([]byte{k.n}, 64), []byte{13, k.n}
		}
	}
	return a
}

func (k *keyServer) want(t *testing.T, mac [6]byte, n byte) {
	t.Helper()
	e := k.r.d.view.Load().macsec["eth1"]
	if n == 0 {
		if len(e.keys) != 0 {
			t.Fatalf("a key is left: %+v", e)
		}
		return
	}
	cak, ckn, err := mkaEAPKeys(bytes.Repeat([]byte{n}, 64), []byte{13, n}, k.r.f.links["eth1"].MAC, mac, 16)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.keys) == 0 || !bytes.Equal(e.keys[0].CAK, cak) || !bytes.Equal(e.keys[0].CKN, ckn) || !e.keys[0].EAP {
		t.Fatalf("not the key of login %d: %+v", n, e)
	}
}

func TestMACsecEAPLogin(t *testing.T) {
	r := newDot1xRig(t, access1xMACsec)
	k := &keyServer{r: r}
	r.server = k.answer
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "vlan10", pass: "pw"}
	k.want(t, h, 0)
	r.eapol("eth1", h, eapolStart)
	r.wantOpen("eth1", h, true)
	k.want(t, h, 1)
	if n := len(r.d.view.Load().macsec["eth1"].keys); n != 1 {
		t.Fatalf("%d keys", n)
	}
	r.pass(20 * time.Second)
	if k.n != 1 {
		t.Fatal("the host logs in again and again")
	}
	// a new login makes a new key
	r.d.mu.Lock()
	r.d.reauthenticate(r.session("eth1", h))
	r.d.mu.Unlock()
	r.pass(2 * time.Second)
	k.want(t, h, 2)
	if e := r.d.view.Load().macsec["eth1"]; len(e.keys) != 1 || e.keys[0].Login == "" || e.keys[0].Login != r.session("eth1", h).id {
		t.Fatalf("after another login: %+v", e.keys)
	}
	// neither the saved sessions nor the status have a key
	r.d.mu.Lock()
	r.d.save()
	r.d.mu.Unlock()
	saved, err := os.ReadFile(r.d.file)
	if err != nil {
		t.Fatal(err)
	}
	js, _ := json.Marshal(r.d.status())
	for _, key := range r.d.view.Load().macsec["eth1"].keys {
		for _, b := range [][]byte{saved, js} {
			if bytes.Contains(b, []byte(hex.EncodeToString(key.CAK))) || bytes.Contains(b, key.CAK) {
				t.Error("a key is in the saved sessions or the status")
			}
		}
	}
	if !strings.Contains(string(js), "key from this login") {
		t.Errorf("%s", js)
	}
	// after a crash the session is there, its key is not: one more login gives a new one
	was := k.n
	d := r.runtime(r.d.file)
	r.d = d
	if err := d.configure(r.c); err != nil {
		t.Fatal(err)
	}
	r.wantOpen("eth1", h, true)
	r.pass(5 * time.Second)
	if k.n != was+1 {
		t.Fatalf("%d logins after a restart", k.n-was)
	}
	k.want(t, h, k.n)
	r.eapol("eth1", h, eapolLogoff)
	r.hosts[h].mute = true
	k.want(t, h, 0)
}

func TestMACsecEAPLater(t *testing.T) {
	r := newDot1xRig(t, access1x)
	k := &keyServer{r: r}
	r.server = k.answer
	h := mac1x(9)
	r.hosts[h] = &supplicant{user: "good", pass: "pw"}
	r.eapol("eth1", h, eapolStart)
	r.pass(3 * time.Second)
	if k.asked != 0 {
		t.Fatal("a key is asked for without MACsec")
	}
	r.configure(access1xMACsec) // the host stays, and logs in for its key
	r.wantOpen("eth1", h, true)
	r.pass(3 * time.Second)
	k.want(t, h, 1)
	r.configure(access1x)
	r.pass(2 * time.Second)
	if s := r.session("eth1", h); !s.authz || len(s.keys) != 0 {
		t.Error("without macsec the key stays, or the host is gone")
	}
	// a server that gives none: said once, not asked for ever
	k.err = "the RADIUS server did not name the login's session (EAP-Key-Name)"
	r.configure(access1xMACsec)
	r.pass(3 * time.Second)
	asked := k.asked
	r.pass(time.Minute)
	if k.asked != asked {
		t.Error("the host has to log in for ever")
	}
	if e := r.d.view.Load().macsec["eth1"]; e.why != k.err || len(e.keys) != 0 {
		t.Errorf("%+v", e)
	}
	if js, _ := json.Marshal(r.d.status()); !strings.Contains(string(js), "EAP-Key-Name") {
		t.Errorf("%s", js)
	}
}

func TestMACsecEAPOthers(t *testing.T) {
	// a host without 802.1X has no key, and is not asked for one for ever
	r := newDot1xRig(t, access1xMACsec+" mab\n authentication order mab dot1x\n macsec access-control should-secure\n")
	k := &keyServer{r: r}
	r.server = k.answer
	h := mac1x(3)
	r.frame("eth1", h, 0)
	r.pass(20 * time.Second)
	r.wantOpen("eth1", h, true)
	if e := r.d.view.Load().macsec["eth1"]; len(e.keys) != 0 || !strings.Contains(e.why, "802.1X") {
		t.Errorf("%+v", e)
	}
	// several hosts cannot share a link that has one key
	r = newDot1xRig(t, access1xMACsec+" authentication host-mode multi-auth\n")
	k = &keyServer{r: r}
	r.server = k.answer
	h = mac1x(9)
	r.hosts[h] = &supplicant{user: "good", pass: "pw"}
	r.eapol("eth1", h, eapolStart)
	k.want(t, h, 0)
	if e := r.d.view.Load().macsec["eth1"]; !strings.Contains(e.why, "host mode multi-auth") {
		t.Errorf("%+v", e)
	}
	if w := macsecWarnings(r.c, time.Now())["eth1"]; !strings.Contains(w, "host mode") {
		t.Errorf("warning %q", w)
	}
	// no servers: a host that is in stays, and is not asked every second
	r = newDot1xRig(t, access1x+" authentication event server dead action authorize\n")
	k = &keyServer{r: r}
	r.server = k.answer
	r.hosts[h] = &supplicant{user: "good", pass: "pw"}
	r.eapol("eth1", h, eapolStart)
	r.wantOpen("eth1", h, true)
	asks := 0
	r.server = func(dot1xAsk) dot1xAnswer { asks++; return dot1xAnswer{Dead: true, Err: "timeout"} }
	r.configure(access1xMACsec + " authentication event server dead action authorize\n")
	r.pass(30 * time.Second)
	if asks > 3 {
		t.Errorf("%d questions to dead servers in 30 s", asks)
	}
}

func TestMACsecEAPConfig(t *testing.T) {
	for text, want := range map[string]bool{
		access1xMACsec: true,
		access1x:       false,
		msKeys + access1xMACsec + " mka pre-shared-key key-chain WAN\n":                               false, // the configured key
		"interface eth1\n macsec\n":                                                                   false,
		"interface eth1\n switchport mode access\n authentication port-control auto\n mab\n macsec\n": false,
	} {
		c, err := parseIOS(dot1xTestHead + text)
		if err != nil {
			t.Fatal(err)
		}
		if macsecEAP(c, "eth1") != want {
			t.Errorf("keys from 802.1X: not %v for\n%s", want, text)
		}
		if w := macsecWarnings(c, time.Now())["eth1"]; want && w != "" {
			t.Errorf("warning %q for\n%s", w, text)
		}
	}
	c, err := parseIOS("router-id 192.0.2.1\ninterface eth1\n macsec\n dot1x pae authenticator\n authentication port-control auto\n")
	if err != nil {
		t.Fatal(err)
	}
	if macsecEAP(c, "eth1") {
		t.Error("802.1X is off (dot1x system-auth-control)")
	}
}

// The whole way: a login gives a key, the host has the same, and the link is secured; the
// next login changes the key without losing a frame, and the end of the session closes it.
func TestMACsecEAPSecures(t *testing.T) {
	host := func(n byte, a, b [6]byte) string { // the host's side as a configured key
		cak, ckn, err := mkaEAPKeys(bytes.Repeat([]byte{n}, 64), []byte{13, n}, a, b, 16)
		if err != nil {
			t.Fatal(err)
		}
		return " key " + hex.EncodeToString(ckn) + "\n  key-string " + hex.EncodeToString(cak) + "\n"
	}
	port := "mka policy H\n key-server priority 0\ninterface eth1\n mka policy H\n mka pre-shared-key key-chain H\n macsec\n"
	ma, mb := [6]byte{2, 0, 0, 0, 1, 1}, [6]byte{2, 0, 0, 0, 1, 2}
	view := &dot1xView{}
	key := func(n byte, at time.Time) mkaCA {
		cak, ckn, _ := mkaEAPKeys(bytes.Repeat([]byte{n}, 64), []byte{13, n}, ma, mb, 16)
		return mkaCA{CKN: ckn, CAK: cak, EAP: true, Start: at}
	}
	w, ns := newMSWorld(t, dot1xTestHead+access1xMACsec, "key chain H macsec\n"+host(1, mb, ma)+port)
	r := ns[0].m
	r.logins = func() *dot1xView { return view }
	w.run(5*time.Second, ns, nil)
	if st := r.status().Ports[0]; st.Secured || !strings.Contains(st.Problem, "no host has logged in") {
		t.Fatalf("%+v", st)
	}
	if ok, clear := ns[0].passes(msFrame{b: msData(0x0800, "early"), vlan: -1}); ok || clear {
		t.Error("open without a login")
	}
	r.relogin = func(string) { t.Error("a host that uses its key is asked to log in again") }
	k1 := key(1, w.now)
	view = &dot1xView{macsec: map[string]macsecEAPPort{"eth1": {keys: []mkaCA{k1}}}}
	w.run(8*time.Second, ns, nil)
	w.both("login", ns)
	st := r.status().Ports[0]
	if len(st.Sessions) != 1 || st.Sessions[0].Source != "802.1X" || !st.Sessions[0].KeyServer {
		t.Errorf("the router is not the key server: %+v", st.Sessions)
	}
	// the host logs in again; its side has both keys for a moment
	view = &dot1xView{macsec: map[string]macsecEAPPort{"eth1": {keys: []mkaCA{key(2, w.now)}}}}
	w.run(time.Second, ns, func() { w.both("only the router has the new key", ns) })
	if err := ns[1].m.configure(msConfig(t, "key chain H macsec\n"+host(1, mb, ma)+host(2, mb, ma)+port)); err != nil {
		t.Fatal(err)
	}
	w.run(40*time.Second, ns, func() { w.both("another login", ns) })
	if s := r.status().Ports[0].Sessions; len(s) != 1 {
		t.Errorf("the key of the login before stays: %+v", s)
	}
	// a host that stays with its key keeps the link for as long as it does, login after login
	for n := byte(3); n < 6; n++ {
		view = &dot1xView{macsec: map[string]macsecEAPPort{"eth1": {keys: []mkaCA{key(n, w.now)}}}}
		w.run(70*time.Second, ns, func() { w.both("a login whose key the host does not use", ns) })
	}
	// but not into another session
	r.relogin = func(string) {}
	other := key(7, w.now)
	other.Login = "another"
	view = &dot1xView{macsec: map[string]macsecEAPPort{"eth1": {keys: []mkaCA{other}}}}
	w.run(400*time.Millisecond, ns, nil)
	if ok, clear := ns[0].passes(msFrame{b: msData(0x0800, "old"), vlan: -1}); ok || clear {
		t.Error("the key of a session that ended is still used")
	}
	view = &dot1xView{macsec: map[string]macsecEAPPort{"eth1": {}}}
	w.run(400*time.Millisecond, ns, nil)
	if ok, clear := ns[0].passes(msFrame{b: msData(0x0800, "gone"), vlan: -1}); ok || clear {
		t.Error("the port stays open after the session")
	}
}

// A host that logged in and then does not take part in the key agreement is asked again,
// but not all the time.
func TestMACsecEAPUnusedKey(t *testing.T) {
	for more, want := range map[string]int{"": 3, " macsec access-control should-secure\n": 0} {
		w, ns := newMSWorld(t, dot1xTestHead+access1xMACsec+more, "hostname other\n")
		k := mkaCA{CKN: []byte{1}, CAK: bytes.Repeat([]byte{1}, 16), EAP: true, Start: w.now}
		view := &dot1xView{macsec: map[string]macsecEAPPort{"eth1": {keys: []mkaCA{k}}}}
		r := ns[0].m
		r.logins = func() *dot1xView { return view }
		var at []time.Duration
		r.relogin = func(p string) { at = append(at, w.now.Sub(k.Start).Round(time.Second)) }
		w.run(15*time.Second, ns, nil)
		if len(at) != 0 {
			t.Errorf("asked too early: %v", at)
		}
		w.run(135*time.Second, ns, nil) // at 20, 80 and 140 s
		if len(at) != want {
			t.Errorf("%q: asked at %v", more, at)
		}
	}
}

// A host that still encrypts cannot be noticed by its traffic, which is refused before
// anybody sees it: the port goes on asking who is there.
func TestMACsecEAPKeepsAsking(t *testing.T) {
	for more, forever := range map[string]bool{"": false, " macsec\n": true} {
		r := newDot1xRig(t, "interface eth1\n switchport mode access\n switchport access vlan 40\n authentication port-control auto\n authentication timer restart 5\n dot1x pae authenticator\n dot1x timeout tx-period 2\n"+more)
		r.pass(30 * time.Second)
		p := r.d.ports["eth1"]
		was := p.txEAPOL
		r.pass(30 * time.Second)
		if got := p.txEAPOL > was; got != forever {
			t.Errorf("%q: still asking %v", more, got)
		}
		if !p.silent {
			t.Errorf("%q: nobody answered, and the port does not know", more)
		}
	}
}

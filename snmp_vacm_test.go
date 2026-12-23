package main

import (
	"math/rand"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const vacmConfig = `hostname edge
router-id 192.0.2.1
access-list 10 permit 192.0.2.0 0.0.0.255
vrf definition red
 snmp context ctx-red
!
interface eth0
 ip address 192.0.2.1 255.255.255.0
interface eth1
 vrf forwarding red
 ip address 198.51.100.1 255.255.255.0
!
snmp-server view SYS system included
snmp-server view NOIF internet included
snmp-server view NOIF interfaces excluded
snmp-server view NOIF ifXEntry excluded
snmp-server view ETH0 ifEntry.*.2 included
snmp-server view CONTACT sysContact included
snmp-server view ALL iso included
snmp-server view TRAPS 1.3.6.1.6.3.1.1.5 included
snmp-server context spare
snmp-server community public ro 10
snmp-server community sysonly view SYS ro
snmp-server community nothing view MISSING ro
snmp-server community private rw 10
snmp-server community narrow view CONTACT rw
snmp-server community redcomm rw
snmp mib community-map redcomm context ctx-red
snmp-server group OPS v3 priv read ALL write ALL
snmp-server group OPS v3 auth context ctx- match prefix read SYS
snmp-server group OPS v3 priv context ctx-red read ALL write ALL access 10
snmp-server group RO v3 auth read NOIF notify TRAPS
snmp-server user alice OPS v3 auth sha alicepass1 priv aes 128 aliceprivpw
snmp-server user bob RO v3 auth sha bobpass1234
`

func vacmAgent(t *testing.T) (*snmpAgent, *Config) {
	t.Helper()
	snmpStateFile = filepath.Join(t.TempDir(), "engine")
	c, err := parseIOS(vacmConfig)
	if err != nil {
		t.Fatal(err)
	}
	ifs := []mibIface{{ifaceView: ifaceView{Name: "eth0", Index: 2, Up: true}}, {ifaceView: ifaceView{Name: "eth1", Index: 3, Up: true}, Alias: "red side"}}
	a := newSNMPAgent(c.SNMP, c, func() mibInput { return mibInput{Name: "edge", Interfaces: ifs, Res: &SystemResources{}} })
	a.inputVRF = func(vrf string) mibInput {
		if vrf != "red" {
			t.Errorf("asked for vrf %q", vrf)
		}
		return mibInput{Name: "edge", Interfaces: ifs[1:]}
	}
	return a, c
}

func null(o string) varBind { return varBind{mustOID(o), snmpValue{Type: berNull}} }

// walk returns every name a community reads.
func snmpWalkAll(t *testing.T, a *snmpAgent, comm string) []oid {
	t.Helper()
	var out []oid
	for cur := (oid{1}); ; {
		r, ok := snmpAsk(t, a, "192.0.2.7", comm, snmpPDU{Type: pduGetBulk, ErrorIndex: 50, VarBinds: []varBind{{cur, snmpValue{Type: berNull}}}}, 1)
		if !ok {
			t.Fatalf("no answer to %s", comm)
		}
		for _, vb := range r.VarBinds {
			if vb.Value.Type == berEndOfMibView {
				return out
			}
			if len(out) > 0 && vb.Name.cmp(out[len(out)-1]) <= 0 {
				t.Fatalf("walk goes back: %s after %s", vb.Name, out[len(out)-1])
			}
			out = append(out, vb.Name)
			cur = vb.Name
		}
	}
}

func TestSNMPVACMRoundTrip(t *testing.T) {
	c, err := parseIOS(vacmConfig)
	if err != nil {
		t.Fatal(err)
	}
	text := renderIOS(c)
	for _, l := range strings.Split(vacmConfig, "\n") {
		if (strings.HasPrefix(l, "snmp") || strings.HasPrefix(l, " snmp")) && !strings.Contains(text, l+"\n") {
			t.Errorf("lost %q", l)
		}
	}
	again, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	if !jsonEqual(canonicalConfig(c), canonicalConfig(again)) {
		t.Errorf("round trip differs:\n%s", text)
	}
	base := "router-id 192.0.2.1\n"
	for name, bad := range map[string]string{
		"bad oid":            "snmp-server view V 1.3.x included\n",
		"unknown name":       "snmp-server view V sysTem2 included\n",
		"one context twice":  "vrf definition a\n snmp context x\nvrf definition b\n snmp context x\n",
		"user below a group": "snmp-server group G v3 priv context x\nsnmp-server user u G v3 auth sha longenough\n",
	} {
		if _, err := parseIOS(base + bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSNMPViewMatching(t *testing.T) {
	view := func(rules ...string) snmpView {
		var v snmpView
		for _, r := range rules {
			f, err := parseViewOID(strings.TrimPrefix(r, "-"))
			if err != nil {
				t.Fatal(err)
			}
			f.excluded = r[0] == '-'
			v = append(v, f)
		}
		return v
	}
	for _, c := range []struct {
		v    snmpView
		o    string
		want bool
	}{
		{nil, "1.3.6.1.2.1.1.1.0", false},
		{view("internet"), "1.3.6.1.2.1.1.1.0", true},
		{view("internet"), "1.3.6", false}, // the subtree's parent is not in it
		{view("internet", "-system"), "1.3.6.1.2.1.1.1.0", false},
		{view("-system", "internet"), "1.3.6.1.2.1.1.1.0", false}, // the order of the lines does not matter
		{view("internet", "-system", "sysName"), "1.3.6.1.2.1.1.5.0", true},
		{view("ifEntry.*.2"), "1.3.6.1.2.1.2.2.1.10.2", true},
		{view("ifEntry.*.2"), "1.3.6.1.2.1.2.2.1.10.3", false},
		{view("ifEntry", "-ifEntry.*.2"), "1.3.6.1.2.1.2.2.1.10.2", false},
		// the same length: the lexicographically greater subtree wins (RFC 3415)
		{view("ifEntry.*.2", "-ifEntry.10.2"), "1.3.6.1.2.1.2.2.1.10.2", false},
	} {
		if got := c.v.includes(mustOID(c.o)); got != c.want {
			t.Errorf("%+v includes %s = %v", c.v, c.o, got)
		}
	}
	if f, _ := parseViewOID("ifEntry.*.2"); !slices.Equal(f.mask(), []byte{0xff, 0xbf}) {
		t.Errorf("mask %x", f.mask())
	}
}

func TestSNMPReadViews(t *testing.T) {
	a, _ := vacmAgent(t)
	all := snmpWalkAll(t, a, "public")
	for _, o := range all {
		if o.hasPrefix(oidVACM) {
			t.Fatalf("a community without a view reads the access control tables: %s", o)
		}
	}
	for _, o := range snmpWalkAll(t, a, "sysonly") {
		if !o.hasPrefix(oidSystem) {
			t.Fatalf("view SYS shows %s", o)
		}
	}
	if got := snmpWalkAll(t, a, "nothing"); len(got) != 0 {
		t.Fatalf("a view that is not configured shows %v", got)
	}
	// what a view hides cannot be told from what does not exist
	r, _ := snmpAsk(t, a, "192.0.2.7", "sysonly", snmpPDU{Type: pduGet, VarBinds: []varBind{null("1.3.6.1.2.1.2.2.1.2.2"), null("1.3.6.1.2.1.1.5.0")}}, 1)
	if r.VarBinds[0].Value.Type != berNoSuchObject || string(r.VarBinds[1].Value.Bytes) != "edge" {
		t.Errorf("get through a view: %+v", r.VarBinds)
	}
}

func TestSNMPContexts(t *testing.T) {
	a, _ := vacmAgent(t)
	for _, o := range snmpWalkAll(t, a, "redcomm") {
		if o.hasPrefix(oidIfEntry) && o[len(o)-1] != 3 {
			t.Fatalf("vrf red's context shows another interface: %s", o)
		}
		if o.hasPrefix(oidHRSystem) || o.hasPrefix(oidSNMPGroup) || o.hasPrefix(oidVACM) {
			t.Fatalf("vrf red's context shows the whole router: %s", o)
		}
	}
	// SNMPv3: the entry of the exact context wins over the prefix; its access list counts
	ask := func(user, pass, priv, ctx, from string, p snmpPDU) (snmpPDU, bool) {
		a.mu.Lock()
		keys := a.keys[user]
		a.mu.Unlock()
		fl := byte(flagAuth | flagReportable)
		if priv != "" {
			fl |= flagPriv
		}
		b, err := encodeV3(&snmpMessage{Version: 3, MsgID: 9, MaxSize: 60000, Flags: fl,
			Sec:       usmParams{EngineID: a.engineID, Boots: a.boots, Time: a.engineTime(), User: []byte(user)},
			ContextID: a.engineID, ContextName: []byte(ctx), PDU: p}, keys, a.nextSalt())
		if err != nil {
			t.Fatal(err)
		}
		out := a.process(b, netip.MustParseAddr(from))
		if out == nil {
			return snmpPDU{}, false
		}
		m, err := decodeSNMP(out)
		if err != nil {
			t.Fatal(err)
		}
		if m.Flags&flagPriv != 0 {
			plain, err := aesCFB(keys.privKey, m.Sec.Boots, m.Sec.Time, m.Sec.PrivParams, m.Encrypted, true)
			if err != nil || m.decodeScopedPDU(plain) != nil {
				t.Fatal("cannot decrypt")
			}
		}
		return m.PDU, true
	}
	ifDescr2 := snmpPDU{Type: pduGet, VarBinds: []varBind{null("1.3.6.1.2.1.2.2.1.2.2"), null("1.3.6.1.2.1.2.2.1.2.3")}}
	r, ok := ask("alice", "", "x", "ctx-red", "192.0.2.7", ifDescr2)
	if !ok || !r.VarBinds[0].Value.isException() || string(r.VarBinds[1].Value.Bytes) != "eth1" {
		t.Errorf("context ctx-red: %v %+v", ok, r)
	}
	// from elsewhere the exact entry's access list refuses, without an answer
	if r, ok := ask("alice", "", "x", "ctx-red", "203.0.113.9", ifDescr2); ok {
		t.Errorf("access list of the context's entry ignored: %+v", r)
	}
	// with authentication alone only the prefix entry is reached: view SYS
	if r, _ := ask("alice", "", "", "ctx-red", "192.0.2.7", ifDescr2); !r.VarBinds[1].Value.isException() || r.ErrorStatus != 0 {
		t.Errorf("auth in ctx-red: %+v", r)
	}
	// the default context asks for priv
	if r, _ := ask("alice", "", "", "", "192.0.2.7", ifDescr2); r.ErrorStatus != snmpAuthorization {
		t.Errorf("auth in the default context: %+v", r)
	}
	// a context nobody configured, and one that bob's group has no entry for
	if r, _ := ask("alice", "", "x", "ctx-blue", "192.0.2.7", ifDescr2); r.Type != pduReport || r.VarBinds[0].Name.cmp(oidUnknownContexts) != 0 {
		t.Errorf("unknown context: %+v", r)
	}
	if r, _ := ask("bob", "", "", "ctx-red", "192.0.2.7", ifDescr2); r.ErrorStatus != snmpAuthorization {
		t.Errorf("bob in ctx-red: %+v", r)
	}
	// a context bound to no VRF shows no interfaces
	a.acm.contexts["ctx-red"] = ""
	a.snaps = nil
	if r, _ := ask("alice", "", "x", "ctx-red", "192.0.2.7", ifDescr2); !r.VarBinds[1].Value.isException() {
		t.Errorf("unbound context: %+v", r)
	}
	// bob may read, not write
	set := snmpPDU{Type: pduSet, VarBinds: []varBind{{oidSysContact, vStr("x")}}}
	if r, _ := ask("bob", "", "", "", "192.0.2.7", set); r.ErrorStatus != snmpNoAccess {
		t.Errorf("bob sets: %+v", r)
	}
}

// Before contexts existed a manager could name any; without one configured that stays.
func TestSNMPAnyContextWithoutContexts(t *testing.T) {
	snmpStateFile = filepath.Join(t.TempDir(), "engine")
	c, err := parseIOS("router-id 192.0.2.1\nsnmp-server group G v3 auth\nsnmp-server user u G v3 auth sha longenough\n")
	if err != nil {
		t.Fatal(err)
	}
	a := newSNMPAgent(c.SNMP, c, func() mibInput { return mibInput{Name: "edge"} })
	b, _ := encodeV3(&snmpMessage{Version: 3, MsgID: 1, MaxSize: 1500, Flags: flagAuth,
		Sec:       usmParams{EngineID: a.engineID, Boots: a.boots, Time: a.engineTime(), User: []byte("u")},
		ContextID: a.engineID, ContextName: []byte("whatever"), PDU: snmpPDU{Type: pduGet, VarBinds: []varBind{null("1.3.6.1.2.1.1.5.0")}}}, a.keys["u"], nil)
	m, err := decodeSNMP(a.process(b, netip.MustParseAddr("192.0.2.9")))
	if err != nil || string(m.PDU.VarBinds[0].Value.Bytes) != "edge" || string(m.ContextName) != "whatever" {
		t.Fatalf("%v %+v", err, m.PDU)
	}
}

func TestSNMPNotifyView(t *testing.T) {
	a, _ := vacmAgent(t)
	host := SNMPHost{Version: "3", User: "bob", Level: "auth"}
	if !a.acm.mayNotify(host, snmpTrap{trapOID: oidColdStart}) {
		t.Error("coldStart is in view TRAPS")
	}
	if a.acm.mayNotify(host, snmpTrap{trapOID: oidLinkDown, vbs: []varBind{{oidIfEntry.add(1, 2), vInt(2)}}}) {
		t.Error("linkDown carries an object outside the view")
	}
	if a.acm.mayNotify(host, snmpTrap{trapOID: oidBGPEstab}) {
		t.Error("the BGP trap is outside the view")
	}
	host.User = "alice"
	if !a.acm.mayNotify(host, snmpTrap{trapOID: oidBGPEstab}) || !a.acm.mayNotify(SNMPHost{Version: "2c"}, snmpTrap{trapOID: oidBGPEstab}) {
		t.Error("without a notify view everything is sent")
	}
}

func TestSNMPVACMMIB(t *testing.T) {
	a, _ := vacmAgent(t)
	a.mu.Lock()
	rows := a.acm.mib()
	a.mu.Unlock()
	v := mibView(buildMIB(mibInput{}, rows...))
	str := func(o oid) string { return string(v.get(o).Bytes) }
	if got := str(oidVACMSecToGroup.add(3, 3).add(lenArcs("bob")...)); got != "RO" {
		t.Errorf("bob's group %q", got)
	}
	red := append(append(lenArcs("OPS"), lenArcs("ctx-red")...), 3, 3)
	if str(oidVACMAccess.add(5).add(red...)) != "ALL" || v.get(oidVACMAccess.add(4).add(red...)).Int != 1 {
		t.Error("access entry of ctx-red")
	}
	pre := append(append(lenArcs("OPS"), lenArcs("ctx-")...), 3, 2)
	if v.get(oidVACMAccess.add(4).add(pre...)).Int != 2 {
		t.Error("prefix match of ctx-")
	}
	sub := mustOID("1.3.6.1.2.1.2")
	fam := append(append(lenArcs("NOIF"), uint32(len(sub))), sub...)
	if v.get(oidVACMViewFamily.add(4).add(fam...)).Int != 2 {
		t.Error("excluded family")
	}
	for _, vb := range rows {
		for _, secret := range []string{"public", "private", "redcomm", "alicepass1"} {
			var name strings.Builder
			for _, n := range vb.Name {
				name.WriteByte(byte(n))
			}
			if strings.Contains(string(vb.Value.Bytes), secret) || strings.Contains(name.String(), secret) {
				t.Fatalf("%s shows a community or password", vb.Name)
			}
		}
	}
}

func TestSNMPSetChecks(t *testing.T) {
	a, _ := vacmAgent(t)
	var got []snmpEdit
	a.commit = func(e snmpEdit, user string, _ netip.Addr) int { got = append(got, e); return snmpNoError }
	admin, alias := oidIfEntry.add(7, 2), oidIfXEntry.add(18, 2)
	set := func(comm string, version int, vbs ...varBind) (int, int) {
		r, ok := snmpAsk(t, a, "192.0.2.7", comm, snmpPDU{Type: pduSet, VarBinds: vbs}, version)
		if !ok {
			return -1, 0
		}
		return r.ErrorStatus, r.ErrorIndex
	}
	contact := func(s string) varBind { return varBind{oidSysContact, vStr(s)} }
	for _, c := range []struct {
		name    string
		comm    string
		version int
		vbs     []varBind
		status  int
		index   int
	}{
		{"read-only community", "public", 1, []varBind{contact("x")}, snmpNoAccess, 1},
		{"read-only, v1", "public", 0, []varBind{contact("x")}, snmpNoSuchName, 1},
		{"outside the view", "narrow", 1, []varBind{contact("ok"), {oidSysName, vStr("evil")}}, snmpNoAccess, 2},
		{"not a writable object", "private", 1, []varBind{{mustOID("1.3.6.1.2.1.1.1.0"), vStr("x")}}, snmpNotWritable, 1},
		{"ipForwarding", "private", 1, []varBind{{mustOID("1.3.6.1.2.1.4.1.0"), vInt(2)}}, snmpNotWritable, 1},
		{"a row of the VACM tables", "private", 1, []varBind{{oidVACMAccess.add(9, 1, 65, 0, 3, 1), vInt(4)}}, snmpNotWritable, 1},
		{"instance of a scalar", "private", 1, []varBind{{oidSystem.add(4, 1), vStr("x")}}, snmpNotWritable, 1},
		{"line break", "private", 1, []varBind{contact("x\nusername evil privilege 15 secret evil12345")}, snmpWrongValue, 1},
		{"carriage return", "private", 1, []varBind{contact("x\rhostname evil")}, snmpWrongValue, 1},
		{"NUL", "private", 1, []varBind{contact("x\x00")}, snmpWrongValue, 1},
		{"UTF-8", "private", 1, []varBind{contact("caf\u00e9")}, snmpWrongValue, 1},
		{"blanks the configuration would drop", "private", 1, []varBind{contact(" a  b ")}, snmpWrongValue, 1},
		{"too long", "private", 1, []varBind{contact(strings.Repeat("x", 256))}, snmpWrongLength, 1},
		{"wrong type", "private", 1, []varBind{{oidSysContact, vInt(1)}}, snmpWrongType, 1},
		{"wrong type, v1", "private", 0, []varBind{{oidSysContact, vInt(1)}}, snmpBadValue, 1},
		{"host name with a blank", "private", 1, []varBind{{oidSysName, vStr("a b")}}, snmpWrongValue, 1},
		{"empty host name", "private", 1, []varBind{{oidSysName, vStr("")}}, snmpWrongValue, 1},
		{"admin status testing", "private", 1, []varBind{{admin, vInt(3)}}, snmpWrongValue, 1},
		{"admin status of no interface", "private", 1, []varBind{{oidIfEntry.add(7, 99), vInt(1)}}, snmpNoCreation, 1},
		{"admin status of the column", "private", 1, []varBind{{oidIfAdmin, vInt(1)}}, snmpNoCreation, 1},
		{"deeper than an instance", "private", 1, []varBind{{oidIfAdmin.add(2, 1), vInt(1)}}, snmpNoCreation, 1},
		{"alias too long", "private", 1, []varBind{{alias, vStr(strings.Repeat("x", 65))}}, snmpWrongLength, 1},
		{"two values for one object", "private", 1, []varBind{{admin, vInt(1)}, {admin, vInt(2)}}, snmpInconsistentValue, 2},
		{"another VRF's interface", "redcomm", 1, []varBind{{admin, vInt(2)}}, snmpNoCreation, 1},
		{"the router's name from a VRF", "redcomm", 1, []varBind{{oidIfEntry.add(7, 3), vInt(2)}, {oidSysName, vStr("red")}}, snmpNoAccess, 2},
	} {
		got = nil
		status, index := set(c.comm, c.version, c.vbs...)
		if status != c.status || index != c.index {
			t.Errorf("%s: error %d at %d, want %d at %d", c.name, status, index, c.status, c.index)
		}
		if len(got) != 0 {
			t.Errorf("%s: committed %+v", c.name, got)
		}
	}
	if a.stats.BadCommunityUses != 2 {
		t.Errorf("bad community uses %d", a.stats.BadCommunityUses)
	}
	if r, ok := snmpAsk(t, a, "203.0.113.9", "private", snmpPDU{Type: pduSet, VarBinds: []varBind{contact("x")}}, 1); ok {
		t.Errorf("a source outside the access list was answered: %+v", r)
	}
	// all together
	got = nil
	if status, _ := set("private", 1, contact("noc@example.net"), varBind{oidSysName, vStr("core")}, varBind{admin, vInt(2)}, varBind{alias, vStr("to core")}); status != 0 {
		t.Fatalf("set: %d", status)
	}
	if len(got) != 1 || *got[0].Contact != "noc@example.net" || *got[0].Name != "core" || got[0].Admin["eth0"] || got[0].Alias["eth0"] != "to core" || got[0].Location != nil {
		t.Fatalf("edit %+v", got)
	}
	a.commit = func(snmpEdit, string, netip.Addr) int { return snmpResourceUnavailable }
	if status, _ := set("private", 1, contact("x")); status != snmpResourceUnavailable {
		t.Errorf("locked: %d", status)
	}
	if status, _ := set("private", 0, contact("x")); status != snmpGenErr {
		t.Errorf("locked, v1: %d", status)
	}
}

// A SET goes the way of any other change: reconciled, recorded with its author, refused
// while someone holds the lock.
func TestSNMPSetChangesTheConfiguration(t *testing.T) {
	g := newModelRig(t, "hostname edge\nrouter-id 192.0.2.1\nsnmp-server community private rw\ninterface eth0\n ip address 192.0.2.1 255.255.255.0\n", "eth0", "eth1")
	from := netip.MustParseAddr("192.0.2.7")
	p := func(s string) *string { return &s }
	if st := g.r.snmpSet(snmpEdit{Contact: p("noc@example.net"), Name: p("core"), Admin: map[string]bool{"eth1": false}, Alias: map[string]string{"eth0": "to core ! not a comment"}}, "snmp:alice", from); st != 0 {
		t.Fatalf("status %d", st)
	}
	text := runningText(g.r.config())
	for _, l := range []string{"hostname core\n", "snmp-server contact noc@example.net\n", " description to core ! not a comment\n", "interface eth1\n shutdown\n"} {
		if !strings.Contains(text, l) {
			t.Errorf("no %q in\n%s", l, text)
		}
	}
	cm := cfgMgr(g.path)
	rev, ok := cm.arch.latest()
	if !ok || rev.Source != "snmp" || rev.User != "snmp:alice" || !strings.Contains(rev.Comment, "192.0.2.7") {
		t.Errorf("revision %+v", rev)
	}
	if b := g.r.saved(); b {
		t.Error("a SET was saved to the startup configuration")
	}
	// the same again changes nothing and records nothing
	if st := g.r.snmpSet(snmpEdit{Name: p("core")}, "snmp", from); st != 0 {
		t.Fatal(st)
	}
	if again, _ := cm.arch.latest(); again.ID != rev.ID {
		t.Error("an unchanged value made a revision")
	}
	if st := g.r.snmpSet(snmpEdit{Admin: map[string]bool{"eth1": true}, Alias: map[string]string{"eth0": ""}}, "snmp", from); st != 0 {
		t.Fatal(st)
	}
	if text = runningText(g.r.config()); strings.Contains(text, "shutdown") || strings.Contains(text, "description") {
		t.Errorf("not taken back:\n%s", text)
	}
	if st := g.r.snmpSet(snmpEdit{Admin: map[string]bool{"docker0": false}}, "snmp", from); st != snmpInconsistentValue {
		t.Errorf("an interface that is no port: %d", st)
	}
	cm.stateMu.Lock()
	cm.lock = "someone"
	if cm.sessions == nil {
		cm.sessions = map[string]*cfgSessionInfo{}
	}
	cm.sessions["someone"] = &cfgSessionInfo{ID: "someone"}
	cm.stateMu.Unlock()
	if st := g.r.snmpSet(snmpEdit{Name: p("late")}, "snmp", from); st != snmpResourceUnavailable {
		t.Errorf("locked: %d", st)
	}
}

// Random requests against random views: a request never commits an object outside its
// write view, and nothing it reads is outside its read view.
func TestSNMPRandomRequests(t *testing.T) {
	a, _ := vacmAgent(t)
	rng := rand.New(rand.NewSource(3))
	names := []oid{oidSysContact, oidSysName, oidSysLoc, oidIfAdmin.add(2), oidIfAdmin.add(3), oidIfAlias.add(2), oidIfAlias, oidIfDescr2(), oidVACMSpinLock}
	subs := []string{"system", "sysContact", "ifEntry", "ifEntry.*.2", "ifEntry.7", "ifXEntry", "iso", "1.3.6.1.6.3.16", "sysName.0"}
	for n := range 3000 {
		var v snmpView
		for range rng.Intn(5) {
			f, _ := parseViewOID(subs[rng.Intn(len(subs))])
			f.excluded = rng.Intn(3) == 0
			v = append(v, f)
		}
		var vbs []varBind
		for range 1 + rng.Intn(4) {
			o := slices.Clone(names[rng.Intn(len(names))])
			if rng.Intn(6) == 0 {
				o[rng.Intn(len(o))]++
			}
			b := make([]byte, rng.Intn(80))
			for i := range b {
				b[i] = byte(0x20 + rng.Intn(0x60))
			}
			vbs = append(vbs, varBind{o, []snmpValue{vStr(string(b)), vStr("ok"), vInt(int64(rng.Intn(4))), {Type: berNull}}[rng.Intn(4)]})
		}
		e, status, index := planSet(vbs, v, a.contextView(""))
		if status != 0 {
			if index < 1 || index > len(vbs) {
				t.Fatalf("index %d", index)
			}
			continue
		}
		for _, vb := range vbs {
			if !v.includes(vb.Name) {
				t.Fatalf("round %d: %s set outside the view", n, vb.Name)
			}
		}
		run, _ := parseIOS("router-id 192.0.2.1\n")
		if cfg, _, err := snmpEditConfig(run, &e, func(string) bool { return true }); err == nil && !e.holds(cfg) {
			t.Fatalf("the configuration does not say %+v", e)
		}
		for _, vb := range a.contextView("").filtered(v) {
			if !v.includes(vb.Name) {
				t.Fatal("read outside the view")
			}
		}
	}
}

func oidIfDescr2() oid { return oidIfEntry.add(2, 2) }

func TestSNMPSetsAtOnce(t *testing.T) {
	var s snmpSets
	d1 := s.begin("a", []byte("1"))
	if d1 == nil || s.begin("a", []byte("1")) != nil {
		t.Fatal("a retransmission must not start a second change")
	}
	for i := range snmpMaxSets - 1 {
		if s.begin("b", []byte{byte(i)}) == nil {
			t.Fatal("refused early")
		}
	}
	if s.begin("c", nil) != nil {
		t.Fatal("no limit")
	}
	d1()
	if s.begin("a", []byte("1")) == nil {
		t.Fatal("not released")
	}
}

// An edited access list must reach the running agent.
func TestSNMPAccessListChangeReachesTheAgent(t *testing.T) {
	c, _ := parseIOS(vacmConfig)
	d, _ := parseIOS(strings.Replace(vacmConfig, "192.0.2.0 0.0.0.255", "192.0.2.0 0.0.0.127", 1))
	if jsonEqual(snmpACLSpec(c), snmpACLSpec(d)) {
		t.Error("the unit does not see the change")
	}
}

func TestSNMPShowAccess(t *testing.T) {
	g := newModelRig(t, vacmConfig, "eth0", "eth1")
	for cmd, want := range map[string][]string{
		"show snmp view":      {"NOIF", "excluded", "1.3.6.1.2.1.2.2.1.*.2", "MISSING"},
		"show snmp group":     {"ctx-*", "ctx-red", "(nothing)", "TRAPS"},
		"show snmp community": {"private", "rw", "ctx-red"},
		"show snmp user":      {"alice", "aes128"},
		"show snmp context":   {"red", "only the system group"},
	} {
		b := cliRun(t, g.c, g.out, cmd)
		for _, w := range want {
			if !strings.Contains(b, w) {
				t.Errorf("%s: no %q in\n%s", cmd, w, b)
			}
		}
		if strings.Contains(b, "alicepass1") {
			t.Error("password shown")
		}
	}
}

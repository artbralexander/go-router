package main

import (
	"fmt"
	"maps"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func init() {
	// a VRF whose table is asked for before it was numbered is a mistake in the router
	vrfUnnumbered = func(name string) {
		panic("vrf " + name + " has no number: number the configuration first (vrf_number.go)")
	}
	vrfKernelID = func() string { return "" } // tests do not find each other's numbers
}

// vrfsOf makes a configuration of "name", "name=TABLE" and "name#LABEL".
func vrfsOf(names ...string) *Config {
	c := &Config{}
	for _, n := range names {
		v := VRFConfig{Name: n}
		if name, t, ok := strings.Cut(n, "="); ok {
			v.Name = name
			fmt.Sscan(t, &v.Table)
		} else if name, l, ok := strings.Cut(n, "#"); ok {
			v.Name = name
			fmt.Sscan(l, &v.Label)
		}
		c.VRFs = append(c.VRFs, v)
	}
	return c
}

func vrfIDs(c *Config) string {
	var out []string
	for i := range c.VRFs {
		out = append(out, fmt.Sprintf("%s %d/%d", c.VRFs[i].Name, c.VRFs[i].tableID(), c.VRFs[i].labelID()))
	}
	return strings.Join(out, ", ")
}

func TestVRFNumbers(t *testing.T) {
	var kept map[string]int
	for _, x := range []struct{ do, want string }{
		{"a b c", "a 1001/1000, b 1002/1001, c 1003/1002"},
		{"b c", "b 1002/1001, c 1003/1002"},                                         // the first is removed
		{"c d", "c 1003/1002, d 1004/1003"},                                         // one removed, one added: not the number of a or b
		{"d c b", "d 1004/1003, c 1003/1002, b 1002/1001"},                          // the order says nothing, and b is back
		{"b=1003 c d", "b 1003/1001, c 1005/1004, d 1004/1003"},                     // the operator's table wins
		{"b c d", "b 1002/1001, c 1005/1004, d 1004/1003"},                          // c does not move back
		{"b=1001 c d e#1004", "b 1001/1001, c 1003/1002, d 1004/1003, e 1006/1004"}, // the same for a label
		{"", ""},
		{"d", "d 1004/1003"},
	} {
		c := vrfsOf(strings.Fields(x.do)...)
		before := maps.Clone(kept)
		next := c.numberVRFs(kept)
		if !maps.Equal(before, kept) {
			t.Fatalf("%s: the numbers in use changed: a plan would leave a trace", x.do)
		}
		kept = next
		if got := vrfIDs(c); got != x.want {
			t.Errorf("%s: %s, want %s", x.do, got, x.want)
		}
	}
	// a number that is typed for another VRF at boot is not taken in the first place
	c := vrfsOf("a", "b=1001", "c", "d#1002")
	c.numberVRFs(nil)
	if got, want := vrfIDs(c), "c "; !strings.Contains(got, "b 1001/1001") || strings.Contains(got, "a 1001") || strings.Contains(got, "c 1003/1002") {
		t.Errorf("at boot: %s (%s)", got, want)
	}
}

// Whatever the changes: no two VRFs share a table or a label, a running VRF keeps its
// own unless the operator gave it to another, and nobody inherits the table of a VRF
// that is gone.
func TestVRFNumbersAnyOrder(t *testing.T) {
	names := strings.Fields("a b c d e f g h")
	for seed := range 300 {
		rnd := rand.New(rand.NewSource(int64(seed)))
		var kept map[string]int
		last := map[string]uint32{}
		owner := map[uint32]string{}
		for step := range 12 {
			c := &Config{}
			explicit := map[uint32]bool{}
			for _, i := range rnd.Perm(len(names))[:rnd.Intn(len(names))] {
				v := VRFConfig{Name: names[i]}
				if n := uint32(1001 + rnd.Intn(12)); rnd.Intn(6) == 0 && !explicit[n] {
					v.Table, explicit[n] = n, true
				}
				if n := uint32(1000 + rnd.Intn(12)); rnd.Intn(8) == 0 && !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Label == n }) {
					v.Label = n
				}
				c.VRFs = append(c.VRFs, v)
			}
			labelled := map[uint32]bool{}
			for _, v := range c.VRFs {
				labelled[v.Label] = true
			}
			prev := kept
			kept = c.numberVRFs(kept)
			tables, labels := map[uint32]bool{}, map[uint32]bool{}
			for i := range c.VRFs {
				v := &c.VRFs[i]
				id, l := v.tableID(), v.labelID()
				if tables[id] || labels[l] {
					t.Fatalf("seed %d step %d: shared: %s", seed, step, vrfIDs(c))
				}
				tables[id], labels[l] = true, true
				if v.Table != 0 {
					continue
				}
				n, had := prev[v.Name]
				if had && !explicit[1001+uint32(n)] && (v.Label != 0 || !labelled[1000+uint32(n)]) && id != 1001+uint32(n) {
					t.Fatalf("seed %d step %d: %s had %d, now %d", seed, step, v.Name, 1001+n, id)
				}
				if o := owner[id]; !had && o != "" && o != v.Name && prev[o] == int(id)-1001 {
					t.Fatalf("seed %d step %d: %s inherits the table of %s", seed, step, v.Name, o)
				}
				last[v.Name], owner[id] = id, v.Name
			}
		}
	}
}

func TestVRFNumbersRunOut(t *testing.T) {
	kept := map[string]int{}
	for n := range vrfNumMax + 1 {
		kept[fmt.Sprint("old", n)] = n
	}
	delete(kept, "old7")
	kept["b"] = 7
	c := vrfsOf("a", "b")
	c.numberVRFs(kept)
	if got := vrfIDs(c); got != "a 1001/1000, b 1008/1007" {
		t.Error(got)
	}
}

// The configuration of a router with everything that works out something from a VRF's
// number.
const vrfNumberConf = `hostname r
router-id 203.0.113.2
vrf definition a
vrf definition b
vrf definition c
 rd 65000:3
 route-target both 65000:3
interface wan0
 ip address 203.0.113.2 255.255.255.0
 ip nat outside
interface lana
 vrf forwarding a
 ip address 192.168.1.1 255.255.255.0
 ip nat inside
interface lanb
 vrf forwarding b
 ip address 192.168.1.1 255.255.255.0
 ip nat inside
interface lanc
 vrf forwarding c
 ip address 192.168.3.1 255.255.255.0
 ip nat inside
 shutdown
interface lang
 ip address 10.9.0.1 255.255.255.0
 ip policy route-map TO-B
route-map TO-B permit 10
 set vrf b
access-list 1 permit any
ip nat inside source list 1 interface wan0 vrf a overload
ip nat inside source list 1 interface wan0 vrf b overload
ip nat inside source list 1 interface wan0 vrf c overload
router bgp 65000
router lisp
 instance-id 7
  service ipv4
   eid-table vrf b
`

// vrfTablesAgree compares everything that is derived from the VRFs' tables.
func vrfTablesAgree(t *testing.T, what string, c *Config, want map[string]uint32) {
	t.Helper()
	zones := map[string]uint32{}
	for z, n := range natVRFZones(c) {
		zones[n] = uint32(z)
	}
	if !maps.Equal(zones, want) {
		t.Errorf("%s: conntrack zones %v, want %v", what, zones, want)
	}
	tables := slices.Sorted(maps.Values(want))
	if got := natVRFTables(c); !slices.Equal(got, tables) {
		t.Errorf("%s: NAT rules look up %v, want %v", what, got, tables)
	}
	script, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(script, "ct original zone set "); n < len(want) {
		t.Errorf("%s: %d zone rules", what, n)
	}
	for name, id := range want {
		if !strings.Contains(script, fmt.Sprintf("zone set %d", id)) {
			t.Errorf("%s: no NAT zone %d for vrf %s", what, id, name)
		}
	}
	if got := slices.Sorted(slices.Values(grTables(c)[1:])); !slices.Equal(got, tables) {
		t.Errorf("%s: graceful restart looks at %v, want %v", what, got, tables)
	}
	if b, ok := want["b"]; ok {
		prog, err := compilePBR(c)
		if err != nil || len(prog.Actions) != 1 || prog.Actions[0].Table != b {
			t.Errorf("%s: policy routing: %+v %v, want table %d", what, prog, err, b)
		}
		if got := lispTables(c)["b"]; got != b {
			t.Errorf("%s: LISP: table %d, want %d", what, got, b)
		}
	}
}

func TestVRFTablesOnTheRunningRouter(t *testing.T) {
	g := newModelRig(t, vrfNumberConf)
	vrfTablesAgree(t, "at the start", g.r.config(), map[string]uint32{"a": 1001, "b": 1002, "c": 1003})

	// a dry run of a change that adds and removes leaves no trace
	dry, err := parseIOS(strings.Replace(vrfNumberConf, "vrf definition a\n", "vrf definition x\nvrf definition a\n", 1))
	if err != nil {
		t.Fatal(err)
	}
	g.r.planConfig(dry)
	if n := g.r.st.vrfNums; len(n) != 0 {
		t.Errorf("a dry run changed the numbers in use: %v", n)
	}

	g.m.take()
	g.mustApply(t, "no ip nat inside source list 1 interface wan0 vrf a overload",
		"interface lana", "no vrf forwarding a", "exit", "no vrf definition a", "end")
	vrfTablesAgree(t, "without a", g.r.config(), map[string]uint32{"b": 1002, "c": 1003})
	vrfTablesAgree(t, "without a, what the units run with", g.r.target, map[string]uint32{"b": 1002, "c": 1003})
	for _, l := range g.m.take() {
		if strings.HasSuffix(l, " b") || strings.HasSuffix(l, " c") || strings.HasSuffix(l, " lisp") || strings.HasSuffix(l, " pbr") {
			t.Errorf("removing a disturbs the others: %s", l)
		}
	}

	// a change that fails half way
	g.m.failOn = "start vrf d"
	failing, err := parseIOS(strings.Replace(renderIOS(g.r.config()), "vrf definition b\n", "vrf definition d\nvrf definition b\n", 1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.r.applyConfig(failing); err == nil {
		t.Fatal("the change did not fail")
	}
	vrfTablesAgree(t, "after a failed change", g.r.config(), map[string]uint32{"b": 1002, "c": 1003})
	vrfTablesAgree(t, "after a failed change, what the units run with", g.r.target, map[string]uint32{"b": 1002, "c": 1003})
	if _, ok := g.r.st.vrfNums["d"]; ok {
		t.Error("the failed VRF has a number")
	}

	// the operator takes the table of c for b: c moves, and everything with it
	g.mustApply(t, "vrf definition b", "table 1003", "end")
	vrfTablesAgree(t, "b with c's table", g.r.config(), map[string]uint32{"b": 1003, "c": 1004})
	// a comes back, and gets its own again
	g.mustApply(t, "vrf definition a", "interface lana", "vrf forwarding a", "ip address 192.168.1.1 255.255.255.0", "exit",
		"ip nat inside source list 1 interface wan0 vrf a overload", "end")
	vrfTablesAgree(t, "a is back", g.r.config(), map[string]uint32{"a": 1001, "b": 1003, "c": 1004})

	c := canonicalConfig(g.r.config())
	vrfTablesAgree(t, "a copy", c, map[string]uint32{"a": 1001, "b": 1003, "c": 1004})
	if s := renderIOS(c); strings.Contains(s, "1004") || strings.Contains(s, "1001") {
		t.Errorf("the numbers are in the configuration:\n%s", s)
	}
}

// Every unit that uses a VRF's table must see that it changed, though the configuration
// text is the same.
func TestVRFTableChangeReachesTheUnits(t *testing.T) {
	g := newModelRig(t, vrfNumberConf+"wan uplink ISP1\n interface wan0\n ip next-hop 203.0.113.1\n")
	g.r.st.vrfNums = map[string]int{"a": 0, "b": 20, "c": 30}
	got := map[string]bool{}
	for _, ch := range g.r.planConfig(g.r.config()) {
		got[ch.Unit] = true
	}
	for _, u := range []string{"vrf-device b", "vrf b", "vrf-device c", "vrf c", "firewall", "pbr", "lisp", "links"} {
		if !got[u] {
			t.Errorf("unit %q does not notice (changed: %v)", u, slices.Sorted(maps.Keys(got)))
		}
	}
	if got["vrf-device a"] {
		t.Error("vrf a has its table still")
	}
}

// The same for units that need more around them: the uplinks of a VRF, carrier-grade NAT for
// one, and the WireGuard mesh.
func TestVRFTableChangeReachesMoreUnits(t *testing.T) {
	g := newModelRig(t, siteBConfig+`interface wan0
 vrf forwarding BLUE
 ip address 203.0.113.2 255.255.255.0
 ip nat outside
interface lan0
 vrf forwarding RED
 ip address 100.64.0.1 255.255.0.0
 ip nat inside
wan uplink ISP1
 interface wan0
 ip next-hop 203.0.113.1
access-list 5 permit 100.64.0.0 0.0.255.255
ip nat pool SUBS 203.0.113.64 203.0.113.127 prefix-length 24
ip nat inside source list 5 pool SUBS vrf RED overload
ip nat settings mode cgn
ip nat settings pap bpa
`)
	for _, c := range []struct {
		nums      map[string]int
		want, not []string
	}{
		{map[string]int{"RED": 0, "BLUE": 1}, nil, []string{"multi-wan", "cgnat", "wireguard-mesh"}},
		{map[string]int{"RED": 0, "BLUE": 20}, []string{"multi-wan", "wireguard-mesh"}, []string{"cgnat"}},
		{map[string]int{"RED": 20, "BLUE": 1}, []string{"cgnat", "wireguard-mesh"}, []string{"multi-wan"}},
	} {
		g.r.st.vrfNums = c.nums
		got := map[string]bool{}
		for _, ch := range g.r.planConfig(g.r.config()) {
			got[ch.Unit] = true
		}
		for _, u := range c.want {
			if !got[u] {
				t.Errorf("numbers %v: unit %q does not notice (changed: %v)", c.nums, u, slices.Sorted(maps.Keys(got)))
			}
		}
		for _, u := range c.not {
			if got[u] {
				t.Errorf("numbers %v: unit %q changes for nothing", c.nums, u)
			}
		}
	}
}

func TestVRFNumbersOverARestart(t *testing.T) {
	id := "boot 1"
	devices := map[string]uint32{}
	oldID, oldDev := vrfKernelID, vrfTablesFn
	vrfKernelID, vrfTablesFn = func() string { return id }, func() map[string]uint32 { return devices }
	defer func() { vrfKernelID, vrfTablesFn = oldID, oldDev }()
	api := filepath.Join(t.TempDir(), "api.sock")
	start := func(names ...string) string {
		c := vrfsOf(names...)
		saveVRFNumbers(api, c.numberVRFs(loadVRFNumbers(api, c)))
		return vrfIDs(c)
	}
	expect := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %s, want %s", what, got, want)
		}
	}
	expect("first start", start("a", "b", "c"), "a 1001/1000, b 1002/1001, c 1003/1002")
	expect("restart without a", start("b", "c"), "b 1002/1001, c 1003/1002")
	expect("a's number is not given away", start("b", "c", "d"), "b 1002/1001, c 1003/1002, d 1004/1003")

	// an older version has no file: the devices tell, also that of a VRF that is gone
	os.Remove(vrfNumPath(api))
	devices = map[string]uint32{"b": 1002, "c": 1003, "x": 1001, "mgmt": 77}
	expect("from the kernel", start("b", "c", "d"), "b 1002/1001, c 1003/1002, d 1004/1003")
	// the kernel knows better than the file
	devices = map[string]uint32{"b": 1003, "c": 1002}
	expect("file and kernel differ", start("b", "c"), "b 1003/1002, c 1002/1001")
	expect("a table that is typed now", start("b=1050", "c"), "b 1050/1002, c 1002/1001")

	devices, id = nil, "boot 2" // everything is gone with the old kernel
	expect("after a reboot", start("b", "c"), "b 1001/1000, c 1002/1001")
	if err := os.WriteFile(vrfNumPath(api), []byte(`{"kernel":"boot 2","vrfs":{"b":-3,"c":99999999`), 0o600); err != nil {
		t.Fatal(err)
	}
	expect("a damaged file", start("b", "c"), "b 1001/1000, c 1002/1001")
	os.WriteFile(vrfNumPath(api), []byte(`{"kernel":"boot 2","vrfs":{"b":4,"c":4}}`), 0o600)
	if c := vrfsOf("b", "c"); c.numberVRFs(loadVRFNumbers(api, c)) != nil && c.VRFs[0].tableID() == c.VRFs[1].tableID() {
		t.Error("two VRFs in one table")
	}
}

// With conntrack synchronisation the peer must have the same zones: the router cannot
// know them, so it asks for "table N".
func TestCTSyncAutoZones(t *testing.T) {
	c, err := parseIOS(strings.Replace(vrfNumberConf, "vrf definition b\n", "vrf definition b\n table 200\n", 1))
	if err != nil {
		t.Fatal(err)
	}
	if got := ctsAutoZones(c); !slices.Equal(got, []string{"a", "c"}) {
		t.Errorf("%v", got)
	}
}

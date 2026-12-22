package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// l2Kernel is a kernel for the layer 2 code: it carries out the ip and bridge commands
// that make, join and set up devices, and forgets a port's settings with its device.
type l2Kernel struct {
	next  int
	devs  map[string]*l2KDev
	calls []string
	fail  string // commands with this prefix fail
}

type l2KDev struct {
	index                       int
	master, alias, kind, parent string
	id                          int
	up                          bool
	vlans                       map[int]vlanFlags
	link                        string // the last "bridge link set"
	fdb                         []string
}

func newL2Kernel(names ...string) *l2Kernel {
	k := &l2Kernel{next: 1, devs: map[string]*l2KDev{}}
	for _, n := range names {
		k.add(n)
	}
	return k
}

func (k *l2Kernel) add(name string) *l2KDev {
	k.next++
	d := &l2KDev{index: k.next, vlans: map[int]vlanFlags{}}
	k.devs[name] = d
	return d
}

func (k *l2Kernel) del(name string) {
	delete(k.devs, name)
	for n, d := range k.devs {
		if d.master == name {
			d.master = ""
		}
		if d.parent == name {
			k.del(n)
		}
	}
}

func (k *l2Kernel) links() map[string]int {
	out := map[string]int{}
	for n, d := range k.devs {
		out[n] = d.index
	}
	return out
}

func (k *l2Kernel) master(n string) string {
	if d := k.devs[n]; d != nil {
		return d.master
	}
	return ""
}

func (k *l2Kernel) run(a ...string) ([]byte, error) {
	cmd := strings.Join(a, " ")
	switch cmd {
	case "ip -j -d link show":
		var out []map[string]any
		for n, d := range k.devs {
			out = append(out, map[string]any{"ifname": n, "master": d.master, "ifalias": d.alias, "link": d.parent,
				"linkinfo": map[string]any{"info_kind": d.kind, "info_data": map[string]any{"id": d.id}}})
		}
		b, err := json.Marshal(out)
		return b, err
	case "bridge -j vlan show":
		var out []map[string]any
		for n, d := range k.devs {
			var vs []map[string]any
			for id, f := range d.vlans {
				v := map[string]any{"vlan": id}
				if f.PVID {
					v["flags"] = []string{"PVID", "Egress Untagged"}
				}
				vs = append(vs, v)
			}
			out = append(out, map[string]any{"ifname": n, "vlans": vs})
		}
		return json.Marshal(out)
	case "bridge -j fdb show":
		return []byte("[]"), nil
	}
	k.calls = append(k.calls, cmd)
	if k.fail != "" && strings.HasPrefix(cmd, k.fail) {
		return []byte("RTNETLINK answers: Device or resource busy"), fmt.Errorf("exit status 2")
	}
	after := func(word string) string {
		if i := slices.Index(a, word); i >= 0 && i+1 < len(a) {
			return a[i+1]
		}
		return ""
	}
	name := after("dev")
	if a[0] == "ip" {
		name = a[3]
		if a[2] == "add" {
			parent := ""
			if name == "link" { // ip link add link PARENT name NAME type vlan id N
				parent, name = a[4], after("name")
				if k.devs[parent] == nil {
					return []byte("Cannot find device"), fmt.Errorf("exit status 1")
				}
			}
			d := k.add(name)
			d.kind, d.parent = after("type"), parent
			d.id, _ = strconv.Atoi(after("id"))
			return nil, nil
		}
	}
	d := k.devs[name]
	if d == nil {
		return []byte("Cannot find device " + name), fmt.Errorf("exit status 1")
	}
	switch {
	case strings.HasPrefix(cmd, "ip link del"):
		k.del(name)
	case strings.HasPrefix(cmd, "ip link set"):
		switch a[4] {
		case "up", "down":
			d.up = a[4] == "up"
		case "alias":
			d.alias = a[5]
		case "nomaster":
			d.master = ""
		case "master":
			d.master = a[5]
		}
	case strings.HasPrefix(cmd, "bridge vlan add"), strings.HasPrefix(cmd, "bridge vlan del"):
		if d.master == "" && a[len(a)-1] != "self" {
			return []byte("Operation not supported"), fmt.Errorf("exit status 255")
		}
		ids, _ := parseVLANList(after("vid"))
		for _, id := range ids {
			if a[2] == "add" {
				d.vlans[id] = vlanFlags{slices.Contains(a, "pvid"), slices.Contains(a, "untagged")}
			} else {
				delete(d.vlans, id)
			}
		}
	case strings.HasPrefix(cmd, "bridge link set"):
		d.link = cmd
	case strings.HasPrefix(cmd, "bridge fdb replace"):
		d.fdb = append(d.fdb, cmd)
	}
	return nil, nil
}

const l2KeeperConf = `router-id 1.1.1.1
vlan 10
vlan 20
bridge 3 protocol ieee
port-channel 1 mode active-backup
port-channel 1 primary eth5
mac address-table static 00:11:22:33:44:aa vlan 10 interface eth1
interface eth1
 switchport mode access
 switchport access vlan 10
 switchport protected
 spanning-tree cost 50
interface eth2
 switchport mode trunk
 switchport trunk allowed vlan 10,20
interface eth3
 bridge-group 3
interface eth4
 switchport mode access
 switchport access vlan 20
 shutdown
interface eth5
 channel-group 1 mode on
interface eth6
 channel-group 1 mode on
interface po1
 switchport mode trunk
interface eth7.70
 encapsulation dot1q 70
 bridge-group 3
interface eth8.90
 encapsulation dot1q 90 second-dot1q 5
 bridge-group 3
`

func l2KeeperRig(t *testing.T) (*l2Kernel, *l2Keeper) {
	t.Helper()
	c, err := parseIOS(l2KeeperConf)
	if err != nil {
		t.Fatal(err)
	}
	k := newL2Kernel("eth1", "eth2", "eth3", "eth4", "eth5", "eth6", "eth7", "eth8", "eth9")
	if err := applyL2With(c, k.run); err != nil {
		t.Fatal(err)
	}
	p := newL2Keeper(c)
	p.links, p.master, p.run = k.links, k.master, k.run
	p.alias = func(n string) string {
		if d := k.devs[n]; d != nil {
			return d.alias
		}
		return ""
	}
	p.applied()
	if back := p.pass(); back != nil {
		t.Fatalf("set up again right after the configuration was applied: %v", back)
	}
	k.calls = nil
	return k, p
}

// Every kind of layer 2 port gets back what the configuration gave it, with commands for
// that port only.
func TestL2RecreatedPort(t *testing.T) {
	for _, tc := range []struct {
		dev  string // deleted and recreated
		port string // the layer 2 port
	}{{"eth1", "eth1"}, {"eth2", "eth2"}, {"eth3", "eth3"}, {"eth4", "eth4"}, {"eth5", "eth5"}, {"eth6", "eth6"}, {"eth7", "eth7.70"}, {"eth8", "eth8.90"}} {
		t.Run(tc.port, func(t *testing.T) {
			k, p := l2KeeperRig(t)
			was, others := *k.devs[tc.port], map[string]l2KDev{}
			for n, d := range k.devs {
				others[n] = *d
			}
			k.del(tc.dev)
			if back := p.pass(); back != nil {
				t.Fatalf("set up while it is gone: %v", back)
			}
			k.add(tc.dev)
			if back := p.pass(); !reflect.DeepEqual(back, []string{tc.port}) {
				t.Fatalf("set up %v, want %s", back, tc.port)
			}
			got := *k.devs[tc.port]
			if got.index == was.index {
				t.Fatal("the rig did not recreate the device")
			}
			was.index = got.index
			if !reflect.DeepEqual(got, was) {
				t.Errorf("now  %+v\nwant %+v", got, was)
			}
			for n, d := range others {
				if n != tc.port && n != tc.dev && !strings.HasPrefix(n, tc.dev+".") && !reflect.DeepEqual(*k.devs[n], d) {
					t.Errorf("%s changed: %+v, was %+v", n, *k.devs[n], d)
				}
			}
			for _, c := range k.calls {
				if !strings.Contains(c, tc.dev) {
					t.Errorf("a command for something else: %s", c)
				}
			}
			k.calls = nil
			if back := p.pass(); back != nil || len(k.calls) != 0 {
				t.Errorf("a second pass did something: %v %q", back, k.calls)
			}
		})
	}
}

func TestL2RecreatedPortUsedElsewhere(t *testing.T) {
	k, p := l2KeeperRig(t)
	k.add("br-lab")
	k.del("eth1")
	k.add("eth1").master = "br-lab"
	if back := p.pass(); back != nil || len(k.calls) != 0 {
		t.Fatalf("took a port out of somebody's bridge: %v %q", back, k.calls)
	}
	// released: it is free again, and the router's
	k.devs["eth1"].master = ""
	if back := p.pass(); !reflect.DeepEqual(back, []string{"eth1"}) || k.devs["eth1"].master != "sw0" {
		t.Errorf("after its release: %v %+v", back, k.devs["eth1"])
	}
	// the same device taken out by hand stays out until the next configuration change
	k.devs["eth1"].master = ""
	if back := p.pass(); back != nil {
		t.Errorf("put back against the operator: %v", back)
	}
	// somebody put the new port into the right bridge already: its settings are missing
	k.del("eth2")
	k.add("eth2").master = "sw0"
	if back := p.pass(); !reflect.DeepEqual(back, []string{"eth2"}) || len(k.devs["eth2"].vlans) != 2 {
		t.Errorf("a port that is in place without its VLANs: %v %+v", back, k.devs["eth2"])
	}
	// in another bridge of the router: moved
	k.del("eth3")
	k.add("eth3").master = "sw0"
	if back := p.pass(); !reflect.DeepEqual(back, []string{"eth3"}) || k.devs["eth3"].master != "bg3" {
		t.Errorf("a port in the router's wrong bridge: %v %+v", back, k.devs["eth3"])
	}
}

// A port that cannot be set up is tried again and does not hold up another; a device that
// was not there when the configuration was applied is set up when it appears.
func TestL2RecreatedPortRetry(t *testing.T) {
	k, p := l2KeeperRig(t)
	k.del("eth1")
	k.del("eth3")
	k.add("eth1")
	k.add("eth3")
	k.fail = "ip link set eth1 master"
	if back := p.pass(); !reflect.DeepEqual(back, []string{"eth3"}) {
		t.Fatalf("set up %v", back)
	}
	k.fail = ""
	if back := p.pass(); !reflect.DeepEqual(back, []string{"eth1"}) || k.devs["eth1"].master != "sw0" {
		t.Errorf("no second try: %v", back)
	}

	c, _ := parseIOS("router-id 1.1.1.1\ninterface eth1\n switchport\n")
	k = newL2Kernel()
	_ = applyL2With(c, k.run) // reports the missing device
	p = newL2Keeper(c)
	p.links, p.master, p.run, p.alias = k.links, k.master, k.run, func(string) string { return "" }
	p.applied()
	if back := p.pass(); back != nil {
		t.Errorf("no device yet: %v", back)
	}
	k.add("eth1")
	if back := p.pass(); !reflect.DeepEqual(back, []string{"eth1"}) || k.devs["eth1"].master != "sw0" {
		t.Errorf("a late device: %v", back)
	}
}

// The next configuration change puts a port back that is somewhere else, whatever the
// change is.
func TestL2Drift(t *testing.T) {
	c, err := parseIOS(l2KeeperConf)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeMember{masters: c.L2.masters()}
	r := memberRouter(f)
	if why := r.l2Drift(c); why != "" {
		t.Errorf("drift %q with every port in place", why)
	}
	masters := maps.Clone(f.masters)
	masters["eth3"] = "br-lab"
	f.masters = masters
	if why := r.l2Drift(c); why != "eth3 is not in bg3 in the kernel" {
		t.Errorf("drift %q", why)
	}
	for _, u := range r.units(c, c) {
		if u.name == "layer2" && u.drift == nil {
			t.Error("the unit does not ask")
		}
	}
	// EVPN and VRFs have the last word about a port that is configured there, too
	c, err = parseIOS("router-id 1.1.1.1\nvrf definition red\ninterface eth1\n switchport\ninterface eth2\n vrf forwarding red\n switchport\ninterface eth3\n switchport\n" +
		"router bgp 65000\nl2vpn evpn\n vtep source 10.0.0.1\n vni 100\n  member interface eth1\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := keptL2Ports(c); !maps.Equal(got, map[string]string{"eth3": "sw0"}) {
		t.Errorf("kept ports %v", got)
	}
	if why := r.l2Drift(&Config{}); why != "" {
		t.Errorf("no layer 2 configuration: %q", why)
	}
}

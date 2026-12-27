package main

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Ethernet ring protection (ITU-T G.8032 version 2, IOS XE "ethernet ring g8032"), see
// docs/ethernet-oam.md. This file has the model and what of it can run (planERPS); the state
// machine is in erps_engine.go, the classifiers in erps_bpf.go, the runtime in erps_run.go.

// ERPSConfig holds the profiles and rings.
type ERPSConfig struct {
	Profiles []ERPSProfile `json:"profiles,omitempty"`
	Rings    []ERPSRing    `json:"rings,omitempty"`
}

// ERPSProfile holds the timers. Zero values are the defaults.
type ERPSProfile struct {
	Name         string `json:"name"`
	Guard        int    `json:"guard_ms,omitempty"`    // 10-2000, default 500
	HoldOff      int    `json:"hold_off_ms,omitempty"` // 0-10000, default 0
	WTR          int    `json:"wtr_minutes,omitempty"` // 1-12, default 5
	NonRevertive bool   `json:"non_revertive,omitempty"`
}

// ERPSRing is one ring, as this node sees it.
type ERPSRing struct {
	Name      string         `json:"name"`
	Port0     ERPSPort       `json:"port0,omitzero"`
	Port1     ERPSPort       `json:"port1,omitzero"`
	Open      bool           `json:"open_ring,omitempty"` // a sub-ring without a virtual channel
	TCN       bool           `json:"tcn_propagation,omitempty"`
	Exclusion string         `json:"exclusion_vlans,omitempty"` // not protected: they always pass
	Instances []ERPSInstance `json:"instances,omitempty"`
}

// ERPSPort is a ring port: an interface, or none at the end of an open ring.
type ERPSPort struct {
	Interface string `json:"interface,omitempty"`
	None      bool   `json:"none,omitempty"`
	Track     int    `json:"track,omitempty"` // down: the port has failed
}

// ERPSInstance protects a list of VLANs.
type ERPSInstance struct {
	ID          int    `json:"id"`
	Description string `json:"description,omitempty"`
	Profile     string `json:"profile,omitempty"`
	RPLPort     string `json:"rpl_port,omitempty"` // port0 or port1
	RPLRole     string `json:"rpl_role,omitempty"` // owner or neighbor
	VLANs       string `json:"vlans,omitempty"`    // inclusion list
	APSVLAN     int    `json:"aps_vlan,omitempty"`
	APSLevel    *int   `json:"aps_level,omitempty"` // default 7
}

// erpsRingWords follow "ethernet ring g8032" where the name of a ring can stand.
var erpsRingWords = []string{"profile"}

const (
	erpsMaxInstances = 64 // on a node, over all rings
	erpsDefLevel     = 7
)

var erpsNameRE = regexp.MustCompile(`^[A-Za-z0-9_.:/#-]{1,32}$`)

// settle writes the VLAN lists in one way, and says whether nothing is configured.
func (c *ERPSConfig) settle() bool {
	canon := func(s *string) {
		if v, err := canonVLANList(*s); err == nil && *s != "" {
			*s = v
		}
	}
	for i := range c.Rings {
		canon(&c.Rings[i].Exclusion)
		for j := range c.Rings[i].Instances {
			canon(&c.Rings[i].Instances[j].VLANs)
		}
	}
	return len(c.Profiles) == 0 && len(c.Rings) == 0
}

func (c *ERPSConfig) ring(name string) *ERPSRing {
	for i := range c.Rings {
		if c.Rings[i].Name == name {
			return &c.Rings[i]
		}
	}
	return nil
}

func (c *ERPSConfig) profile(name string) *ERPSProfile {
	for i := range c.Profiles {
		if c.Profiles[i].Name == name {
			return &c.Profiles[i]
		}
	}
	return nil
}

func (r *ERPSRing) instance(id int) *ERPSInstance {
	for i := range r.Instances {
		if r.Instances[i].ID == id {
			return &r.Instances[i]
		}
	}
	return nil
}

func (r *ERPSRing) port(n int) *ERPSPort { return []*ERPSPort{&r.Port0, &r.Port1}[n] }

// ports are the interfaces that belong to a ring, whether it can run or not: they get
// their VLANs from the ring protection only (planL2).
func (c *ERPSConfig) ports() map[string]bool {
	out := map[string]bool{}
	if c != nil {
		for i := range c.Rings {
			for n := range 2 {
				if p := c.Rings[i].port(n).Interface; p != "" {
					out[p] = true
				}
			}
		}
	}
	return out
}

func (c *ERPSConfig) validate(cfg *Config) error {
	if c == nil {
		return nil
	}
	for i := range c.Profiles {
		p := &c.Profiles[i]
		at := "ethernet ring g8032 profile " + p.Name
		if !erpsNameRE.MatchString(p.Name) || c.profile(p.Name) != p {
			return fmt.Errorf("%s: bad name (1-32 characters without spaces), or there twice", at)
		}
		if p.Guard != 0 && (p.Guard < 10 || p.Guard > 2000) || p.HoldOff < 0 || p.HoldOff > 10000 || p.WTR < 0 || p.WTR > 12 {
			return fmt.Errorf("%s: timer guard 10-2000 ms, hold-off 0-10 s, wtr 1-12 minutes", at)
		}
	}
	n := 0
	for i := range c.Rings {
		r := &c.Rings[i]
		at := "ethernet ring g8032 " + r.Name
		if !erpsNameRE.MatchString(r.Name) || c.ring(r.Name) != r {
			return fmt.Errorf("%s: bad name (1-32 characters without spaces), or there twice", at)
		}
		for _, w := range erpsRingWords { // the CLI would complete it
			if strings.HasPrefix(w, r.Name) {
				return fmt.Errorf("%s: the name is short for the keyword %s", at, w)
			}
		}
		for k := range 2 {
			p := r.port(k)
			if p.Interface != "" {
				if err := validIfname(p.Interface); err != nil {
					return fmt.Errorf("%s port%d: %w", at, k, err)
				}
			}
			if p.None && (k == 0 || p.Interface != "" || p.Track != 0) {
				return fmt.Errorf("%s port%d: \"none\" is for port1, and has no interface or track object", at, k)
			}
			if p.Track != 0 && !slices.ContainsFunc(cfg.Tracks, func(t TrackConfig) bool { return t.ID == p.Track }) {
				return fmt.Errorf("%s port%d: track %d is not configured", at, k, p.Track)
			}
		}
		if _, err := erpsVLANs(r.Exclusion); err != nil {
			return fmt.Errorf("%s exclusion-list: %w", at, err)
		}
		for j := range r.Instances {
			x := &r.Instances[j]
			at := fmt.Sprintf("%s instance %d", at, x.ID)
			if n++; n > erpsMaxInstances {
				return fmt.Errorf("%s: more than %d instances", at, erpsMaxInstances)
			}
			if x.ID < 1 || x.ID > 64 || r.instance(x.ID) != x {
				return fmt.Errorf("%s: 1-64, each once", at)
			}
			if _, err := erpsVLANs(x.VLANs); err != nil {
				return fmt.Errorf("%s inclusion-list: %w", at, err)
			}
			if (x.RPLPort == "") != (x.RPLRole == "") || !slices.Contains([]string{"", "port0", "port1"}, x.RPLPort) || !slices.Contains([]string{"", "owner", "neighbor"}, x.RPLRole) {
				return fmt.Errorf("%s: rpl needs port0 or port1, and owner or neighbor", at)
			}
			if x.APSVLAN < 0 || x.APSVLAN > 4094 || x.APSLevel != nil && (*x.APSLevel < 0 || *x.APSLevel > 7) {
				return fmt.Errorf("%s aps-channel: vlan 1-4094, level 0-7", at)
			}
			if x.Profile != "" && !erpsNameRE.MatchString(x.Profile) {
				return fmt.Errorf("%s: bad profile name", at)
			}
		}
	}
	return nil
}

func erpsVLANs(s string) ([]int, error) {
	if s == "" {
		return nil, nil
	}
	return parseVLANList(s)
}

// ---------------------------------------------------------------- the plan

type erpsInstPlan struct {
	Key         string // ring and instance
	Ring        string
	ID          int
	Why         string // it does not run: its VLANs pass no ring port
	VLANs       []int  // with the one of the R-APS channel
	APS, Level  int
	Owner, Nbr  bool
	RPL         int
	Open        bool
	Ports       [2]string // "" for none
	Tracks      [2]int
	Guard, Hold time.Duration
	WTR         time.Duration
	Revertive   bool
}

type erpsRingPlan struct {
	Name     string
	Why      string // it does not run: its ports carry no VLAN at all
	Ports    [2]string
	Open     bool
	TCN      bool
	Excluded []int
	Insts    []erpsInstPlan
	Bare     string // VLANs of the ports that no instance protects and that are not excluded: they do not pass
}

func planERPS(c *Config) []erpsRingPlan {
	if c.ERPS == nil {
		return nil
	}
	var out []erpsRingPlan
	used, aps := map[string]string{}, map[int]string{}
	for i := range c.ERPS.Rings {
		r := &c.ERPS.Rings[i]
		p := erpsRingPlan{Name: r.Name, Open: r.Open, TCN: r.TCN}
		p.Excluded, _ = erpsVLANs(r.Exclusion)
		fail := func(f string, a ...any) {
			if p.Why == "" {
				p.Why = fmt.Sprintf(f, a...)
			}
		}
		carried := map[int]int{} // VLAN -> on how many ring ports
		ports := 0
		for n := range 2 {
			x := r.port(n)
			switch {
			case x.None && !r.Open:
				fail("port1 none needs open-ring")
				continue
			case x.None:
				continue
			case x.Interface == "":
				fail("port%d is not configured", n)
				continue
			}
			p.Ports[n] = x.Interface
			ports++
			if o := used[x.Interface]; o != "" {
				fail("%s is a port of ring %s", x.Interface, o)
			}
			if n == 1 && p.Ports[0] == x.Interface {
				fail("both ports are %s", x.Interface)
			}
			var lp *L2Port
			if c.L2 != nil {
				lp = c.L2.port(x.Interface)
			}
			if lp == nil || lp.Mode != "trunk" || lp.ChannelGroup != 0 {
				fail("%s is no trunk (switchport mode trunk)", x.Interface)
				continue
			}
			if lp.VPC != 0 || lp.VPCPeerLink { // both decide what passes there
				fail("%s belongs to a vpc", x.Interface)
			}
			ids, _ := desiredVLANs(lp)
			for v := range ids {
				carried[v]++
			}
		}
		for _, port := range p.Ports {
			if port != "" && used[port] == "" {
				used[port] = r.Name
			}
		}
		taken := map[int]string{}
		for _, v := range p.Excluded {
			taken[v] = "the exclusion list"
		}
		for j := range r.Instances {
			x := &r.Instances[j]
			q := erpsInstPlan{Key: fmt.Sprintf("%s instance %d", r.Name, x.ID), Ring: r.Name, ID: x.ID, Why: p.Why, APS: x.APSVLAN, Level: erpsDefLevel, Open: r.Open, Ports: p.Ports,
				Tracks: [2]int{r.Port0.Track, r.Port1.Track}, Guard: 500 * time.Millisecond, WTR: 5 * time.Minute, Revertive: true}
			fail := func(f string, a ...any) {
				if q.Why == "" {
					q.Why = fmt.Sprintf(f, a...)
				}
			}
			if x.APSLevel != nil {
				q.Level = *x.APSLevel
			}
			if x.Profile != "" {
				if f := c.ERPS.profile(x.Profile); f == nil {
					fail("there is no profile %s", x.Profile)
				} else {
					q.Guard, q.Hold = time.Duration(orInt(f.Guard, 500))*time.Millisecond, time.Duration(f.HoldOff)*time.Millisecond
					q.WTR, q.Revertive = time.Duration(orInt(f.WTR, 5))*time.Minute, !f.NonRevertive
				}
			}
			q.Owner, q.Nbr = x.RPLRole == "owner", x.RPLRole == "neighbor"
			if x.RPLPort == "port1" {
				if q.RPL = 1; p.Ports[1] == "" {
					fail("rpl port1: the ring has no port1 here")
				}
			}
			q.VLANs, _ = erpsVLANs(x.VLANs)
			switch o := aps[x.APSVLAN]; {
			case x.APSVLAN == 0:
				fail("aps-channel has no vlan")
			case o != "":
				fail("vlan %d is the R-APS channel of ring %s", x.APSVLAN, o)
			default:
				if carried[x.APSVLAN] < ports {
					fail("vlan %d of the R-APS channel is not allowed on every ring port", x.APSVLAN)
				}
				if !slices.Contains(q.VLANs, x.APSVLAN) {
					q.VLANs = append(q.VLANs, x.APSVLAN)
				}
			}
			slices.Sort(q.VLANs)
			for _, v := range q.VLANs {
				if o := taken[v]; o != "" {
					fail("vlan %d is in %s as well", v, o)
				}
			}
			if x.APSVLAN != 0 && aps[x.APSVLAN] == "" {
				aps[x.APSVLAN] = q.Key
			}
			if q.Why == "" {
				for _, v := range q.VLANs {
					taken[v] = "instance " + strconv.Itoa(x.ID)
				}
			}
			p.Insts = append(p.Insts, q)
		}
		var bare []int
		for v := range carried {
			if taken[v] == "" {
				bare = append(bare, v)
			}
		}
		slices.Sort(bare)
		if p.Bare = formatVLANList(bare); len(bare) == 0 {
			p.Bare = ""
		}
		out = append(out, p)
	}
	return out
}

package main

// The consistency check of a vPC domain ("show vpc consistency-parameters"): what must be
// alike on the two routers, and what happens when it is not. Every router sends the
// other its values, by name. Of a difference that could make a loop or lose frames (type 1)
// the secondary draws the consequence: it closes the vPCs concerned, and the primary
// carries them ("graceful consistency-check", as on NX-OS). Without it both close them.

import (
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// vpcParam is one value to compare.
type vpcParam struct {
	Name  string `json:"name"`
	Type  int    `json:"type"`          // 1: a difference closes vPCs, 2: it is only reported
	VPC   int    `json:"vpc,omitempty"` // of one vPC, 0: of the domain
	Value string `json:"value"`
}

const (
	vpcMaxParams   = 16 * (vpcMaxLeg + 1)
	vpcParamSTP    = "spanning-tree mode"
	vpcParamSwitch = "peer-switch"
	vpcParamPrio   = "spanning-tree priorities"
	vpcParamLen    = 1024 // of a value; a longer one is hashed
	vpcParamBatch  = 500  // in one message
)

func checkVPCParams(ps []vpcParam) error {
	if len(ps) > vpcMaxParams {
		return errors.New("too many parameters")
	}
	for _, p := range ps {
		if p.VPC < 0 || p.VPC > vpcMaxLeg || p.Type != 1 && p.Type != 2 || len(p.Name) > 64 || len(p.Value) > vpcParamLen {
			return fmt.Errorf("bad parameter %.64q", p.Name)
		}
	}
	return nil
}

// vpcParams are this router's values.
func vpcParams(c *Config, p vpcPlan) (out []vpcParam) {
	add := func(id, typ int, name, value string) {
		if len(value) > vpcParamLen {
			value = fmt.Sprintf("a long list (%x)", sha256.Sum256([]byte(value)))
		}
		out = append(out, vpcParam{name, typ, id, value})
	}
	onOff := func(b bool) string { return map[bool]string{true: "on", false: "off"}[b] }
	l2 := c.L2
	s := l2.STP
	add(0, 1, vpcParamSTP, orStr(p.STP, "none"))
	if s != nil {
		if off := s.offVLANs(); len(off) > 0 || s.Mode == "rapid-pvst" {
			add(0, 1, "VLANs without a spanning tree", orStr(stpVLANText(off), "none"))
		}
		if s.Mode == "mst" {
			m := mstpConfFrom(l2)
			add(0, 1, "MST region name", m.Name)
			add(0, 1, "MST region revision", strconv.Itoa(int(m.Revision)))
			var vs []string
			for _, i := range m.Instances {
				if i.ID != 0 {
					vs = append(vs, fmt.Sprintf("%d: %s", i.ID, m.VLANs.vlans(i.ID)))
				}
			}
			add(0, 1, "MST instances", orStr(strings.Join(vs, "; "), "none"))
		}
		add(0, 1, "loopguard default", onOff(s.LoopGuardDefault))
		add(0, 1, "bpduguard default", onOff(s.BPDUGuardDefault))
		add(0, 1, "bpdufilter default", onOff(s.BPDUFilterDefault))
		add(0, 2, vpcParamSwitch, onOff(p.PeerSwitch))
		if p.PeerSwitch {
			add(0, 2, vpcParamPrio, vpcSTPPriorities(c))
		}
	}
	add(0, 2, "peer-gateway", onOff(p.PeerGateway))
	add(0, 2, "system-mac", p.SystemMAC)
	add(0, 2, "system-priority", strconv.Itoa(orInt(c.VPC.SystemPriority, orInt(l2.LACPSystemPriority, 32768))))
	add(0, 2, "MAC aging time", strconv.Itoa(orInt(l2.MACAging, 300)))
	add(0, 2, "IGMP and MLD snooping", onOff(!l2.NoSnooping))
	ids := map[int]bool{}
	for _, v := range l2.VLANs {
		ids[v.ID] = true
	}
	add(0, 2, "VLANs", vlanSetText(ids))
	svis := map[int]bool{}
	for _, ic := range c.Interfaces {
		if m := sviRE.FindStringSubmatch(ic.Name); m != nil && !ic.Shutdown {
			svis[atoi(m[1])] = true
		}
	}
	add(0, 2, "VLAN interfaces", vlanSetText(svis))
	if link := l2.port(p.PeerLink); link != nil {
		add(0, 2, "VLANs on the peer link", vpcVLANText(link))
	}
	for _, l := range p.Legs {
		lp := l2.port(l.Port)
		if l.Reason != "" || lp == nil {
			continue
		}
		mode := "access"
		if lp.Mode == "trunk" {
			mode = "trunk"
		}
		add(l.ID, 1, "port mode", mode)
		if mode == "trunk" {
			add(l.ID, 1, "native VLAN", strconv.Itoa(lp.native()))
			add(l.ID, 2, "allowed VLANs", vpcVLANText(lp))
		} else {
			add(l.ID, 1, "access VLAN", strconv.Itoa(lp.access()))
		}
		mtu := 1500
		for _, ic := range c.Interfaces {
			if ic.Name == l.Port && ic.MTU != 0 {
				mtu = ic.MTU
			}
		}
		add(l.ID, 1, "MTU", strconv.Itoa(mtu))
		if s != nil {
			pc := rstpPortConfFrom(l2, rstpPortInfo{Name: l.Port})
			add(l.ID, 1, "portfast", onOff(pc.AdminEdge))
			guard := "none"
			switch {
			case pc.RootGuard:
				guard = "root"
			case pc.LoopGuard:
				guard = "loop"
			}
			add(l.ID, 1, "spanning-tree guard", guard)
			add(l.ID, 1, "bpduguard", onOff(pc.BPDUGuard))
			add(l.ID, 1, "bpdufilter", onOff(pc.Filter))
		}
	}
	return out
}

// vpcVLANText are the VLANs a port carries.
func vpcVLANText(p *L2Port) string {
	have, _ := desiredVLANs(p)
	ids := map[int]bool{}
	for v := range have {
		ids[v] = true
	}
	return vlanSetText(ids)
}

func vlanSetText(ids map[int]bool) string {
	var l []int
	for v := range ids {
		l = append(l, v)
	}
	slices.Sort(l)
	return formatVLANListOrNone(l)
}

// vpcSTPPriorities are the priorities of this bridge in all its trees.
func vpcSTPPriorities(c *Config) string {
	switch s := c.L2.STP; s.Mode {
	case "mst":
		var out []string
		for _, i := range mstpConfFrom(c.L2).Instances {
			out = append(out, fmt.Sprintf("%d: %d", i.ID, i.Priority))
		}
		return strings.Join(out, ", ")
	case "rapid-pvst":
		by := map[int]map[int]bool{}
		for v, x := range pvstConfFrom(c).VLANs {
			pr := int(x.Priority) - v
			if by[pr] == nil {
				by[pr] = map[int]bool{}
			}
			by[pr][v] = true
		}
		var prs []int
		for pr := range by {
			prs = append(prs, pr)
		}
		slices.Sort(prs)
		var out []string
		for _, pr := range prs {
			out = append(out, fmt.Sprintf("%s: %d", vlanSetText(by[pr]), pr))
		}
		return strings.Join(out, ", ")
	}
	return strconv.Itoa(int(rstpConfFrom(c.L2).Priority))
}

// VPCParam is a line of "show vpc consistency-parameters".
type VPCParam struct {
	Name  string `json:"name"`
	Type  int    `json:"type"`
	VPC   int    `json:"vpc,omitempty"`
	Local string `json:"local"`
	Peer  string `json:"peer"`
	OK    bool   `json:"consistent"`
}

// compareVPC puts the two routers' values side by side. A vPC that only one of them has is
// left out: there is nothing to compare.
func compareVPC(own, peer []vpcParam) (out []VPCParam) {
	type key struct {
		vpc  int
		name string
	}
	theirs, both := map[key]vpcParam{}, map[int]int{0: 3}
	for _, p := range peer {
		theirs[key{p.VPC, p.Name}] = p
		both[p.VPC] |= 1
	}
	for _, p := range own {
		both[p.VPC] |= 2
	}
	seen := map[key]bool{}
	for _, p := range own {
		if both[p.VPC] != 3 {
			continue
		}
		k := key{p.VPC, p.Name}
		seen[k] = true
		t, ok := theirs[k]
		out = append(out, VPCParam{p.Name, p.Type, p.VPC, p.Value, orStr(t.Value, "-"), ok && t.Value == p.Value})
	}
	for _, p := range peer {
		if both[p.VPC] == 3 && !seen[key{p.VPC, p.Name}] {
			out = append(out, VPCParam{p.Name, p.Type, p.VPC, "-", p.Value, false})
		}
	}
	slices.SortStableFunc(out, func(a, b VPCParam) int { return cmp.Or(cmp.Compare(a.VPC, b.VPC), cmp.Compare(a.Type, b.Type)) })
	return out
}

// judge compares again, after the full state of the other router or a change here. A
// router that sends no values is an older one: nothing is compared.
func (c *vpcCore) judge(now time.Time) {
	old := c.differs
	c.compared, c.differs, c.noSwitch, c.judged = nil, map[int]string{}, "", len(c.peerParams) > 0
	if !c.judged {
		return
	}
	c.compared = compareVPC(c.plan.Check, c.peerParams)
	for _, p := range c.compared {
		if p.OK {
			continue
		}
		why := fmt.Sprintf("%s differs (%.40s, the other router: %.40s)", p.Name, p.Local, p.Peer)
		switch {
		case p.Type == 1 && c.differs[p.VPC] == "":
			c.differs[p.VPC] = why
			if old[p.VPC] != why {
				where := "vpc domain"
				if p.VPC != 0 {
					where = fmt.Sprintf("vpc %d", p.VPC)
				}
				c.note(now, "%s: %s", where, why)
			}
		case c.noSwitch == "" && (p.Name == vpcParamSwitch || p.Name == vpcParamPrio):
			c.noSwitch = why
		}
	}
}

// disagrees is why a leg must be closed because the routers are not configured alike. What
// was found counts without a session too: a daemon that hangs changes nothing.
func (c *vpcCore) disagrees(l *vpcLegState) string {
	both := c.plan.NoGraceful || c.peerNoGraceful
	if !c.judged || c.alone || c.role != vpcRoleSecondary && !both {
		return ""
	}
	if why := c.differs[0]; why != "" {
		return why
	}
	// of one vPC: this router's link is better than none
	if l.peer == vpcOpen || both {
		return c.differs[l.ID]
	}
	return ""
}

// vpcMissing are the VLANs of vPCs that the peer link does not carry: a frame that has to
// take it is lost.
func vpcMissing(c *Config, p vpcPlan) (out []string) {
	link := c.L2.port(p.PeerLink)
	have, _ := desiredVLANs(link)
	for _, l := range p.Legs {
		if l.Reason != "" {
			continue
		}
		vs, _ := desiredVLANs(c.L2.port(l.Port))
		miss := map[int]bool{}
		for v := range vs {
			if _, ok := have[v]; !ok && v != p.VLAN {
				miss[v] = true
			}
		}
		if len(miss) > 0 {
			out = append(out, fmt.Sprintf("the peer link does not carry VLANs %s of vpc %d", vlanSetText(miss), l.ID))
		}
	}
	return out
}

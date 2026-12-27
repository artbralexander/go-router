package main

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"time"
)

// What the show commands and the API say about traffic engineering.

// TEStatus is /api/mpls/traffic-eng.
type TEStatus struct {
	Enabled  bool             `json:"enabled"`
	RouterID netip.Addr       `json:"router_id,omitzero"`
	Reopt    int              `json:"reoptimize_seconds"`
	Tunnels  []TETunnelStatus `json:"tunnels"`
	Transit  []RSVPPath       `json:"transit"` // paths that pass or end here
	Links    []TELinkStatus   `json:"links"`
	Failed   []string         `json:"not_installed,omitempty"` // labels the kernel refused
	Paths    []TEPath         `json:"explicit_paths,omitempty"`
}

// TETunnelStatus is a tunnel that starts here.
type TETunnelStatus struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	ID          uint16          `json:"tunnel_id"`
	Destination netip.Addr      `json:"destination,omitzero"`
	Up          bool            `json:"up"`
	Reason      string          `json:"reason,omitempty"`
	Since       time.Time       `json:"since"`
	Ups         int             `json:"times_up"`
	Config      TETunnel        `json:"config"`
	Setup       uint8           `json:"setup_priority"`
	Hold        uint8           `json:"hold_priority"`
	Affinity    TEAffinity      `json:"affinity"`
	Option      int             `json:"path_option,omitempty"`
	Weight      uint64          `json:"path_weight,omitempty"`
	Area        string          `json:"area,omitempty"`
	Path        *RSVPPath       `json:"path,omitempty"`
	Pending     *RSVPPath       `json:"next_path,omitempty"` // being set up beside it
	History     []TETunnelEvent `json:"history,omitempty"`
}

// RSVPPath is one label switched path.
type RSVPPath struct {
	Name        string       `json:"name,omitempty"`
	Destination netip.Addr   `json:"destination"`
	TunnelID    uint16       `json:"tunnel_id"`
	Extended    netip.Addr   `json:"extended_tunnel_id"`
	Source      netip.Addr   `json:"source"`
	LSP         uint16       `json:"lsp_id"`
	Role        string       `json:"role"` // head, transit, tail
	Kbps        uint64       `json:"bandwidth_kbps"`
	Setup       uint8        `json:"setup_priority"`
	Hold        uint8        `json:"hold_priority"`
	Style       string       `json:"style"`
	Previous    netip.Addr   `json:"previous_hop,omitzero"`
	InIface     string       `json:"in_interface,omitempty"`
	InLabel     uint32       `json:"in_label,omitempty"`
	Next        netip.Addr   `json:"next_hop,omitzero"`
	OutIface    string       `json:"out_interface,omitempty"`
	OutLabel    uint32       `json:"out_label"`
	Reserved    bool         `json:"reserved"`
	Explicit    []netip.Addr `json:"explicit_route,omitempty"`
	Recorded    []netip.Addr `json:"recorded_route,omitempty"`
	Backup      string       `json:"backup_tunnel,omitempty"`
	Repaired    bool         `json:"repaired,omitempty"`
	Error       string       `json:"last_error,omitempty"`
	Since       time.Time    `json:"since"`
	LabelFailed string       `json:"label_not_installed,omitempty"`
}

// TELinkStatus is one of this router's links.
type TELinkStatus struct {
	Name       string     `json:"name"`
	Address    netip.Addr `json:"address,omitzero"`
	Up         bool       `json:"up"`
	Reason     string     `json:"not_used,omitempty"`
	MaxKbps    uint64     `json:"max_kbps"`
	Reservable uint64     `json:"reservable_kbps"`
	FlowMax    int        `json:"flow_max_kbps,omitempty"`
	Allocated  uint64     `json:"allocated_kbps"`
	Free       [8]uint64  `json:"free_kbps"` // per priority
	Weight     *uint32    `json:"administrative_weight,omitempty"`
	Flags      uint32     `json:"attribute_flags"`
	Backup     string     `json:"backup_tunnel,omitempty"`
	Paths      int        `json:"paths"`
}

// RSVPNeighborStatus is one RSVP neighbor.
type RSVPNeighborStatus struct {
	Address   netip.Addr `json:"address"`
	Interface string     `json:"interface"`
	Reduction bool       `json:"refresh_reduction"`
	Hello     string     `json:"hello,omitempty"` // up, lost
	Heard     time.Time  `json:"last_heard"`
}

// RSVPStatus is /api/rsvp.
type RSVPStatus struct {
	Enabled       bool                 `json:"enabled"`
	RefreshMS     int64                `json:"refresh_ms"`
	Misses        int                  `json:"refresh_misses"`
	Reduction     bool                 `json:"refresh_reduction"`
	Hello         bool                 `json:"hello"`
	Interfaces    []TELinkStatus       `json:"interfaces"`
	Neighbors     []RSVPNeighborStatus `json:"neighbors"`
	Paths         []RSVPPath           `json:"paths"`
	Received      map[string]uint64    `json:"received"`
	Sent          map[string]uint64    `json:"sent"`
	Malformed     uint64               `json:"malformed"`
	Refused       uint64               `json:"refused"`
	Dropped       uint64               `json:"dropped"`
	Retransmitted uint64               `json:"retransmitted"`
	SendError     string               `json:"last_send_error,omitempty"`
}

var rsvpTypeNames = map[uint8]string{rsvpPath: "Path", rsvpResv: "Resv", rsvpPathErr: "PathError", rsvpResvErr: "ResvError", rsvpPathTear: "PathTear",
	rsvpResvTear: "ResvTear", rsvpResvConf: "ResvConf", rsvpBundle: "Bundle", rsvpAck: "Ack", rsvpSrefresh: "Srefresh", rsvpHello: "Hello"}

func rsvpTypeName(t uint8) string { return cmp.Or(rsvpTypeNames[t], fmt.Sprintf("type %d", t)) }

// pathStatus describes one path. Caller holds mu.
func (t *TE) pathStatus(l *rsvpLSP) *RSVPPath {
	p := &RSVPPath{Name: l.Attr.Name, Destination: l.Session.Dst, TunnelID: l.Session.Tunnel, Extended: u32ToAddr(l.Session.Ext), Source: l.Sender.Addr, LSP: l.Sender.LSP,
		Role: "transit", Kbps: l.Rate / 125, Setup: l.Attr.Setup, Hold: l.Attr.Hold, Style: "FF", Previous: l.Prev, InIface: l.InIface, InLabel: l.InLabel,
		Next: l.Next, OutIface: l.OutIface, OutLabel: l.OutLabel, Reserved: l.Resv || l.Tail, Repaired: l.Repair, Since: l.Since, LabelFailed: t.failed[l.InLabel]}
	switch {
	case l.Head:
		p.Role = "head"
	case l.Tail:
		p.Role = "tail"
	}
	if l.shared() {
		p.Style = "SE"
	}
	for _, h := range l.EROOut {
		p.Explicit = append(p.Explicit, h.Prefix.Addr())
	}
	for _, h := range l.RRODown {
		if !h.IsLab {
			p.Recorded = append(p.Recorded, h.Addr)
		}
	}
	if l.Backup != nil {
		p.Backup = l.Backup.Name
	}
	if l.LastErr != nil {
		p.Error = l.LastErr.String()
	}
	return p
}

func (t *TE) linkStatus() []TELinkStatus {
	out := []TELinkStatus{}
	if t.conf == nil {
		return out
	}
	n := map[string]int{}
	for _, l := range t.eng.all() {
		if l.Resv {
			n[l.OutIface]++
		}
	}
	for _, i := range t.conf.Ifaces {
		if !i.Tunnels {
			continue
		}
		s := t.links[i.Name]
		x := TELinkStatus{Name: i.Name, Up: s.Up, MaxKbps: teLinkBytes(s) / 125, Reservable: i.reservable(s) / 125, FlowMax: i.FlowMax, Weight: i.Weight, Flags: i.Flags, Paths: n[i.Name]}
		if s.Prefix.IsValid() {
			x.Address = s.Prefix.Addr()
		}
		if e := t.eng.ifs[i.Name]; e != nil {
			for p, f := range e.free() {
				x.Free[p] = f / 125
			}
			for _, b := range e.sessions() {
				x.Allocated += b.rate / 125
			}
		} else if s.Index == 0 {
			x.Reason = "no such interface"
		} else {
			x.Reason = "needs an IPv4 address with a subnet"
		}
		if b := t.eng.backups[i.Name]; b != nil {
			x.Backup = b.Name
		}
		out = append(out, x)
	}
	return out
}

func (t *TE) Status() TEStatus {
	st := TEStatus{Tunnels: []TETunnelStatus{}, Transit: []RSVPPath{}, Links: []TELinkStatus{}}
	if t == nil {
		return st
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conf == nil {
		return st
	}
	st.Enabled, st.RouterID, st.Reopt, st.Links = true, t.conf.Router, int(t.conf.Reopt/time.Second), t.linkStatus()
	for _, n := range slices.Sorted(maps.Keys(t.tunnels)) {
		x := t.tunnels[n]
		s := TETunnelStatus{Name: n, ID: x.conf.ID, Destination: x.conf.Tail, Up: x.cur != nil && !t.noPush.Load(), Reason: x.reason, Since: x.since, Ups: x.ups, Config: x.conf.TETunnel,
			Affinity: x.conf.affinity(), History: slices.Clone(x.hist)}
		s.Setup, s.Hold = x.conf.prio()
		if x.cur != nil {
			s.Path, s.Option, s.Weight, s.Area = t.pathStatus(x.cur.lsp), x.cur.pref, x.cur.cost, x.cur.view.Proto+" "+x.cur.view.Area
			if t.noPush.Load() {
				s.Reason = "the kernel has no MPLS"
			}
		}
		if x.next != nil {
			s.Pending = t.pathStatus(x.next.lsp)
		}
		st.Tunnels = append(st.Tunnels, s)
	}
	for _, l := range t.eng.all() {
		if !l.Head {
			st.Transit = append(st.Transit, *t.pathStatus(l))
		}
	}
	for _, l := range slices.Sorted(maps.Keys(t.failed)) {
		st.Failed = append(st.Failed, fmt.Sprintf("label %d: %s", l, t.failed[l]))
	}
	for _, n := range slices.Sorted(maps.Keys(t.conf.Paths)) {
		st.Paths = append(st.Paths, TEPath{n, t.conf.Paths[n]})
	}
	return st
}

// Topology returns the views of the IGPs, which nobody changes any more.
func (t *TE) Topology() []*teView {
	if t == nil {
		return []*teView{}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]*teView{}, t.topology()...)
}

func (t *TE) RSVPStatus() RSVPStatus {
	st := RSVPStatus{Interfaces: []TELinkStatus{}, Neighbors: []RSVPNeighborStatus{}, Paths: []RSVPPath{}, Received: map[string]uint64{}, Sent: map[string]uint64{}}
	if t == nil {
		return st
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.eng
	st.Enabled, st.Interfaces, st.SendError = t.conf != nil, t.linkStatus(), t.sendErr
	st.RefreshMS, st.Misses, st.Reduction, st.Hello = e.conf.Refresh.Milliseconds(), e.conf.Misses, e.conf.Reduction, e.conf.Hello
	st.Malformed, st.Refused, st.Dropped, st.Retransmitted = e.count.Malformed, e.count.Refused, e.count.Dropped, e.count.Retransmitted
	for k, v := range e.count.In {
		st.Received[rsvpTypeName(k)] += v
	}
	for k, v := range e.count.Out {
		st.Sent[rsvpTypeName(k)] += v
	}
	for _, l := range e.all() {
		st.Paths = append(st.Paths, *t.pathStatus(l))
	}
	for _, a := range slices.SortedFunc(maps.Keys(e.nbrs), netip.Addr.Compare) {
		n := e.nbrs[a]
		s := RSVPNeighborStatus{Address: a, Interface: n.Iface, Reduction: n.Reduction, Heard: n.seen}
		if n.lost {
			s.Hello = "lost"
		} else if !n.heard.IsZero() && e.conf.Hello {
			s.Hello = "up"
		}
		st.Neighbors = append(st.Neighbors, s)
	}
	return st
}

// Reoptimize looks for better paths now: for one tunnel, or for all ("").
func (t *TE) Reoptimize(name string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if name != "" && t.tunnels[name] == nil {
		return fmt.Errorf("%s is not a traffic engineering tunnel", name)
	}
	for n, x := range t.tunnels {
		if name == "" || n == name {
			clear(x.avoid) // the operator knows that it works again
			if x.reopt = (time.Time{}); x.cur == nil {
				x.retry = time.Time{}
			} else if !x.cur.lock && x.next == nil {
				t.better(t.clock(), x, false, "a better path")
			}
		}
	}
	t.kick()
	return nil
}

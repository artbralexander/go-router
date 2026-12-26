package main

import (
	"net/netip"
	"slices"
	"sort"
	"time"
)

// The label forwarding table (LFIB) and the MPLS status shown by the API.

// lfibPath is one next hop of an incoming label. Out empty means pop: the next
// hop is the end of the path (penultimate hop popping).
type lfibPath struct {
	NextHop netip.Addr `json:"next_hop"` // invalid: this router itself (pop to Ifindex, the loopback)
	Ifindex int        `json:"ifindex,omitempty"`
	Out     []uint32   `json:"out,omitempty"`
	Iface   string     `json:"interface,omitempty"` // filled in by the API
	// Untagged: Out is empty because the neighbor has no binding, not because it
	// asked for penultimate hop popping (IOS "No Label"). The kernel does the same.
	Untagged bool `json:"untagged,omitempty"`
}

type lfibEntry struct {
	Label uint32       `json:"label"`
	FEC   netip.Prefix `json:"prefix"`
	Paths []lfibPath   `json:"paths,omitempty"`
	VRF   string       `json:"vrf,omitempty"` // a VPN label: pop and look up in the VRF
	// Proto owns the label: ldp, vrf or bgp (mpls_bgp.go). RD is a BGP VPN
	// route's route distinguisher, Reason why a BGP entry is not in the kernel.
	Proto  string `json:"owner,omitempty"`
	RD     string `json:"rd,omitempty"`
	Reason string `json:"not_installed,omitempty"`
	// Algo is the flexible algorithm of a prefix SID, 0 for the ordinary one.
	Algo uint8 `json:"algorithm,omitempty"`
}

func (e lfibEntry) equal(o lfibEntry) bool {
	return e.Label == o.Label && e.FEC == o.FEC && e.Algo == o.Algo && slices.EqualFunc(e.Paths, o.Paths, func(a, b lfibPath) bool {
		return a.NextHop == b.NextHop && a.Ifindex == b.Ifindex && slices.Equal(a.Out, b.Out) && a.Untagged == b.Untagged
	})
}

// mplsDataplane programs the kernel's label table.
type mplsDataplane interface {
	Replace(label uint32, paths []lfibPath) error
	Delete(label uint32) error
}

// ---------------------------------------------------------------- status

type MPLSStatus struct {
	Waiting   string `json:"waiting,omitempty"` // why LDP is not running yet
	LSRID     string `json:"lsr_id,omitempty"`
	Transport string `json:"transport_address,omitempty"`
	Kernel    bool   `json:"kernel"` // labelled packets can be forwarded
	// KernelReason says why not (mpls_bgp.go)
	KernelReason string `json:"kernel_reason,omitempty"`
	// Space lists every label the router holds and its owner (label_alloc.go)
	Space      []LabelOwnership   `json:"label_space,omitempty"`
	Blocks     []LabelBlockStatus `json:"label_blocks,omitempty"` // segment routing's (sr_block.go)
	LabelMin   uint32             `json:"label_min"`
	LabelMax   uint32             `json:"label_max"`
	Interfaces []MPLSIfStatus     `json:"interfaces"`
	Discovery  []LDPAdjStatus     `json:"discovery"`
	Neighbors  []LDPNbrStatus     `json:"neighbors"`
	Bindings   []LDPBindStatus    `json:"bindings"`
	Forwarding []lfibEntry        `json:"forwarding"`
	TTLReplies uint64             `json:"ttl_expired_replies"` // ICMP time exceeded sent for labelled packets
	// Allocation is the "mpls ldp label" filter (ldp_label.go);
	// Explain answers ?prefix=P: why P has or lacks a local label.
	Allocation *LDPAllocStatus `json:"label_allocation,omitempty"`
	Explain    *LDPExplain     `json:"explain,omitempty"`
}

type MPLSIfStatus struct {
	Name string `json:"name"`
	Up   bool   `json:"up"` // LDP hellos are running
	// BGP: labelled packets from BGP neighbors are accepted (mpls bgp forwarding)
	BGP bool `json:"bgp,omitempty"`
	// LDP: the interface has mpls ip
	LDP bool `json:"ldp,omitempty"`
	// SR: an IGP runs segment routing on it (sr.go)
	SR bool `json:"segment_routing,omitempty"`
	// TE: traffic engineering tunnels may use it (te.go)
	TE bool `json:"traffic_eng,omitempty"`
}

type LDPAdjStatus struct {
	Peer      string `json:"peer"`
	Interface string `json:"interface"` // "targeted" for targeted discovery
	Source    string `json:"source"`
	Transport string `json:"transport_address"`
	HoldSec   int    `json:"holdtime"`
}

type LDPNbrStatus struct {
	Peer      string   `json:"peer"`
	State     string   `json:"state"`
	Transport string   `json:"transport_address"`
	Active    bool     `json:"active"`
	HoldSec   int      `json:"holdtime"`
	UptimeSec int64    `json:"uptime_seconds"`
	Addresses []string `json:"addresses,omitempty"`
	Sources   []string `json:"discovery_sources,omitempty"`
	MD5       bool     `json:"md5,omitempty"`
	Received  int      `json:"labels_received"`
	// TransportRoute is how this router reaches the neighbor's transport
	// address ("bgp via 192.0.2.1"; empty: no route), ldp_label.go
	TransportRoute string `json:"transport_route,omitempty"`
	// Protection is the session protection state (ldp_protect.go)
	Protection string `json:"session_protection,omitempty"`
}

type LDPRemoteBinding struct {
	Peer  string `json:"peer"`
	Label uint32 `json:"label"`
	InUse bool   `json:"in_use"` // the route's next hop belongs to this neighbor
}

type LDPBindStatus struct {
	Prefix netip.Prefix       `json:"prefix"`
	Local  *uint32            `json:"local_label,omitempty"`
	Remote []LDPRemoteBinding `json:"remote,omitempty"`
}

// installed returns the kernel's entry for an incoming label.
func (l *LDP) installed(label uint32) (lfibEntry, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e, ok := l.lfib[label]
	return e, ok
}

// Status returns a snapshot of the LDP instance.
func (l *LDP) Status() MPLSStatus {
	st := l.status()
	l.transportRoutes(st.Neighbors) // ldp_label.go; without mu: it asks the RIB
	return st
}

func (l *LDP) status() MPLSStatus {
	l.mu.Lock()
	defer l.mu.Unlock()
	lo, hi := l.cfg.labelRange()
	st := MPLSStatus{Waiting: l.waiting, LSRID: l.id.String(), Transport: l.transport.String(), Kernel: l.dp != nil, LabelMin: lo, LabelMax: hi,
		Interfaces: []MPLSIfStatus{}, Discovery: []LDPAdjStatus{}, Neighbors: []LDPNbrStatus{}, Bindings: []LDPBindStatus{}, Forwarding: []lfibEntry{}}
	for _, n := range l.cfg.Interfaces {
		st.Interfaces = append(st.Interfaces, MPLSIfStatus{Name: n, Up: l.ifaces[n] != nil, LDP: true})
	}
	for k, a := range l.adjs {
		st.Discovery = append(st.Discovery, LDPAdjStatus{Peer: k.peer.String(), Interface: ldpIfaceName(k.iface),
			Source: a.source.String(), Transport: a.transport.String(), HoldSec: int(a.hold / time.Second)})
	}
	sort.Slice(st.Discovery, func(i, j int) bool {
		a, b := st.Discovery[i], st.Discovery[j]
		return a.Peer < b.Peer || a.Peer == b.Peer && a.Interface < b.Interface
	})
	peers := map[ldpID]bool{}
	for k := range l.adjs {
		peers[k.peer] = true
	}
	for p := range l.sessions {
		peers[p] = true
	}
	for p := range peers {
		n := LDPNbrStatus{Peer: p.String(), State: "nonexistent"}
		if a := l.adjacency(p); a != nil {
			n.Transport, n.Active = a.transport.String(), ldpActive(l.transport, a.transport)
			n.MD5 = l.password(p, a.transport) != ""
		}
		for k := range l.adjs {
			if k.peer == p {
				n.Sources = append(n.Sources, ldpIfaceName(k.iface))
			}
		}
		sort.Strings(n.Sources)
		n.Protection = l.protStatus(p, time.Now()) // ldp_protect.go
		if s := l.sessions[p]; s != nil {
			n.State, n.Active, n.HoldSec = s.state, s.active, int(s.hold/time.Second)
			n.Received = len(s.bindings)
			if s.state == "operational" {
				n.UptimeSec = int64(time.Since(s.since) / time.Second)
			}
			for a := range s.addrs {
				n.Addresses = append(n.Addresses, a.String())
			}
			sort.Strings(n.Addresses)
		}
		st.Neighbors = append(st.Neighbors, n)
	}
	sort.Slice(st.Neighbors, func(i, j int) bool { return st.Neighbors[i].Peer < st.Neighbors[j].Peer })

	all := map[netip.Prefix]*LDPBindStatus{}
	at := func(p netip.Prefix) *LDPBindStatus {
		if all[p] == nil {
			all[p] = &LDPBindStatus{Prefix: p}
		}
		return all[p]
	}
	for p, loc := range l.local {
		v := loc.label
		at(p).Local = &v
	}
	for peer, s := range l.sessions {
		for p, v := range s.bindings {
			inUse := false
			if loc := l.local[p]; loc != nil {
				for _, path := range l.lfibWant[loc.label].Paths {
					if s.addrs[path.NextHop] {
						inUse = true
					}
				}
			}
			at(p).Remote = append(at(p).Remote, LDPRemoteBinding{Peer: peer.String(), Label: v, InUse: inUse})
		}
	}
	for _, p := range ldpSortedPrefixes(all) {
		b := all[p]
		sort.Slice(b.Remote, func(i, j int) bool { return b.Remote[i].Peer < b.Remote[j].Peer })
		st.Bindings = append(st.Bindings, *b)
	}
	st.Allocation = l.allocStatus()
	for _, e := range l.lfibWant {
		e.Paths = slices.Clone(e.Paths)
		st.Forwarding = append(st.Forwarding, e)
	}
	sort.Slice(st.Forwarding, func(i, j int) bool { return st.Forwarding[i].Label < st.Forwarding[j].Label })
	return st
}

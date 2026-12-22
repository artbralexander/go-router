package main

// ============================================================================
// UDP broadcast forwarding (IOS "ip forward-protocol udp PORT" with
// "ip helper-address"; VyOS "service broadcast-relay"):
//
//	ip forward-protocol udp 9          ! Wake-on-LAN
//	ip forward-protocol udp netbios-ns
//	interface eth1
//	 ip helper-address 10.2.0.255      ! another subnet's broadcast: re-broadcast there
//	 ip helper-address 192.0.2.10      ! or a server
//
// A broadcast (255.255.255.255 or the interface's directed broadcast) that
// arrives on an interface with helper addresses, to a UDP port listed by
// "ip forward-protocol udp", is sent on to each helper address: same source
// address and port, destination the helper, TTL one less. Replies go from the
// server to the client directly. A helper that is the broadcast address of a
// connected subnet makes the router broadcast the datagram there, which is the
// relay between segments VyOS offers.
//
// The helper addresses are the DHCP relay's (dhcp_relay.go): DHCP itself (ports
// 67/68) is relayed by that agent, with giaddr, and cannot be listed here. Unlike
// IOS, no port is forwarded by default (IOS forwards TFTP, DNS, time, NetBIOS
// and TACACS as soon as a helper is set): only the listed ports are.
// ============================================================================

import (
	"fmt"
	"hash/fnv"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// udpForwardNames are the IOS port names "ip forward-protocol udp" takes.
var udpForwardNames = map[string]int{
	"time": 37, "tacacs": 49, "domain": 53, "tftp": 69, "netbios-ns": 137, "netbios-dgm": 138,
}

func validateUDPForward(c *Config) error {
	seen := map[int]bool{}
	for _, p := range c.UDPForwardPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("ip forward-protocol udp %d: port 1-65535", p)
		}
		if p == 67 || p == 68 {
			return fmt.Errorf("ip forward-protocol udp %d: DHCP is relayed by ip helper-address itself", p)
		}
		if seen[p] {
			return fmt.Errorf("ip forward-protocol udp %d is configured twice", p)
		}
		seen[p] = true
	}
	return nil
}

// udpForwardGrammar is "ip forward-protocol udp PORT|NAME" (under global "ip").
func udpForwardGrammar() *cliNode {
	set := func(b *iosB, t []string) error {
		p, ok := udpForwardNames[t[3]]
		if !ok {
			p = atoi(t[3])
		}
		if !slices.Contains(b.c.UDPForwardPorts, p) {
			b.c.UDPForwardPorts = append(b.c.UDPForwardPorts, p)
		}
		return nil
	}
	ports := []*cliNode{param("<1-65535>", "UDP port").set(set).many().key(4)}
	for _, n := range sortedKeys(udpForwardNames) {
		ports = append(ports, kw(n, fmt.Sprintf("Port %d", udpForwardNames[n])).set(set).many().key(4))
	}
	return kw("forward-protocol", "Forward broadcasts of a protocol to the helper addresses",
		kw("udp", "UDP broadcasts to a port", ports...))
}

func renderUDPForward(c *Config, w func(int, string, ...any), sep func()) {
	for _, p := range c.UDPForwardPorts {
		w(0, "ip forward-protocol udp %d", p)
	}
	if len(c.UDPForwardPorts) > 0 {
		sep()
	}
}

// udpFwdTarget is one helper of an interface, in the routing table it is reached in.
type udpFwdTarget struct {
	Addr string
	VRF  string
}

// udpFwdPlan is what the forwarder does: per interface, its helpers.
type udpFwdPlan struct {
	Ports  []int
	Ifaces map[string][]udpFwdTarget
	VRFs   map[string]string // interface -> VRF
}

func planUDPForward(c *Config) *udpFwdPlan {
	if len(c.UDPForwardPorts) == 0 || c.DHCPRelay == nil || len(c.DHCPRelay.Interfaces) == 0 {
		return nil
	}
	p := &udpFwdPlan{Ports: slices.Sorted(slices.Values(c.UDPForwardPorts)), Ifaces: map[string][]udpFwdTarget{}, VRFs: map[string]string{}}
	for _, ri := range c.DHCPRelay.Interfaces {
		vrf := c.interfaceVRF(ri.Name)
		p.VRFs[ri.Name] = vrf
		for _, s := range ri.Servers {
			v := vrf
			switch {
			case s.Global:
				v = ""
			case s.VRF != "":
				v = s.VRF
			}
			p.Ifaces[ri.Name] = append(p.Ifaces[ri.Name], udpFwdTarget{Addr: s.Address, VRF: v})
		}
	}
	return p
}

// ---------------------------------------------------------------- shared runtime

// UDPForwardStatus is "show ip forward-protocol".
type UDPForwardStatus struct {
	Ports      []int            `json:"ports"`
	Interfaces []UDPForwardIf   `json:"interfaces"`
	Counters   map[string]int64 `json:"counters"` // received, forwarded, dropped-ttl, dropped-loop, errors
	Error      string           `json:"error,omitempty"`
}

type UDPForwardIf struct {
	Name    string   `json:"name"`
	VRF     string   `json:"vrf,omitempty"`
	Helpers []string `json:"helpers"`
}

type udpForwarder struct {
	plan *udpFwdPlan
	mu   sync.Mutex
	cnt  map[string]int64
	sent map[uint64]time.Time // recently sent datagrams, for loop suppression
	err  string
}

func newUDPForwarder(p *udpFwdPlan) *udpForwarder {
	return &udpForwarder{plan: p, cnt: map[string]int64{}, sent: map[uint64]time.Time{}}
}

func (f *udpForwarder) count(k string) {
	f.mu.Lock()
	f.cnt[k]++
	f.mu.Unlock()
}

// udpFwdKey identifies a datagram for loop suppression.
func udpFwdKey(src, dst string, sport, dport int, payload []byte) uint64 {
	h := fnv.New64a()
	h.Write([]byte(src + "|" + dst + "|" + strconv.Itoa(sport) + "|" + strconv.Itoa(dport) + "|"))
	h.Write(payload)
	return h.Sum64()
}

// sentRecently records a datagram the forwarder sent (record) or tells whether
// one it receives is its own, looped back by the kernel (a broadcast the router
// sends is also delivered to its own sockets).
func (f *udpForwarder) sentRecently(key uint64, record bool) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	for k, t := range f.sent {
		if now.Sub(t) > 2*time.Second {
			delete(f.sent, k)
		}
	}
	if record {
		f.sent[key] = now
		return false
	}
	_, ok := f.sent[key]
	return ok
}

func (f *udpForwarder) Status() UDPForwardStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	st := UDPForwardStatus{Ports: f.plan.Ports, Counters: map[string]int64{}, Error: f.err}
	for k, v := range f.cnt {
		st.Counters[k] = v
	}
	for _, n := range slices.Sorted(mapKeys(f.plan.Ifaces)) {
		i := UDPForwardIf{Name: n, VRF: f.plan.VRFs[n]}
		for _, t := range f.plan.Ifaces[n] {
			h := t.Addr
			if t.VRF != i.VRF {
				h += " (vrf " + map[bool]string{true: "global", false: t.VRF}[t.VRF == ""] + ")"
			}
			i.Helpers = append(i.Helpers, h)
		}
		st.Interfaces = append(st.Interfaces, i)
	}
	return st
}

func mapKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// udpHeaderPacket builds the IPv4 packet the forwarder sends: the client's
// source, the helper's address, TTL ttl, and a UDP checksum.
func udpHeaderPacket(src, dst [4]byte, sport, dport, ttl int, payload []byte) []byte {
	ulen := 8 + len(payload)
	b := make([]byte, 20+ulen)
	b[0] = 0x45
	putU16(b[2:], uint16(len(b)))
	b[8] = byte(ttl)
	b[9] = 17
	copy(b[12:16], src[:])
	copy(b[16:20], dst[:])
	putU16(b[10:], ^onesSum(b[:20], 0))
	u := b[20:]
	putU16(u[0:], uint16(sport))
	putU16(u[2:], uint16(dport))
	putU16(u[4:], uint16(ulen))
	copy(u[8:], payload)
	// pseudo-header: source, destination, protocol, UDP length
	ph := make([]byte, 12)
	copy(ph[0:4], src[:])
	copy(ph[4:8], dst[:])
	ph[9] = 17
	putU16(ph[10:], uint16(ulen))
	cs := ^onesSum(u, uint32(onesSum(ph, 0)))
	if cs == 0 {
		cs = 0xffff
	}
	putU16(u[6:], cs)
	return b
}

func putU16(b []byte, v uint16) { b[0], b[1] = byte(v>>8), byte(v) }

// onesSum is the folded one's complement sum of b, starting from init.
func onesSum(b []byte, init uint32) uint16 {
	s := init
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s > 0xffff {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

func nftPortSet(ports []int) string {
	if len(ports) == 1 {
		return strconv.Itoa(ports[0])
	}
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

func (r *Router) udpForwardAPI(mux *http.ServeMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/ip/forward-protocol", func(w http.ResponseWriter, _ *http.Request) {
		if f := r.udpFwd.Load(); f != nil {
			js(w, f.Status())
			return
		}
		js(w, UDPForwardStatus{Ports: r.config().UDPForwardPorts, Interfaces: []UDPForwardIf{}, Counters: map[string]int64{}})
	})
}

// udpForwardShowNode is "show ip forward-protocol".
func udpForwardShowNode() *cliNode {
	return kw("forward-protocol", "UDP broadcast forwarding to helper addresses").do(func(c *cliCtx, _ []string) error {
		var st UDPForwardStatus
		if err := c.get("/api/ip/forward-protocol", &st); err != nil {
			return err
		}
		if len(st.Ports) == 0 {
			fmt.Fprintln(c.out, "No UDP ports forwarded (ip forward-protocol udp)")
			return nil
		}
		ps := make([]string, len(st.Ports))
		for i, p := range st.Ports {
			ps[i] = strconv.Itoa(p)
		}
		fmt.Fprintf(c.out, "Forwarded UDP ports: %s\n", strings.Join(ps, ", "))
		if st.Error != "" {
			fmt.Fprintf(c.out, "Not running: %s\n", st.Error)
		}
		if len(st.Interfaces) == 0 {
			fmt.Fprintln(c.out, "No interface has helper addresses (ip helper-address)")
		}
		for _, i := range st.Interfaces {
			v := ""
			if i.VRF != "" {
				v = " (vrf " + i.VRF + ")"
			}
			fmt.Fprintf(c.out, "  %s%s: helpers %s\n", i.Name, v, strings.Join(i.Helpers, ", "))
		}
		fmt.Fprintf(c.out, "Received %d, forwarded %d, dropped: TTL %d, own loop %d; send errors %d\n",
			st.Counters["received"], st.Counters["forwarded"], st.Counters["dropped-ttl"], st.Counters["dropped-loop"], st.Counters["errors"])
		return nil
	})
}

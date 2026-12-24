package main

// Diagnostics (docs/diagnostics.md): ping, traceroute, mtr and the TCP connect test run
// in the daemon, so that every client gets the same answers and VRFs are honoured:
// each probe socket is bound to the VRF device before it binds its source address. The
// results stream back as one JSON object per line, so the CLI can print "!!!!!" as the
// answers arrive, and closing the request stops the probe.
//
// This file holds what the operations share: the target (destination, VRF, source)
// and its resolution, the streaming writer and the limits.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// diagTarget is what ping, traceroute, mtr and test tcp have in common.
type diagTarget struct {
	Dest   string `json:"dest"`
	VRF    string `json:"vrf,omitempty"`
	Family string `json:"family,omitempty"` // "ip", "ipv6" or "" (whatever the name resolves to)
	Source string `json:"source,omitempty"` // an address, or an interface whose address is used
}

// diagResolved is a target with addresses.
type diagResolved struct {
	Dst    netip.Addr // without zone
	Src    netip.Addr // invalid: the kernel chooses
	Device string     // the device the socket binds to: VRF, or the zone of a link-local address
	V6     bool
}

var diagHostRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_]([A-Za-z0-9_-]{0,62}))*\.?$`)

// diagEnv is what resolution needs from the system; tests replace it.
type diagEnv struct {
	vrfs     func() []string                                                   // configured VRF names
	ifAddrs  func(name string) ([]netip.Prefix, error)                         // an interface's addresses
	lookup   func(ctx context.Context, vrf, host string) ([]netip.Addr, error) // name resolution in a VRF
	ifExists func(name string) bool                                            // for link-local zones
}

func defaultDiagEnv(vrfs func() []string) diagEnv {
	return diagEnv{
		vrfs: vrfs,
		ifAddrs: func(name string) ([]netip.Prefix, error) {
			ifc, err := net.InterfaceByName(name)
			if err != nil {
				return nil, fmt.Errorf("no interface %s", name)
			}
			as, err := ifc.Addrs()
			if err != nil {
				return nil, err
			}
			var out []netip.Prefix
			for _, a := range as {
				if n, ok := a.(*net.IPNet); ok {
					if p, err := netip.ParsePrefix(n.String()); err == nil {
						out = append(out, p)
					}
				}
			}
			return out, nil
		},
		lookup: diagLookup,
		ifExists: func(name string) bool {
			_, err := net.InterfaceByName(name)
			return err == nil
		},
	}
}

// diagLookup resolves a name with the router's resolver; in a VRF its queries leave
// through the VRF.
func diagLookup(ctx context.Context, vrf, host string) ([]netip.Addr, error) {
	if h := strings.ToLower(strings.TrimSuffix(host, ".")); vrf == "" && h == "localhost" {
		// never a question for a DNS server (RFC 6761 section 6.3), whatever /etc/hosts has
		return []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1}), netip.IPv6Loopback()}, nil
	}
	r := net.DefaultResolver
	if vrf != "" {
		r = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Control: bindToDevice(vrf)}
			return d.DialContext(ctx, network, address)
		}}
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	as, err := r.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, fmt.Errorf("Unrecognized host or address: %s", host)
	}
	return as, nil
}

// resolve checks a target and finds its addresses.
func (e diagEnv) resolve(ctx context.Context, t diagTarget) (diagResolved, error) {
	var r diagResolved
	if t.VRF != "" && !slices.Contains(e.vrfs(), t.VRF) {
		return r, fmt.Errorf("VRF %s does not exist", t.VRF)
	}
	if t.Family != "" && t.Family != "ip" && t.Family != "ipv6" {
		return r, fmt.Errorf("protocol must be ip or ipv6, not %q", t.Family)
	}
	r.Device = t.VRF
	dest := strings.TrimSpace(t.Dest)
	if dest == "" {
		return r, errors.New("destination missing")
	}
	if a, err := netip.ParseAddr(dest); err == nil {
		if z := a.Zone(); z != "" {
			if t.VRF != "" {
				return r, errors.New("a link-local destination with %interface takes no VRF")
			}
			if e.ifExists != nil && !e.ifExists(z) {
				return r, fmt.Errorf("no interface %s", z)
			}
			r.Device = z
			a = a.WithZone("")
		}
		r.Dst = a.Unmap()
	} else {
		if !diagHostRE.MatchString(dest) {
			return r, fmt.Errorf("Unrecognized host or address: %s", dest)
		}
		as, err := e.lookup(ctx, t.VRF, dest)
		if err != nil {
			return r, err
		}
		for _, a := range as {
			a = a.Unmap()
			if t.Family == "" || (t.Family == "ipv6") == a.Is6() {
				r.Dst = a
				break
			}
		}
		if !r.Dst.IsValid() {
			return r, fmt.Errorf("%s has no %s address", dest, map[bool]string{false: "IPv4", true: "IPv6"}[t.Family == "ipv6"])
		}
	}
	r.V6 = r.Dst.Is6()
	if t.Family != "" && (t.Family == "ipv6") != r.V6 {
		return r, fmt.Errorf("%s is not an %s address", r.Dst, map[bool]string{false: "IPv4", true: "IPv6"}[t.Family == "ipv6"])
	}
	if r.Dst.IsUnspecified() || r.Dst.IsMulticast() {
		return r, fmt.Errorf("cannot send to %s", r.Dst)
	}
	if r.Dst.Is6() && r.Dst.IsLinkLocalUnicast() && r.Device == "" {
		return r, fmt.Errorf("link-local destination %s needs an interface: %s%%IFNAME", r.Dst, r.Dst)
	}
	if t.Source != "" {
		src, err := e.source(t.Source, r.V6, r.Dst)
		if err != nil {
			return r, err
		}
		r.Src = src
	}
	return r, nil
}

// source turns "source ADDR|IFNAME" into an address of the destination's family. An
// interface gives its first address (a global one before a link-local one), as IOS does.
func (e diagEnv) source(s string, v6 bool, dst netip.Addr) (netip.Addr, error) {
	if a, err := netip.ParseAddr(s); err == nil {
		a = a.Unmap()
		if a.Is6() != v6 {
			return netip.Addr{}, fmt.Errorf("source %s and destination %s are not the same address family", a, dst)
		}
		return a.WithZone(""), nil
	}
	ps, err := e.ifAddrs(s)
	if err != nil {
		return netip.Addr{}, err
	}
	var ll netip.Addr
	if dst.IsLinkLocalUnicast() { // a link-local destination is answered from a link-local address
		for _, p := range ps {
			if a := p.Addr(); a.Is6() && a.IsLinkLocalUnicast() {
				return a.WithZone(""), nil
			}
		}
	}
	for _, p := range ps {
		a := p.Addr().Unmap()
		if a.Is6() != v6 {
			continue
		}
		if a.IsLinkLocalUnicast() {
			if !ll.IsValid() {
				ll = a
			}
			continue
		}
		return a, nil
	}
	if ll.IsValid() && dst.IsLinkLocalUnicast() {
		return ll.WithZone(""), nil
	}
	return netip.Addr{}, fmt.Errorf("interface %s has no %s address", s, map[bool]string{false: "IPv4", true: "IPv6"}[v6])
}

// ---------------------------------------------------------------- streaming

// diagStream writes one JSON object per line and flushes each.
type diagStream struct {
	w   http.ResponseWriter
	enc *json.Encoder
}

func newDiagStream(w http.ResponseWriter) *diagStream {
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	return &diagStream{w: w, enc: json.NewEncoder(w)}
}

func (s *diagStream) send(v any) error {
	if err := s.enc.Encode(v); err != nil {
		return err
	}
	if f, ok := s.w.(http.Flusher); ok {
		f.Flush()
	}
	return nil
}

// diagRunning limits how many probes and captures run at once.
var diagRunning atomic.Int32

const diagMaxRunning = 16

func diagAcquire() bool {
	if diagRunning.Add(1) > diagMaxRunning {
		diagRunning.Add(-1)
		return false
	}
	return true
}

func diagRelease() { diagRunning.Add(-1) }

// decodeDiagBody reads a JSON request body of at most 64 KiB.
func decodeDiagBody(req *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, req.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("bad request: %v", err)
	}
	return nil
}

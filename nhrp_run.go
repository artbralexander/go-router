package main

// NHRP's run time: the engine (nhrp.go) of each tunnel with "ip nhrp", started by the
// tunnel's unit after the device, its sockets (nhrp_linux.go), the kernel neighbour
// table through iproute2, and the shortcut routes in the overlay VRF's RIB.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// nhrpIO is a tunnel's NHRP socket, and on a hub with "ip nhrp redirect" the headers
// of the packets it receives through the tunnel.
type nhrpIO interface {
	recv(buf []byte) (n int, from netip.Addr, err error)
	recvData(buf []byte) (n int, from netip.Addr, err error) // blocks forever without redirect
	send(pkt []byte, nbma netip.Addr) error
	Close() error
}

var nhrpEngines = struct {
	sync.Mutex
	m map[string]*nhrpEngine
}{m: map[string]*nhrpEngine{}}

// kernelNHRPEnv implements nhrpEnv for a tunnel device.
type kernelNHRPEnv struct {
	io      nhrpIO
	dev     string
	ifindex int
	self    netip.Prefix // the tunnel's subnet
	rib     func() *MainRIB
}

func (k *kernelNHRPEnv) send(pkt []byte, nbma netip.Addr) error { return k.io.send(pkt, nbma) }

func (k *kernelNHRPEnv) neighSet(proto, nbma netip.Addr) error {
	return nhrpIP("neigh", "replace", proto.String(), "lladdr", nbma.String(), "dev", k.dev, "nud", "permanent")
}

func (k *kernelNHRPEnv) neighDel(proto netip.Addr) error {
	return nhrpIP("neigh", "del", proto.String(), "dev", k.dev)
}

func nhrpIP(args ...string) error {
	out, err := execRunner(append([]string{"ip"}, args...)...)
	if err != nil {
		return fmt.Errorf("ip %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (k *kernelNHRPEnv) unresolved() []netip.Addr {
	out, err := execRunner("ip", "-j", "-4", "neigh", "show", "dev", k.dev)
	if err != nil {
		return nil
	}
	return parseUnresolved(out)
}

// parseUnresolved reads "ip -j neigh" output for entries the kernel could not resolve.
func parseUnresolved(out []byte) []netip.Addr {
	var ns []struct {
		Dst   string   `json:"dst"`
		State []string `json:"state"`
	}
	if json.Unmarshal(out, &ns) != nil {
		return nil
	}
	var res []netip.Addr
	for _, n := range ns {
		if a, err := netip.ParseAddr(n.Dst); err == nil && (slices.Contains(n.State, "INCOMPLETE") || slices.Contains(n.State, "FAILED")) {
			res = append(res, a)
		}
	}
	return res
}

func (k *kernelNHRPEnv) route(a netip.Addr) (netip.Prefix, netip.Addr, bool, bool) {
	m := k.rib()
	if m == nil {
		return netip.Prefix{}, netip.Addr{}, false, false
	}
	r, ok := m.Lookup(a)
	if !ok || r.Type != "" || r.Proto == protoPPPoE {
		return netip.Prefix{}, netip.Addr{}, false, false
	}
	// a BGP route names only its next hop: on the tunnel's subnet, it leaves through it
	via := r.Ifindex == k.ifindex || r.NextHop.IsValid() && k.self.Masked().Contains(r.NextHop)
	return r.Prefix, r.NextHop, via, true
}

func (k *kernelNHRPEnv) routeSet(p netip.Prefix, via netip.Addr) {
	if m := k.rib(); m != nil {
		m.Set(&Route{Prefix: p, NextHop: via, Ifindex: k.ifindex, Proto: "nhrp", Distance: nhrpRouteDistance})
	}
}

func (k *kernelNHRPEnv) routeDel(p netip.Prefix) {
	if m := k.rib(); m != nil {
		m.Delete("nhrp", p)
	}
}

// startNHRP runs NHRP on a tunnel the unit has just created; g is as created.
func (r *Router) startNHRP(uname, name string, g GREConfig) {
	c := r.config()
	i := slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == name })
	if i < 0 {
		return
	}
	ic := c.Interfaces[i]
	self, _ := tunnelAddr4(ic)
	nbma, _ := netip.ParseAddr(g.Source)
	dest, _ := netip.ParseAddr(g.Destination)
	m := g.mode()
	if m.multipoint {
		// the kernel asks for what it cannot resolve instead of sending to our own
		// address; spokes do not redirect each other with ICMP
		if err := nhrpIP("link", "set", "dev", name, "arp", "on"); err != nil {
			slog.Warn("nhrp", "if", name, "err", err)
		}
		for k, v := range map[string]string{"neigh/" + name + "/mcast_solicit": "0", "neigh/" + name + "/ucast_solicit": "0", "neigh/" + name + "/app_solicit": "1", "conf/" + name + "/send_redirects": "0"} {
			if err := writeSysctl("net/ipv4/"+k, v); err != nil {
				slog.Warn("nhrp: sysctl", "if", name, "key", k, "err", err)
			}
		}
	}
	vrf := ic.VRF
	r.launch(uname, "nhrp "+name, func(ctx context.Context) error {
		dev, err := net.InterfaceByName(name)
		if err != nil {
			return fmt.Errorf("nhrp: %w", err)
		}
		io, err := openNHRPIO(name, dev.Index, g.NHRP.Redirect)
		if err != nil {
			return fmt.Errorf("nhrp on %s: %w", name, err)
		}
		env := &kernelNHRPEnv{io: io, dev: name, ifindex: dev.Index, self: self, rib: func() *MainRIB { return r.ribOf(vrf) }}
		e := newNHRPEngine(name, *g.NHRP, self, nbma, m.multipoint, dest, env, time.Now())
		var wake chan struct{}
		if g.greProtected() {
			wake = e.protect(ctx, r) // nhrp_secure.go
		}
		e.resumeNHRP(ctx) // ipsec_live.go
		nhrpEngines.Lock()
		nhrpEngines.m[name] = e
		nhrpEngines.Unlock()
		defer func() {
			nhrpEngines.Lock()
			if nhrpEngines.m[name] == e {
				delete(nhrpEngines.m, name)
			}
			nhrpEngines.Unlock()
			e.close()
		}()
		go func() {
			<-ctx.Done()
			io.Close()
		}()
		go func() {
			buf := make([]byte, 2048)
			nhrpReceive(ctx, name, e.rewrite, func() error {
				n, from, err := io.recv(buf)
				if err == nil {
					e.handle(buf[:n], from, time.Now())
				}
				return err
			})
		}()
		if g.NHRP.Redirect {
			go func() {
				buf := make([]byte, 128)
				nhrpReceive(ctx, name, func() {}, func() error {
					n, from, err := io.recvData(buf)
					if err == nil {
						e.forwarded(buf[:n], from, time.Now())
					}
					return err
				})
			}()
		}
		t := time.NewTicker(time.Second)
		defer t.Stop()
		e.tick(time.Now())
		for {
			select {
			case <-ctx.Done():
				return nil
			case now := <-t.C:
				e.tick(now)
			case <-wake:
				e.tick(time.Now())
			}
		}
	})
	r.onStop(uname, func() { r.leaveNHRP(name) }) // igp_goodbye.go
}

// nhrpReceive calls read until the tunnel's NHRP stops. A packet socket reports once that
// its device went down, which moving the tunnel into a VRF does as well, and works again
// when the device is back: giving up there would leave the router deaf. back is called
// when it is.
func nhrpReceive(ctx context.Context, name string, back func(), read func() error) {
	pause := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(200 * time.Millisecond):
			return true
		}
	}
	for {
		err := read()
		switch {
		case err == nil:
			continue
		case ctx.Err() != nil || errors.Is(err, os.ErrClosed) || !pause():
			return
		case errors.Is(err, syscall.ENETDOWN):
			for !nhrpLinkUp(name) {
				if !pause() {
					return
				}
			}
			back()
		default:
			slog.Warn("nhrp: receive", "if", name, "err", err)
		}
	}
}

// nhrpLinkUp says whether the tunnel is up; tests replace it.
var nhrpLinkUp = func(name string) bool {
	dev, err := net.InterfaceByName(name)
	return err == nil && dev.Flags&net.FlagUp != 0
}

// nhrpStatuses is GET /api/nhrp.
func nhrpStatuses(c *Config) []nhrpStatus {
	nhrpEngines.Lock()
	engines := maps2Slice(nhrpEngines.m)
	nhrpEngines.Unlock()
	out := []nhrpStatus{}
	now := time.Now()
	for _, e := range engines {
		st := e.status(now)
		if i := slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == e.name }); i >= 0 {
			st.VRF = c.Interfaces[i].VRF
		}
		out = append(out, st)
	}
	slices.SortFunc(out, func(a, b nhrpStatus) int { return strings.Compare(a.Interface, b.Interface) })
	return out
}

func maps2Slice(m map[string]*nhrpEngine) []*nhrpEngine {
	out := make([]*nhrpEngine, 0, len(m))
	for _, e := range m {
		out = append(out, e)
	}
	return out
}

// clearNHRP drops the learned mappings and shortcuts ("clear ip nhrp"); configured
// ones stay, and hubs are registered with again at once.
func clearNHRP(name string) int {
	nhrpEngines.Lock()
	defer nhrpEngines.Unlock()
	n := 0
	for dev, e := range nhrpEngines.m {
		if name != "" && dev != name {
			continue
		}
		n++
		e.mu.Lock()
		for a, en := range e.entries {
			if en.Type == "dynamic" || en.Type == "resolved" || en.Type == nhrpViaHub {
				delete(e.entries, a)
				_ = e.env.neighDel(a)
			}
		}
		for p := range e.shortcuts {
			e.env.routeDel(p)
		}
		e.shortcuts, e.waits = map[netip.Prefix]*nhrpShortcut{}, map[netip.Addr]*nhrpWait{}
		for _, s := range e.nhs {
			s.next = time.Time{}
		}
		e.mu.Unlock()
	}
	return n
}

func (r *Router) registerNHRP(mux *apiMux) {
	mux.HandleFunc("GET /api/nhrp", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(nhrpStatuses(r.config()))
	})
	mux.HandleFunc("POST /api/nhrp/clear", func(w http.ResponseWriter, req *http.Request) {
		n := clearNHRP(req.URL.Query().Get("interface"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"cleared": n})
	})
}

package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"
)

type dh6Server struct {
	mu      sync.Mutex
	pools   map[string]*dh6Pool
	conns   []net.PacketConn
	wg      sync.WaitGroup
	path    string
	pending []dh6Binding

	// prefix delegation and relayed requests (dhcp6_pd.go)
	pd       *dh6PDState
	env      dh6Env
	releases []func() // relayed requests' shared sockets
	localCfg []IPv6LocalPool
	stop     chan struct{}
}

// dh6Env is what the server needs from the router.
type dh6Env struct {
	vrfOf  func(ifname string) string
	route  func(b dh6Binding, add bool)                   // a delegated prefix's route
	onLink func(ifindex int, a netip.Addr) (string, bool) // is a relay agent on a connected network
	prev   []dh6Binding                                   // the bindings of the previous run
}

func startDH6(cfg *DHCP6Config, env dh6Env) (*dh6Server, error) {
	if env.vrfOf == nil {
		env.vrfOf = func(string) string { return "" }
	}
	if env.onLink == nil {
		env.onLink = dh6OnLink
	}
	d := &dh6Server{pools: map[string]*dh6Pool{}, path: cfg.LeasesFile, pd: newDH6PDState(cfg), env: env, stop: make(chan struct{}), localCfg: cfg.LocalPools}
	if env.prev != nil {
		d.pending = slices.Clone(env.prev)
	} else if len(cfg.Interfaces) > 0 && d.path != "" {
		data, err := os.ReadFile(d.path)
		if err == nil {
			err = json.Unmarshal(data, &d.pending)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	var infos []*ifaceInfo
	relayVRFs := map[string]bool{}
	for _, c := range cfg.Interfaces {
		if c.relayed() {
			p := newDH6Pool(c, dh6PoolDUID(c.Name))
			p.vrf, p.pd = c.VRF, d.pd
			d.pools[c.Name] = p
			relayVRFs[c.VRF] = true
			continue
		}
		info, err := pendingIface6(c.Name)
		if err != nil {
			return nil, err
		}
		if len(info.MAC) != 6 {
			return nil, fmt.Errorf("%s: expected an Ethernet LAN", c.Name)
		}
		p := newDH6Pool(c, duidLL(info.MAC))
		p.vrf, p.pd = env.vrfOf(c.Name), d.pd
		onLink := false
		for _, a := range info.Addr6 {
			p.local[a.Addr()] = true
			if a.Contains(p.start) && a.Contains(p.end) {
				onLink = true
			}
		}
		if !c.Delegated && !onLink && c.hasRange() {
			return nil, fmt.Errorf("%s: range is outside the interface's IPv6 networks", c.Name)
		}
		d.pools[c.Name] = p
		infos = append(infos, info)
	}
	for _, info := range infos {
		conn, err := listenDHCP6Server(info)
		if err != nil {
			d.closeSockets()
			return nil, fmt.Errorf("%s: %w", info.Name, err)
		}
		d.conns = append(d.conns, conn)
	}
	for _, v := range slices.Sorted(maps.Keys(relayVRFs)) {
		_, release, err := shareDHCPSock(true, v, 547, func(p dhcpPkt) { d.fromRelay(p, v) })
		if err != nil {
			d.closeSockets()
			return nil, fmt.Errorf("relayed requests in vrf %q: %w", v, err)
		}
		d.releases = append(d.releases, release)
	}
	now := time.Now()
	d.mu.Lock()
	d.restorePD(now)
	for name, p := range d.pools {
		if !p.cfg.Delegated {
			d.restore(name, now)
		}
	}
	d.applyRoutes()
	d.mu.Unlock()
	for i, info := range infos {
		d.wg.Add(1)
		go func() { defer d.wg.Done(); d.serve(d.conns[i], info) }()
	}
	d.wg.Add(1)
	go func() { defer d.wg.Done(); d.expireLoop() }()
	return d, nil
}

func (d *dh6Server) closeSockets() {
	for _, conn := range d.conns {
		conn.Close()
	}
	for _, f := range d.releases {
		f()
	}
	d.releases = nil
}

// close stops the server and removes the routes of its delegated prefixes. It
// returns the bindings, for the next run.
func (d *dh6Server) close() []dh6Binding {
	d.closeSockets()
	if d.stop != nil {
		close(d.stop)
	}
	d.wg.Wait()
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.pd == nil {
		return nil
	}
	out := append(d.snapshot(), d.pending...)
	for _, b := range d.pd.binds {
		if pdRouted(b) {
			d.pd.ops = append(d.pd.ops, dh6RouteOp{b, false})
		}
	}
	d.applyRoutes()
	return out
}

// expireLoop ends expired delegations, and takes their routes away.
func (d *dh6Server) expireLoop() {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-d.stop:
			return
		case <-t.C:
		}
		d.mu.Lock()
		n := len(d.pd.binds)
		d.pd.expire(time.Now())
		if len(d.pd.binds) != n {
			d.applyRoutes()
			d.save()
		}
		d.mu.Unlock()
	}
}

// reconfigure takes a configuration with the same sockets (dhcp6RestartReason):
// pools change in place, leases and delegations stay where the new pools allow them.
func (d *dh6Server) reconfigure(cfg *DHCP6Config, vrfOf func(string) string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	pools := map[string]*dh6Pool{}
	for _, c := range cfg.Interfaces {
		old := d.pools[c.Name]
		duid := dh6PoolDUID(c.Name)
		if old != nil && !c.relayed() {
			duid = old.duid
		}
		p := newDH6Pool(c, duid)
		p.pd = d.pd
		if c.relayed() {
			p.vrf = c.VRF
		} else if vrfOf != nil {
			p.vrf = vrfOf(c.Name)
		}
		if old != nil {
			p.local = old.local
			if c.Delegated && old.cfg.Delegated {
				p.start, p.end, p.validUntil, p.preferredUntil = old.start, old.end, old.validUntil, old.preferredUntil
			}
			for a, l := range old.leases {
				if p.usable(a) {
					p.leases[a] = l
				}
			}
		}
		pools[c.Name] = p
	}
	d.pools = pools
	d.localCfg = cfg.LocalPools
	d.pd.configure(cfg)
	d.recheckPD()
	d.applyRoutes()
	d.save()
}

// dhcp6SocketKeys names the sockets a configuration needs, and the pools that hand
// out addresses (the RA's managed flag follows them).
func dhcp6SocketKeys(c *Config) []string {
	var out []string
	if c.DHCP6 == nil {
		return nil
	}
	for _, p := range c.DHCP6.Interfaces {
		switch {
		case p.relayed():
			out = append(out, "vrf:"+p.VRF)
		default:
			out = append(out, "if:"+p.Name+"@"+c.interfaceVRF(p.Name))
		}
		if p.hasRange() {
			out = append(out, "addr:"+p.Name)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func dhcp6RestartReason(old, c *Config) string {
	if old.DHCP6 == nil || c.DHCP6 == nil || old.DHCP6.LeasesFile != c.DHCP6.LeasesFile ||
		!slices.Equal(dhcp6SocketKeys(old), dhcp6SocketKeys(c)) {
		return "pools on other interfaces or VRFs, or the lease file changed"
	}
	return ""
}

// servesAddresses reports whether the pool of an interface hands out addresses (the
// RA then sets the managed flag).
func (d *dh6Server) servesAddresses(name string) bool {
	p := d.pools[name]
	return p != nil && p.cfg.hasRange()
}

func (d *dh6Server) setPrefix(name string, prefix netip.Prefix, valid, pref time.Duration) {
	d.mu.Lock()
	defer d.mu.Unlock()
	p := d.pools[name]
	if p == nil || !p.cfg.Delegated {
		return
	}
	now := time.Now()
	// Keep unexpired bindings in reserve across a transient PD loss. Only
	// restore addresses which still belong to the next delegated /64.
	if valid <= 0 && prefix.Contains(p.start) {
		for _, l := range p.leases {
			if l.State != "offered" && l.Expires.After(now) {
				d.pending = append(d.pending, l)
			}
		}
	}
	p.setPrefix(prefix, valid, pref, now)
	if valid > 0 {
		d.restore(name, now)
	}
	d.save()
}

func (d *dh6Server) restore(name string, now time.Time) {
	p := d.pools[name]
	keep := d.pending[:0]
	for _, l := range d.pending {
		if !l.Expires.After(now) || d.pools[l.Interface] == nil {
			continue
		}
		if l.Interface != name {
			keep = append(keep, l)
			continue
		}
		if !p.usable(l.Address) || (l.State != "bound" && l.State != "declined") {
			continue
		}
		if b, err := hex.DecodeString(l.DUID); err != nil || len(b) < 2 || len(b) > 130 {
			continue
		}
		if p.cfg.Delegated && l.Expires.After(p.validUntil) {
			l.Expires = p.validUntil
		}
		p.leases[l.Address] = l
	}
	d.pending = keep
}

func (d *dh6Server) snapshot() []dh6Binding {
	out := []dh6Binding{}
	now := time.Now()
	for _, p := range d.pools {
		p.expire(now)
		for _, l := range p.leases {
			if l.State != "offered" {
				out = append(out, l)
			}
		}
	}
	if d.pd != nil {
		for _, b := range d.pd.binds {
			if b.State != "offered" && b.Expires.After(now) {
				out = append(out, b)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Prefix.IsValid() != out[j].Prefix.IsValid() {
			return out[j].Prefix.IsValid()
		}
		if out[i].Prefix.IsValid() {
			return out[i].Prefix.Addr().Less(out[j].Prefix.Addr())
		}
		if out[i].Interface != out[j].Interface {
			return out[i].Interface < out[j].Interface
		}
		return out[i].Address.Less(out[j].Address)
	})
	return out
}
func (d *dh6Server) bindings() []dh6Binding {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.snapshot()
}

// Called with the pool lock held so concurrent LANs cannot overwrite a
// newer database snapshot. Retain pending leases until their PD LAN is up.
func (d *dh6Server) save() {
	if d.path == "" {
		return
	}
	if err := d.writeDB(); err != nil {
		slog.Warn("DHCPv6 lease database", "err", err)
	}
}
func (d *dh6Server) writeDB() error {
	dir := filepath.Dir(d.path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".dhcp6-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(append(d.snapshot(), d.pending...))
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), d.path)
}

func (d *dh6Server) serve(conn net.PacketConn, info *ifaceInfo) {
	buf := make([]byte, 4096)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				slog.Warn("DHCPv6 read", "if", info.Name, "err", err)
			}
			return
		}
		src := from.(*net.UDPAddr)
		if n > 0 && buf[0] == dh6RelayForw && src.Port == 547 {
			// a relay agent on this link (dhcp6_relayed.go)
			srcAddr, _ := netip.AddrFromSlice(src.IP)
			d.mu.Lock()
			vrf := d.pools[info.Name].vrf
			d.mu.Unlock()
			if out := d.handleRelayed(buf[:n], srcAddr.Unmap(), info.Index, vrf, time.Now()); out != nil {
				src.Zone = strconv.Itoa(info.Index)
				if _, err := conn.WriteTo(out, src); err != nil {
					slog.Warn("DHCPv6 send to relay agent", "if", info.Name, "err", err)
				}
			}
			continue
		}
		if src.Port != 546 || !src.IP.IsLinkLocalUnicast() {
			continue
		}
		m, err := parseDH6(buf[:n])
		if err != nil {
			d.count("malformed")
			continue
		}
		srcAddr, _ := netip.AddrFromSlice(src.IP)
		d.mu.Lock()
		d.pd.count("received")
		r := d.pools[info.Name].handleFrom(m, time.Now(), dh6Peer{srcAddr.Unmap(), info.Name})
		if r != nil && r.Type == dh6Reply && m.Type != dh6InfoRequest && m.Type != dh6Confirm {
			d.save()
		}
		d.applyRoutes()
		d.mu.Unlock()
		if r == nil {
			continue
		}
		src.Zone = strconv.Itoa(info.Index)
		if _, err := conn.WriteTo(r.encode(), src); err != nil {
			slog.Warn("DHCPv6 send", "if", info.Name, "err", err)
		}
	}
}

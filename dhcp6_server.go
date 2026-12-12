package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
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
}

func startDH6(cfg *DHCP6Config) (*dh6Server, error) {
	d := &dh6Server{pools: map[string]*dh6Pool{}, path: cfg.LeasesFile}
	if len(cfg.Interfaces) > 0 && d.path != "" {
		data, err := os.ReadFile(d.path)
		if err == nil {
			err = json.Unmarshal(data, &d.pending)
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	}
	var infos []*ifaceInfo
	for _, c := range cfg.Interfaces {
		info, err := resolveIface6(c.Name)
		if err != nil {
			return nil, err
		}
		if len(info.MAC) != 6 {
			return nil, fmt.Errorf("%s: expected an Ethernet LAN", c.Name)
		}
		p := newDH6Pool(c, duidLL(info.MAC))
		onLink := false
		for _, a := range info.Addr6 {
			p.local[a.Addr()] = true
			if a.Contains(p.start) && a.Contains(p.end) {
				onLink = true
			}
		}
		if !c.Delegated && !onLink {
			return nil, fmt.Errorf("%s: range is outside the interface's IPv6 networks", c.Name)
		}
		d.pools[c.Name] = p
		infos = append(infos, info)
	}
	for _, info := range infos {
		conn, err := listenDHCP6Server(info)
		if err != nil {
			d.close()
			return nil, fmt.Errorf("%s: %w", info.Name, err)
		}
		d.conns = append(d.conns, conn)
	}
	for _, info := range infos {
		if !d.pools[info.Name].cfg.Delegated {
			d.restore(info.Name, time.Now())
		}
	}
	for i, info := range infos {
		d.wg.Add(1)
		go func() { defer d.wg.Done(); d.serve(d.conns[i], info) }()
	}
	return d, nil
}

func (d *dh6Server) close() {
	for _, conn := range d.conns {
		conn.Close()
	}
	d.wg.Wait()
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
	sort.Slice(out, func(i, j int) bool {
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
		if src.Port != 546 || !src.IP.IsLinkLocalUnicast() {
			continue
		}
		m, err := parseDH6(buf[:n])
		if err != nil {
			continue
		}
		d.mu.Lock()
		r := d.pools[info.Name].handle(m, time.Now())
		if r != nil && r.Type == dh6Reply && m.Type != dh6InfoRequest && m.Type != dh6Confirm {
			d.save()
		}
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

func (c *cliCtx) showDHCP6() error {
	var rows []dh6Binding
	if err := c.get("/api/dhcp6/leases", &rows); err != nil {
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "IPv6 address\tDUID\tIAID\tState\tExpires\tInterface")
	for _, l := range rows {
		fmt.Fprintf(w, "%s\t%s\t%d\t%s\t%s\t%s\n", l.Address, l.DUID, l.IAID, l.State, l.Expires.Format(time.RFC3339), l.Interface)
	}
	return w.Flush()
}

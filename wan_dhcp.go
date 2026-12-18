package main

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"
)

// ============================================================================
// Options of the WAN's DHCPv4 client: client identifier, vendor class, the
// distance of the routes it installs, and classless static routes (option 121).
// ============================================================================

// DHCPClientID is the client identifier the WAN sends: exactly one of the fields.
type DHCPClientID struct {
	Hex       string `json:"hex,omitempty"`       // as given, type byte included
	ASCII     string `json:"ascii,omitempty"`     // sent as type 0 and the text
	Interface string `json:"interface,omitempty"` // type 1 and that interface's MAC
}

const distDHCPDefault = 254

func (w *WANConfig) validateDHCPClient() error {
	if w.Mode != "dhcp" && (w.ClientID != nil || w.VendorClass != "" || w.Distance != 0 || w.Classless) {
		return fmt.Errorf("DHCP client options need \"ip address dhcp\" on %s", w.Interface)
	}
	if id := w.ClientID; id != nil {
		n := 0
		for _, set := range []bool{id.Hex != "", id.ASCII != "", id.Interface != ""} {
			if set {
				n++
			}
		}
		if n != 1 {
			return fmt.Errorf("client-id: give one of hex, ascii or an interface")
		}
		if id.Hex != "" {
			if _, err := normClientID(id.Hex); err != nil {
				return err
			}
		}
		if id.ASCII != "" {
			if err := dhcpText("client-id", id.ASCII, 254); err != nil {
				return err
			}
		}
		if id.Interface != "" {
			if err := validIfname(id.Interface); err != nil {
				return err
			}
		}
	}
	if w.VendorClass != "" {
		if err := dhcpText("vendor class", w.VendorClass, 255); err != nil {
			return err
		}
	}
	if w.Distance < 0 || w.Distance > 255 {
		return fmt.Errorf("default-router distance must be 1-255")
	}
	return nil
}

// distance of the routes the DHCP client installs.
func (w *WANConfig) distance() uint8 {
	if w.Distance > 0 {
		return uint8(w.Distance)
	}
	return distDHCPDefault
}

// clientIDBytes is option 61 for the client with this MAC address.
func (w *WANConfig) clientIDBytes(mac net.HardwareAddr, macOf func(string) (net.HardwareAddr, error)) []byte {
	id := w.ClientID
	switch {
	case id == nil:
	case id.Hex != "":
		h, _ := normClientID(id.Hex)
		b, _ := hex.DecodeString(h)
		return b
	case id.ASCII != "":
		return append([]byte{0}, id.ASCII...)
	case id.Interface != "":
		if m, err := macOf(id.Interface); err == nil && len(m) > 0 {
			return append([]byte{1}, m...)
		}
	}
	return append([]byte{1}, mac...)
}

// wanDHCPClientLines renders the client options, under the WAN interface.
func wanDHCPClientLines(w *WANConfig) []string {
	var out []string
	if id := w.ClientID; id != nil {
		switch {
		case id.Hex != "":
			out = append(out, "ip dhcp client client-id hex "+id.Hex)
		case id.ASCII != "":
			out = append(out, "ip dhcp client client-id ascii "+id.ASCII)
		case id.Interface != "":
			out = append(out, "ip dhcp client client-id "+id.Interface)
		}
	}
	if w.VendorClass != "" {
		out = append(out, "ip dhcp client vendor-class ascii "+w.VendorClass)
	}
	if w.Distance != 0 {
		out = append(out, fmt.Sprintf("ip dhcp client default-router distance %d", w.Distance))
	}
	if w.Classless {
		out = append(out, "ip dhcp client classless-static-route")
	}
	return out
}

func wanDHCPClientGrammar() *cliNode {
	set := func(f func(w *WANConfig, t []string)) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error {
			w, err := b.wan(b.iface)
			if err != nil {
				return err
			}
			f(w, t)
			return nil
		}
	}
	return kw("client", "DHCP client (WAN uplink with \"ip address dhcp\")",
		kw("client-id", "Client identifier (option 61); default: 01 and this interface's MAC",
			kw("ascii", "Text, sent with type 0", param("WORD", "Identifier").set(set(func(w *WANConfig, t []string) { w.ClientID = &DHCPClientID{ASCII: t[5]} }))),
			kw("hex", "Bytes in hex, type byte first", param("WORD", "Identifier, e.g. 0102.0304.0506.07").set(set(func(w *WANConfig, t []string) {
				h, err := normClientID(t[5])
				if err != nil {
					h = t[5] // validation reports it
				}
				w.ClientID = &DHCPClientID{Hex: h}
			}))),
			interfaceNameParam("Use this interface's MAC address").set(set(func(w *WANConfig, t []string) { w.ClientID = &DHCPClientID{Interface: t[4]} }))),
		kw("vendor-class", "Vendor class identifier (option 60)",
			kw("ascii", "Text", param("WORD", "Vendor class").set(set(func(w *WANConfig, t []string) { w.VendorClass = t[5] })))),
		kw("default-router", "Default route learned from the server",
			kw("distance", "Administrative distance of the DHCP routes (default 254)",
				param("<1-255>", "Distance").set(set(func(w *WANConfig, t []string) { w.Distance = atoi(t[5]) })))),
		kw("classless-static-route", "Install the classless static routes (option 121) the server sends").
			set(set(func(w *WANConfig, _ []string) { w.Classless = true })),
	)
}

// dhcpRouteSet is what a lease installs: the classless static routes when the server
// sent them (RFC 3442: the router option is then ignored), else the default route.
func (w *WAN) dhcpRouteSet(l *dhcpcLease) []*Route {
	if w.noDefault.Load() {
		// a multi-WAN uplink installs the default route (mwan.go)
		return slices.DeleteFunc(w.dhcpRouteSet1(l), func(r *Route) bool { return r.Prefix.Bits() == 0 })
	}
	return w.dhcpRouteSet1(l)
}

func (w *WAN) dhcpRouteSet1(l *dhcpcLease) []*Route {
	d := w.cfg.distance()
	if len(l.Routes) == 0 {
		if !l.Router.IsValid() {
			return nil
		}
		return []*Route{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), NextHop: l.Router, Proto: "dhcp", Distance: d}}
	}
	idx := 0
	if w.ifindex != nil {
		idx = w.ifindex(w.cfg.Interface)
	} else if ifc, err := net.InterfaceByName(w.cfg.Interface); err == nil {
		idx = ifc.Index
	}
	var out []*Route
	for _, r := range l.Routes {
		rt := &Route{Prefix: r.Prefix, Proto: "dhcp", Distance: d, Ifindex: idx}
		if !r.Gateway.IsUnspecified() {
			rt.NextHop = r.Gateway
			rt.Onlink = idx != 0 && l.IP.Masked().Contains(r.Gateway)
		} else if idx == 0 {
			continue // on-link route, but the interface is gone
		}
		out = append(out, rt)
	}
	return out
}

// previousAddr is the address the WAN interface has from an earlier run, asked for again
// after a restart.
func (w *WAN) previousAddr() netip.Addr {
	info, err := resolveIface(w.cfg.Interface, "")
	if err != nil {
		return netip.Addr{}
	}
	return info.Addr
}

// releaseLease gives the lease back (DHCPRELEASE) and removes the address and routes:
// the client was removed or changed while the router keeps running.
func (w *WAN) releaseLease(c *dhcpClient, l *dhcpcLease) {
	if l.Server.IsValid() {
		rel := c.request(dhcpRelease, randXID())
		rel.Flags = 0
		rel.CIAddr = l.IP.Addr()
		s := l.Server.As4()
		rel.setOpt(optServerID, s[:])
		rel.delOpt(optParamList)
		// the client's socket closes with its context: send from a new one
		if conn, err := w.open4(w.cfg.Interface); err != nil {
			w.log.Warn("DHCP release", "err", err)
		} else {
			if _, err := conn.WriteTo(rel.encode(), &net.UDPAddr{IP: l.Server.AsSlice(), Port: 67}); err != nil {
				w.log.Warn("DHCP release", "err", err)
			}
			conn.Close()
		}
	}
	w.unbind(l)
	w.log.Info("lease released", "if", w.cfg.Interface, "ip", l.IP)
}

// sanitizeT1T2 keeps the renewal times a server sent within reason (RFC 2131 4.4.5):
// 0 < T1 < T2 < lease. Otherwise the defaults, half and seven eighths of the lease,
// apply; a T1 of 0 would make the client renew without pause.
func sanitizeT1T2(lease, t1, t2 time.Duration) (time.Duration, time.Duration) {
	if t1 <= 0 || t1 >= lease {
		t1 = lease / 2
	}
	if t2 <= t1 || t2 >= lease {
		t2 = lease * 7 / 8
	}
	if t2 <= t1 {
		t1 = lease / 2
	}
	return t1, t2
}

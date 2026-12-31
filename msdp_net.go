package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// tcpMSDP runs MSDP sessions over TCP, inside a VRF when vrf is set.
type tcpMSDP struct{ vrf string }

func (t tcpMSDP) Listen() (net.Listener, error) {
	return listenBGP(context.Background(), netip.AddrPortFrom(netip.IPv4Unspecified(), msdpPort).String(), t.vrf, false, false, nil)
}

func (tcpMSDP) SetKey(ln net.Listener, peer netip.Addr, password string) error {
	return listenerKeySetter(ln)(hostPrefix(peer), lnKey{Password: password}, password == "")
}

func (t tcpMSDP) Dial(ctx context.Context, local, remote netip.Addr, password string) (net.Conn, error) {
	d := net.Dialer{Timeout: 10 * time.Second, LocalAddr: net.TCPAddrFromAddrPort(netip.AddrPortFrom(local, 0)),
		Control: bgpDialControl(t.vrf, remote, password, 0, 0)}
	d.SetMultipathTCP(false)
	return d.DialContext(ctx, "tcp4", netip.AddrPortFrom(remote, msdpPort).String())
}

func (t tcpMSDP) Local(remote netip.Addr, source string) (netip.Addr, error) {
	if source != "" {
		return msdpAddr(source)
	}
	// the address the kernel would use; nothing is sent
	d := net.Dialer{Control: bgpDialControl(t.vrf, remote, "", 0, 0)}
	c, err := d.Dial("udp4", netip.AddrPortFrom(remote, msdpPort).String())
	if err != nil {
		return netip.Addr{}, err
	}
	defer c.Close()
	ap, err := netip.ParseAddrPort(c.LocalAddr().String())
	return ap.Addr(), err
}

func (t tcpMSDP) Accepts(c net.Conn, password string) bool {
	if connDevice(c) != t.vrf {
		return false
	}
	// the listener has the key, so the kernel lets no unsigned connection in; one that
	// came before the key was there is found here
	err := checkMD5Conn(c, password)
	return password == "" || err == nil || errors.Is(err, errKeyUnknown)
}

// registerMSDPAPI serves /api/msdp and its clear command.
func (r *Router) registerMSDPAPI(mux *apiMux) {
	get := func(w http.ResponseWriter, req *http.Request) *PIM {
		vrf := req.URL.Query().Get("vrf")
		p := r.pims[pimKey(false, vrf)]
		if p == nil {
			http.Error(w, igpNotConfigured("pim", vrf), 404)
		}
		return p
	}
	mux.HandleFunc("/api/msdp", func(w http.ResponseWriter, req *http.Request) {
		if p := get(w, req); p != nil {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(p.msdpStatus())
		}
	})
	mux.HandleFunc("POST /api/msdp/clear", func(w http.ResponseWriter, req *http.Request) {
		p := get(w, req)
		if p == nil {
			return
		}
		var peer netip.Addr
		if s := req.URL.Query().Get("peer"); s != "" {
			var err error
			if peer, err = netip.ParseAddr(s); err != nil {
				http.Error(w, "peer: an address is needed", 400)
				return
			}
		}
		n, err := p.msdpClear(peer, req.URL.Query().Get("what") == "sa-cache")
		if err != nil {
			http.Error(w, err.Error(), 404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]int{"cleared": n})
	})
}

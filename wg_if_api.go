package main

// HTTP API of the plain WireGuard interfaces: peer status and the key store entries.
// Private and preshared keys go in but never come out.

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"
)

type wgIfStatus struct {
	Interface  string           `json:"interface"`
	PublicKey  string           `json:"public_key,omitempty"`
	ListenPort int              `json:"listen_port,omitempty"`
	Problem    string           `json:"problem,omitempty"`
	Peers      []wgIfPeerStatus `json:"peers,omitempty"`
	Dataplane  string           `json:"dataplane,omitempty"` // "vpp": VPP carries it
	// UnderlayVRF is "wireguard vrf"; FwMark the device's mark, which sends its packets
	// to that VRF's table (wg_underlay.go)
	UnderlayVRF string `json:"underlay_vrf,omitempty"`
	FwMark      uint32 `json:"fwmark,omitempty"`
}

type wgIfPeerStatus struct {
	Name          string    `json:"name"`
	PublicKey     string    `json:"public_key"`
	Endpoint      string    `json:"endpoint,omitempty"`
	AllowedIPs    []string  `json:"allowed_ips,omitempty"`
	Keepalive     int       `json:"keepalive,omitempty"`
	LastHandshake time.Time `json:"last_handshake"`
	RxBytes       uint64    `json:"rx_bytes"`
	TxBytes       uint64    `json:"tx_bytes"`
	// Established: VPP's view of the session, which has no handshake times
	Established *bool `json:"established,omitempty"`
}

// wireGuardStatus joins the configured interfaces with what the kernel reports.
func wireGuardStatus(c *Config, open func() (wgDataplane, error)) []wgIfStatus {
	out := []wgIfStatus{}
	var dp wgDataplane
	var openErr error
	for _, ic := range c.Interfaces {
		if ic.WireGuard == nil {
			continue
		}
		if dp == nil && openErr == nil {
			if dp, openErr = open(); openErr == nil {
				defer dp.Close()
			}
		}
		st := wgIfStatus{Interface: ic.Name, UnderlayVRF: ic.WireGuard.VRF}
		var dev *wgDeviceState
		err := openErr
		if err == nil {
			dev, err = dp.Device(ic.Name)
		}
		if err != nil {
			st.Problem = err.Error()
			out = append(out, st)
			continue
		}
		st.PublicKey, st.ListenPort, st.FwMark = base64.StdEncoding.EncodeToString(dev.PublicKey[:]), dev.ListenPort, dev.FwMark
		names := map[string]string{}
		for _, p := range ic.WireGuard.Peers {
			names[p.PublicKey] = p.Name
		}
		for _, p := range dev.Peers {
			key := base64.StdEncoding.EncodeToString(p.PublicKey[:])
			ps := wgIfPeerStatus{Name: names[key], PublicKey: key, Keepalive: p.Keepalive,
				LastHandshake: p.LastHandshake, RxBytes: p.RxBytes, TxBytes: p.TxBytes}
			if p.Endpoint.IsValid() {
				ps.Endpoint = p.Endpoint.String()
			}
			for _, a := range p.AllowedIPs {
				ps.AllowedIPs = append(ps.AllowedIPs, a.String())
			}
			st.Peers = append(st.Peers, ps)
		}
		out = append(out, st)
	}
	return out
}

// wireGuardKeys lists the stored keys that interfaces use (not the mesh's signing
// keys and certificates).
func wireGuardKeys(keys *keyStore) []storedKey {
	out := []storedKey{}
	for _, k := range keys.list() {
		if k.Kind == keyKindWireGuard || k.Kind == keyKindPreshared {
			out = append(out, k)
		}
	}
	return out
}

func (r *Router) registerWireGuard(mux *http.ServeMux) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("/api/wireguard", func(w http.ResponseWriter, _ *http.Request) {
		c := r.config()
		st := wireGuardStatus(c, func() (wgDataplane, error) { return newWGKernelAs(wgIfAlias) })
		if c.VPP != nil {
			modes := vppTunnelModes(c)
			for i, s := range st {
				ic := c.Interfaces[slices.IndexFunc(c.Interfaces, func(ic InterfaceConf) bool { return ic.Name == s.Interface })]
				if m, ok := modes[ic.Name]; ok && m == "" {
					st[i] = r.vppdp.wgStatus(ic)
				}
			}
		}
		js(w, st)
	})
	mux.HandleFunc("GET /api/wireguard/keys", func(w http.ResponseWriter, _ *http.Request) {
		js(w, wireGuardKeys(keyStoreFor(r.cfgPath)))
	})
	// Creating and removing keys is for the router itself only.
	mux.Handle("POST /api/wireguard/keys", localOnly(func(w http.ResponseWriter, req *http.Request) {
		name, kind := req.URL.Query().Get("name"), req.URL.Query().Get("kind")
		body, err := io.ReadAll(io.LimitReader(req.Body, 256))
		var k storedKey
		if err == nil {
			k, err = addWireGuardKey(keyStoreFor(r.cfgPath), name, kind, strings.TrimSpace(string(body)))
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		slog.Info("WireGuard key stored", "name", name, "kind", kind, "remote", req.RemoteAddr)
		js(w, k)
	}))
	mux.Handle("DELETE /api/wireguard/keys", localOnly(func(w http.ResponseWriter, req *http.Request) {
		name := req.URL.Query().Get("name")
		saved, err := loadConfig(r.cfgPath)
		if err == nil {
			err = removeWireGuardKey(keyStoreFor(r.cfgPath), name, r.config(), saved)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		slog.Info("WireGuard key removed", "name", name, "remote", req.RemoteAddr)
		js(w, map[string]any{"ok": true})
	}))
}

// addWireGuardKey generates a private key, or imports the base64 key given.
func addWireGuardKey(keys *keyStore, name, kind, data string) (storedKey, error) {
	switch {
	case kind != keyKindWireGuard && kind != keyKindPreshared:
		return storedKey{}, fmt.Errorf("unknown key kind %q", kind)
	case data != "":
		return keys.importKey(name, kind, data)
	case kind == keyKindPreshared:
		return storedKey{}, fmt.Errorf("a preshared key is shared with the peer: import it")
	}
	return keys.generate(name, kind)
}

// removeWireGuardKey refuses to remove a key that a configuration still names, or one
// that belongs to the mesh.
func removeWireGuardKey(keys *keyStore, name string, configs ...*Config) error {
	kind, _, err := keys.read(name)
	if err != nil {
		return err
	}
	if kind != keyKindWireGuard && kind != keyKindPreshared {
		return fmt.Errorf("key %s is a %s key", name, kind)
	}
	for _, c := range configs {
		if ifn := wireGuardKeyUser(c, name); ifn != "" {
			return fmt.Errorf("key %s is used by interface %s", name, ifn)
		}
		if m := c.WGMesh; m != nil && (m.IdentityKey == name || m.NextIdentityKey == name) {
			return fmt.Errorf("key %s is used by wireguard mesh", name)
		}
	}
	return keys.remove(name)
}

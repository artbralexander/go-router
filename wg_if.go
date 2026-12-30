package main

// Plain WireGuard interfaces ("interface wg0"): point-to-point or hub-and-spoke
// tunnels with statically configured peers. Unrelated to the WireGuard mesh, which
// makes its own devices (wg-ctl, wg-VRF) under a different owner mark. See
// docs/wireguard.md.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

const (
	modeWGPeer = "config-wg-peer"

	// wgIfAlias marks the devices made here: only those are ever removed.
	wgIfAlias = "bgprouter:wireguard"

	wgDefaultMTU = 1420 // what the kernel gives a new device
)

var wgIfNameRE = regexp.MustCompile(`^wg(0|[1-9][0-9]{0,3})$`)

// WireGuardConfig is the "wireguard ..." lines of an interface. Private and preshared
// keys are named entries of the key store, never part of the configuration.
type WireGuardConfig struct {
	PrivateKey string       `json:"private_key"`
	ListenPort int          `json:"listen_port,omitempty"` // 0: the kernel picks one
	MTU        int          `json:"mtu,omitempty"`         // 0: the kernel default (1420)
	VRF        string       `json:"vrf,omitempty"`         // underlay: where the encrypted packets go; "" is the global table (wg_underlay.go)
	Peers      []WGPeerConf `json:"peers,omitempty"`
}

// WGPeerConf is one "wireguard peer NAME" block.
type WGPeerConf struct {
	Name         string   `json:"name"`
	PublicKey    string   `json:"public_key"`
	PresharedKey string   `json:"preshared_key,omitempty"` // key store name
	AllowedIPs   []string `json:"allowed_ips,omitempty"`
	Endpoint     string   `json:"endpoint,omitempty"`  // ADDRESS:PORT
	Keepalive    int      `json:"keepalive,omitempty"` // seconds, 0: off
}

func parseWGPublicKey(s string) ([32]byte, error) {
	// Strict: the key is compared as text with what the kernel reports.
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != 32 || [32]byte(b) == [32]byte{} {
		return [32]byte{}, fmt.Errorf("expected a base64 WireGuard public key, got %q", s)
	}
	return [32]byte(b), nil
}

// looksLikeWGKey reports whether a word is a base64 key, which the interface name
// mapping must leave alone: "Po3+..." is not a port-channel.
func looksLikeWGKey(w string) bool {
	if len(w) != 44 || w[43] != '=' {
		return false
	}
	_, err := base64.StdEncoding.DecodeString(w)
	return err == nil
}

func validateWireGuard(c *Config) error {
	ports := map[int]string{} // UDP ports in use
	if m := c.WGMesh; m != nil {
		ports[m.listenPort()] = "wireguard mesh"
		if m.EnrollPort != 0 && m.role() == wgRoleAnchor {
			ports[m.EnrollPort] = "wireguard mesh enrollment"
		}
	}
	for _, v := range c.VRFs {
		if v.WG != nil && v.WG.ListenPort != 0 {
			ports[v.WG.ListenPort] = "vrf " + v.Name + " wireguard-overlay"
		}
	}
	names := map[string]bool{}
	for _, ic := range c.Interfaces {
		w := ic.WireGuard
		if old, ok := names[ic.Name]; ok && (old || w != nil) {
			return fmt.Errorf("duplicate WireGuard interface %s", ic.Name)
		}
		names[ic.Name] = w != nil
		if w == nil {
			continue
		}
		fail := func(format string, a ...any) error {
			return fmt.Errorf("interface %s: "+format, append([]any{ic.Name}, a...)...)
		}
		if !wgIfNameRE.MatchString(ic.Name) || c.L2.port(ic.Name) != nil || ic.GRE != nil {
			return fail("WireGuard needs a routed interface named wgN")
		}
		if !keyNameRE.MatchString(w.PrivateKey) {
			return fail("WireGuard needs \"wireguard private-key NAME\"")
		}
		if w.ListenPort < 0 || w.ListenPort > 65535 {
			return fail("invalid listen-port %d", w.ListenPort)
		}
		if w.ListenPort != 0 {
			if other := ports[w.ListenPort]; other != "" {
				return fail("listen-port %d is already used by %s", w.ListenPort, other)
			}
			ports[w.ListenPort] = ic.Name
		}
		minMTU := 68
		for _, s := range ic.Addresses {
			if strings.Contains(s, ":") {
				minMTU = 1280
			}
		}
		if w.MTU != 0 && (w.MTU < minMTU || w.MTU > 65455) {
			return fail("WireGuard MTU must be %d-65455", minMTU)
		}
		peers, keys, prefixes := map[string]bool{}, map[[32]byte]string{}, map[netip.Prefix]string{}
		for _, p := range w.Peers {
			if !keyNameRE.MatchString(p.Name) || peers[p.Name] {
				return fail("invalid or repeated peer name %q", p.Name)
			}
			peers[p.Name] = true
			if p.PublicKey == "" {
				return fail("peer %s needs a public-key", p.Name)
			}
			k, err := parseWGPublicKey(p.PublicKey)
			if err != nil {
				return fail("peer %s: %v", p.Name, err)
			}
			if other := keys[k]; other != "" {
				return fail("peers %s and %s have the same public key", other, p.Name)
			}
			keys[k] = p.Name
			if p.PresharedKey != "" && !keyNameRE.MatchString(p.PresharedKey) {
				return fail("peer %s: invalid preshared-key name %q", p.Name, p.PresharedKey)
			}
			// The kernel would silently move a repeated prefix to the last peer.
			for _, s := range p.AllowedIPs {
				pfx, err := netip.ParsePrefix(s)
				if err != nil {
					return fail("peer %s: bad allowed-ips %q", p.Name, s)
				}
				if other := prefixes[pfx.Masked()]; other != "" {
					return fail("allowed-ips %s is on peer %s and peer %s", pfx.Masked(), other, p.Name)
				}
				prefixes[pfx.Masked()] = p.Name
			}
			if p.Endpoint != "" {
				ap, err := netip.ParseAddrPort(p.Endpoint)
				if err != nil || ap.Port() == 0 || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() || ap.Addr().Zone() != "" {
					return fail("peer %s: bad endpoint %q", p.Name, p.Endpoint)
				}
			}
			if p.Keepalive < 0 || p.Keepalive > 65535 {
				return fail("peer %s: invalid persistent-keepalive", p.Name)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- IOS grammar

func (b *iosB) wgIf() *WireGuardConfig {
	ic := b.ifConf(b.iface)
	if ic.WireGuard == nil {
		ic.WireGuard = &WireGuardConfig{}
	}
	return ic.WireGuard
}

func wireGuardGrammar() *cliNode {
	return kw("wireguard", "WireGuard interface",
		kw("private-key", "Private key from the key store", param("WORD", "Key name").set(func(b *iosB, t []string) error {
			b.wgIf().PrivateKey = t[2]
			return nil
		})),
		kw("listen-port", "UDP port to receive on", param("<1-65535>", "Port").set(func(b *iosB, t []string) error {
			b.wgIf().ListenPort = atoi(t[2])
			return nil
		})),
		kw("mtu", "Tunnel MTU", param("<68-65455>", "Inner packet bytes").set(func(b *iosB, t []string) error {
			b.wgIf().MTU = atoi(t[2])
			return nil
		})),
		kw("vrf", "Underlay: the VRF the encrypted packets are sent and received in", param("WORD", "VRF name").set(func(b *iosB, t []string) error {
			b.wgIf().VRF = t[2]
			return nil
		})),
		kw("peer", "A remote end of the tunnel", param("WORD", "Peer name").enter(modeWGPeer).set(func(b *iosB, t []string) error {
			w := b.wgIf()
			b.wgPeer = slices.IndexFunc(w.Peers, func(p WGPeerConf) bool { return p.Name == t[2] })
			if b.wgPeer < 0 {
				w.Peers = append(w.Peers, WGPeerConf{Name: t[2]})
				b.wgPeer = len(w.Peers) - 1
			}
			return nil
		})))
}

func wireGuardPeerGrammar() *cliNode {
	set := func(f func(p *WGPeerConf, t []string) error) func(b *iosB, t []string) error {
		return func(b *iosB, t []string) error { return f(&b.wgIf().Peers[b.wgPeer], t) }
	}
	endpoint := func(word string) *cliNode {
		return param(word, "Peer address", kw("port", "UDP port", param("<1-65535>", "Port").key(1).set(set(func(p *WGPeerConf, t []string) error {
			a, err := netip.ParseAddr(t[1])
			if err != nil {
				return err
			}
			p.Endpoint = netip.AddrPortFrom(a, uint16(atoi(t[3]))).String()
			return nil
		}))))
	}
	allowed := func(word string) *cliNode {
		return param(word, "Prefix").many().set(set(func(p *WGPeerConf, t []string) error {
			pfx, err := netip.ParsePrefix(t[1])
			if err != nil {
				return err
			}
			p.AllowedIPs = appendUnique(p.AllowedIPs, pfx.Masked().String())
			return nil
		}))
	}
	return kw("", "",
		kw("public-key", "The peer's public key", param("WORD", "Base64 key").set(set(func(p *WGPeerConf, t []string) error {
			if _, err := parseWGPublicKey(t[1]); err != nil {
				return err
			}
			p.PublicKey = t[1]
			return nil
		}))),
		kw("preshared-key", "Extra symmetric key from the key store", param("WORD", "Key name").set(set(func(p *WGPeerConf, t []string) error {
			p.PresharedKey = t[1]
			return nil
		}))),
		kw("allowed-ips", "Addresses reached through, and accepted from, this peer", allowed("A.B.C.D/M"), allowed("X:X::X/M")),
		kw("endpoint", "Where to send to (learned from the peer when not set)", endpoint("A.B.C.D"), endpoint("X:X::X")),
		kw("persistent-keepalive", "Send keepalives, to stay reachable behind NAT", param("<1-65535>", "Seconds").set(set(func(p *WGPeerConf, t []string) error {
			p.Keepalive = atoi(t[1])
			return nil
		}))))
}

// lines are the configuration lines inside "interface wgN"; peer settings carry one
// more level of indentation.
func (w *WireGuardConfig) lines() []string {
	lines := []string{"wireguard private-key " + w.PrivateKey}
	if w.ListenPort != 0 {
		lines = append(lines, "wireguard listen-port "+strconv.Itoa(w.ListenPort))
	}
	if w.MTU != 0 {
		lines = append(lines, "wireguard mtu "+strconv.Itoa(w.MTU))
	}
	if w.VRF != "" {
		lines = append(lines, "wireguard vrf "+w.VRF)
	}
	for _, p := range w.Peers {
		lines = append(lines, "wireguard peer "+p.Name, " public-key "+p.PublicKey)
		if p.PresharedKey != "" {
			lines = append(lines, " preshared-key "+p.PresharedKey)
		}
		for _, a := range p.AllowedIPs {
			lines = append(lines, " allowed-ips "+a)
		}
		if p.Endpoint != "" {
			ap := netip.MustParseAddrPort(p.Endpoint)
			lines = append(lines, fmt.Sprintf(" endpoint %s port %d", ap.Addr(), ap.Port()))
		}
		if p.Keepalive != 0 {
			lines = append(lines, " persistent-keepalive "+strconv.Itoa(p.Keepalive))
		}
	}
	return lines
}

// ---------------------------------------------------------------- devices

// deviceChange loads the named keys and builds the device configuration.
func (w *WireGuardConfig) deviceChange(name string, keys *keyStore) (*wgDeviceChange, error) {
	priv, err := keys.wireguardKey(w.PrivateKey)
	if err != nil {
		return nil, err
	}
	d := &wgDeviceChange{Name: name, PrivateKey: &priv}
	if w.ListenPort != 0 {
		port := w.ListenPort
		d.ListenPort = &port
	}
	for _, p := range w.Peers {
		pub, err := parseWGPublicKey(p.PublicKey)
		if err != nil {
			return nil, err
		}
		keepalive := p.Keepalive
		// an all-zero preshared key clears one that was configured before
		pc := wgPeerChange{PublicKey: pub, Keepalive: &keepalive, ReplaceIPs: true, PresharedKey: &secretKey{}}
		if p.PresharedKey != "" {
			psk, err := keys.presharedKey(p.PresharedKey)
			if err != nil {
				return nil, err
			}
			pc.PresharedKey = &psk
		}
		for _, s := range p.AllowedIPs {
			pc.AllowedIPs = append(pc.AllowedIPs, netip.MustParsePrefix(s))
		}
		if p.Endpoint != "" {
			pc.Endpoint = netip.MustParseAddrPort(p.Endpoint)
		}
		d.Peers = append(d.Peers, pc)
	}
	return d, nil
}

// checkWireGuardKeys refuses a configuration that names a key the store lacks, so a
// typo is reported when it is typed rather than leaving an interface missing.
func checkWireGuardKeys(c *Config, keys *keyStore) error {
	for _, ic := range c.Interfaces {
		if ic.WireGuard == nil {
			continue
		}
		if _, err := ic.WireGuard.deviceChange(ic.Name, keys); err != nil {
			return fmt.Errorf("interface %s: %w", ic.Name, err)
		}
	}
	return nil
}

// wireGuardKeyUser names the interface that refers to a stored key, or "".
func wireGuardKeyUser(c *Config, key string) string {
	for _, ic := range c.Interfaces {
		if w := ic.WireGuard; w != nil && (w.PrivateKey == key ||
			slices.ContainsFunc(w.Peers, func(p WGPeerConf) bool { return p.PresharedKey == key })) {
			return ic.Name
		}
	}
	return ""
}

// cleanWireGuard removes the devices made here, other than those named in keep,
// including leftovers after a crash.
func cleanWireGuard(run l2Runner, keep map[string]bool) error {
	out, err := run("ip", "-j", "-d", "link", "show", "type", "wireguard")
	if err != nil {
		return fmt.Errorf("list WireGuard links: %w: %s", err, out)
	}
	links, err := parseIPLinks(out)
	if err != nil {
		return err
	}
	for name, link := range links {
		if link.Kind == "wireguard" && link.Alias == wgIfAlias && !keep[name] {
			if err := greLink(run, "delete", "dev", name); err != nil {
				return err
			}
		}
	}
	return nil
}

// startWireGuard creates the configured interfaces, or updates in place those that a
// reload left up, so that peers keep their sessions and learned addresses. A key that
// cannot be loaded leaves that one interface out, so the router still starts; a kernel
// refusal is an error, which rolls a configuration change back. reloading tells the
// returned stop function to leave the devices for the next start.
func startWireGuard(interfaces []InterfaceConf, keys *keyStore, run l2Runner, open func() (wgDataplane, error), reloading func() bool, table func(vrf string) uint32) (func(), error) {
	var tunnels []InterfaceConf
	changes := map[string]*wgDeviceChange{}
	keep := map[string]bool{}
	for _, ic := range interfaces {
		if ic.WireGuard == nil {
			continue
		}
		change, err := ic.WireGuard.deviceChange(ic.Name, keys)
		if err != nil {
			slog.Warn("WireGuard interface left out", "if", ic.Name, "err", err)
			continue
		}
		// always set, so that removing "wireguard vrf" clears the mark
		mark := uint32(0)
		if ic.WireGuard.VRF != "" {
			mark = wgUnderlayMark(table(ic.WireGuard.VRF))
		}
		change.FwMark = &mark
		tunnels = append(tunnels, ic)
		changes[ic.Name], keep[ic.Name] = change, true
	}
	if runtime.GOOS != "linux" && len(tunnels) == 0 {
		return func() {}, nil
	}
	err := cleanWireGuard(run, keep)
	if len(tunnels) == 0 {
		return func() {}, nil
	}
	if err != nil {
		return nil, err
	}
	dp, err := open()
	if err != nil {
		return nil, err
	}
	defer dp.Close()
	stop := func() {
		if reloading() {
			return
		}
		if err := cleanWireGuard(run, nil); err != nil {
			slog.Warn("WireGuard cleanup", "err", err)
		}
	}
	freeWireGuardPorts(tunnels, dp)
	for _, ic := range tunnels {
		w := *ic.WireGuard
		if w.MTU == 0 {
			w.MTU = ic.MTU // the interface's "mtu" command
		}
		if err := w.apply(ic.Name, ic.Addresses, changes[ic.Name], dp, run); err != nil {
			stop()
			return nil, fmt.Errorf("interface %s: %w", ic.Name, err)
		}
	}
	return stop, nil
}

// freeWireGuardPorts lets go of listen ports that move from one kept device to another,
// or that a device without a listen-port line still has from before: the kernel refuses
// a port that another device listens on, whichever of the two is changed first.
func freeWireGuardPorts(tunnels []InterfaceConf, dp wgDataplane) {
	owner := map[int]string{}
	for _, ic := range tunnels {
		if p := ic.WireGuard.ListenPort; p != 0 {
			owner[p] = ic.Name
		}
	}
	if len(tunnels) < 2 {
		return
	}
	for _, ic := range tunnels {
		dev, err := dp.Device(ic.Name)
		if err != nil || dev == nil { // not made yet
			continue
		}
		if o := owner[dev.ListenPort]; o == "" || o == ic.Name {
			continue
		}
		anyPort := 0
		if err := dp.Configure(&wgDeviceChange{Name: ic.Name, ListenPort: &anyPort}); err != nil {
			slog.Warn("WireGuard: listen port not released", "if", ic.Name, "port", dev.ListenPort, "err", err)
		}
	}
}

// apply brings one device to the configured state, whether it is new or kept.
func (w *WireGuardConfig) apply(name string, addresses []string, change *wgDeviceChange, dp wgDataplane, run l2Runner) error {
	if err := dp.CreateDevice(name); err != nil {
		return err
	}
	dev, err := dp.Device(name)
	if err != nil {
		return err
	}
	// Peers are not replaced wholesale, which would end their sessions: the ones no
	// longer configured are removed one by one, first, to free their allowed IPs.
	configured := map[[32]byte]bool{}
	fixed := map[[32]byte]bool{} // with an endpoint of their own
	for _, p := range change.Peers {
		configured[p.PublicKey] = true
		fixed[p.PublicKey] = p.Endpoint.IsValid()
	}
	var removed []wgPeerChange
	for _, p := range dev.Peers {
		// The kernel cannot forget an endpoint. A peer that has one, never answered, and has
		// none in the configuration, has the one that was configured before: it is made anew,
		// and has no session to lose. After a handshake the address is the peer's own word.
		stale := p.Endpoint.IsValid() && !fixed[p.PublicKey] && p.LastHandshake.IsZero()
		if !configured[p.PublicKey] || stale {
			removed = append(removed, wgPeerChange{PublicKey: p.PublicKey, Remove: true})
		}
	}
	change.Peers = append(removed, change.Peers...)
	if err := dp.Configure(change); err != nil {
		return err
	}
	if err := dropWireGuardAddresses(name, addresses, run); err != nil {
		return err
	}
	mtu := w.MTU
	if mtu == 0 {
		mtu = wgDefaultMTU
	}
	return dp.SetLink(name, -1, mtu)
}

// dropWireGuardAddresses removes the addresses of a kept device that are no longer
// configured. The others stay: the kernel drops the routes through an address when it
// goes, so flushing them all would take routes the router believes are installed.
func dropWireGuardAddresses(name string, keep []string, run l2Runner) error {
	out, err := run("ip", "-j", "addr", "show", "dev", name)
	if err != nil {
		return fmt.Errorf("list addresses: %w: %s", err, strings.TrimSpace(string(out)))
	}
	var links []struct {
		Addrs []struct {
			Local string `json:"local"`
			Len   int    `json:"prefixlen"`
		} `json:"addr_info"`
	}
	if len(bytes.TrimSpace(out)) > 0 {
		if err := json.Unmarshal(out, &links); err != nil {
			return fmt.Errorf("list addresses: %w", err)
		}
	}
	want := map[netip.Prefix]bool{}
	for _, a := range keep {
		if p, err := netip.ParsePrefix(a); err == nil {
			want[p] = true
		}
	}
	for _, l := range links {
		for _, a := range l.Addrs {
			ip, err := netip.ParseAddr(a.Local)
			if err != nil || want[netip.PrefixFrom(ip, a.Len)] {
				continue
			}
			p := netip.PrefixFrom(ip, a.Len).String()
			if out, err := run("ip", "addr", "del", p, "dev", name); err != nil {
				return fmt.Errorf("remove address %s: %w: %s", p, err, strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}

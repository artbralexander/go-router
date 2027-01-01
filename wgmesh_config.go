package main

// Configuration of the WireGuard mesh (docs/wg-mesh-design.md, sections 17-21):
// the global "wireguard mesh" block and the per-VRF "wireguard-overlay" block. Model,
// validation, IOS grammar and rendering.
//
// Defaults are not written into the model, so parseIOS(renderIOS(c)) reproduces c
// exactly; the accessors below supply them.

import (
	"encoding/base64"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	modeWGMesh = "config-wg-mesh"
	modeVRFWG  = "config-vrf-wg"

	defaultWGListenPort   = 51820
	defaultWGEnrollPort   = 51819
	defaultWGKeepalive    = 25
	defaultProbeInterval  = 60
	defaultProbeMax       = 3600
	wgRoleSpoke           = "spoke"
	wgRoleAnchor          = "anchor"
	wgPathIPv6Direct      = "ipv6-direct"
	wgPathIPv4Direct      = "ipv4-direct"
	wgEndpointModeStatic  = "static"
	wgEndpointModeDynamic = "dynamic"
	wgEndpointModeNAT     = "nat"
)

// WGMeshConfig is "wireguard mesh".
type WGMeshConfig struct {
	IdentityKey     string           `json:"identity_key,omitempty"`      // key store: wireguard key
	SigningKey      string           `json:"signing_key,omitempty"`       // key store: ed25519 key
	SharedSecretKey string           `json:"shared_secret_key,omitempty"` // key store: ed25519 key whose seed is the shared secret; see wgmesh_shared.go
	Certificate     string           `json:"certificate,omitempty"`       // key store: root-signed certificate
	SiteID          string           `json:"site_id,omitempty"`
	Role            string           `json:"role,omitempty"`        // spoke (default) or anchor
	TunnelType      int              `json:"tunnel_type,omitempty"` // default 0xFF57
	ContainerCode   int              `json:"container_subtlv,omitempty"`
	ListenPort      int              `json:"listen_port,omitempty"`              // wg-ctl, default 51820
	EnrollPort      int              `json:"enrollment_port,omitempty"`          // UDP, where an anchor takes enrollments (wgmesh_enroll.go), default 51819
	DiscoveryOnly   bool             `json:"discovery_only,omitempty"`           // the anchor sessions carry sites, no VPN routes
	MaxSites        int              `json:"enrollment_maximum_sites,omitempty"` // enrolled at an anchor, default 1000
	MaxPrefix       int              `json:"automatic_maximum_prefix,omitempty"` // of a session the mesh makes itself, default 20000
	SourceInterface string           `json:"source_interface,omitempty"`
	VRF             string           `json:"vrf,omitempty"` // underlay VRF, "" the global table (wg_underlay.go)
	Endpoints       []WGEndpointConf `json:"endpoints,omitempty"`
	PathPreference  []string         `json:"path_preference,omitempty"`
	ProbeInterval   int              `json:"probe_interval,omitempty"` // seconds, default 60
	ProbeMax        int              `json:"probe_max,omitempty"`      // default 3600
	ProbeFixed      bool             `json:"probe_fixed,omitempty"`
	Keepalive       int              `json:"keepalive,omitempty"` // default 25
	Anchors         []WGAnchorConf   `json:"anchors,omitempty"`
	TrustRoots      []string         `json:"trust_roots,omitempty"` // base64 Ed25519 public keys
	Revoked         []uint64         `json:"revoked_serials,omitempty"`
	SiteCacheHold   int              `json:"site_cache_hold,omitempty"` // hours a site outlives its last anchor, default 24
	SiteCacheOff    bool             `json:"site_cache_off,omitempty"`
	DirectPeering   *WGDirectConf    `json:"direct_peering,omitempty"` // nil: off
	Relay           *WGRelayConf     `json:"relay,omitempty"`          // of an anchor (wgmesh_relay_conf.go); nil: off
	Issuer          *WGIssuerConf    `json:"issuer,omitempty"`         // of an anchor (wgmesh_issuer.go); nil: off
	NATRelayOnly    bool             `json:"nat_relay_only,omitempty"` // behind NAT: never punch
	NATOff          bool             `json:"nat_off,omitempty"`        // behind NAT: neither relay nor punch
	// Key rotation: the next WireGuard key and its certificate are announced, and after
	// RotationDelay seconds (default 300) the site switches to them.
	MetricsListen   string `json:"metrics_listen,omitempty"` // host:port of the Prometheus endpoint; empty: off
	NextIdentityKey string `json:"next_identity_key,omitempty"`
	NextCertificate string `json:"next_certificate,omitempty"`
	RotationDelay   int    `json:"rotation_delay,omitempty"`
	QoSPreClassify  bool   `json:"qos_pre_classify,omitempty"` // qos_preclass.go
}

// WGIssuerConf is "issuer key NAME certificate NAME": this anchor prolongs the certificates of
// sites and takes join tokens, as far as the root allows it.
type WGIssuerConf struct {
	Key         string `json:"key"`         // key store: ed25519 key
	Certificate string `json:"certificate"` // key store: certificate of the issuer
}

// issuerProblem says why an issuer line means nothing. It never stops the mesh.
func (m *WGMeshConfig) issuerProblem() string {
	switch {
	case m.Issuer == nil:
		return ""
	case m.SharedSecretKey != "":
		return "\"issuer\" means nothing with \"shared-secret\": every site makes its own certificate"
	case m.role() != wgRoleAnchor:
		return "\"issuer\" means nothing here: only an anchor is asked for certificates (\"role anchor\")"
	}
	return ""
}

// WGDirectConf is "direct-peering": automatic eBGP sessions between sites that offer them.
type WGDirectConf struct {
	MaxSessions    int      `json:"max_sessions,omitempty"`    // default 8
	Families       []string `json:"families,omitempty"`        // default ipv4-vpn ipv6-vpn
	CapabilityCode int      `json:"capability_code,omitempty"` // BGP OPEN capability, default 249
	StaleGrace     int      `json:"stale_grace,omitempty"`     // seconds a session outlives its site's last vouching anchor, default 900
	KeepStale      bool     `json:"keep_stale,omitempty"`      // never end a session because the site is only known from the cache
}

const (
	defaultDirectMax     = 8
	defaultStaleGrace    = 60 // seconds
	defaultDirectCapCode = 249
)

func (d *WGDirectConf) maxSessions() int {
	if d == nil || d.MaxSessions == 0 {
		return defaultDirectMax
	}
	return d.MaxSessions
}

// staleGrace is how long a session to a site that only the cache vouches for may last
// once the last anchor is gone; zero means the session never ends for that reason.
func (d *WGDirectConf) staleGrace() time.Duration {
	switch {
	case d == nil || d.KeepStale:
		return 0
	case d.StaleGrace == 0:
		return defaultStaleGrace * time.Second
	}
	return time.Duration(d.StaleGrace) * time.Second
}

func (d *WGDirectConf) families() []string {
	if d == nil || len(d.Families) == 0 {
		return []string{"ipv4-vpn", "ipv6-vpn"}
	}
	return d.Families
}

func (d *WGDirectConf) capCode() uint8 {
	if d == nil || d.CapabilityCode == 0 {
		return defaultDirectCapCode
	}
	return uint8(d.CapabilityCode)
}

// offer is the advertisement's direct-peering TLV, nil when the feature is off.
func (d *WGDirectConf) offer() *wgDirect {
	if d == nil {
		return nil
	}
	o := &wgDirect{MaxSessions: uint8(min(d.maxSessions(), 255))}
	for _, f := range d.families() {
		if f == "ipv4-vpn" {
			o.Families |= wgDirectIPv4VPN
		} else {
			o.Families |= wgDirectIPv6VPN
		}
	}
	return o
}

// WGEndpointConf is "endpoint advertise ipv4|ipv6 static|dynamic|nat [ADDRESS]".
type WGEndpointConf struct {
	Family  string `json:"family"` // ipv4 | ipv6
	Mode    string `json:"mode"`   // static | dynamic | nat
	Address string `json:"address,omitempty"`
}

// WGAnchorConf is "anchor ADDRESS port PORT key KEY [enrollment-port PORT]".
type WGAnchorConf struct {
	Address    string `json:"address"`
	Port       int    `json:"port,omitempty"`
	Key        string `json:"key"`                       // base64 WireGuard public key
	EnrollPort int    `json:"enrollment_port,omitempty"` // UDP, default 51819
}

func (a WGAnchorConf) enrollPort() int {
	if a.EnrollPort == 0 {
		return defaultWGEnrollPort
	}
	return a.EnrollPort
}

// VRFWGConf is "wireguard-overlay" under "vrf definition".
type VRFWGConf struct {
	ListenPort    int    `json:"listen_port"`
	TunnelAddress string `json:"tunnel_address,omitempty"` // prefix
	Unnumbered    string `json:"unnumbered,omitempty"`     // interface lending its addresses
	MTU           int    `json:"mtu,omitempty"`            // 0 = auto
	MSS           int    `json:"mss,omitempty"`            // 0 = auto
	NoMSSClamp    bool   `json:"no_mss_clamp,omitempty"`
	Keepalive     int    `json:"keepalive,omitempty"` // 0 = the mesh default
	NoBFD         bool   `json:"no_bfd,omitempty"`    // BFD over the tunnel is on by default
}

func (m *WGMeshConfig) tunnelType() uint16 {
	if m.TunnelType == 0 {
		return defaultWGTunnelType
	}
	return uint16(m.TunnelType)
}

func (m *WGMeshConfig) containerCode() uint8 {
	if m.ContainerCode == 0 {
		return defaultWGContainerTLV
	}
	return uint8(m.ContainerCode)
}

func (m *WGMeshConfig) listenPort() int {
	if m.ListenPort == 0 {
		return defaultWGListenPort
	}
	return m.ListenPort
}

// enrollPort is the UDP port an anchor takes enrollments on.
func (m *WGMeshConfig) enrollPort() int {
	if m.EnrollPort == 0 {
		return defaultWGEnrollPort
	}
	return m.EnrollPort
}

const (
	defaultWGMaxSites  = 1000
	defaultWGMaxPrefix = 20000
	wgPrefixRestart    = 5 // minutes until a session that sent too many routes may come back
)

func (m *WGMeshConfig) maxSites() int {
	if m.MaxSites == 0 {
		return defaultWGMaxSites
	}
	return m.MaxSites
}

func (m *WGMeshConfig) maxPrefix() int {
	if m.MaxPrefix == 0 {
		return defaultWGMaxPrefix
	}
	return m.MaxPrefix
}

const (
	defaultSiteCacheHold = 24  // hours
	defaultRotationDelay = 300 // seconds
)

func (m *WGMeshConfig) rotationDelay() time.Duration {
	if m.RotationDelay == 0 {
		return defaultRotationDelay * time.Second
	}
	return time.Duration(m.RotationDelay) * time.Second
}

// siteCacheHold is how long a verified site outlives the last discovery session; zero
// means the cache is off.
func (m *WGMeshConfig) siteCacheHold() time.Duration {
	switch {
	case m.SiteCacheOff:
		return 0
	case m.SiteCacheHold == 0:
		return defaultSiteCacheHold * time.Hour
	}
	return time.Duration(m.SiteCacheHold) * time.Hour
}

func (m *WGMeshConfig) direct() *WGDirectConf {
	if m.DirectPeering == nil {
		m.DirectPeering = &WGDirectConf{}
	}
	return m.DirectPeering
}

func (m *WGMeshConfig) keepalive() int {
	if m.Keepalive == 0 {
		return defaultWGKeepalive
	}
	return m.Keepalive
}

func (m *WGMeshConfig) role() string {
	if m.Role == "" {
		return wgRoleSpoke
	}
	return m.Role
}

func (m *WGMeshConfig) pathPreference() []string {
	if len(m.PathPreference) == 0 {
		return []string{wgPathIPv6Direct, wgPathIPv4Direct}
	}
	return m.PathPreference
}

func (m *WGMeshConfig) probe() (base, max int, fixed bool) {
	base, max = m.ProbeInterval, m.ProbeMax
	if base == 0 {
		base = defaultProbeInterval
	}
	if max == 0 {
		max = max2(defaultProbeMax, base)
	}
	return base, max, m.ProbeFixed
}

func max2(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func validB64Key(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

// validateWGMesh checks the mesh block and every VRF's overlay block.
func (c *Config) validateWGMesh() error {
	m := c.WGMesh
	if m == nil {
		m = &WGMeshConfig{} // still checks the overlay blocks
	}
	e := func(f string, a ...any) error { return fmt.Errorf("wireguard mesh: "+f, a...) }
	if m.MetricsListen != "" {
		if _, err := netip.ParseAddrPort(m.MetricsListen); err != nil {
			return e("metrics listen %q is not ADDRESS:PORT", m.MetricsListen)
		}
	}
	if m.RotationDelay < 0 || m.RotationDelay > 7*86400 {
		return e("rotation-delay must be 1-604800 seconds")
	}
	if (m.NextIdentityKey == "") != (m.NextCertificate == "") && m.SharedSecretKey == "" { // the shared secret issues it
		return e("next-identity key and next-certificate go together")
	}
	if m.NextIdentityKey != "" && m.NextIdentityKey == m.IdentityKey {
		return e("next-identity key is the current key")
	}
	if i := m.Issuer; i != nil && (!keyNameRE.MatchString(i.Key) || !keyNameRE.MatchString(i.Certificate)) {
		return e("issuer: give the names of its key and its certificate in the key store")
	}
	for _, k := range []string{m.IdentityKey, m.SigningKey, m.Certificate, m.NextIdentityKey, m.NextCertificate, m.SharedSecretKey} {
		if k != "" && !keyNameRE.MatchString(k) {
			return e("invalid key name %q", k)
		}
	}
	if _, err := netip.ParseAddr(m.SiteID); m.SiteID != "" && err != nil {
		return e("site-id %q is not an address", m.SiteID)
	}
	if m.Role != "" && m.Role != wgRoleSpoke && m.Role != wgRoleAnchor {
		return e("role must be spoke or anchor")
	}
	if m.TunnelType != 0 && (m.TunnelType <= 28 || m.TunnelType > 0xffff) {
		return e("tunnel-type %d is assigned by IANA or out of range (29-65535)", m.TunnelType)
	}
	if m.ContainerCode != 0 && m.ContainerCode != 253 && m.ContainerCode != 254 {
		return e("container sub-TLV must be 253 or 254 (experimental, 2-octet length)")
	}
	ports := map[int]string{}
	if m.ListenPort < 0 || m.ListenPort > 0xffff {
		return e("listen-port out of range")
	}
	ports[m.listenPort()] = "wireguard mesh"
	if m.EnrollPort < 0 || m.EnrollPort > 0xffff {
		return e("enrollment port out of range")
	}
	if m.MaxSites < 0 || m.MaxSites > 65535 {
		return e("enrollment maximum-sites must be 1-65535")
	}
	if m.MaxPrefix < 0 {
		return e("automatic-sessions maximum-prefix must be positive")
	}
	if m.EnrollPort != 0 {
		// a collision of the default port is no error: a configuration from before it
		// existed must load (wgMeshInactive says what is wrong)
		if other, ok := ports[m.EnrollPort]; ok {
			return e("enrollment port %d is already used by %s", m.EnrollPort, other)
		}
		ports[m.EnrollPort] = "wireguard mesh enrollment"
	}
	seenFam := map[string]bool{}
	for _, ep := range m.Endpoints {
		if ep.Family != "ipv4" && ep.Family != "ipv6" {
			return e("endpoint family must be ipv4 or ipv6")
		}
		if ep.Mode != wgEndpointModeStatic && ep.Mode != wgEndpointModeDynamic && ep.Mode != wgEndpointModeNAT {
			return e("endpoint mode must be static, dynamic or nat")
		}
		if seenFam[ep.Family] {
			return e("two endpoint lines for %s", ep.Family)
		}
		seenFam[ep.Family] = true
		if ep.Address != "" {
			a, err := netip.ParseAddr(ep.Address)
			if err != nil || a.Is4() != (ep.Family == "ipv4") {
				return e("endpoint address %q is not an %s address", ep.Address, ep.Family)
			}
			if ep.Mode == wgEndpointModeDynamic {
				return e("a dynamic endpoint takes no address: it is read from source-interface")
			}
			if ep.Mode == wgEndpointModeNAT {
				return e("an endpoint behind NAT takes no address: the site calls the others")
			}
		}
	}
	if err := m.Relay.validate(); err != nil {
		return e("%w", err)
	}
	seenPath := map[string]bool{}
	for _, p := range m.PathPreference {
		switch p {
		case wgPathIPv6Direct, wgPathIPv4Direct:
		case "hole-punch", "relay":
			return e("path %s is no preference: sites that are both behind NAT use it by themselves when an anchor has \"relay\"", p)
		default:
			return e("unknown path %q (ipv6-direct, ipv4-direct)", p)
		}
		if seenPath[p] {
			return e("path %s listed twice", p)
		}
		seenPath[p] = true
	}
	if d := m.DirectPeering; d != nil {
		if d.MaxSessions < 0 || d.MaxSessions > 255 {
			return e("direct-peering max-sessions must be 1-255")
		}
		if d.StaleGrace < 0 || d.StaleGrace > 86400 || d.KeepStale && d.StaleGrace != 0 {
			return e("direct-peering stale-sites: drop-after is 1-86400 seconds and excludes keep")
		}
		if d.CapabilityCode != 0 && (d.CapabilityCode < 132 || d.CapabilityCode > 254) {
			return e("direct-peering capability-code must be 132-254")
		}
		seen := map[string]bool{}
		for _, f := range d.Families {
			if f != "ipv4-vpn" && f != "ipv6-vpn" || seen[f] {
				return e("direct-peering family %q: use ipv4-vpn and ipv6-vpn, once each", f)
			}
			seen[f] = true
		}
	}
	if m.SiteCacheHold < 0 || m.SiteCacheHold > 24*365 || m.SiteCacheOff && m.SiteCacheHold != 0 {
		return e("site-cache hold must be 1-8760 hours, and excludes disable")
	}
	if m.ProbeInterval < 0 || m.ProbeMax < 0 || m.Keepalive < 0 || m.Keepalive > 0xffff {
		return e("negative interval")
	}
	if base, max, fixed := m.probe(); !fixed && max < base {
		return e("path probe max %d is below the interval %d", max, base)
	}
	if (m.ProbeFixed || m.ProbeMax != 0) && m.ProbeInterval == 0 {
		return e("path probe-interval: max and fixed need an interval")
	}
	if m.ProbeFixed && m.ProbeMax != 0 {
		return e("path probe-interval: fixed and max exclude each other")
	}
	anchors := map[string]bool{}
	for _, a := range m.Anchors {
		if _, err := netip.ParseAddr(a.Address); err != nil {
			return e("anchor %q is not an address", a.Address)
		}
		if anchors[a.Address] {
			return e("anchor %s listed twice", a.Address)
		}
		anchors[a.Address] = true
		if a.Port <= 0 || a.Port > 0xffff {
			return e("anchor %s: port out of range", a.Address)
		}
		if a.EnrollPort < 0 || a.EnrollPort > 0xffff {
			return e("anchor %s: enrollment-port out of range", a.Address)
		}
		if !validB64Key(a.Key) {
			return e("anchor %s: key must be a base64 WireGuard public key (32 bytes)", a.Address)
		}
	}
	if m.SharedSecretKey != "" && (len(m.TrustRoots) > 0 || m.SigningKey != "" || m.Certificate != "" || m.NextCertificate != "") {
		return e("shared-secret replaces trust root-key, signing key, certificate and next-certificate: remove them")
	}
	for _, r := range m.TrustRoots {
		if !validB64Key(r) {
			return e("trust root-key must be a base64 Ed25519 public key (32 bytes)")
		}
	}
	for _, v := range c.VRFs {
		w := v.WG
		if w == nil {
			continue
		}
		ve := func(f string, a ...any) error {
			return fmt.Errorf("vrf %s wireguard-overlay: "+f, append([]any{v.Name}, a...)...)
		}
		if v.Name == "ctl" || len(v.Name) > 12 {
			return ve("wg- device name conflicts with wg-ctl or exceeds 15 bytes")
		}
		if w.ListenPort < 0 || w.ListenPort > 0xffff {
			return ve("listen-port out of range")
		}
		if other, ok := ports[w.ListenPort]; ok && w.ListenPort != 0 {
			return ve("listen-port %d is already used by %s", w.ListenPort, other)
		}
		if w.ListenPort != 0 {
			ports[w.ListenPort] = "vrf " + v.Name
		}
		if w.TunnelAddress != "" {
			if _, err := netip.ParsePrefix(w.TunnelAddress); err != nil {
				return ve("tunnel-address %q is not a prefix", w.TunnelAddress)
			}
			if w.Unnumbered != "" {
				return ve("tunnel-address: an address and unnumbered exclude each other")
			}
		}
		if w.MTU != 0 && (w.MTU < 1280 || w.MTU > 9000) {
			return ve("mtu must be auto or 1280-9000")
		}
		if w.MSS != 0 && (w.MSS < 500 || w.MSS > 8960) {
			return ve("tcp adjust-mss must be auto or 500-8960")
		}
		if w.MSS != 0 && w.NoMSSClamp {
			return ve("tcp adjust-mss: a value and \"no tcp adjust-mss\" exclude each other")
		}
		if w.Keepalive < 0 || w.Keepalive > 0xffff {
			return ve("keepalive out of range")
		}
	}
	return nil
}

// wgMeshInactive lists why the mesh, or a VRF's overlay, cannot run yet. A block can be
// entered line by line ("configure terminal" applies every line), so an incomplete
// block is valid configuration: it stays idle and "show wireguard mesh" says why.
// Keys and certificates are checked when the mesh starts, against the key store.
func (c *Config) wgMeshInactive() (mesh []string, vrfs map[string][]string) {
	m := c.WGMesh
	vrfs = map[string][]string{}
	if m != nil {
		if m.IdentityKey == "" {
			mesh = append(mesh, "no local-identity key")
		}
		if m.SiteID == "" {
			mesh = append(mesh, "no site-id")
		}
		if m.role() == wgRoleSpoke && len(m.Anchors) == 0 {
			mesh = append(mesh, "a spoke needs at least one anchor")
		}
		if len(m.TrustRoots) > 0 && (m.SigningKey == "" || m.Certificate == "") {
			mesh = append(mesh, "trust root-key is set: this site needs a signing key and a certificate")
		}
		if p := m.enrollPort(); m.role() == wgRoleAnchor && c.udpPortUsed(p) != "" {
			mesh = append(mesh, fmt.Sprintf("the enrollment port %d is used by %s: choose another with \"enrollment port\"", p, c.udpPortUsed(p)))
		}
		if m.role() == wgRoleAnchor && slices.ContainsFunc(m.Endpoints, func(ep WGEndpointConf) bool { return ep.Mode == wgEndpointModeNAT }) {
			mesh = append(mesh, "an anchor cannot be behind NAT: the sites call it")
		}
		for _, ep := range m.Endpoints {
			if ep.Address == "" && ep.Mode != wgEndpointModeNAT && m.SourceInterface == "" {
				mesh = append(mesh, fmt.Sprintf("endpoint advertise %s %s needs source-interface", ep.Family, ep.Mode))
			}
		}
	}
	for _, v := range c.VRFs {
		if v.WG == nil {
			continue
		}
		var r []string
		if m == nil {
			r = append(r, "no \"wireguard mesh\"")
		}
		if v.WG.ListenPort == 0 {
			r = append(r, "no listen-port")
		}
		if v.RD == "" {
			r = append(r, "the VRF has no rd")
		}
		if len(r) > 0 {
			vrfs[v.Name] = r
		}
	}
	return mesh, vrfs
}

// udpPortUsed names the WireGuard device that has a UDP port, "" for none.
func (c *Config) udpPortUsed(port int) string {
	if c.WGMesh != nil && c.WGMesh.listenPort() == port {
		return "wg-ctl"
	}
	for _, v := range c.VRFs {
		if v.WG != nil && v.WG.ListenPort == port {
			return "vrf " + v.Name
		}
	}
	for _, ic := range c.Interfaces {
		if ic.WireGuard != nil && ic.WireGuard.ListenPort == port {
			return ic.Name
		}
	}
	return ""
}

// wgMeshWarnings says what in the configuration means nothing to the mesh (any more), and
// what to write instead. Discovery used to run over a BGP session of its own on the open
// Internet: a configuration from then loads, but such a session is never made.
func (c *Config) wgMeshWarnings() (out []string) {
	if p := c.wgRelayProblem(); p != "" {
		out = append(out, p)
	}
	if c.WGMesh != nil && c.WGMesh.issuerProblem() != "" {
		out = append(out, c.WGMesh.issuerProblem())
	}
	if c.BGP == nil {
		return out
	}
	if c.WGMesh != nil && c.WGMesh.DiscoveryOnly {
		for _, v := range c.VRFs {
			if v.WG != nil && v.WG.ListenPort != 0 {
				out = append(out, "vrf "+v.Name+": this anchor is \"discovery-only\" and exchanges no VPN routes, so the VRF gets none over the mesh. Remove \"discovery-only\" or the VRF's wireguard-overlay")
			}
		}
	}
	check := func(what string, n NeighborConfig) {
		switch {
		case n.idleDiscovery():
			out = append(out, what+": \"tunnel-encapsulation wireguard\" without \"transport overlay\" is ignored and no session is made: discovery runs inside WireGuard now. Remove the neighbor: the \"anchor\" lines, and an anchor's enrolled sites, get their session by themselves")
		case n.WGOverlay && !n.discovery():
			out = append(out, what+": this session with \"transport overlay\" brings no sites. Remove it, so that the mesh makes the session itself, or activate it for the unicast family of the site ID with \"tunnel-encapsulation wireguard send receive\"")
		}
	}
	for _, n := range c.BGP.Neighbors {
		check("neighbor "+n.Address, c.BGP.effective(n))
	}
	seen := map[string]bool{}
	for _, lr := range c.BGP.ListenRanges {
		if !seen[lr.PeerGroup] {
			seen[lr.PeerGroup] = true
			check("listen range with peer-group "+lr.PeerGroup, c.BGP.effective(NeighborConfig{PeerGroup: lr.PeerGroup}))
		}
	}
	return out
}

// ---- IOS grammar

func (b *iosB) mesh() *WGMeshConfig {
	if b.c.WGMesh == nil {
		b.c.WGMesh = &WGMeshConfig{}
	}
	return b.c.WGMesh
}

func (b *iosB) vrfWG() *VRFWGConf {
	v := b.curVRF()
	if v.WG == nil {
		v.WG = &VRFWGConf{}
	}
	return v.WG
}

func meshSet(f func(m *WGMeshConfig, t []string) error) func(b *iosB, t []string) error {
	return func(b *iosB, t []string) error { return f(b.mesh(), t) }
}

func vrfWGSet(f func(w *VRFWGConf, t []string) error) func(b *iosB, t []string) error {
	return func(b *iosB, t []string) error { return f(b.vrfWG(), t) }
}

func keyed(n *cliNode, keyLen int) *cliNode { n.keyLen = keyLen; return n }

func init() {
	modePrompt[modeWGMesh] = "config-wg-mesh"
	modePrompt[modeVRFWG] = "config-vrf-wg"
	modePrompt[modeWGPeer] = "config-wg-peer"
}

func addWGMeshGrammar(g map[string]*cliNode) {
	g[modeWGPeer] = wireGuardPeerGrammar()
	g[modeGlobal].children = append(g[modeGlobal].children,
		kw("wireguard", "WireGuard",
			kw("mesh", "WireGuard mesh for VPN traffic over the Internet").enter(modeWGMesh).set(func(b *iosB, _ []string) error {
				b.mesh()
				return nil
			})))
	g[modeVRF].children = append(g[modeVRF].children,
		kw("wireguard-overlay", "Carry this VRF over the WireGuard mesh").enter(modeVRFWG).set(func(b *iosB, _ []string) error {
			b.vrfWG()
			return nil
		}))
	endpoint := func(fam string) *cliNode {
		set := func(mode string) func(m *WGMeshConfig, t []string) error {
			return func(m *WGMeshConfig, t []string) error {
				ep := WGEndpointConf{Family: fam, Mode: mode}
				if len(t) > 4 {
					ep.Address = t[4]
				}
				m.Endpoints = slices.DeleteFunc(m.Endpoints, func(x WGEndpointConf) bool { return x.Family == fam })
				m.Endpoints = append(m.Endpoints, ep)
				return nil
			}
		}
		return kw(fam, "Advertise an "+fam+" endpoint",
			keyed(kw("static", "A configured, fixed address",
				keyed(param("WORD", "Address (default: read from source-interface)").set(meshSet(set(wgEndpointModeStatic))), 3),
			).set(meshSet(set(wgEndpointModeStatic))), 3),
			keyed(kw("dynamic", "Read from source-interface, re-advertised on change").set(meshSet(set(wgEndpointModeDynamic))), 3),
			keyed(kw("nat", "None: the site is behind NAT and calls the others").set(meshSet(set(wgEndpointModeNAT))), 3))
	}
	setAnchor := func(m *WGMeshConfig, t []string) error {
		a := WGAnchorConf{Address: t[1], Port: atoi(t[3]), Key: t[5]}
		if len(t) > 7 {
			a.EnrollPort = atoi(t[7])
		}
		m.Anchors = slices.DeleteFunc(m.Anchors, func(a WGAnchorConf) bool { return a.Address == t[1] })
		m.Anchors = append(m.Anchors, a)
		return nil
	}
	g[modeWGMesh] = kw("", "",
		kw("local-identity", "This site's WireGuard identity",
			kw("key", "WireGuard key in the key store",
				param("WORD", "Key name").set(meshSet(func(m *WGMeshConfig, t []string) error { m.IdentityKey = t[2]; return nil })))),
		kw("metrics", "Prometheus metrics",
			kw("listen", "Serve /metrics here (unauthenticated: use a loopback or management address)",
				param("WORD", "ADDRESS:PORT, for example 127.0.0.1:9179 or [::1]:9179").set(meshSet(func(m *WGMeshConfig, t []string) error { m.MetricsListen = t[2]; return nil })))),
		kw("next-identity", "The WireGuard key to rotate to",
			kw("key", "WireGuard key in the key store",
				param("WORD", "Key name").set(meshSet(func(m *WGMeshConfig, t []string) error { m.NextIdentityKey = t[2]; return nil })))),
		kw("next-certificate", "Root-signed certificate for the next key",
			param("WORD", "Name in the key store").set(meshSet(func(m *WGMeshConfig, t []string) error { m.NextCertificate = t[1]; return nil }))),
		kw("rotation-delay", "Seconds between announcing the next key and switching to it",
			param("<1-604800>", "Seconds (default 300)").set(meshSet(func(m *WGMeshConfig, t []string) error { m.RotationDelay = atoi(t[1]); return nil }))),
		kw("shared-secret", "Less secure: every site and anchor holds one secret and issues its own certificate",
			kw("key", "Ed25519 key in the key store whose seed is the shared secret",
				param("WORD", "Key name").set(meshSet(func(m *WGMeshConfig, t []string) error { m.SharedSecretKey = t[2]; return nil })))),
		kw("signing", "This site's signing key",
			kw("key", "Ed25519 key in the key store",
				param("WORD", "Key name").set(meshSet(func(m *WGMeshConfig, t []string) error { m.SigningKey = t[2]; return nil })))),
		kw("certificate", "This site's root-signed certificate",
			param("WORD", "Name in the key store").set(meshSet(func(m *WGMeshConfig, t []string) error { m.Certificate = t[1]; return nil }))),
		kw("site-id", "Overlay loopback address naming this site",
			param("WORD", "IPv4 or IPv6 address").set(meshSet(func(m *WGMeshConfig, t []string) error { m.SiteID = t[1]; return nil }))),
		kw("role", "Mesh role",
			kw("spoke", "A site (default)").set(meshSet(func(m *WGMeshConfig, t []string) error { m.Role = wgRoleSpoke; return nil })),
			kw("anchor", "Static rendezvous and route server").set(meshSet(func(m *WGMeshConfig, t []string) error { m.Role = wgRoleAnchor; return nil }))),
		kw("tunnel-type", "Tunnel Encapsulation tunnel type",
			param("<29-65535>", "Unassigned type code (default 65367)").set(meshSet(func(m *WGMeshConfig, t []string) error { m.TunnelType = atoi(t[1]); return nil }))),
		kw("container-subtlv", "Experimental sub-TLV code for the WireGuard data",
			param("<253-254>", "Sub-TLV code (default 253)").set(meshSet(func(m *WGMeshConfig, t []string) error { m.ContainerCode = atoi(t[1]); return nil }))),
		qosPreNode(meshSet(func(m *WGMeshConfig, _ []string) error { m.QoSPreClassify = true; return nil })),
		kw("listen-port", "Control tunnel (wg-ctl) UDP port",
			param("<1-65535>", "Port (default 51820)").set(meshSet(func(m *WGMeshConfig, t []string) error { m.ListenPort = atoi(t[1]); return nil }))),
		kw("enrollment", "How sites join the mesh at an anchor",
			kw("port", "UDP port an anchor takes enrollments on",
				param("<1-65535>", "Port (default 51819)").set(meshSet(func(m *WGMeshConfig, t []string) error { m.EnrollPort = atoi(t[2]); return nil }))),
			kw("maximum-sites", "Sites an anchor lets enroll",
				param("<1-65535>", "Number (default 1000)").set(meshSet(func(m *WGMeshConfig, t []string) error { m.MaxSites = atoi(t[2]); return nil })))),
		kw("automatic-sessions", "BGP sessions the mesh makes itself",
			kw("maximum-prefix", "Routes one of them may bring; more end it for five minutes",
				param("<1-4294967295>", "Number (default 20000)").set(meshSet(func(m *WGMeshConfig, t []string) error { m.MaxPrefix = atoi(t[2]); return nil })))),
		kw("discovery-only", "The sessions between anchor and sites carry sites, no VPN routes (sites need direct-peering)").set(meshSet(func(m *WGMeshConfig, t []string) error { m.DiscoveryOnly = true; return nil })),
		kw("source-interface", "Underlay (Internet) interface",
			interfaceParam("Interface name").set(meshSet(func(m *WGMeshConfig, t []string) error { m.SourceInterface = t[1]; return nil }))),
		kw("vrf", "Underlay VRF: where the mesh's encrypted packets are sent and received",
			param("WORD", "VRF name").set(meshSet(func(m *WGMeshConfig, t []string) error { m.VRF = t[1]; return nil }))),
		kw("endpoint", "Endpoints this site advertises",
			kw("advertise", "Advertise an endpoint", endpoint("ipv4"), endpoint("ipv6")).many()),
		relayNode(),
		kw("issuer", "This anchor renews the certificates of sites and takes join tokens",
			kw("key", "Ed25519 key of the issuer in the key store",
				param("WORD", "Key name",
					kw("certificate", "The issuer's certificate, signed by the root",
						param("WORD", "Name in the key store").set(meshSet(func(m *WGMeshConfig, t []string) error {
							m.Issuer = &WGIssuerConf{t[2], t[4]}
							return nil
						})))))),
		kw("nat-traversal", "Paths to other sites behind NAT, over an anchor's relay and by hole punching (default on)",
			kw("relay-only", "Use the relay and never punch: no other site is told this one's public address").set(meshSet(func(m *WGMeshConfig, t []string) error {
				m.NATRelayOnly, m.NATOff = true, false
				return nil
			})),
		).set(meshSet(func(m *WGMeshConfig, t []string) error {
			m.NATOff, m.NATRelayOnly = t[0] == "no", false
			return nil
		})).negatable(),
		kw("path-preference", "Path candidates in order",
			param("LINE", "ipv6-direct ipv4-direct").set(meshSet(func(m *WGMeshConfig, t []string) error {
				m.PathPreference = strings.Fields(strings.Join(t[1:], " "))
				return nil
			}))),
		kw("path", "Path selection",
			kw("probe-interval", "Re-probe better paths",
				param("<1-86400>", "Seconds (default 60)",
					kw("max", "Back off up to", param("<1-86400>", "Seconds (default 3600)").set(meshSet(func(m *WGMeshConfig, t []string) error {
						m.ProbeInterval, m.ProbeMax, m.ProbeFixed = atoi(t[2]), atoi(t[4]), false
						return nil
					}))),
					kw("fixed", "Never back off").set(meshSet(func(m *WGMeshConfig, t []string) error {
						m.ProbeInterval, m.ProbeMax, m.ProbeFixed = atoi(t[2]), 0, true
						return nil
					})),
				).set(meshSet(func(m *WGMeshConfig, t []string) error {
					m.ProbeInterval, m.ProbeMax, m.ProbeFixed = atoi(t[2]), 0, false
					return nil
				})))),
		kw("direct-peering", "Automatic eBGP sessions between sites that offer them",
			kw("max-sessions", "Most automatic sessions",
				param("<1-255>", "Sessions (default 8)").set(meshSet(func(m *WGMeshConfig, t []string) error {
					m.direct().MaxSessions = atoi(t[2])
					return nil
				}))),
			kw("family", "VPN families exchanged",
				param("LINE", "ipv4-vpn ipv6-vpn").set(meshSet(func(m *WGMeshConfig, t []string) error {
					m.direct().Families = strings.Fields(strings.Join(t[2:], " "))
					return nil
				}))),
			kw("stale-sites", "What to do with a site only the cache vouches for (every anchor gone)",
				kw("keep", "Never end its session for that reason").set(meshSet(func(m *WGMeshConfig, t []string) error {
					m.direct().KeepStale, m.direct().StaleGrace = true, 0
					return nil
				})),
				kw("drop-after", "End its session, and start none, after this long",
					param("<1-86400>", "Seconds (default 900)").set(meshSet(func(m *WGMeshConfig, t []string) error {
						m.direct().KeepStale, m.direct().StaleGrace = false, atoi(t[3])
						return nil
					})))),
			kw("capability-code", "BGP OPEN capability code that marks a mesh session",
				param("<132-254>", "Code (default 249)").set(meshSet(func(m *WGMeshConfig, t []string) error {
					m.direct().CapabilityCode = atoi(t[2])
					return nil
				}))),
		).set(meshSet(func(m *WGMeshConfig, t []string) error { m.direct(); return nil })).many(),
		kw("site-cache", "Keep verified sites when every anchor is gone",
			kw("hold", "How long a site outlives the last anchor",
				param("<1-8760>", "Hours (default 24)").set(meshSet(func(m *WGMeshConfig, t []string) error {
					m.SiteCacheHold, m.SiteCacheOff = atoi(t[2]), false
					return nil
				}))),
			kw("disable", "Drop sites as soon as the last anchor goes").set(meshSet(func(m *WGMeshConfig, t []string) error {
				m.SiteCacheHold, m.SiteCacheOff = 0, true
				return nil
			}))),
		kw("keepalive", "WireGuard persistent keepalive",
			param("<1-65535>", "Seconds (default 25)").set(meshSet(func(m *WGMeshConfig, t []string) error { m.Keepalive = atoi(t[1]); return nil }))),
		keyed(kw("anchor", "A static anchor",
			param("WORD", "Anchor address",
				kw("port", "WireGuard port",
					param("<1-65535>", "Port",
						kw("key", "WireGuard public key",
							keyed(param("WORD", "Base64 public key",
								kw("enrollment-port", "UDP port the anchor takes enrollments on",
									keyed(param("<1-65535>", "Port (default 51819)").set(meshSet(setAnchor)), 2)),
							).set(meshSet(setAnchor)), 2)))))).many(), 2),
		kw("trust", "Trust anchors for site certificates",
			keyed(kw("root-key", "Offline root key",
				keyed(param("WORD", "Base64 Ed25519 public key").set(meshSet(func(m *WGMeshConfig, t []string) error {
					if !slices.Contains(m.TrustRoots, t[2]) {
						m.TrustRoots = append(m.TrustRoots, t[2])
					}
					return nil
				})), 3)).many(), 3),
			keyed(kw("revoke", "Revoked certificates",
				kw("serial", "Certificate serial number",
					keyed(param("<0-18446744073709551615>", "Serial").set(meshSet(func(m *WGMeshConfig, t []string) error {
						n, err := strconv.ParseUint(t[3], 10, 64)
						if err != nil {
							return err
						}
						if !slices.Contains(m.Revoked, n) {
							m.Revoked = append(m.Revoked, n)
						}
						return nil
					})), 4))).many(), 4)),
	)

	g[modeVRFWG] = kw("", "",
		kw("listen-port", "UDP port of this VRF's WireGuard interface",
			param("<1-65535>", "Port").set(vrfWGSet(func(w *VRFWGConf, t []string) error { w.ListenPort = atoi(t[1]); return nil }))),
		kw("tunnel-address", "Address of this VRF's WireGuard interface",
			kw("unnumbered", "Borrow the addresses of an interface",
				interfaceParam("Interface").set(vrfWGSet(func(w *VRFWGConf, t []string) error { w.Unnumbered, w.TunnelAddress = t[2], ""; return nil }))),
			param("WORD", "Prefix (A.B.C.D/M or X:X::X/M)").set(vrfWGSet(func(w *VRFWGConf, t []string) error { w.TunnelAddress, w.Unnumbered = t[1], ""; return nil }))),
		kw("mtu", "Interface MTU",
			kw("auto", "From source-interface minus WireGuard overhead (default)").set(vrfWGSet(func(w *VRFWGConf, t []string) error { w.MTU = 0; return nil })),
			param("<1280-9000>", "Bytes").set(vrfWGSet(func(w *VRFWGConf, t []string) error { w.MTU = atoi(t[1]); return nil }))),
		kw("tcp", "TCP settings",
			kw("adjust-mss", "Clamp the TCP MSS",
				kw("auto", "From the MTU (default)").set(vrfWGSet(func(w *VRFWGConf, t []string) error { w.MSS, w.NoMSSClamp = 0, false; return nil })),
				param("<500-8960>", "Bytes").set(vrfWGSet(func(w *VRFWGConf, t []string) error { w.MSS, w.NoMSSClamp = atoi(t[2]), false; return nil })),
			).set(func(b *iosB, t []string) error {
				if t[0] == "no" {
					b.vrfWG().NoMSSClamp, b.vrfWG().MSS = true, 0
				}
				return nil
			}).negatable()),
		kw("keepalive", "WireGuard persistent keepalive",
			param("<1-65535>", "Seconds").set(vrfWGSet(func(w *VRFWGConf, t []string) error { w.Keepalive = atoi(t[1]); return nil }))),
		kw("bfd", "BFD over the tunnel (default on)").set(func(b *iosB, t []string) error {
			b.vrfWG().NoBFD = t[0] == "no"
			return nil
		}).negatable(),
	)
}

// ---- rendering

func renderWGMesh(w func(depth int, f string, a ...any), sep func(), m *WGMeshConfig) {
	if m == nil {
		return
	}
	w(0, "wireguard mesh")
	if m.IdentityKey != "" {
		w(1, "local-identity key %s", m.IdentityKey)
	}
	if m.MetricsListen != "" {
		w(1, "metrics listen %s", m.MetricsListen)
	}
	if m.NextIdentityKey != "" {
		w(1, "next-identity key %s", m.NextIdentityKey)
	}
	if m.NextCertificate != "" {
		w(1, "next-certificate %s", m.NextCertificate)
	}
	if m.RotationDelay != 0 {
		w(1, "rotation-delay %d", m.RotationDelay)
	}
	if m.SharedSecretKey != "" {
		w(1, "shared-secret key %s", m.SharedSecretKey)
	}
	if m.SigningKey != "" {
		w(1, "signing key %s", m.SigningKey)
	}
	if m.Certificate != "" {
		w(1, "certificate %s", m.Certificate)
	}
	if m.SiteID != "" {
		w(1, "site-id %s", m.SiteID)
	}
	if m.Role != "" {
		w(1, "role %s", m.Role)
	}
	if m.TunnelType != 0 {
		w(1, "tunnel-type %d", m.TunnelType)
	}
	if m.ContainerCode != 0 {
		w(1, "container-subtlv %d", m.ContainerCode)
	}
	if m.QoSPreClassify {
		w(1, "qos pre-classify")
	}
	if m.ListenPort != 0 {
		w(1, "listen-port %d", m.ListenPort)
	}
	if m.EnrollPort != 0 {
		w(1, "enrollment port %d", m.EnrollPort)
	}
	if m.MaxSites != 0 {
		w(1, "enrollment maximum-sites %d", m.MaxSites)
	}
	if m.MaxPrefix != 0 {
		w(1, "automatic-sessions maximum-prefix %d", m.MaxPrefix)
	}
	if m.DiscoveryOnly {
		w(1, "discovery-only")
	}
	if m.SourceInterface != "" {
		w(1, "source-interface %s", m.SourceInterface)
	}
	if m.VRF != "" {
		w(1, "vrf %s", m.VRF)
	}
	for _, ep := range m.Endpoints {
		line := fmt.Sprintf("endpoint advertise %s %s", ep.Family, ep.Mode)
		if ep.Address != "" {
			line += " " + ep.Address
		}
		w(1, "%s", line)
	}
	m.Relay.render(w)
	if m.Issuer != nil {
		w(1, "issuer key %s certificate %s", m.Issuer.Key, m.Issuer.Certificate)
	}
	switch {
	case m.NATOff:
		w(1, "no nat-traversal")
	case m.NATRelayOnly:
		w(1, "nat-traversal relay-only")
	}
	if len(m.PathPreference) > 0 {
		w(1, "path-preference %s", strings.Join(m.PathPreference, " "))
	}
	switch {
	case m.ProbeFixed:
		w(1, "path probe-interval %d fixed", m.ProbeInterval)
	case m.ProbeMax != 0:
		w(1, "path probe-interval %d max %d", m.ProbeInterval, m.ProbeMax)
	case m.ProbeInterval != 0:
		w(1, "path probe-interval %d", m.ProbeInterval)
	}
	if m.Keepalive != 0 {
		w(1, "keepalive %d", m.Keepalive)
	}
	if d := m.DirectPeering; d != nil {
		w(1, "direct-peering")
		if d.MaxSessions != 0 {
			w(1, "direct-peering max-sessions %d", d.MaxSessions)
		}
		if len(d.Families) > 0 {
			w(1, "direct-peering family %s", strings.Join(d.Families, " "))
		}
		if d.CapabilityCode != 0 {
			w(1, "direct-peering capability-code %d", d.CapabilityCode)
		}
		if d.KeepStale {
			w(1, "direct-peering stale-sites keep")
		}
		if d.StaleGrace != 0 {
			w(1, "direct-peering stale-sites drop-after %d", d.StaleGrace)
		}
	}
	switch {
	case m.SiteCacheOff:
		w(1, "site-cache disable")
	case m.SiteCacheHold != 0:
		w(1, "site-cache hold %d", m.SiteCacheHold)
	}
	for _, a := range m.Anchors {
		line := fmt.Sprintf("anchor %s port %d key %s", a.Address, a.Port, a.Key)
		if a.EnrollPort != 0 {
			line += fmt.Sprintf(" enrollment-port %d", a.EnrollPort)
		}
		w(1, "%s", line)
	}
	for _, r := range m.TrustRoots {
		w(1, "trust root-key %s", r)
	}
	for _, s := range m.Revoked {
		w(1, "trust revoke serial %d", s)
	}
	sep()
}

func renderVRFWG(w func(depth int, f string, a ...any), v *VRFWGConf) {
	if v == nil {
		return
	}
	w(1, "wireguard-overlay")
	if v.ListenPort != 0 {
		w(2, "listen-port %d", v.ListenPort)
	}
	switch {
	case v.Unnumbered != "":
		w(2, "tunnel-address unnumbered %s", v.Unnumbered)
	case v.TunnelAddress != "":
		w(2, "tunnel-address %s", v.TunnelAddress)
	}
	if v.MTU != 0 {
		w(2, "mtu %d", v.MTU)
	} else {
		w(2, "mtu auto")
	}
	switch {
	case v.NoMSSClamp:
		w(2, "no tcp adjust-mss")
	case v.MSS != 0:
		w(2, "tcp adjust-mss %d", v.MSS)
	default:
		w(2, "tcp adjust-mss auto")
	}
	if v.Keepalive != 0 {
		w(2, "keepalive %d", v.Keepalive)
	}
	if v.NoBFD {
		w(2, "no bfd")
	}
}

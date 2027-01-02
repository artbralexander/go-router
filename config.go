package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"strings"
)

// Config is the top-level router configuration (JSON).
type Config struct {
	// MDNSLists are the "mdns service-list" filters.
	MDNSLists []MDNSServiceList `json:"mdns_service_lists,omitempty"`
	Hostname  string            `json:"hostname,omitempty"`
	// MAPDomains are the "nat64 map-t|map-e domain" blocks (map_config.go), GeneralPrefixes
	// the "ipv6 general-prefix" lines (sixrd.go).
	MAPDomains      []MAPDomain     `json:"map_domains,omitempty"`
	GeneralPrefixes []GeneralPrefix `json:"general_prefixes,omitempty"`
	// InterfaceNaming is "cisco" (GigabitEthernet0/0/1) or "linux" (eth1, the default) for
	// how the configuration and the CLI spell interface names; both are accepted as input.
	InterfaceNaming string `json:"interface_naming,omitempty"`
	// CommitMode makes "configure terminal" collect changes until "commit" instead
	// of applying each line. It does not change how the router runs.
	CommitMode    bool         `json:"commit_mode,omitempty"`
	RouterID      string       `json:"router_id"`
	API           string       `json:"api"` // path of the local API socket
	apiWasTCP     string       // the HOST:PORT an older configuration asked for
	InstallRoutes *bool        `json:"install_routes"`
	BGP           *BGPConfig   `json:"bgp"`
	OSPF          *OSPFConfig  `json:"ospf"`
	ISIS          *ISISConfig  `json:"isis"`
	OSPF6         *OSPF6Config `json:"ospf6,omitempty"`
	// RIP and RIPng, and the interface commands of the distance vector protocols (rip_config.go)
	RIP           *RIPConfig     `json:"rip,omitempty"`
	RIPng         *RIPConfig     `json:"ripng,omitempty"`
	EIGRP         []EIGRPProcess `json:"eigrp,omitempty"` // eigrp_config.go
	RoutingIfaces []RoutingIface `json:"routing_interfaces,omitempty"`
	BFD           *BFDConfig     `json:"bfd,omitempty"`
	PIM           *PIMConfig     `json:"pim,omitempty"`
	PIM6          *PIMConfig     `json:"pim6,omitempty"` // IPv6 multicast (ios_pim6.go)
	EVPN          *EVPNConfig    `json:"evpn"`
	MPLS          *MPLSConfig    `json:"mpls,omitempty"`
	Babel         *BabelConfig   `json:"babel,omitempty"` // babel_config.go
	BabelIfaces   []BabelIface   `json:"babel_interfaces,omitempty"`
	// OSPFv3 is "router ospfv3" with address families (ospfv3_config.go); ospfv3Eff the
	// instances it resolves to, found with ospf6In.
	OSPFv3    *OSPFv3Config `json:"ospfv3,omitempty"`
	ospfv3Eff map[ospf6Table]*OSPF6Config
	// SegmentRouting is "segment-routing ..." (sr_config.go)
	SegmentRouting *SegmentRoutingConfig `json:"segment_routing,omitempty"`
	// TE is "mpls traffic-eng", "ip rsvp" and "ip explicit-path" (te_config.go)
	TE *TEConfig `json:"mpls_traffic_eng,omitempty"`
	// PerfMeasure holds configured link delays, SRLG the shared risk link groups of
	// interfaces (flexalgo_config.go)
	PerfMeasure *PerfMeasureConfig `json:"performance_measurement,omitempty"`
	SRLG        []LinkSRLG         `json:"srlg,omitempty"`
	// MPLSBGPForwarding lists the interfaces with "mpls bgp forwarding": they
	// accept labelled packets for BGP's labels without LDP. Interfaces toward
	// directly connected BGP neighbors in a VPN family or with send-label get it
	// on their own (mpls_bgp.go).
	MPLSBGPForwarding []string `json:"mpls_bgp_forwarding,omitempty"`
	// VPP forwards for its ports instead of the kernel (vpp_config.go)
	VPP          *VPPConfig      `json:"vpp,omitempty"`
	DHCP6        *DHCP6Config    `json:"dhcp6,omitempty"`
	DHCP         *DHCPConfig     `json:"dhcp"`
	RA           *RAConfig       `json:"ra"`
	Firewall     *FirewallConfig `json:"firewall"`
	WAN          *WANConfig      `json:"wan"`
	DNS          *DNSConfig      `json:"dns"`
	StaticRoutes []StaticRoute   `json:"static_routes"`
	IPForwarding *bool           `json:"ip_forwarding"`
	// ForwardingImplied: IPForwarding is not configured, parseConfig filled in the
	// default. Only then may it change when the features that imply it come and go.
	ForwardingImplied bool            `json:"ip_forwarding_default,omitempty"`
	Web               *WebConfig      `json:"web"`
	SSH               *SSHConfig      `json:"ssh,omitempty"`
	PPPoE             []PPPoEConfig   `json:"pppoe,omitempty"`
	L2                *L2Config       `json:"l2,omitempty"`
	L2VPN             *L2VPNConfig    `json:"l2vpn,omitempty"`
	L2VPNXDP          string          `json:"l2vpn_xdp_mode,omitempty"` // l2vpn_xdp.go
	Interfaces        []InterfaceConf `json:"interfaces,omitempty"`
	Policy            *PolicyConfig   `json:"policy,omitempty"`
	VRFs              []VRFConfig     `json:"vrfs,omitempty"`
	WGMesh            *WGMeshConfig   `json:"wireguard_mesh,omitempty"`
	DDNS              *DDNSConfig     `json:"ddns,omitempty"`          // DNS area: dynamic DNS client (dns_ddns.go)
	ObjectGroups      []ObjectGroup   `json:"object_groups,omitempty"` // firewall: object groups (objgroup.go)
	IPSLA             []IPSLAConfig   `json:"ip_sla,omitempty"`        // routing: "ip sla" probes (track.go)
	Tracks            []TrackConfig   `json:"tracks,omitempty"`        // routing: "track" objects (track.go)
	// ip sla: what follows from results, who starts whom, the key chain of the control
	// protocol, and answering other routers' operations (sla_config.go)
	SLAReactions []SLAReaction       `json:"ip_sla_reactions,omitempty"`
	SLATriggers  []SLATrigger        `json:"ip_sla_triggers,omitempty"`
	SLAKeyChain  string              `json:"ip_sla_key_chain,omitempty"`
	SLAResponder *SLAResponderConfig `json:"ip_sla_responder,omitempty"`
	TWAMP        *TWAMPConfig        `json:"twamp,omitempty"` // twamp_config.go
	PTP          *PTPConfig          `json:"ptp,omitempty"`   // ptp_config.go
	// NAT and connection tracking: ip nat translation ... (ct_config.go)
	Conntrack *ConntrackConfig `json:"conntrack,omitempty"`

	PBR        *PBRConfig       `json:"policy_routing,omitempty"`    // routing: "ip policy route-map" (pbr.go)
	DHCPRelay  *DHCPRelayConfig `json:"dhcp_relay,omitempty"`        // DHCP area: ip helper-address, ipv6 dhcp relay
	ConfigMgmt *CfgMgmtConfig   `json:"config_management,omitempty"` // configuration management (cfgmgmt.go)

	Fabric    *FabricConfig    `json:"fabric,omitempty"`           // "fabric forwarding" (evpn_irb_config.go)
	Neighbors []StaticNeighbor `json:"static_neighbors,omitempty"` // interfaces: "arp", "ipv6 neighbor" (iface_config.go)
	System    *SystemConfig    `json:"system,omitempty"`           // system area: clock, NTP, logging, lines, banners (system.go)
	VRRP      []VRRPGroup      `json:"vrrp,omitempty"`             // HA: vrrp groups (vrrp.go)
	// HA: HSRP groups, "standby" settings of interfaces (hsrp.go), "fhrp version vrrp" (0: v3)
	HSRP           []HSRPGroup     `json:"hsrp,omitempty"`
	HSRPInterfaces []HSRPInterface `json:"hsrp_interfaces,omitempty"`
	VRRPVersion    int             `json:"vrrp_version,omitempty"`
	MultiWAN       *MultiWANConfig `json:"multi_wan,omitempty"` // multi-WAN: wan uplink, wan load-balance (mwan.go)
	WANExtra       []*WANConfig    `json:"wan_extra,omitempty"` // multi-WAN: DHCP clients of further uplinks (mwan.go)
	QoS            *QoSConfig      `json:"qos,omitempty"`       // QoS area: class-maps, policy-maps, service-policy (qos_config.go)
	SNMP           *SNMPConfig     `json:"snmp,omitempty"`      // monitoring: snmp-server (snmp_config.go)
	Flow           *FlowConfig     `json:"flow,omitempty"`      // monitoring: flow record/exporter/monitor (flow_config.go)
	Users          []WebUser       `json:"users,omitempty"`     // web users without a web server (web_users.go)
	SSHUsers       []SSHUser       `json:"ssh_users,omitempty"` // SSH users without an SSH server (ssh_users.go)
	Metrics        *MetricsConfig  `json:"metrics,omitempty"`   // monitoring: ip http metrics (metrics.go)
	Roles          *RolesConfig    `json:"roles,omitempty"`     // parser views, privilege levels of commands, enable secrets (roles.go)
	AAA            *AAAConfig      `json:"aaa,omitempty"`       // AAA area: RADIUS, TACACS+, method lists (aaa_config.go)

	// CLI macros: "macro name", "macro global description" (climacro.go)
	Macros           []CLIMacro `json:"macros,omitempty"`
	MacroDescription string     `json:"macro_description,omitempty"`

	Redundancy *HAConfig   `json:"redundancy,omitempty"`           // HA: conntrack sync, vrrp delay (ctsync.go)
	VPC        *VPCDomain  `json:"vpc,omitempty"`                  // multichassis port-channels: vpc domain (mlag_config.go)
	KeyChains  []KeyChain  `json:"key_chains,omitempty"`           // protocols area: key chain (keychain.go)
	SRv6       *SRv6Config `json:"segment_routing_srv6,omitempty"` // segment-routing srv6 (srv6_config.go)

	TFTPServer *TFTPServerConfig `json:"tftp_server,omitempty"`  // services: read-only TFTP server (tftp.go)
	Sysctls    []SysctlSetting   `json:"sysctls,omitempty"`      // services: sysctl NAME VALUE (sysctl.go)
	PortMap    *PortMapConfig    `json:"port_mapping,omitempty"` // NAT: ip nat port-mapping (portmap.go)
	LISP       *LISPConfig       `json:"lisp,omitempty"`         // router lisp (lisp_config.go)
	// services: ip forward-protocol udp PORT (udp_forward.go)
	UDPForwardPorts []int `json:"ip_forward_protocol_udp,omitempty"`

	// IPsec: crypto ikev2, crypto ipsec (ipsec_config.go)
	IPsec *IPsecConfig `json:"ipsec,omitempty"`

	PKI          *PKIConfig  `json:"pki,omitempty"`            // PKI: crypto pki trustpoint, certificate chain (pki.go)
	PPPUsers     []PPPUser   `json:"ppp_users,omitempty"`      // PPPoE server: username NAME password (pppoe_server.go)
	IPLocalPools []IPPool    `json:"ip_local_pools,omitempty"` // PPPoE server: ip local pool (pppoe_server.go)
	VPDN         *VPDNConfig `json:"vpdn,omitempty"`           // L2TP version 2: vpdn-group (vpdn.go)
	EventManager *EEMConfig  `json:"event_manager,omitempty"`  // monitoring: event manager applets (eem.go)

	// layer 2: switchport port-security (portsec.go)
	PortSecurity []PortSecurityConf `json:"port_security,omitempty"`
	// layer 2: monitor session (span.go)
	MonitorSessions []MonitorSession `json:"monitor_sessions,omitempty"`
	// layer 2: storm-control (storm.go), errdisable recovery (errdisable.go)
	StormControl []StormControlConf `json:"storm_control,omitempty"`
	ErrDisable   *ErrDisableConfig  `json:"errdisable,omitempty"`
	CDP          *CDPConfig         `json:"cdp,omitempty"`           // cdp.go
	UDLD         *UDLDConfig        `json:"udld,omitempty"`          // udld.go
	ERPS         *ERPSConfig        `json:"ethernet_ring,omitempty"` // ring protection, G.8032 (erps.go)
	LinkOAM      *LinkOAMConfig     `json:"ethernet_oam,omitempty"`  // Ethernet OAM: 802.3ah (linkoam.go)
	CFM          *CFMConfig         `json:"ethernet_cfm,omitempty"`  // Ethernet OAM: connectivity fault management (cfm.go)
	// layer 2: DHCP snooping, ARP inspection, source guard, RA guard (languard_config.go)
	LANGuard *LANGuardConfig `json:"lan_guard,omitempty"`
	// layer 2: port access control, 802.1X and MAB (dot1x_config.go)
	Dot1x *Dot1xConfig `json:"dot1x,omitempty"`
	// subscriber sessions, "ip subscriber" (subscriber_config.go)
	Subscribers *SubscriberConfig `json:"subscribers,omitempty"`
	// the router as an 802.1X supplicant (dot1x_supp_config.go)
	Supplicant *SupplicantConfig `json:"supplicant,omitempty"`
	// MACsec with MKA (macsec_config.go)
	MACsec *MACsecConfig `json:"macsec,omitempty"`
	// monitoring: sFlow agent (sflow.go)
	SFlow *SFlowConfig `json:"sflow,omitempty"`
	// application recognition, "ip nbar" (nbar_config.go)
	NBAR *NBARConfig `json:"nbar,omitempty"`
	// intrusion detection with Suricata, "utd" (utd_config.go)
	UTD *UTDConfig `json:"utd,omitempty"`
	// firewall: address lists fetched from a URL (addrlist.go)
	AddressLists []AddressList `json:"address_lists,omitempty"`
	// monitoring: alerts by webhook and e-mail (callhome.go)
	CallHome *CallHomeConfig `json:"call_home,omitempty"`
	// monitoring: history graphs (history.go)
	History *HistoryConfig `json:"history,omitempty"`
	// management: RESTCONF on the web server (restconf.go), model-driven telemetry (telemetry.go)
	RESTCONF  bool           `json:"restconf,omitempty"`
	Telemetry []TelemetrySub `json:"telemetry,omitempty"`
	Netconf   *NetconfConfig `json:"netconf,omitempty"` // NETCONF over SSH (netconf.go)
	GNMI      *GNMIConfig    `json:"gnmi,omitempty"`    // gNMI (gnmi.go)

	routerID netip.Addr
	policy   *routePolicy
}

type BGPConfig struct {
	BMPCollector  string   `json:"bmp_collector,omitempty"`
	FlowInterface string   `json:"flowspec_interface,omitempty"`
	FlowRules     []string `json:"flowspec_discard,omitempty"`
	RPKICache     string   `json:"rpki_cache,omitempty"`
	RejectInvalid bool     `json:"rpki_reject_invalid,omitempty"`
	RequirePolicy bool     `json:"ebgp_requires_policy,omitempty"`
	ASN           uint32   `json:"asn"`
	Listen        string   `json:"listen"`
	HoldTime      int      `json:"hold_time"`
	ConnectRetry  int      `json:"connect_retry"`
	Networks      []string `json:"networks"`
	// MulticastNetworks are originated into the IPv4/IPv6 multicast address
	// families (SAFI 2); the family follows from the prefix.
	MulticastNetworks []string `json:"multicast_networks,omitempty"`
	// ConfedID and ConfedPeers configure a BGP confederation (RFC 5065); ASN is the member AS.
	ConfedID    uint32   `json:"confederation_id,omitempty"`
	ConfedPeers []uint32 `json:"confederation_peers,omitempty"`
	// Dampening enables route flap dampening for eBGP routes.
	Dampening    *DampeningConfig `json:"dampening,omitempty"`
	Redistribute []string         `json:"redistribute"`
	Neighbors    []NeighborConfig `json:"neighbors"`
	// route-maps applied at origination: per network prefix and per redistributed protocol
	NetworkRouteMap map[string]string `json:"network_route_maps,omitempty"`
	RedistRouteMap  map[string]string `json:"redistribute_route_maps,omitempty"`

	// more than one RPKI cache (bgp_rpki_multi.go)
	RPKIServers []RPKIServer `json:"rpki_servers,omitempty"`
	// ASPAValidate checks the AS paths of eBGP neighbors with a local role against
	// the caches' ASPA records; ASPARejectInvalid also refuses invalid ones (aspa.go)
	ASPAValidate      bool `json:"aspa_validate,omitempty"`
	ASPARejectInvalid bool `json:"aspa_reject_invalid,omitempty"`

	// PeerGroups are neighbor templates; a neighbor inherits every setting it
	// leaves unset from its group.
	PeerGroups map[string]NeighborConfig `json:"peer_groups,omitempty"`
	// ListenRanges accept connections from any address in a prefix and create a
	// dynamic neighbor from the named peer group.
	ListenRanges []ListenRange `json:"listen_ranges,omitempty"`
	// ClusterID is the route reflection cluster (default: the router ID).
	ClusterID string `json:"cluster_id,omitempty"`
	// GracefulRestart advertises the graceful restart capability (RFC 4724);
	// helper mode (keep a restarting peer's routes as stale) is always on for
	// peers that advertise it. RestartTime is advertised (default 120 s), and
	// StalePathTime bounds how long stale routes are kept (default 360 s).
	GracefulRestart bool `json:"graceful_restart,omitempty"`
	RestartTime     int  `json:"restart_time,omitempty"`
	StalePathTime   int  `json:"stalepath_time,omitempty"`
	// MaximumPathsEBGP / IBGP install up to that many equal paths (ECMP).
	MaximumPathsEBGP int `json:"maximum_paths_ebgp,omitempty"`
	MaximumPathsIBGP int `json:"maximum_paths_ibgp,omitempty"`
	// Best path selection options.
	AlwaysCompareMED     bool   `json:"always_compare_med,omitempty"`
	DeterministicMED     bool   `json:"deterministic_med,omitempty"`
	ASPathIgnore         bool   `json:"bestpath_as_path_ignore,omitempty"`
	ASPathMultipathRelax bool   `json:"bestpath_as_path_multipath_relax,omitempty"`
	CompareRouterID      bool   `json:"bestpath_compare_routerid,omitempty"`
	MEDMissingAsWorst    bool   `json:"bestpath_med_missing_as_worst,omitempty"`
	DefaultLocalPref     uint32 `json:"default_local_preference,omitempty"`
	// Aggregates are summary routes originated while a more specific exists.
	Aggregates []AggregateConfig `json:"aggregates,omitempty"`
	// GracefulShutdown is "bgp graceful-shutdown" (protocols area, bgp_gshut.go).
	GracefulShutdown bool `json:"graceful_shutdown,omitempty"`

	Distance *BGPDistance `json:"distance,omitempty"` // protocols area: distance bgp (bgp_qol.go)
	// MDNSAll carries mDNS on every session, including VRF, dynamic and mesh
	// sessions ("neighbor all activate" in address-family mdns).
	MDNSAll bool `json:"mdns_all,omitempty"`
	// peer templates (bgp_template.go)
	SessionTemplates map[string]BGPTemplate `json:"session_templates,omitempty"`
	PolicyTemplates  map[string]BGPTemplate `json:"policy_templates,omitempty"`
	// LLGRStaleTime is "bgp long-lived-graceful-restart stale-time" (bgp_llgr.go)
	LLGRStaleTime int `json:"llgr_stale_time,omitempty"`
	// DefaultIPv4Unicast is "bgp default ipv4-unicast": neighbors are active in IPv4
	// unicast unless deactivated. nil marks a configuration from before activation
	// states, which parseConfig converts (bgp_af.go).
	DefaultIPv4Unicast *bool `json:"default_ipv4_unicast,omitempty"`
	// SelectDeferTime bounds how long a restarted router waits for its neighbors'
	// End-of-RIB (bgp_grrestart.go; default: the restart time).
	SelectDeferTime int `json:"select_defer_time,omitempty"`
	// NoRTFilter is "no bgp default route-target filter": keep received VPN
	// routes whose route targets no local VRF imports (an inter-AS option B ASBR
	// without VRFs). By default they are dropped (bgp_labels.go).
	NoRTFilter bool `json:"no_route_target_filter,omitempty"`
	// NoFastExternalFallover is "no bgp fast-external-fallover": directly
	// connected eBGP sessions wait for the hold timer when their interface goes
	// down, instead of being reset at once (bgp_fallover.go).
	NoFastExternalFallover bool `json:"no_fast_external_fallover,omitempty"`
	// AFOptions are the options of each address family, keyed by its configuration name
	// (bgp_afopts.go).
	AFOptions map[string]BGPAFOptions `json:"af_options,omitempty"`
	// Backdoor lists "network ... backdoor": eBGP routes for them get the local distance
	// (bgp_ribpolicy.go).
	Backdoor []string `json:"backdoor_networks,omitempty"`
	// SuppressFIBPending advertises a learned route only once it is installed (bgp_fibpending.go).
	SuppressFIBPending bool `json:"suppress_fib_pending,omitempty"`
	// AIGPIgnore is "bgp bestpath aigp ignore" (bgp_aigp.go).
	AIGPIgnore bool `json:"bestpath_aigp_ignore,omitempty"`
	// SlowPeer is "bgp slow-peer ..." (bgp_slowpeer.go).
	SlowPeer *BGPSlowPeer `json:"slow_peer,omitempty"`
}

type ListenRange struct {
	Prefix    string `json:"prefix"`
	PeerGroup string `json:"peer_group"`
	Limit     int    `json:"limit,omitempty"` // maximum dynamic neighbors from this range
}

type AggregateConfig struct {
	Prefix      string `json:"prefix"`
	SummaryOnly bool   `json:"summary_only,omitempty"`
	ASSet       bool   `json:"as_set,omitempty"`
	RouteMap    string `json:"route_map,omitempty"`
}

type NeighborConfig struct {
	TCPAO       *TCPAOConfig `json:"tcp_ao,omitempty"`
	FlowAccept  []string     `json:"flowspec_accept,omitempty"`
	WGDiscovery []string     `json:"wireguard_discovery,omitempty"`
	WGOverlay   bool         `json:"transport_overlay,omitempty"`
	// WGDirect marks an automatic session between two sites (wgmesh_direct.go). It is never
	// configured, so it has no JSON or IOS form.
	WGDirect  bool     `json:"-"`
	WGAuto    bool     `json:"-"` // likewise, the session between an anchor and an enrolled site
	WGVPN     []string `json:"wireguard_next_hop,omitempty"`
	BFDMode   string   `json:"bfd_mode,omitempty"`
	BFDStrict bool     `json:"bfd_strict,omitempty"`
	// BFD ties the session to a BFD session with the same peer: when BFD
	// reports the peer down, the BGP session is reset. BFDProfile names the timers.
	BFD        bool   `json:"bfd,omitempty"`
	BFDProfile string `json:"bfd_profile,omitempty"`
	Address    string `json:"address"`
	// Interface: Address is an interface name, and the neighbor is the router on that
	// link, over IPv6 link-local addresses (bgp_unnum.go). V6Only is FRR's "v6only": it
	// changes nothing here, link-local addresses are always used.
	Interface bool   `json:"interface,omitempty"`
	V6Only    bool   `json:"v6only,omitempty"`
	RemoteAS  uint32 `json:"remote_as"`
	// RemoteASType replaces RemoteAS: "external" accepts any AS but ours, learned
	// from the OPEN; "internal" means our own AS.
	RemoteASType string `json:"remote_as_type,omitempty"`
	// RouteServer marks a neighbor that is a transparent route server (RFC 7947):
	// the first AS of its paths is not its own, so the first-AS check is skipped.
	RouteServer bool `json:"route_server,omitempty"`
	// RouteServerClient makes us a route server toward this neighbor: no AS
	// prepend, next hop and MED unchanged.
	RouteServerClient bool `json:"route_server_client,omitempty"`
	Port              int  `json:"port"`
	Passive           bool `json:"passive"`
	NextHopSelf       bool `json:"next_hop_self"`
	// NextHopSelfAll ("next-hop-self all", FRR "force") rewrites reflected iBGP
	// routes too; plain next-hop-self leaves them alone. It implies NextHopSelf.
	NextHopSelfAll bool              `json:"next_hop_self_all,omitempty"`
	LocalAddress   string            `json:"local_address"`
	Families       []string          `json:"families"`
	SendLabel      map[string]string `json:"send_label,omitempty"` // ipv4/ipv6 -> implicit-null or explicit-null
	NextHopIPv6    string            `json:"next_hop_ipv6"`
	Description    string            `json:"description"`
	RouteMapIn     string            `json:"route_map_in,omitempty"`
	RouteMapOut    string            `json:"route_map_out,omitempty"`
	PrefixListIn   string            `json:"prefix_list_in,omitempty"`
	PrefixListOut  string            `json:"prefix_list_out,omitempty"`
	// FilterListIn/Out name as-path access lists: "neighbor X filter-list NAME in|out" (bgp_filterlist.go)
	FilterListIn  string `json:"filter_list_in,omitempty"`
	FilterListOut string `json:"filter_list_out,omitempty"`
	// AFPolicy holds the filters configured inside an address family, keyed by family
	// (ipv4, ipv6, ipv4-vpn, evpn, ...). A filter set there overrides the one above for
	// that family only; the ones above apply to every family (bgp_afpolicy.go).
	AFPolicy map[string]NeighborAFPolicy `json:"af_policy,omitempty"`
	// NoSendCommunity lists community types not sent: standard, extended, large
	NoSendCommunity []string `json:"no_send_community,omitempty"`
	Weight          uint32   `json:"weight,omitempty"`
	// SoftReconfigIn keeps the unfiltered routes from this neighbor so inbound
	// policy can be re-applied without asking the peer to resend them.
	SoftReconfigIn bool `json:"soft_reconfiguration_inbound,omitempty"`

	PeerGroup string `json:"peer_group,omitempty"`
	// Deactivated lists the families "no neighbor X activate" turned off: an explicit
	// deactivation that overrides the peer group and "bgp default ipv4-unicast"
	// (bgp_af.go). A family in neither Families nor Deactivated is inherited.
	Deactivated []string `json:"deactivated_families,omitempty"`
	// InheritedFamilies are the address families of a VRF in which a peer-group member is
	// configured without an activation of its own: it is active there unless the group is
	// not (bgp_vrfgroup.go).
	InheritedFamilies []string `json:"inherited_families,omitempty"`
	// MDNS carries mDNS on this session. It is not in Families, so it does not
	// change which unicast families are on by default.
	MDNS bool `json:"mdns,omitempty"`
	// MDNSIn and MDNSOut name service lists for records received from and
	// sent to this neighbor.
	MDNSIn  []string `json:"mdns_in,omitempty"`
	MDNSOut []string `json:"mdns_out,omitempty"`
	// RRClient makes this iBGP neighbor a route reflector client.
	RRClient bool `json:"route_reflector_client,omitempty"`
	// MaxPrefix limits the prefixes accepted from the neighbor; exceeding it
	// resets the session (Cease/Maximum Number of Prefixes), or only logs with
	// MaxPrefixWarnOnly. MaxPrefixRestart reconnects after that many minutes.
	MaxPrefix         int  `json:"maximum_prefix,omitempty"`
	MaxPrefixWarnOnly bool `json:"maximum_prefix_warning_only,omitempty"`
	MaxPrefixRestart  int  `json:"maximum_prefix_restart,omitempty"`
	// AllowASIn accepts routes whose AS path contains our AS up to that many times.
	AllowASIn int `json:"allowas_in,omitempty"`
	// AddPathLimit caps the paths sent per prefix with ADD-PATH (0 = all).
	AddPathLimit int `json:"addpath_limit,omitempty"`
	// AddPathRX also advertises the receive side when AddPath is a tx-best-per-as mode.
	AddPathRX bool `json:"addpath_rx,omitempty"`
	// ASOverride replaces the neighbor's AS with ours in advertised AS paths.
	ASOverride bool `json:"as_override,omitempty"`
	// RemovePrivateAS strips private ASNs from advertised paths: "all" or "replace".
	RemovePrivateAS string `json:"remove_private_as,omitempty"`
	// LocalAS presents a different AS to this neighbor.
	LocalAS          uint32 `json:"local_as,omitempty"`
	LocalASNoPrepend bool   `json:"local_as_no_prepend,omitempty"`
	LocalASReplace   bool   `json:"local_as_replace_as,omitempty"`
	// DefaultOriginate advertises 0.0.0.0/0 (and ::/0) to this neighbor.
	DefaultOriginate    bool   `json:"default_originate,omitempty"`
	DefaultOriginateMap string `json:"default_originate_route_map,omitempty"`
	RTCDefault          bool   `json:"rtfilter_default,omitempty"`
	// DefaultOriginateFamilies limits DefaultOriginate to "ipv4" and/or "ipv6"
	// (set inside an address family); empty means every unicast family.
	DefaultOriginateFamilies []string `json:"default_originate_families,omitempty"`
	// Conditional advertisement: routes matching AdvertiseMap are sent only while
	// ConditionMap has (ConditionType "exist") or lacks ("non-exist") a match in the
	// BGP table.
	AdvertiseMap  string `json:"advertise_map,omitempty"`
	ConditionMap  string `json:"condition_map,omitempty"`
	ConditionType string `json:"condition_type,omitempty"`
	// EBGPMultihop is the TTL for an eBGP neighbor that is not directly connected;
	// TTLSecurity is the GTSM hop count (RFC 5082).
	EBGPMultihop int `json:"ebgp_multihop,omitempty"`
	TTLSecurity  int `json:"ttl_security_hops,omitempty"`
	// LocalRole is our BGP role on this session (RFC 9234, bgp_role.go): provider,
	// rs-server, rs-client, customer or peer. LocalRoleStrict refuses a neighbor that
	// does not announce its own role.
	LocalRole       string `json:"local_role,omitempty"`
	LocalRoleStrict bool   `json:"local_role_strict,omitempty"`
	// Password is the TCP MD5 signature key (RFC 2385).
	Password string `json:"password,omitempty"`
	// HoldTime and Keepalive override the global timers (seconds; 0 = default).
	HoldTime  int `json:"hold_time,omitempty"`
	Keepalive int `json:"keepalive,omitempty"`
	// Shutdown administratively disables the neighbor.
	Shutdown bool `json:"shutdown,omitempty"`
	// ShutdownMessage is sent with the Cease (RFC 8203, bgp_shutdown_msg.go).
	ShutdownMessage string `json:"shutdown_message,omitempty"`
	// NextHopUnchanged keeps the received next hop on eBGP advertisements.
	NextHopUnchanged bool `json:"next_hop_unchanged,omitempty"`
	// AddPath sends multiple paths per prefix (RFC 7911): "" , "rx", "tx-all", "tx-best-per-as", "both".
	AddPath string `json:"addpath,omitempty"`
	// SendLargeASPath etc. are not needed. DisableConnectedCheck allows eBGP over non-connected hops.
	DisableConnectedCheck bool `json:"disable_connected_check,omitempty"`
	// ExtendedNextHop advertises IPv4 routes with IPv6 next hops (RFC 8950)
	// on an IPv6 session, when the neighbor offers the same.
	ExtendedNextHop bool `json:"capability_extended_nexthop,omitempty"`
	// GracefulRestartDisable turns off graceful restart toward this neighbor.
	GracefulRestartDisable bool `json:"graceful_restart_disable,omitempty"`
	// peer templates the neighbor inherits (bgp_template.go)
	InheritSession string `json:"inherit_peer_session,omitempty"`
	InheritPolicy  string `json:"inherit_peer_policy,omitempty"`
	// AFOptions are the neighbor's options in each address family (bgp_afopts.go).
	AFOptions map[string]NeighborAFOptions `json:"af_options,omitempty"`
	// SlowPeer overrides the speaker's "bgp slow-peer" (bgp_slowpeer.go).
	SlowPeer *BGPSlowPeer `json:"slow_peer,omitempty"`
}

type OSPFConfig struct {
	// Process and RouterID belong to an instance in a VRF ("router ospf 2 vrf red"):
	// the default instance renders as process 1 and uses the global router ID.
	Process       int             `json:"process,omitempty"`
	RouterID      string          `json:"router_id,omitempty"`
	Area          string          `json:"area"`
	HelloInterval int             `json:"hello_interval"`
	DeadInterval  int             `json:"dead_interval"`
	Redistribute  []string        `json:"redistribute"`
	Interfaces    []OSPFIfaceConf `json:"interfaces"`
	// Areas configures stub, NSSA and range settings; Area is the default for
	// interfaces that name none.
	Areas []OSPFAreaConf `json:"areas,omitempty"`
	// GRHelperDisable turns off graceful restart helper mode (RFC 3623), on by default.
	GRHelperDisable bool `json:"graceful_restart_helper_disable,omitempty"`
	// SR is segment routing (sr_config.go).
	SR *SRIGPConfig `json:"segment_routing,omitempty"`
	// TE is traffic engineering (te_config.go).
	TE *TEIGPConfig `json:"mpls_traffic_eng,omitempty"`
	// LDPSync advertises the maximum metric on LDP links until LDP is up there (ldp_igp_sync.go).
	LDPSync bool `json:"mpls_ldp_sync,omitempty"`

	IGPOptions                      // protocols area: redistribute options, default-information, passive default, distance (igp_policy.go)
	MaxMetric    *OSPFMaxMetric     `json:"max_metric,omitempty"`        // protocols area (igp_policy.go)
	Networks     []OSPFNetwork      `json:"networks,omitempty"`          // protocols area (ospf_network.go)
	Neighbors    []OSPFNeighborConf `json:"neighbors,omitempty"`         // non-broadcast networks (ospf_p2mp.go)
	GR           *OSPFGRConfig      `json:"graceful_restart,omitempty"`  // restarting side (igp_gr.go)
	Summaries    []OSPFSummaryAddr  `json:"summary_addresses,omitempty"` // summary-address (ospf_summary.go)
	Discard      *OSPFDiscard       `json:"discard_route,omitempty"`     // discard-route (ospf_summary.go)
	OSPF2Options                    // ospf2_opts.go
	FlexAlgoIGP                     // flexalgo_config.go
}

type OSPFIfaceConf struct {
	BFD      bool   `json:"bfd,omitempty"` // watch full neighbors with BFD
	Name     string `json:"name"`
	Address  string `json:"address"`
	Network  string `json:"network"` // "broadcast" (default), "point-to-point", "point-to-multipoint [non-broadcast]", "non-broadcast"
	Cost     int    `json:"cost"`
	Priority *int   `json:"priority"`
	Passive  bool   `json:"passive"`
	// HelloInterval and DeadInterval override the process timers for this
	// interface (seconds; 0 = inherit). A dead interval defaults to 4 hellos.
	HelloInterval int `json:"hello_interval,omitempty"`
	DeadInterval  int `json:"dead_interval,omitempty"`
	// MTUIgnore ("ip ospf mtu-ignore") accepts database description packets whose
	// interface MTU is larger than ours, and advertises MTU 0 in our own.
	MTUIgnore bool `json:"mtu_ignore,omitempty"`
	// Area overrides the process area for this interface ("" = the default).
	Area string `json:"area,omitempty"`
	// Auth enables simple-password or MD5 authentication on the interface.
	Auth *OSPFAuth `json:"auth,omitempty"`
	// Inactive: settings only ("ip ospf cost" without "ip ospf 1 area"); OSPF does
	// not run on the interface unless a network statement covers it (ospf_network.go).
	Inactive bool `json:"inactive,omitempty"`
	// HelloMultiplier ("ip ospf dead-interval minimal hello-multiplier N") sends N hellos a
	// second with a dead interval of one second; it replaces both intervals.
	HelloMultiplier int `json:"hello_multiplier,omitempty"`
	// RetransmitInterval and TransmitDelay are seconds; 0 means 5 and 1 (ospf_ifopts.go).
	RetransmitInterval int `json:"retransmit_interval,omitempty"`
	TransmitDelay      int `json:"transmit_delay,omitempty"`
	// NoNodeSID ("ip ospf prefix-attributes n-flag-clear"): the SID of the interface's
	// /32 names several routers, an anycast address (sr_ospf.go).
	NoNodeSID      bool `json:"n_flag_clear,omitempty"`
	OSPF2IfaceOpts      // ospf2_opts.go
	FRRIface            // igp_frr.go
	FlexAlgoIface       // flexalgo_config.go
}

// ISISAuth is an IS-IS authentication key: cleartext (RFC 1195), HMAC-MD5
// (RFC 5304) or HMAC-SHA (RFC 5310).
type ISISAuth struct {
	Type  string `json:"type"` // clear | md5 | hmac-sha-1 | hmac-sha-256 | hmac-sha-384 | hmac-sha-512
	Key   string `json:"key"`
	KeyID int    `json:"key_id,omitempty"` // RFC 5310 key identifier
}

type ISISConfig struct {
	// Tag is the area tag of an instance in a VRF ("router isis TAG vrf red").
	Tag      string `json:"tag,omitempty"`
	NET      string `json:"net"`
	Hostname string `json:"hostname"`
	// IsType is level-1, level-1-2 or level-2-only (the default).
	IsType string `json:"is_type,omitempty"`
	// MetricStyle is wide (default), narrow or transition (both).
	MetricStyle  string   `json:"metric_style,omitempty"`
	Redistribute []string `json:"redistribute"`
	// SR is segment routing (sr_config.go).
	SR *SRIGPConfig `json:"segment_routing,omitempty"`
	// TE is traffic engineering (te_config.go).
	TE          *TEIGPConfig `json:"mpls_traffic_eng,omitempty"`
	FlexAlgoIGP              // flexalgo_config.go
	// DefaultOriginate advertises 0.0.0.0/0 and ::/0 into the IS-IS domain.
	DefaultOriginate bool `json:"default_originate,omitempty"`
	// SetOverload sets the overload bit (other routers stop transiting us);
	// OverloadOnStartup sets it for that many seconds after start.
	SetOverload       bool `json:"set_overload,omitempty"`
	OverloadOnStartup int  `json:"overload_on_startup,omitempty"`
	// AreaAuth protects Level-1 LSPs and SNPs, DomainAuth Level-2 ones.
	AreaAuth   *ISISAuth `json:"area_auth,omitempty"`
	DomainAuth *ISISAuth `json:"domain_auth,omitempty"`
	LSPMTU     int       `json:"lsp_mtu,omitempty"`
	LSPRefresh int       `json:"lsp_refresh,omitempty"`      // seconds
	LSPLife    int       `json:"max_lsp_lifetime,omitempty"` // seconds
	MaxPaths   int       `json:"maximum_paths,omitempty"`
	LSPGen     int       `json:"lsp_gen_interval,omitempty"` // minimum seconds between own LSPs
	SPFInt     int       `json:"spf_interval,omitempty"`     // minimum seconds between SPF runs
	// AdvertisePassiveOnly advertises only prefixes of passive interfaces.
	AdvertisePassiveOnly bool `json:"advertise_passive_only,omitempty"`
	// SetAttached forces the attached bit on; IgnoreAttached stops Level-1
	// routers installing a default route towards attached Level-2 routers.
	SetAttached    bool `json:"set_attached_bit,omitempty"`
	IgnoreAttached bool `json:"ignore_attached_bit,omitempty"`
	// LeakL2L1 leaks Level-2 routes into Level-1 (with the up/down bit set).
	LeakL2L1       bool            `json:"leak_level2_into_level1,omitempty"`
	IgnoreLSPError bool            `json:"ignore_lsp_errors,omitempty"`
	Interfaces     []ISISIfaceConf `json:"interfaces"`
	// RedistOptions: per protocol "metric N" and "route-map NAME" (protocols area, isis_redist.go).
	RedistOptions map[string]IGPRedist `json:"redistribute_options,omitempty"`
	LinkState     *LSDistribute        `json:"distribute_link_state,omitempty"`             // bgp_ls.go
	FastReroute   *FRRConfig           `json:"fast_reroute,omitempty"`                      // igp_frr.go
	RedistLevels  map[string]string    `json:"redistribute_levels,omitempty"`               // protocol -> level-1|level-2|level-1-2 (isis_levels.go)
	LeakRouteMap  string               `json:"leak_level2_into_level1_route_map,omitempty"` // filters the L2-into-L1 leak (isis_levels.go)
	SRv6Locators  []string             `json:"srv6_locators,omitempty"`                     // announced locators (srv6_isis.go)
	ISISOptions                        // isis_opts.go
}

type ISISIfaceConf struct {
	BFD     bool   `json:"bfd,omitempty"` // watch adjacencies with BFD (IPv4 and IPv6)
	Name    string `json:"name"`
	Address string `json:"address"`
	Metric  int    `json:"metric"`
	Passive bool   `json:"passive"`
	// CircuitType restricts the levels run on the circuit.
	CircuitType string `json:"circuit_type,omitempty"` // level-1 | level-1-2 | level-2-only
	// Network is point-to-point (the default) or broadcast (DIS election).
	Network         string    `json:"network,omitempty"`
	HelloInterval   int       `json:"hello_interval,omitempty"`
	HelloMultiplier int       `json:"hello_multiplier,omitempty"`
	CSNPInterval    int       `json:"csnp_interval,omitempty"`
	Priority        *int      `json:"priority,omitempty"` // DIS priority, 0-127
	Auth            *ISISAuth `json:"auth,omitempty"`
	// HelloPadding false disables padding hellos to the MTU.
	HelloPadding *bool `json:"hello_padding,omitempty"`
	// PrefixSuppress keeps the circuit's subnet out of the LSP (RFC 6860 style).
	PrefixSuppress bool     `json:"prefix_suppression,omitempty"`
	Metric6        int      `json:"ipv6_metric,omitempty"`  // in the IPv6 topology; 0: Metric (isis_mt.go)
	FRR            *ISISFRR `json:"fast_reroute,omitempty"` // igp_frr.go
	// NoNodeSID ("isis prefix-attributes n-flag-clear"): the SIDs of the interface's host
	// addresses name several routers, an anycast address (sr_isis.go).
	NoNodeSID     bool `json:"n_flag_clear,omitempty"`
	FlexAlgoIface      // flexalgo_config.go
}

// StaticRoute is a manually configured route (administrative distance 1 by default).
type StaticRoute struct {
	Prefix   string `json:"prefix"`
	NextHop  string `json:"next_hop,omitempty"`
	Distance int    `json:"distance"`
	// Interface sends the traffic out of this device, with or without a next
	// hop; NextHopVRF requires it to be in that VRF (static.go).
	Interface  string `json:"interface,omitempty"`
	NextHopVRF string `json:"nexthop_vrf,omitempty"`
	// BFD installs the route only while a BFD session to the next hop is up.
	BFD         bool   `json:"bfd,omitempty"`
	BFDMultihop bool   `json:"bfd_multihop,omitempty"`
	BFDSource   string `json:"bfd_source,omitempty"`
	BFDProfile  string `json:"bfd_profile,omitempty"`
	// Type makes a discard route: "blackhole" (Null0), "unreachable" or "prohibit".
	Type string `json:"type,omitempty"`
	// Track installs the route only while that track object is up.
	Track int `json:"track,omitempty"`
	// Name and Tag label the route ("name", "tag"); Tag is carried into the RIB.
	Name string `json:"name,omitempty"`
	Tag  uint32 `json:"tag,omitempty"`
	// Permanent keeps the route while its interface is down or its next hop unresolved.
	Permanent bool `json:"permanent,omitempty"`
	// Weight is this next hop's share among the lines of the same prefix and distance.
	Weight int `json:"weight,omitempty"`
}

// InterfaceConf holds addresses the router assigns to an interface itself.
type InterfaceConf struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	// MacroDescription names the macros applied to the interface (climacro.go).
	MacroDescription string   `json:"macro_description,omitempty"`
	Addresses        []string `json:"addresses,omitempty"` // CIDR, IPv4 and IPv6
	// NoPrimary: every IPv4 address was given as a secondary (the primary was removed). The
	// kernel uses the first one; the next "ip address" is the primary and replaces none.
	NoPrimary bool   `json:"no_primary,omitempty"`
	VRF       string `json:"vrf,omitempty"` // "vrf forwarding NAME"
	// MTU is the interface MTU ("mtu N", mtu.go); 0 leaves the device as it is.
	MTU int `json:"mtu,omitempty"`
	// VLANID is the dot1q tag of a subinterface (eth1.100); 0 means the name's suffix.
	VLANID int        `json:"vlan_id,omitempty"`
	GRE    *GREConfig `json:"gre,omitempty"`
	// GeneralAddrs are numbered from a learned prefix (sixrd.go).
	GeneralAddrs []GeneralAddr `json:"general_addresses,omitempty"`
	// MDNSGroup reflects multicast DNS among the interfaces (and BGP sessions)
	// with the same group number; 0 is off ("mdns group N").
	MDNSGroup int `json:"mdns_group,omitempty"`
	// MDNSIn and MDNSOut name service lists that limit what this link may
	// advertise and what is sent to it.
	MDNSIn  []string `json:"mdns_in,omitempty"`
	MDNSOut []string `json:"mdns_out,omitempty"`
	SRv6    bool     `json:"segment_routing_srv6,omitempty"` // the interface is in the SRv6 domain (srv6_config.go)
	// WireGuard makes this a WireGuard tunnel interface (wg_if.go).
	WireGuard *WireGuardConfig `json:"wireguard,omitempty"`
	// interfaces area (iface_config.go): link settings, QinQ, unnumbered, proxy ARP/ND
	Shutdown      bool     `json:"shutdown,omitempty"`       // "shutdown": administratively down
	MACAddress    string   `json:"mac_address,omitempty"`    // "mac-address H.H.H"
	Speed         int      `json:"speed,omitempty"`          // "speed N" in Mb/s; 0 is auto
	Duplex        string   `json:"duplex,omitempty"`         // "duplex full|half"; "" is auto
	NoNegotiation bool     `json:"no_negotiation,omitempty"` // "no negotiation auto"
	InnerVLAN     int      `json:"inner_vlan,omitempty"`     // "second-dot1q N" (QinQ)
	VLANProtocol  string   `json:"vlan_protocol,omitempty"`  // "802.1ad" for "encapsulation dot1ad"
	Unnumbered    string   `json:"unnumbered,omitempty"`     // "ip unnumbered IF"
	ProxyARP      bool     `json:"proxy_arp,omitempty"`      // "ip proxy-arp"
	ProxyND       []string `json:"proxy_nd,omitempty"`       // "ipv6 nd proxy X:X::X"
	// tunnels area (tcp_mss.go): TCP MSS clamping of forwarded SYNs, 0 is off
	TCPAdjustMSS  int `json:"tcp_adjust_mss,omitempty"`  // "ip tcp adjust-mss N"
	TCPAdjustMSS6 int `json:"tcp_adjust_mss6,omitempty"` // "ipv6 tcp adjust-mss N"
	// PPP is what a Virtual-Template gives PPP sessions (vpdn.go).
	PPP *PPPTemplate `json:"ppp,omitempty"`
	// "fabric forwarding mode anycast-gateway" on the bridge of a VNI (evpn_irb_config.go)
	AnycastGateway bool `json:"anycast_gateway,omitempty"`
}

// vlan is the 802.1Q id a subinterface carries.
func (ic InterfaceConf) vlan() int {
	if ic.VLANID != 0 {
		return ic.VLANID
	}
	_, v, _ := subInterface(ic.Name)
	return v
}

// WebConfig enables the web UI (and the API) on a non-loopback address.
type WebConfig struct {
	Listen   string `json:"listen"`
	Username string `json:"username"`
	Password string `json:"password"`      // a $6$ hash once parsed
	TLS      bool   `json:"tls,omitempty"` // HTTPS ("ip http secure-server")
	// system area (mgmt.go): more users, privilege levels, access classes, VRF
	Privilege    int       `json:"privilege,omitempty"` // of Username: 1-15, 0 means 15
	View         string    `json:"view,omitempty"`      // of Username: its parser view (roles.go)
	Users        []WebUser `json:"users,omitempty"`
	AccessClass  string    `json:"access_class,omitempty"`      // ip http access-class ACL
	AccessClass6 string    `json:"ipv6_access_class,omitempty"` // ip http access-class ipv6 ACL
	VRF          string    `json:"vrf,omitempty"`               // ip http vrf NAME: listen in that VRF
	VRFs         []string  `json:"vrfs,omitempty"`              // several VRFs, or "default" (svc_vrf.go)
	TrustPoint   string    `json:"trustpoint,omitempty"`        // ip http secure-trustpoint NAME (pki.go)
}

func loadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := configFromFile(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// parseConfig decodes and validates a configuration, applying defaults.
func parseConfig(data []byte) (*Config, error) {
	var c Config
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	c.settleUsers()    // web_users.go
	c.settleSSHUsers() // ssh_users.go
	c.settleStaticLeaks()
	c.numberVRFs(nil) // by position; the running router puts in its own (vrf_number.go)
	var err error
	c.routerID, err = netip.ParseAddr(c.RouterID)
	if err != nil || !c.routerID.Is4() {
		return nil, fmt.Errorf("router_id must be an IPv4 address, got %q", c.RouterID)
	}
	if err := c.normalizePPPoE(); err != nil {
		return nil, err
	}
	if err := c.validateVPP(); err != nil {
		return nil, err
	}
	if err := c.ConfigMgmt.validate(); err != nil { // configuration management (cfgmgmt.go)
		return nil, err
	}
	if err := validateMPLSBGP(&c); err != nil { // mpls_bgp.go
		return nil, err
	}
	if m := c.MPLS; m != nil {
		if err := m.validate(); err != nil {
			return nil, err
		}
		if err := m.SessionProtection.validate(&c); err != nil { // ldp_protect.go
			return nil, err
		}
		if err := m.LabelAlloc.validate(&c); err != nil { // ldp_label.go
			return nil, err
		}
		for _, ic := range c.Interfaces {
			if ic.VRF != "" && slices.Contains(m.Interfaces, ic.Name) {
				return nil, fmt.Errorf("mpls interface %s is in vrf %s: MPLS runs on default table interfaces only", ic.Name, ic.VRF)
			}
		}
	}
	if _, _, err := net.SplitHostPort(c.API); err == nil && !isSocketPath(c.API) {
		// HOST:PORT from before the API moved to a socket: start anyway, on the default
		// socket, so that an upgraded router keeps its CLI. run() warns.
		c.apiWasTCP, c.API = c.API, ""
	}
	if c.API == "" {
		c.API = defaultAPISocket
	}
	if err := validAPISocket(c.API); err != nil {
		return nil, err
	}
	if c.InstallRoutes == nil {
		t := true
		c.InstallRoutes = &t
	}
	if b := c.BGP; b != nil {
		if b.ASN == 0 {
			return nil, fmt.Errorf("bgp.asn is required")
		}
		if b.Listen == "" {
			b.Listen = ":179"
		}
		if b.HoldTime == 0 {
			b.HoldTime = 90
		}
		if b.ConnectRetry == 0 {
			b.ConnectRetry = 5
		}
		if err := b.settleActivation(); err != nil { // address-family activation (bgp_af.go)
			return nil, err
		}
	}
	if err := c.settleVRFGroups(); err != nil { // activation in VRFs (bgp_vrfgroup.go)
		return nil, err
	}
	if err := c.settleAFPolicy(); err != nil { // filters per address family (bgp_afpolicy.go)
		return nil, err
	}
	if err := c.settleBGPAFOptions(); err != nil { // bgp_afopts.go
		return nil, err
	}
	if o := c.OSPF; o != nil {
		if err := validateOSPFBase(o); err != nil {
			return nil, err
		}
	}
	if c.EVPN != nil && c.BGP == nil && c.vxlanEVPN() {
		return nil, fmt.Errorf("evpn requires bgp")
	}
	if err := c.validateIRB(); err != nil { // EVPN gateways (evpn_irb_config.go)
		return nil, err
	}
	if err := c.validateMobility(); err != nil { // moving and static MACs (evpn_mobility.go)
		return nil, err
	}
	if err := c.validateEVPNInstances(); err != nil { // EVPN over MPLS (evpn_mpls_config.go)
		return nil, err
	}
	if err := c.validateMultisite(); err != nil { // evpn_multisite_config.go
		return nil, err
	}
	if err := c.validateMH(); err != nil { // EVPN multihoming (evpn_mh_config.go)
		return nil, err
	}
	if err := c.validateBGP(); err != nil {
		return nil, err
	}
	if c.BFD != nil {
		if err := validateBFD(c.BFD); err != nil {
			return nil, err
		}
		for _, p := range c.BFD.Peers {
			if p.VRF != "" && !slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == p.VRF }) {
				return nil, fmt.Errorf("bfd peer %s: vrf %s is not defined", p.Address, p.VRF)
			}
		}
	}
	{
		l2 := c.L2
		if l2 == nil {
			l2 = &L2Config{} // still checks vlanN / bgN interfaces
		}
		if err := l2.validate(&c); err != nil {
			return nil, fmt.Errorf("l2: %w", err)
		}
	}
	if err := c.sshPasswordPolicy(); err != nil { // system area (login.go): before the secrets are hashed
		return nil, err
	}
	if err := checkSSHUsers(c.SSHUsers); err != nil { // ssh_users.go
		return nil, fmt.Errorf("ssh: %w", err)
	}
	if c.SSH != nil {
		if err := c.SSH.validate(); err != nil {
			return nil, fmt.Errorf("ssh: %w", err)
		}
	}
	for _, in := range c.pimInstances() {
		if err := c.validatePIM(in); err != nil {
			return nil, err
		}
	}
	if err := c.validatePIM6(); err != nil {
		return nil, err
	}
	if err := c.settleOSPFv3(); err != nil { // router ospfv3 (ospfv3_config.go)
		return nil, err
	}
	if err := c.validateOSPF6(); err != nil {
		return nil, err
	}
	if err := c.validateISISRedist(); err != nil { // protocols area (isis_redist.go)
		return nil, err
	}
	if c.ISIS != nil {
		if err := c.ISIS.FastReroute.validate(&c, "isis"); err != nil { // igp_frr.go
			return nil, fmt.Errorf("isis: %w", err)
		}
	}
	if err := c.validateISISLevels(); err != nil { // isis_levels.go
		return nil, err
	}
	if err := c.validateISIS(); err != nil {
		return nil, err
	}
	if err := c.validateRIP(); err != nil { // rip_config.go
		return nil, err
	}
	if err := c.validateEIGRP(); err != nil { // eigrp_config.go
		return nil, err
	}
	if err := c.validateBabel(); err != nil { // babel_config.go
		return nil, err
	}
	if err := c.validateServices(); err != nil {
		return nil, err
	}
	if err := c.validateFlexAlgo(); err != nil { // flexalgo_config.go
		return nil, err
	}
	if err := c.validateSR(); err != nil { // segment routing (sr_config.go)
		return nil, err
	}
	if err := c.validateTE(); err != nil { // traffic engineering (te_config.go)
		return nil, err
	}
	if err := c.validateVRFs(); err != nil {
		return nil, err
	}
	if err := c.validateMVPN(); err != nil {
		return nil, err
	}
	if err := c.validateWGMesh(); err != nil {
		return nil, err
	}
	if err := validateL2VPNXDP(&c); err != nil {
		return nil, err
	}
	if err := c.validateL2VPN(); err != nil {
		return nil, err
	}
	if err := c.validateMTU(); err != nil {
		return nil, err
	}
	if err := c.validateVPC(); err != nil { // mlag_config.go
		return nil, err
	}
	if err := c.validatePolicy(); err != nil {
		return nil, err
	}
	if err := validateMacros(&c); err != nil { // climacro.go
		return nil, err
	}
	if err := c.validatePTP(); err != nil { // ptp_config.go
		return nil, err
	}
	if err := c.validateSystem(); err != nil { // system area (system.go)
		return nil, err
	}
	if err := c.validateMonitoring(); err != nil { // monitoring (snmp_config.go, flow_config.go, metrics.go)
		return nil, err
	}
	if err := validateAAA(&c); err != nil { // AAA area: aaa, ip ssh server vrf (aaa_config.go)
		return nil, err
	}
	return &c, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// validateServices checks the home-router sections without touching the system.
func (c *Config) validateServices() error {
	switch c.InterfaceNaming {
	case "", namingLinux, namingCisco:
	default:
		return fmt.Errorf("interface_naming must be cisco or linux, got %q", c.InterfaceNaming)
	}
	if err := validateMAPDomains(c); err != nil {
		return err
	}
	if err := validateGeneralPrefixes(c); err != nil {
		return err
	}
	if err := validateGRE(c); err != nil {
		return err
	}
	if err := validateTCPMSS(c); err != nil { // tunnels area (tcp_mss.go)
		return err
	}
	if err := validateIGPOptions(c); err != nil { // protocols area (igp_policy.go)
		return err
	}
	if err := validateLinkState(c); err != nil { // bgp_ls.go
		return err
	}
	if err := validateIGPGR(c); err != nil { // IGP graceful restart (igp_gr.go)
		return err
	}
	if err := validateKeyChains(c.KeyChains); err != nil { // protocols area (keychain.go)
		return err
	}
	if err := validateSRv6(c); err != nil { // srv6_config.go
		return err
	}
	if err := validateOSPFKeyChains(c); err != nil { // ospf_keychain.go
		return err
	}
	if err := c.validateVRFIGPs(); err != nil { // IGP instances in VRFs (igp_vrf.go)
		return err
	}
	if err := validateQoS(c); err != nil { // QoS area (qos_config.go)
		return err
	}
	if err := validateWireGuard(c); err != nil {
		return err
	}
	if err := validateWGUnderlay(c); err != nil { // wg_underlay.go
		return err
	}
	if err := c.validatePWEthers(); err != nil {
		return err
	}
	if err := c.validateLoopbacks(); err != nil {
		return err
	}
	if err := c.validateIfaceSettings(); err != nil { // interfaces area (iface_config.go)
		return err
	}
	for i, ic := range c.Interfaces {
		if err := validIfname(ic.Name); err != nil {
			return fmt.Errorf("interfaces[%d]: %w", i, err)
		}
		if _, _, sub := subInterface(ic.Name); !sub && ic.VLANID != 0 {
			return fmt.Errorf("interface %s: encapsulation dot1q only applies to a subinterface (name.VLAN)", ic.Name)
		}
		if ic.VLANID < 0 || ic.VLANID > 4094 {
			return fmt.Errorf("interface %s: dot1q VLAN %d out of range 1-4094", ic.Name, ic.VLANID)
		}
		if parent, v, sub := subInterface(ic.Name); sub {
			if v < 1 && ic.VLANID == 0 || v > 4094 {
				return fmt.Errorf("interface %s: subinterface VLAN must be 1-4094", ic.Name)
			}
			if sviRE.MatchString(parent) {
				return fmt.Errorf("interface %s: a VLAN interface cannot have subinterfaces", ic.Name)
			}
			if p := c.L2.port(parent); p != nil && (p.isSwitchport() || p.BridgeGroup != 0 || p.ChannelGroup != 0) {
				return fmt.Errorf("interface %s: %s is a switch/bridge/channel port; a subinterface needs a routed port", ic.Name, parent)
			}
		}
		if _, err := netip.ParseAddr(ic.Name); err == nil && len(ic.Addresses) > 0 {
			return fmt.Errorf("interface %s: addresses need an interface name, not an address", ic.Name)
		}
		for _, a := range ic.Addresses {
			if _, err := netip.ParsePrefix(a); err != nil {
				return fmt.Errorf("interface %s: bad address %q", ic.Name, a)
			}
		}
	}
	for i, sr := range c.StaticRoutes {
		if err := sr.check(); err != nil {
			return fmt.Errorf("static_routes[%d]: %w", i, err)
		}
	}
	if err := validateAddressLists(c); err != nil { // firewall: address lists (addrlist.go)
		return err
	}
	if err := bindObjectGroups(c); err != nil { // firewall: object groups
		return err
	}
	// nat: the VRFs NAT statements name (nat_vrf.go)
	bindNATVRFs(c)
	if err := c.validateRoles(); err != nil { // parser views, privilege levels (roles.go)
		return err
	}
	if err := validateRouting(c); err != nil { // routing area (routing.go)
		return err
	}
	if err := validateHA(c); err != nil { // multi-WAN and HA (vrrp.go, mwan.go)
		return err
	}
	if c.Firewall != nil {
		c.Firewall.l2Ports = l2FilterPorts(c) // port access lists (fw_bridge.go)
		if _, err := compileFirewallWithDHCP6(c.Firewall, c.DHCP6); err != nil {
			return fmt.Errorf("firewall: %w", err)
		}
		if _, err := planNAT64(c); err != nil {
			return err
		}
		if g := c.Firewall.CGN; g != nil && reflect.DeepEqual(*g, CGNConfig{}) {
			c.Firewall.CGN = nil // every line of it was removed
		}
		if _, err := planCGN(c); err != nil { // carrier-grade NAT (cgnat.go)
			return err
		}
	}
	if err := c.Conntrack.validate(); err != nil {
		return err
	}
	if err := c.EventManager.validate(); err != nil { // monitoring: event manager (eem.go)
		return err
	}
	if err := validatePortSecurity(c); err != nil { // layer 2: port security (portsec.go)
		return err
	}
	if err := validateSubscribers(c); err != nil { // subscriber_config.go
		return err
	}
	if err := validateDot1x(c); err != nil { // layer 2: port access control (dot1x_config.go)
		return err
	}
	if err := validateSupplicant(c); err != nil { // dot1x_supp_config.go
		return err
	}
	if err := validateMACsec(c); err != nil { // macsec_config.go
		return err
	}
	if err := validateMonitor(c); err != nil { // layer 2: port mirroring (span.go)
		return err
	}
	if c.CDP != nil && c.CDP.empty() { // a line that states a default
		c.CDP = nil
	}
	if err := c.CDP.validate(); err != nil {
		return err
	}
	if err := c.UDLD.validate(); err != nil {
		return err
	}
	if c.ERPS != nil && c.ERPS.settle() {
		c.ERPS = nil
	}
	if err := c.ERPS.validate(c); err != nil {
		return err
	}
	if c.LinkOAM != nil && c.LinkOAM.settle() {
		c.LinkOAM = nil
	}
	if err := c.LinkOAM.validate(); err != nil {
		return err
	}
	if c.CFM != nil && c.CFM.empty() {
		c.CFM = nil
	}
	if err := c.CFM.validate(c); err != nil { // Ethernet OAM (cfm.go)
		return err
	}
	if err := validateStorm(c); err != nil { // layer 2: storm control (storm.go)
		return err
	}
	if err := c.ErrDisable.validate(); err != nil { // layer 2: err-disabled ports (errdisable.go)
		return err
	}
	if err := validateLANGuard(c); err != nil { // layer 2: LAN guard (languard_config.go)
		return err
	}
	if err := c.SFlow.validate(c); err != nil { // monitoring: sFlow (sflow.go)
		return err
	}
	if err := validateNBAR(c); err != nil { // application recognition (nbar_config.go)
		return err
	}
	if err := validateUTD(c); err != nil { // intrusion detection (utd_config.go)
		return err
	}
	if err := c.History.validate(); err != nil { // monitoring: history graphs (history.go)
		return err
	}
	if err := c.CallHome.validate(); err != nil { // monitoring: alerts (callhome.go)
		return err
	}
	if err := c.LISP.validate(c); err != nil { // lisp_config.go
		return err
	}
	if err := c.Netconf.validate(); err != nil { // management: NETCONF (netconf.go)
		return err
	}
	if err := c.validateGNMI(); err != nil { // management: gNMI (gnmi.go)
		return err
	}
	settlePortMap(c) // ios_portmap.go
	if err := c.PortMap.validate(); err != nil {
		return err
	}
	if err := c.validateTelemetry(); err != nil { // management: model-driven telemetry (telemetry.go)
		return err
	}
	if err := c.TFTPServer.validate(c); err != nil {
		return err
	}
	if err := validateSysctls(c.Sysctls); err != nil { // sysctl.go
		return err
	}
	if err := validatePKI(c); err != nil { // pki.go
		return err
	}
	if err := validateIPsec(c); err != nil { // ipsec_config.go
		return err
	}
	if err := validatePPPServer(c); err != nil { // pppoe_server.go
		return err
	}
	if err := validateVPDN(c); err != nil { // vpdn.go
		return err
	}
	if err := validateUDPForward(c); err != nil { // udp_forward.go
		return err
	}
	if c.DHCP6 != nil {
		if err := c.DHCP6.validate(c); err != nil {
			return fmt.Errorf("dhcp6: %w", err)
		}
	}
	if c.DHCP != nil {
		if err := c.DHCP.validate(c); err != nil {
			return fmt.Errorf("dhcp: %w", err)
		}
	}
	if c.DHCPRelay != nil {
		if err := c.DHCPRelay.validate(c); err != nil {
			return fmt.Errorf("dhcp relay: %w", err)
		}
	}
	if err := c.RA.validate(); err != nil {
		return fmt.Errorf("ra: %w", err)
	}
	if w := c.WAN; w != nil {
		for _, p := range c.PPPoE {
			if p.Role == "client" && w.Interface == p.Device {
				if !p.IPv6 || !w.DHCPv6PD || (w.Mode != "" && w.Mode != "none" && w.Mode != "pppoe") {
					return fmt.Errorf("wan: PPPoE requires IPv6 and DHCPv6 PD without DHCPv4")
				}
				w.Mode = "pppoe"
				w.pppParent = p.Interface
				w.rejectDNS = p.RejectDNS
			}
		}
		if err := w.validate(); err != nil {
			return fmt.Errorf("wan: %w", err)
		}
	}
	if err := validateMDNS(c); err != nil {
		return fmt.Errorf("mdns: %w", err)
	}
	if d := c.DNS; d != nil {
		if err := d.validate(); err != nil {
			return fmt.Errorf("dns: %w", err)
		}
	}
	if err := validateDNS(c); err != nil {
		return err
	}
	if w := c.Web; w != nil {
		if w.Listen == "" {
			return fmt.Errorf("web: no listen address (ip http server ADDR:PORT)")
		}
		host, _, err := net.SplitHostPort(w.Listen)
		if err != nil {
			return fmt.Errorf("web.listen: %w", err)
		}
		// Off loopback a password is required. On loopback one is too, but a
		// configuration without it from older versions still loads: the web UI then
		// refuses every request (webAuth) instead of the router refusing to start.
		if a, err := netip.ParseAddr(host); (err != nil || !a.IsLoopback()) && w.Password == "" {
			return fmt.Errorf("web: a password is required when listening on %s", w.Listen)
		}
		if err := w.hashPassword(c); err != nil {
			return err
		}
		if w.Username == "" {
			w.Username = "admin"
		}
		if err := w.validateUsers(c); err != nil { // system area (mgmt.go)
			return err
		}
	}
	if err := c.validateIdleUsers(); err != nil { // web_users.go
		return err
	}
	// a WAN, DHCP or a firewall make it a home router, which forwards unless told not to
	implied := c.WAN != nil || c.DHCP != nil || c.DHCP6 != nil || c.Firewall != nil
	if c.IPForwarding == nil {
		c.IPForwarding, c.ForwardingImplied = &implied, true
	} else if *c.IPForwarding != implied {
		c.ForwardingImplied = false // edited in the JSON form next to the default
	}
	return nil
}

// hashPassword checks and hashes the password of the first user.
func (w *WebConfig) hashPassword(c *Config) error {
	if strings.ContainsAny(w.Password, "\r\n") {
		return fmt.Errorf("web: the password must be one line")
	}
	if w.Password != "" && w.Password != redacted && !strings.HasPrefix(w.Password, "$6$") {
		if err := c.passwordPolicy("username "+w.Username, w.Password); err != nil { // system area (login.go)
			return err
		}
		h, err := hashSecret(w.Password)
		if err != nil {
			return err
		}
		w.Password = h // stored and shown as a hash, as IOS does with "secret"
	}
	return nil
}

// validatePolicy compiles the routing policy and checks every reference to it.
func (c *Config) validatePolicy() error {
	var asn uint32
	if c.BGP != nil {
		asn = c.BGP.ASN
	}
	p, err := compilePolicy(c.Policy, asn)
	if err != nil {
		return err
	}
	c.policy = p
	if err := c.validateFilterLists(p); err != nil { // bgp_filterlist.go
		return err
	}
	rm := func(where, name string) error {
		if _, ok := p.rm[name]; name != "" && !ok {
			return fmt.Errorf("%s: route-map %q is not defined", where, name)
		}
		if why := pbrOnlyClause(c.Policy, name); why != "" { // routing: pbr.go
			return fmt.Errorf("%s: route-map %q: %s", where, name, why)
		}
		return nil
	}
	pl := func(where, name string) error {
		_, a := p.pl[name]
		_, b := p.pl6[name]
		if name != "" && !a && !b {
			return fmt.Errorf("%s: prefix-list %q is not defined", where, name)
		}
		return nil
	}
	for _, v := range c.VRFs {
		if err := rm("vrf "+v.Name+" import map", v.ImportMap); err != nil {
			return err
		}
		if err := rm("vrf "+v.Name+" export map", v.ExportMap); err != nil {
			return err
		}
		if v.BGP != nil {
			for _, n := range v.BGP.Neighbors {
				w := "vrf " + v.Name + " neighbor " + n.Address
				if err := checkNeighborFilters(w, n, rm, pl); err != nil {
					return err
				}
			}
			for _, name := range sortedKeys(v.BGP.PeerGroups) { // bgp_vrfgroup.go
				if err := checkNeighborFilters("vrf "+v.Name+" peer-group "+name, v.BGP.PeerGroups[name], rm, pl); err != nil {
					return err
				}
			}
			for _, name := range v.BGP.NetworkRouteMap {
				if err := rm("vrf "+v.Name+" network", name); err != nil {
					return err
				}
			}
			for _, name := range v.BGP.RedistRouteMap {
				if err := rm("vrf "+v.Name+" redistribute", name); err != nil {
					return err
				}
			}
		}
	}
	if err := c.checkAFOptionMaps(rm); err != nil { // bgp_afopts.go
		return err
	}
	if c.BGP == nil {
		return nil
	}
	for _, g := range c.BGP.PeerGroups {
		if err := checkNeighborFilters("peer-group", g, rm, pl); err != nil {
			return err
		}
	}
	for _, n := range c.BGP.Neighbors {
		n = c.BGP.effective(n)
		w := "neighbor " + n.Address
		if err := checkNeighborFilters(w, n, rm, pl); err != nil {
			return err
		}
		if n.AdvertiseMap != "" || n.ConditionMap != "" || n.ConditionType != "" {
			if n.AdvertiseMap == "" || n.ConditionMap == "" || (n.ConditionType != "exist" && n.ConditionType != "non-exist") {
				return fmt.Errorf("%s: advertise-map needs an advertise map, exist-map or non-exist-map, and a condition map", w)
			}
			for _, err := range []error{rm(w+" advertise-map", n.AdvertiseMap), rm(w+" "+n.ConditionType+"-map", n.ConditionMap)} {
				if err != nil {
					return err
				}
			}
		}
		for _, t := range n.NoSendCommunity {
			if t != "standard" && t != "extended" && t != "large" {
				return fmt.Errorf("%s: no_send_community must be standard, extended or large", w)
			}
		}
	}
	if err := c.BGP.validateConfed(); err != nil {
		return err
	}
	if c.BGP.Dampening != nil {
		if err := c.BGP.Dampening.validate(); err != nil {
			return err
		}
	}
	for _, s := range c.BGP.MulticastNetworks {
		if _, err := netip.ParsePrefix(s); err != nil {
			return fmt.Errorf("bad multicast network %q", s)
		}
	}
	for pfx, name := range c.BGP.NetworkRouteMap {
		if !contains(c.BGP.Networks, pfx) {
			return fmt.Errorf("network %s route-map: no such network statement", pfx)
		}
		if err := rm("network "+pfx, name); err != nil {
			return err
		}
	}
	// routing: route-maps that were not checked at all (existence, packet-only clauses)
	for _, ag := range c.BGP.Aggregates {
		if err := rm("aggregate-address "+ag.Prefix, ag.RouteMap); err != nil {
			return err
		}
	}
	for _, n := range c.BGP.Neighbors {
		if err := rm("neighbor "+n.Address+" default-originate", c.BGP.effective(n).DefaultOriginateMap); err != nil {
			return err
		}
	}
	for proto, name := range c.BGP.RedistRouteMap {
		if !contains(c.BGP.Redistribute, proto) {
			return fmt.Errorf("redistribute %s route-map: protocol is not redistributed", proto)
		}
		if err := rm("redistribute "+proto, name); err != nil {
			return err
		}
	}
	return nil
}

// validateOSPFBase sets the defaults of an OSPF instance and checks its areas,
// neighbors and interfaces (the default instance and those in VRFs).
func validateOSPFBase(o *OSPFConfig) error {
	if o.Area == "" {
		o.Area = "0.0.0.0"
	}
	if o.HelloInterval == 0 {
		o.HelloInterval = 10
	}
	if o.DeadInterval == 0 {
		o.DeadInterval = 4 * o.HelloInterval
	}
	if err := o.validateAreas(); err != nil {
		return err
	}
	if err := o.OSPF2Options.validate(); err != nil { // ospf2_opts.go
		return err
	}
	if err := o.validateNeighbors(); err != nil { // ospf_p2mp.go
		return err
	}
	for i := range o.Interfaces {
		oi := &o.Interfaces[i]
		if oi.Area == o.Area {
			oi.Area = "" // canonical: the default area is not repeated
		} else if oi.Area != "" {
			if a, err := netip.ParseAddr(oi.Area); err != nil || !a.Is4() {
				return fmt.Errorf("ospf interface %s: bad area %q", oi.Name, oi.Area)
			}
		}
		if err := oi.Auth.validate("ospf interface " + oi.Name); err != nil {
			return err
		}
		if oi.HelloInterval < 0 || oi.HelloInterval > 65535 || oi.DeadInterval < 0 || (oi.DeadInterval > 0 && oi.DeadInterval <= oi.HelloInterval && oi.HelloInterval > 0) {
			return fmt.Errorf("ospf interface %s: dead interval must exceed the hello interval", oi.Name)
		}
		if err := oi.validateTimers(); err != nil { // ospf_ifopts.go
			return err
		}
		if o.Interfaces[i].Network == "broadcast" {
			o.Interfaces[i].Network = "" // the default; one canonical form for JSON and IOS
		}
	}
	return nil
}

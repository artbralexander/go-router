package main

// The UPnP services of the Internet Gateway Device, versions 1 and 2: their actions and
// variables (from which the descriptions are made), the SOAP codec, and what each action
// does. A control point sees and changes its own host's mappings only, whatever address
// it names.

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// igdService is a service: its actions, and the variables its arguments are of.
type igdService struct {
	kind    string
	id      string
	path    string // names its URLs
	fixed   bool   // version 1 in both versions of the device
	actions []igdAction
	vars    []igdVar
}

func (s *igdService) urn(version int) string {
	if s.fixed {
		version = 1
	}
	return fmt.Sprintf("%s%s:%d", upnpService, s.kind, version)
}

// igdAction has its arguments as "NewExternalPort=ExternalNetworkPort", name and variable.
type igdAction struct {
	name    string
	v2      bool // only in version 2
	in, out []string
	run     func(x *igdCall) error
}

type igdVar struct {
	name, typ string
	evented   bool
	values    []string
}

// igdCall is one action a control point runs.
type igdCall struct {
	h   *igdHost
	arg map[string]string
	out map[string]string
}

// igdHost is what the actions work on: the engine, for the host that asks.
type igdHost struct {
	eng     *pmEngine
	set     *pmSettings
	peer    pmPeer
	uuid    string
	version int
	up      time.Duration                         // since the outside address is there
	traffic func(iface string) (rx, tx [2]uint64) // bytes, packets
}

// upnpError is a UPnP error code with its text.
type upnpError struct {
	code int
	text string
}

func (e upnpError) Error() string { return e.text }

var (
	upInvalidAction = upnpError{401, "Invalid Action"}
	upInvalidArgs   = upnpError{402, "Invalid Args"}
	upFailed        = upnpError{501, "Action Failed"}
	upNotAuthorized = upnpError{606, "Action not authorized"}
)

func (x *igdCall) port(name string) (uint16, error) {
	n, err := strconv.ParseUint(x.arg[name], 10, 16)
	if err != nil {
		return 0, upInvalidArgs
	}
	return uint16(n), nil
}

func (x *igdCall) proto(name string) (uint8, error) {
	switch strings.ToUpper(x.arg[name]) {
	case "TCP", "6":
		return 6, nil
	case "UDP", "17":
		return 17, nil
	}
	return 0, upInvalidArgs
}

func (x *igdCall) lease(name string) (time.Duration, error) {
	if x.arg[name] == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(x.arg[name], 10, 32)
	if err != nil {
		return 0, upInvalidArgs
	}
	return time.Duration(n) * time.Second, nil
}

func (h *igdHost) outside() pmOutside {
	o, _, _ := h.eng.outside(h.peer.VRF)
	return o
}

func addrText(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// ---- Layer3Forwarding

var igdL3F = &igdService{kind: "Layer3Forwarding", id: "L3Forwarding1", path: "l3f", fixed: true,
	actions: []igdAction{
		{name: "SetDefaultConnectionService", in: []string{"NewDefaultConnectionService=DefaultConnectionService"},
			run: func(*igdCall) error { return upNotAuthorized }},
		{name: "GetDefaultConnectionService", out: []string{"NewDefaultConnectionService=DefaultConnectionService"},
			run: func(x *igdCall) error {
				x.out["NewDefaultConnectionService"] = x.h.defaultConn()
				return nil
			}},
	},
	vars: []igdVar{{name: "DefaultConnectionService", typ: "string", evented: true}}}

func (h *igdHost) defaultConn() string {
	return fmt.Sprintf("uuid:%s:%sWANConnectionDevice:%d,urn:upnp-org:serviceId:%s", igdUUID(h.uuid, 2), upnpDevice, h.version, igdIPConn.id)
}

// ---- WANCommonInterfaceConfig

func igdTraffic(name string, tx bool, packets int) igdAction {
	return igdAction{name: "Get" + name, out: []string{"New" + name + "=" + name}, run: func(x *igdCall) error {
		r, t := x.h.traffic(x.h.outside().Iface)
		if tx {
			r = t
		}
		x.out["New"+name] = strconv.FormatUint(r[packets]&0xffffffff, 10) // ui4: it wraps
		return nil
	}}
}

var igdCommon = &igdService{kind: "WANCommonInterfaceConfig", id: "WANCommonIFC1", path: "cif", fixed: true,
	actions: []igdAction{
		{name: "GetCommonLinkProperties", out: []string{"NewWANAccessType=WANAccessType", "NewLayer1UpstreamMaxBitRate=Layer1UpstreamMaxBitRate",
			"NewLayer1DownstreamMaxBitRate=Layer1DownstreamMaxBitRate", "NewPhysicalLinkStatus=PhysicalLinkStatus"},
			run: func(x *igdCall) error {
				x.out["NewWANAccessType"], x.out["NewPhysicalLinkStatus"] = "Ethernet", x.h.linkStatus()
				x.out["NewLayer1UpstreamMaxBitRate"], x.out["NewLayer1DownstreamMaxBitRate"] = "1000000000", "1000000000"
				return nil
			}},
		igdTraffic("TotalBytesSent", true, 0), igdTraffic("TotalBytesReceived", false, 0),
		igdTraffic("TotalPacketsSent", true, 1), igdTraffic("TotalPacketsReceived", false, 1),
	},
	vars: []igdVar{{name: "WANAccessType", typ: "string", values: []string{"DSL", "POTS", "Cable", "Ethernet"}},
		{name: "Layer1UpstreamMaxBitRate", typ: "ui4"}, {name: "Layer1DownstreamMaxBitRate", typ: "ui4"},
		{name: "PhysicalLinkStatus", typ: "string", evented: true, values: []string{"Up", "Down", "Initializing", "Unavailable"}},
		{name: "TotalBytesSent", typ: "ui4"}, {name: "TotalBytesReceived", typ: "ui4"},
		{name: "TotalPacketsSent", typ: "ui4"}, {name: "TotalPacketsReceived", typ: "ui4"}}}

func (h *igdHost) linkStatus() string {
	if h.outside().Addr.IsValid() {
		return "Up"
	}
	return "Down"
}

// ---- WANIPConnection

var (
	igdMapKey  = []string{"NewRemoteHost=RemoteHost", "NewExternalPort=ExternalPort", "NewProtocol=PortMappingProtocol"}
	igdMapVals = []string{"NewInternalPort=InternalPort", "NewInternalClient=InternalClient", "NewEnabled=PortMappingEnabled",
		"NewPortMappingDescription=PortMappingDescription", "NewLeaseDuration=PortMappingLeaseDuration"}
	igdRange = []string{"NewStartPort=ExternalPort", "NewEndPort=ExternalPort", "NewProtocol=PortMappingProtocol", "NewManage=A_ARG_TYPE_Manage"}
)

var igdIPConn = &igdService{kind: "WANIPConnection", id: "WANIPConn1", path: "ipc",
	actions: []igdAction{
		{name: "SetConnectionType", in: []string{"NewConnectionType=ConnectionType"}, run: func(*igdCall) error { return upNotAuthorized }},
		{name: "GetConnectionTypeInfo", out: []string{"NewConnectionType=ConnectionType", "NewPossibleConnectionTypes=PossibleConnectionTypes"},
			run: func(x *igdCall) error {
				x.out["NewConnectionType"], x.out["NewPossibleConnectionTypes"] = "IP_Routed", "IP_Routed"
				return nil
			}},
		{name: "RequestConnection", run: func(*igdCall) error { return nil }},
		{name: "ForceTermination", run: func(*igdCall) error { return upNotAuthorized }},
		{name: "GetStatusInfo", out: []string{"NewConnectionStatus=ConnectionStatus", "NewLastConnectionError=LastConnectionError", "NewUptime=Uptime"},
			run: func(x *igdCall) error {
				x.out["NewConnectionStatus"], x.out["NewLastConnectionError"] = x.h.connStatus(), "ERROR_NONE"
				x.out["NewUptime"] = strconv.FormatInt(int64(x.h.up/time.Second), 10)
				return nil
			}},
		{name: "GetNATRSIPStatus", out: []string{"NewRSIPAvailable=RSIPAvailable", "NewNATEnabled=NATEnabled"}, run: func(x *igdCall) error {
			x.out["NewRSIPAvailable"], x.out["NewNATEnabled"] = "0", "1"
			return nil
		}},
		{name: "GetGenericPortMappingEntry", in: []string{"NewPortMappingIndex=PortMappingNumberOfEntries"}, out: slices.Concat(igdMapKey, igdMapVals),
			run: func(x *igdCall) error {
				i, err := x.port("NewPortMappingIndex")
				if err != nil {
					return err
				}
				ms := x.h.own4()
				if int(i) >= len(ms) {
					return upnpError{713, "SpecifiedArrayIndexInvalid"}
				}
				x.entry(&ms[i])
				return nil
			}},
		{name: "GetSpecificPortMappingEntry", in: igdMapKey, out: igdMapVals, run: func(x *igdCall) error {
			m, err := x.find()
			if err != nil {
				return err
			}
			x.entry(m)
			return nil
		}},
		{name: "AddPortMapping", in: slices.Concat(igdMapKey, igdMapVals), run: func(x *igdCall) error { _, err := x.addMapping(true); return err }},
		{name: "AddAnyPortMapping", v2: true, in: slices.Concat(igdMapKey, igdMapVals), out: []string{"NewReservedPort=ExternalPort"},
			run: func(x *igdCall) error {
				port, err := x.addMapping(false)
				x.out["NewReservedPort"] = strconv.Itoa(int(port))
				return err
			}},
		{name: "DeletePortMapping", in: igdMapKey, run: func(x *igdCall) error {
			m, err := x.find()
			if err != nil {
				return err
			}
			// the host itself asks, over TCP: a nonce protects against others only
			_, err = x.h.eng.remove(x.h.peer, m.Nonce, func(y *pmMapping) bool { return !y.v6() && y.Proto == m.Proto && y.Outside == m.Outside })
			return igdError(err)
		}},
		{name: "DeletePortMappingRange", v2: true, in: igdRange, run: func(x *igdCall) error {
			lo, hi, proto, err := x.portRange()
			if err != nil {
				return err
			}
			n := 0
			for _, m := range x.h.own4() {
				if m.Proto == proto && m.Outside >= lo && m.Outside <= hi {
					k, err := x.h.eng.remove(x.h.peer, m.Nonce, func(y *pmMapping) bool { return !y.v6() && y.Proto == proto && y.Outside == m.Outside })
					if err != nil {
						return igdError(err)
					}
					n += k
				}
			}
			if n == 0 {
				return upnpError{730, "PortMappingNotFound"}
			}
			return nil
		}},
		{name: "GetListOfPortMappings", v2: true, in: append(slices.Clone(igdRange), "NewNumberOfPorts=PortMappingNumberOfEntries"),
			out: []string{"NewPortListing=A_ARG_TYPE_PortListing"}, run: (*igdCall).list},
		{name: "GetExternalIPAddress", out: []string{"NewExternalIPAddress=ExternalIPAddress"}, run: func(x *igdCall) error {
			x.out["NewExternalIPAddress"] = addrText(x.h.eng.hostOutside(x.h.peer))
			return nil
		}},
	},
	vars: []igdVar{{name: "ConnectionType", typ: "string"},
		{name: "PossibleConnectionTypes", typ: "string", evented: true, values: []string{"Unconfigured", "IP_Routed", "IP_Bridged"}},
		{name: "ConnectionStatus", typ: "string", evented: true, values: []string{"Unconfigured", "Connecting", "Connected", "PendingDisconnect", "Disconnecting", "Disconnected"}},
		{name: "Uptime", typ: "ui4"}, {name: "LastConnectionError", typ: "string", values: []string{"ERROR_NONE", "ERROR_UNKNOWN"}},
		{name: "RSIPAvailable", typ: "boolean"}, {name: "NATEnabled", typ: "boolean"},
		{name: "ExternalIPAddress", typ: "string", evented: true}, {name: "PortMappingNumberOfEntries", typ: "ui2", evented: true},
		{name: "PortMappingEnabled", typ: "boolean"}, {name: "PortMappingLeaseDuration", typ: "ui4"}, {name: "RemoteHost", typ: "string"},
		{name: "ExternalPort", typ: "ui2"}, {name: "InternalPort", typ: "ui2"},
		{name: "PortMappingProtocol", typ: "string", values: []string{"TCP", "UDP"}},
		{name: "InternalClient", typ: "string"}, {name: "PortMappingDescription", typ: "string"},
		{name: "SystemUpdateID", typ: "ui4", evented: true}, {name: "A_ARG_TYPE_Manage", typ: "boolean"}, {name: "A_ARG_TYPE_PortListing", typ: "string"}}}

func (h *igdHost) connStatus() string {
	if h.outside().Addr.IsValid() {
		return "Connected"
	}
	return "Disconnected"
}

// own4 lists the host's IPv4 mappings.
func (h *igdHost) own4() []pmMapping {
	return slices.DeleteFunc(h.eng.of(h.peer), func(m pmMapping) bool { return m.v6() })
}

// remoteAny checks NewRemoteHost: port mappings are for every remote host.
func (x *igdCall) remoteAny() error {
	switch x.arg["NewRemoteHost"] {
	case "", "*", "0.0.0.0":
		return nil
	}
	return upnpError{726, "RemoteHostOnlySupportsWildcard"}
}

func (x *igdCall) find() (*pmMapping, error) {
	port, err := x.port("NewExternalPort")
	if err != nil {
		return nil, err
	}
	proto, err := x.proto("NewProtocol")
	if err != nil {
		return nil, err
	}
	if x.remoteAny() == nil {
		for _, m := range x.h.own4() {
			if m.Outside == port && m.Proto == proto {
				return &m, nil
			}
		}
	}
	return nil, upnpError{714, "NoSuchEntryInArray"}
}

func (x *igdCall) entry(m *pmMapping) {
	x.out["NewRemoteHost"], x.out["NewExternalPort"], x.out["NewProtocol"] = "", strconv.Itoa(int(m.Outside)), strings.ToUpper(pmProtoName(m.Proto))
	x.out["NewInternalPort"], x.out["NewInternalClient"], x.out["NewEnabled"] = strconv.Itoa(int(m.Port)), m.Host.String(), "1"
	x.out["NewPortMappingDescription"] = m.Desc
	x.out["NewLeaseDuration"] = strconv.FormatInt(int64(max(1, m.Expires.Sub(x.h.eng.now())/time.Second)), 10)
}

func (x *igdCall) addMapping(exact bool) (uint16, error) {
	if err := x.remoteAny(); err != nil {
		return 0, err
	}
	outside, err := x.port("NewExternalPort")
	if err != nil {
		return 0, err
	}
	port, err := x.port("NewInternalPort")
	if err != nil {
		return 0, err
	}
	proto, err := x.proto("NewProtocol")
	if err != nil {
		return 0, err
	}
	lease, err := x.lease("NewLeaseDuration")
	if err != nil {
		return 0, err
	}
	switch strings.ToLower(x.arg["NewEnabled"]) {
	case "1", "true", "yes", "":
	default:
		return 0, upFailed // a mapping that does nothing
	}
	if port == 0 {
		return 0, upnpError{732, "WildCardNotPermittedInIntPort"}
	}
	if outside == 0 && exact {
		return 0, upnpError{716, "WildCardNotPermittedInExtPort"}
	}
	if a, err := netip.ParseAddr(x.arg["NewInternalClient"]); err != nil || a != x.h.peer.Host {
		return 0, upNotAuthorized // ports to oneself only
	}
	m, err := x.h.eng.request(x.h.peer, pmRequest{Proto: proto, Port: port, Outside: outside, Exact: exact, Lease: lease, Source: "upnp",
		Desc: x.arg["NewPortMappingDescription"]})
	return m.Outside, igdError(err)
}

func (x *igdCall) portRange() (lo, hi uint16, proto uint8, err error) {
	if lo, err = x.port("NewStartPort"); err != nil {
		return
	}
	if hi, err = x.port("NewEndPort"); err != nil {
		return
	}
	if proto, err = x.proto("NewProtocol"); err == nil && lo > hi {
		err = upnpError{733, "InconsistentParameters"}
	}
	return
}

func (x *igdCall) list() error {
	lo, hi, proto, err := x.portRange()
	if err != nil {
		return err
	}
	most, err := x.port("NewNumberOfPorts")
	if err != nil {
		return err
	}
	var b strings.Builder
	b.WriteString(`<p:PortMappingList xmlns:p="urn:schemas-upnp-org:gw:WANIPConnection">`)
	n := 0
	for _, m := range x.h.own4() {
		if m.Proto != proto || m.Outside < lo || m.Outside > hi || most != 0 && n >= int(most) {
			continue
		}
		n++
		e := igdCall{h: x.h, out: map[string]string{}}
		e.entry(&m)
		b.WriteString("<p:PortMappingEntry>")
		for _, k := range []string{"NewRemoteHost", "NewExternalPort", "NewProtocol", "NewInternalPort", "NewInternalClient", "NewEnabled"} {
			fmt.Fprintf(&b, "<p:%s>%s</p:%s>", k, xmlText(e.out[k]), k)
		}
		fmt.Fprintf(&b, "<p:NewDescription>%s</p:NewDescription><p:NewLeaseTime>%s</p:NewLeaseTime></p:PortMappingEntry>",
			xmlText(e.out["NewPortMappingDescription"]), e.out["NewLeaseDuration"])
	}
	if n == 0 {
		return upnpError{730, "PortMappingNotFound"}
	}
	b.WriteString("</p:PortMappingList>")
	x.out["NewPortListing"] = b.String()
	return nil
}

// igdError translates a refusal of the engine.
func igdError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errPMConflict), errors.Is(err, errPMRouter), errors.Is(err, errPMForeign):
		return upnpError{718, "ConflictInMappingEntry"}
	case errors.Is(err, errPMShared):
		return upnpError{upFailed.code, upFailed.text + ": " + err.Error()}
	case errors.Is(err, errPMBlocks):
		return upnpError{upNotAuthorized.code, upNotAuthorized.text + ": " + err.Error()}
	case errors.Is(err, errPMHostLimit), errors.Is(err, errPMFull), errors.Is(err, errPMNoBlock):
		return upnpError{728, "NoPortMapsAvailable"}
	case errors.Is(err, errPMMissing):
		return upnpError{714, "NoSuchEntryInArray"}
	case errors.Is(err, errPMNoAddress), errors.Is(err, errPMKernel):
		return upFailed
	}
	return upNotAuthorized
}

// ---- WANIPv6FirewallControl

var igdFirewall6 = &igdService{kind: "WANIPv6FirewallControl", id: "WANIPv6Firewall1", path: "6fc", fixed: true,
	actions: []igdAction{
		{name: "GetFirewallStatus", out: []string{"FirewallEnabled=FirewallEnabled", "InboundPinholeAllowed=InboundPinholeAllowed"},
			run: func(x *igdCall) error {
				x.out["FirewallEnabled"], x.out["InboundPinholeAllowed"] = "1", "1"
				return nil
			}},
		{name: "GetOutboundPinholeTimeout", in: []string{"RemoteHost=A_ARG_TYPE_IPv6Address", "RemotePort=A_ARG_TYPE_Port", "InternalClient=A_ARG_TYPE_IPv6Address",
			"InternalPort=A_ARG_TYPE_Port", "Protocol=A_ARG_TYPE_Protocol"}, out: []string{"OutboundPinholeTimeout=A_ARG_TYPE_OutboundPinholeTimeout"},
			run: func(*igdCall) error { return upFailed }},
		{name: "AddPinhole", in: []string{"RemoteHost=A_ARG_TYPE_IPv6Address", "RemotePort=A_ARG_TYPE_Port", "InternalClient=A_ARG_TYPE_IPv6Address",
			"InternalPort=A_ARG_TYPE_Port", "Protocol=A_ARG_TYPE_Protocol", "LeaseTime=A_ARG_TYPE_LeaseTime"}, out: []string{"UniqueID=A_ARG_TYPE_UniqueID"},
			run: (*igdCall).addPinhole},
		{name: "UpdatePinhole", in: []string{"UniqueID=A_ARG_TYPE_UniqueID", "NewLeaseTime=A_ARG_TYPE_LeaseTime"}, run: func(x *igdCall) error {
			m, err := x.pinhole()
			if err != nil {
				return err
			}
			lease, err := x.lease("NewLeaseTime")
			if err != nil || lease <= 0 {
				return upInvalidArgs
			}
			_, err = x.h.eng.request(x.h.peer, pmRequest{Proto: m.Proto, Port: m.Port, Remote: m.Remote, Lease: lease, Source: "upnp"})
			return igdPinholeError(err)
		}},
		{name: "DeletePinhole", in: []string{"UniqueID=A_ARG_TYPE_UniqueID"}, run: func(x *igdCall) error {
			m, err := x.pinhole()
			if err != nil {
				return err
			}
			_, err = x.h.eng.remove(x.h.peer, m.Nonce, func(y *pmMapping) bool { return y.v6() && y.ID == m.ID })
			return igdPinholeError(err)
		}},
	},
	vars: []igdVar{{name: "FirewallEnabled", typ: "boolean", evented: true}, {name: "InboundPinholeAllowed", typ: "boolean", evented: true},
		{name: "A_ARG_TYPE_OutboundPinholeTimeout", typ: "ui4"}, {name: "A_ARG_TYPE_IPv6Address", typ: "string"}, {name: "A_ARG_TYPE_Port", typ: "ui2"},
		{name: "A_ARG_TYPE_Protocol", typ: "ui2"}, {name: "A_ARG_TYPE_LeaseTime", typ: "ui4"}, {name: "A_ARG_TYPE_UniqueID", typ: "ui2"}}}

func (x *igdCall) pinhole() (*pmMapping, error) {
	id, err := x.port("UniqueID")
	if err != nil {
		return nil, err
	}
	for _, m := range x.h.eng.of(x.h.peer) {
		if m.v6() && m.ID == id {
			return &m, nil
		}
	}
	return nil, upnpError{704, "NoSuchEntry"}
}

func (x *igdCall) addPinhole() error {
	remotePort, err := x.port("RemotePort")
	if err != nil {
		return err
	}
	port, err := x.port("InternalPort")
	if err != nil {
		return err
	}
	lease, err := x.lease("LeaseTime")
	if err != nil || lease <= 0 {
		return upInvalidArgs
	}
	if x.arg["Protocol"] == "65535" {
		return upnpError{707, "ProtocolWildcardingNotAllowed"}
	}
	proto, err := x.proto("Protocol")
	if err != nil {
		return upnpError{705, "ProtocolNotSupported"}
	}
	if port == 0 {
		return upnpError{706, "InternalPortWildcardingNotAllowed"}
	}
	if remotePort != 0 { // to open more than was asked would be worse than to refuse
		return upFailed
	}
	if a, err := netip.ParseAddr(x.arg["InternalClient"]); err != nil || a != x.h.peer.Host || !a.Is6() {
		return upNotAuthorized
	}
	var remote netip.Addr
	if s := x.arg["RemoteHost"]; s != "" && s != "*" {
		if remote, err = netip.ParseAddr(s); err != nil || !remote.Is6() || remote.Is4In6() || remote.Zone() != "" {
			return upInvalidArgs
		}
		if remote.IsUnspecified() {
			remote = netip.Addr{}
		}
	}
	m, err := x.h.eng.request(x.h.peer, pmRequest{Proto: proto, Port: port, Remote: remote, Lease: lease, Source: "upnp"})
	if err != nil {
		return igdPinholeError(err)
	}
	x.out["UniqueID"] = strconv.Itoa(int(m.ID))
	return nil
}

func igdPinholeError(err error) error {
	switch {
	case errors.Is(err, errPMHostLimit), errors.Is(err, errPMFull):
		return upnpError{701, "PinholeSpaceExhausted"}
	case errors.Is(err, errPMOff):
		return upnpError{703, "InboundPinholeNotAllowed"}
	}
	return igdError(err)
}

// ---------------------------------------------------------------- SOAP

const soapMaxBody = 16 << 10

// parseSOAP reads the action of a request: its name and arguments. Only what these
// services use is read: one element below Body with text elements below it.
func parseSOAP(b []byte) (action string, args map[string]string, err error) {
	defer recoverInput("soap request", &err)
	bad := errors.New("not a SOAP request")
	if len(b) > soapMaxBody {
		return "", nil, bad
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	// some old clients name another charset for what is ASCII
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil }
	args = map[string]string{}
	depth := 0
	var name string
	var text strings.Builder
	for tokens := 0; ; tokens++ {
		t, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, bad
		}
		if tokens > 500 {
			return "", nil, bad
		}
		switch t := t.(type) {
		case xml.Directive: // a document type has no place here
			return "", nil, bad
		case xml.StartElement:
			depth++
			switch depth {
			case 1:
				if t.Name.Local != "Envelope" {
					return "", nil, bad
				}
			case 2:
				if t.Name.Local != "Body" && t.Name.Local != "Header" {
					return "", nil, bad
				}
				name = t.Name.Local
			case 3:
				if name == "Body" {
					if action != "" {
						return "", nil, bad
					}
					action = t.Name.Local
				}
			case 4:
				if name == "Body" {
					text.Reset()
				}
			default:
				if depth > 8 || name == "Body" {
					return "", nil, bad
				}
			}
		case xml.CharData:
			if depth == 4 && name == "Body" {
				text.Write(t)
			}
		case xml.EndElement:
			if depth == 4 && name == "Body" {
				if len(args) >= 32 || text.Len() > 1024 {
					return "", nil, bad
				}
				if _, twice := args[t.Name.Local]; twice {
					return "", nil, bad
				}
				args[t.Name.Local] = strings.TrimSpace(text.String())
			}
			depth--
		}
	}
	if action == "" {
		return "", nil, bad
	}
	return action, args, nil
}

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

const (
	xmlHead  = "<?xml version=\"1.0\"?>\r\n"
	soapHead = xmlHead + `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>`
	soapTail = "</s:Body></s:Envelope>\r\n"
)

func soapFault(e upnpError) string {
	return soapHead + `<s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">` +
		fmt.Sprintf("<errorCode>%d</errorCode><errorDescription>%s</errorDescription>", e.code, xmlText(e.text)) + "</UPnPError></detail></s:Fault>" + soapTail
}

// soapCall runs the action of a request on a service. header is SOAPACTION.
func (h *igdHost) soapCall(s *igdService, header string, body []byte) (status int, answer string) {
	fault := func(e upnpError) (int, string) { return 500, soapFault(e) }
	urn, want, ok := strings.Cut(strings.Trim(strings.TrimSpace(header), `"`), "#")
	base, ver, isURN := cutVersion(urn)
	mine, top, _ := cutVersion(s.urn(h.version))
	if !ok || !isURN || base != mine || ver > top {
		return fault(upInvalidAction)
	}
	name, args, err := parseSOAP(body)
	if err != nil {
		return fault(upInvalidArgs)
	}
	i := slices.IndexFunc(s.actions, func(a igdAction) bool { return a.name == name })
	if name != want || i < 0 || s.actions[i].v2 && h.version < 2 {
		return fault(upInvalidAction)
	}
	a := s.actions[i]
	x := &igdCall{h: h, arg: args, out: map[string]string{}}
	for _, p := range a.in {
		n, _, _ := strings.Cut(p, "=")
		if _, ok := args[n]; !ok && n != "NewRemoteHost" && n != "NewPortMappingDescription" && n != "NewLeaseDuration" && n != "NewEnabled" {
			return fault(upInvalidArgs)
		}
	}
	if err := a.run(x); err != nil {
		var ue upnpError
		if !errors.As(err, &ue) {
			ue = upFailed
		}
		return fault(ue)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s<u:%sResponse xmlns:u=%q>", soapHead, a.name, urn)
	for _, p := range a.out {
		n, _, _ := strings.Cut(p, "=")
		fmt.Fprintf(&b, "<%s>%s</%s>", n, xmlText(x.out[n]), n)
	}
	fmt.Fprintf(&b, "</u:%sResponse>%s", a.name, soapTail)
	return 200, b.String()
}

// ---------------------------------------------------------------- descriptions

// describe is the device description.
func (h *igdHost) describe(pinholes bool) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s<root xmlns=\"urn:schemas-upnp-org:device-1-0\"><specVersion><major>1</major><minor>%d</minor></specVersion>", xmlHead, h.version-1)
	root := igdTree(h.version, pinholes)
	var dev func(d *igdDevice)
	dev = func(d *igdDevice) {
		fmt.Fprintf(&b, "<device><deviceType>%s%s:%d</deviceType><friendlyName>%s</friendlyName><manufacturer>bgprouter</manufacturer>"+
			"<modelDescription>Internet gateway</modelDescription><modelName>bgprouter</modelName><UDN>uuid:%s</UDN><serviceList>",
			upnpDevice, d.kind, h.version, map[int]string{0: "bgprouter", 1: "WAN", 2: "WAN connection"}[d.n], igdUUID(h.uuid, d.n))
		for _, s := range d.services {
			fmt.Fprintf(&b, "<service><serviceType>%s</serviceType><serviceId>urn:upnp-org:serviceId:%s</serviceId><SCPDURL>/%s.xml</SCPDURL>"+
				"<controlURL>/ctl/%s</controlURL><eventSubURL>/evt/%s</eventSubURL></service>", s.urn(h.version), s.id, s.path, s.path, s.path)
		}
		b.WriteString("</serviceList>")
		if d.child != nil {
			b.WriteString("<deviceList>")
			dev(d.child)
			b.WriteString("</deviceList>")
		}
		b.WriteString("</device>")
	}
	dev(root)
	b.WriteString("</root>\r\n")
	return b.String()
}

// scpd is a service description.
func (s *igdService) scpd(version int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s<scpd xmlns=\"urn:schemas-upnp-org:service-1-0\"><specVersion><major>1</major><minor>0</minor></specVersion><actionList>", xmlHead)
	used := map[string]bool{}
	for _, a := range s.actions {
		if a.v2 && version < 2 {
			continue
		}
		fmt.Fprintf(&b, "<action><name>%s</name>", a.name)
		if len(a.in)+len(a.out) > 0 {
			b.WriteString("<argumentList>")
			for i, p := range slices.Concat(a.in, a.out) {
				n, v, _ := strings.Cut(p, "=")
				used[v] = true
				dir := "in"
				if i >= len(a.in) {
					dir = "out"
				}
				fmt.Fprintf(&b, "<argument><name>%s</name><direction>%s</direction><relatedStateVariable>%s</relatedStateVariable></argument>", n, dir, v)
			}
			b.WriteString("</argumentList>")
		}
		b.WriteString("</action>")
	}
	b.WriteString("</actionList><serviceStateTable>")
	for _, v := range s.vars {
		if !used[v.name] && (!v.evented || version < 2 && v.name == "SystemUpdateID") {
			continue
		}
		fmt.Fprintf(&b, "<stateVariable sendEvents=%q><name>%s</name><dataType>%s</dataType>", map[bool]string{true: "yes", false: "no"}[v.evented], v.name, v.typ)
		if len(v.values) > 0 {
			b.WriteString("<allowedValueList>")
			for _, x := range v.values {
				fmt.Fprintf(&b, "<allowedValue>%s</allowedValue>", x)
			}
			b.WriteString("</allowedValueList>")
		}
		b.WriteString("</stateVariable>")
	}
	b.WriteString("</serviceStateTable></scpd>\r\n")
	return b.String()
}

// events are the evented variables of a service as the subscriber's host may see them.
func (h *igdHost) events(s *igdService) [][2]string {
	switch s {
	case igdL3F:
		return [][2]string{{"DefaultConnectionService", h.defaultConn()}}
	case igdCommon:
		return [][2]string{{"PhysicalLinkStatus", h.linkStatus()}}
	case igdFirewall6:
		return [][2]string{{"FirewallEnabled", "1"}, {"InboundPinholeAllowed", "1"}}
	}
	out := [][2]string{{"PossibleConnectionTypes", "IP_Routed"}, {"ConnectionStatus", h.connStatus()},
		{"ExternalIPAddress", addrText(h.eng.hostOutside(h.peer))}, {"PortMappingNumberOfEntries", strconv.Itoa(len(h.own4()))}}
	if h.version > 1 {
		h.eng.mu.Lock()
		n := h.eng.changes
		h.eng.mu.Unlock()
		out = append(out, [2]string{"SystemUpdateID", strconv.FormatUint(n&0xffffffff, 10)})
	}
	return out
}

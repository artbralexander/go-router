package main

// WireGuard over generic netlink (include/uapi/linux/wireguard.h), written by hand
// because the project uses no third-party modules. These are the portable byte-level
// encoders and decoders; wg_linux.go sends them. Messages carry the generic netlink
// header (cmd, version, reserved) and then attributes; integers are host order, ports
// and addresses network order, as in the kernel's structs.

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

const (
	genlIDCtrl          = 0x10
	ctrlCmdGetFamily    = 3
	ctrlAttrFamilyID    = 1
	ctrlAttrFamilyName  = 2
	wgGenlName          = "wireguard"
	wgGenlVersion       = 1
	wgCmdGetDevice      = 0
	wgCmdSetDevice      = 1
	wgDeviceAIfindex    = 1
	wgDeviceAIfname     = 2
	wgDeviceAPrivateKey = 3
	wgDeviceAPublicKey  = 4
	wgDeviceAFlags      = 5
	wgDeviceAListenPort = 6
	wgDeviceAFwmark     = 7
	wgDeviceAPeers      = 8
	wgDeviceFReplace    = 1 << 0 // WGDEVICE_F_REPLACE_PEERS

	wgPeerAPublicKey    = 1
	wgPeerAPresharedKey = 2
	wgPeerAFlags        = 3
	wgPeerAEndpoint     = 4
	wgPeerAKeepalive    = 5
	wgPeerAHandshake    = 6
	wgPeerARxBytes      = 7
	wgPeerATxBytes      = 8
	wgPeerAAllowedIPs   = 9
	wgPeerAProtocol     = 10
	wgPeerFRemoveMe     = 1 << 0
	wgPeerFReplaceIPs   = 1 << 1
	wgPeerFUpdateOnly   = 1 << 2

	wgAllowedIPAFamily = 1
	wgAllowedIPAIPAddr = 2
	wgAllowedIPACidr   = 3

	linuxAFInet  = 2
	linuxAFInet6 = 10

	// wgMsgBudget caps one SET_DEVICE message, as wg(8) does (MNL_SOCKET_BUFFER_SIZE).
	wgMsgBudget = 4096
)

type nlAttr struct {
	Type uint16 // without the nested/byte-order flags
	Data []byte
}

// nlAttrList splits an attribute stream in order, keeping repeated types.
func nlAttrList(b []byte) ([]nlAttr, error) {
	var out []nlAttr
	for len(b) > 0 {
		if len(b) < 4 {
			return nil, errors.New("netlink attribute truncated")
		}
		l := int(binary.NativeEndian.Uint16(b))
		if l < 4 || l > len(b) {
			return nil, errors.New("netlink attribute length")
		}
		out = append(out, nlAttr{Type: binary.NativeEndian.Uint16(b[2:]) & 0x3fff, Data: b[4:l]})
		b = b[min((l+3)&^3, len(b)):]
	}
	return out, nil
}

func genlHeader(cmd, version uint8) []byte { return []byte{cmd, version, 0, 0} }

func nlU16(v uint16) []byte { return binary.NativeEndian.AppendUint16(nil, v) }

// genlGetFamilyBody asks the controller for a family's id.
func genlGetFamilyBody(name string) []byte {
	return rtattr(genlHeader(ctrlCmdGetFamily, 1), ctrlAttrFamilyName, append([]byte(name), 0))
}

// genlFamilyID reads the id from a CTRL_CMD_NEWFAMILY reply body.
func genlFamilyID(body []byte) (uint16, error) {
	if len(body) < 4 {
		return 0, errors.New("generic netlink reply too short")
	}
	attrs, err := nlAttrList(body[4:])
	if err != nil {
		return 0, err
	}
	for _, a := range attrs {
		if a.Type == ctrlAttrFamilyID && len(a.Data) >= 2 {
			return binary.NativeEndian.Uint16(a.Data), nil
		}
	}
	return 0, errors.New("generic netlink reply without a family id")
}

// wgPeerState is a peer as the kernel reports it.
type wgPeerState struct {
	PublicKey     [32]byte
	Endpoint      netip.AddrPort
	Keepalive     int
	LastHandshake time.Time // zero: never
	RxBytes       uint64
	TxBytes       uint64
	AllowedIPs    []netip.Prefix
}

// wgDeviceState is a device as the kernel reports it. The private key is not kept:
// only whether one is set and its public key.
type wgDeviceState struct {
	Name       string
	Index      int
	PublicKey  [32]byte
	HasKey     bool
	ListenPort int
	FwMark     uint32
	Peers      []wgPeerState
}

// wgGetDeviceBody asks for a device by name (sent with NLM_F_DUMP).
func wgGetDeviceBody(name string) []byte {
	return rtattr(genlHeader(wgCmdGetDevice, wgGenlVersion), wgDeviceAIfname, append([]byte(name), 0))
}

// wgParseDevice merges the messages of a GET_DEVICE dump. A large device comes in
// several messages; a peer whose allowed IPs did not fit continues in the next message
// under the same public key.
func wgParseDevice(bodies [][]byte) (*wgDeviceState, error) {
	d := &wgDeviceState{}
	for _, body := range bodies {
		if len(body) < 4 {
			return nil, errors.New("wireguard reply too short")
		}
		attrs, err := nlAttrList(body[4:])
		if err != nil {
			return nil, err
		}
		for _, a := range attrs {
			switch a.Type {
			case wgDeviceAIfindex:
				if len(a.Data) >= 4 {
					d.Index = int(binary.NativeEndian.Uint32(a.Data))
				}
			case wgDeviceAIfname:
				d.Name = cString(a.Data)
			case wgDeviceAPublicKey:
				if len(a.Data) == 32 {
					d.PublicKey = [32]byte(a.Data)
				}
			case wgDeviceAPrivateKey:
				d.HasKey = len(a.Data) == 32 && [32]byte(a.Data) != [32]byte{}
			case wgDeviceAListenPort:
				if len(a.Data) >= 2 {
					d.ListenPort = int(binary.NativeEndian.Uint16(a.Data))
				}
			case wgDeviceAFwmark:
				if len(a.Data) >= 4 {
					d.FwMark = binary.NativeEndian.Uint32(a.Data)
				}
			case wgDeviceAPeers:
				peers, err := nlAttrList(a.Data)
				if err != nil {
					return nil, err
				}
				for _, pa := range peers {
					p, err := wgParsePeer(pa.Data)
					if err != nil {
						return nil, err
					}
					if n := len(d.Peers); n > 0 && d.Peers[n-1].PublicKey == p.PublicKey {
						d.Peers[n-1].AllowedIPs = append(d.Peers[n-1].AllowedIPs, p.AllowedIPs...)
						continue
					}
					d.Peers = append(d.Peers, p)
				}
			}
		}
	}
	return d, nil
}

func cString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func wgParsePeer(b []byte) (wgPeerState, error) {
	var p wgPeerState
	attrs, err := nlAttrList(b)
	if err != nil {
		return p, err
	}
	for _, a := range attrs {
		switch a.Type {
		case wgPeerAPublicKey:
			if len(a.Data) != 32 {
				return p, errors.New("wireguard peer key length")
			}
			p.PublicKey = [32]byte(a.Data)
		case wgPeerAEndpoint:
			p.Endpoint, err = parseSockaddr(a.Data)
			if err != nil {
				return p, err
			}
		case wgPeerAKeepalive:
			if len(a.Data) >= 2 {
				p.Keepalive = int(binary.NativeEndian.Uint16(a.Data))
			}
		case wgPeerAHandshake:
			if len(a.Data) >= 16 {
				sec, nsec := int64(binary.NativeEndian.Uint64(a.Data)), int64(binary.NativeEndian.Uint64(a.Data[8:]))
				if sec != 0 || nsec != 0 {
					p.LastHandshake = time.Unix(sec, nsec)
				}
			}
		case wgPeerARxBytes:
			if len(a.Data) >= 8 {
				p.RxBytes = binary.NativeEndian.Uint64(a.Data)
			}
		case wgPeerATxBytes:
			if len(a.Data) >= 8 {
				p.TxBytes = binary.NativeEndian.Uint64(a.Data)
			}
		case wgPeerAAllowedIPs:
			ips, err := nlAttrList(a.Data)
			if err != nil {
				return p, err
			}
			for _, ia := range ips {
				pfx, err := parseAllowedIP(ia.Data)
				if err != nil {
					return p, err
				}
				p.AllowedIPs = append(p.AllowedIPs, pfx)
			}
		}
	}
	return p, nil
}

func parseAllowedIP(b []byte) (netip.Prefix, error) {
	attrs, err := nlAttrList(b)
	if err != nil {
		return netip.Prefix{}, err
	}
	var fam uint16
	var addr []byte
	bits := -1
	for _, a := range attrs {
		switch a.Type {
		case wgAllowedIPAFamily:
			if len(a.Data) >= 2 {
				fam = binary.NativeEndian.Uint16(a.Data)
			}
		case wgAllowedIPAIPAddr:
			addr = a.Data
		case wgAllowedIPACidr:
			if len(a.Data) >= 1 {
				bits = int(a.Data[0])
			}
		}
	}
	ip, ok := netip.AddrFromSlice(addr)
	if !ok || bits < 0 || (fam == linuxAFInet) != (len(addr) == 4) || bits > ip.BitLen() {
		return netip.Prefix{}, fmt.Errorf("wireguard allowed IP malformed")
	}
	return netip.PrefixFrom(ip, bits), nil
}

// sockaddr encodes struct sockaddr_in / sockaddr_in6 (family host order, port network
// order).
func sockaddr(ap netip.AddrPort) []byte {
	a := ap.Addr().Unmap()
	if a.Is4() {
		b := nlU16(linuxAFInet)
		b = binary.BigEndian.AppendUint16(b, ap.Port())
		x := a.As4()
		return append(append(b, x[:]...), make([]byte, 8)...)
	}
	b := nlU16(linuxAFInet6)
	b = binary.BigEndian.AppendUint16(b, ap.Port())
	b = append(b, 0, 0, 0, 0) // flowinfo
	x := a.As16()
	b = append(b, x[:]...)
	return append(b, 0, 0, 0, 0) // scope id
}

func parseSockaddr(b []byte) (netip.AddrPort, error) {
	if len(b) < 2 {
		return netip.AddrPort{}, errors.New("sockaddr too short")
	}
	switch binary.NativeEndian.Uint16(b) {
	case linuxAFInet:
		if len(b) < 8 {
			return netip.AddrPort{}, errors.New("sockaddr_in too short")
		}
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[4:8])), binary.BigEndian.Uint16(b[2:])), nil
	case linuxAFInet6:
		if len(b) < 24 {
			return netip.AddrPort{}, errors.New("sockaddr_in6 too short")
		}
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])), binary.BigEndian.Uint16(b[2:])), nil
	case 0:
		return netip.AddrPort{}, nil
	}
	return netip.AddrPort{}, errors.New("sockaddr family")
}

// wgPeerChange is one peer in a SET_DEVICE request.
type wgPeerChange struct {
	PublicKey    [32]byte
	PresharedKey *secretKey // nil: leave unchanged
	Remove       bool
	UpdateOnly   bool           // only change an existing peer
	Endpoint     netip.AddrPort // invalid: leave unchanged
	Keepalive    *int           // nil: leave unchanged; 0 turns it off
	ReplaceIPs   bool           // replace the allowed IPs instead of adding
	AllowedIPs   []netip.Prefix
}

// wgDeviceChange is a SET_DEVICE request.
type wgDeviceChange struct {
	Name         string
	PrivateKey   *secretKey // nil: leave unchanged
	ListenPort   *int
	FwMark       *uint32 // nil: leave unchanged; the underlay VRF's mark (wg_underlay.go)
	ReplacePeers bool    // remove every peer not listed
	Peers        []wgPeerChange
}

func allowedIPAttr(idx int, p netip.Prefix) []byte {
	fam := uint16(linuxAFInet)
	if !p.Addr().Is4() {
		fam = linuxAFInet6
	}
	var b []byte
	b = rtattr(b, wgAllowedIPAFamily, nlU16(fam))
	b = rtattr(b, wgAllowedIPAIPAddr, p.Masked().Addr().AsSlice())
	b = rtattr(b, wgAllowedIPACidr, []byte{byte(p.Bits())})
	return rtattr(nil, uint16(idx)|nlaFNested, b)
}

// peerHead encodes a peer's attributes other than its allowed IPs. cont marks a
// continuation in a later message: only the key and update-only, never REPLACE_IPS
// again, which would drop the IPs already sent.
func (p wgPeerChange) head(cont bool) []byte {
	var b []byte
	b = rtattr(b, wgPeerAPublicKey, p.PublicKey[:])
	var flags uint32
	switch {
	case p.Remove:
		flags = wgPeerFRemoveMe
	case cont:
		flags = wgPeerFUpdateOnly
	default:
		if p.UpdateOnly {
			flags |= wgPeerFUpdateOnly
		}
		if p.ReplaceIPs {
			flags |= wgPeerFReplaceIPs
		}
	}
	if flags != 0 {
		b = rtattr(b, wgPeerAFlags, nlU32(flags))
	}
	if p.Remove || cont {
		return b
	}
	if p.PresharedKey != nil {
		b = rtattr(b, wgPeerAPresharedKey, p.PresharedKey[:])
	}
	if p.Endpoint.IsValid() {
		b = rtattr(b, wgPeerAEndpoint, sockaddr(p.Endpoint))
	}
	if p.Keepalive != nil {
		b = rtattr(b, wgPeerAKeepalive, nlU16(uint16(*p.Keepalive)))
	}
	return b
}

// wgSetDeviceBodies encodes a change as one or more SET_DEVICE bodies, each at most
// wgMsgBudget bytes of attributes. Only the first carries the device settings and the
// replace-peers flag; a peer whose allowed IPs do not fit continues in the next body.
func wgSetDeviceBodies(c *wgDeviceChange) ([][]byte, error) {
	return wgSetDeviceBodiesAt(c, 0)
}

// Pin every fragment to the interface whose ownership was checked, even if
// another device takes its name while a large update is being sent.
func wgSetDeviceBodiesAt(c *wgDeviceChange, index int) ([][]byte, error) {
	devHead := func(first bool) []byte {
		b := genlHeader(wgCmdSetDevice, wgGenlVersion)
		if index != 0 {
			b = rtattr(b, wgDeviceAIfindex, nlU32(uint32(index)))
		} else {
			b = rtattr(b, wgDeviceAIfname, append([]byte(c.Name), 0))
		}
		if !first {
			return b
		}
		if c.PrivateKey != nil {
			b = rtattr(b, wgDeviceAPrivateKey, c.PrivateKey[:])
		}
		if c.ListenPort != nil {
			b = rtattr(b, wgDeviceAListenPort, nlU16(uint16(*c.ListenPort)))
		}
		if c.FwMark != nil {
			b = rtattr(b, wgDeviceAFwmark, nlU32(*c.FwMark))
		}
		if c.ReplacePeers {
			b = rtattr(b, wgDeviceAFlags, nlU32(wgDeviceFReplace))
		}
		return b
	}
	var out [][]byte
	head := devHead(true)
	var peers []byte // the nested peer list of the current body
	npeer := 0
	flush := func() {
		body := head
		if len(peers) > 0 {
			body = rtattr(body, wgDeviceAPeers|nlaFNested, peers)
		}
		out = append(out, body)
		head, peers, npeer = devHead(false), nil, 0
	}
	const peerOverhead = 4 + 4 // the peer list and peer nest headers
	for _, p := range c.Peers {
		cont := false
		ips := p.AllowedIPs
		for {
			ph := p.head(cont)
			var ipList []byte
			n := 0
			for n < len(ips) {
				a := allowedIPAttr(n, ips[n])
				if len(head)+len(peers)+peerOverhead+len(ph)+4+len(ipList)+len(a) > wgMsgBudget {
					break
				}
				ipList = append(ipList, a...)
				n++
			}
			if n == 0 && len(ips) > 0 || len(head)+len(peers)+peerOverhead+len(ph) > wgMsgBudget {
				if npeer == 0 && len(peers) == 0 {
					return nil, fmt.Errorf("wireguard peer does not fit in a netlink message")
				}
				flush()
				continue // retry this peer in a fresh body
			}
			body := ph
			if len(ipList) > 0 { // REPLACE_IPS alone already clears the list
				body = rtattr(body, wgPeerAAllowedIPs|nlaFNested, ipList)
			}
			peers = rtattr(peers, uint16(npeer)|nlaFNested, body)
			npeer++
			ips = ips[n:]
			if len(ips) == 0 {
				break
			}
			flush()
			cont = true
		}
	}
	if len(peers) > 0 || len(out) == 0 {
		flush()
	}
	return out, nil
}

// rtnetlink link messages for WireGuard devices (constants from linux/if_link.h).
const (
	iflaIfname       = 3
	iflaMTU          = 4
	iflaMaster       = 10
	iflaLinkinfo     = 18
	iflaIfalias      = 20
	iflaInfoKindAttr = 1 // IFLA_INFO_KIND inside IFLA_LINKINFO
	iffUp            = 1

	// wgOwnerAlias marks the devices the mesh owns: only those are ever changed or
	// removed.
	wgOwnerAlias = "bgprouter:wg-mesh"
)

func ifInfoMsg(index int, flags, change uint32) []byte {
	b := make([]byte, 16)
	binary.NativeEndian.PutUint32(b[4:], uint32(index))
	binary.NativeEndian.PutUint32(b[8:], flags)
	binary.NativeEndian.PutUint32(b[12:], change)
	return b
}

// wgLinkCreateBody is RTM_NEWLINK for "ip link add NAME type wireguard".
func wgLinkCreateBody(name string) []byte {
	b := ifInfoMsg(0, 0, 0)
	b = rtattr(b, iflaIfname, append([]byte(name), 0))
	return rtattr(b, iflaLinkinfo, rtattr(nil, iflaInfoKindAttr, []byte("wireguard")))
}

// linkAliasBody sets a link's alias. The kernel ignores IFLA_IFALIAS when it creates a
// link, so the owner mark is set in a second message.
func linkAliasBody(index int, alias string) []byte {
	return rtattr(ifInfoMsg(index, 0, 0), iflaIfalias, []byte(alias))
}

// linkSetBody is RTM_NEWLINK on an existing link: up, master (0 = none, -1 = leave),
// MTU (0 = leave). Setting master 0 detaches it from a VRF.
func linkSetBody(index, master, mtu int) []byte {
	b := ifInfoMsg(index, iffUp, iffUp)
	if master >= 0 {
		b = rtattr(b, iflaMaster, nlU32(uint32(master)))
	}
	if mtu > 0 {
		b = rtattr(b, iflaMTU, nlU32(uint32(mtu)))
	}
	return b
}

// wgDataplane is what the mesh needs from the kernel; wg_linux.go implements it.
type wgDataplane interface {
	// CreateDevice adds a WireGuard device marked as ours; an existing one is kept.
	CreateDevice(name string) error
	DeleteDevice(name string) error
	// SetLink brings a device up, with a master (0 = none) and MTU (0 = unchanged).
	SetLink(name string, master, mtu int) error
	Device(name string) (*wgDeviceState, error)
	Configure(c *wgDeviceChange) error
	// Owned lists the WireGuard devices that carry our owner alias.
	Owned() ([]string, error)
	Close() error
}

package main

// UPnP discovery (SSDP, UPnP Device Architecture 1.1): searches are answered to hosts on
// the interface's own subnets only, at most a handful of short answers for each, so the
// port cannot be used to flood anybody else. The device is announced when it comes, now
// and then, and when it goes.

import (
	"bytes"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	ssdpMaxLen = 2048
	ssdpMaxAge = 1800
	igdServer  = "Linux UPnP/1.1 bgprouter/1"
)

var (
	ssdpGroup4 = netip.AddrPortFrom(netip.AddrFrom4([4]byte{239, 255, 255, 250}), ssdpPort)
	ssdpGroup6 = netip.AddrPortFrom(netip.MustParseAddr("ff02::c"), ssdpPort)
)

const (
	upnpDevice  = "urn:schemas-upnp-org:device:"
	upnpService = "urn:schemas-upnp-org:service:"
)

// igdDevice is one of the three nested devices.
type igdDevice struct {
	kind     string
	n        int // the last digit of its UUID
	services []*igdService
	child    *igdDevice
}

// igdTree is the device of an IGD version.
func igdTree(version int, pinholes bool) *igdDevice {
	conn := &igdDevice{kind: "WANConnectionDevice", n: 2, services: []*igdService{igdIPConn}}
	if version > 1 && pinholes {
		conn.services = append(conn.services, igdFirewall6)
	}
	wan := &igdDevice{kind: "WANDevice", n: 1, services: []*igdService{igdCommon}, child: conn}
	return &igdDevice{kind: "InternetGatewayDevice", n: 0, services: []*igdService{igdL3F}, child: wan}
}

// igdUUID is the UUID of a nested device.
func igdUUID(base string, n int) string {
	if len(base) != 36 {
		return base
	}
	return base[:35] + strconv.FormatInt(int64(n), 16)
}

// ssdpTarget is something a control point can search for.
type ssdpTarget struct{ nt, usn string }

// ssdpTargets lists what the device announces: the root, each device by UUID and by
// type, each service by type.
func ssdpTargets(root *igdDevice, version int, base string) []ssdpTarget {
	var out []ssdpTarget
	for d := root; d != nil; d = d.child {
		id := "uuid:" + igdUUID(base, d.n)
		if d == root {
			out = append(out, ssdpTarget{"upnp:rootdevice", id + "::upnp:rootdevice"})
		}
		t := fmt.Sprintf("%s%s:%d", upnpDevice, d.kind, version)
		out = append(out, ssdpTarget{id, id}, ssdpTarget{t, id + "::" + t})
		for _, s := range d.services {
			t := s.urn(version)
			out = append(out, ssdpTarget{t, id + "::" + t})
		}
	}
	return out
}

// ssdpMatch are the targets a search asks for. Something that exists in version 2 is also
// found by a search for version 1, and answers with the version asked.
func ssdpMatch(all []ssdpTarget, st string) []ssdpTarget {
	if st == "ssdp:all" {
		return all
	}
	base, ver, ok := cutVersion(st)
	for _, t := range all {
		if t.nt == st {
			return []ssdpTarget{t}
		}
		if b, v, isURN := cutVersion(t.nt); ok && isURN && b == base && ver >= 1 && ver <= v {
			return []ssdpTarget{{st, strings.TrimSuffix(t.usn, t.nt) + st}}
		}
	}
	return nil
}

// cutVersion splits "urn:...:service:NAME:2".
func cutVersion(s string) (base string, version int, ok bool) {
	i := strings.LastIndexByte(s, ':')
	if i < 0 || !strings.HasPrefix(s, "urn:") || len(s)-i != 2 || s[i+1] < '1' || s[i+1] > '9' {
		return "", 0, false
	}
	return s[:i], int(s[i+1] - '0'), true
}

// ssdpSearch is a parsed M-SEARCH.
type ssdpSearch struct {
	ST string
	MX int // seconds the answers may be spread over; -1: not given (a unicast search)
}

// parseSSDP reads an M-SEARCH request; ok is false for everything else.
func parseSSDP(b []byte) (s ssdpSearch, ok bool) {
	if len(b) > ssdpMaxLen || !bytes.HasPrefix(b, []byte("M-SEARCH * HTTP/1.")) {
		return s, false
	}
	s.MX = -1
	discover := false
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		if i == 0 {
			continue
		}
		if line == "" {
			break
		}
		k, v, found := strings.Cut(line, ":")
		if !found {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "ST":
			s.ST = v
		case "MAN":
			discover = strings.Trim(v, `"`) == "ssdp:discover"
		case "MX":
			if n, err := strconv.Atoi(v); err == nil && n >= 0 {
				s.MX = min(n, 5)
			}
		}
	}
	if !discover || s.ST == "" || len(s.ST) > 128 {
		return s, false
	}
	for _, c := range []byte(s.ST) { // it is repeated in the answer
		if c <= ' ' || c >= 0x7f {
			return s, false
		}
	}
	return s, true
}

// ssdpAnswer is the answer to a search. bootid counts the starts of the device.
func ssdpAnswer(t ssdpTarget, location string, bootid uint32, now time.Time) []byte {
	return []byte("HTTP/1.1 200 OK\r\n" +
		"CACHE-CONTROL: max-age=" + strconv.Itoa(ssdpMaxAge) + "\r\n" +
		"DATE: " + now.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT") + "\r\n" +
		"EXT:\r\n" +
		"LOCATION: " + location + "\r\n" +
		"SERVER: " + igdServer + "\r\n" +
		"ST: " + t.nt + "\r\n" +
		"USN: " + t.usn + "\r\n" +
		ssdpBoot(bootid) + "\r\n")
}

func ssdpBoot(bootid uint32) string {
	return "BOOTID.UPNP.ORG: " + strconv.FormatUint(uint64(bootid), 10) + "\r\nCONFIGID.UPNP.ORG: 1\r\n"
}

// ssdpNotify is an announcement; kind is ssdp:alive or ssdp:byebye.
func ssdpNotify(t ssdpTarget, kind, group, location string, bootid uint32) []byte {
	s := "NOTIFY * HTTP/1.1\r\nHOST: " + group + "\r\n"
	if kind == "ssdp:alive" {
		s += "CACHE-CONTROL: max-age=" + strconv.Itoa(ssdpMaxAge) + "\r\nLOCATION: " + location + "\r\nSERVER: " + igdServer + "\r\n"
	}
	return []byte(s + "NT: " + t.nt + "\r\nNTS: " + kind + "\r\nUSN: " + t.usn + "\r\n" + ssdpBoot(bootid) + "\r\n")
}

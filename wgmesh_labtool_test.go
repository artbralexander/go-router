package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The tool of lab/wgmesh/verify.sh, compiled with "go test -c" because it uses the router's own
// messages. BGPROUTER_WG_TOOL holds its command:
//
//	capture FILE...                 what crossed the underlay: ports, readable secrets
//	enroll KIND COUNT ANCHOR:PORT   requests of an identity in /lab/hostile.json
//	certify KIND COUNT ANCHOR:PORT  requests to renew the certificate of such an identity
//	random COUNT ANCHOR:PORT        datagrams of any size, some with a correct header or code
//	flood SECONDS RATE ANCHOR:PORT ADDRESS...  requests with a correct code and garbage inside
//	replay FILE SITE ANCHOR:PORT    the requests that the address SITE sent, from here
//
// All but capture print "sent N, answers M".
func TestWGLabTool(t *testing.T) {
	cmd := strings.Fields(os.Getenv("BGPROUTER_WG_TOOL"))
	if len(cmd) == 0 {
		t.Skip("only for lab/wgmesh/verify.sh")
	}
	if err := labTool(cmd[0], cmd[1:], os.Stdout); err != nil {
		t.Fatal(err)
	}
}

func labJSON(name string, v any) error {
	data, err := os.ReadFile("/lab/" + name)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func labTool(cmd string, args []string, out io.Writer) error {
	need := map[string]int{"capture": 1, "enroll": 3, "certify": 3, "random": 2, "flood": 4, "replay": 3}[cmd]
	if need == 0 || len(args) < need {
		return fmt.Errorf("unknown command or too few arguments: %s %v", cmd, args)
	}
	if cmd == "capture" {
		var hexes map[string]string
		if err := labJSON("secrets.json", &hexes); err != nil {
			return err
		}
		c := newLabCapture()
		for name, h := range hexes {
			b, err := hex.DecodeString(h)
			if err != nil {
				return err
			}
			c.secrets[name] = b
		}
		for _, name := range args {
			f, err := os.Open(name)
			if err != nil {
				return err
			}
			err = labPcap(f, c.frame)
			f.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
		c.report(out)
		return nil
	}

	var hostiles map[string]labHostile
	if err := labJSON("hostile.json", &hostiles); err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(hostiles["valid"].Anchor)
	if err != nil || len(raw) != 32 {
		return fmt.Errorf("the anchor's key: %v", err)
	}
	anchor := [32]byte(raw)
	request := func(typ byte, kind string) ([]byte, error) {
		h, ok := hostiles[kind]
		if !ok {
			return nil, fmt.Errorf("no identity %q", kind)
		}
		msg, _, err := sealEnroll(typ, secretKey(h.Key), anchor, enrollInfo{Time: uint64(time.Now().UnixMilli()), ASN: h.ASN, Cert: h.Cert}, nil)
		return msg, err
	}
	garbage := func() []byte { // passes the check that costs one hash
		msg := make([]byte, enrollRequestLen-16)
		rand.Read(msg)
		copy(msg, enrollHeader(enrollRequest))
		return append(msg, enrollMAC(anchor, msg)...)
	}

	var msgs [][]byte
	gap, to, from := 50*time.Millisecond, "", []string{""}
	switch cmd {
	case "enroll", "certify":
		typ := byte(enrollRequest)
		if cmd == "certify" {
			typ = wgCertRequest
		}
		n, err := strconv.Atoi(args[1])
		if err != nil {
			return err
		}
		for range n {
			msg, err := request(typ, args[0])
			if err != nil {
				return err
			}
			msgs = append(msgs, msg)
			time.Sleep(2 * time.Millisecond) // a newer time in each
		}
		to = args[2]
	case "random":
		n, err := strconv.Atoi(args[0])
		if err != nil {
			return err
		}
		for i := range n {
			var size [2]byte
			rand.Read(size[:])
			msg := make([]byte, int(binary.BigEndian.Uint16(size[:]))%1400)
			rand.Read(msg)
			switch i % 4 {
			case 1:
				copy(msg, enrollHeader(enrollRequest))
			case 2: // the right size, header and no code
				msg = garbage()
				msg[len(msg)-1] ^= 1
			case 3:
				msg = garbage()
			}
			msgs = append(msgs, msg)
		}
		gap, to = 5*time.Millisecond, args[1]
	case "flood":
		secs, err1 := strconv.Atoi(args[0])
		rate, err2 := strconv.Atoi(args[1])
		if err := errors.Join(err1, err2); err != nil || rate < 1 {
			return fmt.Errorf("flood: bad numbers: %v", err)
		}
		for range secs * rate {
			msgs = append(msgs, garbage())
		}
		gap, to, from = time.Second/time.Duration(rate), args[2], args[3:]
	case "replay":
		f, err := os.Open(args[0])
		if err != nil {
			return err
		}
		defer f.Close()
		site, err := netip.ParseAddr(args[1])
		if err != nil {
			return err
		}
		if err := labPcap(f, func(frame []byte) {
			if p := parseLabPacket(frame); p.proto == 17 && p.src == site && p.dport == defaultWGEnrollPort {
				msgs = append(msgs, bytes.Clone(p.data))
			}
		}); err != nil {
			return err
		}
		if len(msgs) == 0 {
			return fmt.Errorf("no request of %s in the capture", site)
		}
		msgs = msgs[max(0, len(msgs)-5):] // the newest ones, within the rate limit
		gap, to = 100*time.Millisecond, args[2]
	}

	var conns []net.Conn
	for _, a := range from {
		d := net.Dialer{}
		if a != "" {
			d.LocalAddr = net.UDPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(a), 0))
		}
		c, err := d.Dial("udp", to)
		if err != nil {
			return err
		}
		defer c.Close()
		conns = append(conns, c)
	}
	start, sent := time.Now(), 0
	for i, m := range msgs {
		time.Sleep(time.Until(start.Add(time.Duration(i) * gap)))
		if _, err := conns[i%len(conns)].Write(m); err == nil {
			sent++
		}
	}
	answers := 0
	end := time.Now().Add(2 * time.Second)
	for _, c := range conns {
		c.SetReadDeadline(end)
		buf := make([]byte, 2048)
		for {
			if _, err := c.Read(buf); err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					break
				}
				if time.Now().After(end) {
					break
				}
				continue // the error of an ICMP message
			}
			answers++
		}
	}
	fmt.Fprintf(out, "sent %d, answers %d\n", sent, answers)
	return nil
}

// labPcap calls f with every frame of a capture that tcpdump wrote on this kind of machine. The
// last record may be cut off: tcpdump may still be writing.
func labPcap(r io.Reader, f func([]byte)) error {
	br := bufio.NewReaderSize(r, 1<<20)
	var head [24]byte
	if _, err := io.ReadFull(br, head[:]); err != nil {
		return fmt.Errorf("no capture: %w", err)
	}
	if binary.LittleEndian.Uint32(head[:]) != 0xa1b2c3d4 || binary.LittleEndian.Uint32(head[20:]) != 1 {
		return errors.New("not a little-endian capture of Ethernet frames")
	}
	for {
		var rec [16]byte
		if _, err := io.ReadFull(br, rec[:]); err != nil {
			return nil
		}
		n := binary.LittleEndian.Uint32(rec[8:])
		if n > 1<<18 || n != binary.LittleEndian.Uint32(rec[12:]) {
			return fmt.Errorf("a frame of %d octets was cut to %d", binary.LittleEndian.Uint32(rec[12:]), n)
		}
		frame := make([]byte, n)
		if _, err := io.ReadFull(br, frame); err != nil {
			return nil
		}
		f(frame)
	}
}

type labPacket struct {
	kind         string // "arp", "ip" or the EtherType
	src, dst     netip.Addr
	proto        byte
	sport, dport uint16
	icmp         byte // type
	later        bool // a fragment without the ports
	data         []byte
}

func parseLabPacket(frame []byte) (p labPacket) {
	if len(frame) < 14 {
		return labPacket{kind: "short"}
	}
	typ, b := binary.BigEndian.Uint16(frame[12:]), frame[14:]
	p.kind = fmt.Sprintf("%#04x", typ)
	switch {
	case typ == 0x0806:
		p.kind = "arp"
		return p
	case typ == 0x0800 && len(b) >= 20 && len(b) >= int(b[0]&15)*4:
		p.kind, p.proto = "ip", b[9]
		p.src, p.dst = netip.AddrFrom4([4]byte(b[12:16])), netip.AddrFrom4([4]byte(b[16:20]))
		p.later = binary.BigEndian.Uint16(b[6:])&0x1fff != 0
		if total := int(binary.BigEndian.Uint16(b[2:])); total >= int(b[0]&15)*4 && total <= len(b) {
			b = b[:total] // without the padding of short frames
		}
		b = b[int(b[0]&15)*4:]
	case typ == 0x86dd && len(b) >= 40:
		p.kind, p.proto = "ip", b[6]
		p.src, p.dst = netip.AddrFrom16([16]byte(b[8:24])), netip.AddrFrom16([16]byte(b[24:40]))
		b = b[40:]
		if p.proto == 0 && len(b) >= 8 && len(b) >= int(b[1])*8+8 { // hop-by-hop options, as MLD has them
			p.proto, b = b[0], b[int(b[1])*8+8:]
		}
	default:
		return p
	}
	p.data = b
	if p.later {
		return p
	}
	switch {
	case (p.proto == 6 || p.proto == 17) && len(b) >= 8:
		p.sport, p.dport = binary.BigEndian.Uint16(b), binary.BigEndian.Uint16(b[2:])
		if p.proto == 17 {
			p.data = b[8:]
		}
	case (p.proto == 1 || p.proto == 58) && len(b) > 0:
		p.icmp = b[0]
	}
	return p
}

// labPorts are the only ones that may be seen on the underlay: enrollment, wg-ctl and the VRFs.
var labPorts = []uint16{defaultWGEnrollPort, defaultWGListenPort, 51901, 51902, 51903}

// labCapture judges what crossed the underlay.
type labCapture struct {
	secrets map[string][]byte
	seen    map[string]int // what is expected, by kind
	bad     map[string]int
}

func newLabCapture() *labCapture {
	return &labCapture{map[string][]byte{}, map[string]int{}, map[string]int{}}
}

// labAttacker: the addresses of the hostile host. What it sends is not the mesh's.
func labAttacker(a netip.Addr) bool {
	return a.Is4() && a.As4()[0] == 172 && a.As4()[2] == 231 && a.As4()[3] >= 66
}

var labNet4, labNet6 = netip.MustParsePrefix("172.29.231.0/24"), netip.MustParsePrefix("2001:db8:231::/64")

// labUnderlay: an address of one of the lab's routers.
func labUnderlay(a netip.Addr) bool {
	return (labNet4.Contains(a) || labNet6.Contains(a)) && !labAttacker(a)
}

func (c *labCapture) frame(frame []byte) {
	p := parseLabPacket(frame)
	c.seen["frames"]++
	flow := func() string { return fmt.Sprintf("%s:%d to %s:%d", p.src, p.sport, p.dst, p.dport) }
	switch {
	case p.kind == "arp":
	case p.kind != "ip":
		c.bad["frame of type "+p.kind]++
	case p.later:
		c.seen["fragments"]++
	case p.proto == 6 && (p.sport == 179 || p.dport == 179):
		c.bad["BGP in clear"]++
	case p.proto == 6:
		c.bad["TCP "+flow()]++
	case p.proto == 17 && !slices.Contains(labPorts, p.sport) && !slices.Contains(labPorts, p.dport):
		c.bad["UDP "+flow()]++
	case p.proto == 17 && p.dport == defaultWGEnrollPort:
		if !labAttacker(p.src) {
			c.seen["enrollment requests"]++
		}
	case p.proto == 17 && p.sport == defaultWGEnrollPort:
		if labAttacker(p.dst) {
			c.seen["answers to the hostile host"]++
		} else {
			c.seen["enrollment answers"]++
		}
	case p.proto == 17 && len(p.data) > 0 && p.data[0] == 1:
		c.seen["WireGuard handshakes"]++
	case p.proto == 17:
		c.seen["WireGuard packets"]++
	case (p.proto == 1 && (p.icmp == 0 || p.icmp == 8) || p.proto == 58 && (p.icmp == 128 || p.icmp == 129)) && len(frame) == 14+100 && labUnderlay(p.src) && labUnderlay(p.dst):
		// "test wireguard mesh" pings an anchor or site that does not answer, with 100 octets. A
		// customer's ping has other addresses, and the lab's another size.
		c.seen["pings of the test command"]++
	case p.proto == 1 && (p.icmp == 3 || p.icmp == 5 || p.icmp == 11), p.proto == 58 && (p.icmp <= 4 || p.icmp >= 130 && p.icmp <= 137 || p.icmp == 143), p.proto == 2:
		// The kernel's own: errors and redirects (a site still sends to the address that another
		// has given up), neighbor discovery, group membership. Searched for secrets like the rest.
	default:
		c.bad[fmt.Sprintf("IP protocol %d type %d, %s to %s", p.proto, p.icmp, p.src, p.dst)]++
	}
	if labAttacker(p.src) {
		return
	}
	for name, s := range c.secrets {
		if bytes.Contains(frame, s) {
			c.bad[fmt.Sprintf("readable %s in %s protocol %d %s", name, p.kind, p.proto, flow())]++
		}
	}
}

func (c *labCapture) report(out io.Writer) {
	for _, k := range sortedKeys(c.seen) {
		fmt.Fprintf(out, "%s: %d\n", k, c.seen[k])
	}
	for i, k := range sortedKeys(c.bad) {
		if i == 20 {
			fmt.Fprintf(out, "BAD and %d more\n", len(c.bad)-i)
			break
		}
		fmt.Fprintf(out, "BAD %s: %d\n", k, c.bad[k])
	}
	fmt.Fprintf(out, "kinds of offence: %d\n", len(c.bad))
}

// The judge itself: what must be reported is, and the mesh's own packets are not.
func TestWGLabCapture(t *testing.T) {
	site := netip.MustParseAddr("10.255.9.2")
	ip4 := func(proto byte, src, dst string, body []byte) []byte {
		h := make([]byte, 14+20)
		h[12], h[13] = 8, 0
		b := h[14:]
		b[0], b[9] = 0x45, proto
		binary.BigEndian.PutUint16(b[2:], uint16(20+len(body)))
		copy(b[12:], netip.MustParseAddr(src).AsSlice())
		copy(b[16:], netip.MustParseAddr(dst).AsSlice())
		return append(h, body...)
	}
	l4 := func(sport, dport uint16, data ...byte) []byte {
		b := binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(nil, sport), dport)
		return append(append(b, 0, 0, 0, 0), data...)
	}
	const a, b, evil = "172.29.231.11", "172.29.231.12", "172.29.231.66"
	hello := append(enrollHeader(enrollRequest), make([]byte, 40)...)
	for _, c := range []struct {
		name  string
		frame []byte
		bad   string // part of the offence, "" for none
	}{
		{"enrollment", ip4(17, b, a, l4(40000, 51819, hello...)), ""},
		{"answer", ip4(17, a, b, l4(51819, 40000, hello...)), ""},
		{"tunnel", ip4(17, b, a, l4(51820, 51820, 4, 0, 0, 0)), ""},
		{"tunnel behind NAT", ip4(17, b, a, l4(1024, 51901, 4, 0, 0, 0)), ""},
		{"port unreachable", ip4(1, b, a, []byte{3, 3, 0, 0}), ""},
		{"redirect", ip4(1, b, a, []byte{5, 1, 0, 0}), ""},
		{"redirect that quotes a site ID", ip4(1, b, a, append([]byte{5, 1, 0, 0}, site.AsSlice()...)), "readable site"},
		{"BGP", ip4(6, b, a, l4(40000, 179)), "BGP in clear"},
		{"BGP answer", ip4(6, a, b, l4(179, 40000)), "BGP in clear"},
		{"TCP", ip4(6, a, b, l4(1, 2)), "TCP"},
		{"another port", ip4(17, a, b, l4(1, 2)), "UDP"},
		{"customer ping", ip4(1, a, b, []byte{8, 0, 0, 0}), "protocol 1 type 8"},
		{"customer ping of 100 octets", ip4(1, "10.44.2.1", "10.44.3.1", append([]byte{8, 0, 0, 0}, make([]byte, 76)...)), "protocol 1 type 8"},
		{"ping of the test command", ip4(1, a, b, append([]byte{8, 0, 0, 0}, make([]byte, 76)...)), ""},
		{"ping of the test command with a site ID", ip4(1, a, b, append([]byte{8, 0, 0, 0}, append(make([]byte, 72), site.AsSlice()...)...)), "readable site"},
		{"site ID inside", ip4(17, b, a, l4(40000, 51819, append(hello, site.AsSlice()...)...)), "readable site"},
		{"site ID as address", ip4(1, "10.255.9.2", a, []byte{3, 3, 0, 0}), "readable site"},
		{"the hostile host's own", ip4(17, evil, a, l4(40000, 51819, site.AsSlice()...)), ""},
	} {
		file := make([]byte, 24)
		binary.LittleEndian.PutUint32(file, 0xa1b2c3d4)
		binary.LittleEndian.PutUint32(file[20:], 1)
		rec := make([]byte, 16)
		binary.LittleEndian.PutUint32(rec[8:], uint32(len(c.frame)))
		binary.LittleEndian.PutUint32(rec[12:], uint32(len(c.frame)))
		file = append(append(append(file, rec...), c.frame...), rec[:7]...) // and a record cut off
		j := newLabCapture()
		j.secrets["site ID"] = site.AsSlice()
		if err := labPcap(bytes.NewReader(file), j.frame); err != nil {
			t.Fatal(c.name, err)
		}
		var out strings.Builder
		j.report(&out)
		if j.seen["frames"] != 1 || (c.bad == "") != (len(j.bad) == 0) || !strings.Contains(out.String(), c.bad) {
			t.Errorf("%s: want %q in\n%s", c.name, c.bad, out.String())
		}
	}
}

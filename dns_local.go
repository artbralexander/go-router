package main

// Local records the forwarder answers itself, authoritatively: "ip host" entries
// (addresses, MX, NS, SRV, CNAME, TXT, PTR, wildcards), hosts files, and the names
// of DHCP clients under the local domain. Every address gets a PTR record in the
// reverse zone unless one is configured. Everything below the local domain that is
// not known is NXDOMAIN; other names are forwarded.

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
)

// dnsLocalTTL is the TTL of local answers: short, as DHCP names come and go.
const dnsLocalTTL = 60

// dnsLeaseBlocked are DHCP client names never published: they would let any LAN
// client take over a name other clients look up automatically (WPAD, ISATAP).
var dnsLeaseBlocked = map[string]bool{"wpad": true, "isatap": true, "localhost": true}

type dnsLocalRR struct {
	rr   dnsRR
	vrf  string
	view string
	src  string // static, file, dhcp, auto (reverse of an address)
}

func (r dnsLocalRR) visible(vrf, view string) bool {
	if r.view != "" {
		return r.view == view && r.vrf == vrf
	}
	return r.vrf == "" || r.vrf == vrf
}

type dnsZone struct {
	owners map[string][]dnsLocalRR
	wild   map[string][]dnsLocalRR // keyed by the name below "*."
	ents   map[string]bool         // empty non-terminals: names that exist only below
}

func newDNSZone() *dnsZone {
	return &dnsZone{owners: map[string][]dnsLocalRR{}, wild: map[string][]dnsLocalRR{}, ents: map[string]bool{}}
}

func (z *dnsZone) add(owner string, r dnsLocalRR) {
	owner = strings.ToLower(owner)
	if base, ok := strings.CutPrefix(owner, "*."); ok {
		if !slices.ContainsFunc(z.wild[base], func(x dnsLocalRR) bool { return sameLocal(x, r) }) {
			z.wild[base] = append(z.wild[base], r)
		}
		return
	}
	if slices.ContainsFunc(z.owners[owner], func(x dnsLocalRR) bool { return sameLocal(x, r) }) {
		return
	}
	z.owners[owner] = append(z.owners[owner], r)
	for n := owner; ; {
		_, parent, ok := strings.Cut(n, ".")
		if !ok {
			break
		}
		z.ents[parent] = true
		n = parent
	}
}

func sameLocal(a, b dnsLocalRR) bool {
	return a.rr.Type == b.rr.Type && string(a.rr.Data) == string(b.rr.Data) && a.vrf == b.vrf && a.view == b.view
}

// fqdn qualifies a configured host name with the local domain when it has no dot.
func dnsFQDN(name, domain string) string {
	if strings.HasSuffix(name, ".") { // fully qualified, as in a zone file
		return strings.Trim(strings.ToLower(name), ".")
	}
	name = strings.Trim(strings.ToLower(name), ".")
	if base, ok := strings.CutPrefix(name, "*."); ok && !strings.Contains(base, ".") {
		return "*." + base + "." + domain
	}
	if !strings.Contains(name, ".") {
		return name + "." + domain
	}
	return name
}

func localRR(owner string, typ uint16, data []byte) dnsRR {
	return dnsRR{Name: mustNameWire(strings.TrimPrefix(owner, "*.")), Type: typ, Class: dnsClassIN, TTL: dnsLocalTTL, Data: data}
}

func addrRR(owner string, a netip.Addr) dnsRR {
	a = a.Unmap()
	t := uint16(dnsTypeA)
	if a.Is6() {
		t = dnsTypeAAAA
	}
	return localRR(owner, t, a.AsSlice())
}

// txtData splits text into character strings of at most 255 bytes.
func txtData(s string) []byte {
	var out []byte
	for len(s) > 255 {
		out = append(out, 255)
		out = append(out, s[:255]...)
		s = s[255:]
	}
	out = append(out, byte(len(s)))
	return append(out, s...)
}

// hostsEntry is one name of a hosts file.
type hostsEntry struct {
	name string
	addr netip.Addr
}

// parseHostsFile reads /etc/hosts format: an address, then names. Bad lines are
// counted, not fatal.
func parseHostsFile(text string) (out []hostsEntry, bad int) {
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		a, err := netip.ParseAddr(f[0])
		if err != nil || len(f) < 2 {
			bad++
			continue
		}
		for _, n := range f[1:] {
			if checkHostName(n) != nil || strings.HasPrefix(n, "*") {
				bad++
				continue
			}
			out = append(out, hostsEntry{name: n, addr: a.WithZone("")})
		}
	}
	return out, bad
}

func readHostsFile(path string) ([]hostsEntry, int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}
	if len(b) > 16<<20 {
		return nil, 0, fmt.Errorf("%s: larger than 16 MB", path)
	}
	e, bad := parseHostsFile(string(b))
	return e, bad, nil
}

// buildStaticZone compiles the configured records and the hosts files.
func buildStaticZone(c *DNSConfig, files map[string][]hostsEntry) *dnsZone {
	z := newDNSZone()
	var addrs []dnsLocalRR // for the automatic reverse records
	addAddr := func(owner, vrf, view, src string, a netip.Addr) {
		r := dnsLocalRR{rr: addrRR(owner, a), vrf: vrf, view: view, src: src}
		z.add(owner, r)
		if !strings.HasPrefix(owner, "*.") {
			addrs = append(addrs, r)
		}
	}
	for _, n := range sortedKeys(c.Hosts) {
		as, _ := hostAddrs(c.Hosts[n])
		for _, a := range as {
			addAddr(dnsFQDN(n, c.Domain), "", "", "static", a)
		}
	}
	for _, r := range c.Records {
		owner := dnsFQDN(r.Name, c.Domain)
		if r.Type == "ptr" {
			owner = strings.Trim(strings.ToLower(r.Name), ".")
		}
		add := func(typ uint16, data []byte) {
			z.add(owner, dnsLocalRR{rr: localRR(owner, typ, data), vrf: r.VRF, view: r.View, src: "static"})
		}
		target := func() []byte { return mustNameWire(dnsFQDN(r.Target, c.Domain)) }
		switch r.Type {
		case "address":
			for _, s := range r.Addresses {
				addAddr(owner, r.VRF, r.View, "static", netip.MustParseAddr(s))
			}
		case "mx":
			add(dnsTypeMX, append(binary.BigEndian.AppendUint16(nil, uint16(r.Preference)), target()...))
		case "srv":
			d := binary.BigEndian.AppendUint16(nil, uint16(r.Priority))
			d = binary.BigEndian.AppendUint16(d, uint16(r.Weight))
			d = binary.BigEndian.AppendUint16(d, uint16(r.Port))
			add(dnsTypeSRV, append(d, target()...))
		case "ns":
			add(dnsTypeNS, target())
		case "cname":
			add(dnsTypeCNAME, target())
		case "ptr":
			add(dnsTypePTR, mustNameWire(strings.Trim(strings.ToLower(r.Target), ".")))
		case "txt":
			add(dnsTypeTXT, txtData(r.Text))
		}
	}
	for _, path := range c.HostsFiles {
		for _, e := range files[path] {
			addAddr(dnsFQDN(e.name, c.Domain), "", "", "file", e.addr)
		}
	}
	addReverse(z, addrs)
	return z
}

// addReverse adds a PTR for each address, unless its reverse name has one
// configured for the same VRF.
func addReverse(z *dnsZone, addrs []dnsLocalRR) {
	for _, r := range addrs {
		a, _ := netip.AddrFromSlice(r.rr.Data)
		rev := reverseName(a)
		if slices.ContainsFunc(z.owners[rev], func(x dnsLocalRR) bool { return x.src != "auto" && x.rr.Type == dnsTypePTR && x.vrf == r.vrf }) {
			continue
		}
		z.add(rev, dnsLocalRR{rr: localRR(rev, dnsTypePTR, r.rr.Name), vrf: r.vrf, view: r.view, src: "auto"})
	}
}

// buildLeaseZone publishes DHCP client names under the local domain. A name
// that the static zone has is not taken over.
func buildLeaseZone(leases map[string][]netip.Addr, domain string, static *dnsZone) *dnsZone {
	z := newDNSZone()
	var addrs []dnsLocalRR
	for _, h := range sortedKeys(leases) {
		l := dnsLabel(h)
		if l == "" || dnsLeaseBlocked[l] {
			continue
		}
		owner := l + "." + domain
		if len(static.owners[owner]) > 0 {
			continue
		}
		for _, a := range leases[h] {
			r := dnsLocalRR{rr: addrRR(owner, a), src: "dhcp"}
			z.add(owner, r)
			addrs = append(addrs, r)
		}
	}
	addReverse(z, addrs)
	return z
}

// localResult is what the local zones say about a question.
type localResult struct {
	auth   bool    // the forwarder answers this name itself
	exists bool    // the name exists (NODATA rather than NXDOMAIN)
	answer []dnsRR // records of the type asked, or a CNAME
	cname  []byte  // target of a CNAME to follow, outside the local zones
}

// lookupLocal answers a question from the static and DHCP zones.
func lookupLocal(zones []*dnsZone, domain, vrf, view string, qname []byte, qtype uint16) localResult {
	name := nameKey(qname)
	var recs []dnsLocalRR
	for _, z := range zones {
		for _, r := range z.owners[name] {
			if r.visible(vrf, view) {
				recs = append(recs, r)
			}
		}
		if len(recs) > 0 {
			break
		}
	}
	ent := false
	for _, z := range zones {
		ent = ent || z.ents[name]
	}
	if len(recs) == 0 && !ent {
		// nearest wildcard: *.parent answers names below parent that do not exist
		for n := name; len(recs) == 0; {
			_, parent, ok := strings.Cut(n, ".")
			if !ok {
				break
			}
			for _, z := range zones {
				for _, r := range z.wild[parent] {
					if r.visible(vrf, view) {
						recs = append(recs, r)
					}
				}
			}
			n = parent
		}
	}
	res := localResult{exists: len(recs) > 0 || ent}
	res.auth = res.exists || nameUnder(name, domain)
	for _, r := range recs {
		rr := r.rr
		rr.Name = qname // the owner as asked (wildcards, case)
		switch {
		case rr.Type == qtype || qtype == dnsTypeANY:
			res.answer = append(res.answer, rr)
		case rr.Type == dnsTypeCNAME:
			res.answer = append(res.answer, rr)
			res.cname = rr.Data
		}
	}
	if res.cname != nil && (qtype == dnsTypeCNAME || qtype == dnsTypeANY) {
		res.cname = nil
	}
	return res
}

// localSOA is the SOA put in the authority section of local negative answers.
func localSOA(domain string) dnsRR {
	d := mustNameWire("localhost")
	d = append(d, mustNameWire("hostmaster."+domain)...)
	for _, v := range []uint32{1, 3600, 600, 86400, dnsLocalTTL} {
		d = binary.BigEndian.AppendUint32(d, v)
	}
	return dnsRR{Name: mustNameWire(domain), Type: dnsTypeSOA, Class: dnsClassIN, TTL: dnsLocalTTL, Data: d}
}

// DNSHostEntry is one local record in "show hosts".
type DNSHostEntry struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Data   string `json:"data"`
	Source string `json:"source"` // static, file, dhcp, auto
	VRF    string `json:"vrf,omitempty"`
	View   string `json:"view,omitempty"`
}

func (z *dnsZone) entries() []DNSHostEntry {
	var out []DNSHostEntry
	emit := func(owner string, rs []dnsLocalRR) {
		for _, r := range rs {
			out = append(out, DNSHostEntry{Name: owner, Type: dnsTypeString(r.rr.Type), Data: r.rr.rdataString(), Source: r.src, VRF: r.vrf, View: r.view})
		}
	}
	for n, rs := range z.owners {
		emit(n, rs)
	}
	for n, rs := range z.wild {
		emit("*."+n, rs)
	}
	return out
}

func sortHostEntries(es []DNSHostEntry) {
	sort.SliceStable(es, func(i, j int) bool {
		a, b := es[i], es[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Type != b.Type {
			return a.Type < b.Type
		}
		return a.Data < b.Data
	})
}

func reverseName(a netip.Addr) string {
	a = a.Unmap()
	if a.Is4() {
		x := a.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", x[3], x[2], x[1], x[0])
	}
	x := a.As16()
	var sb strings.Builder
	for i := 15; i >= 0; i-- {
		fmt.Fprintf(&sb, "%x.%x.", x[i]&0xf, x[i]>>4)
	}
	return sb.String() + "ip6.arpa"
}

// reverseAddr parses a reverse name back into an address (full names only).
func reverseAddr(name string) (netip.Addr, bool) {
	if s, ok := strings.CutSuffix(name, ".in-addr.arpa"); ok {
		f := strings.Split(s, ".")
		if len(f) != 4 {
			return netip.Addr{}, false
		}
		slices.Reverse(f)
		a, err := netip.ParseAddr(strings.Join(f, "."))
		return a, err == nil && a.Is4()
	}
	if s, ok := strings.CutSuffix(name, ".ip6.arpa"); ok {
		f := strings.Split(s, ".")
		if len(f) != 32 {
			return netip.Addr{}, false
		}
		var b [16]byte
		for i, n := range f {
			if len(n) != 1 {
				return netip.Addr{}, false
			}
			v := strings.IndexByte("0123456789abcdef", n[0])
			if v < 0 {
				return netip.Addr{}, false
			}
			pos := 31 - i
			if pos%2 == 0 {
				b[pos/2] |= byte(v) << 4
			} else {
				b[pos/2] |= byte(v)
			}
		}
		return netip.AddrFrom16(b), true
	}
	return netip.Addr{}, false
}

// rfc6303Zones are the reverse zones of private and special addresses, which a
// recursive server should answer locally (RFC 6303) with "ip dns private-reverse-zones".
var rfc6303Zones = func() []string {
	z := []string{"10.in-addr.arpa", "168.192.in-addr.arpa", "254.169.in-addr.arpa", "127.in-addr.arpa", "0.in-addr.arpa",
		"255.255.255.255.in-addr.arpa", "d.f.ip6.arpa", "8.e.f.ip6.arpa", "9.e.f.ip6.arpa", "a.e.f.ip6.arpa", "b.e.f.ip6.arpa",
		"0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
		"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa", "8.b.d.0.1.0.0.2.ip6.arpa"}
	for i := 16; i <= 31; i++ {
		z = append(z, fmt.Sprintf("%d.172.in-addr.arpa", i))
	}
	for i := 64; i <= 127; i++ { // 100.64.0.0/10 (RFC 7793)
		z = append(z, fmt.Sprintf("%d.100.in-addr.arpa", i))
	}
	return z
}()

func inRFC6303(name string) (string, bool) {
	for _, z := range rfc6303Zones {
		if nameUnder(name, z) {
			return z, true
		}
	}
	return "", false
}

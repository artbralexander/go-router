package main

import (
	"encoding/binary"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Service lists limit which DNS-SD records cross an interface or a BGP session.
// Only records are filtered; questions always pass, so a LAN that may not
// advertise can still ask.

// MDNSServiceList is "mdns service-list NAME": the services a filter allows.
type MDNSServiceList struct {
	Name  string   `json:"name"`
	Match []string `json:"match,omitempty"`
}

// mdnsAliases are the names "match" accepts in place of a service type.
var mdnsAliases = []struct {
	name, help string
	types      []string
}{
	{"printer", "Printers (IPP, LPD, raw)", []string{"_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp"}},
	{"scanner", "Scanners (eSCL, SANE)", []string{"_uscan._tcp", "_uscans._tcp", "_scanner._tcp"}},
	{"airplay", "AirPlay and AirTunes", []string{"_airplay._tcp", "_raop._tcp"}},
	{"chromecast", "Google Cast", []string{"_googlecast._tcp"}},
	{"homekit", "HomeKit accessories", []string{"_hap._tcp", "_hap._udp"}},
	{"file-share", "SMB, AFP and NFS shares", []string{"_smb._tcp", "_afpovertcp._tcp", "_nfs._tcp"}},
	{"ssh", "SSH and SFTP", []string{"_ssh._tcp", "_sftp-ssh._tcp"}},
}

var mdnsServiceRE = regexp.MustCompile(`^_[a-z0-9-]{1,62}\._(tcp|udp)$`)

// mdnsMatchTypes expands one "match" word into service types.
func mdnsMatchTypes(word string) ([]string, error) {
	for _, a := range mdnsAliases {
		if a.name == word {
			return a.types, nil
		}
	}
	if mdnsServiceRE.MatchString(word) {
		return []string{word}, nil
	}
	return nil, errors.New("want a service name or a type like _ipp._tcp, got " + word)
}

// mdnsAllow is the set of allowed service types; nil allows everything.
type mdnsAllow map[string]bool

// allow joins the named lists. No names means no filter; a name with no list
// allows nothing.
func (m *mdnsRelay) allow(names []string) mdnsAllow {
	if len(names) == 0 {
		return nil
	}
	a := mdnsAllow{}
	for _, n := range names {
		maps.Copy(a, m.lists[n])
	}
	return a
}

// ---------------------------------------------------------------- messages

const (
	dnsTypeTXT  = 16
	dnsTypeSRV  = 33
	dnsTypeNSEC = 47
)

// mdnsRR is a question or a resource record with its names expanded. Names are
// label lists because a DNS-SD instance label may contain dots.
type mdnsRR struct {
	name       []string
	typ, class uint16
	ttl        uint32
	prefix     []byte   // SRV priority, weight and port
	target     []string // the name in PTR, SRV and NSEC data
	data       []byte   // the rest of the data
}

type mdnsMsg struct {
	id, flags []byte
	questions []mdnsRR
	sections  [3][]mdnsRR // answers, authority, additional
	skipped   bool        // records of other types were left out
}

// parseMDNS decodes a message. Records of types that discovery does not need
// are left out, because their data may hold compression pointers.
func parseMDNS(b []byte) (_ *mdnsMsg, err error) {
	defer recoverInput("mdns packet", &err)
	bad := errors.New("bad mdns message")
	if len(b) < 12 {
		return nil, bad
	}
	msg := &mdnsMsg{id: b[:2], flags: b[2:4]}
	off := 12
	for i := 0; i < int(binary.BigEndian.Uint16(b[4:])); i++ {
		name, end, err := readLabels(b, off)
		if err != nil || end+4 > len(b) {
			return nil, bad
		}
		msg.questions = append(msg.questions, mdnsRR{name: name, typ: binary.BigEndian.Uint16(b[end:]), class: binary.BigEndian.Uint16(b[end+2:])})
		off = end + 4
	}
	for s := range msg.sections {
		for i := 0; i < int(binary.BigEndian.Uint16(b[6+2*s:])); i++ {
			name, end, err := readLabels(b, off)
			if err != nil || end+10 > len(b) {
				return nil, bad
			}
			r := mdnsRR{name: name, typ: binary.BigEndian.Uint16(b[end:]), class: binary.BigEndian.Uint16(b[end+2:]), ttl: binary.BigEndian.Uint32(b[end+4:])}
			start := end + 10
			off = start + int(binary.BigEndian.Uint16(b[end+8:]))
			if off > len(b) {
				return nil, bad
			}
			named := -1 // where the name in the data starts
			switch r.typ {
			case dnsTypePTR, dnsTypeNSEC:
				named = start
			case dnsTypeSRV:
				if start+6 > off {
					return nil, bad
				}
				r.prefix, named = b[start:start+6], start+6
			case dnsTypeA, dnsTypeAAAA, dnsTypeTXT:
				r.data = b[start:off]
			default:
				msg.skipped = true
				continue
			}
			if named >= 0 {
				target, after, err := readLabels(b, named)
				if err != nil || after > off {
					return nil, bad
				}
				r.target, r.data = target, b[after:off]
			}
			msg.sections[s] = append(msg.sections[s], r)
		}
	}
	return msg, nil
}

// encode writes the message with name compression, so filtering never makes it
// larger. Encoding a parsed result again gives the same bytes.
func (msg *mdnsMsg) encode() []byte {
	b := slices.Concat(msg.id, msg.flags)
	b = binary.BigEndian.AppendUint16(b, uint16(len(msg.questions)))
	for _, s := range msg.sections {
		b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
	}
	seen := map[string]int{}
	name := func(labels []string) {
		for i := range labels {
			key := strings.Join(labels[i:], "\x00")
			if off, ok := seen[key]; ok {
				b = binary.BigEndian.AppendUint16(b, 0xc000|uint16(off))
				return
			}
			if len(b) < 0x4000 {
				seen[key] = len(b)
			}
			b = append(append(b, byte(len(labels[i]))), labels[i]...)
		}
		b = append(b, 0)
	}
	head := func(r mdnsRR) {
		name(r.name)
		b = binary.BigEndian.AppendUint16(b, r.typ)
		b = binary.BigEndian.AppendUint16(b, r.class)
	}
	for _, q := range msg.questions {
		head(q)
	}
	for _, s := range msg.sections {
		for _, r := range s {
			head(r)
			b = binary.BigEndian.AppendUint32(b, r.ttl)
			at := len(b)
			b = append(append(b, 0, 0), r.prefix...)
			if r.typ == dnsTypePTR || r.typ == dnsTypeSRV || r.typ == dnsTypeNSEC {
				name(r.target)
			}
			b = append(b, r.data...)
			binary.BigEndian.PutUint16(b[at:], uint16(len(b)-at-2))
		}
	}
	return b
}

// ---------------------------------------------------------------- filtering

// mdnsServiceOf is the service type a name belongs to: "_ipp._tcp" for
// "Office._ipp._tcp.local" and its subtypes, "" for a host name.
func mdnsServiceOf(name []string) string {
	n := len(name)
	if n < 3 || !strings.EqualFold(name[n-1], "local") || !strings.HasPrefix(name[n-3], "_") {
		return ""
	}
	if proto := strings.ToLower(name[n-2]); proto == "_tcp" || proto == "_udp" {
		return strings.ToLower(name[n-3]) + "." + proto
	}
	return ""
}

// mdnsMetaService owns "_services._dns-sd._udp.local", the list of all types.
const mdnsMetaService = "_dns-sd._udp"

// Address records name a host, not a service, so the relay remembers which
// services each host offers from the SRV records that pass through it.
type mdnsHost struct {
	group uint16
	name  string
}

const (
	mdnsMaxHosts = 4096
	mdnsHostMin  = 2 * time.Minute // goodbyes carry TTL 0, and their addresses must still pass
	mdnsHostMax  = 75 * time.Minute
)

func hostKey(group uint16, name []string) mdnsHost {
	return mdnsHost{group, strings.ToLower(strings.Join(name, "\x00"))}
}

func (m *mdnsRelay) learn(group uint16, msg *mdnsMsg, now time.Time) {
	for _, s := range msg.sections {
		for _, r := range s {
			service := mdnsServiceOf(r.name)
			if r.typ != dnsTypeSRV || service == "" {
				continue
			}
			k := hostKey(group, r.target)
			if m.hosts[k] == nil {
				if len(m.hosts) >= mdnsMaxHosts {
					m.expireHosts(now)
				}
				if len(m.hosts) >= mdnsMaxHosts {
					continue
				}
				m.hosts[k] = map[string]time.Time{}
			}
			ttl := min(max(time.Duration(r.ttl)*time.Second, mdnsHostMin), mdnsHostMax)
			if until := now.Add(ttl); until.After(m.hosts[k][service]) && len(m.hosts[k]) < 64 {
				m.hosts[k][service] = until
			}
		}
	}
}

func (m *mdnsRelay) expireHosts(now time.Time) {
	for k, services := range m.hosts {
		maps.DeleteFunc(services, func(_ string, until time.Time) bool { return now.After(until) })
		if len(services) == 0 {
			delete(m.hosts, k)
		}
	}
}

func (m *mdnsRelay) permits(group uint16, a mdnsAllow, r mdnsRR, now time.Time) bool {
	switch service := mdnsServiceOf(r.name); {
	case service == mdnsMetaService:
		return r.typ == dnsTypePTR && a[mdnsServiceOf(r.target)]
	case service != "":
		return a[service]
	case r.typ == dnsTypeA || r.typ == dnsTypeAAAA || r.typ == dnsTypeNSEC:
		for service, until := range m.hosts[hostKey(group, r.name)] {
			if a[service] && now.Before(until) {
				return true
			}
		}
	}
	return false
}

// filter returns data with only the allowed records: data itself when there is
// no filter or nothing to remove, and nil when nothing worth sending is left or
// the message cannot be parsed.
func (m *mdnsRelay) filter(group uint16, data []byte, a mdnsAllow) []byte {
	if a == nil {
		return data
	}
	msg, err := parseMDNS(data)
	if err != nil {
		return nil
	}
	now, removed := time.Now(), msg.skipped
	for i, s := range msg.sections {
		n := len(s)
		msg.sections[i] = slices.DeleteFunc(s, func(r mdnsRR) bool { return !m.permits(group, a, r, now) })
		removed = removed || len(msg.sections[i]) != n
	}
	switch {
	case !removed:
		return data
	case len(msg.questions)+len(msg.sections[0])+len(msg.sections[1]) == 0:
		return nil
	}
	return msg.encode()
}

// admit applies the filter of where a packet came from, and reports whether
// anything is left to reflect.
func (m *mdnsRelay) admit(p *mdnsPacket) bool {
	if len(m.lists) == 0 {
		return true
	}
	if msg, err := parseMDNS(p.data); err == nil {
		m.learn(p.group, msg, time.Now())
	}
	names := m.ifaceIn[p.link]
	if p.from != nil {
		names = p.from.cfg.MDNSIn
	}
	p.data = m.filter(p.group, p.data, m.allow(names))
	return p.data != nil
}

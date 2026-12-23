package main

import (
	"encoding/binary"
	"fmt"
	"strconv"
)

// Voice VLAN (IOS "switchport voice vlan"): an access port that also carries the tagged
// frames of a telephone, which learns its VLAN from CDP or LLDP-MED (ANSI/TIA-1057). See
// docs/switching.md.

const (
	voiceDot1p    = "dot1p"
	voiceNone     = "none"
	voiceUntagged = "untagged"

	voiceCoS  = 5  // what telephones are told to mark voice with, as on IOS
	voiceDSCP = 46 // EF
)

func validateVoice(p *L2Port) error {
	switch p.VoiceVLAN {
	case "", voiceDot1p, voiceNone, voiceUntagged:
	default:
		if v, err := strconv.Atoi(p.VoiceVLAN); err != nil || v < 1 || v > 4094 || strconv.Itoa(v) != p.VoiceVLAN {
			return fmt.Errorf("interface %s: bad voice VLAN %q", p.Name, p.VoiceVLAN)
		}
	}
	return nil
}

// voiceID is the VLAN a port carries for telephones, 0 when there is none. Only access
// ports have one: a trunk carries it as one of its VLANs.
func (p *L2Port) voiceID() int {
	if !p.isSwitchport() || p.Mode == "trunk" || p.pvlan() || p.VoiceVLAN == "" || p.VoiceVLAN[0] > '9' {
		return 0
	}
	if v := atoi(p.VoiceVLAN); v != p.access() {
		return v
	}
	return 0
}

// voice is what a telephone on the port is told: the VLAN, 0 for priority tagged frames,
// and whether it tags at all.
func (p *L2Port) voice() (vlan int, tagged, ok bool) {
	if !p.isSwitchport() || p.Mode == "trunk" || p.pvlan() {
		return 0, false, false
	}
	switch p.VoiceVLAN {
	case "", voiceNone:
		return 0, false, false
	case voiceDot1p:
		return 0, true, true
	case voiceUntagged:
		return 0, false, true
	}
	if v := p.voiceID(); v != 0 {
		return v, true, true
	}
	return 0, false, true // the access VLAN itself
}

func (p *L2Port) cdpVoice() (int, bool) {
	v, tagged, ok := p.voice()
	if ok && !tagged {
		v = cdpVoiceUntagged
	}
	return v, ok
}

func voiceNode() *cliNode {
	set := func(b *iosB, t []string) error { b.l2Port(b.iface).VoiceVLAN = t[len(t)-1]; return nil }
	return kw("voice", "Voice appliance attributes",
		kw("vlan", "VLAN for voice traffic, announced through CDP and LLDP-MED",
			param("<1-4094>", "VLAN ID: the telephone sends its voice frames with this tag").set(func(b *iosB, t []string) error {
				b.l2Port(b.iface).VoiceVLAN = strconv.Itoa(atoi(t[3]))
				return nil
			}).key(3),
			kw(voiceDot1p, "Priority tagged on the access VLAN").set(set).key(3),
			kw(voiceNone, "Do not tell the telephone about a voice VLAN (default)").set(set).key(3),
			kw(voiceUntagged, "Untagged on the access VLAN").set(set).key(3)))
}

// ---------------------------------------------------------------- LLDP-MED

const (
	tlvOrg = 127

	medCaps   = 1
	medPolicy = 2

	medCapCaps    = 0x01
	medCapPolicy  = 0x02
	medClassIII   = 3
	medClassNet   = 4 // network connectivity device
	medAppVoice   = 1
	medMaxPolices = 16
)

var (
	medOUI     = []byte{0x00, 0x12, 0xbb}
	medClasses = map[int]string{1: "Class I (generic)", 2: "Class II (media)", 3: "Class III (telephone)", 4: "Network connectivity"}
	medApps    = map[int]string{1: "Voice", 2: "Voice signaling", 3: "Guest voice", 4: "Guest voice signaling", 5: "Softphone voice",
		6: "Video conferencing", 7: "Streaming video", 8: "Video signaling"}
)

// LLDPMED is the MED part of an LLDP message.
type LLDPMED struct {
	Caps     int         `json:"capabilities"`
	Class    int         `json:"class"`
	Policies []MEDPolicy `json:"policies,omitempty"`
}

// MEDPolicy tells how an application's frames are marked.
type MEDPolicy struct {
	App     int  `json:"application"`
	Unknown bool `json:"unknown,omitempty"` // the endpoint asks for the policy
	Tagged  bool `json:"tagged,omitempty"`
	VLAN    int  `json:"vlan"`
	CoS     int  `json:"cos"`
	DSCP    int  `json:"dscp"`
}

func (m *LLDPMED) encode(b []byte) []byte {
	if m == nil {
		return b
	}
	b = lldpTLV(b, tlvOrg, append(append([]byte(nil), medOUI...), medCaps, byte(m.Caps>>8), byte(m.Caps), byte(m.Class)))
	for _, p := range m.Policies {
		v := uint32(b2i(p.Unknown))<<23 | uint32(b2i(p.Tagged))<<22 | uint32(p.VLAN&0xfff)<<9 | uint32(p.CoS&7)<<6 | uint32(p.DSCP&0x3f)
		b = lldpTLV(b, tlvOrg, binary.BigEndian.AppendUint32(append(append([]byte(nil), medOUI...), medPolicy), uint32(p.App)<<24|v))
	}
	return b
}

// parseMED adds an organisation TLV to the MED part, if it is one of MED's.
func parseMED(m *LLDPMED, v []byte) *LLDPMED {
	if len(v) < 4 || string(v[:3]) != string(medOUI) {
		return m
	}
	if m == nil {
		m = &LLDPMED{}
	}
	switch body := v[4:]; {
	case v[3] == medCaps && len(body) == 3:
		m.Caps, m.Class = int(binary.BigEndian.Uint16(body)), int(body[2])
	case v[3] == medPolicy && len(body) == 4 && len(m.Policies) < medMaxPolices:
		x := binary.BigEndian.Uint32(body)
		m.Policies = append(m.Policies, MEDPolicy{App: int(x >> 24), Unknown: x>>23&1 != 0, Tagged: x>>22&1 != 0, VLAN: int(x >> 9 & 0xfff), CoS: int(x >> 6 & 7), DSCP: int(x & 0x3f)})
	}
	return m
}

// medFor is what the port tells an endpoint that speaks MED.
func medFor(p *L2Port) *LLDPMED {
	m := &LLDPMED{Caps: medCapCaps, Class: medClassNet}
	if p == nil {
		return m
	}
	if v, tagged, ok := p.voice(); ok {
		m.Caps |= medCapPolicy
		m.Policies = []MEDPolicy{{App: medAppVoice, Tagged: tagged, VLAN: v, CoS: voiceCoS, DSCP: voiceDSCP}}
	}
	return m
}

func (p MEDPolicy) text() string {
	app := medApps[p.App]
	if app == "" {
		app = "application " + strconv.Itoa(p.App)
	}
	switch {
	case p.Unknown:
		return app + ", policy unknown"
	case !p.Tagged:
		return fmt.Sprintf("%s, untagged, DSCP %d", app, p.DSCP)
	}
	return fmt.Sprintf("%s, VLAN %d tagged, priority %d, DSCP %d", app, p.VLAN, p.CoS, p.DSCP)
}

package main

import (
	"regexp"
	"strings"
)

// Cisco-style interface names. The kernel names stay what they are (eth0, po1, vlan10);
// with "interface-naming cisco" the configuration, the show commands and the prompt use
// the IOS spellings, and every spelling is accepted as input whatever the setting:
//
//	eth0       GigabitEthernet0/0/0   (Gi0/0/0, gi0/0/0, g0/0/0)
//	eth1.100   GigabitEthernet0/0/1.100
//	po3        Port-channel3          (Po3)
//	vlan10     Vlan10
//	vtemplate1 Virtual-Template1
//
// Loopback interfaces are "LoopbackN" under both schemes (lo0, loopback0).
// Other names (lan0, wan, lo, p1) are left alone.

const (
	namingLinux = "linux"
	namingCisco = "cisco"
)

var (
	ciscoGigRE  = regexp.MustCompile(`(?i)\b(?:gigabitethernet|gig|gi|g)0/0/(\d+)(\.\d+)?\b`)
	ciscoPoRE   = regexp.MustCompile(`(?i)\b(?:port-channel|po)(\d+)(\.\d+)?\b`)
	ciscoVlanRE = regexp.MustCompile(`(?i)\bvlan(\d+)\b`)
	ciscoLoRE   = regexp.MustCompile(`(?i)\b(?:loopback|lo)(\d+)\b`)
	// IOS also takes "interface loopback 0", where a name is expected
	spacedLoRE = regexp.MustCompile(`(?i)\b((?:int[a-z]*|update-source|source) +)loopback +(\d+)\b`)
	// the interface of a bridge domain is its bridge (evpn_mpls_l3.go)
	typedBDIRE  = regexp.MustCompile(`^(\s*(?:(?:default|no|do|show) +)*int[a-z]* +)BDI *(\d+)\b`)
	linuxEthRE  = regexp.MustCompile(`\beth(\d+)(\.\d+)?\b`)
	linuxPoRE   = regexp.MustCompile(`\bpo(\d+)(\.\d+)?\b`)
	linuxVlanRE = regexp.MustCompile(`\bvlan(\d+)\b`)

	// a word of configuration text, and one that is an interface name in any spelling
	ifaceTokenRE = regexp.MustCompile(`[^\s,%"]+`)
	ifaceWordRE  = regexp.MustCompile(`(?i)^(?:(?:gigabitethernet|gig|gi|g)0/0/\d+(?:\.\d+)?|eth\d+(?:\.\d+)?|(?:port-channel|po)\d+(?:\.\d+)?|vlan\d+|(?:loopback|lo)\d+|(?:virtual-template|vtemplate)\d+)$`)
	// what older releases made of eth0 or po3 inside a longer word when they saved with
	// "interface-naming cisco"
	savedLongRE = regexp.MustCompile(`\b(?:GigabitEthernet0/0/|Port-channel)\d+(?:\.\d+)?\b`)

	// whole JSON string values that are interface names
	jsonIfaceRE = regexp.MustCompile(`"(eth\d+(?:\.\d+)?|po\d+(?:\.\d+)?|vlan\d+|vtemplate\d+)"`)
	// a subinterface: parent device, dot, VLAN id
	subIfaceRE = regexp.MustCompile(`^([a-z][a-z0-9_-]*[0-9])\.([0-9]{1,4})$`)
)

func joinLoopback(line string) string {
	line = typedVTRE.ReplaceAllString(line, "${1}Virtual-Template$2") // ipsec_access.go
	line = typedBDIRE.ReplaceAllString(line, "${1}l2bd$2")
	return spacedLoRE.ReplaceAllString(line, "${1}Loopback$2")
}

// linuxName turns any accepted spelling of an interface name into the kernel's.
func linuxName(s string) string {
	s = ciscoGigRE.ReplaceAllString(s, "eth$1$2")
	s = ciscoLoRE.ReplaceAllString(s, "Loopback$1")
	s = ciscoPoRE.ReplaceAllString(s, "po$1$2")
	s = ciscoVTRE.ReplaceAllString(s, "vtemplate$1")
	return ciscoVlanRE.ReplaceAllString(s, "vlan$1")
}

// ciscoName is the IOS spelling of a kernel interface name.
func ciscoName(s string) string {
	s = linuxEthRE.ReplaceAllString(s, "GigabitEthernet0/0/$1$2")
	s = linuxPoRE.ReplaceAllString(s, "Port-channel$1$2")
	s = linuxVTRE.ReplaceAllString(s, "Virtual-Template$1")
	return linuxVlanRE.ReplaceAllString(s, "Vlan$1")
}

// displayName is how a name is shown under the given naming scheme.
func displayName(s string, cisco bool) string {
	s = linuxName(s)
	if cisco {
		return ciscoName(s)
	}
	return s
}

// mapIfaceWords converts the words of a line that are interface names with f. A name
// inside a longer word is none: password hashes and base64 keys contain "Po9" or "lo5"
// between two of their punctuation characters now and then, and must not change.
func mapIfaceWords(line string, f func(string) string) string {
	return ifaceTokenRE.ReplaceAllStringFunc(line, func(w string) string {
		if ifaceWordRE.MatchString(w) {
			return f(w)
		}
		return w
	})
}

// mapIfaceText converts every interface name in configuration or command text with f. The
// free text after "description" is left as typed.
func mapIfaceText(text string, f func(string) string) string {
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		head, tail := l, ""
		if j := strings.Index(l, " description "); j >= 0 {
			head, tail = l[:j], l[j:]
		} else if strings.HasPrefix(strings.TrimSpace(l), "description ") || strings.HasPrefix(l, "hostname ") ||
			strings.HasPrefix(l, "banner ") ||
			strings.HasPrefix(strings.TrimSpace(l), "public-key ") ||
			isCallHomeText(strings.TrimSpace(l)) { // URLs, tokens and templates (ios_callhome.go)
			continue
		}
		lines[i] = mapIfaceWords(joinLoopback(head), f) + tail
	}
	return strings.Join(lines, "\n")
}

// ifaceTextToLinux also turns back the long names that older releases saved inside
// longer words, so that the hash or key that was meant is loaded.
func ifaceTextToLinux(text string) string {
	lines := strings.Split(mapIfaceText(text, linuxName), "\n")
	for i, l := range lines {
		if !strings.Contains(l, "description ") && !strings.HasPrefix(l, "hostname ") && !strings.HasPrefix(l, "banner ") {
			lines[i] = savedLongRE.ReplaceAllStringFunc(l, linuxName)
		}
	}
	return strings.Join(lines, "\n")
}
func ifaceTextToCisco(text string) string { return mapIfaceText(text, ciscoName) }

// ifaceJSONToCisco rewrites interface names in an API response so the show commands print
// them in IOS form without each of them knowing about it.
func ifaceJSONToCisco(b []byte) []byte {
	return jsonIfaceRE.ReplaceAllFunc(b, func(m []byte) []byte {
		return []byte(`"` + ciscoName(string(m[1:len(m)-1])) + `"`)
	})
}

// subInterface splits a subinterface name (eth1.100) into its parent and VLAN id.
func subInterface(name string) (parent string, vlan int, ok bool) {
	m := subIfaceRE.FindStringSubmatch(name)
	if m == nil {
		return "", 0, false
	}
	for _, c := range m[2] {
		vlan = vlan*10 + int(c-'0')
	}
	return m[1], vlan, true
}

package main

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Configuration of L2TPv3 pseudowires (RFC 3931, RFC 4719), as on IOS XE:
//
//	l2tp-class CORE                       the control connection
//	pseudowire-class SITES                what the pseudowires to a peer share
//	 encapsulation l2tpv3
//	 protocol l2tpv3 CORE                 or "protocol none" with manual sessions
//	 ip local interface Loopback0
//	interface eth1
//	 xconnect 192.0.2.2 100 encapsulation l2tpv3 pw-class SITES
//
// The grammar is in ios_l2tp.go. An incomplete pseudowire (no local interface, no
// session IDs) is accepted and stays down with a reason, because the lines are typed
// one at a time.

// L2TPClassConfig is "l2tp-class NAME": the settings of a control connection.
type L2TPClassConfig struct {
	Name     string `json:"name"`
	Hostname string `json:"hostname,omitempty"`
	// Password is the secret of hidden AVPs, and of digests without their own.
	Password string       `json:"password,omitempty"`
	Digests  []L2TPDigest `json:"digests,omitempty"` // at most two, to change the secret
	Hidden   bool         `json:"hidden,omitempty"`
	// CookieSize is the length of the cookie this router assigns: 0, 4 or 8.
	CookieSize int `json:"cookie_size,omitempty"`
	// Hello is the keepalive interval in seconds (default 60); NoHello turns it off.
	Hello   int  `json:"hello_interval,omitempty"`
	NoHello bool `json:"no_hello,omitempty"`
	Window  int  `json:"receive_window,omitempty"` // default 512
	// retransmission: tries, and the smallest and largest timeout in seconds
	Retries        int `json:"retransmit_retries,omitempty"`         // default 15
	TimeoutMin     int `json:"retransmit_timeout_min,omitempty"`     // default 1
	TimeoutMax     int `json:"retransmit_timeout_max,omitempty"`     // default 8
	InitialRetries int `json:"retransmit_initial_retries,omitempty"` // of the SCCRQ, default 2
	InitialMin     int `json:"retransmit_initial_timeout_min,omitempty"`
	InitialMax     int `json:"retransmit_initial_timeout_max,omitempty"`
	SetupTimeout   int `json:"setup_timeout,omitempty"` // seconds, default 300
}

// PWL2TPConfig is the L2TPv3 part of a pseudowire class.
type PWL2TPConfig struct {
	// Protocol is "" (L2TPv3 signalling) or "none" (manual sessions).
	Protocol       string `json:"protocol,omitempty"`
	L2TPClass      string `json:"l2tp_class,omitempty"`
	LocalInterface string `json:"local_interface,omitempty"`
	PMTU           bool   `json:"path_mtu_discovery,omitempty"`
	DFBit          bool   `json:"df_bit,omitempty"`
	TOS            int    `json:"tos,omitempty"`
	TTL            int    `json:"ttl,omitempty"`
	Sequencing     string `json:"sequencing,omitempty"` // transmit, receive or both
}

// L2TPManual is a static L2TPv3 session: the mode under "xconnect ... manual".
type L2TPManual struct {
	LocalSession  uint32      `json:"local_session,omitempty"`
	RemoteSession uint32      `json:"remote_session,omitempty"`
	LocalCookie   *L2TPCookie `json:"local_cookie,omitempty"`  // expected in what arrives
	RemoteCookie  *L2TPCookie `json:"remote_cookie,omitempty"` // put in what is sent
	// HelloClass keeps a control connection with this l2tp-class as a keepalive.
	HelloClass string `json:"hello_class,omitempty"`
}

// L2TPCookie is a configured cookie: 4 octets, or 8 as a low and a high half.
type L2TPCookie struct {
	Size  int    `json:"size"`
	Value string `json:"value"` // "LOW" or "LOW HIGH", decimal
}

func (k *L2TPCookie) valid() error {
	_, err := k.encode()
	return err
}

// encode returns the cookie as it is in a packet.
func (k *L2TPCookie) encode() (string, error) {
	if k == nil {
		return "", nil
	}
	f := strings.Fields(k.Value)
	if k.Size != 4 && k.Size != 8 {
		return "", fmt.Errorf("l2tp cookie size %d: want 4 or 8", k.Size)
	}
	if len(f) < 1 || len(f) > k.Size/4 {
		return "", fmt.Errorf("l2tp cookie of %d bytes: want %s", k.Size, map[int]string{4: "one value", 8: "a low and a high value"}[k.Size])
	}
	v := make([]uint32, 2)
	for i, s := range f {
		n, err := strconv.ParseUint(s, 10, 32)
		if err != nil {
			return "", fmt.Errorf("l2tp cookie: a value is not a number of 32 bits")
		}
		v[i] = uint32(n)
	}
	var b []byte
	if k.Size == 8 {
		b = binary.BigEndian.AppendUint32(b, v[1])
	}
	return string(binary.BigEndian.AppendUint32(b, v[0])), nil
}

const (
	l2tpDefaultHello   = 60
	l2tpDefaultWindow  = 512
	l2tpDefaultRetries = 15
	l2tpDefaultInitial = 2
	l2tpDefaultRTOMin  = 1
	l2tpDefaultRTOMax  = 8
	l2tpDefaultSetup   = 300
)

func or0(v, def int) int {
	if v != 0 {
		return v
	}
	return def
}

func (k *L2TPClassConfig) hello() time.Duration {
	if k.NoHello {
		return 0
	}
	return time.Duration(or0(k.Hello, l2tpDefaultHello)) * time.Second
}

func (k *L2TPClassConfig) window() int { return or0(k.Window, l2tpDefaultWindow) }

func (k *L2TPClassConfig) setupTimeout() time.Duration {
	return time.Duration(or0(k.SetupTimeout, l2tpDefaultSetup)) * time.Second
}

func (k *L2TPClassConfig) retransmit(initial bool) (retries int, lo, hi time.Duration) {
	r, a, b := or0(k.Retries, l2tpDefaultRetries), or0(k.TimeoutMin, l2tpDefaultRTOMin), or0(k.TimeoutMax, l2tpDefaultRTOMax)
	if initial {
		r, a, b = or0(k.InitialRetries, l2tpDefaultInitial), or0(k.InitialMin, l2tpDefaultRTOMin), or0(k.InitialMax, l2tpDefaultRTOMax)
	}
	return r, time.Duration(a) * time.Second, time.Duration(max(a, b)) * time.Second
}

// digests returns the digests with their secrets; one without uses the password.
func (k *L2TPClassConfig) digests() []L2TPDigest {
	var out []L2TPDigest
	for _, d := range k.Digests {
		if d.Secret == "" {
			d.Secret = k.Password
		}
		out = append(out, d)
	}
	return out
}

// authenticated: with a secret the digests authenticate, and nonces are exchanged;
// without one they are only a checksum.
func (k *L2TPClassConfig) authenticated() bool {
	for _, d := range k.digests() {
		if d.Secret != "" {
			return true
		}
	}
	return false
}

func (k *L2TPClassConfig) hideSecret() string {
	if k.Password != "" {
		return k.Password
	}
	for _, d := range k.Digests {
		if d.Secret != "" {
			return d.Secret
		}
	}
	return ""
}

// sameConnection reports whether an open connection may stay when k becomes o.
func (k *L2TPClassConfig) sameConnection(o *L2TPClassConfig) bool {
	if k.Hostname != o.Hostname || k.Password != o.Password || k.Hidden != o.Hidden || len(k.Digests) != len(o.Digests) {
		return false
	}
	for i := range k.Digests {
		if k.Digests[i] != o.Digests[i] {
			return false
		}
	}
	return true
}

func (c *L2VPNConfig) l2tpClass(name string) L2TPClassConfig {
	for _, k := range c.L2TPClasses {
		if k.Name == name {
			return k
		}
	}
	return L2TPClassConfig{}
}

// settleL2TP gives every pseudowire without an encapsulation of its own that of its
// class ("xconnect PEER VCID pw-class NAME"), and refuses one that contradicts it.
func (c *L2VPNConfig) settleL2TP() error {
	settle := func(user, class string, encap *string) error {
		k := c.class(class)
		switch *encap {
		case "":
			*encap = k.Encap
		case "mpls", "l2tpv3":
			want := k.Encap
			if want == "" {
				want = "mpls"
			}
			if class != "" && k.Name != "" && want != *encap {
				return fmt.Errorf("%s: encapsulation %s, but pseudowire-class %s has encapsulation %s", user, *encap, class, want)
			}
		default:
			return fmt.Errorf("%s: encapsulation %q: want mpls or l2tpv3", user, *encap)
		}
		if *encap == "mpls" {
			*encap = "" // the default
		}
		return nil
	}
	for i := range c.Classes {
		k := &c.Classes[i]
		switch k.Encap {
		case "", "l2tpv3":
		case "mpls":
			k.Encap = ""
		default:
			return fmt.Errorf("pseudowire-class %s: encapsulation %q: want mpls or l2tpv3", k.Name, k.Encap)
		}
	}
	for i := range c.Xconnects {
		x := &c.Xconnects[i]
		if err := settle("xconnect on "+x.Interface, x.Class, &x.Encap); err != nil {
			return err
		}
	}
	for i := range c.VFIs {
		for j := range c.VFIs[i].Members {
			m := &c.VFIs[i].Members[j]
			if err := settle("vfi "+c.VFIs[i].Name+" member "+m.Peer, m.Class, &m.Encap); err != nil {
				return err
			}
		}
	}
	return c.validL2TPClasses()
}

func (c *L2VPNConfig) validL2TPClasses() error {
	in := func(class, what string, v, lo, hi int) error {
		if v != 0 && (v < lo || v > hi) {
			return fmt.Errorf("l2tp-class %s: %s %d out of range %d-%d", class, what, v, lo, hi)
		}
		return nil
	}
	seen := map[string]bool{}
	for _, k := range c.L2TPClasses {
		if k.Name == "" || strings.ContainsAny(k.Name, " \t") {
			return fmt.Errorf("l2tp-class %q: bad name", k.Name)
		}
		if seen[k.Name] {
			return fmt.Errorf("l2tp-class %s defined twice", k.Name)
		}
		seen[k.Name] = true
		if k.CookieSize != 0 && k.CookieSize != 4 && k.CookieSize != 8 {
			return fmt.Errorf("l2tp-class %s: cookie size %d: want 4 or 8", k.Name, k.CookieSize)
		}
		if len(k.Hostname) > 255 {
			return fmt.Errorf("l2tp-class %s: hostname longer than 255 characters", k.Name)
		}
		if len(k.Digests) > 2 {
			return fmt.Errorf("l2tp-class %s: at most two digests", k.Name)
		}
		for _, d := range k.Digests {
			if d.Hash != "" && d.Hash != "sha" {
				return fmt.Errorf("l2tp-class %s: digest hash %q: want md5 or sha", k.Name, d.Hash)
			}
		}
		for _, err := range []error{in(k.Name, "hello interval", k.Hello, 1, 1000), in(k.Name, "receive-window size", k.Window, 1, 5000),
			in(k.Name, "retransmit retries", k.Retries, 5, 1000), in(k.Name, "retransmit initial retries", k.InitialRetries, 1, 1000),
			in(k.Name, "retransmit timeout min", k.TimeoutMin, 1, 8), in(k.Name, "retransmit timeout max", k.TimeoutMax, 1, 8),
			in(k.Name, "retransmit initial timeout min", k.InitialMin, 1, 8), in(k.Name, "retransmit initial timeout max", k.InitialMax, 1, 8),
			in(k.Name, "timeout setup", k.SetupTimeout, 60, 6000)} {
			if err != nil {
				return err
			}
		}
	}
	for _, k := range c.Classes {
		if err := validIfname(k.LocalInterface); k.LocalInterface != "" && err != nil {
			return fmt.Errorf("pseudowire-class %s: ip local interface: %w", k.Name, err)
		}
		switch {
		case k.Protocol != "" && k.Protocol != "none":
			return fmt.Errorf("pseudowire-class %s: protocol %q: want l2tpv3 or none", k.Name, k.Protocol)
		case k.Sequencing != "" && k.Sequencing != "transmit" && k.Sequencing != "receive" && k.Sequencing != "both":
			return fmt.Errorf("pseudowire-class %s: sequencing %q: want transmit, receive or both", k.Name, k.Sequencing)
		case k.TOS < 0 || k.TOS > 255:
			return fmt.Errorf("pseudowire-class %s: ip tos value %d out of range 0-255", k.Name, k.TOS)
		case k.TTL < 0 || k.TTL > 255:
			return fmt.Errorf("pseudowire-class %s: ip ttl %d out of range 1-255", k.Name, k.TTL)
		case k.L2TPClass != "" && !seen[k.L2TPClass]:
			return fmt.Errorf("pseudowire-class %s: l2tp-class %s is not defined", k.Name, k.L2TPClass)
		}
	}
	return nil
}

// usesMPLS reports whether a pseudowire needs the MPLS core.
func (c *L2VPNConfig) usesMPLS() bool {
	for _, x := range c.Xconnects {
		if x.Encap == "" {
			return true
		}
	}
	for _, v := range c.VFIs {
		if v.Autodiscovery != "" {
			return true
		}
		for _, m := range v.Members {
			if m.Encap == "" {
				return true
			}
		}
	}
	return false
}

func (c *L2VPNConfig) usesL2TP() bool {
	if c == nil {
		return false
	}
	for _, x := range c.Xconnects {
		if x.Encap == "l2tpv3" {
			return true
		}
	}
	for _, v := range c.VFIs {
		for _, m := range v.Members {
			if m.Encap == "l2tpv3" {
				return true
			}
		}
	}
	return false
}

// l2tpPeers lists the peers of L2TPv3 pseudowires, for the firewall.
func (c *L2VPNConfig) l2tpPeers() (out []string) {
	if c == nil {
		return nil
	}
	for _, x := range c.Xconnects {
		if x.Encap == "l2tpv3" {
			out = appendUnique(out, x.Peer)
		}
	}
	for _, v := range c.VFIs {
		for _, m := range v.Members {
			if m.Encap == "l2tpv3" {
				out = appendUnique(out, m.Peer)
			}
		}
	}
	return out
}

func (x *XconnectConfig) validL2TP(l *L2VPNConfig, user string) error {
	m := x.Manual
	if m == nil {
		return nil
	}
	if x.Encap != "l2tpv3" {
		return fmt.Errorf("%s: manual needs encapsulation l2tpv3", user)
	}
	for _, k := range []*L2TPCookie{m.LocalCookie, m.RemoteCookie} {
		if err := k.valid(); err != nil {
			return fmt.Errorf("%s: %w", user, err)
		}
	}
	if m.HelloClass != "" && l.l2tpClass(m.HelloClass).Name == "" {
		return fmt.Errorf("%s: l2tp-class %s is not defined", user, m.HelloClass)
	}
	if (m.LocalSession == 0) != (m.RemoteSession == 0) {
		return fmt.Errorf("%s: l2tp id needs both session IDs", user)
	}
	if m.LocalSession != 0 {
		for i := range l.Xconnects {
			o := &l.Xconnects[i]
			if o.Interface != x.Interface && o.Manual != nil && o.Manual.LocalSession == m.LocalSession {
				return fmt.Errorf("%s: l2tp session ID %d is also used by the xconnect on %s", user, m.LocalSession, o.Interface)
			}
		}
	}
	return nil
}

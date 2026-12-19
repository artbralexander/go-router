package main

import (
	"net"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestLDPSessionProtectionIOS(t *testing.T) {
	c, err := parseIOS(`router-id 10.0.0.1
ip access-list standard PEERS
 permit 10.255.0.0 0.0.0.255
mpls ldp session protection for PEERS duration 300
interface eth0
 mpls ip
end
`)
	if err != nil {
		t.Fatal(err)
	}
	if p := c.MPLS.SessionProtection; p == nil || *p != (LDPSessionProtection{ACL: "PEERS", Duration: 300}) {
		t.Fatalf("%+v", c.MPLS.SessionProtection)
	}
	text := renderIOS(c)
	if !strings.Contains(text, "mpls ldp session protection for PEERS duration 300\n") {
		t.Fatal(text)
	}
	if d, err := parseIOS(text); err != nil || !reflect.DeepEqual(c, d) {
		t.Fatal(err)
	}
	for in, want := range map[string]LDPSessionProtection{
		"mpls ldp session protection":                   {},
		"mpls ldp session protection duration infinite": {},
		"mpls ldp session protection duration 30":       {Duration: 30},
	} {
		c, err := parseIOS("router-id 10.0.0.1\n" + in + "\ninterface eth0\n mpls ip\nend\n")
		if err != nil || c.MPLS.SessionProtection == nil || *c.MPLS.SessionProtection != want {
			t.Errorf("%s: %+v %v", in, c, err)
		}
	}
	for _, bad := range []string{"mpls ldp session protection duration 29", "mpls ldp session protection for NOSUCH"} {
		if _, err := parseIOS("router-id 10.0.0.1\n" + bad + "\ninterface eth0\n mpls ip\nend\n"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	// a change of protection only must not restart LDP
	a, _ := parseIOS("router-id 10.0.0.1\ninterface eth0\n mpls ip\nend\n")
	if !reflect.DeepEqual(a.MPLS.ldpOnly(), c.MPLS.ldpOnly()) {
		t.Error("session protection is part of LDP's restart spec")
	}
}

// A and B share one link; A protects its sessions. When the link goes, the session stays
// over the targeted adjacency until the duration runs out.
func TestLDPSessionProtectionLab(t *testing.T) {
	t.Parallel()
	if ln, err := net.Listen("tcp4", "127.0.4.1:0"); err != nil {
		t.Skip("no extra loopback addresses: ", err)
	} else {
		ln.Close()
	}
	bus := newLDPBus()
	a := newLDPTestRouter(t, bus, MPLSConfig{}, "127.0.4.1", map[string]string{"ab": "10.4.1.1/24"})
	b := newLDPTestRouter(t, bus, MPLSConfig{AcceptTargeted: true}, "127.0.4.2", map[string]string{"ab": "10.4.1.2/24"})
	acl := &mgmtACL{rules: []mgmtRule{{permit: true, p: netip.MustParsePrefix("127.0.4.0/24")}}}
	a.l.setProtection(&ldpProtConf{acl: acl, dur: 3 * time.Second})
	nbr := func(r *ldpTestRouter, peer string) LDPNbrStatus {
		for _, n := range r.l.Status().Neighbors {
			if n.Peer == peer+":0" {
				return n
			}
		}
		return LDPNbrStatus{}
	}
	ldpWait(t, "session with a link and a targeted adjacency", func() bool {
		n := nbr(a, "127.0.4.2")
		return n.State == "operational" && strings.Join(n.Sources, ",") == "ab,targeted" && strings.HasPrefix(n.Protection, "ready")
	})
	up := nbr(a, "127.0.4.2").UptimeSec
	// the link fails on both sides
	for _, r := range []*ldpTestRouter{a, b} {
		r.net.mu.Lock()
		delete(r.net.ifaces, "ab")
		r.net.mu.Unlock()
	}
	ldpWait(t, "protecting: no link adjacency", func() bool {
		n := nbr(a, "127.0.4.2")
		return strings.HasPrefix(n.Protection, "protecting") && strings.Join(n.Sources, ",") == "targeted" && n.State == "operational"
	})
	if n := nbr(a, "127.0.4.2"); n.UptimeSec < up {
		t.Errorf("the session restarted: %+v", n)
	}
	// the duration (3 s) runs out: the session goes
	ldpWait(t, "session down after the duration", func() bool { return nbr(a, "127.0.4.2").State != "operational" })
}

// Without protection, or for a neighbor the access list denies, the session goes with the link.
func TestLDPSessionProtectionDenied(t *testing.T) {
	t.Parallel()
	if ln, err := net.Listen("tcp4", "127.0.5.1:0"); err != nil {
		t.Skip("no extra loopback addresses: ", err)
	} else {
		ln.Close()
	}
	bus := newLDPBus()
	a := newLDPTestRouter(t, bus, MPLSConfig{}, "127.0.5.1", map[string]string{"ab": "10.5.1.1/24"})
	b := newLDPTestRouter(t, bus, MPLSConfig{AcceptTargeted: true}, "127.0.5.2", map[string]string{"ab": "10.5.1.2/24"})
	a.l.setProtection(&ldpProtConf{acl: &mgmtACL{rules: []mgmtRule{{permit: true, p: netip.MustParsePrefix("10.0.0.0/8")}}}})
	ldpWait(t, "session", func() bool {
		for _, n := range a.l.Status().Neighbors {
			if n.State == "operational" {
				return n.Protection == "" && strings.Join(n.Sources, ",") == "ab"
			}
		}
		return false
	})
	for _, r := range []*ldpTestRouter{a, b} {
		r.net.mu.Lock()
		delete(r.net.ifaces, "ab")
		r.net.mu.Unlock()
	}
	ldpWait(t, "session gone with the link", func() bool {
		for _, n := range a.l.Status().Neighbors {
			if n.State == "operational" {
				return false
			}
		}
		return true
	})
}

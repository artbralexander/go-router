package main

// Downloadable access lists (Cisco's "dACL"): the Access-Accept names a list in
// ACS:CiscoSecure-Defined-ACL, and the router asks the same server for its entries with an
// Access-Request of its own, whose User-Name is the name of the list. A list too long for
// one packet comes in several: the server answers with Access-Challenge and a State that
// the next request carries.
//
// The client fetches the lists before it hands the answer to the state machine
// (dot1xClient.ask), which sees entries as if ip:inacl had carried them. A list that cannot
// be had in full is a refusal: a host never gets in with half of its list.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	dot1xDACLAttr = ":ciscosecure-defined-acl"
	// the server makes a new name when the list behind such a name changes, so that it can
	// be kept
	dot1xDACLVersioned = "#ACSACL#-"

	dot1xDACLRounds  = 32
	dot1xDACLEntries = 4096
	dot1xDACLKeep    = time.Hour // since its last use
	dot1xDACLCache   = 64
	dot1xDACLTimeout = 10 * time.Second // of a change by the server (CoA)
)

type dot1xACLEntry struct {
	n    int
	text string
}

type dot1xACLLines [2][]dot1xACLEntry // IPv4, IPv6

// read takes an attribute-value pair; ours tells whether it is an entry.
func (l *dot1xACLLines) read(av string) (ours bool, err error) {
	k, v, _ := strings.Cut(av, "=")
	for i, pre := range []string{"ip:inacl", "ipv6:inacl"} {
		rest, ok := strings.CutPrefix(strings.ToLower(k), pre)
		if !ok {
			continue
		}
		n := 0
		if num, has := strings.CutPrefix(rest, "#"); has {
			n, err = strconv.Atoi(num)
		} else if rest != "" {
			err = errors.New("no number")
		}
		if err != nil {
			return true, fmt.Errorf("bad attribute-value pair %q", av)
		}
		l[i] = append(l[i], dot1xACLEntry{n, v})
		return true, nil
	}
	return false, nil
}

// sorted are the entries in the order of their numbers.
func (l *dot1xACLLines) sorted() (acl4, acl6 []string) {
	for i, dst := range []*[]string{&acl4, &acl6} {
		slices.SortStableFunc(l[i], func(a, b dot1xACLEntry) int { return a.n - b.n })
		for _, e := range l[i] {
			*dst = append(*dst, e.text)
		}
	}
	return acl4, acl6
}

type dot1xDACL struct {
	acl4, acl6 []string
	used       time.Time
}

// dot1xDACLRequest asks for a list, or for more of it.
func dot1xDACLRequest(name string, state []byte, nas string, local netip.Addr, secret []byte) ([]byte, *radiusPacket, error) {
	p, err := newRadiusRequest(radAccessRequest)
	if err != nil {
		return nil, nil, err
	}
	p.addString(radUserName, name)
	radiusNAS(p, nas, local)
	p.add(radVendorSpecific, radiusCiscoAVPair("aaa:service=ip_admission"))
	p.add(radVendorSpecific, radiusCiscoAVPair("aaa:event=acl-download"))
	if state != nil {
		p.add(radState, state)
	}
	b, err := radiusSign(p, secret)
	return b, p, err
}

// download gets one list from a server.
func (c *dot1xClient) download(ctx context.Context, e *aaaEngine, x dot1xServer, name string) (acl4, acl6 []string, err error) {
	key := fmt.Sprintf("%s %d %s", x.s.Address, x.s.authPort(), name)
	keep := strings.HasPrefix(name, dot1xDACLVersioned)
	c.mu.Lock()
	l := c.lists[key]
	if l != nil {
		l.used = time.Now()
	}
	c.mu.Unlock()
	if l != nil {
		return l.acl4, l.acl6, nil
	}
	var lines dot1xACLLines
	var state []byte
	for round := 0; ; round++ {
		if round == dot1xDACLRounds {
			return nil, nil, errors.New("it does not end")
		}
		resp, err := e.radiusExchange(ctx, x.g, x.s, x.s.authPort(), func(local netip.Addr) ([]byte, *radiusPacket, error) {
			return dot1xDACLRequest(name, state, e.nas, local, []byte(x.s.Key))
		})
		if err != nil {
			return nil, nil, fmt.Errorf("server %s: %w", x.s.Name, err)
		}
		if resp.Code != radAccessAccept && resp.Code != radAccessChallenge {
			return nil, nil, fmt.Errorf("server %s does not have it", x.s.Name)
		}
		got := false
		for _, av := range ciscoAVPairs(resp) {
			ours, err := lines.read(av)
			if err != nil {
				return nil, nil, err
			}
			got = got || ours
		}
		if len(lines[0])+len(lines[1]) > dot1xDACLEntries {
			return nil, nil, fmt.Errorf("more than %d entries", dot1xDACLEntries)
		}
		if resp.Code == radAccessAccept {
			break
		}
		state = nil
		for _, a := range resp.Attrs {
			if a.Type == radState {
				state = a.Value
			}
		}
		if state == nil || !got {
			return nil, nil, fmt.Errorf("server %s: a challenge without a State or without entries", x.s.Name)
		}
	}
	if acl4, acl6 = lines.sorted(); len(acl4)+len(acl6) == 0 {
		return nil, nil, fmt.Errorf("server %s sent no entries", x.s.Name)
	}
	if keep {
		c.keepList(key, &dot1xDACL{acl4, acl6, time.Now()})
	}
	return acl4, acl6, nil
}

func (c *dot1xClient) keepList(key string, l *dot1xDACL) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.lists == nil {
		c.lists = map[string]*dot1xDACL{}
	}
	oldest := ""
	for k, o := range c.lists {
		if l.used.Sub(o.used) > dot1xDACLKeep {
			delete(c.lists, k)
		} else if oldest == "" || o.used.Before(c.lists[oldest].used) {
			oldest = k
		}
	}
	if len(c.lists) >= dot1xDACLCache {
		delete(c.lists, oldest)
	}
	c.lists[key] = l
}

// fill puts the entries of the lists that a grant names into it.
func (c *dot1xClient) fill(ctx context.Context, e *aaaEngine, x dot1xServer, g *dot1xGrant) error {
	for _, name := range g.DACL {
		acl4, acl6, err := c.download(ctx, e, x, name)
		if err != nil {
			return fmt.Errorf("the downloadable access list %s: %w", chPrintable(name), err)
		}
		if len(acl4) > 0 && len(g.ACL4) > 0 || len(acl6) > 0 && len(g.ACL6) > 0 {
			return fmt.Errorf("the downloadable access list %s: there is another list for the same address family", chPrintable(name))
		}
		// the cache keeps its own
		g.ACL4, g.ACL6 = append(g.ACL4, acl4...), append(g.ACL6, acl6...)
	}
	return nil
}

// Download fills a grant that came without a question (CoA): from the first server that
// has the lists.
func (c *dot1xClient) Download(g *dot1xGrant) error {
	e := c.engine()
	if e == nil {
		return errors.New("AAA is off (aaa new-model)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), dot1xDACLTimeout)
	defer cancel()
	err := errors.New("no RADIUS server (aaa authentication dot1x default group radius)")
	for _, x := range c.servers(e, e.cfg.Dot1x, "auth") {
		n := *g
		if err = c.fill(ctx, e, x, &n); err == nil {
			*g = n
			return nil
		}
	}
	return err
}

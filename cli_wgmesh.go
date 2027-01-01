package main

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

type wgPaths struct {
	Paths    []wgPathStatus
	Rejected uint64
	Problem  string
	// Problems are the parts that fail while the rest of the mesh works
	Problems []string `json:",omitempty"`
	// Underlay is the mesh's "vrf" (wg_underlay.go), FwMark its devices' mark
	Underlay string `json:",omitempty"`
	FwMark   uint32 `json:",omitempty"`
}

func (m *wgMesh) status() wgPaths {
	v := m.view.Load()
	st := wgPaths{Paths: slices.Clone(v.paths), Rejected: m.rejected.Load(), Problem: v.problem, Problems: v.problems, FwMark: m.underlay.Load()}
	m.b.mu.Lock()
	if m.cfg != nil && m.cfg.WGMesh != nil {
		st.Underlay = m.cfg.WGMesh.VRF
	}
	m.b.mu.Unlock()
	slices.SortFunc(st.Paths, func(a, b wgPathStatus) int {
		if a.Device != b.Device {
			return strings.Compare(a.Device, b.Device)
		}
		return strings.Compare(a.Site, b.Site)
	})
	return st
}

func (c *cliCtx) showWGPaths() error {
	var st wgPaths
	if err := c.get("/api/wgmesh/paths", &st); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "WireGuard mesh paths, rejected advertisements %d\n", st.Rejected)
	if st.Underlay != "" {
		fmt.Fprintf(c.out, "  Underlay vrf %s (fwmark %#x)\n", st.Underlay, st.FwMark)
	}
	if st.Problem != "" {
		fmt.Fprintf(c.out, "  Idle: %s\n", st.Problem)
	}
	for _, p := range st.Problems {
		fmt.Fprintf(c.out, "  Problem: %s\n", p)
	}
	for _, p := range st.Paths {
		note := ""
		if p.Stale {
			note = ", stale (no anchor vouches for it)"
		}
		if p.NextKey != "" {
			note += ", next key " + p.NextKey
		}
		fmt.Fprintf(c.out, "  %s site %s via %s %s, epoch %d, key %s%s\n", p.Device, p.Site, p.Endpoint, p.State, p.Epoch, p.Fingerprint, note)
		if p.Problem != "" {
			fmt.Fprintf(c.out, "    Problem: %s\n", p.Problem)
		}
		if p.NAT != nil {
			c.showNATPath(p.NAT, time.Now())
		}
		hs := "never"
		if !p.LastHandshake.IsZero() {
			hs = p.LastHandshake.Format(time.RFC3339)
		}
		fmt.Fprintf(c.out, "    Last handshake %s, rx %d tx %d, AllowedIPs %v\n", hs, p.RxBytes, p.TxBytes, p.AllowedIPs)
		if !p.NextProbe.IsZero() {
			fmt.Fprintf(c.out, "    Next probe %s, backoff %ds, %s\n", p.NextProbe.Format(time.RFC3339), p.Backoff, p.Result)
		}
	}
	return nil
}

func (c *cliCtx) showWGSites() error {
	var st wgSites
	if err := c.get("/api/wgmesh/sites", &st); err != nil {
		return err
	}
	days := func(d time.Duration) string {
		switch {
		case d < 0:
			return "EXPIRED " + (-d).Round(time.Minute).String() + " ago"
		case d >= 48*time.Hour:
			return fmt.Sprintf("%dd", int(d.Hours()/24))
		}
		return d.Round(time.Minute).String()
	}
	if st.Own != nil {
		fmt.Fprintf(c.out, "This site %s (%s), AS %d, certificate serial %d expires %s (in %s)\n", st.Own.Site, st.Own.Role, st.Own.ASN, st.Own.Serial, st.Own.Expires.UTC().Format(time.RFC3339), days(st.Own.CertRemaining))
	}
	fmt.Fprintf(c.out, "WireGuard mesh sites: %d\n", len(st.Sites))
	for _, s := range st.Sites {
		state := "fresh"
		if s.Stale {
			state = "stale (no anchor vouches for it)"
		}
		fmt.Fprintf(c.out, "  %s %s, AS %d, epoch %d, key %s, %s\n", s.Site, s.Role, s.ASN, s.Epoch, s.Fingerprint, state)
		extra := ""
		if s.Direct {
			extra += ", direct session"
		}
		if s.NextKey != "" {
			extra += ", next key " + s.NextKey
		}
		if s.List != 0 {
			extra += fmt.Sprintf(", revocation list %d", s.List)
		}
		fmt.Fprintf(c.out, "    Certificate serial %d expires %s (in %s), advertisement %s old, from %s%s\n", s.Serial, s.Expires.UTC().Format(time.RFC3339), days(s.CertRemaining), s.AdvertAge, s.From, extra)
	}
	return nil
}

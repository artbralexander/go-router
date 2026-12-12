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
}

func (m *wgMesh) status() wgPaths {
	v := m.view.Load()
	st := wgPaths{Paths: slices.Clone(v.paths), Rejected: m.rejected.Load(), Problem: v.problem}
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
	if st.Problem != "" {
		fmt.Fprintf(c.out, "  Idle: %s\n", st.Problem)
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

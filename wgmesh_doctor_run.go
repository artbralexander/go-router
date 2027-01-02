package main

// What surrounds the check of the mesh (wgmesh_doctor.go): the few packets it sends, what it
// asks the kernel, its endpoint, and its command on a router and on a small anchor.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	wgTestLongest = 30 * time.Second
	wgKnockWait   = time.Second
)

// wgTesting lets one test run at a time: two would only send twice as much.
var wgTesting sync.Mutex

type wgTestReq struct {
	Site string `json:"site,omitempty"` // a site ID; empty: this site and a look at all others
}

// wgKnock sends one octet to a UDP port. nil or errKnockSilent mean that nothing came back; any
// other error is the answer of a host or router on the way. Nobody takes the octet for a message:
// enrollment counts it as malformed, and WireGuard drops it.
func wgKnock(ctx context.Context, vrf string, to netip.AddrPort) error {
	d := net.Dialer{}
	if vrf != "" {
		d.Control = bindToDevice(vrf)
	}
	c, err := d.DialContext(ctx, "udp", to.String())
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.Write([]byte{0}); err != nil {
		return err
	}
	_ = c.SetReadDeadline(time.Now().Add(wgKnockWait))
	_, err = c.Read(make([]byte, 64))
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() || err == nil {
		return errKnockSilent
	}
	return err
}

// meshTestEnv asks the real system.
func (r *Router) meshTestEnv(c *Config) wgTestEnv {
	var vrfs []string
	for _, v := range c.VRFs {
		vrfs = append(vrfs, v.Name)
	}
	diag := defaultDiagEnv(func() []string { return vrfs })
	env := wgTestEnv{
		route: func(vrf string, to netip.Addr) (FwdLookup, error) {
			return fwdLookup(vrfs, map[string]string{"dest": to.String(), "vrf": vrf})
		},
		linkMTU: func(name string) int {
			i, err := net.InterfaceByName(name)
			if err != nil {
				return 0
			}
			return i.MTU
		},
		knock: wgKnock,
		ping: func(ctx context.Context, vrf string, from, to netip.Addr, size int, df bool) (bool, string, error) {
			one := 1
			p := pingReq{diagTarget: diagTarget{Dest: to.String(), VRF: vrf}, Repeat: 1, Size: size, DF: df, Timeout: &one}
			if from.IsValid() {
				p.Source = from.String()
			}
			got, why := false, ""
			err := runPing(ctx, diag, p, func(e pingEvent) error {
				if e.Type == "probe" {
					got, why = e.Code == "!", e.Message
				}
				return nil
			})
			return got, why, err
		},
		fence: wgFenceMark,
		addresses: func(name string) []netip.Addr {
			if name != "" {
				return meshInterfaceAddresses(name)
			}
			var out []netip.Addr
			all, _ := net.InterfaceAddrs()
			for _, a := range all {
				if p, err := netip.ParsePrefix(a.String()); err == nil {
					out = append(out, p.Addr().Unmap())
				}
			}
			return out
		},
		inVRF: ifaceMaster,
	}
	if !r.anchor { // a small anchor leaves the firewall of its host alone, and does not know it
		env.firewall = func(k FWPacket) (*FWExplain, error) { return explainFirewall(c, k) }
		env.ntp = func() *NTPStatus {
			if e := r.ntpEngine(); e != nil {
				s := e.status()
				return &s
			}
			return nil
		}
	}
	return env
}

func (r *Router) registerMeshTest(mux *apiMux) {
	// It waits for answers, so it runs without the router's state lock, which it takes only to
	// find its objects.
	mux.Handle("POST /api/wgmesh/test", unlockedAPI{localOnly(func(w http.ResponseWriter, req *http.Request) {
		var q wgTestReq
		if err := decodeDiagBody(req, &q); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var site netip.Addr
		if q.Site != "" {
			var err error
			if site, err = netip.ParseAddr(q.Site); err != nil || site.Zone() != "" {
				http.Error(w, "site: a site ID is needed, such as 10.255.0.7", http.StatusBadRequest)
				return
			}
		}
		if !wgTesting.TryLock() {
			http.Error(w, "a test of the mesh is running already", http.StatusTooManyRequests)
			return
		}
		defer wgTesting.Unlock()
		if !diagAcquire() {
			http.Error(w, "too many diagnostics running, try again later", http.StatusTooManyRequests)
			return
		}
		defer diagRelease()
		ctx, cancel := context.WithTimeout(req.Context(), wgTestLongest)
		defer cancel()
		r.stateMu.RLock()
		c, m := r.config(), r.mesh()
		env := r.meshTestEnv(c)
		r.stateMu.RUnlock()
		rep := wgMeshTest(ctx, env, c, m, keyStoreFor(r.cfgPath), site, time.Now())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rep)
	})})
}

// ---------------------------------------------------------------- the command

func meshTestNode() *cliNode {
	return kw("wireguard", "WireGuard",
		kw("mesh", "Check the whole chain of the mesh, and name the first thing that is wrong",
			kw("site", "Everything up to one other site",
				param("SITE-ID", "Site ID").do(func(c *cliCtx, a []string) error { return c.testMesh(a[len(a)-1]) })),
		).do(func(c *cliCtx, _ []string) error { return c.testMesh("") }))
}

func (c *cliCtx) testMesh(site string) error {
	cl, base := c.client(wgTestLongest + 10*time.Second)
	rep, err := askMeshTest(cl, base, site)
	if err != nil {
		return err
	}
	showMeshTest(c.out, rep)
	return nil
}

func askMeshTest(cl *http.Client, base, site string) (*wgTestReport, error) {
	b, _ := json.Marshal(wgTestReq{site})
	req, err := http.NewRequest(http.MethodPost, base+"/api/wgmesh/test", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "bgprouter")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach router daemon: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, errors.New(orStr(strings.TrimSpace(string(b)), resp.Status))
	}
	rep := &wgTestReport{}
	return rep, json.NewDecoder(resp.Body).Decode(rep)
}

// showMeshTest prints every link of the chain, and the first fault at length at the end, where
// the reader's eyes are.
func showMeshTest(w io.Writer, r *wgTestReport) {
	head := "WireGuard mesh test of site " + orStr(r.Site, "(none)")
	if r.Role != "" {
		head += " (" + r.Role + ")"
	}
	if r.Target != "" {
		head += ", toward site " + r.Target
	}
	fmt.Fprintln(w, head)
	marks := map[string]string{wgTestOK: "ok", wgTestFailed: "FAILED", wgTestUnknown: "UNKNOWN", wgTestWarning: "warning", wgTestSkipped: "-"}
	for i, c := range r.Checks {
		fmt.Fprintf(w, "  %-8s %s: %s\n", marks[c.State], c.Step, c.Found)
		if c.State == wgTestOK || c.State == wgTestSkipped || i == r.First {
			continue
		}
		showMeshCheck(w, c, "           ")
	}
	if len(r.Sent) > 0 {
		fmt.Fprintf(w, "Sent: %s\n", strings.Join(r.Sent, "; "))
	}
	if r.First < 0 || r.First >= len(r.Checks) {
		fmt.Fprintln(w, "Nothing is wrong as far as this side can see.")
		return
	}
	c := r.Checks[r.First]
	what := "The first thing that is wrong"
	if c.State == wgTestUnknown {
		what = "The first thing that does not work, for a reason that cannot be seen from here"
	}
	fmt.Fprintf(w, "\n%s is \"%s\":\n  %s\n", what, c.Step, c.Found)
	showMeshCheck(w, c, "  ")
}

func showMeshCheck(w io.Writer, c wgTestCheck, in string) {
	for i, h := range c.How {
		label := "How it knows: "
		if i > 0 {
			label = "              "
		}
		fmt.Fprintf(w, "%s%s%s\n", in, label, h)
	}
	if c.Do != "" {
		fmt.Fprintf(w, "%sWhat to do:   %s\n", in, c.Do)
	}
}

// anchorTest is "bgprouter anchor test": 0 nothing is wrong, 1 something is.
func anchorTest(api, site string, out io.Writer) (int, error) {
	cl, base := apiClient(api, wgTestLongest+10*time.Second)
	rep, err := askMeshTest(cl, base, site)
	if err != nil {
		return 1, err
	}
	showMeshTest(out, rep)
	if rep.Result != wgTestOK {
		return 1, nil
	}
	return 0, nil
}

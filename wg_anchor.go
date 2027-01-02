package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"
)

// ============================================================================
// "bgprouter anchor": only the anchor of a WireGuard mesh, on a host that is no router
// (docs/wg-anchor.md). It is the router's own start path with fewer units: what a small
// anchor runs is anchorUnits, and what its configuration may contain is anchorLines. It
// writes no route but the mesh's own, cleans up nothing that it finds on its host, and
// does not take orders that would act on the host.
// ============================================================================

// anchorMode is set before the daemon starts and never changes.
var anchorMode atomic.Bool

// exitConfig is the exit status for a configuration that a small anchor does not run
// (EX_CONFIG): trying again does not help.
const exitConfig = 78

// anchorUnits are the units of a small anchor. Another service of an anchor gets its place
// here, and its lines in anchorLines.
var anchorUnits = []string{"logging", "log-timestamps", "bfd", "bgp", "wireguard-mesh", "wireguard-relay"}

// unitList is what the reconciler works with.
func (r *Router) unitList(old, target *Config) []*unit {
	list := r.units(old, target)
	if !r.anchor {
		return list
	}
	return slices.DeleteFunc(list, func(u *unit) bool { return !slices.Contains(anchorUnits, u.name) })
}

// anchorLines are the lines a small anchor accepts, by their first words, and the lines
// inside of them; nil means every line inside. What is accepted once must stay accepted, so
// a line is added here only when the anchor does what it says.
var anchorLines = map[string][]string{
	"router-id":                    nil,
	"api socket":                   nil,
	"service interface-naming":     nil,
	"service commit-mode":          nil,
	"service timestamps":           nil,
	"configuration mode exclusive": nil,
	"archive":                      {"maximum"},
	"logging buffered":             nil,
	"logging console":              nil,
	"logging host":                 nil,
	"logging level":                nil,
	"logging trap":                 nil,
	"logging facility":             nil,
	"bfd":                          {"profile"},
	"ip prefix-list":               nil,
	"ipv6 prefix-list":             nil,
	"bgp community-list":           nil,
	"bgp large-community-list":     nil,
	"bgp extcommunity-list":        nil,
	"bgp as-path":                  nil,
	"route-map": {"match ip address prefix-list", "match ipv6 address prefix-list", "match community", "match large-community", "match extcommunity",
		"match as-path", "match metric", "match local-preference", "match origin", "match peer", "set local-preference", "set metric", "set weight",
		"set origin", "set as-path", "set community", "set large-community", "set extcommunity", "set comm-list", "set large-comm-list",
		"set ip next-hop", "set ipv6 next-hop global", "call", "on-match", "continue", "description"},
	"wireguard mesh": {"local-identity key", "next-identity key", "next-certificate", "rotation-delay", "shared-secret key",
		"signing key", "certificate", "site-id", "role anchor", "tunnel-type", "container-subtlv", "listen-port", "enrollment",
		"automatic-sessions", "discovery-only", "source-interface", "endpoint advertise ipv4 static", "endpoint advertise ipv4 dynamic",
		"endpoint advertise ipv6 static", "endpoint advertise ipv6 dynamic", "path-preference", "path probe-interval",
		"keepalive", "site-cache", "anchor", "trust", "metrics listen", "relay", "issuer"},
	"router bgp": {"bgp default ipv4-unicast", "bgp default route-target filter", "bgp connect-retry", "bgp listen range", "bgp listen limit",
		"bgp graceful-shutdown", "timers bgp", "neighbor", "exit-address-family", "address-family ipv4 unicast", "address-family ipv6 unicast",
		"address-family vpnv4", "address-family vpnv6"},
}

// anchorRefuses names what a configuration has that a small anchor does not run, and what it
// lacks to be an anchor.
func anchorRefuses(c *Config) (out []string) {
	cp := *c
	cp.InterfaceNaming = ""
	for _, l := range parseCfgTree(renderIOS(&cp)) {
		inside, ok := []string(nil), false
		for words, in := range anchorLines {
			if hasWords(strings.TrimPrefix(l.text, "no "), words) {
				inside, ok = in, true
			}
		}
		if !ok {
			out = append(out, fmt.Sprintf("%q", l.text))
			continue
		}
		if inside == nil {
			continue
		}
		for _, x := range l.children {
			if !anyWords(x.text, inside) {
				out = append(out, fmt.Sprintf("%q under %q", x.text, l.text))
			}
			for _, y := range x.children { // address families, BFD profiles
				if !anyWords(y.text, []string{"neighbor", "detect-multiplier", "receive-interval", "transmit-interval", "passive-mode", "shutdown"}) {
					out = append(out, fmt.Sprintf("%q under %q", y.text, x.text))
				}
			}
		}
	}
	return out
}

// admitConfig says whether this daemon runs a configuration: a router runs every valid one, a
// small anchor only what is an anchor's. Whatever starts, applies or saves one asks here.
func admitConfig(c *Config) error {
	if !anchorMode.Load() || c == nil {
		return nil
	}
	if bad := anchorRefuses(c); len(bad) > 0 {
		more := ""
		if len(bad) > 12 {
			more = fmt.Sprintf(" and %d more", len(bad)-12)
			bad = bad[:12]
		}
		return fmt.Errorf("the small anchor does not run: %s%s. Remove these lines, or run the full router (docs/wg-anchor.md)", strings.Join(bad, ", "), more)
	}
	switch {
	case c.WGMesh == nil || c.WGMesh.role() != wgRoleAnchor:
		return errors.New(`the small anchor needs "wireguard mesh" with "role anchor"`)
	case c.BGP == nil:
		return errors.New(`the small anchor needs "router bgp ASN": the sites' sessions run in it`)
	}
	overlay := func(what string, n NeighborConfig) error {
		if c.BGP.effective(n).WGOverlay {
			return nil
		}
		return fmt.Errorf("the small anchor has BGP sessions only inside the mesh: %s needs \"transport overlay\"", what)
	}
	for _, n := range c.BGP.Neighbors {
		if err := overlay("neighbor "+n.Address, n); err != nil {
			return err
		}
	}
	for _, lr := range c.BGP.ListenRanges {
		if err := overlay("the listen range "+lr.Prefix, NeighborConfig{PeerGroup: lr.PeerGroup}); err != nil {
			return err
		}
	}
	return nil
}

// anchorListen is where a small anchor's BGP listens: on its site ID, which only the control
// tunnel reaches, and not on port 179 of every address of the host. "" on a router, and
// while there is no site ID.
func (r *Router) anchorListen(c *Config) string {
	if !r.anchor || c.WGMesh == nil {
		return ""
	}
	id, err := netip.ParseAddr(c.WGMesh.SiteID)
	if err != nil {
		return "127.0.0.1:179" // no session is possible yet
	}
	return net.JoinHostPort(id.String(), "179")
}

// anchorOrders are the changes a small anchor takes over its API: everything else that is not
// only read would act on the host, or on a service that does not run.
var anchorOrders = []string{"/api/config", "/api/bgp/clear", "/api/wgmesh", "/api/wireguard/keys", "/api/aaa", "/api/cli", "/api/logs/clear", "/api/diag"}

func anchorAPI(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet && req.Method != http.MethodHead &&
			!slices.ContainsFunc(anchorOrders, func(p string) bool {
				return req.URL.Path == p || strings.HasPrefix(req.URL.Path, p+"/")
			}) {
			http.Error(w, "the small anchor does not do this: it leaves its host alone and runs only the mesh", http.StatusNotImplemented)
			return
		}
		next.ServeHTTP(w, req)
	})
}

// ---------------------------------------------------------------- the command

const anchorUsage = `usage:
  bgprouter anchor [-config FILE] [-debug]          run the anchor
  bgprouter anchor init -address A[,A6] -site-id ID -asn N (-root-key KEY | -shared-secret) [options]
                                                    make its keys and configuration; -issuer: it also
                                                    renews certificates and takes join tokens
  bgprouter anchor check [-config FILE]             would this configuration run?
  bgprouter anchor health [-api SOCKET]             can sites enroll with the running anchor?
  bgprouter anchor test [-site ID] [-api SOCKET]    check everything, or what concerns one site, and say what is wrong`

const defaultConfigPath = "/etc/bgprouter/config.json"

func runAnchor(args []string, in io.Reader, out, errOut io.Writer) int {
	op := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		op, args = args[0], args[1:]
	}
	fail := func(err error, code int) int {
		fmt.Fprintln(errOut, err)
		return code
	}
	fs := flag.NewFlagSet("anchor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	parse := func() error {
		if err := fs.Parse(args); err != nil {
			return fmt.Errorf("%v\n%s", err, anchorUsage)
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected %q\n%s", fs.Arg(0), anchorUsage)
		}
		return nil
	}
	switch op {
	case "":
		path, debug := fs.String("config", defaultConfigPath, ""), fs.Bool("debug", false, "")
		if err := parse(); err != nil {
			return fail(err, 2)
		}
		anchorMode.Store(true)
		serve(path, debug)
		return 0
	case "init":
		if err := anchorInit(fs, parse, in, out, time.Now()); err != nil {
			return fail(err, 1)
		}
		return 0
	case "check":
		path := fs.String("config", defaultConfigPath, "")
		if err := parse(); err != nil {
			return fail(err, 2)
		}
		c, err := loadConfig(*path)
		if err == nil {
			anchorMode.Store(true)
			err = admitConfig(c)
		}
		if err != nil {
			return fail(err, exitConfig)
		}
		fmt.Fprintln(out, "the small anchor runs this configuration")
		return 0
	case "health":
		api := fs.String("api", apiAddress(), "")
		if err := parse(); err != nil {
			return fail(err, 2)
		}
		if err := anchorHealth(func(path string, v any) error { return anchorGet(*api, path, v) }); err != nil {
			return fail(err, 1)
		}
		fmt.Fprintln(out, "sites can enroll")
		return 0
	case "test":
		api, site := fs.String("api", apiAddress(), ""), fs.String("site", "", "")
		if err := parse(); err != nil {
			return fail(err, 2)
		}
		code, err := anchorTest(*api, *site, out)
		if err != nil {
			return fail(err, 1)
		}
		return code
	}
	return fail(errors.New(anchorUsage), 2)
}

func anchorGet(api, path string, v any) error {
	cl, base := apiClient(api, 5*time.Second)
	resp, err := cl.Get(base + path)
	if err != nil {
		return apiUnreachable(api, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: %s", path, resp.Status)
	}
	return json.NewDecoder(resp.Body).Decode(v)
}

// anchorHealth says why no site can enroll with the anchor: its certificate, a port, its
// tunnel device or BGP. That no site is there is not a fault of the anchor.
func anchorHealth(get func(path string, v any) error) error {
	var st wgLocalStatus
	if err := get("/api/wgmesh/status", &st); err != nil {
		return err
	}
	if len(st.Reasons) > 0 {
		return errors.New(strings.Join(st.Reasons, ", "))
	}
	if st.Enrollment == nil {
		return errors.New("the mesh does not run")
	}
	if p := st.Enrollment.Problem; p != "" {
		return fmt.Errorf("enrollment port %d: %s", st.Enrollment.Port, p)
	}
	var paths wgPaths
	if err := get("/api/wgmesh/paths", &paths); err != nil {
		return err
	}
	if paths.Problem != "" {
		return errors.New(paths.Problem)
	}
	for _, p := range paths.Problems {
		what, _, _ := strings.Cut(p, ": ")
		if slices.Contains([]string{"wg-ctl", "wg-ctl settings", "wg-ctl link", "wg-ctl peers", "wg-ctl address", "netlink", "site ID", "identity key"}, what) {
			return errors.New(p)
		}
	}
	var sys struct {
		Degraded []string `json:"degraded"`
	}
	if err := get("/api/system", &sys); err != nil {
		return err
	}
	if len(sys.Degraded) > 0 {
		return fmt.Errorf("not running: %s", strings.Join(sys.Degraded, ", "))
	}
	return nil
}

package main

// Application recognition: the unit, the loops around the engine, the API and the
// commands. See docs/nbar.md.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// nbarRuntime is the running recognition; one per process, as the kernel's table is.
type nbarRuntime struct {
	mu       sync.Mutex
	on       bool
	cfg      *Config
	script   string
	err      string
	problems []string
	eng      *nbarEngine
	k        *nbarKern
	stats    nbarStats
	// faked in the tests
	load func(script string) error
	list func() ([]byte, error)
}

var nbar = nbarRuntime{load: applyFirewall, list: func() ([]byte, error) {
	return exec.Command("nft", "-j", "list", "counters", "table", "inet", nbarTableName).Output()
}}

// nbarDNS is told the answers of the router's DNS server while policy routing uses
// applications; it must not wait.
var nbarDNS atomic.Pointer[func(client netip.Addr, q, res *dnsMsg)]

func (r *Router) nbarUnit() *unit {
	return &unit{name: "nbar", class: classUpdate,
		spec: func(c *Config) any {
			if !nbarActive(c) {
				return nil
			}
			var custom []NBARCustom
			if nc := c.nbarConfig(); nc != nil {
				custom = nc.Custom
			}
			return struct {
				Script   string
				Custom   []NBARCustom
				Policy   []string
				Problems []string
			}{nbarScript(c), custom, nbarPBRApps(c), nbarProblems(c)}
		},
		start: func(c *Config) error {
			if r.super == nil || r.ctx == nil {
				return nil
			}
			r.onStop("nbar", nbar.stop)
			if err := nbar.start(c); err != nil {
				return r.optional("nbar", err)
			}
			answers := make(chan nbarAnswer, 256)
			f := func(client netip.Addr, q, res *dnsMsg) { nbar.dns(answers, client, q, res) }
			nbarDNS.Store(&f)
			r.onStop("nbar", func() { nbarDNS.Store(nil) })
			r.launch("nbar", "nbar", func(ctx context.Context) error { return nbar.run(ctx, answers) })
			return nil
		},
		update: func(_, c *Config) error { return nbar.update(c) },
	}
}

func (n *nbarRuntime) start(c *Config) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.k = &nbarKern{}
	n.eng = newNBAREngine(n.k)
	n.stats.reset()
	n.on, n.cfg, n.script, n.err = true, nil, "", ""
	if err := ctAcct.hold("nbar"); err != nil {
		n.err = "connection accounting cannot be turned on: " + err.Error()
		return fmt.Errorf("application recognition: %s", n.err)
	}
	if err := n.apply(c); err != nil {
		n.err = err.Error()
		return err
	}
	// connections keep their labels over a restart of the daemon
	ids := newNBARTable(c.nbarConfig()).names
	n.forget(func(id int) bool { _, ok := ids[id]; return id != 0 && !ok })
	return nil
}

func (n *nbarRuntime) stop() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.on {
		return
	}
	if err := n.load(nbarNftClear); err != nil {
		slog.Warn("application recognition: cannot remove table inet "+nbarTableName, "err", err)
	}
	ctAcct.release("nbar")
	n.eng.closeKernel()
	n.on, n.eng, n.k, n.cfg, n.script, n.problems, n.err = false, nil, nil, nil, "", nil, ""
	n.stats.reset()
}

func (n *nbarRuntime) update(c *Config) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.on {
		return nil
	}
	old := map[int]string{}
	if n.cfg != nil {
		old = newNBARTable(n.cfg.nbarConfig()).names
	}
	if err := n.apply(c); err != nil {
		n.err = err.Error()
		return err
	}
	n.err = ""
	now := newNBARTable(c.nbarConfig()).names
	stale := map[int]bool{}
	for id, name := range old {
		if now[id] != name {
			stale[id] = true
		}
	}
	if len(stale) > 0 {
		n.forget(func(id int) bool { return stale[id] })
	}
	return nil
}

// apply loads the table if it differs, and gives the engine its configuration.
func (n *nbarRuntime) apply(c *Config) error {
	if s := nbarScript(c); s != n.script {
		n.count() // a new table counts from zero
		if err := n.load(s); err != nil {
			return fmt.Errorf("application recognition: %w", err)
		}
		n.script = s
		n.stats.loaded(c)
	}
	n.cfg = c
	n.eng.configure(c)
	ps := nbarProblems(c)
	for _, p := range ps {
		if !slices.Contains(n.problems, p) {
			slog.Warn("application recognition: " + p)
		}
	}
	n.problems = ps
	return nil
}

func (n *nbarRuntime) forget(stale func(int) bool) {
	if err := n.k.forget(stale); err != nil {
		slog.Warn("application recognition: connections with an application that has changed keep it", "err", err)
	}
}

// closeKernel ends the engine's use of the kernel; packets that still come are ignored.
func (g *nbarEngine) closeKernel() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if k, ok := g.k.(*nbarKern); ok {
		k.close()
	}
	g.k = nbarNoKernel{}
}

type nbarNoKernel struct{}

func (nbarNoKernel) setApp(nbarConn, int) (bool, error)                     { return false, nil }
func (nbarNoKernel) learn(bool, []nbarLearnKey, map[nbarLearnKey]int) error { return nil }

type nbarAnswer struct {
	client netip.Addr
	names  []string
	addrs  []netip.Addr
	ttl    uint32
}

// nbarAnswerOf takes the names and addresses from an answer; ok is false when it has none.
func nbarAnswerOf(client netip.Addr, q, res *dnsMsg) (a nbarAnswer, ok bool) {
	if res == nil || q.QType != dnsTypeA && q.QType != dnsTypeAAAA {
		return a, false
	}
	a = nbarAnswer{client: client.Unmap().WithZone(""), names: []string{nameKey(q.QName)}, ttl: 3600}
	for _, rr := range res.Answer {
		switch {
		case rr.Type == dnsTypeCNAME && len(a.names) < 8:
			a.names = append(a.names, nameKey(rr.Data))
		case (rr.Type == dnsTypeA || rr.Type == dnsTypeAAAA) && len(a.addrs) < 16:
			if ip, ok := netip.AddrFromSlice(rr.Data); ok {
				a.addrs = append(a.addrs, ip)
				a.ttl = min(a.ttl, rr.TTL)
			}
		}
	}
	return a, len(a.addrs) > 0 && a.client.IsValid()
}

func (n *nbarRuntime) dns(ch chan<- nbarAnswer, client netip.Addr, q, res *dnsMsg) {
	if a, ok := nbarAnswerOf(client, q, res); ok {
		select {
		case ch <- a:
		default: // the connection is then recognised by its own packets
		}
	}
}

// run feeds the engine until ctx ends.
func (n *nbarRuntime) run(ctx context.Context, answers <-chan nbarAnswer) error {
	n.mu.Lock()
	g := n.eng
	n.mu.Unlock()
	if g == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	loop := func(every time.Duration, f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(every)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					f()
				}
			}
		}()
	}
	loop(nbarRetryEvery, g.again)
	loop(time.Second, func() { g.tick(time.Now()) })
	loop(nbarRateEvery, func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		if n.on && n.eng == g && len(n.cfg.NBAR.discovery()) > 0 {
			n.count()
		}
	})
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-ctx.Done():
				return
			case a := <-answers:
				g.answered(a.client, a.names, a.addrs, time.Duration(a.ttl)*time.Second, time.Now())
			}
		}
	}()
	return runNBARLog(ctx, func(b []byte, e *CTEntry) { g.packet(b, e, time.Now()) }, func() { g.lost(1) })
}

// count reads the kernel's counters; n.mu is held.
func (n *nbarRuntime) count() {
	if n.script == "" {
		return
	}
	b, err := n.list()
	if err != nil {
		slog.Debug("application recognition: the counters cannot be read", "err", err)
		return
	}
	cs := parseNBARCounters(b)
	n.stats.take(cs, time.Now())
	n.eng.mu.Lock()
	n.eng.count.OverHost, n.eng.count.OverTotal = cs["over_host"][0], cs["over_total"][0]
	n.eng.mu.Unlock()
}

// parseNBARCounters reads "nft -j list counters": packets and bytes by name.
func parseNBARCounters(b []byte) map[string][2]uint64 {
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
				Bytes   uint64 `json:"bytes"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	out := map[string][2]uint64{}
	if json.Unmarshal(b, &doc) != nil {
		return out
	}
	for _, x := range doc.Nftables {
		if x.Counter != nil {
			out[x.Counter.Name] = [2]uint64{x.Counter.Packets, x.Counter.Bytes}
		}
	}
	return out
}

// ---------------------------------------------------------------- the kernel's messages

const (
	nfulaPayload  = 9 // attributes of nfnetlink_log
	nfulaCT       = 18
	ctaLabels     = 22 // of ctnetlink
	ctaLabelsMask = 23
)

// parseNBARLog takes the packet and its connection from an nfnetlink_log message.
func parseNBARLog(b []byte) (packet []byte, e CTEntry, ok bool) {
	if len(b) < 4 {
		return nil, e, false
	}
	a := parseAttrs(b[4:])
	packet = a[nfulaPayload]
	if len(packet) == 0 || len(a[nfulaCT]) == 0 {
		return nil, e, false
	}
	fam := byte(2)
	if packet[0]>>4 == 6 {
		fam = 10
	}
	e, err := parseCTEntry(append([]byte{fam, 0, 0, 0}, a[nfulaCT]...))
	return packet, e, err == nil
}

// encodeNBARLabel changes the label bits in mask of a connection.
func encodeNBARLabel(c nbarConn, label, mask []byte) []byte {
	fam := byte(2)
	if c.Src.Is6() {
		fam = 10
	}
	b := nlNested([]byte{fam, 0, 0, 0}, ctaTupleOrig, encodeCTTuple(CTTuple{Src: c.Src, Dst: c.Dst, SPort: c.SPort, DPort: c.DPort}, int(c.Proto)))
	if c.Zone != 0 {
		b = rtattr(b, ctaZone, be16(c.Zone))
	}
	return rtattr(rtattr(b, ctaLabels, label), ctaLabelsMask, mask)
}

// nbarMaps writes the maps of the servers that policy routing expects applications from.
type nbarMaps struct{}

func (nbarMaps) learn(flush bool, del []nbarLearnKey, add map[nbarLearnKey]int) error {
	return nftSetApply(nbarLearnOps(flush, del, add))
}

func nbarLearnOps(flush bool, del []nbarLearnKey, add map[nbarLearnKey]int) []nftSetOp {
	ops := map[string]*nftSetOp{}
	for _, s := range []string{"seen4", "seen6", "asked4", "asked6"} {
		ops[s] = &nftSetOp{Family: "inet", Table: nbarTableName, Set: s, Flush: flush}
	}
	at := func(k nbarLearnKey) (*nftSetOp, []byte) {
		set, key := "asked", append(k.Src.AsSlice(), k.Dst.AsSlice()...)
		if k.Port != 0 {
			set = "seen" // every part of a key fills whole 4 byte registers
			key = append(key, k.Proto, 0, 0, 0, byte(k.Port>>8), byte(k.Port), 0, 0)
		}
		if k.Src.Is6() {
			return ops[set+"6"], key
		}
		return ops[set+"4"], key
	}
	for _, k := range del {
		o, key := at(k)
		o.DelKeys = append(o.DelKeys, nftKV{Key: key})
	}
	for k, app := range add {
		o, key := at(k)
		o.AddKeys = append(o.AddKeys, nftKV{Key: key, Data: nbarLabel(0, app)})
	}
	var out []nftSetOp
	for _, s := range slices.Sorted(maps.Keys(ops)) {
		if o := ops[s]; o.Flush || len(o.DelKeys)+len(o.AddKeys) > 0 {
			out = append(out, *o)
		}
	}
	return out
}

// nbarScrub takes the elements of recognition's sets and maps, which say which host used
// which server, out of a listing of the ruleset for the support archive.
func nbarScrub(ruleset string) string {
	var b strings.Builder
	in, skip := false, false
	for line := range strings.Lines(ruleset) {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(line, "table ") {
			in = strings.HasPrefix(line, "table inet "+nbarTableName+" ")
		}
		if in && strings.HasPrefix(t, "elements = {") {
			skip = true
		}
		if !skip {
			b.WriteString(line)
		} else if strings.HasSuffix(t, "}") {
			skip = false
		}
	}
	return b.String()
}

// ---------------------------------------------------------------- API

// NBARStatus is the answer of /api/nbar.
type NBARStatus struct {
	Active     bool            `json:"active"`
	Error      string          `json:"error,omitempty"`
	UsedBy     []string        `json:"used_by"`
	Interfaces []NBARInterface `json:"interfaces"`
	Counters   NBARCounters    `json:"counters"`
	Problems   []string        `json:"problems"`
}

// NBARApplication is an entry of /api/nbar/applications.
type NBARApplication struct {
	Name        string `json:"name"`
	ID          int    `json:"id"`
	Description string `json:"description,omitempty"`
	Custom      bool   `json:"custom,omitempty"`
}

func nbarUsers(c *Config) []string {
	out := []string{}
	for _, i := range c.NBAR.discovery() {
		out = append(out, "ip nbar protocol-discovery on "+i)
	}
	for _, i := range nbarQoSIfaces(c) {
		out = append(out, "service-policy on "+i)
	}
	if a := nbarPBRApps(c); len(a) > 0 {
		out = append(out, "policy routing: "+strings.Join(a, " "))
	}
	return out
}

func (n *nbarRuntime) status() NBARStatus {
	n.mu.Lock()
	defer n.mu.Unlock()
	st := NBARStatus{Active: n.on && n.err == "", Error: n.err, UsedBy: []string{}, Interfaces: []NBARInterface{}, Problems: append([]string{}, n.problems...)}
	if !n.on || n.cfg == nil {
		return st
	}
	n.count()
	st.UsedBy = nbarUsers(n.cfg)
	st.Interfaces = n.stats.list(newNBARTable(n.cfg.nbarConfig()))
	st.Counters = n.eng.counters()
	return st
}

// traffic is what the interfaces counted when they were last read, for the metrics.
func (n *nbarRuntime) traffic() []NBARInterface {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.on || n.cfg == nil {
		return nil
	}
	return n.stats.list(newNBARTable(n.cfg.nbarConfig()))
}

func nbarApplications(cfg *NBARConfig) []NBARApplication {
	t := newNBARTable(cfg)
	var out []NBARApplication
	for _, id := range sortedInts(t.names) {
		a := NBARApplication{Name: t.names[id], ID: id, Custom: t.custom[t.names[id]]}
		if b := nbarBuiltin(a.Name); b != nil {
			a.Description = b.Help
		}
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b NBARApplication) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// nbarNamesReq selects what POST /api/nbar/names shows.
type nbarNamesReq struct {
	Host    string `json:"host,omitempty"` // this client only
	Seconds int    `json:"seconds,omitempty"`
}

const nbarNamesMax = 3600 // seconds

func registerNBARAPI(mux *apiMux, cfg func() *Config) {
	js := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /api/nbar", func(w http.ResponseWriter, _ *http.Request) { js(w, nbar.status()) })
	mux.HandleFunc("GET /api/nbar/applications", func(w http.ResponseWriter, _ *http.Request) { js(w, nbarApplications(cfg().nbarConfig())) })
	mux.HandleFunc("POST /api/nbar/clear", func(w http.ResponseWriter, req *http.Request) {
		nbar.mu.Lock()
		defer nbar.mu.Unlock()
		if nbar.on {
			nbar.count()
		}
		js(w, map[string]int{"cleared": nbar.stats.clear(req.URL.Query().Get("interface"))})
	})
	mux.Handle("POST /api/nbar/names", unlockedAPI{localOnly(nbar.names)})
}

// names shows server names while the request lasts. They go to this client and nowhere
// else; that somebody looked is logged.
func (n *nbarRuntime) names(w http.ResponseWriter, req *http.Request) {
	var q nbarNamesReq
	if err := decodeDiagBody(req, &q); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var host netip.Addr
	if q.Host != "" {
		a, err := netip.ParseAddr(q.Host)
		if err != nil {
			http.Error(w, fmt.Sprintf("bad address %q", q.Host), http.StatusBadRequest)
			return
		}
		host = a.Unmap()
	}
	if q.Seconds <= 0 || q.Seconds > nbarNamesMax {
		q.Seconds = nbarNamesMax
	}
	n.mu.Lock()
	g := n.eng
	n.mu.Unlock()
	if g == nil {
		http.Error(w, "application recognition is not active (see show ip nbar statistics)", http.StatusConflict)
		return
	}
	ch, stop := g.follow()
	if ch == nil {
		http.Error(w, "too many sessions show server names already", http.StatusTooManyRequests)
		return
	}
	defer stop()
	slog.Info("application recognition: server names are shown to a session", "seconds", q.Seconds)
	s := newDiagStream(w)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	end := time.NewTimer(time.Duration(q.Seconds) * time.Second)
	defer end.Stop()
	for {
		select {
		case <-req.Context().Done():
			return
		case <-end.C:
			return
		case x := <-ch:
			if host.IsValid() && x.Client != host.String() {
				continue
			}
			if s.send(x) != nil {
				return
			}
		}
	}
}

// ---------------------------------------------------------------- commands

func nbarShowNode() *cliNode {
	show := func(iface, top int) func(*cliCtx, []string) error {
		return func(c *cliCtx, a []string) error {
			name, n := "", 0
			if iface >= 0 {
				name = a[iface]
			}
			if top >= 0 {
				n = atoi(a[top])
			}
			return c.showNBARDiscovery(name, n)
		}
	}
	top := func(at, iface int) *cliNode {
		return kw("top-n", "Only the applications with the most traffic", param("<1-255>", "Number of applications").do(show(iface, at)))
	}
	return kw("nbar", "Application recognition",
		kw("protocol-discovery", "Traffic of each application",
			kw("interface", "On one interface", interfaceParam("Interface name", top(1, 0)).do(show(0, -1))),
			top(0, -1),
		).do(show(-1, -1)),
		kw("protocol-id", "Applications that can be recognised",
			param("WORD", "Application").do(func(c *cliCtx, a []string) error { return c.showNBARApps(a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return c.showNBARApps("") }),
		kw("statistics", "State, limits and counters of the recognition").do(func(c *cliCtx, _ []string) error { return c.showNBARStatistics() }))
}

func nbarClearNode() *cliNode {
	return kw("nbar", "Application recognition", kw("protocol-discovery", "Traffic of each application",
		kw("interface", "On one interface", interfaceParam("Interface name").do(func(c *cliCtx, a []string) error {
			return c.post("/api/nbar/clear?interface=" + url.QueryEscape(a[0]))
		}))).do(func(c *cliCtx, _ []string) error { return c.post("/api/nbar/clear") }))
}

func nbarMonitorNode() *cliNode {
	secs := func(host bool) *cliNode {
		return kw("seconds", "How long", param("<1-3600>", "Seconds").do(func(c *cliCtx, a []string) error {
			if host {
				return c.monitorNBAR(a[0], atoi(a[1]))
			}
			return c.monitorNBAR("", atoi(a[0]))
		}))
	}
	return kw("ip", "IP", kw("nbar", "Connections as their application is recognised, with the server's name",
		kw("host", "Connections of one inside host", param("A.B.C.D | X:X::X", "Address of the host", secs(true)).do(func(c *cliCtx, a []string) error { return c.monitorNBAR(a[0], 0) })),
		secs(false),
	).do(func(c *cliCtx, _ []string) error { return c.monitorNBAR("", 0) }))
}

func (c *cliCtx) monitorNBAR(host string, seconds int) error {
	fmt.Fprintln(c.out, "Server names are personal data: shown here only, not stored. Ctrl-C ends.")
	err := c.diagCall("/api/nbar/names", nbarNamesReq{Host: host, Seconds: seconds}, func(b []byte) error {
		var n NBARName
		if err := json.Unmarshal(b, &n); err != nil {
			return err
		}
		_, err := fmt.Fprintf(c.out, "%s %s > %s %s %s %s\n", n.Time.Local().Format("15:04:05"), n.Client, n.Server, n.Protocol, n.Application, orStr(n.Name, "-"))
		return err
	})
	if errors.Is(err, errDiagAborted) {
		return nil
	}
	return err
}

func (c *cliCtx) nbarStatus() (NBARStatus, error) {
	var st NBARStatus
	err := c.get("/api/nbar", &st)
	return st, err
}

func (c *cliCtx) showNBARDiscovery(iface string, top int) error {
	st, err := c.nbarStatus()
	if err != nil {
		return err
	}
	if st.Error != "" {
		fmt.Fprintf(c.out, "%% %s\n", st.Error)
	}
	shown := false
	for _, i := range st.Interfaces {
		if iface != "" && i.Interface != iface {
			continue
		}
		shown = true
		fmt.Fprintf(c.out, "\n %s\n\n", displayName(i.Interface, c.cisco))
		fmt.Fprintf(c.out, " %-24s %12s %15s %11s %12s %15s %11s\n", "Protocol", "In packets", "In bytes", "In bit/s", "Out packets", "Out bytes", "Out bit/s")
		var sum NBARCount
		for x, a := range i.Applications {
			sum.InPackets, sum.InBytes, sum.InBps = sum.InPackets+a.InPackets, sum.InBytes+a.InBytes, sum.InBps+a.InBps
			sum.OutPackets, sum.OutBytes, sum.OutBps = sum.OutPackets+a.OutPackets, sum.OutBytes+a.OutBytes, sum.OutBps+a.OutBps
			if top == 0 || x < top {
				fmt.Fprintln(c.out, nbarLine(a.Application, a))
			}
		}
		fmt.Fprintln(c.out, nbarLine("Total", sum))
	}
	if !shown {
		if iface != "" {
			return fmt.Errorf("no ip nbar protocol-discovery on %s", displayName(iface, c.cisco))
		}
		fmt.Fprintln(c.out, "No interface has ip nbar protocol-discovery.")
	}
	return nil
}

func nbarLine(name string, a NBARCount) string {
	return fmt.Sprintf(" %-24s %12d %15d %11d %12d %15d %11d", name, a.InPackets, a.InBytes, a.InBps, a.OutPackets, a.OutBytes, a.OutBps)
}

func (c *cliCtx) showNBARApps(name string) error {
	var as []NBARApplication
	if err := c.get("/api/nbar/applications", &as); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%-24s %4s  %-8s %s\n", "Protocol", "ID", "Type", "Description")
	found := false
	for _, a := range as {
		if name != "" && a.Name != name {
			continue
		}
		found = true
		typ := "built-in"
		if a.Custom {
			typ = "custom"
		}
		fmt.Fprintln(c.out, strings.TrimRight(fmt.Sprintf("%-24s %4d  %-8s %s", a.Name, a.ID, typ, a.Description), " "))
	}
	if !found {
		return fmt.Errorf("no application %s", name)
	}
	return nil
}

func (c *cliCtx) showNBARStatistics() error {
	st, err := c.nbarStatus()
	if err != nil {
		return err
	}
	w := c.out
	switch {
	case st.Error != "":
		fmt.Fprintf(w, "Application recognition: failed: %s\n", st.Error)
	case !st.Active:
		fmt.Fprintln(w, "Application recognition is not active: nothing uses it (ip nbar protocol-discovery, match protocol).")
	default:
		fmt.Fprintln(w, "Application recognition: active")
	}
	for _, u := range st.UsedBy {
		fmt.Fprintf(w, "  used by %s\n", u)
	}
	for _, p := range st.Problems {
		fmt.Fprintf(w, "%% %s\n", p)
	}
	if !st.Active {
		return nil
	}
	n := st.Counters
	fmt.Fprintf(w, "Connections: %d recognised, %d unknown, %d in progress (at most %d, %d per host)\n", n.Recognised, n.Unknown, n.Following, nbarMaxFlows, nbarFlowsPerHost)
	fmt.Fprintf(w, "Packets: %d looked at, %d unreadable, %d lost\n", n.Packets, n.Unreadable, n.Lost)
	fmt.Fprintf(w, "Not looked at: %d over the limit of a host (%d/s), %d over the limit of all (%d/s)\n", n.OverHost, nbarHostRate, n.OverTotal, nbarTotalRate)
	fmt.Fprintf(w, "No room to follow: %d packets, results that came too late: %d\n", n.NoRoom, n.NotWritten)
	fmt.Fprintf(w, "Servers remembered for policy routing: %d (at most %d)\n", n.Remembered, nbarLearnMax)
	return nil
}

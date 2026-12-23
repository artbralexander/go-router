package main

// Port security (IOS "switchport port-security"): a limit on the source MAC
// addresses a switch port or bridge-group port accepts. See docs/layer2.md.
//
// The kernel enforces it with the nftables table "bridge bgprouter_portsec": per
// port a dynamic set of secure addresses whose size is the maximum. A frame from a
// known address passes; a new address is added while the set has room; otherwise
// the frame is dropped before the bridge learns its address. The daemon reads the
// violation counters every second: "shutdown" takes the port down (err-disabled
// until "clear port-security" or errdisable recovery), "restrict" logs, "protect" only drops.

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"
)

const portSecTable = "bgprouter_portsec"

// PortSecurityConf is one interface's "switchport port-security" lines.
type PortSecurityConf struct {
	Interface string   `json:"interface"`
	Enabled   bool     `json:"enabled,omitempty"`       // "switchport port-security"
	Maximum   int      `json:"maximum,omitempty"`       // secure addresses, default 1
	Violation string   `json:"violation,omitempty"`     // shutdown (default), restrict, protect
	MACs      []string `json:"mac_addresses,omitempty"` // static secure addresses, xxxx.xxxx.xxxx
}

func (p PortSecurityConf) max() int {
	if p.Maximum == 0 {
		return 1
	}
	return p.Maximum
}

func (p PortSecurityConf) violation() string {
	if p.Violation == "" {
		return "shutdown"
	}
	return p.Violation
}

func validatePortSecurity(c *Config) error {
	seen := map[string]bool{}
	for _, p := range c.PortSecurity {
		if seen[p.Interface] {
			return fmt.Errorf("port-security: interface %s twice", p.Interface)
		}
		seen[p.Interface] = true
		if p.Maximum < 0 || p.Maximum > 4096 {
			return fmt.Errorf("port-security %s: maximum must be 1-4096", p.Interface)
		}
		if !slices.Contains([]string{"", "shutdown", "restrict", "protect"}, p.Violation) {
			return fmt.Errorf("port-security %s: violation must be shutdown, restrict or protect", p.Interface)
		}
		if len(p.MACs) > p.max() {
			return fmt.Errorf("port-security %s: %d secure addresses exceed the maximum %d", p.Interface, len(p.MACs), p.max())
		}
		for _, m := range p.MACs {
			hw, err := net.ParseMAC(m)
			if err != nil || len(hw) != 6 || hw[0]&1 != 0 {
				return fmt.Errorf("port-security %s: bad unicast MAC address %q", p.Interface, m)
			}
		}
		if !p.Enabled {
			continue
		}
		var port *L2Port
		if c.L2 != nil {
			port = c.L2.port(p.Interface)
		}
		if port == nil || (port.Mode == "" && !port.Switchport && port.BridgeGroup == 0) {
			return fmt.Errorf("port-security %s: the interface is not a switch port or bridge-group port", p.Interface)
		}
	}
	return nil
}

// portSecEnabled returns the enforced ports, sorted by interface: their index is the
// number in the nftables names.
func portSecEnabled(c *Config) []PortSecurityConf {
	var out []PortSecurityConf
	for _, p := range c.PortSecurity {
		if p.Enabled {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b PortSecurityConf) int { return strings.Compare(a.Interface, b.Interface) })
	return out
}

// portSecScript is the nftables table for the enforced ports ("" for none).
func portSecScript(ports []PortSecurityConf) string {
	if len(ports) == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table bridge %s\ndelete table bridge %s\ntable bridge %s {\n", portSecTable, portSecTable, portSecTable)
	for i, p := range ports {
		fmt.Fprintf(&b, "  set s%d { type ether_addr; size %d; flags dynamic;", i, p.max())
		if len(p.MACs) > 0 {
			var els []string
			for _, m := range p.MACs {
				hw, _ := net.ParseMAC(m)
				els = append(els, hw.String())
			}
			fmt.Fprintf(&b, " elements = { %s };", strings.Join(els, ", "))
		}
		b.WriteString(" }\n")
		fmt.Fprintf(&b, "  set x%d { type ether_addr; size 16; flags dynamic,timeout; timeout 10m; }\n", i)
		fmt.Fprintf(&b, "  counter v%d { }\n", i)
	}
	b.WriteString("  chain pre {\n    type filter hook prerouting priority -300; policy accept;\n")
	for i, p := range ports {
		fmt.Fprintf(&b, "    iifname %q jump p%d\n", p.Interface, i)
	}
	b.WriteString("  }\n")
	for i, p := range ports {
		fmt.Fprintf(&b, "  chain p%d {\n    ether saddr @s%d accept\n    add @s%d { ether saddr } accept\n", i, i, i)
		// the set is full: a violation (the add above breaks off its rule)
		fmt.Fprintf(&b, "    update @x%d { ether saddr }\n", i)
		if p.violation() == "protect" {
			b.WriteString("    drop\n  }\n")
			continue
		}
		fmt.Fprintf(&b, "    counter name \"v%d\" drop\n  }\n", i)
	}
	b.WriteString("}\n")
	return b.String()
}

// portSecState is what the table holds for one port.
type portSecState struct {
	learned    []string // the set: static and learned addresses
	violators  []string // recent violating addresses
	violations uint64
}

// parsePortSecJSON reads "nft -j list table bridge bgprouter_portsec".
func parsePortSecJSON(data []byte) (map[int]*portSecState, error) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	out := map[int]*portSecState{}
	get := func(i int) *portSecState {
		if out[i] == nil {
			out[i] = &portSecState{}
		}
		return out[i]
	}
	for _, o := range doc.Nftables {
		if raw, ok := o["set"]; ok {
			var s struct {
				Name string            `json:"name"`
				Elem []json.RawMessage `json:"elem"`
			}
			if json.Unmarshal(raw, &s) != nil || len(s.Name) < 2 {
				continue
			}
			var i int
			if _, err := fmt.Sscanf(s.Name[1:], "%d", &i); err != nil {
				continue
			}
			var addrs []string
			for _, e := range s.Elem {
				var str string
				if json.Unmarshal(e, &str) == nil {
					addrs = append(addrs, str)
					continue
				}
				var obj struct {
					Elem struct {
						Val string `json:"val"`
					} `json:"elem"`
				}
				if json.Unmarshal(e, &obj) == nil && obj.Elem.Val != "" {
					addrs = append(addrs, obj.Elem.Val)
				}
			}
			for k, a := range addrs {
				if hw, err := net.ParseMAC(a); err == nil {
					addrs[k] = ciscoMAC(hw.String())
				}
			}
			slices.Sort(addrs)
			switch s.Name[0] {
			case 's':
				get(i).learned = addrs
			case 'x':
				get(i).violators = addrs
			}
		}
		if raw, ok := o["counter"]; ok {
			var c struct {
				Name    string `json:"name"`
				Packets uint64 `json:"packets"`
			}
			if json.Unmarshal(raw, &c) == nil && strings.HasPrefix(c.Name, "v") {
				var i int
				if _, err := fmt.Sscanf(c.Name[1:], "%d", &i); err == nil {
					get(i).violations = c.Packets
				}
			}
		}
	}
	return out, nil
}

// portSecBackend is the kernel side; tests replace it.
type portSecBackend interface {
	load(script string) error
	remove() error
	list() ([]byte, error)
	flush(set string, static []string) error
	setLink(iface string, up bool) error
	carrier(iface string) bool
}

type portSecKernel struct{}

func (portSecKernel) load(script string) error {
	err := applyFirewall(script)
	if err != nil && applyFirewall("table bridge "+portSecTable+"\ndelete table bridge "+portSecTable+"\n") != nil {
		// nft can crash on the full script when the family is missing: name the cause
		return fmt.Errorf("the kernel has no nftables bridge family (CONFIG_NF_TABLES_BRIDGE): %w", err)
	}
	return err
}
func (portSecKernel) remove() error {
	out, err := exec.Command("nft", "delete", "table", "bridge", portSecTable).CombinedOutput()
	if err != nil && !strings.Contains(string(out), "No such file") {
		return fmt.Errorf("nft: %s", strings.TrimSpace(string(out)))
	}
	return nil
}
func (portSecKernel) list() ([]byte, error) {
	return exec.Command("nft", "-j", "list", "table", "bridge", portSecTable).Output()
}
func (portSecKernel) flush(set string, static []string) error {
	s := fmt.Sprintf("flush set bridge %s %s\n", portSecTable, set)
	if len(static) > 0 {
		var els []string
		for _, m := range static {
			hw, _ := net.ParseMAC(m)
			els = append(els, hw.String())
		}
		s += fmt.Sprintf("add element bridge %s %s { %s }\n", portSecTable, set, strings.Join(els, ", "))
	}
	return applyFirewall(s)
}

// setLink goes through the registry of err-disabled ports (errdisable.go): another
// cause may hold the port down as well.
func (portSecKernel) setLink(iface string, up bool) error {
	if up {
		return errDisabled.clear(iface, errPortSec)
	}
	return errDisabled.disable(iface, errPortSec, "port security violation")
}
func (portSecKernel) carrier(iface string) bool {
	b, err := os.ReadFile("/sys/class/net/" + iface + "/carrier")
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// PortSecStatus is one port in /api/port-security.
type PortSecStatus struct {
	Interface   string   `json:"interface"`
	Enabled     bool     `json:"enabled"`
	Maximum     int      `json:"maximum"`
	Violation   string   `json:"violation"`
	Status      string   `json:"status"` // secure-up, secure-down, secure-shutdown, disabled
	Static      []string `json:"static,omitempty"`
	Addresses   []string `json:"addresses,omitempty"` // all secure addresses
	Violations  uint64   `json:"violations"`
	LastSource  string   `json:"last_source,omitempty"`
	Violators   []string `json:"violators,omitempty"`
	ErrDisabled string   `json:"err_disabled,omitempty"` // when the port was shut down
	Error       string   `json:"error,omitempty"`        // why the table could not be loaded
}

type portSec struct {
	mu      sync.Mutex
	be      portSecBackend
	confs   []PortSecurityConf // every configured port (also those not enabled)
	ports   []PortSecurityConf // enforced, in table order
	script  string
	err     string
	base    map[string]uint64 // violations already acted on, by interface
	counts  map[string]uint64 // violations since the table was loaded (or cleared)
	last    map[string]string
	errdis  map[string]time.Time
	carrier map[string]bool
	state   map[int]*portSecState
	stop    chan struct{}
	done    chan struct{}
	now     func() time.Time
}

func newPortSec(be portSecBackend) *portSec {
	return &portSec{be: be, base: map[string]uint64{}, counts: map[string]uint64{}, last: map[string]string{},
		errdis: map[string]time.Time{}, carrier: map[string]bool{}, now: time.Now}
}

// configure loads the table when the enforced ports change.
func (s *portSec) configure(c *Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.confs = slices.Clone(c.PortSecurity)
	ports := portSecEnabled(c)
	script := portSecScript(ports)
	if script == s.script {
		s.ports = ports
		return nil
	}
	// ports no longer enforced come back up
	for name := range s.errdis {
		if !slices.ContainsFunc(ports, func(p PortSecurityConf) bool { return p.Interface == name && p.violation() == "shutdown" }) {
			_ = s.be.setLink(name, true)
			delete(s.errdis, name)
		}
	}
	var err error
	if script == "" {
		err = s.be.remove()
	} else {
		err = s.be.load(script)
	}
	if err != nil {
		s.err = err.Error()
		return fmt.Errorf("port-security: %w", err)
	}
	s.err = ""
	s.script, s.ports = script, ports
	s.base, s.counts, s.state = map[string]uint64{}, map[string]uint64{}, nil
	return nil
}

func (s *portSec) start() {
	s.stop, s.done = make(chan struct{}), make(chan struct{})
	go func() {
		defer close(s.done)
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-s.stop:
				return
			case <-t.C:
				s.poll()
			}
		}
	}()
}

// shutdown stops the poller, removes the table and brings err-disabled ports up.
func (s *portSec) shutdown() {
	if s.stop != nil {
		close(s.stop)
		<-s.done
		s.stop = nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.script != "" {
		if err := s.be.remove(); err != nil {
			slog.Warn("port-security: remove table", "err", err)
		}
	}
	for name := range s.errdis {
		_ = s.be.setLink(name, true)
	}
	s.errdis, s.script, s.ports = map[string]time.Time{}, "", nil
}

// poll reads the counters and sets, and acts on new violations and lost links.
func (s *portSec) poll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.script == "" {
		return
	}
	data, err := s.be.list()
	if err != nil {
		return
	}
	st, err := parsePortSecJSON(data)
	if err != nil {
		return
	}
	prev := s.state
	s.state = st
	for i, p := range s.ports {
		ps := st[i]
		if ps == nil {
			continue
		}
		name := p.Interface
		// a port that loses its link forgets the addresses it learned (as IOS does)
		up := s.be.carrier(name)
		if was, ok := s.carrier[name]; ok && was && !up && s.errdis[name].IsZero() {
			if err := s.be.flush(fmt.Sprintf("s%d", i), p.MACs); err == nil {
				ps.learned = slices.Clone(p.MACs)
			}
		}
		s.carrier[name] = up
		// an err-disabled port whose device was recreated came back with its link up
		if up && !s.errdis[name].IsZero() {
			if err := s.be.setLink(name, false); err != nil {
				slog.Warn("port-security: cannot shut the port down", "interface", name, "err", err)
			}
		}
		if ps.violations < s.base[name] { // the table was reloaded
			s.base[name] = 0
		}
		n := ps.violations - s.base[name]
		if n == 0 {
			continue
		}
		s.base[name] = ps.violations
		s.counts[name] += n
		// the last source is an address that was not violating before, if any
		var old []string
		if prev[i] != nil {
			old = prev[i].violators
		}
		for _, v := range ps.violators {
			if !slices.Contains(old, v) || s.last[name] == "" {
				s.last[name] = v
			}
		}
		switch p.violation() {
		case "shutdown":
			if s.errdis[name].IsZero() {
				slog.Warn("port-security violation, port err-disabled", "interface", name, "address", s.last[name])
				if err := s.be.setLink(name, false); err != nil {
					slog.Warn("port-security: cannot shut the port down", "interface", name, "err", err)
				}
				s.errdis[name] = s.now()
			}
		case "restrict":
			slog.Warn("port-security violation", "interface", name, "address", s.last[name], "frames", n)
		}
	}
}

// clear forgets the learned addresses of one port (or all) and recovers
// err-disabled ports.
func (s *portSec) clear(iface string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for i, p := range s.ports {
		if iface != "" && p.Interface != iface {
			continue
		}
		found = true
		if err := s.be.flush(fmt.Sprintf("s%d", i), p.MACs); err != nil {
			return err
		}
		if !s.errdis[p.Interface].IsZero() {
			if err := s.be.setLink(p.Interface, true); err != nil {
				return err
			}
			delete(s.errdis, p.Interface)
			slog.Info("port-security: port recovered", "interface", p.Interface)
		}
		s.counts[p.Interface] = 0
	}
	if !found && iface != "" {
		return fmt.Errorf("port security is not enabled on %s", iface)
	}
	return nil
}

func (s *portSec) status() []PortSecStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []PortSecStatus{}
	for _, p := range s.confs {
		ps := PortSecStatus{Interface: p.Interface, Enabled: p.Enabled, Maximum: p.max(), Violation: p.violation(), Static: p.MACs, Status: "disabled"}
		i := slices.IndexFunc(s.ports, func(q PortSecurityConf) bool { return q.Interface == p.Interface })
		if i >= 0 {
			ps.Status = "secure-down"
			if s.carrier[p.Interface] {
				ps.Status = "secure-up"
			}
			if t := s.errdis[p.Interface]; !t.IsZero() {
				ps.Status, ps.ErrDisabled = "secure-shutdown", t.UTC().Format(time.RFC3339)
			}
			if st := s.state[i]; st != nil {
				ps.Addresses, ps.Violators = st.learned, st.violators
			}
			ps.Violations, ps.LastSource = s.counts[p.Interface], s.last[p.Interface]
		}
		if p.Enabled && s.err != "" {
			ps.Status, ps.Error = "not enforced", s.err
		}
		out = append(out, ps)
	}
	slices.SortFunc(out, func(a, b PortSecStatus) int { return strings.Compare(a.Interface, b.Interface) })
	return out
}

// recovered is called when the port comes back by the recovery timer, "clear errdisable"
// or "shutdown" and "no shutdown". It starts again with its static addresses.
func (s *portSec) recovered(iface string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.errdis[iface].IsZero() {
		return
	}
	delete(s.errdis, iface)
	for i, p := range s.ports {
		if p.Interface == iface {
			if err := s.be.flush(fmt.Sprintf("s%d", i), p.MACs); err != nil {
				slog.Warn("port-security: forgetting the learned addresses", "interface", iface, "err", err)
			}
		}
	}
}

var portSecurity = newPortSec(portSecKernel{})

func init() { errDisabled.onRecover(errPortSec, portSecurity.recovered) }

func (r *Router) portSecUnit() *unit {
	u := &unit{name: "port-security", class: classUpdate, deps: []string{"layer2"},
		spec: func(c *Config) any {
			if len(c.PortSecurity) == 0 {
				return nil
			}
			return c.PortSecurity
		},
		start: func(c *Config) error {
			// a kernel that cannot enforce it must not stop the router: the error is
			// logged and shown by show port-security
			if err := portSecurity.configure(c); err != nil {
				slog.Warn("port security not enforced", "err", err)
			}
			portSecurity.start()
			r.onStop("port-security", func() {
				portSecurity.shutdown()
				portSecurity.mu.Lock()
				portSecurity.confs = nil
				portSecurity.mu.Unlock()
			})
			return nil
		}}
	u.update = func(_, c *Config) error { return portSecurity.configure(c) }
	return u
}

func registerPortSecAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/port-security", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(portSecurity.status())
	})
	mux.Handle("POST /api/port-security/clear", localOnly(func(w http.ResponseWriter, req *http.Request) {
		if err := portSecurity.clear(req.URL.Query().Get("interface")); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("\"ok\"\n"))
	}))
}

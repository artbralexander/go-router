package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The kernel side of ktruth_test.go. Every router is the real daemon (KTRUTH_BIN) in a
// network, mount and host name namespace of its own, with a private /etc, /run and
// /var/lib, so that several run side by side in one privileged container. Needs root:
// lab/kernel/run.sh.

// The test binary is its own snapshot helper: it has to run inside the namespace.
func init() {
	if os.Getenv("KTRUTH_SNAPSHOT") == "" {
		return
	}
	_ = json.NewEncoder(os.Stdout).Encode(ktReadKernel())
	os.Exit(0)
}

func ktReadKernel() ktRaw {
	run := func(name string, a ...string) []byte {
		b, _ := exec.Command(name, a...).Output()
		return b
	}
	js := func(a ...string) json.RawMessage {
		if b := bytes.TrimSpace(run("ip", a...)); json.Valid(b) && len(b) > 0 {
			return b
		}
		return json.RawMessage("[]")
	}
	raw := ktRaw{
		Links: js("-d", "-j", "link", "show"), Addrs: js("-j", "addr", "show"),
		Rules4: js("-j", "-4", "rule", "show"), Rules6: js("-j", "-6", "rule", "show"),
		Routes4: js("-j", "-4", "route", "show", "table", "all"), Routes6: js("-j", "-6", "route", "show", "table", "all"),
		Neigh: js("-j", "neigh", "show"), Proxy: js("-j", "neigh", "show", "proxy"),
		Filters: map[string]string{}, NFT: map[string]string{}, Sysctls: map[string]string{},
		Sockets: string(run("ss", "-H", "-n", "-l", "-t", "-u", "-w")) + string(run("ss", "-H", "-n", "-a", "-0")),
	}
	raw.XfrmPolicies = string(run("ip", "xfrm", "policy", "show"))
	raw.L2TPTunnels, raw.L2TPSessions = js("-j", "l2tp", "show", "tunnel"), js("-j", "l2tp", "show", "session")
	raw.BridgeVLANs = json.RawMessage(run("bridge", "-j", "vlan", "show"))
	raw.FDB = json.RawMessage(run("bridge", "-j", "fdb", "show"))
	for _, b := range []*json.RawMessage{&raw.BridgeVLANs, &raw.FDB} {
		if !json.Valid(*b) {
			*b = json.RawMessage("[]")
		}
	}
	if wg, err := newWGKernel(); err == nil {
		defer wg.Close()
		raw.WireGuard = map[string]string{}
		devs, _ := net.Interfaces()
		for _, i := range devs {
			d, err := wg.Device(i.Name)
			if err != nil || d == nil || !d.HasKey && d.ListenPort == 0 {
				continue
			}
			s := fmt.Sprintf("key %x port %d mark 0x%x", d.PublicKey[:4], d.ListenPort, d.FwMark)
			for _, p := range d.Peers {
				s += fmt.Sprintf(" peer %x endpoint %s allowed %v", p.PublicKey[:4], p.Endpoint, p.AllowedIPs)
			}
			raw.WireGuard[i.Name] = s
		}
	}
	raw.Qdiscs = json.RawMessage("[]")
	if b := bytes.TrimSpace(run("tc", "-j", "qdisc", "show")); json.Valid(b) && len(b) > 0 {
		raw.Qdiscs = b
	}
	devs, _ := os.ReadDir("/sys/class/net")
	for _, d := range devs {
		f := ""
		for _, dir := range []string{"ingress", "egress"} {
			if b := run("tc", "filter", "show", "dev", d.Name(), dir); len(b) > 0 {
				f += dir + " " + string(b)
			}
		}
		if f != "" {
			raw.Filters[d.Name()] = f
		}
	}
	for _, l := range strings.Split(string(run("nft", "list", "tables")), "\n") {
		if f := strings.Fields(l); len(f) == 3 {
			raw.NFT[f[1]+" "+f[2]] = string(run("nft", "list", "table", f[1], f[2]))
		}
	}
	for _, root := range []string{"/proc/sys/net/ipv4", "/proc/sys/net/ipv6", "/proc/sys/net/netfilter", "/proc/sys/net/mpls"} {
		_ = filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
			if err != nil || fi.IsDir() || fi.Mode()&0o400 == 0 {
				return nil
			}
			if p == "/proc/sys/net/ipv4/conf/all/send_redirects" {
				// the kernel's WireGuard driver turns it off with the first device and leaves it;
				// the value of each interface decides as before
				return nil
			}
			switch filepath.Base(p) {
			case "nf_conntrack_count", "tcp_mem", "udp_mem", "tcp_fastopen_key", "stable_secret", "flush", "tcp_available_congestion_control",
				// set on every interface that was given an IPv6 address, and harmless on one
				// that has none now (docs/interfaces.md)
				"keep_addr_on_down":
				return nil
			}
			if b, err := os.ReadFile(p); err == nil {
				raw.Sysctls[strings.TrimPrefix(p, "/proc/sys/net/")] = strings.Join(strings.Fields(string(b)), " ")
			}
			return nil
		})
	}
	return raw
}

// ktRouter is one running router.
type ktRouter struct {
	ns, dir string
	cmd     *exec.Cmd
	log     *os.File
	cli     *cliCtx
	out     *strings.Builder
}

func ktSh(format string, a ...any) error {
	c := fmt.Sprintf(format, a...)
	if out, err := exec.Command("sh", "-c", c).CombinedOutput(); err != nil {
		return fmt.Errorf("%s: %v: %s", c, err, out)
	}
	return nil
}

var (
	ktNum sync.Mutex
	ktSeq int
)

// ktBoot makes a machine with the ports and starts the router on the configuration.
func ktBoot(config string) (*ktRouter, error) {
	ktNum.Lock()
	ktSeq++
	id := ktSeq
	ktNum.Unlock()
	r := &ktRouter{ns: fmt.Sprintf("kt%d", id), dir: fmt.Sprintf("/kt/%d", id), out: &strings.Builder{}}
	setup := []string{
		"mkdir -p " + r.dir + "/conf && cp -a /etc " + r.dir + "/etc",
		"ip netns add " + r.ns + " && ip netns add " + r.ns + "p",
		"ip -n " + r.ns + " link set lo up",
	}
	for _, p := range ktPorts {
		setup = append(setup, r.port(p))
	}
	for _, s := range setup {
		if err := ktSh("%s", s); err != nil {
			return nil, fmt.Errorf("machine: %w", err)
		}
	}
	if err := os.WriteFile(r.dir+"/conf/startup.cfg", []byte(config), 0o600); err != nil {
		return nil, err
	}
	if err := os.Mkdir(r.dir+"/conf/keys", 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(r.dir+"/conf/keys/HOME", []byte("bgprouter-key v1\nkind: wireguard\ndata: "+ktWGKey+"\n"), 0o600); err != nil {
		return nil, err
	}
	var err error
	if r.log, err = os.Create(r.dir + "/log"); err != nil {
		return nil, err
	}
	bin := os.Getenv("KTRUTH_BIN")
	r.cmd = exec.Command("ip", "netns", "exec", r.ns, "unshare", "-m", "-u", "sh", "-c",
		"mount --make-rprivate / && mount --bind "+r.dir+"/etc /etc && mount -t tmpfs tmpfs /run && mkdir -p /run/bgprouter && mkdir -p /var/lib/bgprouter && mount -t tmpfs tmpfs /var/lib/bgprouter && exec "+bin+" -config "+r.dir+"/conf/startup.cfg")
	r.cmd.Stdout, r.cmd.Stderr = r.log, r.log
	r.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	if err := r.cmd.Start(); err != nil {
		return nil, err
	}
	r.cli = &cliCtx{api: fmt.Sprintf("/proc/%d/root%s", r.cmd.Process.Pid, defaultAPISocket), out: r.out, host: "r"}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, err := r.config(); err == nil {
			return r, nil
		}
		if r.cmd.Process.Signal(syscall.Signal(0)) != nil || time.Now().After(deadline) {
			log, _ := os.ReadFile(r.dir + "/log")
			r.halt()
			return nil, fmt.Errorf("the router did not start:\n%s\nconfiguration:\n%s", tailLines(string(log), 15), config)
		}
	}
}

// port is the command that makes a port, plugged in: the same MAC addresses on every
// machine, so that link-local addresses are comparable.
func (r *ktRouter) port(p string) string {
	return fmt.Sprintf("ip -n %s link add %s address 02:00:00:00:00:%02x type veth peer name %s netns %sp && ip -n %s link set %s up && ip -n %sp link set %s up",
		r.ns, p, slices.Index(ktPorts, p)+1, p, r.ns, r.ns, p, r.ns, p)
}

func tailLines(s string, n int) string {
	l := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(l[max(0, len(l)-n):], "\n")
}

// halt pulls the plug: machine and router are gone, nothing is cleaned up gracefully.
func (r *ktRouter) halt() {
	if r == nil {
		return
	}
	_ = ktSh("for p in $(ip netns pids %s); do kill -9 $p; done 2>/dev/null; true", r.ns)
	if r.cmd != nil && r.cmd.Process != nil {
		_ = r.cmd.Process.Kill()
		_ = r.cmd.Wait()
	}
	_ = ktSh("ip netns del %s; ip netns del %sp; true", r.ns, r.ns)
	r.log.Close()
	_ = os.RemoveAll(r.dir)
}

func (r *ktRouter) api(method, path, body string) (string, error) {
	cl, base := apiClient(r.cli.api, 30*time.Second)
	req, err := http.NewRequest(method, base+path, strings.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Requested-With", "bgprouter")
	req.Header.Set("Content-Type", "text/plain")
	resp, err := cl.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("%s %s: %s", method, path, strings.TrimSpace(string(b)))
	}
	return string(b), nil
}

func (r *ktRouter) config() (string, error) { return r.api("GET", "/api/config/ios?secrets=1", "") }

// session types the lines in one "configure terminal" session.
func (r *ktRouter) session(lines []string) error {
	lines = append(append([]string{}, lines...), "end")
	r.out.Reset()
	r.cli.pending = nil
	r.cli.refreshNaming()
	r.cli.readLine = func(string) (string, error) {
		if len(lines) == 0 {
			return "", io.EOF
		}
		l := lines[0]
		lines = lines[1:]
		return l, nil
	}
	return r.cli.configure()
}

// play carries out one operation. history holds the configuration after each step so
// far, the start first. An operation the router refuses is not an error: whatever it
// then runs is what is compared.
func (r *ktRouter) play(o ktOp, history []string) error {
	before := history[len(history)-1]
	settle := func(want string) error { // a rollback happens in the background
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			now, err := r.config()
			if err == nil && now == want {
				return nil
			}
			if time.Now().After(deadline) {
				return fmt.Errorf("the configuration did not go back (%v):\n%s", err, textDiff(want, now))
			}
		}
	}
	switch o.Kind {
	case "cfg":
		return r.session(o.Lines)
	case "revert", "expire":
		// find out what the lines make of the configuration, go back, and make the
		// same change in one step on trial
		if err := r.session(o.Lines); err != nil {
			return err
		}
		target, err := r.config()
		if err != nil {
			return err
		}
		if target == before {
			return nil
		}
		if _, err := r.api("POST", "/api/config/replace", before); err != nil {
			return fmt.Errorf("replace with the configuration from before: %w", err)
		}
		secs := "2"
		if o.Kind == "revert" {
			secs = "300"
		}
		if _, err := r.api("POST", "/api/config?confirm="+secs, target); err != nil {
			return fmt.Errorf("commit on trial: %w", err)
		}
		if o.Kind == "revert" {
			if _, err := r.api("POST", "/api/config/revert", ""); err != nil {
				return fmt.Errorf("revert now: %w", err)
			}
		}
		return settle(before)
	case "rollback":
		_, _ = r.api("POST", "/api/config/rollback?last=1", "") // refused with nothing to go back to
		return nil
	case "back":
		n, _ := strconv.Atoi(o.Arg)
		if _, err := r.api("POST", "/api/config/replace", history[max(0, len(history)-1-n)]); err != nil {
			return fmt.Errorf("replace with an earlier configuration: %w", err)
		}
		return nil
	case "order":
		if to := ktReorder(before); to != before {
			if _, err := r.api("POST", "/api/config/replace", to); err != nil {
				return fmt.Errorf("replace with the VRFs in another order: %w", err)
			}
		}
		return nil
	case "recreate":
		return ktSh("ip -n %s link del %s && sleep 0.5 && %s", r.ns, o.Arg, r.port(o.Arg))
	case "flap":
		return ktSh("ip -n %s link set %s down; sleep 0.3; ip -n %s link set %s up; sleep 0.3", r.ns+"p", o.Arg, r.ns+"p", o.Arg)
	}
	return fmt.Errorf("unknown operation %q", o.Kind)
}

func (r *ktRouter) snapshot() (ktState, error) {
	self, err := os.Executable()
	if err != nil {
		return nil, err
	}
	c := exec.Command("ip", "netns", "exec", r.ns, self)
	c.Env = append(os.Environ(), "KTRUTH_SNAPSHOT=1")
	b, err := c.Output()
	if err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	var raw ktRaw
	if err := json.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("snapshot: %w", err)
	}
	return raw.normalise(), nil
}

// ktFresh gives the kernel state of a fresh boot on a configuration, once it has come to
// rest. Boots are remembered: reducing a sequence asks for the same ones again.
type ktFresh struct {
	mu   sync.Mutex
	seen map[string]ktState
}

func (f *ktFresh) state(config string, patient bool) (ktState, error) {
	f.mu.Lock()
	st, ok := f.seen[config]
	f.mu.Unlock()
	if ok && !patient {
		return st, nil
	}
	r, err := ktBoot(config)
	if err != nil {
		return nil, err
	}
	defer r.halt()
	quiet := 1500 * time.Millisecond
	if patient {
		quiet = 7 * time.Second // services rescan their interfaces every 5 s
	}
	since := time.Now()
	for deadline := time.Now().Add(40 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		now, err := r.snapshot()
		if err != nil {
			return nil, err
		}
		if st == nil || st.diff(now) != "" {
			st, since = now, time.Now()
		}
		if time.Since(since) > quiet {
			break
		}
	}
	f.mu.Lock()
	f.seen[config] = st
	f.mu.Unlock()
	return st, nil
}

type ktFailure struct {
	step                   int
	kind, detail, config   string
	log                    string
	infrastructureProblems error
}

// ktPlay runs a sequence on a new router and compares after every step. nil: the kernel
// was right all along.
func ktPlay(ops []ktOp, fresh *ktFresh, trace func(string, ...any)) *ktFailure {
	r, err := ktBoot(ktBase)
	if err != nil {
		return &ktFailure{step: -1, infrastructureProblems: err}
	}
	defer r.halt()
	cur, err := r.config()
	if err != nil {
		return &ktFailure{step: -1, infrastructureProblems: err}
	}
	history := []string{cur}
	failed := func(i int, kind, detail string) *ktFailure {
		log, _ := os.ReadFile(r.dir + "/log")
		cfg, _ := r.config()
		return &ktFailure{step: i, kind: kind, detail: detail, config: cfg, log: tailLines(string(log), 25)}
	}
	for i, o := range ops {
		t0 := time.Now()
		if err := r.play(o, history); err != nil {
			return failed(i, "operation", err.Error())
		}
		cfg, err := r.config()
		if err != nil {
			return failed(i, "router", "it no longer answers: "+err.Error())
		}
		history = append(history, cfg)
		want, err := fresh.state(cfg, false)
		if err != nil {
			return failed(i, "boot", "a router does not boot on the running configuration: "+err.Error())
		}
		// a change may take effect a moment later; what is still different then is wrong
		var live ktState
		var d string
		for deadline := time.Now().Add(8 * time.Second); ; time.Sleep(200 * time.Millisecond) {
			if live, err = r.snapshot(); err != nil {
				return failed(i, "router", err.Error())
			}
			if d = want.diff(live); d == "" || time.Now().After(deadline) {
				break
			}
		}
		if d != "" { // before blaming the router: was the fresh boot at rest?
			if want, err = fresh.state(cfg, true); err == nil {
				if live, err = r.snapshot(); err == nil {
					d = want.diff(live)
				}
			}
			if d != "" {
				return failed(i, want.kinds(live), d)
			}
		}
		trace("  step %d (%.1fs) %s", i+1, time.Since(t0).Seconds(), o)
	}
	return nil
}

func ktRequire(t *testing.T) {
	t.Helper()
	if os.Getenv("KTRUTH_BIN") == "" {
		t.Skip("needs root, iproute2, nftables and the router binary: run bash lab/kernel/run.sh")
	}
	if err := os.MkdirAll("/kt", 0o755); err != nil {
		t.Fatalf("INFRASTRUCTURE: %v", err)
	}
	for _, tool := range []string{"ip", "ss", "tc", "nft", "unshare"} { // a missing one would read as "nothing there"
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("INFRASTRUCTURE: %v", err)
		}
	}
}

func ktReport(t *testing.T, name string, ops []ktOp, f *ktFailure, fresh *ktFresh, reduce bool, repro string) {
	t.Helper()
	if f.infrastructureProblems != nil {
		t.Fatalf("INFRASTRUCTURE: %s: %v", name, f.infrastructureProblems)
	}
	ops = ops[:f.step+1]
	if reduce && len(ops) > 1 {
		first := *f
		ops = ktReduce(ops, envInt("KTRUTH_REDUCE", 60), func(c []ktOp) bool {
			g := ktPlay(c, fresh, func(string, ...any) {})
			if g != nil && g.infrastructureProblems == nil && g.step == len(c)-1 && g.kind == first.kind {
				f = g
				return true
			}
			return false
		})
	}
	var seq strings.Builder
	for _, o := range ops {
		seq.WriteString("    " + o.String() + "\n")
	}
	t.Errorf("%s: the kernel is not what a fresh boot gives: %s (- fresh boot, + this router)\n%s  after %d operation(s):\n%s  rerun: %s\n  running configuration:\n%s\n  router log:\n%s",
		name, f.kind, f.detail, len(ops), seq.String(), repro, f.config, f.log)
}

// TestKernelTruthRandom plays random sequences. KTRUTH_SEED picks one, KTRUTH_ITER how
// many, KTRUTH_STEPS their length, KTRUTH_AREAS ("vrf,address") what they are made of.
func TestKernelTruthRandom(t *testing.T) {
	ktRequire(t)
	steps, first := envInt("KTRUTH_STEPS", 15), int64(envInt("KTRUTH_SEED", 1))
	var areas []string
	if a := os.Getenv("KTRUTH_AREAS"); a != "" {
		areas = strings.Split(a, ",")
	}
	fresh := &ktFresh{seen: map[string]ktState{}}
	for i := 0; i < envInt("KTRUTH_ITER", 4); i++ {
		seed := first + int64(i)
		t.Run(fmt.Sprintf("seed%d", seed), func(t *testing.T) {
			t.Parallel()
			ops := ktSequence(seed, steps, areas...)
			if f := ktPlay(ops, fresh, t.Logf); f != nil {
				ktReport(t, fmt.Sprintf("seed %d", seed), ops, f, fresh, true,
					fmt.Sprintf("bash lab/kernel/run.sh --seed %d --iter 1 --steps %d", seed, steps))
			}
		})
	}
}

// TestKernelTruthSequences plays the sequences of lab/kernel/sequences: one file each,
// regression tests for kernel state that was once left behind. A file with a
// "# known bug: WHY" line is expected to fail; when it passes, the line must go.
func TestKernelTruthSequences(t *testing.T) {
	ktRequire(t)
	dir := os.Getenv("KTRUTH_SEQUENCES")
	files, _ := filepath.Glob(filepath.Join(dir, "*.txt"))
	if len(files) == 0 {
		t.Fatalf("INFRASTRUCTURE: no sequences in %q", dir)
	}
	fresh := &ktFresh{seen: map[string]ktState{}}
	for _, file := range files {
		name := strings.TrimSuffix(filepath.Base(file), ".txt")
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			ops, err := parseKtOps(string(b))
			if err != nil {
				t.Fatal(err)
			}
			known := ""
			for _, l := range strings.Split(string(b), "\n") {
				if w, ok := strings.CutPrefix(strings.TrimSpace(l), "# known bug: "); ok {
					known = w
				}
			}
			f := ktPlay(ops, fresh, t.Logf)
			switch {
			case f != nil && f.infrastructureProblems == nil && known != "":
				t.Logf("KNOWN BUG, still there: %s\n  %s differs after step %d:\n%s", known, f.kind, f.step+1, f.detail)
			case f != nil:
				ktReport(t, name, ops, f, fresh, false, "bash lab/kernel/run.sh --sequence "+name)
			case known != "":
				t.Errorf("fixed: %s\n  delete the \"known bug\" line of lab/kernel/sequences/%s.txt, so that it stays fixed", known, name)
			}
		})
	}
}

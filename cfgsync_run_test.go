package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// csNode is one router of a pair, without kernel or network: its engine's calls go to
// the other's handler.
type csNode struct {
	r    *Router
	e    *cfgSync
	path string
	src  bool
}

type csPair struct {
	t    *testing.T
	a, b *csNode
	down bool
	// after, when set, runs once the peer has handled a call and before the answer
	after func(path string)
}

const csShared = `access-list 1 permit 10.1.0.0 0.0.0.255
ip nat pool PUB 192.0.2.9 192.0.2.9 netmask 255.255.255.0
ip nat inside source list 1 pool PUB overload
`

func csConfig(n int, extra string) string {
	peer := 3 - n
	return fmt.Sprintf(`hostname r%d
router-id 10.0.0.%d
interface eth0
 ip address 10.1.0.%d 255.255.255.0
 vrrp 1 address-family ipv4
  address 10.1.0.254 primary
interface eth1
 ip address 192.0.2.%d 255.255.255.0
interface sync
 ip address 10.255.0.%d 255.255.255.252
redundancy
 config sync interface sync peer 10.255.0.%d
 config sync key config-sync-key-0001
`, n, n, n, n, n, peer) + extra
}

func (p *csPair) node(n int, extra string) *csNode {
	p.t.Helper()
	x := &csNode{path: filepath.Join(p.t.TempDir(), "config.cfg")}
	if err := os.WriteFile(x.path, []byte(renderIOS(mustIOS(p.t, csConfig(n, extra)))), 0o600); err != nil {
		p.t.Fatal(err)
	}
	return x
}

func (p *csPair) other(x *csNode) *csNode {
	if x == p.a {
		return p.b
	}
	return p.a
}

// start is a new process on the node's files: the saved configuration runs.
func (p *csPair) start(x *csNode) {
	p.t.Helper()
	cfg, err := loadConfig(x.path)
	if err != nil {
		p.t.Fatal(err)
	}
	if x.e != nil {
		x.e.st.flush(10 * time.Second)
	}
	cfgManagers.Delete(x.path)
	setPending(nil)
	x.r = &Router{inventory: func() ([]ifaceView, error) { return nil, nil }, cfg: cfg, cfgPath: x.path, reload: make(chan struct{}, 1), mrib: newMainRIB(nil), started: time.Now()}
	x.e = newCfgSync(x.r, cfgSyncOf(cfg), cfgMgr(x.path).syncStore())
	x.e.source = func() bool { return x.src }
	x.r.haState().cfgsync = x.e
	x.e.call = func(ctx context.Context, path string, in, out any) error {
		if p.down {
			return errors.New("no route to host")
		}
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		w := httptest.NewRecorder()
		p.other(x).e.handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/"+path, bytes.NewReader(b)))
		if p.after != nil {
			p.after(path)
		}
		if p.down {
			return errors.New("connection reset by peer")
		}
		if w.Code != 200 {
			return errors.New(w.Body.String())
		}
		return json.Unmarshal(w.Body.Bytes(), out)
	}
	cfgMgr(x.path).started(x.r, "boot")
}

func newCSPair(t *testing.T, extraA, extraB string) *csPair {
	p := &csPair{t: t}
	p.a, p.b = p.node(1, extraA), p.node(2, extraB)
	p.start(p.a)
	p.start(p.b)
	p.a.src = true
	t.Cleanup(func() {
		setPending(nil)
		// however slow the disk is: a file written later is in the way of removing the directory
		p.a.e.st.flush(time.Hour)
		p.b.e.st.flush(time.Hour)
		cfgManagers.Delete(p.a.path)
		cfgManagers.Delete(p.b.path)
	})
	return p
}

func (x *csNode) running() string { return runningText(x.r.config()) }

// edit types lines on a node, as the CLI does. save: and write memory.
func (p *csPair) edit(x *csNode, save bool, change func(string) string) {
	p.t.Helper()
	p.commit(x, 0, change)
	if save {
		if _, err := x.r.writeMemory(changeMeta{User: "alice"}); err != nil {
			p.t.Fatal(err)
		}
	}
}

func (p *csPair) commit(x *csNode, confirm time.Duration, change func(string) string) {
	p.t.Helper()
	was := x.running()
	now := change(was)
	if now == was {
		p.t.Fatal("the edit changes nothing")
	}
	if _, err := x.r.changeConfig(mustIOS(p.t, now), nil, changeMeta{Source: "cli", User: "alice", Session: "s1", Confirm: confirm}); err != nil {
		p.t.Fatal(err)
	}
}

func addLine(l string) func(string) string {
	return func(s string) string { return strings.TrimSuffix(s, "end\n") + l + "\nend\n" }
}

func swap(a, b string) func(string) string {
	return func(s string) string { return strings.ReplaceAll(s, a, b) }
}

// settle runs both loops a few times.
func (p *csPair) settle() {
	for range 3 {
		for _, x := range []*csNode{p.a, p.b} {
			x.e.round(context.Background())
		}
	}
}

func (p *csPair) want(x *csNode, state, detail string) {
	p.t.Helper()
	if x.e.state != state || !strings.Contains(x.e.detail, detail) {
		p.t.Fatalf("%s: state %s %q, want %s %q", x.r.config().Hostname, x.e.state, x.e.detail, state, detail)
	}
}

func (p *csPair) has(x *csNode, line string, want bool) {
	p.t.Helper()
	if strings.Contains(x.running(), line) != want {
		p.t.Fatalf("%s: %q present=%v, want %v:\n%s", x.r.config().Hostname, line, !want, want, x.running())
	}
}

func (x *csNode) startup() string { return cfgMgr(x.path).startupText() }

func TestCfgSyncFirstCopyAndChanges(t *testing.T) {
	p := newCSPair(t, csShared, "")
	p.settle()
	p.want(p.a, "in-sync", "")
	p.want(p.b, "in-sync", "")
	p.has(p.b, "ip nat pool PUB", true)
	p.has(p.b, "hostname r2", true)
	if !strings.Contains(p.b.startup(), "ip nat pool PUB") {
		t.Fatal("saved on the source, not on the receiver")
	}
	// the revision says who made the change, and where
	l, _ := cfgMgr(p.b.path).arch.latest()
	if l.Source != "config-sync" || !strings.HasPrefix(l.User, "config-sync:r1") || !l.Saved {
		t.Fatalf("revision %+v", l)
	}
	// an unsaved change is copied, and not saved there either; saving it follows
	p.edit(p.a, false, addLine("access-list 9 permit 10.9.0.0 0.0.0.255"))
	p.settle()
	p.has(p.b, "access-list 9", true)
	if strings.Contains(p.b.startup(), "access-list 9") {
		t.Fatal("saved on the receiver only")
	}
	if _, err := p.a.r.writeMemory(changeMeta{}); err != nil {
		t.Fatal(err)
	}
	p.settle()
	if !strings.Contains(p.b.startup(), "access-list 9") {
		t.Fatal("write memory did not reach the peer")
	}
	// removing is copied too; local settings are not
	p.edit(p.a, true, swap("access-list 9 permit 10.9.0.0 0.0.0.255\n", ""))
	p.edit(p.a, true, swap("hostname r1", "hostname r1x"))
	p.settle()
	p.has(p.b, "access-list 9", false)
	p.has(p.b, "hostname r2", true)
	// what the receiver's operator has not saved is not saved by a synchronisation
	p.edit(p.b, false, swap("hostname r2", "hostname r2x"))
	p.edit(p.a, true, addLine("access-list 8 permit 10.8.0.0 0.0.0.255"))
	p.settle()
	if s := p.b.startup(); !strings.Contains(s, "hostname r2\n") || !strings.Contains(s, "access-list 8") {
		t.Fatalf("startup of r2:\n%s", s)
	}
	st := p.b.r.cfgSyncStatus()
	if !st.PeerUp || st.PeerHost != "r1x" || st.Last == nil || st.Last.Direction != "received" {
		t.Fatalf("status %+v", st)
	}
}

func TestCfgSyncInterfacePolicy(t *testing.T) {
	p := newCSPair(t, csShared+"interface eth0\n ip nat inside\ninterface eth1\n ip nat outside\ninterface eth7\n ip nat inside\n", "interface eth8\n ip address 10.8.0.1 255.255.255.0\n")
	p.settle()
	p.want(p.a, "in-sync", "")
	if got := csSplit(p.b.r.config()).items["interface-policy eth1"]; !strings.Contains(got, "ip nat outside") {
		t.Fatalf("eth1: %q", got)
	}
	p.has(p.b, "interface eth7", false)
	p.has(p.a, "interface eth8", false)
	var pol CfgSyncSectionStatus
	for _, s := range p.a.r.cfgSyncStatus().Sections {
		if s.Name == csIfPolicy {
			pol = s
		}
	}
	if pol.Items["eth7"] != csOnlyHere || pol.Items["eth8"] != csOnlyThere || pol.Status != csInSync {
		t.Fatalf("%+v", pol)
	}
}

// Two configured routers that never met: the operator chooses.
func TestCfgSyncNeverSynchronised(t *testing.T) {
	p := newCSPair(t, csShared, "access-list 5 permit 10.5.0.0 0.0.0.255\n")
	p.settle()
	p.want(p.a, "conflict", "never synchronised: access-lists")
	p.has(p.b, "access-list 5", true)
	p.has(p.b, "access-list 1 ", false)
	ctx := context.Background()
	if _, err := p.a.e.copyNow(ctx, false, "", false, false, "alice"); err == nil || !strings.Contains(err.Error(), "force") {
		t.Fatalf("push without force: %v", err)
	}
	dry, err := p.a.e.copyNow(ctx, false, "", false, true, "alice")
	if err != nil || dry.Kind != "" || !strings.Contains(strings.Join(dry.Diff, "\n"), "- access-list 5") || dry.Skipped["!"] == "" {
		t.Fatalf("dry run: %+v %v", dry, err)
	}
	p.has(p.b, "access-list 5", true)
	d, err := p.a.e.diff(ctx, "")
	if err != nil || !strings.Contains(strings.Join(d, "\n"), "+ access-list 5") || !strings.Contains(strings.Join(d, "\n"), "- access-list 1 ") {
		t.Fatalf("diff %v %v", d, err)
	}
	if res, err := p.a.e.copyNow(ctx, false, "", true, false, "alice"); err != nil || res.Kind != "" {
		t.Fatalf("push force: %+v %v", res, err)
	}
	p.has(p.b, "access-list 5", false)
	p.settle()
	p.want(p.a, "in-sync", "")
	// what was overwritten is in the archive
	found := false
	for _, r := range cfgMgr(p.b.path).arch.list() {
		_, text, _ := cfgMgr(p.b.path).arch.get(r.ID)
		found = found || strings.Contains(text, "access-list 5")
	}
	if !found {
		t.Fatal("the overwritten configuration is not in the archive")
	}
}

func TestCfgSyncConflictAfterSplit(t *testing.T) {
	for _, pull := range []bool{false, true} {
		p := newCSPair(t, csShared, "")
		p.settle()
		p.down = true
		p.edit(p.a, true, addLine("access-list 1 permit 10.21.0.0 0.0.0.255"))
		p.b.src = true // both are master
		p.edit(p.b, true, addLine("access-list 1 permit 10.22.0.0 0.0.0.255"))
		p.edit(p.a, true, addLine("route-map ONLYA permit 10"))
		p.settle()
		p.want(p.a, "peer-down", "no route")
		p.down, p.b.src = false, false
		p.settle()
		p.want(p.a, "conflict", "changed on both routers: access-lists")
		// the section without a conflict is copied
		p.has(p.b, "route-map ONLYA", true)
		p.has(p.b, "10.22.0.0", true)
		p.has(p.a, "10.21.0.0", true)
		res, err := p.a.e.copyNow(context.Background(), pull, "access-lists", true, false, "alice")
		if err != nil || res.Kind != "" {
			t.Fatalf("%+v %v", res, err)
		}
		p.settle()
		p.want(p.a, "in-sync", "")
		p.want(p.b, "in-sync", "")
		for _, x := range []*csNode{p.a, p.b} {
			p.has(x, "10.21.0.0", !pull)
			p.has(x, "10.22.0.0", pull)
		}
	}
}

// Both edited while the link was down, but different sections: nothing is lost, and
// each change flows because it was made on the master of the time.
func TestCfgSyncChangesOfBothMastersMerge(t *testing.T) {
	p := newCSPair(t, csShared, "")
	p.settle()
	p.down = true
	p.b.src = true
	p.edit(p.b, true, addLine("route-map FROMB permit 10"))
	p.edit(p.a, true, addLine("access-list 3 permit 10.3.0.0 0.0.0.255"))
	p.b.src, p.down = false, false
	p.settle()
	p.want(p.a, "in-sync", "")
	for _, x := range []*csNode{p.a, p.b} {
		p.has(x, "route-map FROMB", true)
		p.has(x, "access-list 3", true)
	}
}

func TestCfgSyncChangeOnTheReceiverIsKept(t *testing.T) {
	p := newCSPair(t, csShared, "")
	p.settle()
	p.edit(p.b, true, addLine("access-list 6 permit 10.6.0.0 0.0.0.255"))
	p.settle()
	p.want(p.a, "conflict", "not the source: access-lists")
	p.want(p.b, "conflict", "not the source: access-lists")
	// other sections still follow the source
	p.edit(p.a, true, addLine("route-map R1 permit 10"))
	p.settle()
	p.has(p.b, "route-map R1", true)
	p.has(p.b, "access-list 6", true)
	p.has(p.a, "access-list 6", false)
	// the receiver becomes master: its change now counts
	p.a.src, p.b.src = false, true
	p.settle()
	p.want(p.a, "in-sync", "")
	p.has(p.a, "access-list 6", true)
}

func TestCfgSyncConfirmedCommitStaysHere(t *testing.T) {
	p := newCSPair(t, csShared, "")
	p.settle()
	p.commit(p.a, time.Hour, addLine("access-list 4 permit 10.4.0.0 0.0.0.255"))
	p.settle()
	p.want(p.a, "held", "trial on this router")
	p.has(p.b, "access-list 4", false)
	if _, err := p.a.e.copyNow(context.Background(), false, "", true, false, "alice"); err == nil || !strings.Contains(err.Error(), "on trial") {
		t.Fatalf("manual push during a trial: %v", err)
	}
	if err := cfgMgr(p.a.path).revertNow(0); err != nil {
		t.Fatal(err)
	}
	p.settle()
	p.want(p.a, "in-sync", "")
	p.has(p.b, "access-list 4", false)

	p.commit(p.a, time.Hour, addLine("access-list 4 permit 10.4.0.0 0.0.0.255"))
	p.settle()
	if _, err := cfgMgr(p.a.path).confirm("alice"); err != nil {
		t.Fatal(err)
	}
	p.settle()
	p.want(p.a, "in-sync", "")
	p.has(p.b, "access-list 4", true)

	// a trial on the receiver, whose rollback must not undo a copied change
	p.commit(p.b, time.Hour, swap("hostname r2", "hostname r2t"))
	p.edit(p.a, true, addLine("access-list 7 permit 10.7.0.0 0.0.0.255"))
	p.settle()
	p.want(p.a, "held", "trial on the peer")
	p.has(p.b, "access-list 7", false)
	if err := cfgMgr(p.b.path).revertNow(0); err != nil {
		t.Fatal(err)
	}
	p.settle()
	p.has(p.b, "access-list 7", true)
	p.has(p.b, "hostname r2\n", true)
}

func TestCfgSyncWaitsForALock(t *testing.T) {
	p := newCSPair(t, csShared, "")
	p.settle()
	cm := cfgMgr(p.b.path)
	s, err := cm.openSession("x", "bob", true)
	if err != nil {
		t.Fatal(err)
	}
	p.edit(p.a, true, addLine("access-list 4 permit 10.4.0.0 0.0.0.255"))
	p.settle()
	p.want(p.a, "waiting", "locked by bob")
	cm.closeSession(s)
	p.settle()
	p.want(p.a, "in-sync", "")
}

// A change the peer cannot validate or apply leaves it as it was, is reported, and is
// not tried over and over.
func TestCfgSyncRefusedChange(t *testing.T) {
	const group = "object-group network G\n host 10.1.0.5\n"
	const list = "ip access-list extended E\n permit ip object-group G any\n"
	p := newCSPair(t, group+list, "")
	p.settle()
	// the peer keeps its own access lists, which need the group
	p.edit(p.b, true, addLine("redundancy\n config sync exclude access-lists"))
	p.b.e.cfg.Store(cfgSyncOf(p.b.r.config()))
	p.settle()
	before := p.b.running()
	calls := 0
	p.after = func(path string) {
		if path == "apply" {
			calls++
		}
	}
	p.edit(p.a, true, func(string) string { return csConfig(1, "") })
	p.settle()
	p.want(p.a, "refused", "object-groups")
	if p.b.running() != before {
		t.Fatal("the peer changed")
	}
	if calls != 1 {
		t.Fatalf("tried %d times", calls)
	}
	p.edit(p.a, true, addLine("object-group network G\n host 10.1.0.6"))
	p.settle()
	p.want(p.a, "in-sync", "")
	p.has(p.b, "10.1.0.6", true)
}

func TestCfgSyncPeerCannotRead(t *testing.T) {
	p := newCSPair(t, csShared, "")
	p.settle()
	inner := p.a.e.call
	p.a.e.call = func(ctx context.Context, path string, in, out any) error {
		// an older peer: it does not know the word "PUB2"
		if req, ok := in.(*csApply); ok && strings.Contains(req.Texts["nat"], "PUB2") {
			cp := *req
			cp.Texts = map[string]string{}
			for k, v := range req.Texts {
				cp.Texts[k] = strings.ReplaceAll(v, "ip nat pool PUB2", "ip nat newfangled PUB2")
			}
			in = &cp
		}
		err := inner(ctx, path, in, out)
		if h, ok := out.(*csHello); ok && err == nil {
			h.Version = "0.1.0"
		}
		return err
	}
	p.edit(p.a, true, addLine("ip nat pool PUB2 192.0.2.10 192.0.2.10 netmask 255.255.255.0\naccess-list 2 permit 10.2.0.0 0.0.0.255"))
	p.settle()
	p.want(p.a, "refused", "the peer (version 0.1.0")
	p.want(p.a, "refused", "newfangled")
	p.has(p.b, "access-list 2 ", true)
	p.has(p.b, "PUB2", false)
	for _, s := range p.a.r.cfgSyncStatus().Sections {
		if s.Name == "nat" && s.Status != csUnread {
			t.Fatalf("%+v", s)
		}
	}
}

// The receiver took the change over but the answer was lost, or a router restarts at any
// point: the pair finds together again and nothing is lost.
func TestCfgSyncRestartDuringSync(t *testing.T) {
	for _, save := range []bool{false, true} {
		for _, who := range []string{"receiver", "source", "both"} {
			p := newCSPair(t, csShared, "")
			p.settle()
			p.edit(p.a, save, addLine("access-list 4 permit 10.4.0.0 0.0.0.255"))
			p.after = func(path string) {
				if path == "apply" {
					p.down = true // the answer does not arrive
				}
			}
			p.a.e.round(context.Background())
			p.has(p.b, "access-list 4", true)
			p.after = nil
			if who != "source" {
				p.start(p.b)
			}
			if who != "receiver" {
				p.start(p.a)
			}
			p.down = false
			p.settle()
			p.want(p.a, "in-sync", "")
			p.want(p.b, "in-sync", "")
			// only when both lost an unsaved change is it gone, as without synchronisation
			gone := who == "both" && !save
			p.has(p.a, "access-list 4", !gone)
			p.has(p.b, "access-list 4", !gone)
		}
	}
}

// Going back to an older configuration on purpose is a change, not a missed one.
func TestCfgSyncDeliberateRevertIsAChange(t *testing.T) {
	p := newCSPair(t, csShared, "")
	p.settle()
	p.edit(p.a, false, addLine("access-list 4 permit 10.4.0.0 0.0.0.255"))
	p.settle()
	p.edit(p.a, false, swap("access-list 4 permit 10.4.0.0 0.0.0.255\n", ""))
	p.start(p.a) // the saved configuration is the same: it lost nothing
	p.settle()
	p.has(p.a, "access-list 4", false)
	p.has(p.b, "access-list 4", false)
	p.want(p.a, "in-sync", "")
}

func TestCfgSyncFixedSourceThatLostAChange(t *testing.T) {
	p := newCSPair(t, csShared, "")
	for _, x := range []*csNode{p.a, p.b} {
		mode := map[*csNode]string{p.a: "local", p.b: "peer"}[x]
		p.edit(x, true, swap(" config sync key", " config sync source "+mode+"\n config sync key"))
		x.e.cfg.Store(cfgSyncOf(x.r.config()))
	}
	p.settle()
	p.edit(p.a, false, addLine("access-list 4 permit 10.4.0.0 0.0.0.255"))
	p.settle()
	p.start(p.a)
	p.settle()
	p.want(p.a, "conflict", "lost by the source in a restart")
	if _, err := p.a.e.copyNow(context.Background(), true, "", false, false, "alice"); err != nil {
		t.Fatal(err)
	}
	p.settle()
	p.want(p.a, "in-sync", "")
	p.has(p.a, "access-list 4", true)
}

func TestCfgSyncUpgradeIsNotAChange(t *testing.T) {
	p := newCSPair(t, csShared, "")
	p.settle()
	// as if the state had been written by a version that spelled the line differently
	st := p.b.e.st
	for _, it := range st.f.Items {
		for _, b := range []*csBase{&it.Base, &it.Saved} {
			b.Text = strings.ReplaceAll(b.Text, "netmask 255.255.255.0", "prefix-length 24")
			b.Text = strings.ReplaceAll(b.Text, "prefix-length 24", "netmask 255.255.255.0")
			old := b.Hash
			b.Hash = configHash(b.Text)
			if it.Seen == old {
				it.Seen = b.Hash
			}
		}
	}
	st.f.Version = "0.1.0"
	st.write()
	p.start(p.b)
	for item, s := range must(p.b.e.hello(context.Background())).Items {
		if s.Dirty {
			t.Errorf("%s shows as changed after an upgrade", item)
		}
	}
	p.settle()
	p.want(p.a, "in-sync", "")
}

// A disk that hangs stops neither the synchronisation nor the status.
func TestCfgSyncSlowDisk(t *testing.T) {
	p := newCSPair(t, csShared, "")
	p.settle()
	for _, x := range []*csNode{p.a, p.b} {
		x.e.st.flush(10 * time.Second)
	}
	hang := make(chan struct{})
	st := p.b.e.st
	st.mu.Lock()
	st.writef = func(path string, data []byte, perm os.FileMode) error {
		<-hang
		return atomicWriteFile(path, data, perm)
	}
	st.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.edit(p.a, false, addLine("access-list 4 permit 10.4.0.0 0.0.0.255"))
		p.settle()
		p.edit(p.a, false, addLine("access-list 5 permit 10.5.0.0 0.0.0.255"))
		p.settle()
		p.b.r.cfgSyncStatus()
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		close(hang)
		t.Fatal("waits for the disk")
	}
	p.want(p.a, "in-sync", "")
	p.has(p.b, "access-list 5", true)
	st.flush(time.Millisecond) // does not wait for ever
	close(hang)
	st.flush(10 * time.Second)
	// the file has the last state, not the first one that hung
	if it := newCSStore(p.b.path).f.Items["access-lists"]; it == nil || !strings.Contains(it.Base.Text, "access-list 5") {
		t.Fatalf("%+v", it)
	}
}

// A peer that answers "busy" is not down.
func TestCfgSyncPeerBusy(t *testing.T) {
	p := newCSPair(t, csShared, "")
	p.settle()
	cm := cfgMgr(p.b.path)
	cm.mu.Lock()
	call := p.a.e.call
	p.a.e.call = func(ctx context.Context, path string, in, out any) error {
		if err := call(ctx, path, in, out); err != nil {
			return csPeerSays(strings.TrimSpace(err.Error())) // as csCaller reports a 503
		}
		return nil
	}
	p.a.e.round(context.Background())
	cm.mu.Unlock()
	p.want(p.a, "waiting", "is being changed")
	p.a.e.round(context.Background())
	p.want(p.a, "in-sync", "")
}

// A NAT statement in a VRF needs the VRF, which is not shared: the peer refuses the
// change as a whole and says why, and it follows once the operator added the VRF there.
func TestCfgSyncRefusedUntilLocalPartIsFixed(t *testing.T) {
	const nat = "ip nat inside source static 10.5.0.9 192.0.2.99 vrf red"
	p := newCSPair(t, csShared+"vrf definition red\n"+nat+"\n", "")
	p.settle()
	p.want(p.a, "refused", "section nat: ")
	p.has(p.b, "access-list 1 ", false)
	p.has(p.b, nat, false)
	p.edit(p.b, false, addLine("vrf definition red"))
	p.settle()
	p.want(p.a, "in-sync", "")
	p.has(p.b, nat, true)
}

// The servers are not shared: users reach a router without one, where they wait.
func TestCfgSyncUsersWithoutServer(t *testing.T) {
	p := newCSPair(t, csShared+"ip ssh server\nusername ops ssh secret $6$abc$def\n", "")
	p.settle()
	p.want(p.a, "in-sync", "")
	p.has(p.b, "username ops ssh secret", true)
	p.has(p.b, "ip ssh server", false)
	if c := p.b.r.config(); c.SSH != nil || len(c.SSHUsers) != 1 {
		t.Errorf("%+v %+v", c.SSH, c.SSHUsers)
	}
}

// Whatever an authenticated peer sends: no panic, and nothing but the shared sections
// changes.
func TestCfgSyncRejectsRandomMessages(t *testing.T) {
	p := newCSPair(t, csShared, "")
	p.settle()
	local := func() string { return renderCfgTree(csSplit(p.b.r.config()).rest) }
	was, h := local(), must(p.a.e.hello(context.Background()))
	text := h.snap.parts.items["access-lists"]
	var valid [][2]string
	add := func(path string, v any) {
		valid = append(valid, [2]string{path, string(must(json.Marshal(v)))})
	}
	add("state", h)
	add("get", csGet{Items: []string{"access-lists", "nat"}})
	add("save", csSave{Items: map[string]string{"access-lists": configHash(text)}})
	for _, dry := range []bool{true, false} {
		add("apply", csApply{Node: h.Node, Host: "r1", Texts: map[string]string{"access-lists": text + "access-list 9 permit 10.9.0.0 0.0.0.255\n"},
			Expect: map[string]string{"access-lists": configHash(text)}, Seq: map[string]uint64{"access-lists": 99}, Force: true, Manual: true, DryRun: dry})
	}
	before, rng, handler := recoveredPanics.Load(), rand.New(rand.NewSource(1)), p.b.e.handler()
	for i := 0; i < 1500; i++ {
		v := valid[i%len(valid)]
		b := mutate(rng, []byte(v[1]))
		if i%7 == 0 {
			b = make([]byte, rng.Intn(64))
			rng.Read(b)
		}
		handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/v1/"+v[0], bytes.NewReader(b)))
		if recoveredPanics.Load() != before {
			t.Fatalf("%s panicked on %q", v[0], b)
		}
	}
	if now := local(); now != was {
		t.Fatalf("the peer changed local settings:\n%s", strings.Join(contextualDiff(was, now, false), "\n"))
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestCfgSyncReceiverDecidesWhatItAccepts(t *testing.T) {
	p := newCSPair(t, csShared, "")
	p.settle()
	h := must(p.b.e.hello(context.Background()))
	base := func(item, text string) *csApply {
		return &csApply{Node: "other", Host: "evil\n\x1b[2J", Texts: map[string]string{item: text}, Expect: map[string]string{item: h.snap.hash[item]},
			Seq: map[string]uint64{item: 99}, Force: true, Manual: true}
	}
	before := p.b.running()
	for item, text := range map[string]string{
		"bgp":        "router bgp 65000\n",
		"redundancy": "redundancy\n config sync key 0000000000000000\n",
		"interfaces": "interface eth0\n shutdown\n",
		"nat":        "hostname evil\n",
		"identity":   "hostname evil\n",
		"":           "hostname evil\n",
	} {
		if res := p.b.e.onApply(context.Background(), base(item, text)); res.Kind == "" {
			t.Errorf("accepted %q %q", item, text)
		}
	}
	if _, err := p.b.e.onGet(context.Background(), &csGet{Items: []string{"redundancy"}}); err == nil {
		t.Error("gave out a section that is not synchronised")
	}
	// a stale decision is refused
	req := base("access-lists", "")
	req.Expect["access-lists"] = "0"
	if res := p.b.e.onApply(context.Background(), req); res.Kind != csErrBusy {
		t.Errorf("stale: %+v", res)
	}
	if p.b.running() != before {
		t.Fatal("something was applied")
	}
	// junk on the wire
	for i := range 300 {
		for _, path := range []string{"state", "apply", "get", "save"} {
			w := httptest.NewRecorder()
			body := `{"texts":{"nat":` + string(must(json.Marshal(randomConfigText(i)))) + `},"items":null,"node":"x"}`
			if i%3 == 0 {
				body = randomConfigText(i)
			}
			p.b.e.handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/v1/"+path, strings.NewReader(body)))
		}
	}
	if p.b.running() != before {
		t.Fatal("junk was applied")
	}
}

func TestCfgSyncReplacedPeerAndClone(t *testing.T) {
	p := newCSPair(t, csShared, "")
	p.settle()
	p.b = p.node(2, "")
	p.start(p.b)
	p.settle()
	p.want(p.a, "in-sync", "")
	p.has(p.b, "ip nat pool PUB", true)
	// a copy of the other router's disk
	p.b.e.st.f.Node = p.a.e.st.f.Node
	p.settle()
	p.want(p.a, "peer-down", "own identity")
	p.b.e.st.forget()
	p.settle()
	p.want(p.a, "in-sync", "")
}

func TestCfgSyncManual(t *testing.T) {
	p := newCSPair(t, csShared+"redundancy\n config sync manual\n", "")
	p.settle()
	p.want(p.a, "manual", "")
	p.has(p.b, "ip nat pool PUB", false)
	res, err := p.b.e.copyNow(context.Background(), true, "", false, false, "bob")
	if err != nil || res.Kind != "" {
		t.Fatalf("%+v %v", res, err)
	}
	p.has(p.b, "ip nat pool PUB", true)
	p.settle()
	p.want(p.a, "in-sync", "")
}

func TestCfgSyncTLS(t *testing.T) {
	p := newCSPair(t, csShared, "")
	cfgB := *cfgSyncOf(p.b.r.config())
	cfgB.Peer = "127.0.0.1"
	serve := func(key string) (string, func()) {
		c := cfgB
		c.Key = key
		ln, err := csListenTest()
		if err != nil {
			t.Fatal(err)
		}
		stop, err := p.b.e.serve(ln, &c, func(error) {})
		if err != nil {
			t.Fatal(err)
		}
		return ln.Addr().String(), stop
	}
	addr, stop := serve("config-sync-key-0001")
	defer stop()
	ctx := context.Background()
	good, err := csCaller(&cfgB, addr, "")
	if err != nil {
		t.Fatal(err)
	}
	p.a.e.call = good
	p.a.e.round(ctx)
	p.a.e.round(ctx)
	p.want(p.a, "in-sync", "")
	p.has(p.b, "ip nat pool PUB", true)
	// another key: neither side talks
	bad := cfgB
	bad.Key = "config-sync-key-0002"
	call, err := csCaller(&bad, addr, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := call(ctx, "state", &csHello{}, &csHello{}); !errors.Is(err, errCSKey) {
		t.Fatalf("wrong key: %v", err)
	}
	// no certificate at all, and no TLS
	plain, err := http.Post("http://"+addr+"/v1/state", "application/json", strings.NewReader("{}"))
	if err == nil {
		b, _ := io.ReadAll(plain.Body)
		plain.Body.Close()
		if plain.StatusCode == 200 || strings.Contains(string(b), "node") {
			t.Fatalf("answered plain HTTP: %s", b)
		}
	}
	// too large
	if err := good(ctx, "state", map[string]string{"x": strings.Repeat("x", csMaxBody)}, &csHello{}); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Fatalf("oversize: %v", err)
	}
	for range 50 {
		if p.b.e.auth.Load() > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestCfgSyncGrammar(t *testing.T) {
	text := csConfig(1, "redundancy\n config sync port 4000\n config sync source vrrp-master group LAN\n config sync include bgp\n config sync include vrf\n config sync exclude users\n config sync manual\n")
	c := mustIOS(t, text)
	out := renderIOS(c)
	for _, l := range []string{" config sync interface sync peer 10.255.0.2", " config sync port 4000", " config sync source vrrp-master group LAN",
		" config sync include bgp", " config sync include vrf", " config sync exclude users", " config sync manual"} {
		if !strings.Contains(out, l+"\n") {
			t.Errorf("missing %q in\n%s", l, out)
		}
	}
	if renderIOS(mustIOS(t, out)) != out {
		t.Error("does not round trip")
	}
	if !strings.Contains(csIncomplete(c), "sync-group LAN") {
		t.Error(csIncomplete(c))
	}
	if hidden := redactIOS(out); strings.Contains(hidden, "config-sync-key-0001") {
		t.Error("the key is shown")
	}
	// typed line by line, in an order where each line alone is incomplete, and taken away
	e := newE2ERig(t, "router-id 1.1.1.1\ninterface eth0\n ip address 10.0.0.1 255.255.255.0\n")
	e.mustApply(t, "redundancy", "config sync key config-sync-key-0001", "config sync source local", "config sync interface eth0 peer 10.0.0.2", "end")
	if why := csIncomplete(e.r.config()); why != "" {
		t.Fatal(why)
	}
	e.mustApply(t, "redundancy", "no config sync source local", "no config sync key", "no config sync interface", "end")
	if e.r.config().Redundancy != nil {
		t.Fatalf("left: %+v", e.r.config().Redundancy.ConfigSync)
	}
	for _, bad := range []string{"config sync key short", "config sync interface eth0 peer 224.0.0.1", "config sync include nat", "config sync include nosuch"} {
		if _, err := parseIOS("redundancy\n " + bad + "\n"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCfgSyncFirewallAndVPP(t *testing.T) {
	c := mustIOS(t, csConfig(1, "")+"dataplane vpp\n port sync af-packet v3\n")
	if got := vppPortModes(c)["sync"]; got != "config sync" {
		t.Errorf("vpp mode %q", got)
	}
	found := false
	for _, l := range controlPlaneRules(c) {
		found = found || strings.Contains(l, "ip saddr 10.255.0.2 tcp dport 3781")
	}
	if !found {
		t.Error("no firewall rule for the peer")
	}
}

func csListenTest() (net.Listener, error) { return net.Listen("tcp4", "127.0.0.1:0") }

// TestCfgSyncClearIsOnDisk: when "clear redundancy config-sync" has answered, the new
// identity is in the file, however slow the disk is.
func TestCfgSyncClearIsOnDisk(t *testing.T) {
	g := newE2ERig(t, "router-id 192.0.2.1\n")
	st := cfgMgr(g.path).syncStore()
	st.writef = func(path string, data []byte, perm os.FileMode) error {
		time.Sleep(100 * time.Millisecond)
		return atomicWriteFile(path, data, perm)
	}
	if err := g.c.cfgPost("/api/redundancy/config-sync/clear", nil, nil); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(g.path + ".config-sync")
	if err != nil || !strings.Contains(string(b), st.node()) {
		t.Fatalf("the file does not hold the new identity: %v\n%s", err, b)
	}
}

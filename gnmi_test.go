package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------- a client of its own

// gp reads "origin:/a/b[k=v][k2=v2]/c"; names may hold a module.
func gp(s string) gnmiPath {
	var p gnmiPath
	if o, rest, ok := strings.Cut(s, ":/"); ok && !strings.Contains(o, "/") {
		p.Origin, s = o, "/"+rest
	}
	for s = strings.TrimPrefix(s, "/"); s != ""; {
		i := strings.IndexAny(s, "/[")
		if i < 0 {
			i = len(s)
		}
		e := gnmiElem{Name: s[:i]}
		for s = s[i:]; strings.HasPrefix(s, "["); {
			kv, rest, _ := strings.Cut(s[1:], "]")
			k, v, _ := strings.Cut(kv, "=")
			if e.Keys == nil {
				e.Keys = map[string]string{}
			}
			e.Keys[k], s = v, rest
		}
		s = strings.TrimPrefix(s, "/")
		p.Elem = append(p.Elem, e)
	}
	return p
}

func (p gnmiPath) String() string {
	out := ""
	for _, e := range p.Elem {
		out += "/" + e.Name
		var ks []string
		for k, v := range e.Keys {
			ks = append(ks, "["+k+"="+v+"]")
		}
		slices.Sort(ks)
		out += strings.Join(ks, "")
	}
	return out
}

func pbm(f func(w *pbWriter)) []byte {
	var w pbWriter
	f(&w)
	return w.b
}

func gGet(enc, typ int, paths ...string) []byte {
	return pbm(func(w *pbWriter) {
		for _, p := range paths {
			w.bytes(2, gp(p).encode())
		}
		w.uint(3, uint64(typ))
		w.uint(5, uint64(enc))
	})
}

// gSet writes a Set; an operation is "delete PATH", "replace PATH JSON" or "update PATH JSON".
func gSet(ops ...string) []byte {
	return pbm(func(w *pbWriter) {
		for _, o := range ops {
			f := strings.SplitN(o, " ", 3)
			if f[0] == "delete" {
				w.bytes(2, gp(f[1]).encode())
				continue
			}
			w.bytes(map[string]int{"replace": 3, "update": 4}[f[0]], pbm(func(w *pbWriter) {
				w.bytes(1, gp(f[1]).encode())
				w.bytes(3, pbm(func(w *pbWriter) { w.string(11, f[2]) }))
			}))
		}
	})
}

func gSub(mode int, enc int, quiet bool, subs ...gnmiSubscription) []byte {
	return pbm(func(w *pbWriter) {
		w.bytes(1, pbm(func(w *pbWriter) {
			for _, s := range subs {
				w.bytes(2, pbm(func(w *pbWriter) {
					w.bytes(1, s.Path.encode())
					w.uint(2, uint64(s.Mode))
					w.uint(3, uint64(s.Interval))
					w.uint(4, uint64(yBit(s.Suppress)))
					w.uint(5, uint64(s.Heartbeat))
				}))
			}
			w.uint(5, uint64(mode))
			w.uint(8, uint64(enc))
			w.uint(9, uint64(yBit(quiet)))
		}))
	})
}

type gUpdate struct {
	path, val string
	typed     int // field of TypedValue
}

type gNotice struct {
	prefix  gnmiPath
	updates []gUpdate
	deletes []string
	sync    bool
}

func gNotification(t *testing.T, b []byte) (n gNotice) {
	t.Helper()
	if err := pbEach(b, func(x pbField) (err error) {
		switch x.num {
		case 1:
			if x.v < uint64(time.Now().Add(-time.Hour).UnixNano()) {
				t.Errorf("timestamp %d", x.v)
			}
		case 2:
			n.prefix, err = decodeGNMIPath(x.b)
		case 4:
			var u gUpdate
			err = pbEach(x.b, func(x pbField) error {
				if x.num == 1 {
					p, err := decodeGNMIPath(x.b)
					u.path = p.String()
					return err
				}
				return pbEach(x.b, func(y pbField) error {
					u.typed = y.num
					v, err := decodeGNMIValue(x.b, false)
					u.val = string(v.JSON) + strings.Join(v.Scalar, ",")
					return err
				})
			})
			n.updates = append(n.updates, u)
		case 5:
			var p gnmiPath
			p, err = decodeGNMIPath(x.b)
			n.deletes = append(n.deletes, p.String())
		}
		return err
	}); err != nil {
		t.Fatalf("notification: %v", err)
	}
	return n
}

type gnmiRig struct {
	*modelRig
	t    *testing.T
	s    *gnmiServer
	addr string
	hc   *http.Client
	user string
	pass string
}

const gnmiBase = "router-id 1.1.1.1\nhostname r1\ngnxi\ngnxi server\nusername ops secret ops-password\nusername viewer privilege 1 secret viewer-password\n"

func newGNMIRig(t *testing.T, text string) *gnmiRig { return newGNMIRigTime(t, text, 30*time.Second) }

func newGNMIRigTime(t *testing.T, text string, login time.Duration) *gnmiRig {
	g := &gnmiRig{modelRig: newModelRig(t, gnmiBase+text, "eth0", "eth1"), t: t, user: "ops", pass: "ops-password"}
	c := g.r.config() // the model's units do not start
	g.s = newGNMIServer(g.r, g.r.webMux(), c.loginUsers())
	g.s.setUsers(c)
	g.s.loginTime = login
	g.r.gnmi.Store(g.s)
	srv := g.s.http(nil)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	g.addr = l.Addr().String()
	go func() { _ = srv.Serve(&gnmiListener{Listener: l, s: g.s}) }()
	g.hc = gnmiTestClient()
	t.Cleanup(func() { g.s.stop(); srv.Close(); g.hc.CloseIdleConnections() })
	return g
}

func gnmiTestClient() *http.Client {
	p := new(http.Protocols)
	p.SetUnencryptedHTTP2(true)
	return &http.Client{Transport: &http.Transport{Protocols: p, DisableCompression: true}}
}

type gCall struct {
	t    *testing.T
	resp *http.Response
}

func (c *gCall) status() (int, string) {
	h := c.resp.Header
	if h.Get("Grpc-Status") == "" {
		_, _ = io.Copy(io.Discard, c.resp.Body)
		h = c.resp.Trailer
	}
	n, err := strconv.Atoi(h.Get("Grpc-Status"))
	if err != nil {
		c.t.Fatalf("no status: HTTP %d, %v, trailer %v", c.resp.StatusCode, c.resp.Header, c.resp.Trailer)
	}
	m, err := url.PathUnescape(h.Get("Grpc-Message"))
	if err != nil {
		c.t.Fatal(err)
	}
	return n, m
}

// do is a call with one message.
func (g *gnmiRig) do(method string, frame []byte, head http.Header) (answer []byte, code int, msg string) {
	g.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", "http://"+g.addr+"/gnmi.gNMI/"+method, bytes.NewReader(frame))
	req.Header.Set("Content-Type", "application/grpc")
	if g.user != "" {
		req.Header.Set("Username", g.user)
		req.Header.Set("Password", g.pass)
	}
	for k, v := range head {
		req.Header[k] = v
	}
	resp, err := g.hc.Do(req)
	if err != nil {
		g.t.Fatalf("%s: %v", method, err)
	}
	defer resp.Body.Close()
	c := &gCall{t: g.t, resp: resp}
	if b, err := grpcRead(resp.Body, "", 64<<20); err == nil {
		answer = b
	}
	code, msg = c.status()
	return answer, code, msg
}

func (g *gnmiRig) get(enc, typ int, paths ...string) []gNotice {
	g.t.Helper()
	b, code, msg := g.do("Get", grpcFrame(gGet(enc, typ, paths...)), nil)
	if code != 0 {
		g.t.Fatalf("get %v: %d %s", paths, code, msg)
	}
	var out []gNotice
	_ = pbEach(b, func(x pbField) error { out = append(out, gNotification(g.t, x.b)); return nil })
	return out
}

// one is the single value at a path.
func (g *gnmiRig) one(path string) string {
	g.t.Helper()
	n := g.get(gnmiIETF, 1, path)
	if len(n) != 1 || len(n[0].updates) != 1 {
		g.t.Fatalf("%s: %+v", path, n)
	}
	return n[0].updates[0].val
}

func (g *gnmiRig) set(ops ...string) (int, string) {
	g.t.Helper()
	_, code, msg := g.do("Set", grpcFrame(gSet(ops...)), nil)
	return code, msg
}

func (g *gnmiRig) mustSet(ops ...string) {
	g.t.Helper()
	if code, msg := g.set(ops...); code != 0 {
		g.t.Fatalf("set %q: %d %s", ops, code, msg)
	}
}

// gFeed is an open Subscribe.
type gFeed struct {
	t    *testing.T
	in   *io.PipeWriter
	resp *http.Response
	stop context.CancelFunc
}

func (g *gnmiRig) subscribe(req []byte) *gFeed {
	g.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	pr, pw := io.Pipe()
	hr, _ := http.NewRequestWithContext(ctx, "POST", "http://"+g.addr+"/gnmi.gNMI/Subscribe", pr)
	hr.Header.Set("Content-Type", "application/grpc")
	hr.Header.Set("Username", g.user)
	hr.Header.Set("Password", g.pass)
	go func() { _, _ = pw.Write(grpcFrame(req)) }()
	resp, err := g.hc.Do(hr)
	if err != nil {
		cancel()
		g.t.Fatal(err)
	}
	f := &gFeed{t: g.t, in: pw, resp: resp, stop: cancel}
	g.t.Cleanup(func() { cancel(); pw.Close(); resp.Body.Close() })
	return f
}

func (f *gFeed) next() gNotice {
	f.t.Helper()
	b, err := grpcRead(f.resp.Body, "", 64<<20)
	if err != nil {
		code, msg := f.end()
		f.t.Fatalf("the stream ended: %v, %d %s", err, code, msg)
	}
	var n gNotice
	_ = pbEach(b, func(x pbField) error {
		if x.num == 3 {
			n.sync = true
		} else {
			n = gNotification(f.t, x.b)
		}
		return nil
	})
	return n
}

// untilSync collects what comes before the sync_response.
func (f *gFeed) untilSync() (all gNotice) {
	f.t.Helper()
	for {
		n := f.next()
		if n.sync {
			return all
		}
		all.updates = append(all.updates, n.updates...)
		all.deletes = append(all.deletes, n.deletes...)
	}
}

func (f *gFeed) end() (int, string) {
	c := &gCall{t: f.t, resp: f.resp}
	return c.status()
}

func gVal(n gNotice, path string) string {
	for _, u := range n.updates {
		if u.path == path {
			return u.val
		}
	}
	return "(none)"
}

// ---------------------------------------------------------------- tests

func TestGNMIPaths(t *testing.T) {
	for _, x := range []struct{ path, err string }{
		{"/interfaces/interface[name=eth0]/description", ""},
		{"/ietf-interfaces:interfaces/interface[name=eth0]/ietf-ip:ipv4/address[ip=192.0.2.1]", ""},
		{"ietf-interfaces:/interfaces/interface[name=eth0]/ipv4/address", ""}, // the module as origin, ipv4 of another module
		{"rfc7951:/ietf-interfaces:interfaces", ""},
		{"/", ""},
		{"/interfaces/*/name", ""},
		{"/interfaces/interface[name=*]/enabled", ""},
		{"/interfaces/.../enabled", ""},
		{"/.../name", ""},
		{"/interfaces/...", ""},
		{"/nothing", "there is no"},
		{"/interfaces/nothing", "there is no"},
		{"/interfaces/*/nothing", "there is no"},
		{"/interfaces/interface[nam=eth0]", "no key"},
		{"/interfaces[name=eth0]", "no key"},
		{"/interfaces/interface[name=eth0]/ipv4/address[ip=x]", "key ip"},
		{"/interfaces/.../.../name", "once"},
		{"cli:/interfaces", "not supported"},
		{"openconfig:/interfaces", "unknown origin"},
		{"/bgprouter-state:state/interfaces/name", "no keys"},
	} {
		_, err := gnmiResolve(gp(x.path), true)
		if (err == nil) != (x.err == "") || err != nil && !strings.Contains(err.Error(), x.err) {
			t.Errorf("%s: %v, want %q", x.path, err, x.err)
		}
	}
	for _, p := range []string{"/interfaces/*", "/interfaces/...", "/interfaces/interface[name=*]"} {
		if _, err := gnmiResolve(gp(p), false); err == nil {
			t.Errorf("%s can be changed", p)
		}
	}
	if _, err := gnmiJoin(gnmiPath{Origin: "a"}, gnmiPath{Origin: "b"}); err == nil {
		t.Error("two origins")
	}
	long := gnmiPath{Elem: make([]gnmiElem, 30)}
	if _, err := gnmiJoin(long, long); err == nil {
		t.Error("no limit on the elements of prefix and path together")
	}
}

func TestGNMICalls(t *testing.T) {
	g := newGNMIRig(t, "")
	b, code, msg := g.do("Capabilities", grpcFrame(nil), nil)
	if code != 0 || !bytes.Contains(b, []byte("ietf-interfaces")) || !bytes.Contains(b, []byte(yNativeMod)) || !bytes.HasSuffix(b, []byte(gnmiVersion)) {
		t.Fatalf("capabilities: %d %s %q", code, msg, b)
	}
	zip := func(b []byte) []byte {
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		_, _ = w.Write(b)
		w.Close()
		f := grpcFrame(z.Bytes())
		f[0] = 1
		return f
	}
	host := gGet(gnmiIETF, 1, "/system/hostname")
	gz := http.Header{"Grpc-Encoding": {"gzip"}}
	for _, x := range []struct {
		what, method string
		frame        []byte
		head         http.Header
		code         int
	}{
		{"plain", "Get", grpcFrame(host), nil, grpcOK},
		{"gzip", "Get", zip(host), gz, grpcOK},
		{"gzip announced, not used", "Get", grpcFrame(host), gz, grpcOK},
		{"gzip not announced", "Get", zip(host), nil, grpcInternal},
		{"a small message that unpacks to a large one", "Get", zip(make([]byte, 64<<20)), gz, grpcExhausted},
		{"an error within its timeout", "Get", grpcFrame(gGet(gnmiIETF, 0, "/nope")), http.Header{"Grpc-Timeout": {"10S"}}, grpcInvalid},
		{"no login, with a timeout", "Get", grpcFrame(host), http.Header{"Username": nil, "Password": nil, "Grpc-Timeout": {"10S"}}, grpcUnauthenticated},
		{"another compression", "Get", grpcFrame(host), http.Header{"Grpc-Encoding": {"zstd"}}, grpcUnimpl},
		{"not gzip", "Get", append([]byte{1, 0, 0, 0, 3}, "abc"...), gz, grpcInternal},
		{"too long", "Get", []byte{0, 0xff, 0xff, 0xff, 0xff, 1}, nil, grpcExhausted},
		{"cut short", "Get", []byte{0, 0, 0, 0, 9, 1}, nil, grpcInternal},
		{"no message", "Get", nil, nil, grpcInvalid},
		{"not protobuf", "Get", grpcFrame([]byte{0xff, 0xff}), nil, grpcInvalid},
		{"no such method", "Reboot", grpcFrame(nil), nil, grpcUnimpl},
		{"a bad timeout", "Get", grpcFrame(host), http.Header{"Grpc-Timeout": {"soon"}}, grpcInvalid},
		{"no time", "Get", grpcFrame(host), http.Header{"Grpc-Timeout": {"1n"}}, grpcDeadline},
		{"no login", "Get", grpcFrame(host), http.Header{"Username": nil, "Password": nil}, grpcUnauthenticated},
		{"two names", "Get", grpcFrame(host), http.Header{"Username": {"ops", "x"}}, grpcUnauthenticated},
		{"basic", "Get", grpcFrame(host), http.Header{"Username": nil, "Password": nil, "Authorization": {"Basic b3BzOm9wcy1wYXNzd29yZA=="}}, grpcOK},
		{"extension", "Get", grpcFrame(append(gGet(4, 0, "/"), pbm(func(w *pbWriter) { w.bytes(7, nil) })...)), nil, grpcUnimpl},
		{"models", "Get", grpcFrame(append(gGet(4, 0, "/"), pbm(func(w *pbWriter) { w.bytes(6, nil) })...)), nil, grpcUnimpl},
		{"ASCII", "Get", grpcFrame(gGet(gnmiASCII, 0, "/")), nil, grpcUnimpl},
		{"union_replace", "Set", grpcFrame(pbm(func(w *pbWriter) { w.bytes(6, nil) })), nil, grpcUnimpl},
		{"extension of a Set", "Set", grpcFrame(pbm(func(w *pbWriter) { w.bytes(5, nil) })), nil, grpcUnimpl},
	} {
		if _, code, msg := g.do(x.method, x.frame, x.head); code != x.code {
			t.Errorf("%s: %d %s, want %d", x.what, code, msg, x.code)
		}
	}
	// not gRPC, not HTTP/2
	req, _ := http.NewRequest("GET", "http://"+g.addr+"/", nil)
	if r, err := g.hc.Do(req); err != nil || r.StatusCode != http.StatusUnsupportedMediaType {
		t.Errorf("GET: %v %v", r, err)
	}
	if r, err := http.Get("http://" + g.addr + "/"); err == nil {
		t.Errorf("HTTP/1.1 is answered: %s", r.Status)
	}
	// rights
	g.user, g.pass = "viewer", "viewer-password"
	if _, code, _ := g.do("Get", grpcFrame(host), nil); code != 0 {
		t.Error("privilege 1 cannot read")
	}
	if code, msg := g.set(`update /system/hostname "x"`); code != grpcDenied {
		t.Errorf("privilege 1 can change: %d %s", code, msg)
	}
	g.pass = "wrong"
	for i := range 6 {
		_, code, _ := g.do("Get", grpcFrame(host), nil)
		if want := []int{grpcUnauthenticated, grpcExhausted}[yBit(i >= 5)]; code != want {
			t.Errorf("wrong password %d: %d, want %d", i+1, code, want)
		}
	}
	st := g.r.gnmiStatus()
	if i := slices.IndexFunc(st.Methods, func(m GNMIMethod) bool { return m.Name == "Get" }); i < 0 || st.Methods[i].Calls < 20 || st.Methods[i].Errors < 10 {
		t.Errorf("counters: %+v", st.Methods)
	}
}

func TestGNMIGet(t *testing.T) {
	g := newGNMIRig(t, "interface eth0\n description \"to <A>\"\n ip address 192.0.2.1 255.255.255.0\n!\ninterface eth1\n shutdown\n!\nntp server 192.0.2.9\nsnmp-server community hidden-string ro\nrouter bgp 65001\n neighbor 192.0.2.2 remote-as 65002\n neighbor 192.0.2.2 password bgp-secret\n")
	if v := g.one("/system/hostname"); v != `"r1"` {
		t.Errorf("a leaf: %s", v)
	}
	var m map[string]any
	v := g.one("/interfaces/interface[name=eth0]")
	if err := json.Unmarshal([]byte(v), &m); err != nil || m["ietf-interfaces:description"] != `"to <A>"` || m["ietf-ip:ipv4"] == nil {
		t.Errorf("an entry: %v\n%s", err, v)
	}
	n := g.get(gnmiIETF, 1, "/interfaces/interface[name=*]/enabled", "/interfaces/interface/enabled")
	if len(n) != 2 || len(n[0].updates) < 2 || len(n[0].updates) != len(n[1].updates) {
		t.Errorf("wildcards: %+v", n)
	}
	if p := n[0].updates[0].path; p != "/ietf-interfaces:interfaces/interface[name=eth0]/enabled" {
		t.Errorf("path %s", p)
	}
	n = g.get(gnmiProto, 1, "/interfaces/interface[name=eth0]", "/interfaces/interface[name=eth1]/enabled", "/bgprouter-native:native/bgp/asn")
	if u := n[0].updates; gVal(n[0], "/ietf-interfaces:interfaces/interface[name=eth0]/description") != `"to <A>"` || slices.ContainsFunc(u, func(u gUpdate) bool { return u.typed == 10 || u.typed == 11 }) {
		t.Errorf("scalars: %+v", u)
	}
	if u := n[1].updates; len(u) != 1 || u[0].typed != 4 || u[0].val != "false" {
		t.Errorf("boolean: %+v", u)
	}
	if u := n[2].updates; len(u) != 1 || u[0].val != "65001" {
		t.Errorf("number: %+v", u)
	}
	// everything, once from a path of its own and once without any
	for _, typ := range []int{0, 1, 2, 3} {
		n := g.get(gnmiJSON, typ)
		if len(n) != 1 || len(n[0].updates) != 1 || n[0].updates[0].path != "" || !json.Valid([]byte(n[0].updates[0].val)) {
			t.Fatalf("all, type %d: %d", typ, len(n))
		}
		all := n[0].updates[0].val
		if strings.Contains(all, "bgp-secret") || strings.Contains(all, "$6$") {
			t.Errorf("type %d shows secrets", typ)
		}
		if cfg, state := strings.Contains(all, yNativeMod+":native"), strings.Contains(all, yStateMod+":state"); cfg != (typ < 2) || state != (typ != 1) {
			t.Errorf("type %d: configuration %v, state %v", typ, cfg, state)
		}
	}
	if _, code, _ := g.do("Get", grpcFrame(gGet(gnmiIETF, 0, "/interfaces/interface[name=nope]")), nil); code != grpcNotFound {
		t.Errorf("no such entry: %d", code)
	}
	if n := g.get(gnmiIETF, 0, "/interfaces/interface[name=*]/ipv6/address"); len(n) != 1 {
		t.Errorf("a wildcard that finds nothing: %+v", n)
	}
	// prefix: its elements are in the paths of the answer, target and origin come back
	q := pbm(func(w *pbWriter) {
		w.bytes(1, gnmiPath{Target: "lab", Origin: "ietf-interfaces", Elem: gp("/interfaces").Elem}.encode())
		w.bytes(2, gp("/interface[name=eth0]/description").encode())
		w.uint(5, gnmiIETF)
	})
	b, code, msg := g.do("Get", grpcFrame(q), nil)
	if code != 0 {
		t.Fatal(msg)
	}
	_ = pbEach(b, func(x pbField) error {
		n := gNotification(t, x.b)
		if n.prefix.Target != "lab" || n.prefix.Origin != "ietf-interfaces" || len(n.prefix.Elem) != 0 || gVal(n, "/ietf-interfaces:interfaces/interface[name=eth0]/description") == "(none)" {
			t.Errorf("prefix: %+v", n)
		}
		return nil
	})
	// what privilege 1 may not see
	g.user, g.pass = "viewer", "viewer-password"
	if v := g.get(gnmiIETF, 1, "/bgprouter-native:native")[0].updates[0].val; strings.Contains(v, "bgp-secret") {
		t.Error("secrets for privilege 1")
	}
}

func TestGNMISet(t *testing.T) {
	g := newGNMIRig(t, "interface eth0\n description old\n ip address 192.0.2.1 255.255.255.0\n!\nntp server 192.0.2.9\nrouter bgp 65001\n neighbor 192.0.2.2 remote-as 65002\n neighbor 192.0.2.2 password bgp-secret\n")
	shown := func(want ...string) {
		t.Helper()
		text := renderIOS(g.r.config())
		for _, w := range want {
			no, isNo := strings.CutPrefix(w, "!")
			if strings.Contains(text, no) == isNo {
				t.Errorf("want %q in\n%s", w, text)
			}
		}
	}
	rev := func() string { return configHash(runningText(g.r.config())) }
	// several operations on two models of the published kind, in the order delete, replace, update
	g.mustSet(`update /interfaces/interface[name=eth0]/description "new"`, `replace /system/hostname "gnmi1"`, `delete /interfaces/interface[name=eth0]/description`)
	shown("hostname gnmi1", "description new")
	// elements above are made; a value without module names; the key in the value too
	g.mustSet(`update /interfaces/interface[name=eth1] {"name": "eth1", "type": "iana-if-type:ethernetCsmacd", "description": "second", "ietf-ip:ipv4": {"address": [{"ip": "198.51.100.1", "prefix-length": 24}]}}`)
	shown("interface eth1", "description second", "ip address 198.51.100.1 255.255.255.0")
	// replace takes away what the value leaves out, update does not
	g.mustSet(`update /interfaces/interface[name=eth1] {"type": "iana-if-type:ethernetCsmacd", "description": "third"}`)
	shown("ip address 198.51.100.1", "description third")
	g.mustSet(`replace /interfaces/interface[name=eth1] {"type": "iana-if-type:ethernetCsmacd", "enabled": false}`)
	shown("!ip address 198.51.100.1", "!description third")
	// the native model, a scalar, a list as a whole
	g.mustSet(`update /bgprouter-native:native/bgp/neighbors[address=192.0.2.2]/description "peer"`)
	shown("neighbor 192.0.2.2 description peer", "bgp-secret")
	g.mustSet(`update /bgprouter-native:native/bgp/neighbors [{"address": "192.0.2.3", "remote_as": 65003}]`)
	shown("neighbor 192.0.2.3 remote-as 65003", "neighbor 192.0.2.2 remote-as 65002")
	g.mustSet(`replace /bgprouter-native:native/bgp/neighbors [{"address": "192.0.2.4", "remote_as": 65004}]`)
	shown("neighbor 192.0.2.4", "!neighbor 192.0.2.3", "!neighbor 192.0.2.2")
	if _, code, msg := g.do("Set", grpcFrame(pbm(func(w *pbWriter) {
		w.bytes(4, pbm(func(w *pbWriter) {
			w.bytes(1, gp("/bgprouter-native:native/bgp/neighbors[address=192.0.2.4]/remote_as").encode())
			w.bytes(3, pbm(func(w *pbWriter) { w.uint(3, 65044) }))
		}))
	})), nil); code != 0 {
		t.Fatal(msg)
	}
	shown("remote-as 65044")
	g.mustSet(`delete /bgprouter-native:native/bgp/neighbors`, `delete /interfaces/interface[name=eth1]/description`, `delete /system/ntp/server[name=nope]`)
	shown("!neighbor 192.0.2.4")
	// a whole configuration that was read before
	before := g.one("/bgprouter-native:native")
	g.mustSet(`update /system/hostname "changed"`)
	g.mustSet(`replace /bgprouter-native:native ` + before)
	shown("hostname gnmi1")

	was := rev()
	for _, x := range []struct {
		code int
		ops  []string
	}{
		{grpcInvalid, []string{`update /system/hostname "good"`, `update /interfaces/interface[name=eth0]/enabled "no"`}}, // the first must not stay
		{grpcInvalid, []string{`update /system/hostname "good"`, `delete /interfaces/nothing`}},
		{grpcInvalid, []string{`update /system/hostname "good"`, `update /bgprouter-native:native/router_id "x"`}}, // the configuration would be invalid
		{grpcInvalid, []string{`update /interfaces/interface[name=eth0]/name "eth9"`}},
		{grpcInvalid, []string{`update /interfaces/interface[name=eth0] {"name": "eth9"}`}},
		{grpcInvalid, []string{`delete /interfaces/interface[name=eth0]/name`}},
		{grpcInvalid, []string{`update /interfaces/interface[name=eth0]/oper-status "up"`}},
		{grpcInvalid, []string{`delete /bgprouter-state:state`}},
		{grpcInvalid, []string{`delete /`}},
		{grpcInvalid, []string{`update /interfaces/interface {"name": "eth0"}`}},
		{grpcInvalid, []string{`update /interfaces/interface/description "x"`}},
		{grpcInvalid, []string{`update /interfaces/*/description "x"`}},
		{grpcInvalid, []string{`update /interfaces {} {}`}},
		{grpcInvalid, []string{`update /interfaces ` + strings.Repeat(`{"interfaces":`, 100)}},
	} {
		if code, msg := g.set(x.ops...); code != x.code {
			t.Errorf("%.200q: %d %s, want %d", x.ops, code, msg, x.code)
		}
		if rev() != was {
			t.Fatalf("%.200q was refused and changed something", x.ops)
		}
	}
	if code, _ := g.set(); code != 0 || rev() != was {
		t.Error("an empty Set")
	}
	// the answer names each operation
	b, _, _ := g.do("Set", grpcFrame(gSet(`update /system/hostname "gnmi1"`, `delete /system/ntp/server[name=nope]`)), nil)
	var ops []string
	_ = pbEach(b, func(x pbField) error {
		if x.num == 2 {
			o := ""
			_ = pbEach(x.b, func(x pbField) error {
				if x.num == 2 {
					p, _ := decodeGNMIPath(x.b)
					o += p.String()
				} else {
					o += fmt.Sprint(" ", x.v)
				}
				return nil
			})
			ops = append(ops, o)
		}
		return nil
	})
	if !slices.Equal(ops, []string{"/system/ntp/server[name=nope] 1", "/system/hostname 3"}) {
		t.Errorf("results %q", ops)
	}
	// a lock of the configuration
	cm := cfgMgr(g.r.cfgPath)
	cs, err := cm.openSession("s1", "bob", true)
	if err != nil {
		t.Fatal(err)
	}
	if code, msg := g.set(`update /system/hostname "locked"`); code != grpcAborted {
		t.Errorf("locked: %d %s", code, msg)
	}
	cm.closeSession(cs)
}

func TestGNMISubscribe(t *testing.T) {
	g := newGNMIRig(t, "interface eth0\n description one\n!\ninterface eth1\n ip address 198.51.100.1 255.255.255.0\n!\n")
	desc := func(i string) string { return "/ietf-interfaces:interfaces/interface[name=" + i + "]/description" }
	f := g.subscribe(gSub(gnmiOnce, gnmiIETF, false, gnmiSubscription{Path: gp("/interfaces/interface[name=eth0]/description")}, gnmiSubscription{Path: gp("/system/hostname")}))
	n := f.untilSync()
	if len(n.updates) != 2 || gVal(n, desc("eth0")) != `"one"` {
		t.Errorf("once: %+v", n)
	}
	if code, msg := f.end(); code != 0 { // without the client ending its side
		t.Errorf("once ends with %d %s", code, msg)
	}

	poll := pbm(func(w *pbWriter) { w.bytes(3, nil) })
	f = g.subscribe(gSub(gnmiPoll, gnmiProto, false, gnmiSubscription{Path: gp("/interfaces/interface/description")}))
	if n = f.untilSync(); len(n.updates) != 1 {
		t.Errorf("poll, first: %+v", n)
	}
	g.mustSet(`update /interfaces/interface[name=eth1]/description "two"`)
	_, _ = f.in.Write(grpcFrame(poll))
	if n = f.untilSync(); len(n.updates) != 2 || gVal(n, desc("eth1")) != "two" {
		t.Errorf("poll: %+v", n)
	}
	f.in.Close()
	if code, msg := f.end(); code != 0 {
		t.Errorf("poll ends with %d %s", code, msg)
	}

	change := gnmiSubscription{Path: gp("/interfaces/interface/description"), Mode: gnmiOnChange}
	f = g.subscribe(gSub(gnmiStream, gnmiIETF, false, change))
	f.untilSync()
	f.in.Close() // a client that has nothing more to say still listens
	g.mustSet(`update /interfaces/interface[name=eth1]/description "three"`)
	if n = f.next(); len(n.updates) != 1 || len(n.deletes) != 0 || gVal(n, desc("eth1")) != `"three"` {
		t.Errorf("on change: %+v", n)
	}
	g.mustSet(`delete /interfaces/interface[name=eth1]/description`)
	if n = f.next(); len(n.updates) != 0 || len(n.deletes) != 1 {
		t.Errorf("on change, removed: %+v", n)
	}
	st := g.r.gnmiStatus()
	if len(st.Subscribers) != 1 || st.Subscribers[0].Mode != "STREAM" || st.Subscribers[0].User != "ops" || st.Subscribers[0].Updates < 3 {
		t.Errorf("status: %+v", st.Subscribers)
	}

	quiet := g.subscribe(gSub(gnmiStream, gnmiIETF, true, change))
	if n = quiet.untilSync(); len(n.updates) != 0 {
		t.Errorf("updates_only: %+v", n)
	}
	sample := g.subscribe(gSub(gnmiStream, gnmiIETF, false, gnmiSubscription{Path: gp("/system/hostname"), Mode: gnmiSample, Interval: time.Second}))
	sample.untilSync()
	if n = sample.next(); len(n.updates) != 1 {
		t.Errorf("sample: %+v", n)
	}
	beat := g.subscribe(gSub(gnmiStream, gnmiIETF, false, gnmiSubscription{Path: gp("/system/hostname"), Mode: gnmiOnChange, Heartbeat: time.Second}))
	beat.untilSync()
	if n = beat.next(); len(n.updates) != 1 {
		t.Errorf("heartbeat: %+v", n)
	}
	// new users: everybody has to log in again
	g.s.gen.Add(1)
	for _, f := range []*gFeed{f, quiet, beat} {
		for {
			if _, err := grpcRead(f.resp.Body, "", 1<<20); err != nil {
				break
			}
		}
		if code, msg := f.end(); code != grpcUnauthenticated {
			t.Errorf("after a change of the users: %d %s", code, msg)
		}
	}
	for what, x := range map[string][]byte{
		"poll first":      poll,
		"no paths":        gSub(gnmiOnce, gnmiIETF, false),
		"fast sample":     gSub(gnmiStream, gnmiIETF, false, gnmiSubscription{Path: gp("/system"), Mode: gnmiSample, Interval: time.Millisecond}),
		"unknown path":    gSub(gnmiStream, gnmiIETF, false, gnmiSubscription{Path: gp("/x")}),
		"empty request":   {},
		"list and a poll": append(slices.Clone(poll), gSub(gnmiOnce, gnmiIETF, false, change)...),
	} {
		if code, msg := g.subscribe(x).end(); code != grpcInvalid {
			t.Errorf("%s: %d %s", what, code, msg)
		}
	}
	// gNMI is turned off
	f = g.subscribe(gSub(gnmiStream, gnmiIETF, false, change))
	f.untilSync()
	var more []*gFeed
	for range gnmiMaxSubs - 1 {
		x := g.subscribe(gSub(gnmiStream, gnmiIETF, true, change))
		x.untilSync()
		more = append(more, x)
	}
	if code, _ := g.subscribe(gSub(gnmiStream, gnmiIETF, true, change)).end(); code != grpcExhausted {
		t.Errorf("one subscription too many: %d", code)
	}
	g.s.stop()
	for _, f := range append(more, f) {
		if code, msg := f.end(); code != grpcUnavailable {
			t.Errorf("turned off: %d %s", code, msg)
		}
	}
}

// TestGNMIDiff: whoever applies the updates has, after any changes, what a new subscriber gets.
func TestGNMIDiff(t *testing.T) {
	native := yangSchemaOf().root.named("native")
	seed := time.Now().UnixNano()
	rnd := rand.New(rand.NewSource(seed))
	tree := func() *yData {
		c := map[string]any{"hostname": fmt.Sprint("h", rnd.Intn(3))}
		var ifs, nets []any
		for i := range 4 {
			if rnd.Intn(2) == 0 {
				x := map[string]any{"name": fmt.Sprint("eth", i)}
				if rnd.Intn(2) == 0 {
					x["description"] = fmt.Sprint("d", rnd.Intn(2))
				}
				var a []any
				for j := range rnd.Intn(3) {
					a = append(a, fmt.Sprintf("192.0.2.%d/24", j+rnd.Intn(2)*10))
				}
				x["addresses"] = a
				ifs = append(ifs, x)
			}
			if rnd.Intn(2) == 0 {
				nets = append(nets, map[string]any{"address": fmt.Sprint("10.0.0.", i), "remote_as": json.Number(fmt.Sprint(rnd.Intn(3)))})
			}
		}
		c["interfaces"] = ifs
		if rnd.Intn(3) > 0 {
			c["bgp"] = map[string]any{"neighbors": nets}
		}
		return &yData{N: yangSchemaOf().root, Kids: []*yData{{N: native, Kids: native.fromJSON(c)}}}
	}
	flat := func(s *gnmiSel) map[string]string {
		m := map[string]string{}
		s.leaves(nil, func(u gnmiUnit) {
			p, _ := decodeGNMIPath(encodeGNMIData(u.path, gnmiGrouped(u.ds[0].N)))
			m[p.String()] = gnmiJSONText(u.ds[0].N, u.ds)
		})
		return m
	}
	for _, path := range []string{"/", "/bgprouter-native:native", "/native/interfaces/addresses", "/native/interfaces[name=eth1]", "/.../remote_as", "/native/*/description", "/native/bgp/..."} {
		steps, err := gnmiResolve(gp(path), true)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		was := gnmiSelect(tree(), steps, nil)
		have := flat(was)
		for range 200 {
			now := gnmiSelect(tree(), steps, nil)
			gnmiDiff(was, now, nil, func(p []*yData) {
				d, _ := decodeGNMIPath(encodeGNMIData(p, gnmiGrouped(p[len(p)-1].N)))
				n := 0
				for k := range have {
					if k == d.String() || strings.HasPrefix(k, d.String()+"/") {
						delete(have, k)
						n++
					}
				}
			}, func(u gnmiUnit) {
				p, _ := decodeGNMIPath(encodeGNMIData(u.path, gnmiGrouped(u.ds[0].N)))
				v := gnmiJSONText(u.ds[0].N, u.ds)
				if have[p.String()] == v {
					t.Fatalf("%s: %s is sent again unchanged (seed %d)", path, p, seed)
				}
				have[p.String()] = v
			})
			if want := flat(now); fmt.Sprint(have) != fmt.Sprint(want) {
				t.Fatalf("%s (seed %d):\n%v\nwant\n%v", path, seed, have, want)
			}
			was = now
		}
	}
}

// TestGNMIKeepsSecrets: no password, value, key or header in a log at debug level, in the
// status, or in what others read.
func TestGNMIKeepsSecrets(t *testing.T) {
	var log syncBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)
	g := newGNMIRig(t, "router bgp 65001\n neighbor 192.0.2.2 remote-as 65002\n!\ninterface eth0\n!\n")
	n := `/bgprouter-native:native/bgp/neighbors[address=192.0.2.2]/password `
	g.mustSet(`update ` + n + `"sekrit-value"`)
	for _, bad := range [][]string{
		{`update ` + n + `"sekrit-value"`, `update /interfaces/interface[name=eth0]/enabled "sekrit-wrong"`},
		{`update ` + n + `["sekrit-wrong"]`},
		{`update /bgprouter-native:native/snmp/communities[community=sekrit-key]/access "sekrit-wrong"`},
		{`update /bgprouter-native:native/router_id "sekrit-wrong"`},
		{`update /sekrit-path "x"`},
	} {
		if code, _ := g.set(bad...); code == 0 {
			t.Errorf("%q is accepted", bad)
		}
	}
	f := g.subscribe(gSub(gnmiStream, gnmiIETF, false, gnmiSubscription{Path: gp("/bgprouter-native:native/snmp/communities[community=sekrit-key]")}))
	f.untilSync()
	g.do("Get", grpcFrame(gGet(4, 0, "/sekrit-path")), http.Header{"X-Other": {"sekrit-header"}})
	g.do("Get", grpcFrame(nil), http.Header{"Username": {"ops"}, "Password": {"sekrit-password"}})
	g.do("sekrit-method", grpcFrame(nil), http.Header{"Grpc-Timeout": {"sekrit-timeout"}})
	st, _ := json.Marshal(g.r.gnmiStatus())
	var out bytes.Buffer
	(&cliCtx{out: &out}).printGNMI(g.r.gnmiStatus(), true)
	for what, text := range map[string]string{"log": log.String(), "status": string(st), "show": out.String()} {
		for _, s := range []string{"sekrit", "ops-password"} {
			if i := strings.Index(text, s); i >= 0 {
				t.Errorf("the %s has %s: %.300s", what, s, text[max(i-150, 0):])
			}
		}
	}
	if !strings.Contains(log.String(), "source=gnmi") {
		t.Error("the change is not logged at all")
	}
	if !strings.Contains(out.String(), "/bgprouter-native:native/snmp/communities\n") {
		t.Errorf("show:\n%s", out.String())
	}
}

func TestGNMIConnectionLimits(t *testing.T) {
	const login = 2 * time.Second // a busy machine needs its time for the login below
	g := newGNMIRigTime(t, "", login)
	c, err := net.Dial("tcp", g.addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.Copy(io.Discard, c); err != nil {
		t.Errorf("a connection without a login stays: %v", err)
	}
	// one that logs in is not cut off
	if _, code, msg := g.do("Get", grpcFrame(gGet(4, 1, "/system/hostname")), nil); code != 0 {
		t.Fatal(msg)
	}
	time.Sleep(login + 200*time.Millisecond)
	g.s.mu.Lock()
	open := g.s.conns
	g.s.mu.Unlock()
	if open != 1 {
		t.Errorf("%d connections", open)
	}
	g = newGNMIRig(t, "")
	for range gnmiMaxConnsFrom + 6 {
		c, err := net.Dial("tcp", g.addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	ncWait(t, "the refusals", func() bool { st := g.r.gnmiStatus(); return st.Refused == 6 && st.Connections == gnmiMaxConnsFrom })
	allow := func(a netip.Addr) bool { return false }
	g.s.auth.allow.Store(&allow)
	if g.s.admit(ip("192.0.2.1")) {
		t.Error("the access class does not count")
	}
}

func TestGNMIConfig(t *testing.T) {
	text := "router-id 1.1.1.1\naccess-list 10 permit 192.0.2.0 0.0.0.255\nipv6 access-list M6\n permit ipv6 2001:db8::/32 any\n!\nvrf definition mgmt\n!\n" +
		"username ops secret pw\ngnxi\ngnxi server\ngnxi port 50051\ngnxi secure-server\ngnxi secure-port 9340\ngnxi secure-trustpoint T\ngnxi access-class 10\ngnxi access-class ipv6 M6\ngnxi vrf mgmt\ngnxi vrf default\n"
	c, err := parseIOS(text)
	if err != nil {
		t.Fatal(err)
	}
	out := renderIOS(c)
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		if strings.HasPrefix(l, "gnxi") && !strings.Contains(out, l+"\n") {
			t.Errorf("%q is lost in\n%s", l, out)
		}
	}
	d, err := parseIOS(out)
	if err != nil || renderIOS(d) != out {
		t.Fatalf("round trip: %v", err)
	}
	if u := c.loginUsers(); u == nil || u.Username != "ops" {
		t.Error("the user has no access without a web server")
	}
	rules, err := mgmtRules(c)
	if err != nil || !strings.Contains(strings.Join(rules, "\n"), "tcp dport 9340") {
		t.Errorf("access class: %v %q", err, rules)
	}
	if a := gnmiAllow(c); a(ip("198.51.100.1")) || !a(ip("192.0.2.1")) || a(ip("2001:db9::1")) || !a(ip("::1")) {
		t.Error("the access class decides wrongly")
	}
	for _, off := range []string{"router-id 1.1.1.1\nusername ops secret pw\n", "router-id 1.1.1.1\nusername ops secret pw\ngnxi secure-server\n", "router-id 1.1.1.1\nusername ops secret pw\ngnxi\n"} {
		c, err := parseIOS(off)
		if err != nil {
			t.Fatal(err)
		}
		if gnmiSpecOf(c) != nil || c.loginUsers() != nil || len(svcBindings(c)) > 0 {
			t.Errorf("something is on with %q", off)
		}
	}
	for _, bad := range []string{"gnxi access-class 11\n", "gnxi server\ngnxi\ngnxi secure-server\ngnxi port 9000\ngnxi secure-port 9000\n"} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
}

// gnmiFuzz reads outside data as every message, and uses what comes out.
func gnmiFuzz(b []byte) {
	for _, enc := range []string{"", "gzip"} {
		_, _ = grpcRead(bytes.NewReader(b), enc, 4096)
	}
	_ = decodeGNMICapabilities(b)
	_, _ = grpcTimeout(string(b))
	root := &yData{N: yangSchemaOf().root}
	if g, err := decodeGNMIGet(b); err == nil {
		for _, p := range g.Paths {
			if p, err := gnmiJoin(g.Prefix, p); err == nil {
				if st, err := gnmiResolve(p, true); err == nil {
					gnmiSelect(root, st, nil)
				}
			}
		}
	}
	if s, err := decodeGNMISet(b); err == nil {
		if _, err := s.edit(root); err != nil {
			grpcText(grpcStatus(err).Msg)
		}
	}
	if s, err := decodeGNMISubscribe(b); err == nil {
		for _, u := range s.Subs {
			_, _ = newGNMISub(s, u)
			gnmiPathNames(u.Path)
		}
	}
}

func gnmiSeeds() [][]byte {
	set := gSet(`update /interfaces/interface[name=eth0] {"description": "x", "enabled": true}`, `replace /system/hostname "a"`, `delete /interfaces/*/description`)
	return [][]byte{set, gGet(4, 1, "/interfaces/interface[name=eth0]", "/.../name"), grpcFrame(set),
		gSub(0, 4, false, gnmiSubscription{Path: gp("/interfaces"), Mode: 2, Interval: time.Second})}
}

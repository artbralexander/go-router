package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const telemetryIOS = `router-id 1.1.1.1
hostname r1
restconf
telemetry ietf subscription 101
 encoding encode-kvgpb
 filter xpath /interfaces-ios-xe-oper:interfaces/interface
 source-address 192.0.2.1
 source-vrf mgmt
 stream yang-push
 update-policy periodic 1000
 receiver ip address 192.0.2.10 57500 protocol grpc-tcp
 receiver ip address 2001:db8::10 57500 protocol grpc-tls profile COLLECTOR
!
telemetry ietf subscription 102
 encoding encode-json
 filter xpath /ietf-interfaces:interfaces/interface[name='eth0']/statistics
 update-policy on-change
 receiver ip address 192.0.2.11 8080 protocol http path /telemetry
 receiver ip address 192.0.2.12 443 protocol https profile COLLECTOR path /in?a=b
!
telemetry ietf subscription 103
!
`

func TestTelemetryIOS(t *testing.T) {
	c, err := parseIOS(telemetryIOS)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Telemetry) != 3 || !c.RESTCONF || c.Telemetry[1].Receivers[1].Path != "/in?a=b" || !c.Telemetry[1].OnChange {
		t.Fatalf("%+v", c.Telemetry)
	}
	text := renderIOS(c)
	again, err := parseIOS(text)
	if err != nil || renderIOS(again) != text {
		t.Fatalf("%v\n%s", err, text)
	}
	for _, bad := range []string{
		" receiver ip address 192.0.2.10 0 protocol grpc-tcp", " update-policy periodic 99", " receiver ip address 192.0.2.10 80 protocol http path x",
		" receiver ip address 192.0.2.10 80 protocol grpc-tcp profile X", " encoding encode-xml",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\ntelemetry ietf subscription 1\n" + bad + "\n"); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestTelemetryTypedLines(t *testing.T) {
	g := newRCRig(t, "")
	g.session(t, "telemetry ietf subscription 7", "filter xpath /ietf-system:system", "update-policy periodic 500",
		"receiver ip address 127.0.0.1 9 protocol grpc-tcp", "update-policy on-change", "receiver ip address 127.0.0.1 9 protocol http path /x", "end")
	g.has("telemetry ietf subscription 7", " update-policy on-change", " receiver ip address 127.0.0.1 9 protocol http path /x")
	g.hasNot(" update-policy periodic 500", " receiver ip address 127.0.0.1 9 protocol grpc-tcp")
	g.session(t, "no telemetry ietf subscription 7", "end")
	g.hasNot("telemetry ietf subscription 7")
}

func telTree(t *testing.T, body string) *yData {
	t.Helper()
	root := yangSchemaOf().root
	d, err := parseYJSON(body, root)
	if err != nil {
		t.Fatal(err)
	}
	return &yData{N: root, Kids: d}
}

const telIfs = `{"ietf-interfaces:interfaces": {"interface": [
 {"name": "eth0", "type": "iana-if-type:ethernetCsmacd", "oper-status": "up", "statistics": {"in-octets": "10", "in-errors": 1}},
 {"name": "eth1", "type": "iana-if-type:ethernetCsmacd", "oper-status": "down", "statistics": {"in-octets": "20", "in-errors": 0}}]}}`

func TestTelemetryFilter(t *testing.T) {
	tree := telTree(t, telIfs)
	for path, want := range map[string]string{
		"/ietf-interfaces:interfaces/interface[name='eth1']/statistics/in-octets": `{"ietf-interfaces:interfaces":{"interface":[{"name":"eth1","statistics":{"in-octets":"20"}}]}}`,
		"/if:interfaces/if:interface[ oper-status = \"up\" ]/if:oper-status":      `{"ietf-interfaces:interfaces":{"interface":[{"name":"eth0","oper-status":"up"}]}}`,
	} {
		f, err := parseTelFilter(path)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		var b bytes.Buffer
		if err := json.Compact(&b, []byte(yJSON(f.pick(tree).Kids))); err != nil || b.String() != want {
			t.Errorf("%s: %s", path, b.String())
		}
	}
	f, _ := parseTelFilter("/ietf-interfaces:interfaces/interface[name='eth9']")
	if f.pick(tree) != nil {
		t.Error("something was picked")
	}
	for _, bad := range []string{"", "interfaces", "/", "/ietf-interfaces:interfaces/", "/interfaces", "//interface", "/ietf-interfaces:interfaces/interface[1]", "/ietf-interfaces:interfaces/interface[name='a'", "/ietf-interfaces:interfaces/interface[name=a]", "/ietf-interfaces:interfaces | /ietf-system:system", "/ietf-interfaces:interfaces/interface/ietf-ip:ipv4/mtu"} {
		if _, err := parseTelFilter(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestTelemetryDifferences(t *testing.T) {
	a := telTree(t, telIfs)
	b := telTree(t, strings.NewReplacer(`"in-octets": "20"`, `"in-octets": "25"`, `"oper-status": "up"`, `"oper-status": "down"`).Replace(telIfs))
	ed := telDiff(a, b)
	if len(ed) != 2 || ed[0].op != "replace" || yURL(telSteps(ed[0].path)) != "/ietf-interfaces:interfaces/interface=eth0" || yURL(telSteps(ed[1].path)) != "/ietf-interfaces:interfaces/interface=eth1/statistics" {
		for _, e := range ed {
			t.Error(e.op, yURL(telSteps(e.path)))
		}
	}
	msg := telChange(5, 1, time.Now(), ed)
	if !json.Valid(msg) || !strings.Contains(string(msg), `"target": "/ietf-interfaces:interfaces/interface=eth1/statistics"`) {
		t.Errorf("%s", msg)
	}
	c := telTree(t, `{"ietf-interfaces:interfaces": {"interface": [{"name": "eth1", "type": "iana-if-type:ethernetCsmacd", "oper-status": "down", "statistics": {"in-octets": "20", "in-errors": 0}}, {"name": "eth2", "type": "iana-if-type:ppp"}]}}`)
	ed = telDiff(a, c)
	if len(ed) != 2 || ed[0].op != "create" || ed[1].op != "delete" {
		t.Errorf("%+v", ed)
	}
	if msg := telChange(5, 1, time.Now(), ed); !json.Valid(msg) {
		t.Errorf("%s", msg)
	}
	if ed := telDiff(a, a.clone()); len(ed) != 0 {
		t.Error("equal trees differ")
	}
	if msg := telPush(5, time.Now(), a); !json.Valid(msg) {
		t.Errorf("%s", msg)
	}
	if msg := telPush(5, time.Now(), &yData{N: a.N}); !json.Valid(msg) {
		t.Errorf("%s", msg)
	}
}

// pbRead reads one message into field numbers and values, independently of pbWriter.
func pbRead(t *testing.T, b []byte) map[int][]any {
	t.Helper()
	out := map[int][]any{}
	for len(b) > 0 {
		tag, n := binary.Uvarint(b)
		b = b[n:]
		var v any
		switch tag & 7 {
		case 0:
			x, n := binary.Uvarint(b)
			v, b = x, b[n:]
		case 1:
			v, b = binary.LittleEndian.Uint64(b), b[8:]
		case 2:
			l, n := binary.Uvarint(b)
			v, b = b[n:n+int(l)], b[n+int(l):]
		default:
			t.Fatalf("wire type %d", tag&7)
		}
		out[int(tag>>3)] = append(out[int(tag>>3)], v)
	}
	return out
}

func pbStr(v []any) string {
	if len(v) == 0 {
		return ""
	}
	return string(v[0].([]byte))
}

func TestTelemetryGPB(t *testing.T) {
	f, _ := parseTelFilter("/ietf-interfaces:interfaces/interface/statistics")
	rows := telRows(f.pick(telTree(t, telIfs)), "", nil)
	at := time.UnixMilli(1700000000123)
	msgs := telGPB("r1", 101, 9, at, at, rows)
	if len(msgs) != 1 {
		t.Fatalf("%d messages, %d rows", len(msgs), len(rows))
	}
	m := pbRead(t, msgs[0])
	if pbStr(m[1]) != "r1" || pbStr(m[3]) != "101" || pbStr(m[6]) != "ietf-interfaces:interfaces/interface" || m[10][0].(uint64) != 1700000000123 || len(m[11]) != 2 {
		t.Fatalf("%v", m)
	}
	row := pbRead(t, m[11][0].([]byte))
	keys, content := pbRead(t, row[15][0].([]byte)), pbRead(t, row[15][1].([]byte))
	if pbStr(keys[2]) != "keys" || pbStr(content[2]) != "content" {
		t.Fatal(row)
	}
	name := pbRead(t, keys[15][0].([]byte))
	if pbStr(name[2]) != "name" || pbStr(name[5]) != "eth0" {
		t.Error(name)
	}
	stats := pbRead(t, content[15][0].([]byte))
	octets := pbRead(t, stats[15][0].([]byte))
	if pbStr(stats[2]) != "statistics" || pbStr(octets[2]) != "in-octets" || octets[8][0].(uint64) != 10 {
		t.Error(stats, octets)
	}
	if e, err := telDialoutError([]byte{0x08, 1, 0x1a, 2, 'n', 'o'}); err != nil || e != "no" {
		t.Error(e, err)
	}
	for _, bad := range [][]byte{{0x1a, 200}, {0xff}, {0x1a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 1}, {0x09, 1}, {0x0b}} {
		if _, err := telDialoutError(bad); err == nil {
			t.Errorf("accepted %x", bad)
		}
	}
}

// telRig is a router with one interface-less configuration and the engine on it.
func telRig(t *testing.T, sub TelemetrySub) (*Router, func()) {
	c, err := parseIOS("router-id 1.1.1.1\nhostname r1\n")
	if err != nil {
		t.Fatal(err)
	}
	c.Telemetry = []TelemetrySub{sub}
	r := &Router{cfg: c, started: time.Now(), mrib: newMainRIB(nil), inventory: func() ([]ifaceView, error) { return []ifaceView{{Name: "eth0", Up: true, Physical: true}}, nil }}
	e := &telEngine{subs: map[int]*telWorker{}}
	ctx, cancel := context.WithCancel(context.Background())
	e.configure(ctx, c, func() *yangData { return &yangData{r: r, api: r.webMux()} })
	telRigs.Store(r, e)
	return r, func() { e.configure(ctx, &Config{}, nil); cancel() }
}

var telRigs sync.Map

func telHostPort(t *testing.T, addr string) (string, int) {
	ap := netip.MustParseAddrPort(addr)
	return ap.Addr().String(), int(ap.Port())
}

// collector is an independent-minded gRPC receiver on net/http: it reads the frames of
// MdtDialout.
func collector(t *testing.T, got chan<- map[int][]any, answer func(w http.ResponseWriter)) *httptest.Server {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.ProtoMajor != 2 || req.URL.Path != telGRPCPath || req.Header.Get("Content-Type") != "application/grpc" || req.Header.Get("TE") != "trailers" {
			t.Errorf("%s %s %v", req.Proto, req.URL.Path, req.Header)
		}
		if answer != nil {
			answer(w)
			return
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.WriteHeader(200)
		_ = http.NewResponseController(w).Flush()
		for {
			head := make([]byte, 5)
			if _, err := io.ReadFull(req.Body, head); err != nil {
				return
			}
			b := make([]byte, binary.BigEndian.Uint32(head[1:]))
			if _, err := io.ReadFull(req.Body, b); err != nil {
				t.Error(err)
				return
			}
			args := pbRead(t, b)
			got <- pbRead(t, args[2][0].([]byte))
		}
	}))
	srv.Config.Protocols = new(http.Protocols)
	srv.Config.Protocols.SetUnencryptedHTTP2(true)
	srv.Start()
	t.Cleanup(srv.Close)
	return srv
}

func TestTelemetryDialOut(t *testing.T) {
	got := make(chan map[int][]any, 100)
	srv := collector(t, got, nil)
	host, port := telHostPort(t, srv.Listener.Addr().String())
	r, stop := telRig(t, TelemetrySub{ID: 3, Filter: "/ietf-interfaces:interfaces/interface", Period: 100, Receivers: []TelemetryReceiver{{Address: host, Port: port, Protocol: "grpc-tcp"}}})
	defer stop()
	for range 2 {
		select {
		case m := <-got:
			if pbStr(m[1]) != "r1" || pbStr(m[6]) != "ietf-interfaces:interfaces/interface" {
				t.Errorf("%v", m)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("nothing arrives")
		}
	}
	e, _ := telRigs.Load(r)
	st := e.(*telEngine).status()[0]
	if st.State != "Valid" || st.Receivers[0].State != "Connected" || st.Receivers[0].Sent == 0 {
		t.Errorf("%+v", st)
	}
}

func TestTelemetryHTTP(t *testing.T) {
	got := make(chan string, 100)
	fail := make(chan bool, 1)
	fail <- true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		select {
		case <-fail: // the first is refused: the router must send everything again
			http.Error(w, "no", 500)
			return
		default:
		}
		b, _ := io.ReadAll(req.Body)
		got <- req.URL.Path + " " + req.Header.Get("Content-Type") + " " + string(b)
	}))
	defer srv.Close()
	host, port := telHostPort(t, srv.Listener.Addr().String())
	_, stop := telRig(t, TelemetrySub{ID: 4, Filter: "/ietf-system:system/hostname", Period: 100, Receivers: []TelemetryReceiver{{Address: host, Port: port, Protocol: "http", Path: "/in"}}})
	defer stop()
	select {
	case m := <-got:
		if !strings.HasPrefix(m, "/in "+yangJSON+" ") || !strings.Contains(m, `"hostname": "r1"`) {
			t.Error(m)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("nothing arrives")
	}
}

// A difference that did not arrive is followed by everything, not by the next difference.
func TestTelemetryResyncAfterLoss(t *testing.T) {
	got := make(chan string, 100)
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		if n.Add(1) == 2 {
			http.Error(w, "no", 503)
			return
		}
		got <- string(b)
	}))
	defer srv.Close()
	host, port := telHostPort(t, srv.Listener.Addr().String())
	r, stop := telRig(t, TelemetrySub{ID: 8, Filter: "/ietf-system:system/hostname", OnChange: true, Receivers: []TelemetryReceiver{{Address: host, Port: port, Protocol: "http"}}})
	defer stop()
	for _, want := range []string{"r1", "r2"} {
		select {
		case m := <-got:
			if !strings.Contains(m, `ietf-yang-push:push-update"`) || !strings.Contains(m, want) {
				t.Errorf("want all of it, with %s: %s", want, m)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("nothing arrives")
		}
		c := *r.config()
		c.Hostname = "r2"
		r.cfgMu.Lock()
		r.cfg = &c
		r.cfgMu.Unlock()
	}
}

// A receiver that takes nothing costs messages, never time: the worker goes on, the queue
// stays bounded, and what comes after a drop is whole.
func TestTelemetrySlowReceiver(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() // never reads
		}
	}()
	k := newTelSink(false)
	big := &telMessage{json: make([]byte, 1<<20), full: true}
	start := time.Now()
	sent := 0
	for range 1000 {
		if k.offer(big) {
			sent++
		}
	}
	if d := time.Since(start); d > time.Second || sent > telQueue || k.bytes.Load() > telQueueBytes || k.st.Dropped != uint64(1000-sent) {
		t.Errorf("%v, %d taken, %d bytes, %d dropped", d, sent, k.bytes.Load(), k.st.Dropped)
	}
	host, port := telHostPort(t, ln.Addr().String())
	r, stop := telRig(t, TelemetrySub{ID: 5, Filter: "/ietf-system:system", Period: 100, Receivers: []TelemetryReceiver{{Address: host, Port: port, Protocol: "grpc-tcp"}, {Address: host, Port: port, Protocol: "http"}}})
	defer stop()
	time.Sleep(2500 * time.Millisecond)
	e, _ := telRigs.Load(r)
	if st := e.(*telEngine).status()[0]; st.Updates < 2 {
		t.Errorf("the subscription waits for its receivers: %+v", st)
	}
}

func TestTelemetryResyncAfterDrop(t *testing.T) {
	r, stop := telRig(t, TelemetrySub{ID: 6, Filter: "/ietf-system:system/hostname", OnChange: true})
	defer stop()
	v, _ := telRigs.Load(r)
	e := v.(*telEngine)
	f, _ := parseTelFilter("/ietf-system:system/hostname")
	w := &telWorker{cfg: e.subs[6].cfg, filter: f, streams: map[*telSink]bool{}}
	k := newTelSink(false)
	w.streams[k] = true
	host := func(n string) {
		c := *r.config()
		c.Hostname = n
		r.cfgMu.Lock()
		r.cfg = &c
		r.cfgMu.Unlock()
	}
	next := func(want string) {
		t.Helper()
		select {
		case m := <-k.ch:
			k.done(m, 1)
			if !strings.Contains(string(m.json), want) {
				t.Errorf("want %s: %s", want, m.json)
			}
		default:
			t.Errorf("nothing, want %s", want)
		}
	}
	last := w.update(e, e.data, nil, false)
	next(`ietf-yang-push:push-update"`)
	last = w.update(e, e.data, last, false)
	if len(k.ch) != 0 {
		t.Error("an update without a change")
	}
	host("r2")
	last = w.update(e, e.data, last, false)
	next("push-change-update")
	host("r3")
	k.bytes.Store(telQueueBytes) // full
	last = w.update(e, e.data, last, false)
	k.bytes.Store(0)
	last = w.update(e, e.data, last, false) // nothing changed since, but r3 was lost
	next(`ietf-yang-push:push-update"`)
	_ = last
}

func TestTelemetryInvalid(t *testing.T) {
	for _, s := range []TelemetrySub{
		{ID: 1, Period: 100},
		{ID: 1, Filter: "/x", Period: 100},
		{ID: 1, Filter: "/ietf-system:system"},
	} {
		s.Receivers = []TelemetryReceiver{{Address: "127.0.0.1", Port: 9, Protocol: "http"}}
		r, stop := telRig(t, s)
		e, _ := telRigs.Load(r)
		if st := e.(*telEngine).status()[0]; st.State != "Invalid" || st.Reason == "" || st.Receivers[0].State != "Invalid" {
			t.Errorf("%+v", st)
		}
		stop()
	}
}

func TestTelemetryReceiverErrors(t *testing.T) {
	for want, answer := range map[string]func(w http.ResponseWriter){
		"gRPC status 12": func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Set("Grpc-Status", "12")
			w.Header().Set("Grpc-Message", "unknown%20service")
		},
		"404":                 func(w http.ResponseWriter) { http.Error(w, "x", 404) },
		"does not speak gRPC": func(w http.ResponseWriter) { _, _ = io.WriteString(w, "hello") },
		"the receiver reports": func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/grpc")
			_, _ = w.Write([]byte{0, 0, 0, 0, 4, 0x1a, 2, 'n', 'o'})
		},
	} {
		srv := collector(t, nil, answer)
		host, port := telHostPort(t, srv.Listener.Addr().String())
		k := newTelSink(true)
		s := TelemetrySub{ID: 1}
		conns := &telConns{}
		cl, base, err := telClient(s, TelemetryReceiver{Address: host, Port: port, Protocol: "grpc-tcp"}, conns)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := telGRPC(ctx, k, cl, base); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q: %v", want, err)
		}
		cancel()
		conns.close()
	}
}

// A subscription that ends leaves no connection open, also when its stream was cancelled
// a moment before (the transport itself keeps such an HTTP/2 connection).
func TestTelemetryClosesConnections(t *testing.T) {
	for _, proto := range []string{"grpc-tcp", "http"} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if proto == "grpc-tcp" {
				w.Header().Set("Content-Type", "application/grpc")
				w.WriteHeader(200)
				_ = http.NewResponseController(w).Flush()
			}
			_, _ = io.Copy(io.Discard, req.Body)
		}))
		srv.Config.Protocols = new(http.Protocols)
		srv.Config.Protocols.SetHTTP1(true)
		srv.Config.Protocols.SetUnencryptedHTTP2(true)
		l := &heldListener{Listener: srv.Listener}
		srv.Listener = l
		srv.Start()
		host, port := telHostPort(t, l.Addr().String())
		r, stop := telRig(t, TelemetrySub{ID: 5, Filter: "/ietf-system:system/hostname", Period: 100, Receivers: []TelemetryReceiver{{Address: host, Port: port, Protocol: proto}}})
		e, _ := telRigs.Load(r)
		until := func(what string, f func() bool) {
			for end := time.Now().Add(20 * time.Second); !f(); time.Sleep(20 * time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("%s: %s", proto, what)
				}
			}
		}
		until("nothing is sent", func() bool { return e.(*telEngine).status()[0].Receivers[0].Sent > 0 })
		if l.open.Load() == 0 {
			t.Fatal("no connection counted")
		}
		stop()
		until("a connection stays open", func() bool { return l.open.Load() == 0 })
		srv.Close()
	}
}

type heldListener struct {
	net.Listener
	open atomic.Int32
}

type heldConn struct {
	net.Conn
	once sync.Once
	l    *heldListener
}

func (l *heldListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.open.Add(1)
	return &heldConn{Conn: c, l: l}, nil
}

func (c *heldConn) Close() error {
	c.once.Do(func() { c.l.open.Add(-1) })
	return c.Conn.Close()
}

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// rcRig is a router with RESTCONF whose requests come from a user of the given level over
// HTTPS, past the login.
type rcRig struct {
	*modelRig
	level int
	t     *testing.T
}

func newRCRig(t *testing.T, text string) *rcRig {
	return &rcRig{newModelRig(t, "router-id 1.1.1.1\nhostname r1\nrestconf\n"+text, "eth0", "eth1"), privAdmin, t}
}

type rcAnswer struct {
	code int
	body string
	h    http.Header
}

func (g *rcRig) do(method, path, body string, header ...string) rcAnswer {
	g.t.Helper()
	req := httptest.NewRequest(method, "https://r1.example.com"+path, strings.NewReader(body))
	if body == "" {
		req.Body = http.NoBody
	}
	if strings.HasPrefix(strings.TrimSpace(body), "<") {
		req.Header.Set("Content-Type", yangXML)
	} else if body != "" {
		req.Header.Set("Content-Type", yangJSON)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	req = req.WithContext(withPrivilege(req.Context(), g.level, "alice"))
	w := httptest.NewRecorder()
	before := takePending()
	g.r.webHandler(nil).ServeHTTP(w, req)
	if c := takePending(); c != nil && c != before {
		g.reloaded(c)
		g.r.cfgMu.Lock()
		g.r.cfg = c
		g.r.cfgMu.Unlock()
	}
	return rcAnswer{w.Code, w.Body.String(), w.Header()}
}

func (g *rcRig) want(code int, method, path, body string, header ...string) rcAnswer {
	g.t.Helper()
	a := g.do(method, path, body, header...)
	if a.code != code {
		g.t.Fatalf("%s %s: %d, want %d: %s", method, path, a.code, code, a.body)
	}
	if code >= 400 && !strings.Contains(a.body, "ietf-restconf:errors") && !strings.Contains(a.body, "<errors") && method != "HEAD" {
		g.t.Errorf("%s %s: the error is not in RESTCONF's format: %s", method, path, a.body)
	}
	return a
}

func (g *rcRig) running() string { return runningText(g.r.config()) }

func (g *rcRig) has(lines ...string) {
	g.t.Helper()
	for _, l := range lines {
		if !strings.Contains("\n"+g.running(), "\n"+l+"\n") {
			g.t.Errorf("%q is not in the configuration:\n%s", l, g.running())
		}
	}
}

func (g *rcRig) hasNot(lines ...string) {
	g.t.Helper()
	for _, l := range lines {
		if strings.Contains("\n"+g.running(), "\n"+l+"\n") {
			g.t.Errorf("%q is in the configuration", l)
		}
	}
}

const rcData = "/restconf/data"

func TestRESTCONFOffByDefault(t *testing.T) {
	g := newRCRig(t, "no restconf\n")
	if a := g.do("GET", rcData, ""); a.code != 404 {
		t.Errorf("%d %s", a.code, a.body)
	}
	if a := g.do("GET", "/.well-known/host-meta", ""); strings.Contains(a.body, "restconf") {
		t.Error(a.body)
	}
	g.session(t, "restconf", "end")
	g.want(200, "GET", rcData+"/ietf-system:system/hostname", "")
	g.session(t, "no restconf", "end")
	if a := g.do("GET", rcData, ""); a.code != 404 {
		t.Errorf("%d %s", a.code, a.body)
	}
}

func TestRESTCONFDiscovery(t *testing.T) {
	g := newRCRig(t, "")
	if a := g.want(200, "GET", "/.well-known/host-meta", ""); !strings.Contains(a.body, "rel='restconf' href='/restconf'") {
		t.Error(a.body)
	}
	if a := g.want(200, "GET", "/restconf", ""); !strings.Contains(a.body, `"yang-library-version": "`) || a.h.Get("Content-Type") != yangJSON {
		t.Error(a)
	}
	a := g.want(200, "GET", rcData+"/ietf-yang-library:yang-library", "")
	var lib struct {
		L struct {
			Set []struct {
				Module []struct {
					Name     string
					Revision string
					Location []string
				}
			} `json:"module-set"`
		} `json:"ietf-yang-library:yang-library"`
	}
	if err := json.Unmarshal([]byte(a.body), &lib); err != nil {
		t.Fatal(err)
	}
	served := 0
	for _, m := range lib.L.Set[0].Module {
		for _, l := range m.Location {
			served++
			if b := g.want(200, "GET", strings.TrimPrefix(l, "https://r1.example.com"), "", "Accept", "application/yang"); !strings.HasPrefix(b.body, "module "+m.Name+" ") {
				t.Errorf("%s: %.80s", l, b.body)
			}
		}
	}
	if served < 4 {
		t.Errorf("%d modules are served", served)
	}
	g.want(200, "GET", rcData+"/ietf-restconf-monitoring:restconf-state/capabilities", "")
	g.want(200, "GET", rcData+"/ietf-yang-library:modules-state", "")
	g.want(200, "GET", "/restconf/operations", "")
	g.want(200, "GET", "/restconf/yang-library-version", "")
	g.want(204, "POST", "/restconf/operations/bgprouter-operations:save-config", "")
	g.want(405, "GET", "/restconf/operations/bgprouter-operations:save-config", "")
	g.want(404, "POST", "/restconf/operations/bgprouter-operations:reboot", "")
	g.want(404, "GET", "/restconf/nothing", "")
	if a := g.do("OPTIONS", rcData+"/ietf-interfaces:interfaces", ""); a.h.Get("Allow") != "GET, HEAD, OPTIONS, POST, PUT, PATCH, DELETE" || !strings.Contains(a.h.Get("Accept-Patch"), yangJSON) {
		t.Error(a)
	}
	// XML
	if a := g.want(200, "GET", rcData+"/ietf-system:system/hostname", "", "Accept", yangXML); a.h.Get("Content-Type") != yangXML || !strings.Contains(a.body, `<hostname xmlns="urn:ietf:params:xml:ns:yang:ietf-system">r1</hostname>`) {
		t.Error(a)
	}
	g.want(406, "GET", rcData, "", "Accept", "image/png")
}

func TestRESTCONFQueries(t *testing.T) {
	g := newRCRig(t, "interface eth0\n description uplink\n ip address 192.0.2.1 255.255.255.0\n!\nip route 198.51.100.0 255.255.255.0 192.0.2.2\n")
	ifs := rcData + "/ietf-interfaces:interfaces"
	a := g.want(200, "GET", ifs+"/interface=eth0?content=config", "")
	for _, s := range []string{`"description": "uplink"`, `"ip": "192.0.2.1"`, `"prefix-length": 24`} {
		if !strings.Contains(a.body, s) {
			t.Errorf("no %s in %s", s, a.body)
		}
	}
	if strings.Contains(a.body, "oper-status") {
		t.Error("state in content=config")
	}
	if a := g.want(200, "GET", ifs+"?content=nonconfig", ""); strings.Contains(a.body, "description") || !strings.Contains(a.body, "oper-status") {
		t.Error(a.body)
	}
	if a := g.want(200, "GET", ifs+"?fields=interface(name;ietf-ip:ipv4/address/ip)", ""); strings.Contains(a.body, "uplink") || !strings.Contains(a.body, "192.0.2.1") {
		t.Error(a.body)
	}
	if a := g.want(200, "GET", ifs+"?depth=2", ""); strings.Contains(a.body, "uplink") {
		t.Error(a.body)
	}
	g.want(400, "GET", ifs+"?fields=nothing", "")
	g.want(400, "GET", ifs+"?fields=interface(", "")
	g.want(400, "GET", ifs+"?depth=0", "")
	g.want(400, "GET", ifs+"?with-defaults=trim", "")
	g.want(400, "GET", ifs+"/interface=a,b", "")
	g.want(404, "GET", ifs+"/interface=eth7", "")
	g.want(404, "GET", rcData+"/ietf-interfaces:nothing", "")
	if a := g.want(200, "GET", rcData+"/ietf-routing:routing/control-plane-protocols/control-plane-protocol=ietf-routing:static,default/static-routes/ietf-ipv4-unicast-routing:ipv4/route=198.51.100.0%2F24/next-hop", ""); !strings.Contains(a.body, "192.0.2.2") {
		t.Error(a.body)
	}
	g.want(200, "HEAD", ifs, "")
	// conditional reads
	tag := g.want(200, "GET", ifs+"?content=config", "").h.Get("ETag")
	if a := g.do("GET", ifs+"?content=config", "", "If-None-Match", tag); a.code != 304 {
		t.Error(a)
	}
	g.want(200, "GET", ifs, "", "If-None-Match", tag) // has state
	// the whole datastore, and state from the endpoints
	if a := g.want(200, "GET", rcData, ""); !json.Valid([]byte(a.body)) || !strings.Contains(a.body, "bgprouter-state:state") {
		t.Errorf("%.300s", a.body)
	}
	if a := g.want(200, "GET", rcData+"/bgprouter-state:state/interfaces", ""); !strings.Contains(a.body, "eth0") {
		t.Error(a.body)
	}
}

func TestRESTCONFEditPublishedModels(t *testing.T) {
	g := newRCRig(t, "interface eth0\n ip address 192.0.2.1 255.255.255.0\n!\n")
	ifs := rcData + "/ietf-interfaces:interfaces"
	a := g.want(201, "POST", ifs, `{"ietf-interfaces:interface": [{"name": "Loopback7", "type": "iana-if-type:softwareLoopback", "description": "made by RESTCONF",
		"ietf-ip:ipv4": {"address": [{"ip": "198.51.100.7", "prefix-length": 32}]}, "ietf-ip:ipv6": {"address": [{"ip": "2001:db8::7", "prefix-length": 128}]}}]}`)
	if a.h.Get("Location") != "https://r1.example.com"+ifs+"/interface=Loopback7" {
		t.Error(a.h)
	}
	g.has("interface Loopback7", " description made by RESTCONF", " ip address 198.51.100.7 255.255.255.255", " ipv6 address 2001:db8::7/128")
	if b, err := os.ReadFile(g.path); err != nil || !strings.Contains(string(b), "Loopback7") {
		t.Error("the edit was not saved")
	}
	e := g.want(409, "POST", ifs, `{"ietf-interfaces:interface": [{"name": "Loopback7", "type": "iana-if-type:softwareLoopback"}]}`)
	if !strings.Contains(e.body, "data-exists") {
		t.Error(e.body)
	}
	g.want(204, "PATCH", ifs+"/interface=Loopback7", `{"ietf-interfaces:interface": [{"name": "Loopback7", "enabled": false}]}`)
	g.has(" description made by RESTCONF", " shutdown")
	g.want(204, "PUT", ifs+"/interface=Loopback7", `{"ietf-interfaces:interface": [{"name": "Loopback7", "type": "iana-if-type:softwareLoopback", "description": "x"}]}`)
	g.has(" description x")
	g.hasNot(" shutdown", " ip address 198.51.100.7 255.255.255.255")
	g.want(400, "PUT", ifs+"/interface=Loopback7", `{"ietf-interfaces:interface": [{"name": "Loopback8", "type": "iana-if-type:softwareLoopback"}]}`)
	g.want(204, "DELETE", ifs+"/interface=Loopback7/description", "")
	g.hasNot(" description x")
	g.want(204, "DELETE", ifs+"/interface=Loopback7", "")
	g.hasNot("interface Loopback7")
	g.want(404, "DELETE", ifs+"/interface=Loopback7", "")
	// addresses, the primary first
	g.want(201, "POST", ifs+"/interface=eth0/ietf-ip:ipv4", `{"ietf-ip:address": [{"ip": "203.0.113.1", "prefix-length": 25}]}`)
	g.has(" ip address 192.0.2.1 255.255.255.0", " ip address 203.0.113.1 255.255.255.128 secondary")
	// static routes
	st := rcData + "/ietf-routing:routing/control-plane-protocols/control-plane-protocol=ietf-routing:static,default/static-routes/ietf-ipv4-unicast-routing:ipv4"
	g.want(201, "PUT", st+"/route=198.51.100.0%2F24", `{"ietf-ipv4-unicast-routing:route": [{"destination-prefix": "198.51.100.0/24", "next-hop": {"next-hop-address": "192.0.2.2"}}]}`)
	g.has("ip route 198.51.100.0 255.255.255.0 192.0.2.2")
	g.want(204, "PATCH", st+"/route=198.51.100.0%2F24/next-hop", `{"ietf-ipv4-unicast-routing:next-hop": {"next-hop-address": "192.0.2.3"}}`)
	g.has("ip route 198.51.100.0 255.255.255.0 192.0.2.3")
	g.hasNot("ip route 198.51.100.0 255.255.255.0 192.0.2.2")
	g.want(204, "DELETE", st+"/route=198.51.100.0%2F24", "")
	g.hasNot("ip route 198.51.100.0 255.255.255.0 192.0.2.3")
	// system, in XML
	g.want(204, "PUT", rcData+"/ietf-system:system/hostname", `<hostname xmlns="urn:ietf:params:xml:ns:yang:ietf-system">r2</hostname>`)
	g.has("hostname r2")
	g.want(409, "POST", rcData+"/ietf-system:system/ntp", `{"ietf-system:server": [{"name": "192.0.2.123", "udp": {"address": "192.0.2.123"}}]}`) // there is no ntp yet
	g.want(204, "PATCH", rcData+"/ietf-system:system", `{"ietf-system:system": {"ntp": {"server": [{"name": "192.0.2.123", "udp": {"address": "192.0.2.123"}, "iburst": true}]}}}`)
	if !strings.Contains(g.running(), "ntp server 192.0.2.123") {
		t.Error(g.running())
	}
	// not supported, state, both models at once
	g.want(400, "PATCH", ifs+"/interface=eth0", `{"ietf-interfaces:interface": [{"name": "eth0", "ietf-ip:ipv4": {"mtu": 1400}}]}`)
	g.want(400, "PATCH", ifs+"/interface=eth0", `{"ietf-interfaces:interface": [{"name": "eth0", "oper-status": "down"}]}`)
	g.want(405, "DELETE", rcData+"/ietf-system:system-state", "")
	g.want(400, "PATCH", rcData, `{"ietf-restconf:data": {"ietf-system:system": {"hostname": "r3"}, "bgprouter-native:native": {"hostname": "r4"}}}`)
	g.has("hostname r2")
}

// What a client sends as a value must not become another line of the configuration.
func TestRESTCONFNoInjection(t *testing.T) {
	g := newRCRig(t, "")
	ifs := rcData + "/ietf-interfaces:interfaces"
	before := g.running()
	for _, body := range []string{
		`{"name": "eth1", "type": "iana-if-type:ethernetCsmacd", "description": "a\nhostname evil"}`,
		`{"name": "eth1\nhostname evil", "type": "iana-if-type:ethernetCsmacd"}`,
		`{"name": "eth1 x", "type": "iana-if-type:ethernetCsmacd"}`,
		`{"name": "eth1", "type": "iana-if-type:ethernetCsmacd", "description": "a\rhostname evil"}`,
	} {
		g.want(400, "POST", ifs, `{"ietf-interfaces:interface": [`+body+`]}`)
	}
	g.want(400, "PUT", rcData+"/ietf-system:system/hostname", `{"ietf-system:hostname": "a\nusername x privilege 15 password y"}`)
	g.want(400, "PUT", rcData+"/ietf-system:system/clock/timezone-name", `{"ietf-system:timezone-name": "UTC\nhostname evil"}`)
	g.want(400, "PUT", rcData+"/bgprouter-native:native/hostname", `{"bgprouter-native:hostname": "a\nhostname evil"}`)
	if g.running() != before {
		t.Errorf("changed:\n%s", unifiedLines(before, g.running()))
	}
}

func TestRESTCONFEditNative(t *testing.T) {
	g := newRCRig(t, "ip http server 127.0.0.1:8080\nip prefix-list P seq 5 permit 192.0.2.0/24\nroute-map R permit 10\n match ip address prefix-list P\n!\nusername bob privilege 15 secret bobs-password\nsnmp-server community hidden-string ro\nkey chain WAN macsec\n key 1000\n  key-string 00112233445566778899aabbccddeeff\n")
	nat := rcData + "/bgprouter-native:native"
	a := g.want(200, "GET", nat, "")
	for _, secret := range []string{"bobs-password", "$6$", "00112233445566778899aabbccddeeff"} {
		if strings.Contains(a.body, secret) {
			t.Errorf("%s is shown", secret)
		}
	}
	if !strings.Contains(a.body, redacted) {
		t.Error("no hidden secret is there at all")
	}
	// what was read can be written back, and keeps the secrets
	before := g.running()
	g.want(204, "PUT", nat, a.body)
	if g.running() != before {
		t.Errorf("a PUT of what GET gave changes:\n%s", unifiedLines(before, g.running()))
	}
	g.want(204, "PUT", nat+"/hostname", `{"bgprouter-native:hostname": "r9"}`)
	g.has("hostname r9")
	if !strings.Contains(g.running(), "hidden-string") {
		t.Error("the secret is lost")
	}
	// what the validation refuses changes nothing
	before = g.running()
	e := g.want(400, "PUT", nat+"/router_id", `{"bgprouter-native:router_id": "not-an-address"}`)
	if !strings.Contains(e.body, `"error-type": "application"`) {
		t.Error(e.body)
	}
	g.want(400, "PATCH", nat, `{"bgprouter-native:native": {"nothing": 1}}`)
	if g.running() != before {
		t.Error("a refused edit changed the configuration")
	}
}

func TestRESTCONFConditionsAndLocks(t *testing.T) {
	g := newRCRig(t, "")
	host := rcData + "/ietf-system:system/hostname"
	tag := g.want(200, "GET", host, "").h.Get("ETag")
	a := g.want(204, "PUT", host, `{"ietf-system:hostname": "r2"}`, "If-Match", tag)
	if a.h.Get("ETag") == tag || a.h.Get("ETag") == "" {
		t.Error(a.h)
	}
	g.want(412, "PUT", host, `{"ietf-system:hostname": "r3"}`, "If-Match", tag)
	g.want(412, "PUT", host, `{"ietf-system:hostname": "r3"}`, "If-None-Match", "*")
	g.want(412, "PUT", host, `{"ietf-system:hostname": "r3"}`, "If-Unmodified-Since", time.Now().Add(-24*time.Hour).UTC().Format(http.TimeFormat))
	g.has("hostname r2")
	g.want(415, "PUT", host, `{"ietf-system:hostname": "r3"}`, "Content-Type", "text/plain")
	g.want(413, "PUT", host, `{"ietf-system:hostname": "`+strings.Repeat("a", rcMaxBody)+`"}`)
	g.want(400, "PUT", host, "")
	g.want(414, "GET", rcData+"/"+strings.Repeat("a", rcMaxURL+1), "")

	// "configure terminal lock" of somebody else stops changes, and with them the saving
	cm := cfgMgr(g.r.cfgPath)
	saved := cm.startupText()
	s, err := cm.openSession("locker", "bob", true)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range [][2]string{{"PUT", `{"ietf-system:hostname": "r4"}`}, {"DELETE", ""}} {
		if a := g.want(409, x[0], host, x[1]); !strings.Contains(a.body, "in-use") || !strings.Contains(a.body, "bob") {
			t.Error(a.body)
		}
	}
	g.has("hostname r2")
	if cm.startupText() != saved {
		t.Error("a refused change saved the configuration")
	}
	cm.closeSession(s)
	g.want(204, "PUT", host, `{"ietf-system:hostname": "r4"}`)
	if !strings.Contains(cm.startupText(), "hostname r4") {
		t.Error("a change is not saved")
	}
}

func TestRESTCONFAccess(t *testing.T) {
	g := newRCRig(t, "snmp-server community write-string rw\nsnmp-server community read-string ro\n")
	g.level = 1
	host := rcData + "/ietf-system:system/hostname"
	g.want(200, "GET", host, "")
	g.want(403, "PUT", host, `{"ietf-system:hostname": "r2"}`)
	g.want(403, "POST", "/restconf/operations/bgprouter-operations:save-config", "")
	if a := g.want(200, "GET", rcData+"/bgprouter-native:native", ""); strings.Contains(a.body, "write-string") {
		t.Error("a write community is shown to privilege 1")
	}
	g.level = privAdmin
	// another site's page cannot use the browser's login
	for _, h := range [][]string{{"Origin", "https://evil.example.net"}, {"Sec-Fetch-Site", "cross-site"}} {
		g.want(403, "PUT", host, `{"ietf-system:hostname": "r2"}`, h...)
	}
	// the text of the shared handlers' refusals is turned into RESTCONF errors in XML too
	g.level = 1
	if a := g.want(403, "PUT", host, `<hostname xmlns="urn:ietf:params:xml:ns:yang:ietf-system">r2</hostname>`, "Accept", yangXML); !strings.Contains(a.body, "<error-tag>access-denied</error-tag>") {
		t.Error(a.body)
	}
	// without TLS nothing is answered
	req := httptest.NewRequest("GET", "http://r1"+host, nil)
	w := httptest.NewRecorder()
	g.r.webHandler(nil).ServeHTTP(w, req)
	if w.Code != 403 {
		t.Errorf("%d over plain HTTP", w.Code)
	}
}

// A user of a parser view has the commands of the view, not RESTCONF.
func TestRESTCONFParserView(t *testing.T) {
	g := newRCRig(t, "aaa new-model\nenable secret e\nparser view ops\n secret s\n commands exec include show version\n!\n")
	roleRT.Store(compileRoles(g.r.config()))
	defer roleRT.Store(nil)
	req := httptest.NewRequest("GET", "https://r1"+rcData, nil)
	req = req.WithContext(withRole(req.Context(), 15, "carol", "ops"))
	w := httptest.NewRecorder()
	g.r.webHandler(nil).ServeHTTP(w, req)
	if w.Code != 403 || !strings.Contains(w.Body.String(), "access-denied") {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}

// Every list of the published and native models can be written in the order asked for.
func TestRESTCONFInsert(t *testing.T) {
	g := newRCRig(t, "interface eth0\n ip address 192.0.2.1 255.255.255.0\n!\nrouter bgp 65001\n")
	v4 := rcData + "/ietf-interfaces:interfaces/interface=eth0/ietf-ip:ipv4"
	addr := func(a string) string {
		return fmt.Sprintf(`{"ietf-ip:address": [{"ip": "%s", "prefix-length": 24}]}`, a)
	}
	// the list is ordered by the system in the published model: insert is refused
	g.want(400, "POST", v4+"?insert=first", addr("198.51.100.1"))
	// lists of the native model keep the order of the user
	g.want(204, "PATCH", rcData+"/bgprouter-native:native", `{"bgprouter-native:native": {"vrfs": [{"name": "b", "rd": "1:2"}, {"name": "d", "rd": "1:4"}]}}`)
	vrf := func(n, rd string) string {
		return `{"bgprouter-native:vrfs": [{"name": "` + n + `", "rd": "` + rd + `"}]}`
	}
	g.want(201, "POST", rcData+"/bgprouter-native:native?insert=first", vrf("a", "1:1"))
	g.want(201, "POST", rcData+"/bgprouter-native:native?insert=after&point=/restconf/data/bgprouter-native:native/vrfs=b", vrf("c", "1:3"))
	g.want(400, "POST", rcData+"/bgprouter-native:native?insert=after", vrf("x", "1:9"))
	g.want(400, "POST", rcData+"/bgprouter-native:native?insert=before&point=/bgprouter-native:native/vrfs=nope", vrf("x", "1:9"))
	order := ""
	for _, v := range g.r.config().VRFs {
		order += v.Name
	}
	if order != "abcd" {
		t.Errorf("order %s", order)
	}
}

func TestEventStream(t *testing.T) {
	g := newRCRig(t, "telemetry ietf subscription 5\n filter xpath /ietf-system:system/hostname\n update-policy on-change\n!\n")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	telemetry.configure(ctx, g.r.config(), func() *yangData { return &yangData{r: g.r, api: g.r.webMux()} })
	defer telemetry.configure(ctx, &Config{}, nil)
	h := g.r.webHandler(nil)
	srv := httptest.NewUnstartedServer(h)
	srv.StartTLS()
	defer srv.Close()
	resp, err := srv.Client().Get(srv.URL + "/restconf/streams/subscription-5")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal(resp.Status, resp.Header)
	}
	buf := make([]byte, 64<<10)
	read := func(want string) {
		t.Helper()
		got := ""
		stop := time.AfterFunc(20*time.Second, func() { resp.Body.Close() })
		defer stop.Stop()
		for !strings.Contains(got, want) {
			n, err := resp.Body.Read(buf)
			got += string(buf[:n])
			if err != nil {
				t.Fatalf("%v after %q", err, got)
			}
		}
	}
	read(`"hostname": "r1"`)
	c2 := *g.r.config()
	c2.Hostname = "r7"
	g.r.cfgMu.Lock()
	g.r.cfg = &c2
	g.r.cfgMu.Unlock()
	read("push-change-update")
	// the end of the subscription ends the stream
	telemetry.configure(ctx, &Config{}, nil)
	done := make(chan bool)
	go func() { _, _ = io.Copy(io.Discard, resp.Body); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Error("the stream stays open")
	}
	if a := g.do("GET", "/restconf/streams/subscription-5", ""); a.code != 404 {
		t.Error(a)
	}
}

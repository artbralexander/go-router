package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The users may be typed in a session of their own before the server, as on IOS, and
// stay when the server goes.
func TestWebUsersWithoutServer(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\n", "eth0")
	g.mustApply(t, "username ann secret first-pw", "end")
	g.mustApply(t, "username bob privilege 1 secret second-pw", "end")
	c := g.r.config()
	if c.Web != nil || len(c.Users) != 2 || c.Users[0].Name != "ann" || !webPasswordMatches(c.Users[0].Password, "first-pw") {
		t.Fatalf("web %+v users %+v", c.Web, c.Users)
	}
	before := runningText(c)
	if strings.Contains(before, "ip http") || strings.Contains(before, "-pw") {
		t.Errorf("a server or a clear password in:\n%s", before)
	}
	for _, again := range []func() (*Config, error){
		func() (*Config, error) { return parseIOS(before) },
		func() (*Config, error) { b, _ := json.Marshal(c); return parseConfig(b) },
	} {
		if x, err := again(); err != nil || runningText(x) != before {
			t.Errorf("round trip: %v\n%s", err, runningText(x))
		}
	}

	g.mustApply(t, "ip http server 192.0.2.1:8080", "end")
	c = g.r.config()
	if c.Web == nil || len(c.Users) != 0 || c.Web.Username != "ann" || len(c.Web.Users) != 1 ||
		!webUserMatches(c.Web, "ann", "first-pw") || !webUserMatches(c.Web, "bob", "second-pw") || c.Web.privilegeOf("bob") != 1 {
		t.Fatalf("with a server: %+v users %+v", c.Web, c.Users)
	}
	g.mustApply(t, "no ip http server 192.0.2.1:8080", "end")
	if s := runningText(g.r.config()); s != before || g.r.config().Web != nil {
		t.Errorf("without the server again:\n%s\nwant\n%s", s, before)
	}
	g.mustApply(t, "no username ann", "no username bob", "end")
	if c = g.r.config(); c.Web != nil || c.Users != nil {
		t.Errorf("left over: %+v %+v", c.Web, c.Users)
	}
}

// Only users wait for a server; its other settings are refused without one, and a server
// that others can reach still needs a password.
func TestWebUsersRules(t *testing.T) {
	for _, bad := range []string{
		"username a secret b\nip http secure-server\n",
		"username a secret b\nip http vrf X\n",
		"ip http server 192.0.2.1:80\n",
		"username a view NONE secret b\n",
		"security passwords min-length 10\nusername a secret short\n",
	} {
		if _, err := parseIOS("router-id 1.1.1.1\n" + bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
	// JSON with both: the server's own users win
	c, err := parseConfig([]byte(`{"router_id":"1.1.1.1","web":{"listen":"127.0.0.1:0","username":"a","password":"one"},
	 "users":[{"name":"a","password":"two"},{"name":"b","password":"three"}]}`))
	if err != nil || c.Users != nil || !webUserMatches(c.Web, "a", "one") || !webUserMatches(c.Web, "b", "three") {
		t.Errorf("%v %+v", err, c)
	}
}

// A hidden password sent back is restored also when its user moves.
func TestWebUsersRedactedMove(t *testing.T) {
	idle, err := parseIOS("router-id 1.1.1.1\nusername a secret one\nusername b secret two\n")
	if err != nil {
		t.Fatal(err)
	}
	served, err := parseIOS(runningText(idle) + "ip http server 127.0.0.1:0\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct{ have, want *Config }{{idle, served}, {served, idle}} {
		b, _ := json.Marshal(redactedConfig(x.want))
		if strings.Contains(string(b), "$6$") {
			t.Fatalf("a hash is shown: %s", b)
		}
		got, err := restoreJSONSecrets(b, x.have)
		if err != nil {
			t.Fatal(err)
		}
		c, err := parseConfig(got)
		if err != nil || runningText(c) != runningText(x.want) {
			t.Errorf("%v\n%s\nwant\n%s", err, got, runningText(x.want))
		}
	}
}

func TestAPISystemOnlyReads(t *testing.T) {
	g := newModelRig(t, "router-id 1.1.1.1\n", "eth0")
	h := g.r.apiHandler()
	for m, want := range map[string]int{"GET": 200, "POST": 405, "PUT": 405, "DELETE": 405, "PATCH": 405} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(m, "/api/system", nil))
		if w.Code != want || want == http.StatusMethodNotAllowed && !strings.Contains(w.Header().Get("Allow"), "GET") {
			t.Errorf("%s: %d, Allow %q", m, w.Code, w.Header().Get("Allow"))
		}
	}
}

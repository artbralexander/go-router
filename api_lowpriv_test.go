package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const lowPrivConfig = `hostname edge
router-id 192.0.2.1
snmp-server community readers ro
snmp-server community writers rw
snmp mib community-map writers context ctx
ntp authentication-key 5 md5 ntpsecret
`

// socketAs asks the socket's API as an SSH user with a privilege level.
func socketAs(t *testing.T, h http.Handler, level int, method, path string) (int, string) {
	t.Helper()
	old := sshPrivileges.Load()
	t.Cleanup(func() { sshPrivileges.Store(old) })
	sshPrivileges.Store(&map[string]int{"nobody": level})
	req := httptest.NewRequest(method, path, nil)
	req.Header.Set("X-Requested-With", "bgprouter")
	ctx := context.WithValue(req.Context(), apiSocketKey{}, true)
	req = req.WithContext(context.WithValue(ctx, peerUIDKey{}, 65534))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

// A user who may only look must not find what lets him change the router: secrets, any
// file of the machine, the read-write SNMP community.
func TestReadOnlySocketUserGetsNoSecrets(t *testing.T) {
	g := newModelRig(t, lowPrivConfig, "eth0")
	h := g.r.webHandler(nil)
	if _, body := socketAs(t, h, 15, "GET", "/api/config/ios?secrets=1"); !strings.Contains(body, "ntpsecret") || !strings.Contains(body, "writers rw") {
		t.Skipf("no user nobody (uid 65534) here: %.200s", body)
	}
	for _, p := range []string{"/api/config/ios?secrets=1", "/api/config/raw?secrets=1", "/api/config/startup?secrets=1", "/api/config/export?secrets=1",
		"/api/config/export?secrets=1&format=json", "/api/config", "/api/config/ios", "/api/config/diff?from=startup&to=running&secrets=1",
		"/api/snmp/access"} {
		code, body := socketAs(t, h, 1, "GET", p)
		if code != 200 {
			t.Errorf("%s: %d %s", p, code, body)
		}
		for _, s := range []string{"ntpsecret", "writers"} {
			if strings.Contains(body, s) {
				t.Errorf("%s shows %s:\n%s", p, s, body)
			}
		}
	}
	if _, body := socketAs(t, h, 1, "GET", "/api/config/ios"); !strings.Contains(body, "readers ro") || !strings.Contains(body, "snmp-server community "+redacted+" rw") {
		t.Errorf("the rest must stay:\n%s", body)
	}
	for _, p := range []string{"/api/config/file?path=/etc/passwd", "/api/config/diff?from=/etc/passwd&to=running"} {
		if code, body := socketAs(t, h, 1, "GET", p); code == 200 || strings.Contains(body, "root:") {
			t.Errorf("%s: %d %.80s", p, code, body)
		}
	}
	if code, _ := socketAs(t, h, 1, "POST", "/api/config/save"); code != http.StatusForbidden {
		t.Errorf("a read-only user saved the configuration: %d", code)
	}
}

func TestMaskWriteCommunities(t *testing.T) {
	in := "+ snmp-server community a view V rw 10\n- snmp-server community b rw\nsnmp-server community c ro\nsnmp mib community-map a context x\nsnmp mib community-map c context y\n"
	want := "+ snmp-server community ******** view V rw 10\n- snmp-server community ******** rw\nsnmp-server community c ro\nsnmp mib community-map ******** context x\nsnmp mib community-map c context y\n"
	if got := maskLowPriv(in); got != want {
		t.Errorf("got\n%s", got)
	}
	js := string(maskLowPrivJSON([]byte(`{"n":12345678901234567890,"snmp":{"communities":[{"community":"a","write":true},{"community":"c"}],"community_maps":[{"community":"a","context":"x"}]}}`)))
	if strings.Contains(js, `"a"`) || !strings.Contains(js, `"c"`) || !strings.Contains(js, "12345678901234567890") {
		t.Error(js)
	}
	in = "username ops ssh secret $6$ab$cd\n path http://bk:pw@192.0.2.1/x\n add https://u:pw@host/ip=<a>\nusername ops ssh view V\n"
	want = "username ops ssh secret ********\n path http://bk:********@192.0.2.1/x\n add https://u:********@host/ip=<a>\nusername ops ssh view V\n"
	if got := maskLowPriv(in); got != want {
		t.Errorf("got\n%s", got)
	}
	js = string(maskLowPrivJSON([]byte(`{"ssh":{"users":[{"name":"ops","secret":"$6$ab$cd"}]},"ddns":{"url":"https://u:hunter2@host/"},"diff":["+username x ssh secret $6$q$r"]}`)))
	if strings.Contains(js, "$6$") || strings.Contains(js, "hunter2") || !strings.Contains(js, `"ops"`) {
		t.Error(js)
	}
}

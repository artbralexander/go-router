package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

// TestAAALabServer is the TACACS+ (and spare RADIUS) server of lab/aaa: run from the
// compiled test binary with AAA_LAB_SERVER=RADIUS_ADDR,TACACS_ADDR,RECORD_FILE it serves
// until killed. Users: ops/opspw (priv-lvl 15), viewer/viewpw (1),
// tacview/viewpw (parser view OPERATOR), lost/viewpw (a view that does not exist); alice, bob, olga and seven (7) are
// known for authorization only (their logins are FreeRADIUS's); command authorization
// refuses "clear"; every accounting and authorization request is written to RECORD_FILE.
func TestAAALabServer(t *testing.T) {
	spec := os.Getenv("AAA_LAB_SERVER")
	if spec == "" {
		t.Skip("lab server: set AAA_LAB_SERVER")
	}
	p := strings.Split(spec, ",")
	f := newAAAFakeServersAt(t, p[0], p[1])
	f.mu.Lock()
	f.key = orStr(os.Getenv("AAA_LAB_KEY"), "tackey123")
	f.users = map[string]string{"ops": "opspw", "viewer": "viewpw", "alice": "-", "bob": "-"}
	f.priv = map[string]int{"ops": 15, "viewer": 1, "alice": 15, "bob": 1}
	f.users["olga"], f.users["seven"], f.users["tacview"], f.users["lost"] = "-", "-", "viewpw", "viewpw"
	f.priv["olga"], f.priv["seven"], f.priv["tacview"], f.priv["lost"] = 15, 7, 15, 15
	f.view = map[string]string{"tacview": "OPERATOR", "lost": "NOWHERE"} // lost: the router has no such view
	f.denyCmd = "clear"
	f.mu.Unlock()
	for {
		time.Sleep(200 * time.Millisecond)
		f.mu.Lock()
		out := strings.Join(f.acct, "\n") + "\n" + strings.Join(f.authz, "\n") + "\n"
		f.mu.Unlock()
		_ = os.WriteFile(p[2], []byte(out), 0o644)
	}
}

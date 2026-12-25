package main

import (
	"bytes"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// testAPISocket serves h on a socket as the daemon does and returns its path.
func testAPISocket(t *testing.T, h http.Handler) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "api") // t.TempDir can be too long for a socket path
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	path := filepath.Join(dir, "api.sock")
	ln, err := listenAPI(path)
	if err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("no Unix sockets here: %v", err)
		}
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, ConnContext: markAPISocket}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return path
}

func TestAPISocketServesTheCLI(t *testing.T) {
	var posted string
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/system", func(w http.ResponseWriter, req *http.Request) {
		if !fromAPISocket(req) {
			t.Error("a request on the socket is not marked as local")
		}
		io.WriteString(w, `{"hostname":"r9"}`)
	})
	mux.Handle("POST /api/thing", localOnly(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		posted = req.URL.RawQuery + " " + string(b)
	}))
	path := testAPISocket(t, mux)

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o660 {
			t.Fatalf("socket: %v %v", fi.Mode(), err)
		}
	}
	// nothing is left beside it
	if es, _ := os.ReadDir(filepath.Dir(path)); len(es) != 1 {
		t.Errorf("directory holds %v", es)
	}

	c := &cliCtx{api: path, out: io.Discard}
	var sys map[string]any
	if err := c.get("/api/system", &sys); err != nil || sys["hostname"] != "r9" {
		t.Fatalf("get: %v %v", sys, err)
	}
	if txt, err := c.getText("/api/system"); err != nil || !strings.Contains(txt, "r9") {
		t.Fatalf("getText: %q %v", txt, err)
	}
	if err := c.postText("/api/thing?x=1", "body"); err != nil || posted != "x=1 body" {
		t.Fatalf("post: %q %v", posted, err)
	}

	// the tool that stands in for curl
	var out, errs bytes.Buffer
	if rc := runAPITool([]string{"-a", path, "/api/system"}, nil, &out, &errs); rc != 0 || out.String() != `{"hostname":"r9"}` {
		t.Fatalf("api tool: %d %q %q", rc, out.String(), errs.String())
	}
	if rc := runAPITool([]string{"-a", path, "-d", "-", "/api/thing?y=2"}, strings.NewReader("stdin"), &out, &errs); rc != 0 || posted != "y=2 stdin" {
		t.Fatalf("api tool post: %d %q %q", rc, posted, errs.String())
	}
	out.Reset()
	if rc := runAPITool([]string{"-a", path, "/api/none"}, nil, &out, &errs); rc != 1 || out.Len() != 0 || errs.Len() == 0 {
		t.Fatalf("api tool on a missing path: %d %q %q", rc, out.String(), errs.String())
	}
	if rc := runAPITool([]string{"-a", path}, nil, &out, &errs); rc != 2 {
		t.Fatalf("api tool without a path: %d", rc)
	}
}

func TestAPISocketReplacesOnlyADeadOne(t *testing.T) {
	path := testAPISocket(t, http.NotFoundHandler())
	if _, err := listenAPI(path); err == nil || !strings.Contains(err.Error(), "another daemon") {
		t.Fatalf("a second daemon took a socket in use: %v", err)
	}
	if c, err := net.DialTimeout("unix", path, time.Second); err != nil {
		t.Fatalf("the first daemon lost its socket: %v", err)
	} else {
		c.Close()
	}

	// a daemon that died leaves its socket behind
	dir := filepath.Dir(path)
	stale := filepath.Join(dir, "stale.sock")
	old, err := net.Listen("unix", stale)
	if err != nil {
		t.Fatal(err)
	}
	old.(*net.UnixListener).SetUnlinkOnClose(false)
	old.Close()
	ln, err := listenAPI(stale)
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	if got, _ := apiSocketPath.Load().(string); got != stale {
		t.Errorf("serving socket recorded as %q", got)
	}
	ln.Close()
	if _, err := os.Lstat(stale); err == nil {
		t.Error("the socket file outlives its listener")
	}

	// a file that holds something is not ours to delete
	file := filepath.Join(dir, "notes")
	os.WriteFile(file, []byte("keep"), 0o600)
	if _, err := listenAPI(file); err == nil {
		t.Error("a regular file was replaced by the socket")
	}
	if b, _ := os.ReadFile(file); string(b) != "keep" {
		t.Error("the file was damaged")
	}
	if _, err := listenAPI(dir); err == nil {
		t.Error("a directory was accepted")
	}
}

func TestAPISocketConfig(t *testing.T) {
	base := `{"router_id":"10.0.0.1"`
	c, err := parseConfig([]byte(base + `}`))
	if err != nil || c.API != defaultAPISocket {
		t.Fatalf("default: %q %v", c.API, err)
	}
	if strings.Contains(renderIOS(c), "api ") {
		t.Error("the default socket is rendered")
	}
	// an address from before the socket: the router must still start, on the socket
	c, err = parseConfig([]byte(base + `,"api":"0.0.0.0:8179"}`))
	if err != nil || c.API != defaultAPISocket || c.apiWasTCP != "0.0.0.0:8179" {
		t.Fatalf("old address: %q %q %v", c.API, c.apiWasTCP, err)
	}
	c, err = parseIOS("router-id 10.0.0.1\napi listen 10.0.0.1:8179\n")
	if err != nil || c.API != defaultAPISocket {
		t.Fatalf("old command: %+v %v", c, err)
	}
	c, err = parseIOS("router-id 10.0.0.1\napi socket /run/r2/api.sock\n")
	if err != nil || c.API != "/run/r2/api.sock" {
		t.Fatalf("api socket: %+v %v", c, err)
	}
	text := renderIOS(c)
	if !strings.Contains(text, "api socket /run/r2/api.sock\n") {
		t.Fatalf("not rendered:\n%s", text)
	}
	if again, err := parseIOS(text); err != nil || again.API != c.API {
		t.Fatalf("round trip: %v", err)
	}
	for _, bad := range []string{"api.sock", "/run/" + strings.Repeat("x", 120), "/run/bgprouter/"} {
		if _, err := parseConfig([]byte(base + `,"api":"` + bad + `"}`)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if why := needsFullRestart(&Config{API: "/a", InstallRoutes: new(bool)}, &Config{API: "/b", InstallRoutes: new(bool)}); why == "" {
		t.Error("a changed socket path needs a restart")
	}
}

func TestAPIClientErrors(t *testing.T) {
	c := &cliCtx{api: filepath.Join(os.TempDir(), "no-such-dir", "api.sock"), out: io.Discard}
	err := c.get("/api/system", new(any))
	if err == nil || !strings.Contains(err.Error(), "cannot reach router daemon at") {
		t.Fatalf("no daemon: %v", err)
	}
	if e := apiUnreachable("/run/x.sock", os.ErrPermission); !strings.Contains(e.Error(), "group "+apiGroup) {
		t.Errorf("permission: %v", e)
	}
	if !isSocketPath("/run/bgprouter/api.sock") || !isSocketPath(`C:\tmp\api.sock`) || isSocketPath("127.0.0.1:8179") || isSocketPath("[::1]:8179") {
		t.Error("socket paths and addresses are confused")
	}
}

// A daemon that is there but silent is not one that cannot be reached.
func TestAPIClientTimeoutIsNamed(t *testing.T) {
	stop := make(chan struct{})
	api := testAPISocket(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-stop }))
	defer close(stop)
	cl, base := apiClient(api, 50*time.Millisecond)
	_, err := cl.Get(base + "/api/system")
	if err == nil {
		t.Fatal("an answer")
	}
	if err = apiUnreachable(api, err); !strings.Contains(err.Error(), "did not answer in time") {
		t.Error(err)
	}
}

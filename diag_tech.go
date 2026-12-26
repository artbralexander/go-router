package main

// "show tech-support archive": one tar.gz with what support needs, collected by the
// daemon: the configuration with every secret hidden (cfgmgmt_redact.go), versions,
// the output of the show commands, the kernel's state (links, addresses, every routing
// table and rule, neighbors, bridge, nftables, sysctls, sockets) and the log buffer.

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// techShows are the show commands in the archive (and, with the running
// configuration, in "show tech-support"); the configuration itself goes in redacted.
var techShows = []string{"show version", "show clock", "show processes", "show ip interface brief", "show interfaces",
	"show vrf", "show ip route", "show ipv6 route", "show ip protocols", "show bgp summary", "show ip ospf neighbor",
	"show ipv6 ospf neighbor", "show isis neighbor", "show babel neighbors", "show babel topology", "show bfd peers", "show ip policy", "show track", "show firewall",
	"show ip nat translations", "show control-plane host open-ports", "show debugging", "show monitor capture", "show logging"}

// techKernel are the commands that show the kernel's state.
var techKernel = [][]string{
	{"uname", "-a"}, {"uptime"}, {"cat", "/etc/os-release"}, {"cat", "/proc/meminfo"}, {"df", "-h"}, {"ps", "-ef"},
	{"ip", "-d", "link", "show"}, {"ip", "address", "show"}, {"ip", "-s", "link", "show"},
	{"ip", "-4", "route", "show", "table", "all"}, {"ip", "-6", "route", "show", "table", "all"},
	{"ip", "-4", "rule", "show"}, {"ip", "-6", "rule", "show"}, {"ip", "neighbor", "show"}, {"ip", "vrf", "show"},
	{"bridge", "-d", "link", "show"}, {"bridge", "fdb", "show"}, {"bridge", "vlan", "show"},
	{"nft", "list", "ruleset"}, {"sysctl", "net.ipv4", "net.ipv6.conf.all", "net.core"}, {"cat", "/proc/net/dev"},
	{"dmesg"},
}

// techArgs leaves the elements of the sets out of "nft list ruleset" when address lists
// make them too large (nftset.go).
func techArgs(argv []string) []string {
	if argv[0] == "nft" {
		return append([]string{"nft"}, nftListArgs(argv[1:]...)...)
	}
	return argv
}

// techSource is what the archive collects; tests replace parts of it.
type techSource struct {
	host   string
	config func() (ios string, js any)
	shows  func(cmd string) string
	run    func(ctx context.Context, argv []string) string
	logs   func() []string
	now    func() time.Time
}

func runTechCmd(ctx context.Context, argv []string) string {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
	if err != nil {
		return string(out) + "\n% " + err.Error() + "\n"
	}
	if argv[0] == "nft" {
		return nbarScrub(string(out))
	}
	return string(out)
}

var techFileRE = regexp.MustCompile(`[^A-Za-z0-9._-]+`)

// writeTechArchive writes the archive to path.
func writeTechArchive(ctx context.Context, src techSource, path string) (int64, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(path)
		}
	}()
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)
	now := src.now()
	dir := "tech-support-" + techFileRE.ReplaceAllString(src.host, "_") + "-" + now.UTC().Format("20060102-150405")
	add := func(name, body string) error {
		h := &tar.Header{Name: dir + "/" + name, Mode: 0o600, Size: int64(len(body)), ModTime: now}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		_, err := tw.Write([]byte(body))
		return err
	}
	ios, js := src.config()
	jb, _ := json.MarshalIndent(js, "", "  ")
	files := []struct{ name, body string }{
		{"README.txt", "bgprouter tech-support archive of " + src.host + ", " + now.UTC().Format(time.RFC3339) +
			"\nSecrets in the configuration are replaced by <removed>. show/ holds show command output,\nkernel/ the kernel's state, logs/ the log buffer.\n"},
		{"config/running-config.txt", ios},
		{"config/running-config.json", string(jb) + "\n"},
	}
	for _, f := range files {
		if err := add(f.name, f.body); err != nil {
			return 0, err
		}
	}
	for _, cmd := range techShows {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if err := add("show/"+strings.ReplaceAll(strings.TrimPrefix(cmd, "show "), " ", "_")+".txt", src.shows(cmd)); err != nil {
			return 0, err
		}
	}
	for _, argv := range techKernel {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		name := techFileRE.ReplaceAllString(strings.Join(argv, "_"), "")
		if err := add("kernel/"+name+".txt", "# "+strings.Join(argv, " ")+"\n"+src.run(ctx, techArgs(argv))); err != nil {
			return 0, err
		}
	}
	if err := add("logs/log-buffer.txt", strings.Join(src.logs(), "\n")+"\n"); err != nil {
		return 0, err
	}
	if err := tw.Close(); err != nil {
		return 0, err
	}
	if err := gz.Close(); err != nil {
		return 0, err
	}
	st, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	ok = true
	return st.Size(), nil
}

const techDir = "/var/lib/bgprouter/tech-support"

// techPath checks a requested path, or makes the default one (keeping the newest
// five archives there).
func techPath(req, host string, now time.Time) (string, error) {
	if req != "" {
		if !filepath.IsAbs(req) || filepath.Clean(req) != req {
			return "", fmt.Errorf("the file must be an absolute path, not %q", req)
		}
		return req, nil
	}
	if err := os.MkdirAll(techDir, 0o700); err != nil {
		return "", err
	}
	old, _ := filepath.Glob(filepath.Join(techDir, "tech-support-*.tar.gz"))
	sort.Strings(old)
	for len(old) >= 5 {
		os.Remove(old[0])
		old = old[1:]
	}
	return filepath.Join(techDir, "tech-support-"+techFileRE.ReplaceAllString(host, "_")+"-"+now.UTC().Format("20060102-150405")+".tar.gz"), nil
}

func (r *Router) techSource() techSource {
	host, _ := os.Hostname()
	if h := r.config().Hostname; h != "" {
		host = h
	}
	return techSource{
		host:   host,
		config: func() (string, any) { return redactIOS(r.runningIOS()), redactedConfig(r.config()) },
		shows: func(cmd string) string {
			var sb strings.Builder
			c := &cliCtx{api: r.config().API, out: &sb, host: host}
			c.refreshNaming()
			_ = c.exec(cliTree(), cmd)
			return sb.String()
		},
		run:  runTechCmd,
		logs: func() []string { return logBuffer.Last(0) },
		now:  time.Now,
	}
}

// TechResult is the answer of POST /api/diag/tech-support.
type TechResult struct {
	File string `json:"file"`
	Size int64  `json:"size"`
}

func (r *Router) techAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.Handle("POST /api/diag/tech-support", unlockedAPI{localOnly(func(w http.ResponseWriter, req *http.Request) {
		var body struct {
			File string `json:"file,omitempty"`
		}
		if err := decodeDiagBody(req, &body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		src := r.techSource()
		path, err := techPath(body.File, src.host, src.now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		n, err := writeTechArchive(req.Context(), src, path)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = newDiagStream(w).send(TechResult{File: path, Size: n}) // one line, as the CLI reads it
	})})
}

// ---------------------------------------------------------------- CLI

func (c *cliCtx) techArchive(file string) error {
	fmt.Fprintln(c.out, "Collecting the configuration, show commands, kernel state and logs ...")
	var res TechResult
	if err := c.diagCall("/api/diag/tech-support", map[string]string{"file": file}, func(b []byte) error { return json.Unmarshal(b, &res) }); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Tech-support archive written to %s (%d bytes); secrets are removed.\n", res.File, res.Size)
	return nil
}

func techArchiveNode() *cliNode {
	return kw("archive", "Write a support archive (tar.gz): configuration without secrets, show commands, kernel state, logs",
		param("WORD", "Absolute path of a new file (default: "+techDir+")").do(func(c *cliCtx, a []string) error { return c.techArchive(a[0]) }),
	).do(func(c *cliCtx, _ []string) error { return c.techArchive("") })
}

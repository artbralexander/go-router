package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTechArchive(t *testing.T) {
	cfg := "hostname r1\nusername admin secret 0 hunter2\n"
	src := techSource{
		host:   "r1 lab",
		config: func() (string, any) { return redactIOS(cfg), map[string]string{"hostname": "r1"} },
		shows:  func(cmd string) string { return "output of " + cmd + "\n" },
		run:    func(_ context.Context, argv []string) string { return strings.Join(argv, " ") + " ran\n" },
		logs:   func() []string { return []string{"line1", "line2"} },
		now:    func() time.Time { return time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC) },
	}
	path := filepath.Join(t.TempDir(), "ts.tar.gz")
	n, err := writeTechArchive(context.Background(), src, path)
	if err != nil || n == 0 {
		t.Fatal(n, err)
	}
	f, _ := os.Open(path)
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	got := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		got[strings.TrimPrefix(h.Name, "tech-support-r1_lab-20261218-100000/")] = string(b)
	}
	for _, want := range []string{"README.txt", "config/running-config.txt", "config/running-config.json", "show/bgp_summary.txt",
		"show/control-plane_host_open-ports.txt", "kernel/ip_-4_route_show_table_all.txt", "kernel/nft_list_ruleset.txt", "logs/log-buffer.txt"} {
		if _, ok := got[want]; !ok {
			t.Errorf("archive lacks %s (has %d files)", want, len(got))
		}
	}
	if strings.Contains(got["config/running-config.txt"], "hunter2") {
		t.Error("the secret is in the archive")
	}
	if got["logs/log-buffer.txt"] != "line1\nline2\n" || got["show/bgp_summary.txt"] != "output of show bgp summary\n" {
		t.Errorf("%q %q", got["logs/log-buffer.txt"], got["show/bgp_summary.txt"])
	}
	if _, err := writeTechArchive(context.Background(), src, path); err == nil {
		t.Error("an existing file was overwritten")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p2 := filepath.Join(t.TempDir(), "b.tar.gz")
	if _, err := writeTechArchive(ctx, src, p2); err == nil {
		t.Error("cancelled collection succeeded")
	}
	if _, err := os.Stat(p2); err == nil {
		t.Error("a cancelled archive was left behind")
	}
	for _, bad := range []string{"rel.tgz", "/a/../b.tgz"} {
		if _, err := techPath(bad, "r1", time.Now()); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	wantLines(t, strings.Join(help(cliTree(), "show tech-support archive "), "\n"), "WORD", "<cr>")
}

package main

// The system commands of the CLI, served only on the local API listener: the
// daemon runs as root, CLI users need not.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

// flushWriter sends progress lines to the CLI as they are written.
type flushWriter struct{ w http.ResponseWriter }

func (f flushWriter) Write(b []byte) (int, error) {
	n, err := f.w.Write(b)
	if fl, ok := f.w.(http.Flusher); ok {
		fl.Flush()
	}
	return n, err
}

// systemError starts the last line of a progress response that did not succeed.
const systemError = "%ERROR "

// withSystemAPI adds the system endpoints to the local API handler.
func withSystemAPI(next http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/", next)
	js := func(w http.ResponseWriter, v any, err error) {
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	local := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, localOnly(h)) }
	progress := func(w http.ResponseWriter, f func(out io.Writer) error) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		out := flushWriter{w}
		if err := f(out); err != nil {
			slog.Warn("system command failed", "err", err)
			fmt.Fprintf(out, "%s%s\n", systemError, strings.ReplaceAll(err.Error(), "\n", " "))
		}
	}
	local("GET /api/system/boot", func(w http.ResponseWriter, _ *http.Request) {
		s, err := system.status()
		js(w, s, err)
	})
	local("GET /api/system/dir", func(w http.ResponseWriter, req *http.Request) {
		l, err := system.dir(req.URL.Query().Get("fs"))
		js(w, l, err)
	})
	local("POST /api/system/copy", func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		progress(w, func(out io.Writer) error {
			name, err := system.copyImage(req.Context(), q.Get("source"), q.Get("name"), out)
			if err == nil {
				slog.Info("system image copied", "file", name)
				fmt.Fprintf(out, "Saved as flash:%s\n", name)
			}
			return err
		})
	})
	local("POST /api/system/verify", func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		progress(w, func(out io.Writer) error {
			m, sum, err := system.verify(q.Get("name"), q.Get("sha256"))
			if err == nil {
				fmt.Fprintf(out, "Version %s\nSHA-256 %s\nVerified: the image is intact\n", m.Version, sum)
				if key, err := authenticate(m); err != nil {
					fmt.Fprintf(out, "Not installable: %v\n", err)
				} else {
					fmt.Fprintf(out, "Signed with trusted key %s\n", key)
				}
			}
			return err
		})
	})
	local("POST /api/system/install", func(w http.ResponseWriter, req *http.Request) {
		progress(w, func(out io.Writer) error {
			slog.Info("installing a system image")
			return system.install(req.Context(), req.URL.Query().Get("source"), out)
		})
	})
	local("POST /api/system/delete", func(w http.ResponseWriter, req *http.Request) {
		progress(w, func(io.Writer) error { return system.remove(req.URL.Query().Get("name")) })
	})
	local("POST /api/system/boot-previous", func(w http.ResponseWriter, _ *http.Request) {
		progress(w, func(out io.Writer) error {
			v, err := system.bootPrevious()
			if err == nil {
				fmt.Fprintf(out, "Version %s boots at the next \"reload\".\n", v)
			}
			return err
		})
	})
	local("POST /api/system/reload", func(w http.ResponseWriter, _ *http.Request) {
		progress(w, func(out io.Writer) error {
			if _, err := system.running(); err != nil {
				return err
			}
			slog.Info("reload requested")
			fmt.Fprintln(out, "Reloading...")
			time.AfterFunc(time.Second, func() {
				if err := system.run(nil, "reboot"); err != nil {
					slog.Error("reload failed", "err", err)
				}
			})
			return nil
		})
	})
	return mux
}

// runSystemTool is "bgprouter system ...": migrate and boot-check are run by the
// service script, install by the operator on the installer's live system, and
// image-layout by vm/mkimage.sh.
func runSystemTool(args []string) error {
	if len(args) < 1 {
		return errors.New("usage: bgprouter system install [DISK] [--yes] | migrate | boot-check [config]")
	}
	switch args[0] {
	case "install":
		return runSystemInstall(args[1:], os.Stdin, os.Stdout)
	case "image-layout":
		return imageLayout(args[1:], os.Stdout)
	case "migrate":
		err := system.migrate()
		if run, e := system.running(); err != nil && e == nil && system.defaultSlot() != run.Slot {
			// on a trial boot, starting without the configuration must not count
			// as success: go back
			_ = system.run(nil, "reboot")
		}
		return err
	case "boot-check":
		path := "/etc/bgprouter/config.json"
		if len(args) > 1 {
			path = args[1]
		}
		return system.bootCheck(func() error {
			cfg, err := loadConfig(path)
			if err != nil {
				return err
			}
			cl, base := apiClient(cfg.API, 5*time.Second)
			resp, err := cl.Get(base + "/api/system")
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			var s struct {
				Error    string   `json:"config_error"`
				Degraded []string `json:"degraded"`
			}
			if resp.StatusCode != 200 || json.NewDecoder(resp.Body).Decode(&s) != nil || s.Error != "" {
				return fmt.Errorf("the router reports a problem: %s %s", resp.Status, s.Error)
			}
			if len(s.Degraded) > 0 {
				return fmt.Errorf("components not working: %s", strings.Join(s.Degraded, ", "))
			}
			return nil
		}, 4*time.Minute, 20*time.Second)
	}
	return fmt.Errorf("unknown system command %q", args[0])
}

// localOnly accepts requests that came in on the local API socket only: not from the
// web listener, whatever address the caller has.
func localOnly(h http.HandlerFunc) http.Handler {
	return secureHandler(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !fromAPISocket(req) {
			http.Error(w, "accepted on the router's local API socket only (use the CLI on the router)", http.StatusForbidden)
			return
		}
		h(w, req)
	}), nil)
}

package main

// "monitor capture" and "show monitor capture" (diag_capture.go), and their endpoints.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// capIfaceExists tells whether a kernel interface exists (a variable for tests).
var capIfaceExists = func(n string) bool { _, err := net.InterfaceByName(n); return err == nil }

func captureAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	local := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, localOnly(h)) }
	mux.HandleFunc("GET /api/diag/capture", func(w http.ResponseWriter, _ *http.Request) { js(w, captures.list()) })
	local("POST /api/diag/capture", func(w http.ResponseWriter, req *http.Request) {
		var r CapRequest
		if err := decodeDiagBody(req, &r); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if r.Action == "export" && !privileged(req) { // the daemon would create a file anywhere for them
			http.Error(w, "a restricted session writes no files: use show monitor capture NAME buffer", http.StatusForbidden)
			return
		}
		// in IOS naming mode the CLI sends the name in IOS form (GigabitEthernet0/0/1.201)
		r.Interface = linuxName(r.Interface)
		msg, err := captures.do(r, capIfaceExists, exportCapture)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		js(w, map[string]string{"message": msg})
	})
	// the packets themselves are for privilege 15 only, as in IOS
	local = func(pattern string, h http.HandlerFunc) {
		mux.Handle(pattern, localOnly(func(w http.ResponseWriter, req *http.Request) {
			if lvl, _ := requestPrivilege(req); lvl < privAdmin {
				http.Error(w, "privilege level 15 is required to read captured packets", http.StatusForbidden)
				return
			}
			h(w, req)
		}))
	}
	local("GET /api/diag/capture/buffer", func(w http.ResponseWriter, req *http.Request) {
		l, err := captures.buffer(req.URL.Query().Get("name"), req.URL.Query().Get("hex") != "")
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		js(w, l)
	})
	local("GET /api/diag/capture/pcap", func(w http.ResponseWriter, req *http.Request) {
		name := req.URL.Query().Get("name")
		w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`.pcap"`)
		if err := captures.pcap(name, w); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
		}
	})
}

// exportCapture writes a pcap file: an absolute path that does not exist yet, readable
// by root only (it holds traffic).
func exportCapture(path string, data []byte) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return fmt.Errorf("the file must be an absolute path, not %q", path)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s exists already", path)
		}
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// ---------------------------------------------------------------- CLI

func (c *cliCtx) captureDo(r CapRequest) error {
	b, _ := json.Marshal(r)
	var res struct{ Message string }
	if err := c.postJSON("/api/diag/capture", string(b), &res); err != nil {
		return err
	}
	if res.Message != "" {
		fmt.Fprintln(c.out, res.Message)
	}
	return nil
}

func (c *cliCtx) showCapture(name string, buffer, hexdump bool) error {
	if buffer {
		path := "/api/diag/capture/buffer?name=" + url.QueryEscape(name)
		if hexdump {
			path += "&hex=1"
		}
		var ls []CapLine
		if err := c.get(path, &ls); err != nil {
			return err
		}
		for _, l := range ls {
			fmt.Fprintf(c.out, "%5d %10.6f %s %-3s %s\n", l.N, l.Time, l.Iface, l.Dir, l.Summary)
			if l.Hex != "" {
				fmt.Fprint(c.out, l.Hex)
			}
		}
		return nil
	}
	var ps []CapPoint
	if err := c.get("/api/diag/capture", &ps); err != nil {
		return err
	}
	shown := 0
	for _, p := range ps {
		if name != "" && p.Name != name {
			continue
		}
		shown++
		fmt.Fprintf(c.out, "Status Information for Capture %s\n", p.Name)
		var ifs []string
		for _, i := range p.Interfaces {
			ifs = append(ifs, i.Name+", Direction: "+i.Dir)
		}
		if len(ifs) == 0 {
			ifs = []string{"none"}
		}
		fmt.Fprintf(c.out, "  Target Type:\n   Interface: %s\n", strings.Join(ifs, "\n   Interface: "))
		fmt.Fprintf(c.out, "  Filter: %s\n", p.Match)
		dur := "none"
		if p.Duration > 0 {
			dur = strconv.Itoa(p.Duration) + " seconds"
		}
		fmt.Fprintf(c.out, "  Limits: packets %d, duration %s, packet length %d bytes\n", p.Packets, dur, p.PacketLen)
		fmt.Fprintf(c.out, "  Status : %s\n", map[string]string{"active": "Active", "inactive": "Inactive"}[p.State])
		fmt.Fprintf(c.out, "  Packets captured: %d (of %d seen)", p.Captured, p.Seen)
		if p.StopReason != "" && p.State != "active" {
			fmt.Fprintf(c.out, ", stopped: %s", p.StopReason)
		}
		fmt.Fprintln(c.out)
	}
	if name != "" && shown == 0 {
		return fmt.Errorf("no capture point %s", name)
	}
	if shown == 0 {
		fmt.Fprintln(c.out, "No capture points")
	}
	return nil
}

func captureExecNode() *cliNode {
	act := func(action string) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error { return c.captureDo(CapRequest{Name: a[0], Action: action}) }
	}
	dir := func(d, help string) *cliNode {
		return kw(d, help).do(func(c *cliCtx, a []string) error {
			return c.captureDo(CapRequest{Name: a[0], Action: "interface", Interface: a[1], Direction: d})
		})
	}
	limit := func(word, help, rng string, set func(*CapRequest, int)) *cliNode {
		return kw(word, help, param(rng, help).do(func(c *cliCtx, a []string) error {
			r := CapRequest{Name: a[0], Action: "limit"}
			n, _ := strconv.Atoi(a[1])
			set(&r, n)
			return c.captureDo(r)
		}))
	}
	name := param("WORD", "Name of the capture point",
		kw("interface", "Capture on an interface",
			interfaceParam("Interface name", dir("both", "Inbound and outbound"), dir("in", "Inbound only"), dir("out", "Outbound only"))),
		kw("match", "Filter: any, or ip|ip6|arp, [src|dst] host A, [src|dst] net P, proto P, [src|dst] port N",
			param("LINE", "Filter expression").do(func(c *cliCtx, a []string) error {
				return c.captureDo(CapRequest{Name: a[0], Action: "match", Match: a[1]})
			})),
		kw("limit", "Limit the capture",
			limit("packets", "Number of packets kept", "<1-100000>", func(r *CapRequest, n int) { r.Packets = n }),
			limit("duration", "Seconds before the capture stops", "<1-86400>", func(r *CapRequest, n int) { r.Duration = n }),
			limit("packet-len", "Bytes kept of each packet", "<64-9216>", func(r *CapRequest, n int) { r.PacketLen = n })),
		kw("start", "Start capturing").do(act("start")),
		kw("stop", "Stop capturing").do(act("stop")),
		kw("clear", "Clear the capture buffer").do(act("clear")),
		kw("delete", "Remove the capture point").do(act("delete")),
		kw("export", "Write the buffer to a pcap file",
			param("WORD", "Absolute path of a new file").do(func(c *cliCtx, a []string) error {
				return c.captureDo(CapRequest{Name: a[0], Action: "export", File: a[1]})
			})),
	)
	return kw("monitor", "Monitoring different system events", kw("capture", "Embedded packet capture", name))
}

func captureShowNode() *cliNode {
	buf := func(hex bool) func(c *cliCtx, a []string) error {
		return func(c *cliCtx, a []string) error { return c.showCapture(a[0], true, hex) }
	}
	return kw("monitor", "Monitoring information",
		kw("capture", "Embedded packet capture",
			param("WORD", "Name of the capture point",
				kw("buffer", "Captured packets",
					kw("brief", "One line per packet").do(buf(false)),
					kw("dump", "One line per packet and its bytes in hexadecimal").do(buf(true)),
				).do(buf(false)),
			).do(func(c *cliCtx, a []string) error { return c.showCapture(a[0], false, false) }),
		).do(func(c *cliCtx, _ []string) error { return c.showCapture("", false, false) }))
}

package main

// "debug ..." / "undebug ...": runtime debugging per subsystem, as on IOS. A debug
// makes the subsystem's logger generate debug messages, which go wherever the logging
// configuration sends that severity (by default the buffer "show logging" reads). It is
// not configuration: it is lost on a restart, and "undebug all" ends it. The logging
// hub (syslog.go) asks debugging() for each record.

import (
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// debugTopic is one "debug" command: its words and the logger subsystems it enables
// (the "proto" or "svc" attribute of the component's logger).
type debugTopic struct {
	Words string   `json:"words"`
	Help  string   `json:"help"`
	Subs  []string `json:"subsystems"`
}

// debugTopics lists only components that log at debug level.
var debugTopics = []debugTopic{
	{"ip bgp", "BGP neighbor state changes and UPDATEs received", []string{"bgp"}},
	{"ip ospf", "OSPF packets dropped, sends that failed, hello mismatches", []string{"ospf"}},
	{"ipv6 ospf", "OSPFv3 packets dropped, sends that failed, hello mismatches", []string{"ospf6", ospf6IPv4}},
	{"ip rip", "RIP messages ignored and why, sends that failed", []string{"rip"}},
	{"ip eigrp", "EIGRP packets ignored and why, sends that failed", []string{"eigrp"}},
	{"ipv6 eigrp", "EIGRP for IPv6 packets ignored and why, sends that failed", []string{"eigrp6"}},
	{"ipv6 rip", "RIPng messages ignored and why, sends that failed", []string{"ripng"}},
	{"babel", "Babel packets ignored and why, sends that failed", []string{"babel"}},
	{"isis", "IS-IS LSPs dropped, sends that failed", []string{"isis"}},
	{"mpls ldp", "LDP hellos, connections and notifications", []string{"ldp"}},
	{"mpls traffic-eng", "Traffic engineering tunnels, their paths and signalling failures", []string{"te"}},
	{"ip rsvp", "RSVP messages sent and received", []string{"rsvp"}},
	{"ip pim", "PIM packets that could not be parsed", []string{"pim"}},
	{"ip dhcp server", "DHCP requests, and packets the relay did not forward", []string{"dhcp", "dhcp-relay"}},
	{"domain", "DNS upstream failures", []string{"dns", "ddns"}},
	{"spanning-tree", "Spanning tree events and BPDU send failures", []string{"stp"}},
	{"spanning-tree bpdu", "Spanning tree BPDUs sent and received", []string{"stp-bpdu"}},
	{"crypto ikev2", "IKEv2 messages: exchange, payload types and notifications, never contents or keys", []string{"ikev2"}},
	{"crypto ipsec", "IPsec SAs and policies given to the kernel (SPIs and algorithms, never keys)", []string{"ipsec"}},
	{"crypto gkm", "G-IKEv2 messages of GETVPN groups: exchange, payload types and notifications, never contents or keys", []string{"gkm"}},
	{"lldp", "LLDP sockets", []string{"lldp"}},
	{"cdp", "CDP and UDLD sockets", []string{"cdp"}},
	{"ethernet cfm", "Ethernet CFM: classifiers and frames that could not be sent", []string{"cfm"}},
	{"ethernet oam", "Link OAM (802.3ah): sessions, failures of the other end, loopback", []string{"oam"}},
	{"ethernet ring", "Ring protection (G.8032): messages that could not be sent, flushes", []string{"erps"}},
	{"udld", "UDLD neighbors and decisions", []string{"udld"}},
}

type debugState struct {
	all  bool
	subs map[string]bool
}

var (
	debugMu  sync.Mutex
	debugCur atomic.Pointer[debugState]
	// the topics on, for "show debugging"
	debugOn = map[string]bool{}
)

// debugWanted tells the logging hub to let debug records reach Handle.
func debugWanted(lv slog.Level) bool {
	d := debugCur.Load()
	return d != nil && lv >= slog.LevelDebug && (d.all || len(d.subs) > 0)
}

// debugging reports whether a subsystem's debug messages are wanted.
func debugging(sub string) bool {
	d := debugCur.Load()
	return d != nil && (d.all || sub != "" && d.subs[sub])
}

// setDebug turns a topic ("all" for everything) on or off. Turning "all" off ends
// every debug, as "undebug all" does on IOS.
func setDebug(words string, on bool) error {
	debugMu.Lock()
	defer debugMu.Unlock()
	if words == "all" {
		if on {
			debugOn["all"] = true
		} else {
			clear(debugOn)
		}
	} else {
		if !slices.ContainsFunc(debugTopics, func(t debugTopic) bool { return t.Words == words }) {
			return &httpError{http.StatusNotFound, "no debug topic " + words}
		}
		if on {
			debugOn[words] = true
		} else {
			delete(debugOn, words)
		}
	}
	st := &debugState{all: debugOn["all"], subs: map[string]bool{}}
	for _, t := range debugTopics {
		if debugOn[t.Words] {
			for _, s := range t.Subs {
				st.subs[s] = true
			}
		}
	}
	if !st.all && len(st.subs) == 0 {
		st = nil
	}
	debugCur.Store(st)
	return nil
}

func debugList() []string {
	debugMu.Lock()
	defer debugMu.Unlock()
	out := make([]string, 0, len(debugOn))
	for k := range debugOn {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

type httpError struct {
	code int
	msg  string
}

func (e *httpError) Error() string { return e.msg }

// debugAPI: GET lists the topics and which are on; POST ?topic=WORDS&on=true|false.
func debugAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("GET /api/diag/debug", func(w http.ResponseWriter, _ *http.Request) {
		js(w, map[string]any{"on": debugList(), "topics": debugTopics})
	})
	mux.Handle("POST /api/diag/debug", localOnly(func(w http.ResponseWriter, req *http.Request) {
		q := req.URL.Query()
		topic := strings.Join(strings.Fields(q.Get("topic")), " ")
		on := q.Get("on")
		if on != "true" && on != "false" {
			http.Error(w, "on must be true or false", http.StatusBadRequest)
			return
		}
		if err := setDebug(topic, on == "true"); err != nil {
			http.Error(w, err.Error(), err.(*httpError).code)
			return
		}
		js(w, map[string]any{"on": debugList()})
	}))
}

// ---------------------------------------------------------------- CLI

func (c *cliCtx) setDebug(topic string, on bool) error {
	q := "/api/diag/debug?topic=" + strings.ReplaceAll(topic, " ", "+") + "&on=" + map[bool]string{true: "true", false: "false"}[on]
	if err := c.post(q); err != nil {
		return err
	}
	switch {
	case topic == "all" && on:
		fmt.Fprintln(c.out, "This may severely impact network performance. All possible debugging has been turned on")
	case topic == "all":
		fmt.Fprintln(c.out, "All possible debugging has been turned off")
	default:
		for _, t := range debugTopics {
			if t.Words == topic {
				fmt.Fprintf(c.out, "%s debugging is %s\n", t.Help, map[bool]string{true: "on", false: "off"}[on])
			}
		}
	}
	return nil
}

func (c *cliCtx) showDebugging() error {
	var st struct {
		On     []string
		Topics []debugTopic
	}
	if err := c.get("/api/diag/debug", &st); err != nil {
		return err
	}
	if len(st.On) == 0 {
		fmt.Fprintln(c.out, "No debugging is on")
		return nil
	}
	for _, o := range st.On {
		if o == "all" {
			fmt.Fprintln(c.out, "All possible debugging is on")
			continue
		}
		for _, t := range st.Topics {
			if t.Words == o {
				fmt.Fprintf(c.out, "  debug %s (%s): on\n", o, t.Help)
			}
		}
	}
	fmt.Fprintln(c.out, "Debug messages go to the logging buffer: show logging")
	return nil
}

// debugNodes builds "debug TOPIC", "undebug TOPIC" and "no debug TOPIC".
func debugNodes(on bool) []*cliNode {
	root := kw("", "")
	for _, t := range debugTopics {
		words := strings.Fields(t.Words)
		n := root
		for i, w := range words {
			var next *cliNode
			for _, ch := range n.children {
				if ch.word == w {
					next = ch
				}
			}
			if next == nil {
				help := "Debug " + w
				if i == len(words)-1 {
					help = t.Help
				}
				next = kw(w, help)
				n.children = append(n.children, next)
			}
			n = next
		}
		topic := t.Words
		n.do(func(c *cliCtx, _ []string) error { return c.setDebug(topic, on) })
	}
	all := kw("all", "Enable all debugging")
	if !on {
		all.help = "Disable all debugging"
	}
	all.do(func(c *cliCtx, _ []string) error { return c.setDebug("all", on) })
	return append(root.children, all)
}

func debugExecNodes() []*cliNode {
	return []*cliNode{
		kw("debug", "Debugging functions (see also 'undebug')", debugNodes(true)...),
		kw("undebug", "Disable debugging functions (see also 'debug')", debugNodes(false)...),
	}
}

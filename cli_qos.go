package main

// "show policy-map [NAME | interface [IF]]" and "show class-map [NAME]": the QoS
// configuration and, per interface, each class's counters: classified packets and
// policer verdicts from nftables, queue statistics from tc. GET /api/qos serves it.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type qosPoliceView struct {
	CIR           uint64 `json:"cir"`
	Bc            uint64 `json:"bc"`
	ConformAction string `json:"conform_action"`
	ExceedAction  string `json:"exceed_action"`
	ConformPkts   uint64 `json:"conformed_packets"`
	ConformBytes  uint64 `json:"conformed_bytes"`
	ExceedPkts    uint64 `json:"exceeded_packets"`
	ExceedBytes   uint64 `json:"exceeded_bytes"`
	PPS           bool   `json:"pps,omitempty"` // rates and bursts are in packets
	PIR           uint64 `json:"pir,omitempty"`
	Be            uint64 `json:"be,omitempty"`
	ViolateAction string `json:"violate_action,omitempty"` // "" for a two-colour policer
	ViolatePkts   uint64 `json:"violated_packets,omitempty"`
	ViolateBytes  uint64 `json:"violated_bytes,omitempty"`
}

type qosQueueView struct {
	ClassID    string `json:"classid"`
	Rate       uint64 `json:"rate"` // bit/s guaranteed
	Ceil       uint64 `json:"ceil"` // bit/s at most
	SentBytes  uint64 `json:"sent_bytes"`
	SentPkts   uint64 `json:"sent_packets"`
	Drops      uint64 `json:"drops"`
	Overlimits uint64 `json:"overlimits"`
	Backlog    uint64 `json:"backlog_bytes"`
	QLen       uint64 `json:"queue_packets"`
	Leaf       string `json:"leaf,omitempty"` // the class's qdisc
	// RandomDrops: packets a random-detect leaf dropped early (before its queue
	// was full); TailDrops: those it dropped at its hard limit
	RandomDrops uint64 `json:"random_drops,omitempty"`
	TailDrops   uint64 `json:"tail_drops,omitempty"`
	// qos_rate.go
	CurrentBps  uint64  `json:"current_bps"`                // sent, over the last current_seconds
	CurrentOver float64 `json:"current_seconds"`            // 0: not known yet
	DelayMs     float64 `json:"queue_delay_ms"`             // how long a packet waits
	DelayFrom   string  `json:"queue_delay_from,omitempty"` // measured (cake), or estimated from the backlog
	ECNMarks    uint64  `json:"ecn_marks"`
}

type qosClassView struct {
	Path     string         `json:"path"`
	Depth    int            `json:"depth"`
	Class    string         `json:"class"`
	MatchAny bool           `json:"match_any,omitempty"`
	Matches  []string       `json:"matches,omitempty"`
	Actions  []string       `json:"actions,omitempty"`
	Packets  uint64         `json:"packets"` // classified
	Bytes    uint64         `json:"bytes"`
	Police   *qosPoliceView `json:"police,omitempty"`
	Queue    *qosQueueView  `json:"queue,omitempty"`
}

type qosIfView struct {
	Interface string         `json:"interface"`
	Direction string         `json:"direction"` // input or output
	Policy    string         `json:"policy"`
	Queues    string         `json:"queues,omitempty"` // htb, cake, or "" (no queuing actions)
	Rate      uint64         `json:"rate,omitempty"`   // the root's rate, bit/s
	Problem   string         `json:"problem,omitempty"`
	Notes     []string       `json:"notes,omitempty"` // what of it cannot be done, or not on this kernel
	Classes   []qosClassView `json:"classes"`
	// Tunnels are those with "qos pre-classify", TunnelPackets what they sent here
	Tunnels       []string `json:"pre_classified_tunnels,omitempty"`
	TunnelPackets uint64   `json:"pre_classified_packets,omitempty"`
}

type qosReport struct {
	ClassMaps    []QoSClassMap  `json:"class_maps"`
	PolicyMaps   []QoSPolicyMap `json:"policy_maps"`
	Interfaces   []qosIfView    `json:"interfaces"`
	ControlPlane *coppView      `json:"control_plane,omitempty"`
	Problem      string         `json:"problem,omitempty"`
}

// qosCounter is a rule counter of table inet bgprouter_qos.
type qosCounter struct{ pkts, bytes uint64 }

var qosCounterRE = regexp.MustCompile(`counter packets (\d+) bytes (\d+)[^"\n]*comment "qos\|([^|"]+)\|([^|"]+)\|([^|"]+)\|([a-z]+)"`)

// parseQoSCounters reads "nft list table inet bgprouter_qos"; the key is
// "dir|iface|path|what". Rules that share a key (one per address family) add up.
func parseQoSCounters(out string) map[string]qosCounter {
	m := map[string]qosCounter{}
	for _, x := range qosCounterRE.FindAllStringSubmatch(out, -1) {
		p, _ := strconv.ParseUint(x[1], 10, 64)
		b, _ := strconv.ParseUint(x[2], 10, 64)
		key := x[3] + "|" + x[4] + "|" + x[5] + "|" + x[6]
		m[key] = qosCounter{m[key].pkts + p, m[key].bytes + b}
	}
	return m
}

// qosTCStats are a device's classes and qdiscs as "tc -s -j" lists them.
type qosTCStat struct {
	Kind   string       `json:"kind"`
	Class  string       `json:"class"`
	Handle string       `json:"handle"`
	Parent string       `json:"parent"`
	Root   bool         `json:"root"`
	Bytes  uint64       `json:"bytes"`
	Pkts   uint64       `json:"packets"`
	Drops  uint64       `json:"drops"`
	Over   uint64       `json:"overlimits"`
	Back   uint64       `json:"backlog"`
	QLen   uint64       `json:"qlen"`
	Early  uint64       `json:"early"`    // red: early (random) drops
	PDrop  uint64       `json:"pdrop"`    // red: drops at the hard limit
	Marked uint64       `json:"marked"`   // red
	ECN    uint64       `json:"ecn_mark"` // fq_codel
	Tins   []qosCakeTin `json:"tins"`     // cake
	Stats  *struct {
		Bytes uint64 `json:"bytes"`
		Pkts  uint64 `json:"packets"`
		Drops uint64 `json:"drops"`
		Over  uint64 `json:"overlimits"`
		Back  uint64 `json:"backlog"`
		QLen  uint64 `json:"qlen"`
	} `json:"stats"`
}

func (s *qosTCStat) norm() {
	if s.Stats != nil {
		s.Bytes, s.Pkts, s.Drops, s.Over, s.Back, s.QLen = s.Stats.Bytes, s.Stats.Pkts, s.Stats.Drops, s.Stats.Over, s.Stats.Back, s.Stats.QLen
	}
}

func qosTCStats(dev, what string) []qosTCStat {
	out, err := qosTCRun("-s", "-j", what, "show", "dev", dev)
	if err != nil {
		return nil
	}
	var st []qosTCStat
	_ = json.Unmarshal(out, &st)
	for i := range st {
		st[i].norm()
	}
	return st
}

// qosCountersNow reads the rule counters; tests replace it.
var qosCountersNow = func() (map[string]qosCounter, error) {
	out, err := exec.Command("nft", nftListArgs("list", "table", "inet", qosTable)...).CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("nft: %s", strings.TrimSpace(string(out)))
	}
	return parseQoSCounters(string(out)), nil
}

func (rt *qosRuntime) report(c *Config) qosReport {
	rep := qosReport{ClassMaps: []QoSClassMap{}, PolicyMaps: []QoSPolicyMap{}, Interfaces: []qosIfView{}}
	q := c.QoS
	if q == nil {
		return rep
	}
	rep.ClassMaps, rep.PolicyMaps = append(rep.ClassMaps, q.ClassMaps...), append(rep.PolicyMaps, q.PolicyMaps...)
	if len(q.Interfaces) == 0 && q.ControlPlane == "" {
		return rep
	}
	counters, err := qosCountersNow()
	if err != nil {
		rep.Problem = err.Error()
	}
	rep.ControlPlane = coppReport(c, counters)
	rt.mu.Lock()
	defer rt.mu.Unlock()
	for _, qi := range q.Interfaces {
		for _, d := range []struct{ dir, pol string }{{"input", qi.Input}, {"output", qi.Output}} {
			pm := q.policyMap(d.pol)
			if pm == nil {
				continue
			}
			v := qosIfView{Interface: qi.Name, Direction: d.dir, Policy: pm.Name, Classes: []qosClassView{}}
			nodes := qosTree(q, pm)
			var classes, qdiscs []qosTCStat
			dir, dev, ids := qosDirIn, qosIFBName(qi.Name), qosIFBIDs
			if d.dir == "output" {
				dir, dev, ids = qosDirOut, qi.Name, qosOutIDs
			}
			if q.queuing(pm) {
				v.Queues = "htb"
				if qosCakeRoot(pm) {
					v.Queues = "cake"
				}
				if p := rt.plans[dev]; p != nil {
					nodes, v.Rate = p.Nodes, p.Rate
				} else if e := rt.errs[dev]; e != "" {
					v.Problem = e
				} else {
					v.Problem = "queues not applied yet"
				}
				classes, qdiscs = qosTCStats(dev, "class"), qosTCStats(dev, "qdisc")
			}
			if v.Problem == "" {
				v.Problem = qosNoTag(c, pm, dir, qi.Name)
			}
			for _, n := range []string{rt.notes[dev], nbarNoQueue(q, pm, dir)} {
				if n != "" {
					v.Notes = append(v.Notes, n)
				}
			}
			if d.dir == "output" && rt.state != nil && rt.state.pre.field(qi.Name) != nil {
				for _, t := range rt.state.pre.Tunnels {
					v.Tunnels = append(v.Tunnels, t.Dev)
				}
				v.TunnelPackets = counters[qosDirOut+"|"+qi.Name+"|tunnels|tagged"].pkts
			}
			if d.dir == "output" && v.Queues == "htb" && rt.state != nil {
				v.Notes = append(v.Notes, qosPreNotes(c, rt.state.pre, qi.Name)...)
				if rt.pre.err != "" {
					v.Notes = append(v.Notes, rt.pre.err)
				}
			}
			var rates map[string]uint64
			var over time.Duration
			if v.Queues != "" && v.Rate != 0 {
				rates, over = rt.rates.look(dev, time.Now(), qosSentBytes(classes, qdiscs))
			}
			var walk func(nodes []*qosNode, depth int)
			walk = func(nodes []*qosNode, depth int) {
				for _, nd := range nodes {
					cv := qosClassViewOf(nd, depth, dir, qi.Name, counters)
					if v.Queues == "htb" {
						id := ids.of(nd)
						qv := &qosQueueView{ClassID: id, Rate: nd.Rate, Ceil: nd.Ceil}
						for _, s := range classes {
							if s.Handle == id {
								qv.SentBytes, qv.SentPkts, qv.Drops, qv.Overlimits, qv.Backlog, qv.QLen = s.Bytes, s.Pkts, s.Drops, s.Over, s.Back, s.QLen
							}
						}
						var leaf *qosTCStat
						for i, s := range qdiscs {
							if s.Parent == id {
								leaf = &qdiscs[i]
								qv.Leaf = s.Kind
								qv.Drops += s.Drops
								qv.RandomDrops, qv.TailDrops = s.Early, s.PDrop
							}
						}
						qv.fill(id, rates, over, leaf)
						cv.Queue = qv
					}
					if v.Queues == "cake" {
						qv := &qosQueueView{ClassID: ids.handle(), Rate: nd.Rate, Ceil: nd.Ceil, Leaf: "cake"}
						for i, s := range qdiscs {
							if s.Root {
								qv.SentBytes, qv.SentPkts, qv.Drops, qv.Overlimits, qv.Backlog, qv.QLen = s.Bytes, s.Pkts, s.Drops, s.Over, s.Back, s.QLen
								qv.fill(ids.handle(), rates, over, &qdiscs[i])
							}
						}
						cv.Queue = qv
					}
					v.Classes = append(v.Classes, cv)
					walk(nd.Children, depth+1)
				}
			}
			walk(nodes, 0)
			rep.Interfaces = append(rep.Interfaces, v)
		}
	}
	return rep
}

// qosClassViewOf is a class with its nftables counters.
func qosClassViewOf(nd *qosNode, depth int, dir, iface string, counters map[string]qosCounter) qosClassView {
	cv := qosClassView{Path: nd.Path, Depth: depth, Class: nd.Class.Class, Actions: qosClassLines(nd.Class)}
	if nd.Map != nil {
		cv.MatchAny = nd.Map.MatchAny
		for _, m := range nd.Map.Matches {
			cv.Matches = append(cv.Matches, strings.TrimPrefix(qosMatchLine(m), "match "))
		}
	} else {
		cv.MatchAny, cv.Matches = true, []string{"any"}
	}
	k := dir + "|" + iface + "|" + nd.Path + "|"
	cv.Packets, cv.Bytes = counters[k+"classified"].pkts, counters[k+"classified"].bytes
	if p := nd.Class.Police; p != nil {
		cv.Police = &qosPoliceView{CIR: p.CIR, Bc: p.policeBc(), PPS: p.PPS, PIR: p.PIR,
			ConformAction: policeActionText(p.Conform, p.ConformDSCP), ExceedAction: policeActionText(p.exceedAction()),
			ConformPkts: counters[k+"conformed"].pkts, ConformBytes: counters[k+"conformed"].bytes,
			ExceedPkts: counters[k+"exceeded"].pkts, ExceedBytes: counters[k+"exceeded"].bytes}
		if p.threeColour() {
			cv.Police.Be, cv.Police.ViolateAction = p.policeBe(), policeActionText(p.violateAction())
			cv.Police.ViolatePkts, cv.Police.ViolateBytes = counters[k+"violated"].pkts, counters[k+"violated"].bytes
		}
	}
	return cv
}

func (r *Router) registerQoSAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/qos", func(w http.ResponseWriter, req *http.Request) {
		report := r.qos.report
		if req.URL.Query().Get("rate") != "" {
			report = r.qos.reportNow // qos_rate.go
		}
		rep := report(r.config())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(rep)
	})
}

// ---------------------------------------------------------------- CLI

// qosPolicyMapShow adds the QoS forms to "show policy-map" (shared with the zone
// firewall's "show policy-map type inspect").
func qosPolicyMapShow(n *cliNode) *cliNode {
	n.children = append(n.children,
		kw("control-plane", "Counters of the policy for traffic to the router itself").
			do(func(c *cliCtx, _ []string) error { return c.showPolicyMapCP() }),
		kw("interface", "Counters of the policies attached to interfaces",
			interfaceParam("Interface name").do(func(c *cliCtx, a []string) error { return c.showPolicyMapIf(a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return c.showPolicyMapIf("") }),
		param("WORD", "Policy-map name").do(func(c *cliCtx, a []string) error { return c.showPolicyMaps(a[0]) }))
	return n.do(func(c *cliCtx, _ []string) error { return c.showPolicyMaps("") })
}

func qosClassMapShow() *cliNode {
	return kw("class-map", "Show QoS class maps",
		param("WORD", "Class-map name").do(func(c *cliCtx, a []string) error { return c.showClassMaps(a[0]) }),
	).do(func(c *cliCtx, _ []string) error { return c.showClassMaps("") })
}

func (c *cliCtx) showClassMaps(name string) error {
	var rep qosReport
	if err := c.get("/api/qos", &rep); err != nil {
		return err
	}
	found := false
	for _, cm := range rep.ClassMaps {
		if name != "" && cm.Name != name {
			continue
		}
		found = true
		kind := "match-all"
		if cm.MatchAny {
			kind = "match-any"
		}
		fmt.Fprintf(c.out, " Class Map %s %s\n", kind, cm.Name)
		for _, m := range cm.Matches {
			fmt.Fprintf(c.out, "   Match %s\n", strings.TrimPrefix(qosMatchLine(m), "match "))
		}
		fmt.Fprintln(c.out)
	}
	if !found && name != "" {
		return fmt.Errorf("class-map %s is not configured", name)
	}
	return nil
}

func (c *cliCtx) showPolicyMaps(name string) error {
	var rep qosReport
	if err := c.get("/api/qos", &rep); err != nil {
		return err
	}
	found := false
	for _, pm := range rep.PolicyMaps {
		if name != "" && pm.Name != name {
			continue
		}
		found = true
		fmt.Fprintf(c.out, "  Policy Map %s\n", pm.Name)
		for _, cl := range pm.all() {
			fmt.Fprintf(c.out, "    Class %s\n", cl.Class)
			for _, l := range qosClassLines(cl) {
				fmt.Fprintf(c.out, "      %s\n", l)
			}
		}
		fmt.Fprintln(c.out)
	}
	if !found && name != "" {
		return fmt.Errorf("policy-map %s is not configured", name)
	}
	return nil
}

func (c *cliCtx) showPolicyMapIf(iface string) error {
	var rep qosReport
	if err := c.get("/api/qos?rate=1", &rep); err != nil {
		return err
	}
	if rep.Problem != "" {
		fmt.Fprintf(c.out, "%% counters unavailable: %s\n", rep.Problem)
	}
	found := false
	last := ""
	for _, v := range rep.Interfaces {
		if iface != "" && v.Interface != iface {
			continue
		}
		found = true
		if v.Interface != last {
			fmt.Fprintf(c.out, " %s\n\n", v.Interface)
			last = v.Interface
		}
		fmt.Fprintf(c.out, "  Service-policy %s: %s\n", v.Direction, v.Policy)
		switch {
		case v.Problem != "" && v.Queues != "" && v.Rate == 0:
			fmt.Fprintf(c.out, "    %% queues not in place: %s\n", v.Problem)
		case v.Problem != "":
			fmt.Fprintf(c.out, "    %% no effect: %s\n", v.Problem)
		}
		for _, n := range v.Notes {
			fmt.Fprintf(c.out, "    %% %s\n", n)
		}
		if v.Rate != 0 && v.Queues != "" {
			fmt.Fprintf(c.out, "    Queueing: %s, rate %s\n", v.Queues, qosBits(v.Rate))
		}
		if len(v.Tunnels) > 0 {
			fmt.Fprintf(c.out, "    Classified before encryption: %s (%d packets)\n", strings.Join(v.Tunnels, ", "), v.TunnelPackets)
		}
		for _, cl := range v.Classes {
			c.showQoSClass(cl)
		}
		fmt.Fprintln(c.out)
	}
	if !found && iface != "" {
		return fmt.Errorf("no service-policy on %s", iface)
	}
	return nil
}

// showQoSClass prints a class of an attached policy.
func (c *cliCtx) showQoSClass(cl qosClassView) {
	ind := strings.Repeat("  ", 2*cl.Depth+2)
	kind := "match-all"
	if cl.MatchAny {
		kind = "match-any"
	}
	fmt.Fprintf(c.out, "\n%sClass-map: %s (%s)\n", ind, cl.Class, kind)
	fmt.Fprintf(c.out, "%s  %d packets, %d bytes\n", ind, cl.Packets, cl.Bytes)
	for _, m := range cl.Matches {
		fmt.Fprintf(c.out, "%s  Match: %s\n", ind, m)
	}
	if p := cl.Police; p != nil {
		unit, burst := "bps", "bytes"
		if p.PPS {
			unit, burst = "pps", "packets"
		}
		fmt.Fprintf(c.out, "%s  police:\n%s      cir %d %s, bc %d %s\n", ind, ind, p.CIR, unit, p.Bc, burst)
		if p.PIR != 0 {
			fmt.Fprintf(c.out, "%s      pir %d %s, be %d %s\n", ind, p.PIR, unit, p.Be, burst)
		} else if p.Be != 0 {
			fmt.Fprintf(c.out, "%s      be %d %s\n", ind, p.Be, burst)
		}
		fmt.Fprintf(c.out, "%s    conformed %d packets, %d bytes; actions:\n%s      %s\n", ind, p.ConformPkts, p.ConformBytes, ind, p.ConformAction)
		fmt.Fprintf(c.out, "%s    exceeded %d packets, %d bytes; actions:\n%s      %s\n", ind, p.ExceedPkts, p.ExceedBytes, ind, p.ExceedAction)
		if p.ViolateAction != "" {
			fmt.Fprintf(c.out, "%s    violated %d packets, %d bytes; actions:\n%s      %s\n", ind, p.ViolatePkts, p.ViolateBytes, ind, p.ViolateAction)
		}
	}
	for _, a := range cl.Actions {
		if strings.HasPrefix(a, "police ") {
			continue
		}
		fmt.Fprintf(c.out, "%s  %s\n", ind, a)
	}
	if q := cl.Queue; q != nil {
		leaf := ""
		if q.Leaf != "" {
			leaf = ", " + q.Leaf
		}
		fmt.Fprintf(c.out, "%s  Queueing (class %s%s): rate %s, ceiling %s\n", ind, q.ClassID, leaf, qosBits(q.Rate), qosBits(q.Ceil))
		fmt.Fprintf(c.out, "%s  (queue depth/total drops/overlimits) %d/%d/%d\n", ind, q.QLen, q.Drops, q.Overlimits)
		if q.Leaf == "red" {
			fmt.Fprintf(c.out, "%s  (random drops/tail drops) %d/%d\n", ind, q.RandomDrops, q.TailDrops)
		}
		fmt.Fprintf(c.out, "%s  (pkts output/bytes output) %d/%d\n", ind, q.SentPkts, q.SentBytes)
		if q.CurrentOver > 0 {
			delay := fmt.Sprintf("%.1f ms", q.DelayMs)
			if q.DelayFrom == "estimated" {
				delay += " (estimated)"
			}
			fmt.Fprintf(c.out, "%s  (current rate/queue delay/ECN marks) %s/%s/%d\n", ind, qosBits(q.CurrentBps), delay, q.ECNMarks)
		}
	}
}

// qosBits prints a rate in bit/s with a unit.
func qosBits(v uint64) string {
	switch {
	case v >= 1_000_000_000 && v%1_000_000 == 0:
		return fmt.Sprintf("%g Gbit/s", float64(v)/1e9)
	case v >= 1_000_000:
		return fmt.Sprintf("%g Mbit/s", float64(v)/1e6)
	case v >= 1000:
		return fmt.Sprintf("%g kbit/s", float64(v)/1e3)
	}
	return fmt.Sprintf("%d bit/s", v)
}

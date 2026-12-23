package main

// "show history": what was recorded (history.go) as text graphs, in the style of IOS's
// "show processes cpu history".

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// histCLI runs a command with its VRF ("" if none was given) and range.
type histCLI func(c *cliCtx, a []string, vrf, rng string) error

// histTail adds "[vrf NAME] [last RANGE]" to n.
func histTail(n *cliNode, vrf bool, f histCLI) *cliNode {
	rng := func(run func(c *cliCtx, a []string) error) *cliNode {
		return kw("last", "How far back (default 1h)", param("RANGE", "A number with m, h, d or w: 90m, 6h, 7d").do(run))
	}
	n.children = append(n.children, rng(func(c *cliCtx, a []string) error { return f(c, a[:len(a)-1], "", a[len(a)-1]) }))
	if vrf {
		n.children = append(n.children, kw("vrf", "In a VRF", param("WORD", "VRF name, or default",
			rng(func(c *cliCtx, a []string) error { return f(c, a[:len(a)-2], a[len(a)-2], a[len(a)-1]) }),
		).do(func(c *cliCtx, a []string) error { return f(c, a[:len(a)-1], a[len(a)-1], "") })))
	}
	return n.do(func(c *cliCtx, a []string) error { return f(c, a, "", "") })
}

func historyShowNode() *cliNode {
	graph := func(metrics string) histCLI {
		return func(c *cliCtx, a []string, vrf, rng string) error {
			obj := ""
			if len(a) > 0 {
				obj = a[0]
			}
			return c.showHistoryGraphs(metrics, obj, vrf, rng)
		}
	}
	group := func(word, help, metrics, objWord, objHelp string, vrf bool) *cliNode {
		return histTail(kw(word, help, histTail(param(objWord, objHelp), vrf, graph(metrics))), vrf, graph(metrics))
	}
	ifc := func(word, help, metrics string) *cliNode { return histTail(kw(word, help), false, graph(metrics)) }
	return kw("history", "Recorded traffic, load, sessions and probes",
		histTail(kw("cpu", "CPU use"), false, graph("cpu")),
		histTail(kw("memory", "Memory use"), false, graph("memory")),
		histTail(kw("conntrack", "Tracked connections"), false, graph("conntrack")),
		group("temperature", "Temperatures", "temperature", "WORD", "Sensor (chip/name)", false),
		kw("interface", "Traffic of an interface",
			histTail(interfaceParam("Interface name",
				ifc("traffic", "Bits per second", "rx-bps,tx-bps"),
				ifc("packets", "Packets per second", "rx-pps,tx-pps"),
				ifc("errors", "Errors and drops", "errors,drops"),
			), false, graph("rx-bps,tx-bps"))),
		group("bgp", "BGP sessions and received prefixes", "bgp-up,bgp-prefixes", "WORD", "Neighbor", true),
		group("adjacencies", "OSPF and IS-IS adjacencies", "adjacencies", "WORD", "ospf, ospfv3 or isis", true),
		histTail(kw("routes", "Size of the routing table"), true, graph("routes")),
		group("ip-sla", "Round trip time and loss of IP SLA operations", "sla-rtt,sla-loss", "<1-2147483647>", "Operation", false),
		group("uplink", "Health of WAN uplinks", "uplink-up", "WORD", "Uplink name", false),
		group("dhcp", "Active DHCP leases", "dhcp-leases", "WORD", "Pool name", true),
		histTail(kw("events", "Changes of state: links, sessions, probes, uplinks"), false, func(c *cliCtx, _ []string, _, rng string) error { return c.showHistoryEvents(rng) }),
		kw("series", "Everything that is recorded").do(func(c *cliCtx, _ []string) error { return c.showHistorySeries() }),
	).do(func(c *cliCtx, _ []string) error { return c.showHistory() })
}

func historyClearNode() *cliNode {
	return kw("history", "Recorded history, also on disk").do(func(c *cliCtx, _ []string) error {
		var res map[string]bool
		if err := c.postJSON("/api/history/clear", "", &res); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "History cleared")
		return nil
	})
}

// histSI prints a value with its unit: "12.3 Mbit/s", "45 %".
func histSI(v float64, unit string) string {
	switch unit {
	case "bit/s", "packets/s":
		p := ""
		for _, x := range []string{"k", "M", "G", "T"} {
			if v < 999.5 {
				break
			}
			v, p = v/1000, x
		}
		return histNum(v) + " " + p + unit
	case "C":
		return histNum(v) + " C"
	}
	return histNum(v) + " " + unit
}

// histNum prints about three significant digits, without trailing zeros.
func histNum(v float64) string {
	digits := 2
	switch a := math.Abs(v); {
	case a >= 99.95:
		digits = 0
	case a >= 9.995:
		digits = 1
	case a < 0.01 && a > 0:
		return strconv.FormatFloat(v, 'g', 2, 64)
	}
	t := strconv.FormatFloat(v, 'f', digits, 64)
	if digits > 0 {
		t = strings.TrimRight(strings.TrimRight(t, "0"), ".")
	}
	return t
}

// histNiceTop is the top of an axis for values up to v.
func histNiceTop(v float64, unit string) float64 {
	if unit == "%" {
		return 100
	}
	if v <= 0 {
		return 1
	}
	p := math.Pow(10, math.Floor(math.Log10(v)))
	for _, m := range []float64{1, 1.5, 2, 3, 4, 5, 6, 8, 10} {
		if v <= m*p*(1+1e-9) {
			return m * p
		}
	}
	return 10 * p
}

const histRows = 10

func histPeriod(step int64) string {
	switch {
	case step >= 86400 && step%86400 == 0:
		return fmt.Sprintf("%d d", step/86400)
	case step >= 3600 && step%3600 == 0:
		return fmt.Sprintf("%d h", step/3600)
	case step >= 60 && step%60 == 0:
		return fmt.Sprintf("%d min", step/60)
	}
	return fmt.Sprintf("%d s", step)
}

// histAxis writes the time axis below a graph.
func histAxis(w io.Writer, margin string, d HistoryData) {
	layout := "15:04"
	if d.Step*int64(d.Count) > 36*3600 {
		layout = "Jan 2"
	}
	ticks, labels := make([]byte, d.Count), []byte(strings.Repeat(" ", d.Count+8))
	for i := range ticks {
		ticks[i] = '-'
		if i%10 == 0 {
			ticks[i] = '+'
			copy(labels[i:], time.Unix(d.Start+int64(i)*d.Step, 0).Format(layout))
		}
	}
	fmt.Fprintf(w, "%s+%s\n%s %s\n", margin, ticks, margin, strings.TrimRight(string(labels), " "))
}

// histGraph draws a series. Columns without data have a dot on the lowest row, so that
// nothing recorded and nothing going on look different.
func histGraph(w io.Writer, title string, d HistoryData, s HistoryDataSeries) {
	fmt.Fprintf(w, "%s\n", title)
	last, top, sum, n := math.NaN(), 0.0, 0.0, 0
	low := math.Inf(1)
	for i := range s.Avg {
		if v := float64(s.Avg[i]); !math.IsNaN(v) {
			last, sum, n = v, sum+v, n+1
			top, low = max(top, float64(s.Max[i])), min(low, v)
		}
	}
	if n == 0 {
		fmt.Fprintf(w, "  no data\n\n")
		return
	}
	const margin = "           "
	if s.Unit == "up" {
		row := make([]byte, len(s.Avg))
		for i := range s.Avg {
			switch v := float64(s.Avg[i]); {
			case math.IsNaN(v):
				row[i] = '.'
			case v >= 0.999:
				row[i] = '#'
			case v <= 0.001:
				row[i] = '_'
			default:
				row[i] = '/'
			}
		}
		fmt.Fprintf(w, "        up |%s\n", row)
		histAxis(w, margin, d)
		fmt.Fprintf(w, "%s # = up   _ = down   / = changed   . = no data   up %s%% of the time\n\n", margin, histNum(100*sum/float64(n)))
		return
	}
	axis := histNiceTop(top, s.Unit)
	for r := histRows; r >= 1; r-- {
		label := ""
		if r%2 == 0 {
			label = strings.TrimSuffix(strings.TrimSuffix(histSI(axis*float64(r)/histRows, s.Unit), s.Unit), " ")
		}
		row := make([]byte, len(s.Avg))
		for i := range s.Avg {
			a, m := float64(s.Avg[i]), float64(s.Max[i])
			need := axis * (float64(r) - 0.5) / histRows
			switch {
			case math.IsNaN(a):
				row[i] = ' '
				if r == 1 {
					row[i] = '.'
				}
			case a >= need:
				row[i] = '#'
			case m >= need:
				row[i] = '*'
			default:
				row[i] = ' '
			}
		}
		fmt.Fprintf(w, "%10s |%s\n", label, strings.TrimRight(string(row), " "))
	}
	histAxis(w, margin, d)
	fmt.Fprintf(w, "%s # = average   * = maximum   . = no data   1 column = %s\n", margin, histPeriod(d.Step))
	fmt.Fprintf(w, "%s last %s, average %s, lowest %s, maximum %s\n\n", margin, histSI(last, s.Unit), histSI(sum/float64(n), s.Unit),
		histSI(low, s.Unit), histSI(top, s.Unit))
}

const histColumns = 60

func histGet(c *cliCtx, q url.Values, rng string, columns int) (HistoryData, error) {
	var d HistoryData
	span := time.Hour
	if rng != "" {
		var err error
		if span, err = histRange(rng); err != nil {
			return d, err
		}
		q.Set("range", rng)
	}
	q.Set("points", strconv.Itoa(columns+1))
	q.Set("step", strconv.FormatInt(int64(math.Ceil(span.Seconds()/float64(columns))), 10))
	err := c.get("/api/history/data?"+q.Encode(), &d)
	if err != nil && strings.Contains(err.Error(), errHistOff.Error()) {
		return d, errors.New(`history is not configured ("history" in configuration mode)`)
	}
	return d, err
}

func histTitle(s HistoryDataSeries) string {
	t := s.Metric
	if m := histMetricOf(s.Metric); m != nil {
		t = m.Help
	}
	if s.Object != "" {
		o := s.Object
		if s.Group == "interface" {
			o = ciscoName(o)
		}
		t = o + ": " + t
	}
	if s.VRF != "" {
		t += ", vrf " + s.VRF
	}
	if s.Label != "" {
		t += " (" + s.Label + ")"
	}
	return t
}

func (c *cliCtx) showHistoryGraphs(metrics, object, vrf, rng string) error {
	q := url.Values{"metric": {metrics}}
	if object != "" {
		q.Set("object", object)
		if strings.HasPrefix(metrics, "rx-") || strings.HasPrefix(metrics, "errors") {
			q.Set("object", linuxName(object))
		}
	}
	if vrf != "" {
		q.Set("vrf", vrf)
	}
	d, err := histGet(c, q, rng, histColumns)
	if err != nil {
		return err
	}
	if len(d.Series) == 0 {
		fmt.Fprintln(c.out, `Nothing recorded. "show history series" lists what is.`)
		return nil
	}
	if rng == "" {
		rng = "1h"
	}
	for _, s := range d.Series {
		histGraph(c.out, histTitle(s)+", last "+rng, d, s)
	}
	if n := len(d.Events); n > 0 {
		fmt.Fprintln(c.out, "Changes:")
		if n > 10 {
			fmt.Fprintf(c.out, "  (%d earlier ones: show history events)\n", n-10)
			d.Events = d.Events[n-10:]
		}
		for _, e := range d.Events {
			fmt.Fprintf(c.out, "  %s  %s\n", time.Unix(e.Time, 0).Format("2006-01-02 15:04:05"), e.Text)
		}
	}
	return nil
}

// showCPUHistory is IOS's "show processes cpu history": minutes, an hour, three days.
func (c *cliCtx) showCPUHistory() error {
	for _, x := range []struct{ rng, title string }{{"10m", "last 10 minutes"}, {"60m", "last 60 minutes"}, {"72h", "last 72 hours"}} {
		columns := 60
		if x.rng == "72h" {
			columns = 72
		}
		d, err := histGet(c, url.Values{"metric": {"cpu"}}, x.rng, columns)
		if err != nil {
			return err
		}
		if len(d.Series) == 0 {
			fmt.Fprintln(c.out, "Nothing recorded yet.")
			return nil
		}
		histGraph(c.out, "CPU% per "+histPeriod(d.Step)+" ("+x.title+")", d, d.Series[0])
	}
	return nil
}

func (c *cliCtx) showHistoryEvents(rng string) error {
	if rng == "" {
		rng = "1d"
	}
	// no series, and the events of every kind
	d, err := histGet(c, url.Values{"group": {"events"}}, rng, 1)
	if err != nil {
		return err
	}
	if len(d.Events) == 0 {
		fmt.Fprintf(c.out, "No changes in the last %s.\n", rng)
		return nil
	}
	w := c.tab()
	fmt.Fprintln(w, "Time\tKind\tVRF\tChange")
	for _, e := range d.Events {
		vrf := e.VRF
		if vrf == "" {
			vrf = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", time.Unix(e.Time, 0).Format("2006-01-02 15:04:05"), e.Kind, vrf, e.Text)
	}
	return w.Flush()
}

func (c *cliCtx) showHistorySeries() error {
	var l []HistorySeriesInfo
	if err := c.get("/api/history/series", &l); err != nil {
		if strings.Contains(err.Error(), errHistOff.Error()) {
			return c.showHistory()
		}
		return err
	}
	w := c.tab()
	fmt.Fprintln(w, "Metric\tObject\tVRF\tUnit\tLast recorded\tDescription")
	for _, s := range l {
		o := s.Object
		if s.Group == "interface" {
			o = ciscoName(o)
		}
		dash := func(s string) string {
			if s == "" {
				return "-"
			}
			return s
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", s.Metric, dash(o), dash(s.VRF), s.Unit, chWhen(time.Unix(s.Seen, 0)), s.Label)
	}
	return w.Flush()
}

func (c *cliCtx) showHistory() error {
	var s HistoryStatus
	if err := c.get("/api/history", &s); err != nil {
		return err
	}
	w := c.out
	if !s.Configured {
		fmt.Fprintln(w, `History is not configured ("history" in configuration mode).`)
		return nil
	}
	mb := func(n int) string { return fmt.Sprintf("%.1f MB", float64(n)/1e6) }
	fmt.Fprintf(w, "Recording %d series (%s of memory), at most %d (%s)\n", s.Series, mb(s.MemoryBytes), s.MaxSeries, mb(s.MemoryMax))
	if s.Refused > 0 {
		fmt.Fprintf(w, "%% %d series are not recorded: max-series is reached\n", s.Refused)
	}
	for _, l := range s.Levels {
		fmt.Fprintf(w, "  one value every %s for %s\n", histPeriod(l.Step), histPeriod(l.Span))
	}
	if s.Newest != 0 {
		fmt.Fprintf(w, "Recorded from %s to %s\n", chWhen(time.Unix(s.Oldest, 0)), chWhen(time.Unix(s.Newest, 0)))
	}
	if s.ClockHeld {
		fmt.Fprintln(w, "% Waiting: the clock does not fit what is recorded (see show ntp status)")
	}
	if s.SaveInterval == 0 {
		fmt.Fprintln(w, "Not saved to disk: a restart loses it (save-interval)")
	} else {
		fmt.Fprintf(w, "Saved to disk every %d minutes, last %s", s.SaveInterval, chWhen(s.SavedAt))
		if s.SavedBytes > 0 {
			fmt.Fprintf(w, " (%s)", mb(s.SavedBytes))
		}
		fmt.Fprintln(w)
		if s.SaveError != "" {
			fmt.Fprintf(w, "%% Saving failed: %s\n", s.SaveError)
		}
	}
	fmt.Fprintln(w)
	t := c.tab()
	fmt.Fprintln(t, "Metric\tSeries\tUnit\tDescription")
	for _, m := range s.Metrics {
		if n := s.Counts[m.Name]; n > 0 {
			fmt.Fprintf(t, "%s\t%d\t%s\t%s\n", m.Name, n, m.Unit, m.Help)
		}
	}
	return t.Flush()
}

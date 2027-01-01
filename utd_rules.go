package main

// Signatures of intrusion detection (docs/intrusion-detection.md): reading rule sets in
// Suricata's format, choosing among them, and writing the file that the engine loads.
//
// A rule set is outside data. Each rule is one line that is taken apart only as far as the
// choice needs; the engine itself checks the rest before a file is used (utd.go). Rules
// with keywords that make the engine run a script or touch files are never taken.

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strconv"
	"strings"
)

var (
	utdPolicies   = []string{"connectivity", "balanced", "security"}
	utdPolicyHelp = []string{"Few: severity critical or major, found with high confidence", "Severity critical or major", "Every signature that the rule set has turned on"}
)

// utdRule is a line of a rule set.
type utdRule struct {
	Off      bool   // commented out: the publisher has turned it off
	Action   string // alert, pass, drop, reject...
	Head     string // the rest before the options
	Opts     []string
	GID, SID int
	Msg      string
	Class    string
	Prio     int               // "priority"; 0: of the class
	Severity string            // metadata signature_severity, in lower case
	Conf     string            // metadata confidence
	Snort    map[string]string // policies of Snort's metadata: "balanced" -> "drop"
	Quiet    bool              // noalert: it only sets a mark for others
	Sets     []string          // flowbits it sets, and needs
	Needs    []string
}

// utdClasses are the classes of signatures with their description and priority, as
// Suricata and Snort ship them.
var utdClasses = [][3]string{
	{"not-suspicious", "Not Suspicious Traffic", "3"}, {"unknown", "Unknown Traffic", "3"}, {"bad-unknown", "Potentially Bad Traffic", "2"},
	{"attempted-recon", "Attempted Information Leak", "2"}, {"successful-recon-limited", "Information Leak", "2"},
	{"successful-recon-largescale", "Large Scale Information Leak", "2"}, {"attempted-dos", "Attempted Denial of Service", "2"},
	{"successful-dos", "Denial of Service", "2"}, {"attempted-user", "Attempted User Privilege Gain", "1"},
	{"unsuccessful-user", "Unsuccessful User Privilege Gain", "1"}, {"successful-user", "Successful User Privilege Gain", "1"},
	{"attempted-admin", "Attempted Administrator Privilege Gain", "1"}, {"successful-admin", "Successful Administrator Privilege Gain", "1"},
	{"rpc-portmap-decode", "Decode of an RPC Query", "2"}, {"shellcode-detect", "Executable code was detected", "1"},
	{"string-detect", "A suspicious string was detected", "3"}, {"suspicious-filename-detect", "A suspicious filename was detected", "2"},
	{"suspicious-login", "An attempted login using a suspicious username was detected", "2"}, {"system-call-detect", "A system call was detected", "2"},
	{"tcp-connection", "A TCP connection was detected", "4"}, {"trojan-activity", "A Network Trojan was detected", "1"},
	{"unusual-client-port-connection", "A client was using an unusual port", "2"}, {"network-scan", "Detection of a Network Scan", "3"},
	{"denial-of-service", "Detection of a Denial of Service Attack", "2"}, {"non-standard-protocol", "Detection of a non-standard protocol or event", "2"},
	{"protocol-command-decode", "Generic Protocol Command Decode", "3"}, {"web-application-activity", "access to a potentially vulnerable web application", "2"},
	{"web-application-attack", "Web Application Attack", "1"}, {"misc-activity", "Misc activity", "3"}, {"misc-attack", "Misc Attack", "2"},
	{"icmp-event", "Generic ICMP event", "3"}, {"inappropriate-content", "Inappropriate Content was Detected", "1"},
	{"policy-violation", "Potential Corporate Privacy Violation", "1"}, {"default-login-attempt", "Attempt to login by a default username and password", "2"},
	{"sdf", "Sensitive Data", "2"}, {"file-format", "Known malicious file or file based exploit", "1"}, {"malware-cnc", "Known malware command and control traffic", "1"},
	{"client-side-exploit", "Known client side exploit attempt", "1"},
	{"targeted-activity", "Targeted Malicious Activity was Detected", "1"}, {"exploit-kit", "Exploit Kit Activity Detected", "1"},
	{"external-ip-check", "Device Retrieving External IP Address Detected", "2"}, {"domain-c2", "Domain Observed Used for C2 Detected", "1"},
	{"pup-activity", "Possibly Unwanted Program Detected", "2"}, {"credential-theft", "Successful Credential Theft Detected", "1"},
	{"social-engineering", "Possible Social Engineering Attempted", "2"}, {"coin-mining", "Crypto Currency Mining Activity Detected", "2"},
	{"command-and-control", "Malware Command and Control Activity Detected", "1"},
}

var utdClassPrio = func() map[string]int {
	m := map[string]int{}
	for _, c := range utdClasses {
		m[c[0]] = atoi(c[2])
	}
	return m
}()

// utdClassification is the engine's file of classes.
func utdClassification() string {
	var b strings.Builder
	for _, c := range utdClasses {
		fmt.Fprintf(&b, "config classification: %s,%s,%s\n", c[0], c[1], c[2])
	}
	return b.String()
}

var utdActions = []string{"alert", "pass", "drop", "reject", "rejectsrc", "rejectdst", "rejectboth"}

// utdForbidden are keywords that run a script, or read or write files of the router.
var utdForbidden = map[string]string{"lua": "runs a script", "luajit": "runs a script", "luaxform": "runs a script",
	"filemd5": "reads a file", "filesha1": "reads a file", "filesha256": "reads a file", "filestore": "writes files", "iprep": "needs reputation files",
	"datarep": "reads a file"}

const (
	utdMaxRuleLen = 16 << 10
	utdMaxRules   = 250000
)

var errUTDNoRule = errors.New("no rule")

// parseUTDRule reads a line: errUTDNoRule for comments and blank lines, and another error
// for what should be a rule and is none that may be used.
func parseUTDRule(line string) (utdRule, error) {
	var r utdRule
	s := strings.TrimSpace(line)
	if strings.HasPrefix(s, "#") {
		s = strings.TrimSpace(strings.TrimLeft(s, "#"))
		r.Off = true
	}
	act, rest, _ := strings.Cut(s, " ")
	if s == "" || r.Off && !slices.Contains(utdActions, act) {
		return r, errUTDNoRule
	}
	if !slices.Contains(utdActions, act) {
		return r, errors.New("not a rule")
	}
	if len(s) > utdMaxRuleLen {
		return r, errors.New("longer than 16 KiB")
	}
	if strings.ContainsFunc(s, func(c rune) bool { return c < ' ' && c != '\t' || c == 0x7f }) {
		return r, errors.New("control characters")
	}
	open := strings.IndexByte(rest, '(')
	if open < 0 || !strings.HasSuffix(rest, ")") || len(strings.Fields(rest[:open])) < 1 {
		if r.Off {
			return r, errUTDNoRule // prose that begins with "drop" or "pass"
		}
		return r, errors.New("no options in parentheses")
	}
	r.Action, r.Head, r.GID = act, strings.TrimSpace(rest[:open]), 1
	opts := rest[open+1 : len(rest)-1]
	for opts != "" {
		n := 0
		for n < len(opts) && opts[n] != ';' {
			if opts[n] == '\\' {
				n++
			}
			n++
		}
		n = min(n, len(opts))
		if o := strings.TrimSpace(opts[:n]); o != "" {
			if err := r.option(o); err != nil {
				return r, err
			}
		}
		opts = opts[min(n+1, len(opts)):]
	}
	if r.SID == 0 {
		if r.Off {
			return r, errUTDNoRule
		}
		return r, errors.New("no sid")
	}
	return r, nil
}

func (r *utdRule) option(o string) error {
	name, val, _ := strings.Cut(o, ":")
	name, val = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(val)
	num := func(p *int) error {
		n, err := strconv.ParseUint(val, 10, 32)
		if err != nil || n == 0 {
			return fmt.Errorf("bad %s", name)
		}
		*p = int(n)
		return nil
	}
	if why := utdForbidden[name]; why != "" {
		return fmt.Errorf("keyword %s %s", name, why)
	}
	switch name {
	case "dataset":
		for _, f := range strings.Split(val, ",") {
			if w := strings.Fields(f); len(w) > 1 && slices.Contains([]string{"load", "save", "state"}, strings.ToLower(w[0])) {
				return errors.New("keyword dataset reads or writes a file")
			}
		}
	case "sid":
		if err := num(&r.SID); err != nil {
			return err
		}
	case "gid":
		if err := num(&r.GID); err != nil {
			return err
		}
	case "priority":
		if err := num(&r.Prio); err != nil {
			return err
		}
	case "msg":
		r.Msg = strings.ReplaceAll(strings.Trim(val, `"`), `\`, "")
	case "classtype":
		r.Class = val
	case "noalert":
		r.Quiet = true
	case "flowbits":
		f := strings.Split(strings.ReplaceAll(val, " ", ""), ",")
		if len(f) > 1 {
			bits := strings.FieldsFunc(f[1], func(c rune) bool { return c == '|' || c == '&' })
			switch f[0] {
			case "set", "toggle":
				r.Sets = append(r.Sets, bits...)
			case "isset":
				r.Needs = append(r.Needs, bits...)
			}
		}
		if f[0] == "noalert" {
			r.Quiet = true
		}
	case "metadata":
		for _, m := range strings.Split(val, ",") {
			w := strings.Fields(strings.ToLower(m))
			switch {
			case len(w) == 2 && w[0] == "signature_severity":
				r.Severity = w[1]
			case len(w) == 2 && w[0] == "confidence":
				r.Conf = w[1]
			case len(w) == 3 && w[0] == "policy":
				if p, _, ok := strings.Cut(w[1], "-"); ok && slices.Contains(utdPolicies, p) {
					if r.Snort == nil {
						r.Snort = map[string]string{}
					}
					r.Snort[p] = w[2]
				}
			}
		}
		return nil // the engine has no use for it, and it costs memory
	case "reference":
		return nil
	}
	r.Opts = append(r.Opts, o)
	return nil
}

func (r *utdRule) text(action string, quiet bool) string {
	o := strings.Join(r.Opts, "; ")
	if quiet && !r.Quiet {
		o += "; noalert"
	}
	return action + " " + r.Head + " (" + o + ";)"
}

// utdDoc is a rule set as read.
type utdDoc struct {
	Rules   []utdRule
	Skipped int
	Bad     string // the first line that is no rule, and why
}

// parseUTDDoc reads a rules file, or a tar archive of them.
func parseUTDDoc(body []byte) (*utdDoc, error) {
	d := &utdDoc{}
	if len(body) < 262 || string(body[257:262]) != "ustar" {
		return d, d.read(body)
	}
	t := tar.NewReader(bytes.NewReader(body)) // the whole archive is in memory, and bounded
	files := 0
	for {
		h, err := t.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the archive is damaged: %w", err)
		}
		if h.Typeflag != tar.TypeReg || path.Ext(h.Name) != ".rules" {
			continue
		}
		b, err := io.ReadAll(t)
		if err != nil {
			return nil, fmt.Errorf("the archive is damaged: %w", err)
		}
		if err := d.read(b); err != nil {
			return nil, err
		}
		files++
	}
	if files == 0 {
		return nil, errors.New("no .rules file in the archive")
	}
	return d, nil
}

func (d *utdDoc) read(body []byte) error {
	joined := ""
	for len(body) > 0 {
		raw, rest, _ := bytes.Cut(body, []byte("\n"))
		body = rest
		line := strings.TrimRight(string(raw), " \t\r")
		if strings.HasSuffix(line, "\\") && len(joined) < utdMaxRuleLen { // goes on in the next line
			joined += strings.TrimSuffix(line, "\\")
			continue
		}
		line, joined = joined+line, ""
		r, err := parseUTDRule(line)
		switch {
		case errors.Is(err, errUTDNoRule):
		case err != nil:
			if r.Off {
				continue
			}
			if d.Skipped++; d.Skipped == 1 {
				d.Bad = strings.ToValidUTF8(line[:min(len(line), 60)], "?") + "...: " + err.Error()
			}
		default:
			if len(d.Rules) >= utdMaxRules {
				return fmt.Errorf("more than %d rules", utdMaxRules)
			}
			d.Rules = append(d.Rules, r)
		}
	}
	return nil
}

// ---------------------------------------------------------------- the choice

// utdChoice is what the configuration says about signatures.
type utdChoice struct {
	Policy  string
	Protect bool
	IDs     map[[2]int]string // generator and signature -> action
	Classes map[string]string
}

func utdChoiceOf(u *UTDConfig) utdChoice {
	t := u.threat()
	c := utdChoice{Policy: t.policy(), Protect: t.protects(), IDs: map[[2]int]string{}, Classes: map[string]string{}}
	for _, s := range t.Classes {
		c.Classes[s.Class] = s.Action
	}
	for _, s := range t.Signatures {
		c.IDs[[2]int{max(s.Generator, 1), s.ID}] = s.Action
	}
	if t.Whitelist {
		for _, w := range u.Whitelist {
			c.IDs[[2]int{w.Generator, w.ID}] = "disable"
		}
	}
	return c
}

// key tells whether two choices are the same.
func (c utdChoice) key() string {
	var ids []string
	for k, a := range c.IDs {
		ids = append(ids, fmt.Sprintf("%d:%d %s", k[0], k[1], a))
	}
	for k, a := range c.Classes {
		ids = append(ids, k+" "+a)
	}
	slices.Sort(ids)
	return fmt.Sprintf("1 %s %v %s", c.Policy, c.Protect, strings.Join(ids, ","))
}

// severity is 1 (critical) to 4, 0 when the rule says nothing about it.
func (r *utdRule) severity() int {
	switch r.Severity {
	case "critical":
		return 1
	case "major":
		return 2
	case "minor":
		return 3
	case "informational", "audit":
		return 4
	}
	if r.Prio != 0 {
		return min(r.Prio, 4)
	}
	return utdClassPrio[r.Class]
}

// inPolicy: a rule that says nothing about its severity is somebody's own: always taken.
func (r *utdRule) inPolicy(p string) bool {
	if len(r.Snort) > 0 {
		return r.Snort[p] != ""
	}
	s := r.severity()
	switch p {
	case "connectivity":
		// without a confidence only the first priority
		return s == 0 || s <= 2 && r.Conf == "high" || s == 1 && r.Conf == ""
	case "balanced":
		return s <= 2
	}
	return true
}

// action is what the engine shall do, "" when the rule is not used.
func (c *utdChoice) action(r *utdRule) string {
	act, set := c.IDs[[2]int{r.GID, r.SID}], true
	if act == "" {
		// a class turns its signatures off or changes their action, but does not turn on
		// those that the policy leaves out
		if r.Off || !r.inPolicy(c.Policy) {
			return ""
		}
		act, set = c.Classes[r.Class], c.Classes[r.Class] != ""
	}
	switch {
	case act == "disable":
		return ""
	case r.Action == "pass":
		return "pass"
	case r.Quiet || !c.Protect:
		return "alert"
	case set:
		return act
	case r.Action != "alert": // drop or reject
		return "drop"
	case len(r.Snort) > 0:
		if r.Snort[c.Policy] != "drop" {
			return "alert"
		}
		return "drop"
	}
	if s := r.severity(); s == 0 || s > 2 || r.Conf == "low" {
		return "alert"
	}
	return "drop"
}

// utdSelected is a rule set after the choice.
type utdSelected struct {
	Text    []byte
	Known   int // rules in the set
	Used    int
	Drops   int // of them drop
	Helpers int // used only because others need the marks they set
}

// choose writes the rules to use.
func (c *utdChoice) choose(d *utdDoc) utdSelected {
	out := utdSelected{Known: len(d.Rules)}
	act := make([]string, len(d.Rules))
	setters := map[string][]int{}
	var need []string
	for i := range d.Rules {
		r := &d.Rules[i]
		if act[i] = c.action(r); act[i] != "" {
			need = append(need, r.Needs...)
		}
		for _, b := range r.Sets {
			setters[b] = append(setters[b], i)
		}
	}
	quiet := map[int]bool{}
	done := map[string]bool{}
	for len(need) > 0 {
		b := need[len(need)-1]
		need = need[:len(need)-1]
		if done[b] {
			continue
		}
		done[b] = true
		for _, i := range setters[b] {
			if act[i] == "" {
				act[i], quiet[i] = "alert", true
				need = append(need, d.Rules[i].Needs...)
			}
		}
	}
	var b bytes.Buffer
	seen := map[[2]int]bool{}
	for i := range d.Rules {
		r := &d.Rules[i]
		k := [2]int{r.GID, r.SID}
		if act[i] == "" || seen[k] {
			continue
		}
		seen[k] = true
		b.WriteString(r.text(act[i], quiet[i]))
		b.WriteByte('\n')
		out.Used++
		switch {
		case quiet[i]:
			out.Helpers++
		case act[i] == "drop":
			out.Drops++
		}
	}
	out.Text = b.Bytes()
	return out
}

// utdRuleID finds generator and signature in a line that text() has written.
func utdRuleID(line string) [2]int {
	id := [2]int{1, 0}
	for _, k := range []struct {
		word string
		at   int
	}{{"gid:", 0}, {"sid:", 1}} {
		for from := 0; ; {
			i := strings.Index(line[from:], k.word)
			if i < 0 {
				break
			}
			from += i + len(k.word)
			if j := from - len(k.word); j > 0 && (line[j-1] == ' ' || line[j-1] == '(') {
				v := strings.TrimLeft(line[from:], " ")
				if n := strings.IndexByte(v, ';'); n > 0 {
					if x := atoi(strings.TrimSpace(v[:n])); x > 0 {
						id[k.at] = x
					}
				}
			}
		}
	}
	return id
}

// mergeUTDRules puts the chosen rules of several sets together: of two with the same
// number, the one of the first set is used.
func mergeUTDRules(sets [][]byte) (text []byte, n int) {
	if len(sets) == 1 {
		return sets[0], bytes.Count(sets[0], []byte("\n"))
	}
	var b bytes.Buffer
	seen := map[[2]int]bool{}
	for _, s := range sets {
		for len(s) > 0 {
			line, rest, _ := bytes.Cut(s, []byte("\n"))
			s = rest
			id := utdRuleID(string(line))
			if len(line) == 0 || seen[id] {
				continue
			}
			seen[id] = true
			b.Write(line)
			b.WriteByte('\n')
			n++
		}
	}
	return b.Bytes(), n
}

// dropUTDLines leaves out lines, counted from 1.
func dropUTDLines(text []byte, lines []int) []byte {
	out := make([]byte, 0, len(text))
	for n := 1; len(text) > 0; n++ {
		line, rest, _ := bytes.Cut(text, []byte("\n"))
		text = rest
		if !slices.Contains(lines, n) {
			out = append(append(out, line...), '\n')
		}
	}
	return out
}

// UTDSignature is one signature in use.
type UTDSignature struct {
	Generator int    `json:"generator"`
	ID        int    `json:"id"`
	Action    string `json:"action"`
	Class     string `json:"class,omitempty"`
	Message   string `json:"message"`
	Alerts    bool   `json:"alerts"` // false: it only sets a mark for others
}

// findUTDRules lists signatures of a file by ID, or by class and words of the message.
func findUTDRules(text []byte, id int, class, match string, limit int) (out []UTDSignature, more bool) {
	match = strings.ToLower(match)
	out = []UTDSignature{}
	for len(text) > 0 {
		line, rest, _ := bytes.Cut(text, []byte("\n"))
		text = rest
		if id != 0 && !bytes.Contains(line, []byte(strconv.Itoa(id))) {
			continue
		}
		r, err := parseUTDRule(string(line))
		if err != nil || id != 0 && r.SID != id || class != "" && r.Class != class ||
			match != "" && !strings.Contains(strings.ToLower(r.Msg), match) {
			continue
		}
		if len(out) == limit {
			return out, true
		}
		out = append(out, UTDSignature{r.GID, r.SID, r.Action, r.Class, printable(r.Msg), !r.Quiet})
	}
	return out, false
}

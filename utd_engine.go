package main

// What is said to Suricata and read from it (docs/intrusion-detection.md): its
// configuration, its command socket, its events, and the kernel's tables of who listens to
// the queues. Everything that is read here is outside data: the engine has read packets of
// strangers.

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// utdSetup is what the engine's configuration depends on.
type utdSetup struct {
	Home      []string
	Protect   bool
	FailClose bool
	Threads   int
	CPUs      int
	LimitMB   int
	Run       string // directory of this router's files for the engine
	Rules     string // the signatures in use
	Engine    string // directory that the engine may write to
}

func utdSetupOf(u *UTDConfig, cpus, totalMB int) utdSetup {
	e := u.Engine
	s := utdSetup{Home: e.HomeNetworks, Protect: e.Threat.protects(), FailClose: u.FailClose && e.Threat.protects(),
		Threads: utdThreads(e, cpus), CPUs: cpus, LimitMB: e.MemoryLimit}
	if s.LimitMB == 0 {
		s.LimitMB = utdAutoMemory(totalMB)
	}
	if len(s.Home) == 0 {
		s.Home = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"}
	}
	return s
}

// trafficMB is the part of the limit for the state of the traffic, a quarter.
func (s utdSetup) trafficMB() int { return min(max(s.LimitMB/4, 64), 1024) }

// yaml is the engine's configuration. It states what matters for the router: nothing is
// written to disk, no payloads, names or addresses of web pages are in the events, rules
// run no scripts and touch no files, and the tables for traffic have limits that fit the
// memory limit.
func (s utdSetup) yaml() string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	yes := func(v bool) string { return map[bool]string{true: "yes", false: "no"}[v] }
	tr := s.trafficMB() // divided below
	w("%%YAML 1.1\n---")
	w("vars:\n  address-groups:")
	w("    HOME_NET: \"[%s]\"", strings.Join(s.Home, ","))
	w("    EXTERNAL_NET: \"!$HOME_NET\"")
	for _, n := range []string{"HTTP_SERVERS", "SMTP_SERVERS", "SQL_SERVERS", "DNS_SERVERS", "TELNET_SERVERS", "DC_SERVERS", "DNP3_SERVER", "DNP3_CLIENT",
		"MODBUS_CLIENT", "MODBUS_SERVER", "ENIP_CLIENT", "ENIP_SERVER", "SSH_SERVERS", "FTP_SERVERS", "SIP_SERVERS"} {
		w("    %s: \"$HOME_NET\"", n)
	}
	w("    AIM_SERVERS: \"$EXTERNAL_NET\"")
	w("  port-groups:")
	for _, p := range [][2]string{{"HTTP_PORTS", "80"}, {"SHELLCODE_PORTS", "!80"}, {"ORACLE_PORTS", "1521"}, {"SSH_PORTS", "22"}, {"DNP3_PORTS", "20000"},
		{"MODBUS_PORTS", "502"}, {"FILE_DATA_PORTS", "[$HTTP_PORTS,110,143]"}, {"FTP_PORTS", "21"}, {"GENEVE_PORTS", "6081"}, {"VXLAN_PORTS", "4789"},
		{"TEREDO_PORTS", "3544"}, {"SIP_PORTS", "[5060,5061]"}} {
		w("    %s: \"%s\"", p[0], p[1])
	}
	w("default-log-dir: %s", s.Engine)
	w("stats:\n  enabled: yes\n  interval: 5")
	w("outputs:\n  - eve-log:\n      enabled: yes\n      filetype: unix_stream\n      filename: %s/eve.sock", s.Run)
	w("      pcap-file: no\n      community-id: no\n      types:")
	w("        - alert:\n            payload: no\n            payload-printable: no\n            packet: no\n            http-body: no\n            http-body-printable: no")
	w("            metadata: no\n            tagged-packets: no\n            verdict: no")
	w("logging:\n  default-log-level: notice\n  outputs:\n    - console:\n        enabled: yes")
	w("unix-command:\n  enabled: yes\n  filename: %s/command.sock", s.Engine)
	w("classification-file: %s/classification.config\nreference-config-file: %s/reference.config\nthreshold-file: %s/threshold.config", s.Run, s.Run, s.Run)
	// "ignore" goes on without inspecting what cannot be: fail open
	pol := "ignore"
	if s.FailClose {
		pol = "drop-packet"
	}
	w("exception-policy: %s", pol)
	w("max-pending-packets: 1024")
	w("security:\n  limit-noproc: true\n  lua:\n    allow-rules: false")
	w("  landlock:\n    enabled: yes\n    directories:\n      write:\n        - %s\n      read:\n        - /usr/\n        - /etc/\n        - %s\n        - /var/lib/bgprouter/utd", s.Engine, s.Run)
	w("datasets:\n  rules:\n    allow-absolute-filenames: no\n    allow-write: no")
	w("coredump:\n  max-dump: 0")
	w("nfq:\n  mode: accept\n  fail-open: %s", yes(!s.FailClose))
	w("nflog:\n  - group: %d\n    buffer-size: 4194304\n    max-size: 16777216\n    qthreshold: 8\n    qtimeout: 10", utdLogGroup)
	w("  - group: default\n    buffer-size: 4194304\n    max-size: 16777216")
	w("threading:\n  set-cpu-affinity: no\n  detect-thread-ratio: %.4f", float64(s.Threads)/float64(max(s.CPUs, 1)))
	w("defrag:\n  memcap: %d mb\n  hash-size: 4096\n  trackers: 4096\n  max-frags: 16384\n  prealloc: yes\n  timeout: 30", max(tr/16, 8))
	w("flow:\n  memcap: %d mb\n  hash-size: 65536\n  prealloc: 4096\n  emergency-recovery: 30", tr/4)
	w("host:\n  hash-size: 4096\n  prealloc: 256\n  memcap: %d mb", max(tr/16, 8))
	w("ippair:\n  hash-size: 4096\n  prealloc: 256\n  memcap: %d mb", max(tr/16, 8))
	// connections that are older than the engine are looked at from where they are. A
	// copy may have a checksum that the network card would have filled in.
	w("stream:\n  memcap: %d mb\n  checksum-validation: %s\n  midstream: true\n  midstream-policy: ignore\n  async-oneside: false\n  inline: auto\n  drop-invalid: no", tr/8, yes(s.Protect))
	w("  reassembly:\n    memcap: %d mb\n    depth: 1 mb\n    toserver-chunk-size: 2560\n    toclient-chunk-size: 2560\n    randomize-chunk-size: yes", tr/2)
	w("app-layer:\n  error-policy: ignore\n  protocols:")
	for _, p := range []string{"telnet", "rfb", "mqtt", "krb5", "bittorrent-dht", "snmp", "ike", "dcerpc", "ftp", "ssh", "websocket", "rdp", "doh2", "http2", "nfs", "tftp", "ntp",
		"quic", "dhcp", "sip", "ldap", "mdns", "pop3"} {
		w("    %s:\n      enabled: yes", p)
	}
	w("    imap:\n      enabled: detection-only")
	w("    tls:\n      enabled: yes\n      detection-ports:\n        dp: 443")
	w("    smb:\n      enabled: yes\n      detection-ports:\n        dp: 139, 445")
	w("    dns:\n      tcp:\n        enabled: yes\n        detection-ports:\n          dp: 53\n      udp:\n        enabled: yes\n        detection-ports:\n          dp: 53")
	w("    smtp:\n      enabled: yes\n      raw-extraction: no\n      mime:\n        decode-mime: yes\n        decode-base64: yes\n        decode-quoted-printable: yes\n        header-value-depth: 2000\n        extract-urls: yes\n        body-md5: no")
	w("    http:\n      enabled: yes\n      memcap: %d mb\n      libhtp:\n        default-config:\n          personality: IDS\n          request-body-limit: 100kb\n          response-body-limit: 100kb\n          response-body-decompress-layer-limit: 2\n          http-body-inline: auto", max(tr/8, 8))
	for _, p := range [][2]string{{"modbus", "502"}, {"dnp3", "20000"}, {"enip", "44818"}} {
		w("    %s:\n      enabled: yes\n      detection-ports:\n        dp: %s", p[0], p[1])
	}
	prof := "medium"
	if s.LimitMB < 1024 {
		prof = "low"
	}
	w("detect:\n  profile: %s\n  sgh-mpm-context: auto\n  sgh-mpm-caching: no\n  prefilter:\n    default: mpm", prof)
	w("mpm-algo: auto\nspm-algo: auto\npcre:\n  match-limit: 3500\n  match-limit-recursion: 1500")
	// not with -S, which makes the engine refuse to load them again
	w("default-rule-path: %s\nrule-files:\n  - %s", s.Run, s.Rules)
	return b.String()
}

const utdReferences = "config reference: url http://\nconfig reference: cve https://cve.mitre.org/cgi-bin/cvename.cgi?name=\n"

// args is the engine's command line.
func (s utdSetup) args(rules string, test bool) []string {
	out := []string{"-c", s.Run + "/suricata.yaml", "-l", s.Engine}
	switch {
	case test:
		return append(out, "-S", rules, "-T")
	case s.Protect:
		for i := range s.Threads {
			out = append(out, "-q", strconv.Itoa(utdQueue+i))
		}
		return append(out, "--runmode", "workers")
	}
	return append(out, "--nflog", "--runmode", "autofp")
}

// ---------------------------------------------------------------- what it writes

var (
	utdBadRuleRE = regexp.MustCompile(`error parsing signature .* at line (\d+)\s*$`)
	utdErrorRE   = regexp.MustCompile(`^(?:E|Error|<Error>)(?::| -)\s*(.*)$`)
)

// utdCheckOutput reads the output of a check: the lines of rules that the engine does not
// take, and the first error.
func utdCheckOutput(out string) (lines []int, first string) {
	for l := range strings.Lines(out) {
		l = strings.TrimRight(l, "\r\n")
		if m := utdBadRuleRE.FindStringSubmatch(l); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil && len(lines) < utdMaxRules {
				lines = append(lines, n)
			}
			continue
		}
		if m := utdErrorRE.FindStringSubmatch(strings.TrimSpace(l)); m != nil && first == "" {
			first = printable(m[1])
		}
	}
	return lines, first
}

// ---------------------------------------------------------------- the command socket

// utdReplyMax bounds an answer of the command socket.
const utdReplyMax = 2 << 20

// utdCommand asks the engine something on its command socket.
func utdCommand(sock, command string, timeout time.Duration) (json.RawMessage, error) {
	c, err := net.DialTimeout("unix", sock, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	r := bufio.NewReader(io.LimitReader(c, utdReplyMax))
	ask := func(v map[string]string) (json.RawMessage, error) {
		b, _ := json.Marshal(v)
		if _, err := c.Write(append(b, '\n')); err != nil {
			return nil, err
		}
		line, err := r.ReadBytes('\n')
		if err != nil {
			return nil, err
		}
		return parseUTDReply(line)
	}
	if _, err := ask(map[string]string{"version": "0.2"}); err != nil {
		return nil, err
	}
	return ask(map[string]string{"command": command})
}

func parseUTDReply(b []byte) (json.RawMessage, error) {
	var a struct {
		Return  string          `json:"return"`
		Message json.RawMessage `json:"message"`
	}
	if err := json.Unmarshal(b, &a); err != nil {
		return nil, errors.New("the engine's answer is not understood")
	}
	if a.Return != "OK" {
		return nil, fmt.Errorf("the engine refused: %s", printable(string(a.Message)))
	}
	return a.Message, nil
}

// utdCounterNames are the engine's counters that are shown.
var utdCounterNames = map[string]bool{"decoder.pkts": true, "decoder.bytes": true, "decoder.invalid": true, "detect.alert": true, "detect.alerts_suppressed": true,
	"ips.accepted": true, "ips.blocked": true, "flow.memcap": true, "flow.active": true, "flow.total": true, "tcp.sessions": true, "tcp.ssn_memcap_drop": true,
	"tcp.segment_memcap_drop": true, "tcp.reassembly_gap": true, "tcp.invalid_checksum": true, "http.memcap": true, "defrag.memcap": true, "memcap.pressure": true}

// parseUTDCounters takes the known numbers out of nested objects.
func parseUTDCounters(b []byte) map[string]uint64 {
	out := map[string]uint64{}
	var v map[string]any
	if json.Unmarshal(b, &v) != nil {
		return out
	}
	var walk func(prefix string, v map[string]any, depth int)
	walk = func(prefix string, v map[string]any, depth int) {
		for k, x := range v {
			switch x := x.(type) {
			case map[string]any:
				if depth < 4 {
					walk(prefix+k+".", x, depth+1)
				}
			case float64:
				if utdCounterNames[prefix+k] && x >= 0 && x < 1<<63 {
					out[prefix+k] = uint64(x)
				}
			}
		}
	}
	walk("", v, 0)
	return out
}

// ---------------------------------------------------------------- events

// UTDEvent is one alert. Nothing of the packet's contents is in it.
type UTDEvent struct {
	Time      time.Time `json:"time"`
	Last      time.Time `json:"last"`   // the last of Count
	Count     int       `json:"count"`  // the same between the same hosts within a minute
	Action    string    `json:"action"` // alert or drop
	Generator int       `json:"generator"`
	ID        int       `json:"id"`
	Revision  int       `json:"revision"`
	Message   string    `json:"message"`
	Class     string    `json:"class,omitempty"`
	Priority  int       `json:"priority"`
	Protocol  string    `json:"protocol"`
	App       string    `json:"application,omitempty"`
	Src       string    `json:"source"`
	SrcPort   int       `json:"source_port,omitempty"`
	Dst       string    `json:"destination"`
	DstPort   int       `json:"destination_port,omitempty"`
}

const utdMaxEventLine = 64 << 10

var errUTDOther = errors.New("not an alert")

// parseUTDEvent reads a line of the engine's event log.
func parseUTDEvent(b []byte) (e UTDEvent, err error) {
	defer recoverInput("utd event", &err)
	if len(b) > utdMaxEventLine {
		return e, errors.New("event too long")
	}
	var j struct {
		Time  string `json:"timestamp"`
		Type  string `json:"event_type"`
		Src   string `json:"src_ip"`
		SPort uint16 `json:"src_port"`
		Dst   string `json:"dest_ip"`
		DPort uint16 `json:"dest_port"`
		Proto string `json:"proto"`
		App   string `json:"app_proto"`
		Alert *struct {
			Action   string `json:"action"`
			GID      uint32 `json:"gid"`
			SID      uint32 `json:"signature_id"`
			Rev      uint32 `json:"rev"`
			Msg      string `json:"signature"`
			Category string `json:"category"`
			Severity uint8  `json:"severity"`
		} `json:"alert"`
	}
	if err := json.Unmarshal(b, &j); err != nil {
		return e, err
	}
	if j.Type != "alert" || j.Alert == nil {
		return e, errUTDOther
	}
	src, err1 := netip.ParseAddr(j.Src)
	dst, err2 := netip.ParseAddr(j.Dst)
	if err := errors.Join(err1, err2); err != nil {
		return e, err
	}
	e = UTDEvent{Count: 1, Action: "alert", Generator: int(j.Alert.GID), ID: int(j.Alert.SID), Revision: int(j.Alert.Rev), Message: printable(j.Alert.Msg),
		Class: printable(j.Alert.Category), Priority: int(j.Alert.Severity), Protocol: strings.ToLower(printable(j.Proto)), App: printable(j.App),
		Src: src.WithZone("").String(), SrcPort: int(j.SPort), Dst: dst.WithZone("").String(), DstPort: int(j.DPort)}
	if j.Alert.Action == "blocked" {
		e.Action = "drop"
	}
	if len(e.App) > 32 || e.App == "failed" {
		e.App = ""
	}
	if len(e.Protocol) > 16 {
		e.Protocol = e.Protocol[:16]
	}
	e.Time, _ = time.Parse("2006-01-02T15:04:05.999999-0700", j.Time)
	return e, nil
}

// endpoint is an address with its port.
func utdEndpoint(a string, port int) string {
	if port == 0 {
		return a
	}
	return net.JoinHostPort(a, strconv.Itoa(port))
}

// ---------------------------------------------------------------- the kernel's tables

// utdListener is a queue or log group that a program listens to.
type utdListener struct {
	Waiting  uint64 // packets in the queue
	Dropped  uint64 // that did not fit into it, or to the program
	Sequence uint64 // of the packets put into it
}

// parseNFQueues reads /proc/net/netfilter/nfnetlink_queue.
func parseNFQueues(b string) map[int]utdListener {
	out := map[int]utdListener{}
	for l := range strings.Lines(b) {
		f := strings.Fields(l)
		if len(f) < 8 {
			continue
		}
		var v [8]uint64
		ok := true
		for i := range v {
			n, err := strconv.ParseUint(f[i], 10, 64)
			v[i], ok = n, ok && err == nil
		}
		if ok {
			out[int(v[0])] = utdListener{Waiting: v[2], Dropped: v[5] + v[6], Sequence: v[7]}
		}
	}
	return out
}

// parseNFLogs reads /proc/net/netfilter/nfnetlink_log.
func parseNFLogs(b string) map[int]utdListener {
	out := map[int]utdListener{}
	for l := range strings.Lines(b) {
		f := strings.Fields(l)
		if len(f) < 3 {
			continue
		}
		g, err1 := strconv.Atoi(f[0])
		n, err2 := strconv.ParseUint(f[2], 10, 64)
		if err1 == nil && err2 == nil {
			out[g] = utdListener{Waiting: n}
		}
	}
	return out
}

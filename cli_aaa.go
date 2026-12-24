package main

// The CLI's side of AAA (docs/aaa.md): the session it registers when it starts, the
// authorization of each line, and show users, clear line, show aaa servers and the
// local lockouts.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// cliAAA is this CLI process's session: every request it makes carries the session and
// the sequence number of the last line the daemon authorized.
var cliAAA struct {
	id     atomic.Pointer[string]
	check  atomic.Bool   // ask the daemon before each line
	hosted atomic.Bool   // the daemon runs this user's CLI (cli_attach.go)
	seq    atomic.Uint64 // last number handed out
	ok     atomic.Uint64 // last number authorized
}

// aaaHeaders marks a request with the CLI session (apiClient).
func aaaHeaders(req *http.Request) {
	if id := cliAAA.id.Load(); id != nil {
		req.Header.Set(aaaSessionHeader, *id)
		req.Header.Set(aaaSeqHeader, strconv.FormatUint(cliAAA.ok.Load(), 10))
	}
}

// aaaTransport adds the session headers to every request of the CLI.
type aaaTransport struct{ base http.RoundTripper }

func (t aaaTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if cliAAA.id.Load() != nil {
		req = req.Clone(req.Context())
		aaaHeaders(req)
	}
	b := t.base
	if b == nil {
		b = http.DefaultTransport
	}
	return b.RoundTrip(req)
}

// aaaPost posts JSON and decodes the answer; code is the HTTP status (0: unreachable).
func (c *cliCtx) aaaPost(path string, in, out any) (int, error) {
	cl, base := c.client(3 * time.Minute) // a server may take its timeouts and retries
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequest(http.MethodPost, base+path, body)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "bgprouter")
	resp, err := cl.Do(req)
	if err != nil {
		return 0, apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return resp.StatusCode, errors.New(strings.TrimSpace(string(b)))
	}
	if out != nil {
		return 200, json.Unmarshal(b, out)
	}
	return 200, nil
}

// aaaStart registers the session; false means AAA refused it (exec authorization).
// A daemon without the endpoint, or one that cannot be reached, is not a refusal: the
// requests that follow say what is wrong.
func (c *cliCtx) aaaStart() bool {
	req := aaaStartReq{TTY: os.Getenv("SSH_TTY")}
	if f := strings.Fields(os.Getenv("SSH_CONNECTION")); len(f) > 0 {
		req.Remote = f[0]
	}
	var s AAASessionInfo
	code, err := c.aaaPost("/api/aaa/session", req, &s)
	if err != nil {
		if code == http.StatusForbidden {
			fmt.Fprintf(c.out, "%% %v\n", err)
			return false
		}
		return true
	}
	cliAAA.id.Store(&s.ID)
	cliAAA.check.Store(s.Check)
	cliAAA.hosted.Store(s.Hosted)
	return true
}

// aaaStop ends the session (accounting stop).
func (c *cliCtx) aaaStop() {
	if cliAAA.id.Load() != nil {
		_, _ = c.aaaPost("/api/aaa/session/stop", nil, nil)
		cliAAA.id.Store(nil)
	}
}

var errAuthorization = errors.New("Command authorization failed.")

// aaaAuthorize asks the daemon whether a line may run (and has it accounted). Without
// command authorization or accounting it asks nothing.
func (c *cliCtx) aaaAuthorize(line, mode string) error {
	if h := c.hosted; h != nil {
		if h.sess != nil && !h.sess.authorizeCommand(h.context(), line, mode, 0).Permitted {
			return errAuthorization
		}
		return nil
	}
	if !cliAAA.check.Load() || cliAAA.id.Load() == nil {
		return nil
	}
	seq := cliAAA.seq.Add(1)
	var r AAACommandResult
	if _, err := c.aaaPost("/api/aaa/command", aaaCommandReq{Line: line, Mode: mode, Seq: seq}, &r); err != nil {
		return err
	}
	if !r.Permitted {
		return errAuthorization
	}
	cliAAA.ok.Store(seq)
	return nil
}

// aaaConfigLine authorizes a configuration-mode line; the session words (end, exit,
// do: its command is authorized as an exec command) are not commands.
func (c *cliCtx) aaaConfigLine(line string) bool {
	t := strings.TrimSpace(line)
	first, _, _ := strings.Cut(strings.ToLower(t), " ")
	if t == "" || strings.HasPrefix(t, "!") || strings.HasSuffix(t, "?") || first == "do" ||
		len(first) >= 2 && (strings.HasPrefix("end", first) || strings.HasPrefix("exit", first)) {
		return true
	}
	if err := c.aaaAuthorize(t, "config"); err != nil {
		fmt.Fprintf(c.out, "%% %v\n", err)
		return false
	}
	return true
}

// ---------------------------------------------------------------- commands

func aaaCLI(root *cliNode) *cliNode {
	show := childNamed(root, "show")
	show.children = append(show.children,
		kw("users", "Management sessions: CLI (console and SSH) and web UI").do(func(c *cliCtx, _ []string) error { return c.showUsers() }),
		kw("aaa", "AAA information",
			kw("servers", "RADIUS and TACACS+ servers and their counters").do(func(c *cliCtx, _ []string) error { return c.showAAAServers() }),
			kw("local", "Local database", kw("user", "Local users", kw("lockout", "Users locked out after failed logins").
				do(func(c *cliCtx, _ []string) error { return c.showLockout() })))))
	clr := childNamed(root, "clear")
	clr.children = append(clr.children, netconfClearNode()) // netconf_unit.go
	lineNo := func(kind string) *cliNode {
		return param("<0-999>", "Line number").do(func(c *cliCtx, a []string) error {
			return c.clearSessions(url.Values{"line": {kind + " " + a[len(a)-1]}})
		})
	}
	clr.children = append(clr.children,
		kw("line", "End a management session (see show users)",
			kw("vty", "SSH CLI session", lineNo("vty")), kw("con", "Local CLI session", lineNo("con")),
			kw("http", "Web UI session", lineNo("http"))),
		kw("users", "End every session of a user", param("WORD", "User name").do(func(c *cliCtx, a []string) error {
			return c.clearSessions(url.Values{"user": {a[0]}})
		})))
	if aaa := childNamed(clr, "aaa"); aaa == nil {
		clr.children = append(clr.children, kw("aaa", "AAA",
			kw("local", "Local database", kw("user", "Local users", kw("lockout", "Unlock users",
				kw("username", "One user", param("WORD", "User name").do(func(c *cliCtx, a []string) error { return c.clearLockout(a[0]) })),
				kw("all", "Every user").do(func(c *cliCtx, _ []string) error { return c.clearLockout("") }))))))
	}
	return root
}

func (c *cliCtx) showUsers() error {
	var us []UserSession
	if err := c.get("/api/aaa/sessions", &us); err != nil {
		return err
	}
	tw := c.tab()
	head, views := "   Line\tUser\tFrom\tIdle\tPriv\tAuthenticated by", slices.ContainsFunc(us, func(u UserSession) bool { return u.View != "" })
	if views {
		head += "\tView"
	}
	fmt.Fprintln(tw, head)
	for _, u := range us {
		mark := " "
		if u.Self {
			mark = "*"
		}
		idle := time.Duration(u.IdleSec) * time.Second
		fmt.Fprintf(tw, "%s  %s\t%s\t%s\t%s\t%d\t%s", mark, u.Line, u.User, orStr(u.From, "-"), fmtHMS(idle), u.Privilege, u.Method)
		if views {
			fmt.Fprint(tw, "\t"+orStr(u.View, "-"))
		}
		fmt.Fprintln(tw)
	}
	return tw.Flush()
}

func fmtHMS(d time.Duration) string {
	s := int(d / time.Second)
	return fmt.Sprintf("%02d:%02d:%02d", s/3600, s/60%60, s%60)
}

func (c *cliCtx) clearSessions(q url.Values) error {
	var r map[string]int
	if _, err := c.aaaPost("/api/aaa/clear?"+q.Encode(), nil, &r); err != nil {
		return err
	}
	if r["cleared"] == 0 {
		return errors.New("no such session")
	}
	fmt.Fprintf(c.out, "[OK] %d session(s) cleared\n", r["cleared"])
	return nil
}

func (c *cliCtx) showAAAServers() error {
	var ss []AAAServerStatus
	if err := c.get("/api/aaa/servers", &ss); err != nil {
		return err
	}
	if len(ss) == 0 {
		fmt.Fprintln(c.out, "No RADIUS or TACACS+ servers configured")
		return nil
	}
	for _, s := range ss {
		fmt.Fprintf(c.out, "%s server %s, address %s, ports %s\n", strings.ToUpper(s.Type), s.Name, orStr(s.Address, "none"), s.Ports)
		if s.Lacks != "" {
			fmt.Fprintf(c.out, "  %% not used: %s\n", s.Lacks)
		}
		fmt.Fprintf(c.out, "  requests %d, accepts %d, rejects %d, timeouts %d, errors %d\n", s.Requests, s.Accepts, s.Rejects, s.Timeouts, s.Errors)
		fmt.Fprintf(c.out, "  accounting requests %d, responses %d\n", s.AcctRequests, s.AcctResponses)
		if !s.LastAnswer.IsZero() {
			fmt.Fprintf(c.out, "  last answer %s, round trip %d ms\n", s.LastAnswer.Format(time.RFC3339), s.RTTms)
		}
		if s.LastError != "" {
			fmt.Fprintf(c.out, "  last error: %s\n", s.LastError)
		}
	}
	return nil
}

func (c *cliCtx) showLockout() error {
	var ls []struct {
		User     string `json:"user"`
		Failures int    `json:"failures"`
		Locked   bool   `json:"locked"`
		Since    string `json:"since"`
	}
	if err := c.get("/api/aaa/lockout", &ls); err != nil {
		return err
	}
	tw := c.tab()
	fmt.Fprintln(tw, "User\tFailures\tLocked\tSince")
	for _, l := range ls {
		fmt.Fprintf(tw, "%s\t%d\t%v\t%s\n", l.User, l.Failures, l.Locked, l.Since)
	}
	return tw.Flush()
}

func (c *cliCtx) clearLockout(user string) error {
	var r map[string]int
	if _, err := c.aaaPost("/api/aaa/lockout/clear?user="+url.QueryEscape(user), nil, &r); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "[OK] %d user(s) unlocked\n", r["cleared"])
	return nil
}

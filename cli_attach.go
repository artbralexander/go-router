package main

// The CLI program of a user whose CLI the daemon runs (cli_host.go): a terminal that sends
// lines and prints what comes back. The line editor, the history and Ctrl-C are here;
// what a line means is decided there.

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
)

type hostedClient struct {
	c  *cliCtx
	at CLIHostEvent // what the session waits for
}

func (h *hostedClient) request(path string, in any) (*http.Response, error) {
	cl, base := h.c.client(0)
	b, _ := json.Marshal(in)
	req, err := http.NewRequest(http.MethodPost, base+path, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Requested-With", "bgprouter")
	resp, err := cl.Do(req)
	if err != nil {
		return nil, apiUnreachable(h.c.api, err)
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, errors.New(strings.TrimSpace(string(msg)))
	}
	return resp, nil
}

// send makes a request and prints its output until the session waits again.
func (h *hostedClient) send(path string, in any) error {
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	done := make(chan struct{})
	defer func() { signal.Stop(sig); close(done) }()
	go func() {
		for {
			select {
			case <-sig:
				if r, err := h.request("/api/cli/interrupt", nil); err == nil {
					r.Body.Close()
				}
			case <-done:
				return
			}
		}
	}()
	resp, err := h.request(path, in)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		var e CLIHostEvent
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		if e.Out != "" {
			fmt.Fprint(h.c.out, e.Out)
		}
		if e.Wait || e.Done {
			h.at = e
			return nil
		}
	}
	return errors.New("the connection to the router daemon was lost")
}

func (h *hostedClient) ask(path, line string) (CLIHostHelp, error) {
	var a CLIHostHelp
	resp, err := h.request(path, CLIHostLine{Line: line})
	if err != nil {
		return a, err
	}
	defer resp.Body.Close()
	return a, json.NewDecoder(resp.Body).Decode(&a)
}

func (h *hostedClient) help(line string) []string {
	a, err := h.ask("/api/cli/help", line)
	if err != nil {
		return []string{"% " + err.Error()}
	}
	return a.Lines
}

func (h *hostedClient) complete(line string) (string, []string) {
	a, err := h.ask("/api/cli/complete", line)
	if err != nil {
		return line, nil
	}
	return a.Line, a.Lines
}

// loop feeds the session from read until it ends. more tells whether input is waiting.
func (h *hostedClient) loop(read func(CLIHostEvent) (string, error), more func() bool) error {
	for eofs := 0; !h.at.Done && eofs < hostedEOFs; {
		l := CLIHostLine{}
		var err error
		if l.Line, err = read(h.at); err != nil {
			l = CLIHostLine{EOF: true}
			eofs++
		} else {
			l.More = more()
		}
		if err := h.send("/api/cli/line", l); err != nil {
			return err
		}
	}
	return nil
}

// runAttached is the CLI program of a hosted user: commands of -c, a terminal or a pipe.
func (c *cliCtx) runAttached(cmds []string) int {
	h := &hostedClient{c: c}
	end := func(err error) int {
		if err != nil {
			fmt.Fprintf(c.out, "%% %v\n", err)
			return 1
		}
		if h.at.Failed {
			return 1
		}
		return 0
	}
	if len(cmds) > 0 {
		if err := h.send("/api/cli/open", CLIHostOpen{}); err != nil {
			return end(err)
		}
		return end(h.loop(func(CLIHostEvent) (string, error) {
			if len(cmds) == 0 {
				return "", io.EOF
			}
			l := cmds[0]
			cmds = cmds[1:]
			return l, nil
		}, func() bool { return len(cmds) > 0 }))
	}
	fd := int(os.Stdin.Fd())
	restore, err := makeRaw(fd)
	if err != nil { // piped input
		sc := bufio.NewScanner(os.Stdin)
		sc.Buffer(nil, hostedMaxLine)
		if err := h.send("/api/cli/open", CLIHostOpen{}); err != nil {
			return end(err)
		}
		return end(h.loop(func(CLIHostEvent) (string, error) {
			if !sc.Scan() {
				return "", io.EOF
			}
			return sc.Text(), nil
		}, func() bool { return true }))
	}
	restore()
	fmt.Fprint(c.out, "\nbgprouter CLI. Type '?' for help, Tab to complete.\n\n")
	c.idle, c.restore = c.startSession(), restore
	var last atomic.Int64
	last.Store(sinceStart(time.Now()))
	idleWatch(&last, c.idle, c.out, c.restore)
	ed := newLineEditor(activityReader{os.Stdin, &last}, c.out)
	ed.raw = func() (func(), error) { return makeRaw(fd) }
	ed.width = func() int { return termWidth(int(os.Stdout.Fd())) }
	c.remote = h
	c.attachEditor(ed, &cliNode{})
	if home, err := os.UserHomeDir(); err == nil {
		ed.loadHistory(filepath.Join(home, ".bgprouter_history"))
	}
	if err := h.send("/api/cli/open", CLIHostOpen{}); err != nil {
		return end(err)
	}
	err = h.loop(h.terminal(ed), func() bool { return ed.in.Buffered() > 0 })
	if err != nil {
		return end(err)
	}
	return 0
}

// terminal reads the session's lines from the editor, passwords without showing them.
func (h *hostedClient) terminal(ed *lineEditor) func(CLIHostEvent) (string, error) {
	return func(at CLIHostEvent) (string, error) {
		if at.Secret {
			return ed.readSecret(at.Prompt)
		}
		return ed.ReadLine(at.Prompt)
	}
}

// enterView is "enable view NAME" of an unrestricted user: the view is a session in the
// daemon, and leaving it returns here.
func (c *cliCtx) enterView(name string) error {
	if c.priv > 0 && c.priv < privAdmin {
		return nil // a read-only user without roles: as enable
	}
	if c.readLine == nil {
		return errors.New("% No terminal input")
	}
	h := &hostedClient{c: c}
	if err := h.send("/api/cli/open", CLIHostOpen{View: name}); err != nil {
		return err
	}
	c.remote = h
	defer func() { c.remote = nil }()
	more := func() bool { return c.pending != nil && c.pending() }
	err := h.loop(func(at CLIHostEvent) (string, error) {
		if at.Secret && c.editor != nil {
			return c.editor.readSecret(at.Prompt)
		}
		if c.editor == nil {
			at.Prompt = ""
		}
		return c.readLine(at.Prompt)
	}, more)
	if err == nil && h.at.Failed {
		return errAnswered // already told
	}
	return err
}

// readSecret reads a line without showing it or keeping it in the history.
func (e *lineEditor) readSecret(prompt string) (string, error) {
	if e.raw != nil {
		restore, err := e.raw()
		if err != nil {
			return "", err
		}
		defer restore()
	}
	e.write(prompt)
	var buf []rune
	for {
		r, _, err := e.in.ReadRune()
		if err != nil {
			return "", err
		}
		switch r {
		case '\r', '\n':
			e.write("\r\n")
			return string(buf), nil
		case 3, 4: // Ctrl-C, Ctrl-D
			e.write("\r\n")
			return "", nil
		case 8, 127:
			if len(buf) > 0 {
				buf = buf[:len(buf)-1]
			}
		case 21: // Ctrl-U
			buf = nil
		default:
			if r >= ' ' {
				buf = append(buf, r)
			}
		}
	}
}

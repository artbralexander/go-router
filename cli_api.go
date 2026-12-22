package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ============================================================================
// "api get PATH" and "api post PATH": the HTTP API through the CLI, for tools that reach
// the router over SSH (docs/automation.md):
//
//	ssh admin@router 'api get /api/bgp/neighbors'
//	ssh admin@router 'api post /api/config/merge?check=1' < lines.cfg
//
// The request is one of the CLI session: its privilege level, AAA authorization and
// accounting apply. It reaches exactly what a web login reaches: the daemon treats it as
// a remote request (hdrRemote). Lines to merge are authorized one by one when AAA
// authorizes commands, as if they were typed.
// ============================================================================

// hdrRemote makes the daemon treat a request on the local socket as one from the web
// listener.
const hdrRemote = "X-Bgprouter-Remote"

// errAnswered fails a command that has printed all there is to say.
var errAnswered = errors.New("the router refused the request")

func apiNode() *cliNode {
	path := func(method string) *cliNode {
		return param("PATH", "Endpoint, such as /api/bgp/neighbors; /api/openapi.json lists them all").do(func(c *cliCtx, a []string) error {
			return c.apiRequest(method, a[len(a)-1])
		})
	}
	return kw("api", "Send one request to the HTTP API and print the answer (for tools)",
		kw("get", "Read data", path(http.MethodGet)),
		kw("post", "Change something; the body comes from standard input", path(http.MethodPost)))
}

func (c *cliCtx) apiRequest(method, path string) error {
	if !strings.HasPrefix(path, "/api/") {
		return errors.New("give a path that starts with /api/")
	}
	var body string
	bare, _, _ := strings.Cut(path, "?")
	if method == http.MethodPost && apiTakesBody(bare) {
		if c.body == nil {
			return errors.New(`the body is read from standard input: ssh ROUTER "api post PATH" < FILE`)
		}
		b, err := io.ReadAll(io.LimitReader(c.body, 1<<20+1))
		if err != nil {
			return err
		}
		body = string(b)
	}
	if bare == "/api/config/merge" && cliAAA.check.Load() && cliAAA.id.Load() != nil {
		for _, l := range mergeLines(strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n")) {
			// a "?" at the end asks for help in the CLI (aaaConfigLine lets it through); here it is text
			ok := !strings.HasSuffix(l, "?") || c.aaaAuthorize(l, "config") == nil
			if !ok || !c.aaaConfigLine(l) {
				return errAuthorization
			}
		}
	}
	cl, base := apiClient(c.api, 5*time.Minute)
	req, err := http.NewRequest(method, base+path, strings.NewReader(body))
	if err != nil {
		return err
	}
	c.identify(req)
	req.Header.Set("X-Requested-With", "bgprouter")
	req.Header.Set(hdrRemote, "1")
	req.Header.Set("Content-Type", "text/plain")
	resp, err := cl.Do(req)
	if err != nil {
		return apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 && !json.Valid(b) {
		// always JSON on an error, with the status: a tool needs no second format
		b, _ = json.Marshal(map[string]any{"ok": false, "status": resp.StatusCode, "error": strings.TrimSpace(string(b))})
	}
	fmt.Fprintf(c.out, "%s\n", strings.TrimRight(string(b), "\n"))
	if resp.StatusCode >= 300 {
		return errAnswered
	}
	return nil
}

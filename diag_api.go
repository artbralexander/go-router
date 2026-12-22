package main

// The diagnostics endpoints. Everything that sends packets, captures them, changes log
// levels or collects the support archive answers on the local API socket only (the
// CLI on the router), never on the web listener.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
)

// unlockedAPI marks a handler that runs without the router's state lock (stateMu). The
// probes and the support archive run for minutes; under the read lock they made a
// configuration change wait for them, and every other API request wait behind that
// change, so other CLI sessions timed out with "cannot reach router daemon". They read
// only the configuration (cfgMu) and the kernel, never the units' objects; the
// support archive takes its show commands through the API, each under the lock.
type unlockedAPI struct{ http.Handler }

func isUnlockedAPI(h http.Handler) bool { _, ok := h.(unlockedAPI); return ok }

// serveLocked answers a request with the state lock held for reading, but never while it
// waits for the client: the body is read before, and the answer sent after. A client on a
// dead link would otherwise hold back the next configuration change until TCP gives up,
// and every request behind that change with it.
func (r *Router) serveLocked(w http.ResponseWriter, req *http.Request, h http.HandlerFunc) {
	if req.Body != nil && req.Body != http.NoBody {
		body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	out := heldResponse{head: w.Header(), code: http.StatusOK}
	func() {
		r.stateMu.RLock()
		defer r.stateMu.RUnlock()
		h(&out, req)
	}()
	w.WriteHeader(out.code)
	_, _ = w.Write(out.body.Bytes())
}

// heldResponse keeps an answer until the lock it was made under is free.
type heldResponse struct {
	head http.Header
	code int
	body bytes.Buffer
	sent bool
}

func (h *heldResponse) Header() http.Header { return h.head }
func (h *heldResponse) WriteHeader(code int) {
	if !h.sent {
		h.code, h.sent = code, true
	}
}
func (h *heldResponse) Write(b []byte) (int, error) { h.sent = true; return h.body.Write(b) }

func (r *Router) diagEnv() diagEnv {
	return defaultDiagEnv(func() []string {
		var out []string
		for _, v := range r.config().VRFs {
			out = append(out, v.Name)
		}
		return out
	})
}

func (r *Router) diagAPI(mux *http.ServeMux, js func(http.ResponseWriter, any)) {
	diagHandlers(mux, r.diagEnv, js)
	r.techAPI(mux, js)
}

// diagHandlers registers the endpoints; env gives the current VRFs and resolver.
func diagHandlers(mux *http.ServeMux, env func() diagEnv, js func(http.ResponseWriter, any)) {
	local := func(pattern string, h http.HandlerFunc) { mux.Handle(pattern, unlockedAPI{localOnly(h)}) }
	debugAPI(mux, js)
	fwdLookupAPI(mux, func() []string { return env().vrfs() }, js)
	socketsAPI(mux, func() []string { return env().vrfs() }, js)
	captureAPI(mux, js)
	// stream runs a probe whose events go out one per line. A request that is not
	// valid fails with 400 before the stream starts.
	stream := func(w http.ResponseWriter, req *http.Request, body any, run func(ctx context.Context, emit func(any) error) error) {
		if err := decodeDiagBody(req, body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !diagAcquire() {
			http.Error(w, "too many diagnostics running, try again later", http.StatusTooManyRequests)
			return
		}
		defer diagRelease()
		var s *diagStream
		err := run(req.Context(), func(v any) error {
			if s == nil {
				s = newDiagStream(w)
			}
			return s.send(v)
		})
		if err != nil && s == nil {
			code := http.StatusBadRequest
			if errors.Is(err, context.Canceled) {
				return
			}
			http.Error(w, err.Error(), code)
			return
		}
		if err != nil {
			_ = s.send(map[string]string{"type": "error", "error": err.Error()})
		}
	}
	local("POST /api/diag/ping", func(w http.ResponseWriter, req *http.Request) {
		var p pingReq
		stream(w, req, &p, func(ctx context.Context, emit func(any) error) error {
			return runPing(ctx, env(), p, func(e pingEvent) error { return emit(e) })
		})
	})
	local("POST /api/diag/traceroute", func(w http.ResponseWriter, req *http.Request) {
		var t traceReq
		stream(w, req, &t, func(ctx context.Context, emit func(any) error) error {
			return runTraceroute(ctx, env(), t, func(e traceEvent) error { return emit(e) })
		})
	})
	local("POST /api/diag/mtr", func(w http.ResponseWriter, req *http.Request) {
		var m mtrReq
		stream(w, req, &m, func(ctx context.Context, emit func(any) error) error {
			return runMTR(ctx, env(), m, func(e mtrEvent) error { return emit(e) })
		})
	})
	local("POST /api/diag/tcp", func(w http.ResponseWriter, req *http.Request) {
		var t tcpTestReq
		if err := decodeDiagBody(req, &t); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res, err := runTCPTest(req.Context(), env(), t)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = newDiagStream(w).send(res) // one line, as the CLI reads it
	})
}

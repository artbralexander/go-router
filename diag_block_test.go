package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// silentICMP is a socket toward a target that never answers: ReadFrom waits for its
// deadline, as a real socket does.
type silentICMP struct {
	mu       sync.Mutex
	deadline time.Time
	wake     chan struct{}
	closed   chan struct{}
	once     sync.Once
}

func newSilentICMP() *silentICMP {
	return &silentICMP{wake: make(chan struct{}, 1), closed: make(chan struct{})}
}

func (s *silentICMP) WriteTo([]byte, netip.Addr) error { return nil }
func (s *silentICMP) SetTTL(int) error                 { return nil }
func (s *silentICMP) Close() error                     { s.once.Do(func() { close(s.closed) }); return nil }
func (s *silentICMP) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.deadline = t
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
	return nil
}

func (s *silentICMP) ReadFrom([]byte) (int, netip.Addr, error) {
	for {
		s.mu.Lock()
		d := time.Until(s.deadline)
		s.mu.Unlock()
		if d <= 0 {
			return 0, netip.Addr{}, os.ErrDeadlineExceeded
		}
		select {
		case <-time.After(d):
		case <-s.wake:
		}
	}
}

type silentUDP struct{}

func (silentUDP) WriteTo([]byte, netip.AddrPort) error { return nil }
func (silentUDP) LocalPort() uint16                    { return 40000 }
func (silentUDP) SetTTL(int) error                     { return nil }
func (silentUDP) Close() error                         { return nil }

// A traceroute to a target that never answers runs for minutes. Meanwhile a
// configuration change and other sessions' requests must go through, and the trace
// must stop when its client goes away (production bug: other CLI sessions got
// "cannot reach router daemon" until the traceroute ended).
func TestDiagLongProbeDoesNotBlockAPI(t *testing.T) {
	for _, path := range []string{"/api/diag/traceroute", "/api/diag/mtr", "/api/diag/ping"} {
		t.Run(strings.TrimPrefix(path, "/api/diag/"), func(t *testing.T) {
			sock := newSilentICMP()
			oi, ou := openDiagICMP, openDiagUDP
			t.Cleanup(func() { openDiagICMP, openDiagUDP = oi, ou })
			opened := make(chan struct{}, 1)
			openDiagICMP = func(context.Context, diagSockOpts) (diagICMPConn, error) {
				opened <- struct{}{}
				return sock, nil
			}
			openDiagUDP = func(context.Context, diagSockOpts) (diagUDPConn, error) { return silentUDP{}, nil }

			r := &Router{cfg: &Config{}}
			srv := httptest.NewUnstartedServer(r.apiHandler())
			srv.Config.ConnContext = markAPISocket
			srv.Start()
			t.Cleanup(srv.Close)

			body := `{"dest":"192.0.2.99","numeric":true,"timeout":3600}`
			switch path {
			case "/api/diag/ping":
				body = `{"dest":"192.0.2.99","repeat":1000,"timeout":3600}`
			case "/api/diag/mtr":
				body = `{"dest":"192.0.2.99","numeric":true,"timeout":60}`
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+path, strings.NewReader(body))
			req.Header.Set("X-Requested-With", "bgprouter")
			done := make(chan error, 1)
			go func() {
				resp, err := http.DefaultClient.Do(req)
				if err == nil {
					_, err = resp.Body.Read(make([]byte, 1<<16)) // the start line
					for err == nil {
						_, err = resp.Body.Read(make([]byte, 1<<16))
					}
					resp.Body.Close()
				}
				done <- err
			}()
			select {
			case <-opened:
			case <-time.After(5 * time.Second):
				t.Fatal("the probe never started")
			}

			// a configuration change (applyConfig takes the write lock) ...
			changed := make(chan struct{})
			go func() {
				r.stateMu.Lock()
				r.stateMu.Unlock()
				close(changed)
			}()
			select {
			case <-changed:
			case <-time.After(3 * time.Second):
				t.Fatal("a configuration change waits for the running probe")
			}
			// ... and another session's request answer while the probe runs
			got := make(chan int, 1)
			go func() {
				resp, err := http.Get(srv.URL + "/api/isis")
				if err != nil {
					got <- -1
					return
				}
				resp.Body.Close()
				got <- resp.StatusCode
			}()
			select {
			case code := <-got:
				if code != http.StatusNotFound {
					t.Errorf("other request: %d", code)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("another request waits for the running probe")
			}
			select {
			case err := <-done:
				t.Fatalf("the probe ended early: %v", err)
			default:
			}

			// the client goes away: the probe stops and closes its socket
			cancel()
			select {
			case <-sock.closed:
			case <-time.After(5 * time.Second):
				t.Fatal("the probe kept running after its client left")
			}
			<-done
		})
	}
}

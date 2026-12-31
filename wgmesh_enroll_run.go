package main

// The sockets, the clock and the disk of enrollment (wgmesh_enroll.go has the protocol). One
// goroutine per mesh; it keeps no neighbor, so it may wait for the kernel and the disk.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"
)

const enrollSaveEvery = 5 * time.Second

// enrollSockets says which sockets the configuration of now needs.
type enrollSockets struct {
	port   int    // an anchor's enrollment port, 0: none
	client bool   // there are anchors to ask
	vrf    string // the underlay VRF
}

type enrollRunner struct {
	e    *wgEnroll
	path string // state file

	mu   sync.Mutex
	want enrollSockets
	err  string // why the port is not open

	port   int
	binder *vrfBinder

	cmu    sync.Mutex // the client's socket; taken with the engine's lock held
	conn   *net.UDPConn
	device string
	index  int
}

func newEnrollRunner(e *wgEnroll, path string) *enrollRunner {
	r := &enrollRunner{e: e, path: path}
	e.ask = r.ask
	e.send = func(to enrollFrom, msg []byte) {
		if reply, ok := to.Via.(func([]byte)); ok {
			reply(msg)
		}
	}
	e.reserve = r.save
	return r
}

func (r *enrollRunner) load(now time.Time) {
	data, err := os.ReadFile(r.path)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	f := &enrollFile{}
	if err == nil {
		err = json.Unmarshal(data, f)
	}
	if err != nil {
		// nothing in it is needed to work: sites enroll again
		slog.Warn("wireguard mesh: the enrollment state is ignored", "file", r.path, "err", err)
		return
	}
	r.e.load(f, now)
}

func (r *enrollRunner) save(f *enrollFile) error {
	data, err := json.Marshal(f)
	if err != nil {
		return err
	}
	return writeFileAtomic(r.path, data)
}

// set changes what the runner listens on; it follows within half a second.
func (r *enrollRunner) set(s enrollSockets) {
	r.mu.Lock()
	r.want = s
	r.mu.Unlock()
}

// problem says why an anchor cannot be reached for enrollment.
func (r *enrollRunner) problem() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.err
}

func (r *enrollRunner) run(ctx context.Context) {
	defer func() {
		if r.binder != nil {
			r.binder.closeAll()
		}
		r.closeClient()
		r.flush()
	}()
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	var synced, saved time.Time
	for {
		now := time.Now()
		r.mu.Lock()
		want := r.want
		r.mu.Unlock()
		if want.port != r.port || now.Sub(synced) > 2*time.Second {
			synced = now
			r.serve(want)
			r.follow(want)
		}
		r.e.tick(now)
		if now.Sub(saved) >= enrollSaveEvery {
			saved = now
			r.flush()
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (r *enrollRunner) flush() {
	if f := r.e.file(false); f != nil {
		if err := r.save(f); err != nil {
			slog.Warn("wireguard mesh: cannot save the enrollment state", "err", err)
			r.e.mu.Lock()
			r.e.dirty = true
			r.e.mu.Unlock()
		}
	}
}

// serve opens or closes the enrollment port: in the underlay VRF, on every address of ours,
// since an answer has to leave from the address that was asked.
func (r *enrollRunner) serve(want enrollSockets) {
	var in svcVRFs
	if want.vrf != "" {
		in = svcVRFs{want.vrf}
	}
	if r.binder != nil && want.port != r.port {
		r.binder.closeAll()
		r.binder = nil
	}
	r.port = want.port
	problem := ""
	if want.port != 0 {
		if r.binder == nil {
			port := want.port
			r.binder = newVRFBinder("wireguard mesh enrollment", in, func(dev string, failed func(error)) (func(), error) {
				return r.listen(dev, port, failed)
			})
		}
		r.binder.set(in)
		if err := r.binder.sync(); err != nil {
			problem = err.Error()
		}
		for _, l := range r.binder.listeners(in) {
			if l.State != "listening" && problem == "" {
				problem = l.State
			}
		}
	}
	r.mu.Lock()
	r.err = problem
	r.mu.Unlock()
}

func (r *enrollRunner) listen(dev string, port int, failed func(error)) (func(), error) {
	conns, err := listenSvc(dev, fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, err
	}
	for _, c := range conns {
		go func() {
			buf := make([]byte, 2048)
			for {
				n, from, err := c.ReadFrom(buf)
				if err != nil {
					if !errors.Is(err, net.ErrClosed) {
						failed(err)
					}
					return
				}
				u, ok := udpSource(from)
				if !ok {
					continue
				}
				a := u.AddrPort()
				r.e.request(enrollFrom{Addr: netip.AddrPortFrom(a.Addr().Unmap(), a.Port()), Via: func(msg []byte) {
					if _, err := c.WriteTo(msg, from); err != nil {
						slog.Debug("wireguard mesh: enrollment answer not sent", "to", from, "err", err)
					}
				}}, buf[:n], time.Now())
			}
		}()
	}
	return func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}, nil
}

// follow closes the client's socket when its VRF changed or was made again; the next request
// opens another.
func (r *enrollRunner) follow(want enrollSockets) {
	idx := 0
	if want.vrf != "" {
		idx = vrfDeviceIndex(want.vrf)
	}
	r.cmu.Lock()
	defer r.cmu.Unlock()
	if r.device != want.vrf || r.index != idx || !want.client {
		r.closeClientLocked()
	}
	r.device, r.index = want.vrf, idx
}

func (r *enrollRunner) closeClient() {
	r.cmu.Lock()
	defer r.cmu.Unlock()
	r.closeClientLocked()
}

func (r *enrollRunner) closeClientLocked() {
	if r.conn != nil {
		_ = r.conn.Close()
		r.conn = nil
	}
}

func (r *enrollRunner) ask(to netip.AddrPort, msg []byte) error {
	r.cmu.Lock()
	defer r.cmu.Unlock()
	if r.conn == nil {
		if r.device != "" && r.index == 0 {
			return fmt.Errorf("vrf %s does not exist", r.device)
		}
		lc := net.ListenConfig{}
		if r.device != "" {
			lc.Control = bindToDevice(r.device)
		}
		pc, err := lc.ListenPacket(context.Background(), "udp", ":0")
		if err != nil {
			return err
		}
		r.conn = pc.(*net.UDPConn)
		go r.receive(r.conn)
	}
	if _, err := r.conn.WriteToUDPAddrPort(msg, to); err != nil {
		r.closeClientLocked()
		return err
	}
	return nil
}

func (r *enrollRunner) receive(c *net.UDPConn) {
	buf := make([]byte, 2048)
	for {
		n, from, err := c.ReadFromUDPAddrPort(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(100 * time.Millisecond) // an ICMP error of an earlier datagram
			continue
		}
		r.e.answer(netip.AddrPortFrom(from.Addr().Unmap(), from.Port()), buf[:n], time.Now())
	}
}

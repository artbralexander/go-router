package main

// VPP binary API client over the socket transport (api.sock). One connection,
// used by one writer at a time: requests are pipelined, up to vppWindow at a
// time, and VPP answers them in order. A dump is followed by a control_ping,
// whose reply marks the end of the details. The codec is in vppapi_msg.go.

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"
)

// vppOp is one request: the message name, its reply, and how to build it.
type vppOp struct {
	Desc  string // for logs and tests: "route add 1001 10.0.0.0/24"
	Msg   string
	Reply string
	Build func(id uint16, client, ctx uint32) []byte
	// Done, if set, gets the reply after its return value when the operation
	// succeeded: the sw_if_index of a created interface, a peer's index.
	Done func(rest []byte)
}

// vppClient is what the dataplane needs from VPP (faked in tests).
type vppClient interface {
	// Batch runs the operations in order and returns one error per operation.
	Batch(ops []vppOp) []error
	DumpRoutes(table uint32, v6 bool) ([]*vppRoute, error)
	DumpMPLS() ([]*vppMPLSRoute, error)
	LCPPairs() ([]vppLCPPair, error)
	WGPeers() ([]vppWGPeerState, error)
	// L2FIB lists a bridge domain's MACs (EVPN: those VPP learned).
	L2FIB(bd uint32) ([]vppL2FIBEntry, error)
	// Neighbors lists the IPv4 and IPv6 neighbours on an interface.
	Neighbors(sw uint32) ([]vppNeigh, error)
	Close() error
}

const (
	vppWindow      = 512
	vppCallTimeout = 60 * time.Second
)

type vppAPI struct {
	mu     sync.Mutex
	conn   net.Conn
	r      *bufio.Reader
	w      *bufio.Writer
	client uint32
	ids    map[string]uint16
	ctx    uint32
}

// dialVPPAPI connects and registers as a client.
func dialVPPAPI(path string) (*vppAPI, error) {
	conn, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return nil, err
	}
	a := &vppAPI{conn: conn, r: bufio.NewReaderSize(conn, 1<<16), w: bufio.NewWriterSize(conn, 1<<16)}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := vppWriteFrame(a.w, vppSockclntCreate(fmt.Sprintf("bgprouter-%d", os.Getpid()), 1)); err == nil {
		err = a.w.Flush()
	}
	var msg []byte
	if err == nil {
		msg, err = vppReadFrame(a.r)
	}
	if err == nil {
		a.client, a.ids, err = vppParseSockclntCreateReply(msg)
	}
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("vpp api %s: %w", path, err)
	}
	_ = conn.SetDeadline(time.Time{})
	for _, m := range vppMessages {
		if _, ok := a.ids[m]; !ok {
			conn.Close()
			return nil, fmt.Errorf("vpp api: VPP lacks message %s (a different VPP version, or the linux_cp plugin is not loaded)", m)
		}
	}
	return a, nil
}

func (a *vppAPI) next() uint32 {
	a.ctx++
	if a.ctx == 0 {
		a.ctx = 1
	}
	return a.ctx
}

// Batch pipelines the operations, vppWindow at a time.
func (a *vppAPI) Batch(ops []vppOp) []error {
	a.mu.Lock()
	defer a.mu.Unlock()
	errs := make([]error, len(ops))
	for start := 0; start < len(ops); start += vppWindow {
		end := min(start+vppWindow, len(ops))
		if err := a.window(ops[start:end], errs[start:end]); err != nil {
			for i := start; i < len(ops); i++ {
				if errs[i] == nil {
					errs[i] = err
				}
			}
			return errs
		}
	}
	return errs
}

// window sends ops and reads their replies; an error return is a broken connection.
func (a *vppAPI) window(ops []vppOp, errs []error) error {
	_ = a.conn.SetDeadline(time.Now().Add(vppCallTimeout))
	defer a.conn.SetDeadline(time.Time{})
	ctxs := make([]uint32, len(ops))
	for i, op := range ops {
		if a.ids[op.Msg] == 0 || a.ids[op.Reply] == 0 {
			// a plugin VPP did not load: never sent, so no reply to wait for
			errs[i] = fmt.Errorf("VPP lacks message %s (its plugin is not loaded)", op.Msg)
			continue
		}
		ctxs[i] = a.next()
		if err := vppWriteFrame(a.w, op.Build(a.ids[op.Msg], a.client, ctxs[i])); err != nil {
			return err
		}
	}
	if err := a.w.Flush(); err != nil {
		return err
	}
	for i, op := range ops {
		if ctxs[i] == 0 {
			continue
		}
		msg, err := vppReadFrame(a.r)
		if err != nil {
			return err
		}
		id, ctx, rest, err := vppHeader(msg)
		if err != nil {
			return err
		}
		if id != a.ids[op.Reply] || ctx != ctxs[i] {
			return fmt.Errorf("vpp api: %s: unexpected reply (message %d, context %d)", op.Desc, id, ctx)
		}
		errs[i] = vppRetval(rest)
		if errs[i] == nil && op.Done != nil {
			op.Done(rest[4:])
		}
	}
	return nil
}

// dump sends a dump request and a control_ping, and hands each details message to each.
func (a *vppAPI) dump(msg []byte, details string, each func(rest []byte) error) error {
	return a.dumpEnd(msg, details, each, nil)
}

// dumpEnd is dump for a request that also has a reply of its own, given to end.
func (a *vppAPI) dumpEnd(msg []byte, details string, each func(rest []byte) error, end func(id uint16, rest []byte) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	_ = a.conn.SetDeadline(time.Now().Add(vppCallTimeout))
	defer a.conn.SetDeadline(time.Time{})
	ctx := binaryCtx(msg)
	ping := vppRequest(a.ids[vppMsgControlPing], a.client, a.next()).b
	if err := vppWriteFrame(a.w, msg); err != nil {
		return err
	}
	if err := vppWriteFrame(a.w, ping); err != nil {
		return err
	}
	if err := a.w.Flush(); err != nil {
		return err
	}
	pingCtx := binaryCtx(ping)
	var first error
	for {
		m, err := vppReadFrame(a.r)
		if err != nil {
			return err
		}
		id, c, rest, err := vppHeader(m)
		if err != nil {
			return err
		}
		switch {
		case id == a.ids[vppMsgControlPingReply] && c == pingCtx:
			return first
		case id == a.ids[details] && c == ctx:
			if err := each(rest); err != nil && first == nil {
				first = err
			}
		default:
			// the reply of a get-style dump (LCPPairs), or something unsolicited
			if c == ctx && end != nil {
				if err := end(id, rest); err != nil && first == nil {
					first = err
				}
			}
		}
	}
}

// binaryCtx reads the context of a request built by vppRequest.
func binaryCtx(msg []byte) uint32 {
	return uint32(msg[6])<<24 | uint32(msg[7])<<16 | uint32(msg[8])<<8 | uint32(msg[9])
}

func (a *vppAPI) DumpRoutes(table uint32, v6 bool) ([]*vppRoute, error) {
	var out []*vppRoute
	a.mu.Lock()
	msg := vppIPRouteDumpMsg(a.ids[vppMsgIPRouteDump], a.client, a.next(), table, v6)
	a.mu.Unlock()
	err := a.dump(msg, vppMsgIPRouteDetails, func(rest []byte) error {
		r, err := vppParseIPRouteDetails(rest)
		if err == nil {
			out = append(out, r)
		}
		return err
	})
	return out, err
}

func (a *vppAPI) DumpMPLS() ([]*vppMPLSRoute, error) {
	var out []*vppMPLSRoute
	a.mu.Lock()
	msg := vppMPLSRouteDumpMsg(a.ids[vppMsgMPLSRouteDump], a.client, a.next())
	a.mu.Unlock()
	err := a.dump(msg, vppMsgMPLSRouteDetails, func(rest []byte) error {
		r, err := vppParseMPLSRouteDetails(rest)
		if err == nil {
			out = append(out, r)
		}
		return err
	})
	return out, err
}

// LCPPairs lists the linux-cp pairs. VPP sends them in pages: when it has used up
// its time slice, which a busy machine makes happen after a single pair, it
// answers EAGAIN and the cursor to go on from.
func (a *vppAPI) LCPPairs() ([]vppLCPPair, error) {
	var out []vppLCPPair
	for cursor := uint32(0); ; {
		next := vppCursorEnd
		a.mu.Lock()
		msg := vppLCPPairGetMsg(a.ids[vppMsgLCPPairGet], a.client, a.next(), cursor)
		a.mu.Unlock()
		err := a.dumpEnd(msg, vppMsgLCPPairDetails, func(rest []byte) error {
			p, err := vppParseLCPPairDetails(rest)
			if err == nil {
				out = append(out, p)
			}
			return err
		}, func(id uint16, rest []byte) (err error) {
			if id == a.ids[vppMsgLCPPairGetReply] {
				next, err = vppParseLCPPairGetReply(rest)
			}
			return err
		})
		if err != nil || next == vppCursorEnd {
			return out, err
		}
		if next == cursor {
			return out, fmt.Errorf("vpp api: lcp_itf_pair_get makes no progress at cursor %d", cursor)
		}
		cursor = next
	}
}

func (a *vppAPI) WGPeers() ([]vppWGPeerState, error) {
	if a.ids[vppMsgWGPeersDump] == 0 {
		return nil, fmt.Errorf("VPP has no wireguard plugin loaded")
	}
	var out []vppWGPeerState
	a.mu.Lock()
	msg := vppWGPeersDumpMsg(a.ids[vppMsgWGPeersDump], a.client, a.next())
	a.mu.Unlock()
	err := a.dump(msg, vppMsgWGPeersDetails, func(rest []byte) error {
		p, err := vppParseWGPeer(rest)
		if err == nil {
			out = append(out, p)
		}
		return err
	})
	return out, err
}

func (a *vppAPI) L2FIB(bd uint32) ([]vppL2FIBEntry, error) {
	if a.ids[vppMsgL2FIBDump] == 0 {
		return nil, fmt.Errorf("VPP lacks message %s", vppMsgL2FIBDump)
	}
	var out []vppL2FIBEntry
	a.mu.Lock()
	msg := vppL2FIBDumpMsg(a.ids[vppMsgL2FIBDump], a.client, a.next(), bd)
	a.mu.Unlock()
	err := a.dump(msg, vppMsgL2FIBDetails, func(rest []byte) error {
		e, err := vppParseL2FIBDetails(rest)
		if err == nil {
			out = append(out, e)
		}
		return err
	})
	return out, err
}

func (a *vppAPI) Neighbors(sw uint32) ([]vppNeigh, error) {
	if a.ids[vppMsgNeighborDump] == 0 {
		return nil, fmt.Errorf("VPP lacks message %s", vppMsgNeighborDump)
	}
	var out []vppNeigh
	for _, v6 := range []bool{false, true} {
		a.mu.Lock()
		msg := vppNeighborDumpMsg(a.ids[vppMsgNeighborDump], a.client, a.next(), sw, v6)
		a.mu.Unlock()
		if err := a.dump(msg, vppMsgNeighborDetails, func(rest []byte) error {
			n, err := vppParseNeighbor(rest)
			if err == nil {
				out = append(out, n)
			}
			return err
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (a *vppAPI) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if id, ok := a.ids[vppMsgSockclntDelete]; ok {
		e := vppRequest(id, a.client, a.next())
		e.u32(a.client)
		_ = a.conn.SetDeadline(time.Now().Add(time.Second))
		if vppWriteFrame(a.w, e.b) == nil && a.w.Flush() == nil {
			_, _ = vppReadFrame(a.r)
		}
	}
	return a.conn.Close()
}

var errVPPDown = errors.New("vpp is not running")

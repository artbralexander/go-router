package main

import (
	"errors"
	"log/slog"
	"os"
	"sync"
	"time"
)

// The way of Ethernet OAM frames between the classifiers and the daemon: the dummy device
// oam0 (see oam_bpf.go), which exists while a feature uses it, and one packet socket on
// it. What a port refuses (port access control, MACsec) never gets here, and a frame that
// was caught is not seen by the bridge, which no socket on the port itself could do.

const (
	oamDevName  = "oam0"
	oamDevAlias = "bgprouter:oam"
)

// oamIO is the kernel: the device and its socket.
type oamIO interface {
	Index() int // of the device
	// Send gives a frame to a port; mark says which way (oam_bpf.go)
	Send(ifindex, mark int, frame []byte) error
	// Recv returns the length and when the frame arrived
	Recv(buf []byte) (int, time.Time, error)
	Close() error // and the device goes
}

type oamUser struct {
	port string
	vid  int
	fn   func(dir int, frame []byte, stamp time.Time)
}

type oamDevice struct {
	open func() (oamIO, error)

	mu    sync.Mutex
	io    oamIO
	users int
	slots map[int]*oamUser
	free  int // where to look for a free slot
	stop  chan struct{}
}

var oamDev = &oamDevice{open: openOAM}

// acquire makes the device if it does not exist. Every successful call needs a release.
func (d *oamDevice) acquire() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.io == nil {
		if err := d.start(); err != nil {
			return err
		}
	}
	d.users++
	return nil
}

func (d *oamDevice) start() error {
	io, err := d.open()
	if err != nil {
		return err
	}
	d.io, d.stop = io, make(chan struct{})
	if d.slots == nil {
		d.slots = map[int]*oamUser{}
	}
	go d.read(io, d.stop)
	return nil
}

func (d *oamDevice) release() {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.users--; d.users == 0 && d.io != nil {
		close(d.stop)
		_ = d.io.Close()
		d.io = nil
	}
}

// index is the interface index of the device, which the classifiers send to. It makes the
// device again if somebody removed it; 0 is that this failed.
func (d *oamDevice) index() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.io != nil {
		if i := d.io.Index(); i != 0 {
			return i
		}
		slog.Warn("ethernet oam: the device " + oamDevName + " is gone, making it again")
		close(d.stop)
		_ = d.io.Close()
		d.io = nil
	}
	if d.users == 0 {
		return 0
	}
	if err := d.start(); err != nil {
		slog.Warn("ethernet oam: cannot make the device "+oamDevName, "err", err)
		return 0
	}
	return d.io.Index()
}

// slot gives a port and VLAN a number, under which fn gets the frames caught there.
func (d *oamDevice) slot(port string, vid int, fn func(dir int, frame []byte, stamp time.Time)) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for range oamSlots {
		n := d.free
		d.free = (d.free + 1) % oamSlots
		if d.slots[n] == nil {
			if d.slots == nil {
				d.slots = map[int]*oamUser{}
			}
			d.slots[n] = &oamUser{port, vid, fn}
			return n, nil
		}
	}
	return 0, errors.New("too many ports and VLANs with Ethernet OAM")
}

func (d *oamDevice) drop(n int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.slots, n)
}

func (d *oamDevice) send(ifindex, mark int, frame []byte) error {
	d.mu.Lock()
	io := d.io
	d.mu.Unlock()
	if io == nil {
		return errors.New("no device " + oamDevName)
	}
	return io.Send(ifindex, mark, frame)
}

func (d *oamDevice) read(io oamIO, stop chan struct{}) {
	buf := make([]byte, oamMaxPDU+18)
	for {
		n, stamp, err := io.Recv(buf)
		select {
		case <-stop:
			return
		default:
		}
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return
			}
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
			}
			continue
		}
		d.receive(buf[:n], stamp)
	}
}

func (d *oamDevice) receive(f []byte, stamp time.Time) {
	if len(f) < 18 {
		return
	}
	n, dir, ok := oamSlotOf(uint16(f[12])<<8 | uint16(f[13]))
	if !ok {
		return
	}
	d.mu.Lock()
	u := d.slots[n]
	d.mu.Unlock()
	if u != nil {
		u.fn(dir, f, stamp)
	}
}

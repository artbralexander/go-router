package main

import (
	"errors"
	"fmt"
	"net"
	"syscall"
	"time"
)

// setKernelHostname is sethostname(2): the name the kernel, syslog and the shell use.
func setKernelHostname(h string) error { return syscall.Sethostname([]byte(h)) }

// kernelClock disciplines CLOCK_REALTIME with settimeofday and adjtimex.
type kernelClock struct{}

func newKernelClock() clockControl { return kernelClock{} }

const (
	adjOffsetSingleshot = 0x8001 // ADJ_OFFSET_SINGLESHOT: old-style adjtime, slewed at 500 ppm
	adjMaxError         = 0x0004
	adjEstError         = 0x0008
	adjStatus           = 0x0010
	timeError           = 5 // TIME_ERROR: the clock is not synchronised
)

func clockErr(err error) error {
	if errors.Is(err, syscall.EPERM) {
		return fmt.Errorf("the clock cannot be set: %w (the router needs CAP_SYS_TIME)", err)
	}
	return err
}

func (kernelClock) Step(d time.Duration) error {
	tv := syscall.NsecToTimeval(time.Now().Add(d).UnixNano())
	return clockErr(syscall.Settimeofday(&tv))
}

func (kernelClock) Slew(d time.Duration) error {
	tx := syscall.Timex{Modes: adjOffsetSingleshot, Offset: d.Microseconds()}
	_, err := syscall.Adjtimex(&tx)
	return clockErr(err)
}

func (kernelClock) Synced(maxErr, estErr time.Duration) error {
	// clearing STA_UNSYNC also lets the kernel copy the time to the hardware clock
	// every 11 minutes, so the router boots with a good time next time
	tx := syscall.Timex{Modes: adjStatus | adjMaxError | adjEstError, Status: 0,
		Maxerror: maxErr.Microseconds(), Esterror: estErr.Microseconds()}
	_, err := syscall.Adjtimex(&tx)
	return clockErr(err)
}

// kernelClockState reads the kernel's view: synchronised, and the estimated error.
func kernelClockState() (synced bool, estErr time.Duration, ok bool) {
	var tx syscall.Timex
	state, err := syscall.Adjtimex(&tx)
	if err != nil {
		return false, 0, false
	}
	return state != timeError, time.Duration(tx.Esterror) * time.Microsecond, true
}

// setSystemClock is "clock set": a step to the given time.
func setSystemClock(t time.Time) error {
	tv := syscall.NsecToTimeval(t.UnixNano())
	return clockErr(syscall.Settimeofday(&tv))
}

// diskUsage is statfs(2): total, free and available-to-users bytes.
func diskUsage(dir string) (size, free, avail uint64, ok bool) {
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) != nil {
		return 0, 0, 0, false
	}
	bs := uint64(st.Bsize)
	return st.Blocks * bs, st.Bfree * bs, st.Bavail * bs, true
}

// peerUID is the user ID of the process at the other end of a Unix socket.
func peerUID(c net.Conn) int {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return -1
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return -1
	}
	uid := -1
	_ = raw.Control(func(fd uintptr) {
		if cred, err := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED); err == nil {
			uid = int(cred.Uid)
		}
	})
	return uid
}

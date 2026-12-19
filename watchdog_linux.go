package main

import (
	"bytes"
	"os"
	"syscall"
	"unsafe"
)

// Linux watchdog API (include/uapi/linux/watchdog.h).
const (
	wdiocGetSupport = 0x80285700 // _IOR('W', 0, struct watchdog_info)
	wdiocKeepalive  = 0x80045705 // _IOR('W', 5, int)
	wdiocSetTimeout = 0xc0045706 // _IOWR('W', 6, int)
	wdiocGetTimeout = 0x80045707 // _IOR('W', 7, int)
)

type linuxWatchdog struct{ f *os.File }

func openWatchdogDevice(path string) (wdDevice, error) {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	return &linuxWatchdog{f: f}, nil
}

func (w *linuxWatchdog) ioctl(req uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, w.f.Fd(), req, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

func (w *linuxWatchdog) keepalive() error {
	var dummy int32
	if err := w.ioctl(wdiocKeepalive, unsafe.Pointer(&dummy)); err != nil {
		// drivers without the ioctl take any write
		_, werr := w.f.Write([]byte{0})
		return werr
	}
	return nil
}

func (w *linuxWatchdog) setTimeout(sec int) (int, error) {
	v := int32(sec)
	err := w.ioctl(wdiocSetTimeout, unsafe.Pointer(&v))
	if err != nil {
		return 0, err
	}
	return int(v), nil
}

func (w *linuxWatchdog) timeout() (int, error) {
	var v int32
	err := w.ioctl(wdiocGetTimeout, unsafe.Pointer(&v))
	return int(v), err
}

func (w *linuxWatchdog) identity() string {
	var info struct {
		Options, Firmware uint32
		Identity          [32]byte
	}
	if w.ioctl(wdiocGetSupport, unsafe.Pointer(&info)) != nil {
		return ""
	}
	return string(bytes.TrimRight(info.Identity[:], "\x00"))
}

func (w *linuxWatchdog) magicClose() error {
	_, err := w.f.Write([]byte("V"))
	if cerr := w.f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (w *linuxWatchdog) close() error { return w.f.Close() }

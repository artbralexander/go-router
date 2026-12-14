package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	tunSetIff = 0x400454ca // TUNSETIFF
	iffTUN    = 0x0001
	iffNoPI   = 0x1000
)

// openTUNDevice creates a TUN device that carries bare IP packets. It goes away
// when the file is closed, or when the router exits.
func openTUNDevice(name string) (io.ReadWriteCloser, error) {
	fd, err := openWithModule(func() (int, error) {
		return syscall.Open("/dev/net/tun", syscall.O_RDWR|syscall.O_CLOEXEC, 0)
	}, func() {
		// a kernel that has TUN as a module (the VM image's) does not load it by itself
		_ = exec.Command("modprobe", "tun").Run()
		if _, err := os.Stat("/dev/net/tun"); os.IsNotExist(err) {
			// no devtmpfs entry, as in a minimal /dev: the device is misc 10:200
			_ = os.MkdirAll("/dev/net", 0o755)
			_ = syscall.Mknod("/dev/net/tun", syscall.S_IFCHR|0o666, 10<<8|200)
		}
	})
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	var ifr [40]byte
	copy(ifr[:15], name)
	*(*uint16)(unsafe.Pointer(&ifr[16])) = iffTUN | iffNoPI
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), tunSetIff, uintptr(unsafe.Pointer(&ifr[0]))); e != 0 {
		syscall.Close(fd)
		return nil, fmt.Errorf("create TUN device %s: %w", name, e)
	}
	// non-blocking, so the runtime poller serves it and Close ends a pending Read
	if err := syscall.SetNonblock(fd, true); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	return os.NewFile(uintptr(fd), "/dev/net/tun:"+name), nil
}

// nat64LinkOK reports whether a device is up and in its VRF.
func nat64LinkOK(dev, vrf string) bool {
	b, err := os.ReadFile("/sys/class/net/" + dev + "/flags")
	if err != nil {
		return false
	}
	flags, err := strconv.ParseUint(strings.TrimSpace(string(b)), 0, 32)
	if err != nil || flags&syscall.IFF_UP == 0 {
		return false
	}
	master, _ := os.Readlink("/sys/class/net/" + dev + "/master")
	return filepath.Base(master) == vrf || master == "" && vrf == ""
}

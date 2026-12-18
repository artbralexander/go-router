//go:build linux

package main

import (
	"runtime"
	"syscall"
	"unsafe"
)

const siocEthtool = 0x8946

// ethtoolIoctl runs one SIOCETHTOOL request on an interface; data is the request and
// receives the reply.
func ethtoolIoctl(name string, data []byte) error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	// struct ifreq: the name, then a pointer to the ethtool structure
	var ifr struct {
		name [16]byte
		data unsafe.Pointer
		_    [16]byte
	}
	copy(ifr.name[:15], name)
	ifr.data = unsafe.Pointer(&data[0])
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocEthtool, uintptr(unsafe.Pointer(&ifr)))
	runtime.KeepAlive(data)
	if errno != 0 {
		return errno
	}
	return nil
}

func ethtoolGet(name string) (ethSettings, error) {
	b := ethtoolGetRequest()
	if err := ethtoolIoctl(name, b); err != nil {
		return ethSettings{}, err
	}
	return decodeEthtoolCmd(b)
}

func ethtoolSet(name string, s ethSettings) error {
	b := s.encode()
	return ethtoolIoctl(name, b)
}

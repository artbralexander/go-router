package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
)

// liveUDPFDOf is liveFDOf for a socket of IKE.
func liveUDPFDOf(pc net.PacketConn) (int, error) {
	s, ok := pc.(*svcConn)
	if !ok {
		return -1, errors.New("not a UDP socket")
	}
	f, err := s.File()
	if err != nil {
		return -1, err
	}
	defer f.Close()
	return syscall.Dup(int(f.Fd()))
}

// liveUDPOf is the socket again, with all its options: among them the one by which the
// kernel takes ESP out of its datagrams, which must not stop for a moment.
func liveUDPOf(fd int, v6 bool, dev string) (net.PacketConn, error) {
	if fd < 3 {
		return nil, errors.New("no socket")
	}
	syscall.CloseOnExec(fd)
	if dev != "" { // the VRF's device may have been made again since
		if err := syscall.BindToDevice(fd, dev); err != nil {
			return nil, err
		}
	}
	f := os.NewFile(uintptr(fd), "ike")
	pc, err := net.FilePacketConn(f)
	if err != nil {
		return nil, err
	}
	u, ok := pc.(*net.UDPConn)
	if !ok {
		pc.Close()
		return nil, fmt.Errorf("descriptor %d is not a UDP socket", fd)
	}
	f.Close()
	return &svcConn{UDPConn: u, v6: v6, dev: dev}, nil
}

// seedCryptoMaps notes the policies of crypto maps that the kernel has: SetCryptoMaps
// writes those it wants over them, and then removes the others.
func (k *linuxXFRM) seedCryptoMaps() error {
	msgs, err := k.nl.dump(xfrmGetPolicy, nil)
	if err != nil {
		return err
	}
	if k.maps == nil {
		k.maps = map[string][]byte{}
	}
	for _, m := range msgs {
		if id, ok := ownCMapPolicy(m.Data); ok {
			k.maps[string(append([]byte{id[60]}, id[:xfrmSelectorLen]...))] = nil
		}
	}
	return nil
}

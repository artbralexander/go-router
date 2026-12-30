package main

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
)

// wgOS is what the mesh worker asks and orders of the system beside the WireGuard devices
// themselves (wgDataplane). The tests have a system of their own that can fail (wgFakeOS).
type wgOS interface {
	open() (wgDataplane, error)
	// run runs a program (ip, nft) with a time limit.
	run(input, name string, args ...string) error
	link(index int) (*net.Interface, error)
	master(name string) string
	addresses(name string) []netip.Addr
	addAddress(name string, p netip.Prefix) error
	// save replaces a file: all of it is on the disk, or the old one still is.
	save(path string, data []byte) error
}

type wgSystem struct{}

func (wgSystem) open() (wgDataplane, error) { return newWGKernel() }
func (wgSystem) run(input, name string, args ...string) error {
	return meshCommand(input, name, args...)
}
func (wgSystem) link(index int) (*net.Interface, error)       { return net.InterfaceByIndex(index) }
func (wgSystem) master(name string) string                    { return ifaceMaster(name) }
func (wgSystem) addresses(name string) []netip.Addr           { return meshInterfaceAddresses(name) }
func (wgSystem) addAddress(name string, p netip.Prefix) error { return addrReplace(name, p, 0, 0) }
func (wgSystem) save(path string, data []byte) error {
	err := writeFileAtomic(path, data)
	// the name of the temporary file is another one each time: it would make every
	// failure a new one
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return fmt.Errorf("%s: %w", pe.Op, pe.Err)
	}
	return err
}

func (w *wgWorker) sys() wgOS {
	if w.os == nil {
		w.os = wgSystem{}
	}
	return w.os
}

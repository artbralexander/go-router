package main

import (
	"crypto/sha256"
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
	dropAddress(name string, p netip.Prefix) error
	// elsewhere reports whether an interface of the global table other than wg-ctl has an address.
	elsewhere(id netip.Addr) (bool, error)
	// fenceMark stands for the rules in the table inet bgprouter_wg: it changes with each
	// change of them, and is "" when there are none.
	fenceMark() (string, error)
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
func (wgSystem) fenceMark() (string, error)                   { return wgFenceMark() }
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

const (
	nftMsgGetRule = nfnlSubsysNFT<<8 | 7
	nftaRuleTable = 1
	wgFenceTable  = "bgprouter_wg"
	nlmFDumpIntr  = 0x10 // the kernel's answer is of more than one state
)

// wgFenceQuery is the body of NFT_MSG_GETRULE for the rules of our table.
func wgFenceQuery() []byte {
	return rtattr([]byte{nftFamilies["inet"], 0, 0, 0}, nftaRuleTable, append([]byte(wgFenceTable), 0))
}

// wgRulesMark sums up the answers: the rules, with their handles and chains.
// The header is left out, since it carries the generation of the whole ruleset. A kernel
// that does not know the filter answers with the rules of all tables.
func wgRulesMark(rules [][]byte) (string, error) {
	h, n := sha256.New(), 0
	for _, r := range rules {
		if len(r) < 4 {
			return "", errors.New("nftables rule truncated")
		}
		attrs, err := nlAttrList(r[4:])
		if err != nil {
			return "", err
		}
		for _, a := range attrs {
			if a.Type == nftaRuleTable && string(a.Data) == wgFenceTable+"\x00" {
				h.Write(r[4:])
				n++
			}
		}
	}
	if n == 0 {
		return "", nil
	}
	return fmt.Sprintf("%d %x", n, h.Sum(nil)), nil
}

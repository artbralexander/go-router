//go:build linux

package main

// The ctnetlink socket side of the connection tracking API (ct_msg.go): list,
// filter and delete conntrack entries, and read the table's size.

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const netlinkNetfilter = 12

// conntrackDump lists the entries of one family ("" for both).
func conntrackDump(family string) ([]CTEntry, error) {
	s, err := newNLSockProto(netlinkNetfilter)
	if err != nil {
		return nil, err
	}
	defer s.Close()
	fams := []byte{syscall.AF_INET, syscall.AF_INET6}
	switch family {
	case "ipv4":
		fams = fams[:1]
	case "ipv6":
		fams = fams[1:]
	}
	var out []CTEntry
	for _, fam := range fams {
		msgs, err := s.dump(ctMsgGet, []byte{fam, 0, 0, 0})
		if err != nil {
			return nil, fmt.Errorf("conntrack dump: %w", err)
		}
		for _, m := range msgs {
			if e, err := parseCTEntry(m.Data); err == nil {
				out = append(out, e)
			}
		}
	}
	return out, nil
}

// conntrackList lists the entries a filter selects.
func conntrackList(f CTFilter) ([]CTEntry, error) {
	es, err := conntrackDump(f.Family)
	if err != nil {
		return nil, err
	}
	return ctFilterEntries(es, f), nil
}

// conntrackDelete deletes the entries a filter selects and returns how many it
// deleted. An entry that is gone by the time it is deleted is not an error.
func conntrackDelete(f CTFilter) (int, error) {
	es, err := conntrackList(f)
	if err != nil {
		return 0, err
	}
	s, err := newNLSockProto(netlinkNetfilter)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	n := 0
	var errs []error
	for _, e := range es {
		switch err := s.request(ctMsgDelete, 0, encodeCTDelete(e)); {
		case err == nil:
			n++
		case errors.Is(err, syscall.ENOENT):
		default:
			if len(errs) < 3 {
				errs = append(errs, fmt.Errorf("%s %s: %w", e.Proto, e.Original, err))
			}
		}
	}
	return n, errors.Join(errs...)
}

// conntrackLimits reads the table's current size and limit.
func conntrackLimits() (count, max int) {
	read := func(name string) int {
		b, err := os.ReadFile("/proc/sys/net/netfilter/" + name)
		if err != nil {
			return -1
		}
		n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
		return n
	}
	return read("nf_conntrack_count"), read("nf_conntrack_max")
}

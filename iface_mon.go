package main

import (
	"encoding/binary"
	"strings"
)

// parseLinkEvent decodes an rtnetlink link message: struct ifinfomsg, then attributes.
func parseLinkEvent(typ uint16, b []byte) (linkEvent, bool) {
	const (
		iflaIfname    = 3
		iflaOperstate = 16
		ifOperUp      = 6
		ifOperUnknown = 0
		iffUp         = 0x1
		iffLowerUp    = 0x10000
	)
	if typ != rtmNewLink && typ != rtmDelLink || len(b) < 16 {
		return linkEvent{}, false
	}
	e := binary.NativeEndian
	ev := linkEvent{index: int(int32(e.Uint32(b[4:]))), gone: typ == rtmDelLink}
	flags := e.Uint32(b[8:])
	ev.admin = flags&iffUp != 0
	ev.up = flags&iffLowerUp != 0
	oper := -1
	for a := b[16:]; len(a) >= 4; {
		l := int(e.Uint16(a))
		if l < 4 || l > len(a) {
			break
		}
		t, v := e.Uint16(a[2:])&0x3fff, a[4:l]
		switch t {
		case iflaIfname:
			ev.name = strings.TrimRight(string(v), "\x00")
		case iflaOperstate:
			if len(v) > 0 {
				oper = int(v[0])
			}
		}
		a = a[(l+3)&^3:]
	}
	if oper >= 0 {
		ev.up = oper == ifOperUp || oper == ifOperUnknown && ev.up
	}
	return ev, ev.name != ""
}

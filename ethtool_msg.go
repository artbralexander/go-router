package main

import (
	"encoding/binary"
	"fmt"
)

// The legacy ethtool link settings (struct ethtool_cmd, ETHTOOL_GSET/ETHTOOL_SSET),
// read and written with the SIOCETHTOOL ioctl in ethtool_linux.go. The kernel still
// translates them to and from the link-ksettings interface for every driver, and the
// structure is small and fixed, so the router needs no ethtool program.

const (
	ethtoolGSET    = 0x00000001
	ethtoolSSET    = 0x00000002
	ethtoolCmdSize = 44

	ethDuplexHalf    = 0x00
	ethDuplexFull    = 0x01
	ethDuplexUnknown = 0xff
	ethSpeedUnknown  = 0xffffffff
)

// ethSettings is struct ethtool_cmd. raw keeps the fields the router does not change,
// so that writing the settings back does not alter them.
type ethSettings struct {
	Supported   uint32
	Advertising uint32
	Speed       uint32 // Mb/s; ethSpeedUnknown when the link is down
	Duplex      uint8
	Port        uint8
	Autoneg     uint8
	raw         [ethtoolCmdSize]byte
}

func decodeEthtoolCmd(b []byte) (ethSettings, error) {
	var s ethSettings
	if len(b) < ethtoolCmdSize {
		return s, fmt.Errorf("ethtool: short reply (%d bytes)", len(b))
	}
	e := binary.NativeEndian
	copy(s.raw[:], b)
	s.Supported = e.Uint32(b[4:])
	s.Advertising = e.Uint32(b[8:])
	s.Speed = uint32(e.Uint16(b[12:])) | uint32(e.Uint16(b[28:]))<<16
	s.Duplex = b[14]
	s.Port = b[15]
	s.Autoneg = b[18]
	return s, nil
}

// encode writes the settings as an ETHTOOL_SSET request.
func (s ethSettings) encode() []byte {
	b := s.raw
	e := binary.NativeEndian
	e.PutUint32(b[0:], ethtoolSSET)
	e.PutUint32(b[8:], s.Advertising)
	e.PutUint16(b[12:], uint16(s.Speed))
	e.PutUint16(b[28:], uint16(s.Speed>>16))
	b[14] = s.Duplex
	b[18] = s.Autoneg
	return b[:]
}

// ethtoolGetRequest is an empty ETHTOOL_GSET request.
func ethtoolGetRequest() []byte {
	b := make([]byte, ethtoolCmdSize)
	binary.NativeEndian.PutUint32(b, ethtoolGSET)
	return b
}

func (s ethSettings) duplexName() string {
	switch s.Duplex {
	case ethDuplexFull:
		return "full"
	case ethDuplexHalf:
		return "half"
	}
	return ""
}

func (s ethSettings) speedKnown() bool {
	return s.Speed != ethSpeedUnknown && s.Speed != 0xffff && s.Speed != 0
}

// same reports whether two settings agree on what the router sets.
func (s ethSettings) same(o ethSettings) bool {
	return s.Autoneg == o.Autoneg && (s.Autoneg == 1 || s.Speed == o.Speed && s.Duplex == o.Duplex)
}

// ethTarget is what a port should run with the configured speed, duplex and
// negotiation, starting from what it runs now.
func ethTarget(cur ethSettings, speed int, duplex string, noNeg bool) (ethSettings, error) {
	t := cur
	if speed == 0 && duplex == "" && !noNeg {
		return t, nil
	}
	t.Autoneg = 0
	if speed != 0 {
		t.Speed = uint32(speed)
	}
	switch duplex {
	case "full":
		t.Duplex = ethDuplexFull
	case "half":
		t.Duplex = ethDuplexHalf
	}
	if !t.speedKnown() {
		return t, fmt.Errorf("the link is down and its speed unknown: configure \"speed\" as well")
	}
	if t.Duplex != ethDuplexFull && t.Duplex != ethDuplexHalf {
		t.Duplex = ethDuplexFull
	}
	return t, nil
}

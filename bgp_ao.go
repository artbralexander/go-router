package main

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
)

type TCPAOConfig struct {
	Algorithm string `json:"algorithm"`
	SendID    uint8  `json:"send_id"`
	ReceiveID uint8  `json:"receive_id"`
	Key       string `json:"key"`
}

func (k *TCPAOConfig) algorithm() string {
	switch k.Algorithm {
	case "hmac-sha-1-96":
		return "hmac(sha1)"
	case "aes-128-cmac-96":
		return "cmac(aes128)"
	}
	return ""
}
func (k *TCPAOConfig) validate() error {
	if k.algorithm() == "" || len(k.Key) < 1 || len(k.Key) > 80 || strings.ContainsAny(k.Key, " \r\n\t\x00") {
		return fmt.Errorf("TCP-AO requires a supported algorithm and a 1-80 byte key without whitespace")
	}
	return nil
}

// Linux uapi tcp_ao_add and tcp_ao_del use sockaddr_storage and are
// 8-byte aligned. The prefix is the unmapped peer width on dual-stack
// sockets too. Do not set current or rnext on a listener.
func tcpAOKey(peer netip.Addr, k *TCPAOConfig, v6, remove bool) ([]byte, error) {
	return tcpAOPrefix(hostPrefix(peer), k, v6, remove)
}

// tcpAOPrefix is tcpAOKey for an address or a range of addresses.
func tcpAOPrefix(p netip.Prefix, k *TCPAOConfig, v6, remove bool) ([]byte, error) {
	if e := k.validate(); e != nil {
		return nil, e
	}
	peer := p.Addr()
	if !peer.IsValid() || !v6 && peer.Is6() {
		return nil, fmt.Errorf("invalid TCP-AO peer address")
	}
	n, off := 288, 202
	if remove {
		n, off = 144, 138
	}
	b := make([]byte, n)
	if v6 {
		binary.NativeEndian.PutUint16(b, 10)
		raw := peer.As16()
		copy(b[8:], raw[:])
	} else {
		binary.NativeEndian.PutUint16(b, 2)
		copy(b[4:], peer.AsSlice())
	}
	b[off], b[off+1], b[off+2] = byte(p.Bits()), k.SendID, k.ReceiveID
	if !remove {
		copy(b[128:], k.algorithm())
		b[205], b[207] = 12, byte(len(k.Key))
		copy(b[208:], k.Key)
	}
	return b, nil
}

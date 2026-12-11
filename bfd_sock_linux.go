//go:build linux

package main

import "syscall"

// bfdControl sets TTL/hop limit 255 (RFC 5881 5), reuse and the device binding.
func bfdControl(iface string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			f := int(fd)
			_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IP, syscall.IP_TTL, 255)
			_ = syscall.SetsockoptInt(f, syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS, 255)
			_ = syscall.SetsockoptInt(f, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
			if iface != "" {
				serr = syscall.BindToDevice(f, iface)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
}

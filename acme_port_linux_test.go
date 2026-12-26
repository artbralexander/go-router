//go:build linux

package main

import "syscall"

// The port of the http-01 responder in tests is one the kernel gives, and it stays taken: a
// socket that is bound to it and never listens keeps other sockets away, except those that
// ask for the port by number with SO_REUSEADDR, as net.Listen does.
func init() {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return
	}
	if syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1) != nil || syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}) != nil {
		syscall.Close(fd)
		return
	}
	if a, err := syscall.Getsockname(fd); err == nil {
		acmeHTTPPort = a.(*syscall.SockaddrInet4).Port
	}
}

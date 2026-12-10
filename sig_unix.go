//go:build !windows

package main

import (
	"os"
	"syscall"
)

var sigHUP = []os.Signal{syscall.SIGHUP}

package main

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32                   = syscall.NewLazyDLL("kernel32.dll")
	procSetConsoleMode         = kernel32.NewProc("SetConsoleMode")
	procGetConsoleScreenBuffer = kernel32.NewProc("GetConsoleScreenBufferInfo")
)

const (
	enableProcessedInput      = 0x1
	enableLineInput           = 0x2
	enableEchoInput           = 0x4
	enableVirtualTermInput    = 0x200
	enableProcessedOutput     = 0x1
	enableVirtualTermProcOutp = 0x4
)

func setConsoleMode(h syscall.Handle, mode uint32) error {
	if r, _, e := procSetConsoleMode.Call(uintptr(h), uintptr(mode)); r == 0 {
		return e
	}
	return nil
}

// makeRaw switches the console to VT input without line buffering or echo,
// and enables VT output processing for the escape sequences we draw with.
func makeRaw(fd int) (func(), error) {
	in := syscall.Handle(fd)
	var inMode uint32
	if err := syscall.GetConsoleMode(in, &inMode); err != nil {
		return nil, err
	}
	out := syscall.Handle(os.Stdout.Fd())
	var outMode uint32
	outOK := syscall.GetConsoleMode(out, &outMode) == nil
	raw := inMode&^(enableProcessedInput|enableLineInput|enableEchoInput) | enableVirtualTermInput
	if err := setConsoleMode(in, raw); err != nil {
		return nil, err
	}
	if outOK {
		setConsoleMode(out, outMode|enableProcessedOutput|enableVirtualTermProcOutp)
	}
	return func() {
		setConsoleMode(in, inMode)
		if outOK {
			setConsoleMode(out, outMode)
		}
	}, nil
}

func termWidth(int) int {
	var info struct {
		SizeX, SizeY, CurX, CurY int16
		Attr                     uint16
		Left, Top, Right, Bottom int16
		MaxX, MaxY               int16
	}
	r, _, _ := procGetConsoleScreenBuffer.Call(os.Stdout.Fd(), uintptr(unsafe.Pointer(&info)))
	if r == 0 || info.Right <= info.Left {
		return 80
	}
	return int(info.Right-info.Left) + 1
}

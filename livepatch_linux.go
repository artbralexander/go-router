package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"unsafe"
)

// livePatchSystem is the kernel this router runs on.
type livePatchSystem struct{}

const livePatchSysfs = "/sys/kernel/livepatch"

func (livePatchSystem) Release() string { return readTrimmed("/proc/sys/kernel/osrelease") }
func (livePatchSystem) BootID() string  { return readTrimmed("/proc/sys/kernel/random/boot_id") }

func (livePatchSystem) Supported() bool {
	_, err := os.Stat(livePatchSysfs)
	return err == nil
}

// Load hands over the bytes that were checked, not a file that could change after it.
func (livePatchSystem) Load(module []byte) error {
	if len(module) == 0 {
		return errors.New("empty module")
	}
	none := []byte{0}
	_, _, e := syscall.Syscall(syscall.SYS_INIT_MODULE, uintptr(unsafe.Pointer(&module[0])), uintptr(len(module)), uintptr(unsafe.Pointer(&none[0])))
	if e != 0 {
		return e
	}
	return nil
}

func (livePatchSystem) Enabled(module string) (known, on, moving bool) {
	dir := filepath.Join(livePatchSysfs, module)
	b, err := os.ReadFile(filepath.Join(dir, "enabled"))
	if err != nil {
		return false, false, false
	}
	return true, len(b) > 0 && b[0] == '1', readTrimmed(filepath.Join(dir, "transition")) == "1"
}

func (livePatchSystem) Functions(module string) []string {
	return livePatchFunctions(filepath.Join(livePatchSysfs, module))
}

func (livePatchSystem) Disable(module string) error {
	return os.WriteFile(filepath.Join(livePatchSysfs, module, "enabled"), []byte("0"), 0)
}

func (livePatchSystem) Unload(module string) error {
	name, err := syscall.BytePtrFromString(module)
	if err != nil {
		return err
	}
	_, _, e := syscall.Syscall(syscall.SYS_DELETE_MODULE, uintptr(unsafe.Pointer(name)), syscall.O_NONBLOCK, 0)
	if e != 0 && e != syscall.ENOENT {
		return e
	}
	return nil
}

// Oops reads the "died" bit of the kernel's taint flags.
func (livePatchSystem) Oops() bool {
	n, _ := strconv.ParseUint(readTrimmed("/proc/sys/kernel/tainted"), 10, 64)
	return n&(1<<7) != 0
}

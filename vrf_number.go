package main

// The numbers of VRFs.
//
// A VRF without "table" and "label" gets both from its number: kernel table 1001 + n and
// MPLS label 1000 + n. The table is also what NAT uses as conntrack zone and in packet
// marks, what policy routing and multi-WAN look up, and what LISP and the WireGuard mesh
// write to. So every part of the router must see the same number, and a running VRF must
// keep it when the VRFs before it in the configuration come and go.
//
// The number is therefore part of the configuration in memory (VRFConfig.num), never of
// its text or JSON. parseConfig numbers by position, which is what a fresh start gives.
// The router then renumbers the configuration with the numbers in use (numberVRFs) before
// it plans or applies it, and canonicalConfig hands them to its copy. Nobody works out a
// number anywhere else: tableID and params take no position, and refuse a VRF that was
// never numbered.
//
//   - A VRF that is gone keeps its number, and gets it back when it returns. Another VRF
//     would inherit its conntrack zone, with connections that are not its own.
//   - A table or label typed by the operator wins: an automatic VRF moves away.
//   - The numbers survive a restart of the daemon, in a file next to the API socket. The
//     VRF devices in the kernel have the last word: an older version left no file.

import (
	"encoding/json"
	"log/slog"
	"maps"
	"os"
	"slices"
	"strings"
)

const (
	vrfTableBase = 1001
	vrfLabelBase = 1000
	vrfNumMax    = 60000 // tables stay below 65536: NAT uses them as conntrack zones
)

// vrfUnnumbered is called for a VRF without a number, which is a mistake in the router:
// the tests panic.
var vrfUnnumbered = func(name string) {
	slog.Error("vrf without a number: its table is not known (please report this)", "vrf", name)
}

// tableID is the VRF's kernel table, 0 when it was never numbered.
func (v *VRFConfig) tableID() uint32 {
	switch {
	case v.Table != 0:
		return v.Table
	case v.num == 0:
		vrfUnnumbered(v.Name)
		return 0
	}
	return vrfTableBase + uint32(v.num-1)
}

// labelID is the VRF's MPLS label, 0 when it was never numbered.
func (v *VRFConfig) labelID() uint32 {
	switch {
	case v.Label != 0:
		return v.Label
	case v.num == 0:
		vrfUnnumbered(v.Name)
		return 0
	}
	return vrfLabelBase + uint32(v.num-1)
}

// vrfTable is the kernel table of a VRF, 0 when there is no such VRF.
func (c *Config) vrfTable(name string) uint32 {
	for i := range c.VRFs {
		if c.VRFs[i].Name == name {
			return c.VRFs[i].tableID()
		}
	}
	return 0
}

// numberVRFs gives every VRF of c its number and returns the numbers to keep. kept are
// those in use, also of VRFs that are gone; nil numbers by position. It does not change
// kept, and does not write to a VRF that has its number already: c may be the running
// configuration, which others read.
func (c *Config) numberVRFs(kept map[string]int) map[string]int {
	tables, labels := map[uint32]bool{}, map[uint32]bool{}
	present := map[string]bool{}
	for i := range c.VRFs {
		v := &c.VRFs[i]
		present[v.Name] = true
		if v.Table != 0 {
			tables[v.Table] = true
		}
		if v.Label != 0 {
			labels[v.Label] = true
		}
	}
	nums, used := map[string]int{}, map[int]bool{}
	numbered := func(name string) bool { _, ok := nums[name]; return ok }
	take := func(v *VRFConfig, n int) bool {
		if n < 0 || n > vrfNumMax || used[n] || v.Table == 0 && tables[vrfTableBase+uint32(n)] || v.Label == 0 && labels[vrfLabelBase+uint32(n)] {
			return false
		}
		nums[v.Name], used[n] = n, true
		return true
	}
	var moved []int // given up now: not for another VRF in the same change
	// who has a number keeps it, unless the operator gave its table or label to another
	for i := range c.VRFs {
		v := &c.VRFs[i]
		if n, ok := kept[v.Name]; ok && !numbered(v.Name) && !take(v, n) {
			moved = append(moved, n)
		}
	}
	for _, n := range moved {
		used[n] = true
	}
	gone := map[string]int{}
	for name, n := range kept {
		if !present[name] && !used[n] {
			gone[name], used[n] = n, true
		}
	}
	// the others: their position, or the first free number
	pick := func() bool {
		var left []*VRFConfig
		for i := range c.VRFs {
			if v := &c.VRFs[i]; !numbered(v.Name) && !take(v, i) {
				left = append(left, v)
			}
		}
		n := 0
		for _, v := range left {
			for !take(v, n) && n <= vrfNumMax {
				n++
			}
			if !numbered(v.Name) {
				return false
			}
		}
		return true
	}
	if !pick() {
		// after some 60000 names, numbers of VRFs that are gone are used again
		for _, n := range gone {
			delete(used, n)
		}
		for _, n := range moved {
			delete(used, n)
		}
		gone = nil
		pick()
	}
	changed := false
	for i := range c.VRFs {
		v := &c.VRFs[i]
		if n, ok := nums[v.Name]; ok && v.num != n+1 {
			v.num, changed = n+1, true
		}
	}
	if changed {
		bindNATVRFs(c) // has the tables
	}
	maps.Copy(nums, gone)
	return nums
}

// numberVRFs numbers c as the next configuration of the running router. The numbers it
// returns are kept once c is applied: a plan or a failed change leaves no trace.
func (r *Router) numberVRFs(c *Config) map[string]int {
	if r.st != nil && r.st.vrfNums != nil {
		return c.numberVRFs(r.st.vrfNums)
	}
	kept := map[string]int{} // nothing changed yet: those of the running configuration
	if old := r.config(); old != nil {
		for _, v := range old.VRFs {
			if v.num != 0 {
				kept[v.Name] = v.num - 1
			}
		}
	}
	return c.numberVRFs(kept)
}

// copyVRFNumbers gives c the numbers of the same VRFs in from.
func (c *Config) copyVRFNumbers(from *Config) {
	nums := map[string]int{}
	for i := range from.VRFs {
		nums[from.VRFs[i].Name] = from.VRFs[i].num
	}
	changed := false
	for i := range c.VRFs {
		if v := &c.VRFs[i]; nums[v.Name] != 0 && v.num != nums[v.Name] {
			v.num, changed = nums[v.Name], true
		}
	}
	if changed {
		bindNATVRFs(c)
	}
}

// ---------------------------------------------------------------- over a restart

func vrfNumPath(api string) string { return api + ".vrfs" }

// vrfNumFile is the file with the numbers. They mean something only beside the kernel
// state they were used in: same boot, same network namespace.
type vrfNumFile struct {
	Kernel string         `json:"kernel"`
	VRFs   map[string]int `json:"vrfs"`
}

// vrfKernelID names the kernel state; "" where there is none (not Linux).
var vrfKernelID = func() string {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	ns, err := os.Readlink("/proc/thread-self/ns/net")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(boot)) + " " + ns
}

// vrfTablesFn gives the VRF devices in the kernel with their tables; tests replace it.
var vrfTablesFn = vrfDeviceTables

func saveVRFNumbers(api string, nums map[string]int) {
	id := vrfKernelID()
	if api == "" || id == "" {
		return
	}
	b, _ := json.Marshal(vrfNumFile{id, nums})
	if old, err := os.ReadFile(vrfNumPath(api)); err == nil && string(old) == string(b) || err != nil && len(nums) == 0 {
		return
	}
	if err := atomicWriteFile(vrfNumPath(api), b, 0o600); err != nil {
		slog.Debug("the numbers of the VRFs are not saved", "err", err)
	}
}

// loadVRFNumbers are the numbers the previous process used: of its file, corrected by the
// VRF devices that are still in the kernel.
func loadVRFNumbers(api string, c *Config) map[string]int {
	var f vrfNumFile
	if id := vrfKernelID(); api != "" && id != "" {
		if b, err := os.ReadFile(vrfNumPath(api)); err == nil {
			if err := json.Unmarshal(b, &f); err != nil || f.Kernel != id {
				f.VRFs = nil
			}
		}
	}
	return keptVRFNumbers(c, f.VRFs, vrfTablesFn())
}

func keptVRFNumbers(c *Config, file map[string]int, devices map[string]uint32) map[string]int {
	out := map[string]int{}
	for name, n := range file {
		if n >= 0 && n <= vrfNumMax {
			out[name] = n
		}
	}
	for name, t := range devices {
		n := int(t) - vrfTableBase
		if n < 0 || n > vrfNumMax || slices.ContainsFunc(c.VRFs, func(v VRFConfig) bool { return v.Name == name && v.Table != 0 }) {
			continue
		}
		for other, m := range out {
			if m == n && other != name {
				delete(out, other)
			}
		}
		out[name] = n
	}
	return out
}

// forgetVRFZone deletes the connections of a VRF whose table is given up by a change of
// the configuration: another VRF may get the table, and with it the conntrack zone.
func (r *Router) forgetVRFZone(table uint32) {
	if c := r.config(); r.target == nil || c == nil || c.Firewall == nil || table == 0 || table > 0xffff {
		return
	}
	if _, err := ctDeleteFn(CTFilter{Zone: int(table)}); err != nil {
		slog.Debug("connections of a removed vrf", "zone", table, "err", err)
	}
}

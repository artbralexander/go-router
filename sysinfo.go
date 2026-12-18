package main

// System resources (docs/system.md#system-information): CPU and memory use, the
// busiest processes, file systems, temperatures, fans and the hardware inventory, all
// read from /proc and /sys. The parsers take their root directory, so the tests run
// them on captured files on any platform. A sampler in the daemon reads /proc/stat
// every five seconds for the five-second, one-minute and five-minute CPU figures.

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	procRoot  = "/proc"
	sysfsRoot = "/sys"
)

func readTrim(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// ---------------------------------------------------------------- CPU

type cpuTicks struct{ busy, total uint64 }

// readCPUTicks reads the "cpu" line of /proc/stat.
func readCPUTicks(root string) (cpuTicks, bool) {
	f, err := os.Open(filepath.Join(root, "stat"))
	if err != nil {
		return cpuTicks{}, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 5 || fs[0] != "cpu" {
			continue
		}
		var t cpuTicks
		for i, v := range fs[1:] {
			n, _ := strconv.ParseUint(v, 10, 64)
			if i >= 8 { // guest time is already counted in user
				break
			}
			t.total += n
			if i != 3 && i != 4 { // idle, iowait
				t.busy += n
			}
		}
		return t, true
	}
	return cpuTicks{}, false
}

type procTicks struct {
	name  string
	ticks uint64
	rss   uint64 // bytes
}

// readProcs reads utime+stime and the resident size of every process.
func readProcs(root string) map[int]procTicks {
	out := map[int]procTicks{}
	ents, err := os.ReadDir(root)
	if err != nil {
		return out
	}
	page := uint64(os.Getpagesize())
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, e.Name(), "stat"))
		if err != nil {
			continue
		}
		s := string(b)
		i, j := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if i < 0 || j < i {
			continue
		}
		fs := strings.Fields(s[j+1:])
		if len(fs) < 22 { // fields from "state" (3) on: utime 14, stime 15, rss 24
			continue
		}
		ut, _ := strconv.ParseUint(fs[11], 10, 64)
		st, _ := strconv.ParseUint(fs[12], 10, 64)
		rss, _ := strconv.ParseUint(fs[21], 10, 64)
		out[pid] = procTicks{name: s[i+1 : j], ticks: ut + st, rss: rss * page}
	}
	return out
}

// cpuSampler keeps the CPU history.
type cpuSampler struct {
	mu       sync.Mutex
	root     string
	last     cpuTicks
	lastProc map[int]procTicks
	lastAt   time.Time
	history  []float64 // percent per 5 s, newest last, at most 60
	top      []ProcessCPU
}

var cpuStats = &cpuSampler{root: procRoot}

func (s *cpuSampler) sample() {
	t, ok := readCPUTicks(s.root)
	procs := readProcs(s.root)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !ok {
		return
	}
	if s.last.total > 0 && t.total > s.last.total {
		pct := 100 * float64(t.busy-s.last.busy) / float64(t.total-s.last.total)
		s.history = append(s.history, pct)
		if len(s.history) > 60 {
			s.history = s.history[1:]
		}
		// per process: ticks over the same interval, as a share of all CPUs
		var top []ProcessCPU
		total := float64(t.total - s.last.total)
		for pid, p := range procs {
			old, seen := s.lastProc[pid]
			if !seen || p.ticks < old.ticks {
				old.ticks = p.ticks
			}
			top = append(top, ProcessCPU{PID: pid, Name: p.name, CPU5s: round2(100 * float64(p.ticks-old.ticks) / total * float64(runtime.NumCPU())),
				RSS: p.rss})
		}
		sort.Slice(top, func(i, j int) bool {
			if top[i].CPU5s != top[j].CPU5s {
				return top[i].CPU5s > top[j].CPU5s
			}
			return top[i].RSS > top[j].RSS
		})
		s.top = top
	}
	s.last, s.lastProc, s.lastAt = t, procs, now
}

func (s *cpuSampler) run(ctx context.Context) error {
	s.sample()
	tick := time.NewTicker(5 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			s.sample()
		}
	}
}

func round2(f float64) float64 { return float64(int(f*100+0.5)) / 100 }

func avg(xs []float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	var t float64
	for _, x := range xs {
		t += x
	}
	return round2(t / float64(len(xs)))
}

// ---------------------------------------------------------------- memory

func readProcMeminfo(root string) map[string]uint64 {
	out := map[string]uint64{}
	f, err := os.Open(filepath.Join(root, "meminfo"))
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if !ok {
			continue
		}
		fs := strings.Fields(v)
		if len(fs) == 0 {
			continue
		}
		n, _ := strconv.ParseUint(fs[0], 10, 64)
		if len(fs) > 1 && fs[1] == "kB" {
			n *= 1024
		}
		out[k] = n
	}
	return out
}

// ---------------------------------------------------------------- file systems

var realFS = map[string]bool{"ext2": true, "ext3": true, "ext4": true, "xfs": true, "btrfs": true, "vfat": true, "f2fs": true,
	"tmpfs": true, "overlay": true, "squashfs": true, "iso9660": true, "zfs": true, "exfat": true, "ntfs3": true}

type mountEntry struct{ dev, dir, typ, opts string }

func readMounts(root string) []mountEntry {
	b, err := os.ReadFile(filepath.Join(root, "self", "mounts"))
	if err != nil {
		return nil
	}
	var out []mountEntry
	seen := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		fs := strings.Fields(l)
		if len(fs) < 4 || !realFS[fs[2]] || seen[fs[1]] {
			continue
		}
		dir := strings.ReplaceAll(fs[1], `\040`, " ")
		if fs[2] == "tmpfs" && dir != "/run" && dir != "/tmp" && dir != "/dev/shm" {
			continue
		}
		seen[fs[1]] = true
		out = append(out, mountEntry{fs[0], dir, fs[2], fs[3]})
	}
	return out
}

// ---------------------------------------------------------------- sensors

// readSensors reads temperatures and fans from hwmon and the thermal zones.
func readSensors(root string) []Sensor {
	var out []Sensor
	hw, _ := filepath.Glob(filepath.Join(root, "class", "hwmon", "hwmon*"))
	sort.Strings(hw)
	for _, d := range hw {
		chip := readTrim(filepath.Join(d, "name"))
		if chip == "" {
			chip = filepath.Base(d)
		}
		inputs, _ := filepath.Glob(filepath.Join(d, "*_input"))
		sort.Strings(inputs)
		for _, in := range inputs {
			base := strings.TrimSuffix(filepath.Base(in), "_input")
			kind := strings.TrimRight(base, "0123456789")
			v, err := strconv.ParseFloat(readTrim(in), 64)
			if err != nil {
				continue
			}
			s := Sensor{Chip: chip, Name: base, Label: readTrim(filepath.Join(d, base+"_label"))}
			lim := func(suffix string, scale float64) float64 {
				x, err := strconv.ParseFloat(readTrim(filepath.Join(d, base+suffix)), 64)
				if err != nil {
					return 0
				}
				return x / scale
			}
			switch kind {
			case "temp":
				s.Type, s.Unit, s.Value = "temperature", "C", v/1000
				s.High, s.Critical = lim("_max", 1000), lim("_crit", 1000)
			case "fan":
				s.Type, s.Unit, s.Value = "fan", "RPM", v
				s.Low = lim("_min", 1)
			case "in":
				s.Type, s.Unit, s.Value = "voltage", "V", v/1000
				s.Low, s.High = lim("_min", 1000), lim("_max", 1000)
			case "power":
				s.Type, s.Unit, s.Value = "power", "W", v/1e6
			default:
				continue
			}
			s.Value = round2(s.Value)
			s.State = "normal"
			switch {
			case s.Critical > 0 && s.Value >= s.Critical:
				s.State = "critical"
			case s.High > 0 && s.Value >= s.High:
				s.State = "warning"
			case s.Low > 0 && s.Value < s.Low:
				s.State = "warning"
			}
			out = append(out, s)
		}
	}
	tz, _ := filepath.Glob(filepath.Join(root, "class", "thermal", "thermal_zone*"))
	sort.Strings(tz)
	for _, d := range tz {
		v, err := strconv.ParseFloat(readTrim(filepath.Join(d, "temp")), 64)
		if err != nil {
			continue
		}
		s := Sensor{Chip: "thermal", Name: filepath.Base(d), Label: readTrim(filepath.Join(d, "type")), Type: "temperature",
			Unit: "C", Value: round2(v / 1000), State: "normal"}
		trips, _ := filepath.Glob(filepath.Join(d, "trip_point_*_type"))
		for _, tp := range trips {
			if readTrim(tp) == "critical" {
				if c, err := strconv.ParseFloat(readTrim(strings.TrimSuffix(tp, "_type")+"_temp"), 64); err == nil && c > 0 {
					s.Critical = c / 1000
				}
			}
		}
		if s.Critical > 0 && s.Value >= s.Critical {
			s.State = "critical"
		}
		out = append(out, s)
	}
	return out
}

// ---------------------------------------------------------------- inventory

func readPlatform(proc, sys string) Platform {
	dmi := func(f string) string { return readTrim(filepath.Join(sys, "class", "dmi", "id", f)) }
	p := Platform{Vendor: dmi("sys_vendor"), Product: dmi("product_name"), Version: dmi("product_version"),
		Serial: dmi("product_serial"), BoardVendor: dmi("board_vendor"), Board: dmi("board_name"),
		BIOSVendor: dmi("bios_vendor"), BIOSVersion: dmi("bios_version"), BIOSDate: dmi("bios_date"),
		Kernel: readTrim(filepath.Join(proc, "sys", "kernel", "osrelease")), Arch: runtime.GOARCH}
	if b, err := os.ReadFile(filepath.Join(proc, "cpuinfo")); err == nil {
		for _, l := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(l, ":")
			if !ok {
				continue
			}
			k, v = strings.TrimSpace(k), strings.TrimSpace(v)
			switch k {
			case "processor":
				p.CPUs++
			case "model name", "Model", "cpu model":
				if p.CPUModel == "" {
					p.CPUModel = v
				}
			case "flags":
				if slices.Contains(strings.Fields(v), "hypervisor") {
					p.Virtual = true
				}
			}
		}
	}
	if p.CPUs == 0 {
		p.CPUs = runtime.NumCPU()
	}
	if h := readTrim(filepath.Join(sys, "hypervisor", "type")); h != "" {
		p.Virtual, p.Hypervisor = true, h
	}
	p.Memory = readProcMeminfo(proc)["MemTotal"]
	nets, _ := filepath.Glob(filepath.Join(sys, "class", "net", "*"))
	sort.Strings(nets)
	for _, n := range nets {
		dev, err := os.Readlink(filepath.Join(n, "device", "driver"))
		if err != nil {
			continue // virtual: no device
		}
		nic := NIC{Name: filepath.Base(n), Driver: filepath.Base(dev), MAC: readTrim(filepath.Join(n, "address"))}
		if sp, err := strconv.Atoi(readTrim(filepath.Join(n, "speed"))); err == nil && sp > 0 {
			nic.SpeedMbps = sp
		}
		vendor, device := readTrim(filepath.Join(n, "device", "vendor")), readTrim(filepath.Join(n, "device", "device"))
		if vendor != "" {
			nic.PCIID = strings.TrimPrefix(vendor, "0x") + ":" + strings.TrimPrefix(device, "0x")
		}
		p.NICs = append(p.NICs, nic)
	}
	blocks, _ := filepath.Glob(filepath.Join(sys, "block", "*"))
	sort.Strings(blocks)
	for _, b := range blocks {
		name := filepath.Base(b)
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "zram") || strings.HasPrefix(name, "dm-") {
			continue
		}
		sectors, _ := strconv.ParseUint(readTrim(filepath.Join(b, "size")), 10, 64)
		if sectors == 0 {
			continue
		}
		p.Disks = append(p.Disks, Disk{Name: name, Size: sectors * 512, Model: readTrim(filepath.Join(b, "device", "model")),
			Rotational: readTrim(filepath.Join(b, "queue", "rotational")) == "1"})
	}
	return p
}

// ---------------------------------------------------------------- the report

// SystemResources is GET /api/system/resources.
type SystemResources struct {
	Uptime      float64          `json:"uptime_seconds"`
	Load        [3]float64       `json:"load"`
	CPU5s       float64          `json:"cpu_5s"`
	CPU1m       float64          `json:"cpu_1m"`
	CPU5m       float64          `json:"cpu_5m"`
	CPUs        int              `json:"cpus"`
	Processes   []ProcessCPU     `json:"processes"`
	Memory      MemoryStatus     `json:"memory"`
	FileSystems []FileSystemInfo `json:"file_systems"`
	Sensors     []Sensor         `json:"sensors"`
	Platform    Platform         `json:"platform"`
}

type ProcessCPU struct {
	PID   int     `json:"pid"`
	Name  string  `json:"name"`
	CPU5s float64 `json:"cpu_5s"`
	RSS   uint64  `json:"rss"`
}

type MemoryStatus struct {
	Total      uint64 `json:"total"`
	Free       uint64 `json:"free"`
	Available  uint64 `json:"available"`
	Buffers    uint64 `json:"buffers"`
	Cached     uint64 `json:"cached"`
	SwapTotal  uint64 `json:"swap_total"`
	SwapFree   uint64 `json:"swap_free"`
	RouterHeap uint64 `json:"router_heap"`
	RouterSys  uint64 `json:"router_sys"`
	Goroutines int    `json:"goroutines"`
}

type FileSystemInfo struct {
	Mount   string `json:"mount"`
	Device  string `json:"device"`
	Type    string `json:"type"`
	Size    uint64 `json:"size"`
	Used    uint64 `json:"used"`
	Free    uint64 `json:"free"`
	Percent int    `json:"percent"`
	RO      bool   `json:"read_only,omitempty"`
}

type Sensor struct {
	Chip     string  `json:"chip"`
	Name     string  `json:"name"`
	Label    string  `json:"label,omitempty"`
	Type     string  `json:"type"`
	Value    float64 `json:"value"`
	Unit     string  `json:"unit"`
	Low      float64 `json:"low,omitempty"`
	High     float64 `json:"high,omitempty"`
	Critical float64 `json:"critical,omitempty"`
	State    string  `json:"state"`
}

type Platform struct {
	Vendor      string `json:"vendor,omitempty"`
	Product     string `json:"product,omitempty"`
	Version     string `json:"version,omitempty"`
	Serial      string `json:"serial,omitempty"`
	BoardVendor string `json:"board_vendor,omitempty"`
	Board       string `json:"board,omitempty"`
	BIOSVendor  string `json:"bios_vendor,omitempty"`
	BIOSVersion string `json:"bios_version,omitempty"`
	BIOSDate    string `json:"bios_date,omitempty"`
	CPUModel    string `json:"cpu_model,omitempty"`
	CPUs        int    `json:"cpus"`
	Arch        string `json:"arch"`
	Memory      uint64 `json:"memory"`
	Kernel      string `json:"kernel,omitempty"`
	Virtual     bool   `json:"virtual,omitempty"`
	Hypervisor  string `json:"hypervisor,omitempty"`
	NICs        []NIC  `json:"nics,omitempty"`
	Disks       []Disk `json:"disks,omitempty"`
}

type NIC struct {
	Name      string `json:"name"`
	Driver    string `json:"driver"`
	MAC       string `json:"mac"`
	SpeedMbps int    `json:"speed_mbps,omitempty"`
	PCIID     string `json:"pci_id,omitempty"`
}

type Disk struct {
	Name       string `json:"name"`
	Size       uint64 `json:"size"`
	Model      string `json:"model,omitempty"`
	Rotational bool   `json:"rotational,omitempty"`
}

func systemResources(top int) SystemResources {
	r := SystemResources{CPUs: runtime.NumCPU(), Processes: []ProcessCPU{}, FileSystems: []FileSystemInfo{}, Sensors: []Sensor{}}
	if f := strings.Fields(readTrim(filepath.Join(procRoot, "uptime"))); len(f) > 0 {
		r.Uptime, _ = strconv.ParseFloat(f[0], 64)
	}
	if f := strings.Fields(readTrim(filepath.Join(procRoot, "loadavg"))); len(f) >= 3 {
		for i := range 3 {
			r.Load[i], _ = strconv.ParseFloat(f[i], 64)
		}
	}
	cpuStats.mu.Lock()
	h := cpuStats.history
	if n := len(h); n > 0 {
		r.CPU5s = round2(h[n-1])
		r.CPU1m = avg(h[max(n-12, 0):])
		r.CPU5m = avg(h)
	}
	procs := cpuStats.top
	if top > 0 && len(procs) > top {
		procs = procs[:top]
	}
	r.Processes = append(r.Processes, procs...)
	cpuStats.mu.Unlock()
	m := readProcMeminfo(procRoot)
	r.Memory = MemoryStatus{Total: m["MemTotal"], Free: m["MemFree"], Available: m["MemAvailable"], Buffers: m["Buffers"],
		Cached: m["Cached"], SwapTotal: m["SwapTotal"], SwapFree: m["SwapFree"], Goroutines: runtime.NumGoroutine()}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	r.Memory.RouterHeap, r.Memory.RouterSys = ms.HeapAlloc, ms.Sys
	for _, e := range readMounts(procRoot) {
		fsi := FileSystemInfo{Mount: e.dir, Device: e.dev, Type: e.typ, RO: slices.Contains(strings.Split(e.opts, ","), "ro")}
		if size, free, avail, ok := diskUsage(e.dir); ok {
			fsi.Size, fsi.Free = size, avail
			fsi.Used = size - free
			if size > 0 {
				fsi.Percent = int((fsi.Used*100 + size - 1) / size)
			}
		}
		r.FileSystems = append(r.FileSystems, fsi)
	}
	r.Sensors = append(r.Sensors, readSensors(sysfsRoot)...)
	r.Platform = readPlatform(procRoot, sysfsRoot)
	return r
}

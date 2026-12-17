package main

// Benchmark of the MPLS backends (lab/mpls/bench.sh runs it in the VM image, and
// docs/mpls-ebpf-bench.md has the method and the results). It uses the topology of
// mpls_dataplane_linux_test.go:
//
//   generator --g0==d0--> device under test --d1==s1--> sink (XDP: count, drop)
//
// The generator is an XDP program run with BPF_PROG_TEST_RUN in live-frame mode:
// the kernel runs it in a loop and transmits each frame it redirects to g0. It
// writes a header template, a label from a table and a timestamp into every frame.
// Generator, device under test and sink run in the same softirq on the same CPU,
// so a run measures CPU time per packet of all three; a run with an XDP drop on d0
// gives the cost of the generator and the veth, to subtract.
//
// MPLS_BENCH=1 runs it; MPLS_BENCH_OUT names the report file; MPLS_BENCH_QUICK=1
// runs fewer cases for slow (emulated) machines.

import (
	"encoding/binary"
	"fmt"
	"math/bits"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

const (
	bpfFTestLive   = 1 << 1
	benchLabelBase = 1000
	benchVPNLabel  = 999
)

// ------------------------------------------------------------- programs

// benchGen writes tmpl (len a multiple of 8) at the start of the frame, the label
// table's entry for its packet count at offset 14 when labels > 0, and the time at
// tsOff; then redirects to ifindex.
func benchGen(tmplFD, lblFD, ctrFD int, mask int32, tmplLen, tsOff int16, labels bool, ifindex int32) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.ldx(bpfW, r2, r6, 0)
	a.ldx(bpfW, r3, r6, 4)
	a.movX(r7, r2)
	a.movX(r4, r7)
	a.addK(r4, int32(max(tmplLen, tsOff+8)))
	a.jX(bpfJGT, r4, r3, "drop")
	a.st(bpfW, rFP, -4, 0)
	a.movX(r2, rFP)
	a.addK(r2, -4)
	a.ldMapFD(r1, ctrFD)
	a.call(1)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.ldx(bpfDW, r8, r0, 0)
	a.movX(r1, r8)
	a.addK(r1, 1)
	a.stx(bpfDW, r0, 0, r1)
	a.st(bpfW, rFP, -4, 0)
	a.movX(r2, rFP)
	a.addK(r2, -4)
	a.ldMapFD(r1, tmplFD)
	a.call(1)
	a.jK(bpfJEQ, r0, 0, "drop")
	for off := int16(0); off < tmplLen; off += 8 {
		a.ldx(bpfDW, r1, r0, off)
		a.stx(bpfDW, r7, off, r1)
	}
	if labels {
		a.andK(r8, mask)
		a.stx(bpfW, rFP, -8, r8)
		a.movX(r2, rFP)
		a.addK(r2, -8)
		a.ldMapFD(r1, lblFD)
		a.call(1)
		a.jK(bpfJEQ, r0, 0, "drop")
		a.ldx(bpfW, r1, r0, 0)
		a.stx(bpfW, r7, 14, r1)
	}
	a.call(fnKtimeGetNS)
	a.stx(bpfDW, r7, tsOff, r0)
	a.movK(r1, ifindex)
	a.movK(r2, 0)
	a.call(fnRedirect)
	a.exit()
	a.label("drop")
	a.movK(r0, 1)
	a.exit()
	return a
}

// benchSink counts frames and bytes, puts the latency of the frames long enough
// to carry a timestamp at tsOff into 128 ns buckets, and drops everything.
func benchSink(cntFD, histFD int, tsOff int16) *bpfAsm {
	a := newBPFAsm()
	a.movX(r6, r1)
	a.st(bpfW, rFP, -4, 0)
	a.movX(r2, rFP)
	a.addK(r2, -4)
	a.ldMapFD(r1, cntFD)
	a.call(1)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.ldx(bpfW, r2, r6, 0)
	a.ldx(bpfW, r3, r6, 4)
	a.movX(r4, r3)
	a.subX(r4, r2)
	a.ldx(bpfDW, r1, r0, 0)
	a.addK(r1, 1)
	a.stx(bpfDW, r0, 0, r1)
	a.ldx(bpfDW, r1, r0, 8)
	a.addX(r1, r4)
	a.stx(bpfDW, r0, 8, r1)
	a.movX(r7, r2)
	a.movX(r4, r7)
	a.addK(r4, int32(tsOff)+8)
	a.jX(bpfJGT, r4, r3, "drop")
	a.ldx(bpfDW, r9, r7, tsOff)
	a.call(fnKtimeGetNS)
	a.subX(r0, r9)
	a.rshK(r0, 7)
	a.jK(bpfJLE, r0, 1023, "in")
	a.movK(r0, 1023)
	a.label("in")
	a.stx(bpfW, rFP, -8, r0)
	a.movX(r2, rFP)
	a.addK(r2, -8)
	a.ldMapFD(r1, histFD)
	a.call(1)
	a.jK(bpfJEQ, r0, 0, "drop")
	a.ldx(bpfDW, r1, r0, 0)
	a.addK(r1, 1)
	a.stx(bpfDW, r0, 0, r1)
	a.label("drop")
	a.movK(r0, 1)
	a.exit()
	return a
}

// benchRedirect is the least an XDP forwarder does: send every frame on.
func benchRedirect(ifindex int32) *bpfAsm {
	a := newBPFAsm()
	a.movK(r1, ifindex)
	a.movK(r2, 0)
	a.call(fnRedirect)
	a.exit()
	return a
}

func benchLoad(t testing.TB, a *bpfAsm, name string) int {
	t.Helper()
	insns, err := a.assemble()
	if err != nil {
		t.Fatal(err)
	}
	fd, err := bpfProgNew(bpfProgXDP, insns, name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	return fd
}

func benchMap(t testing.TB, typ, value, entries uint32) int {
	t.Helper()
	fd, err := bpfMapNew(typ, 4, value, entries)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	return fd
}

func benchMapSet(t testing.TB, fd int, key uint32, v []byte) {
	k := binary.NativeEndian.AppendUint32(nil, key)
	if err := bpfMapOp(bpfMapUpdate, fd, k, v); err != nil {
		t.Fatal(err)
	}
}

// liveRun runs prog repeat times in live-frame mode on the calling thread, or
// until a signal arrives (EINTR).
func liveRun(fd int, frame []byte, repeat, batch uint32) error {
	attr := make([]byte, 80)
	binary.NativeEndian.PutUint32(attr[0:], uint32(fd))
	binary.NativeEndian.PutUint32(attr[8:], uint32(len(frame)))
	binary.NativeEndian.PutUint64(attr[16:], ptr(frame))
	binary.NativeEndian.PutUint32(attr[32:], repeat)
	binary.NativeEndian.PutUint32(attr[64:], bpfFTestLive)
	binary.NativeEndian.PutUint32(attr[72:], batch)
	_, err := bpfSys(bpfProgTestRn, attr)
	runtime.KeepAlive(frame)
	return err
}

func pinThread(cpu int) error {
	var mask [16]uint64
	mask[cpu/64] |= 1 << (cpu % 64)
	_, _, e := syscall.RawSyscall(syscall.SYS_SCHED_SETAFFINITY, 0, uintptr(len(mask)*8), uintptr(unsafe.Pointer(&mask[0])))
	if e != 0 {
		return e
	}
	return nil
}

// cpuBusy returns the CPU time in ns the given CPUs spent not idle.
func cpuBusy(cpus []int) int64 {
	b, _ := os.ReadFile("/proc/stat")
	want := map[string]bool{}
	for _, c := range cpus {
		want["cpu"+strconv.Itoa(c)] = true
	}
	var busy int64
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 || !want[f[0]] {
			continue
		}
		for i, v := range f[1:] {
			if i == 3 || i == 4 { // idle, iowait
				continue
			}
			n, _ := strconv.ParseInt(v, 10, 64)
			busy += n
		}
	}
	return busy * 1e7 // USER_HZ is 100
}

func fdinfoField(fd int, key string) uint64 {
	b, _ := os.ReadFile("/proc/self/fdinfo/" + strconv.Itoa(fd))
	for _, l := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(l, key+":"); ok {
			n, _ := strconv.ParseUint(strings.TrimSpace(v), 10, 64)
			return n
		}
	}
	return 0
}

// ------------------------------------------------------------- cases

type benchCase struct {
	backend string // linux, tc, xdp-generic, xdp-native; or the references drop, redirect, ip
	op      string // swap, php, push, vpn, ip
	size    int    // Ethernet frame without FCS
	lfib    int
	depth   int
	dist    string // uniform, single
	cores   int
}

type benchResult struct {
	benchCase
	sent, got, bytes uint64
	secs             float64
	cpuNS            float64 // CPU time of all CPUs per received packet
	progNS           float64 // the fast path program's own run time per run
	lat50, lat99     float64 // µs, from the sink's histogram
	accel, punted    uint64
}

type benchRig struct {
	*dpRig
	t                   testing.TB
	cnt, hist           [2]int // s1, s3
	sinkTS              [2]int
	ctr, tmpl, lbl      int
	gen                 int
	installed           string // op and size of the LFIB in place
	labelsN             int
	dropFD, redirFD     int
	sinkProgs           map[[2]int]int
	maxCores            int
	quick               bool
	upd                 []string
	memBefore, memAfter map[string]string
}

func (b *benchRig) sinkFor(dev int, tsOff int) {
	key := [2]int{dev, tsOff}
	fd, ok := b.sinkProgs[key]
	if !ok {
		fd = benchLoad(b.t, benchSink(b.cnt[dev], b.hist[dev], int16(tsOff)), "bench_sink")
		b.sinkProgs[key] = fd
	}
	name := []string{"s1", "s3"}[dev]
	if b.sinkTS[dev] == tsOff+1 {
		return
	}
	if err := xdpSet(b.idx[name], fd, xdpFlagsDrv); err != nil {
		b.t.Fatalf("sink on %s: %v", name, err)
	}
	b.sinkTS[dev] = tsOff + 1
}

// install puts the LFIB for an operation in place (through the kernel and the map,
// as LDP does), timing each update.
func (b *benchRig) install(op string, n int, depthOut int) {
	b.installAs(b.f.backend, op, n, depthOut)
}

func (b *benchRig) installAs(name, op string, n int, depthOut int) {
	key := fmt.Sprintf("%s/%d/%d", op, n, depthOut)
	if b.installed == key {
		return
	}
	for i := range b.labelsN {
		_ = b.ldp.Delete(uint32(benchLabelBase + i))
	}
	b.labelsN = 0
	var lat []time.Duration
	start := time.Now()
	for i := range n {
		var out []uint32
		switch op {
		case "swap":
			out = []uint32{uint32(200000 + i)}
		case "push":
			out = []uint32{uint32(200000 + i), 16}
		}
		t0 := time.Now()
		b.route(uint32(benchLabelBase+i), "10.88.1.2", "d1", out...)
		lat = append(lat, time.Since(t0))
	}
	all := time.Since(start)
	b.labelsN = n
	b.installed = key
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	st := b.f.Status(false)
	b.upd = append(b.upd, fmt.Sprintf("| %s | %s | %d | %.1f | %.1f | %.1f | %d |", name, op, n,
		float64(all.Microseconds())/1000, us(lat[len(lat)/2]), us(lat[len(lat)*99/100]), st.MapMemory))
}

func us(d time.Duration) float64 { return float64(d.Nanoseconds()) / 1000 }

func (b *benchRig) frame(c benchCase) ([]byte, int, int) {
	var stack []lse
	ethDst := b.mac["d0"]
	switch c.op {
	case "ip":
	case "vpn":
		stack = []lse{{benchVPNLabel, 0, 64}}
	default:
		for i := range c.depth {
			stack = append(stack, lse{uint32(5000 + i), 0, 64})
		}
	}
	dst := "10.88.1.2"
	if c.op == "vpn" {
		dst = "192.168.88.10"
	}
	hdr := 14 + 4*len(stack) + 20
	pl := ipv4Packet("10.0.0.1", dst, 64, c.size-hdr)
	var f []byte
	if len(stack) == 0 {
		f = append([]byte{}, ethDst...)
		f = append(f, b.mac["g0"]...)
		f = append(f, 0x08, 0x00)
		f = append(f, pl...)
	} else {
		f = mplsFrame(stack, pl)
		copy(f[0:6], ethDst)
		copy(f[6:12], b.mac["g0"])
	}
	tsOut := hdr // where the sink finds the time
	switch c.op {
	case "php", "vpn":
		tsOut -= 4
	case "push":
		tsOut += 4
	case "ip":
	}
	if c.backend == "drop" {
		tsOut = hdr
	}
	return f, hdr, tsOut
}

func (b *benchRig) counters(dev int) (pkts, bytes uint64, hist []uint64) {
	v := percpuSum(b.cnt[dev], 0, 2)
	hist = make([]uint64, 1024)
	for i := range hist {
		hist[i] = percpuSum(b.hist[dev], uint32(i), 1)[0]
	}
	return v[0], v[1], hist
}

func (b *benchRig) run(c benchCase, dur time.Duration) benchResult {
	t := b.t
	f, hdr, tsOut := b.frame(c)
	// the backend
	switch c.backend {
	case "drop", "redirect", "ip":
		b.backend(mplsBackendLinux, true)
	default:
		b.backend(c.backend, true)
	}
	switch c.op {
	case "swap", "push", "php":
		depthOut := 1
		if c.op == "push" {
			depthOut = 2
		}
		b.install(c.op, c.lfib, depthOut)
	}
	var progFD = -1
	switch c.backend {
	case "drop":
		b.sinkTS[0] = 0
		fd := b.sinkProgs[[2]int{0, tsOut}]
		if fd == 0 {
			fd = benchLoad(t, benchSink(b.cnt[0], b.hist[0], int16(tsOut)), "bench_sink")
			b.sinkProgs[[2]int{0, tsOut}] = fd
		}
		if err := xdpSet(b.idx["d0"], fd, xdpFlagsDrv); err != nil {
			t.Fatal(err)
		}
		defer xdpSet(b.idx["d0"], -1, xdpFlagsDrv)
		progFD = fd
	case "redirect":
		if err := xdpSet(b.idx["d0"], b.redirFD, xdpFlagsDrv); err != nil {
			t.Fatal(err)
		}
		defer xdpSet(b.idx["d0"], -1, xdpFlagsDrv)
		progFD = b.redirFD
	case mplsBackendLinux:
	default:
		if bm, ok := b.f.accel.(*bpfMPLS); ok {
			hook := map[string]string{mplsBackendTC: "tc", "xdp-generic": "xdp-generic", "xdp-native": "xdp-native"}[c.backend]
			progFD = bm.progs[mplsProgKey{hook, true}]
		}
	}
	sinkDev := 0
	if c.op == "vpn" {
		sinkDev = 1
	}
	if c.backend != "drop" {
		b.sinkFor(sinkDev, tsOut)
	}
	// the generator
	tl := (hdr + 7) &^ 7
	tmpl := make([]byte, 64)
	copy(tmpl, f[:min(tl, len(f))])
	benchMapSet(t, b.tmpl, 0, tmpl)
	n := c.lfib
	if c.dist == "single" || c.op == "vpn" {
		n = 1
	}
	size := 1 << bits.Len(uint(max(n, 1)-1))
	ttlBOS := uint32(64)
	if c.depth == 1 || c.op == "vpn" {
		ttlBOS |= 0x100
	}
	for i := range size {
		lab := uint32(benchLabelBase + i%n)
		if c.op == "vpn" {
			lab = benchVPNLabel
		}
		benchMapSet(t, b.lbl, uint32(i), binary.BigEndian.AppendUint32(nil, lab<<12|ttlBOS))
	}
	gen := benchLoad(t, benchGen(b.tmpl, b.lbl, b.ctr, int32(size-1), int16(tl), int16(hdr), c.op != "ip", int32(b.idx["g0"])), "bench_gen")
	defer syscall.Close(gen)
	// Each core runs one long BPF_PROG_TEST_RUN call (a call costs tens of
	// milliseconds to set up), which a signal ends. The rates come from samples
	// taken while every call is running.
	cntDev := sinkDev
	cpus := make([]int, c.cores)
	for k := range cpus {
		cpus[k] = (1 + k) % runtime.NumCPU()
	}
	type sample struct {
		t                time.Time
		pkts, bytes, gen uint64
		busy             int64
		st               MPLSAccelStatus
		rt, rc           uint64
	}
	snap := func() sample {
		v := percpuSum(b.cnt[cntDev], 0, 2)
		return sample{t: time.Now(), pkts: v[0], bytes: v[1], gen: percpuSum(b.ctr, 0, 1)[0], busy: cpuBusy(cpus),
			st: b.f.Status(false), rt: fdinfoField(progFD, "run_time_ns"), rc: fdinfoField(progFD, "run_cnt")}
	}
	generate := func(d time.Duration, batch uint32, cores int) (s0, s1 sample) {
		var stop atomic.Bool
		var wg sync.WaitGroup
		tids := make([]atomic.Int32, cores)
		for k := range cores {
			wg.Add(1)
			go func(k int) {
				defer wg.Done()
				runtime.LockOSThread()
				defer runtime.UnlockOSThread()
				if err := pinThread(cpus[k]); err != nil {
					t.Errorf("pin %d: %v", cpus[k], err)
					return
				}
				tids[k].Store(int32(syscall.Gettid()))
				for !stop.Load() {
					if err := liveRun(gen, f, 1<<30, batch); err != nil && err != syscall.EINTR && err != syscall.EAGAIN {
						t.Errorf("generator: %v", err)
						return
					}
				}
			}(k)
		}
		time.Sleep(400 * time.Millisecond) // the calls' set-up
		s0 = snap()
		time.Sleep(d)
		s1 = snap()
		stop.Store(true)
		finished := make(chan struct{})
		go func() { wg.Wait(); close(finished) }()
		for {
			for k := range tids {
				if tid := tids[k].Load(); tid != 0 {
					_ = syscall.Tgkill(syscall.Getpid(), int(tid), syscall.SIGURG)
				}
			}
			select {
			case <-finished:
				return s0, s1
			case <-time.After(10 * time.Millisecond):
			}
		}
	}
	s0, s1 := generate(dur, 64, c.cores)
	r := benchResult{benchCase: c, sent: s1.gen - s0.gen, got: s1.pkts - s0.pkts, bytes: s1.bytes - s0.bytes, secs: s1.t.Sub(s0.t).Seconds()}
	if r.got == 0 {
		// a rate of zero is a broken rig, not a result
		t.Errorf("%s %s %dB: nothing reached the sink (%d frames generated); %s", c.backend, c.op, c.size, r.sent, benchDevStats())
	}
	if r.got > 0 {
		r.cpuNS = float64(s1.busy-s0.busy) / float64(r.got)
	}
	if s1.rc > s0.rc {
		r.progNS = float64(s1.rt-s0.rt) / float64(s1.rc-s0.rc)
	}
	r.accel, r.punted = s1.st.Accelerated-s0.st.Accelerated, s1.st.Punted-s0.st.Punted
	// latency with one frame in flight: batches of one
	if c.cores == 1 {
		_, _, h0 := b.counters(cntDev)
		generate(dur/4, 1, 1)
		time.Sleep(20 * time.Millisecond)
		_, _, h1 := b.counters(cntDev)
		var tot uint64
		for i := range h1 {
			h1[i] -= h0[i]
			tot += h1[i]
		}
		var acc uint64
		for i, v := range h1 {
			if acc < tot/2 && acc+v >= tot/2 {
				r.lat50 = float64(i*128+64) / 1000
			}
			if acc < tot*99/100 && acc+v >= tot*99/100 {
				r.lat99 = float64(i*128+64) / 1000
			}
			acc += v
		}
	}
	return r
}

func (r benchResult) row() string {
	pps := float64(r.got) / r.secs
	loss := 0.0
	if r.sent > 0 {
		loss = 100 * (1 - float64(r.got)/float64(r.sent))
	}
	lat := ""
	if r.lat50 > 0 {
		lat = fmt.Sprintf("%.1f / %.1f", r.lat50, r.lat99)
	}
	prog := ""
	if r.progNS > 0 {
		prog = fmt.Sprintf("%.0f", r.progNS)
	}
	return fmt.Sprintf("| %s | %s | %d | %d | %d | %s | %d | %.3f | %.2f | %.1f | %.0f | %s | %s | %d | %d |",
		r.backend, r.op, r.size, r.lfib, r.depth, r.dist, r.cores, pps/1e6, pps*float64(r.size)*8/1e9, loss, r.cpuNS, prog, lat, r.accel, r.punted)
}

const benchHeader = "| backend | op | frame B | LFIB | labels | labels used | cores | Mpps | Gbit/s | loss % | CPU ns/pkt | prog ns | latency µs p50 / p99 | accelerated | punted |\n|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|"

// benchDevStats gives the veths' packet and drop counters, for a run that
// delivered nothing.
func benchDevStats() string {
	var s strings.Builder
	for _, d := range []string{"g0", "d0", "d1", "s1", "d3", "s3"} {
		fmt.Fprintf(&s, "%s:", d)
		for _, k := range []string{"rx_packets", "rx_dropped", "tx_packets", "tx_dropped"} {
			v, _ := os.ReadFile("/sys/class/net/" + d + "/statistics/" + k)
			fmt.Fprintf(&s, " %s=%s", k, strings.TrimSpace(string(v)))
		}
		s.WriteString("; ")
	}
	return s.String()
}

func benchEnv() string {
	var s strings.Builder
	sh := func(c string) string {
		out, _ := exec.Command("sh", "-c", c).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	fmt.Fprintf(&s, "- kernel: `%s`\n", sh("uname -srm"))
	fmt.Fprintf(&s, "- CPU: %s, %d CPUs online\n", sh("grep -m1 'model name' /proc/cpuinfo | cut -d: -f2"), runtime.NumCPU())
	fmt.Fprintf(&s, "- virtualisation: %s\n", sh("cat /sys/class/dmi/id/product_name 2>/dev/null; grep -m1 -o hypervisor /proc/cpuinfo"))
	fmt.Fprintf(&s, "- devices: veth pairs, GRO on d0, s1 and s3 (set and read back by the rig); MTU 1500\n")
	fmt.Fprintf(&s, "- BPF JIT: %s, MPLS in the kernel: %v\n", sh("cat /proc/sys/net/core/bpf_jit_enable 2>/dev/null || echo 'always on (no sysctl)'"), mplsAvailable())
	return s.String()
}

func TestMPLSBench(t *testing.T) {
	if os.Getenv("MPLS_BENCH") == "" {
		t.Skip("set MPLS_BENCH=1 (needs root; see lab/mpls/bench.sh)")
	}
	cores := 8
	quick := os.Getenv("MPLS_BENCH_QUICK") != ""
	if quick {
		cores = 4
	}
	cores = min(cores, runtime.NumCPU()-1)
	r := newDPRig(t, max(cores, 1), false)
	dpSh(t, "ip addr add 10.88.0.1/24 dev d0", "sysctl -qw kernel.bpf_stats_enabled=1")
	b := &benchRig{dpRig: r, t: t, sinkProgs: map[[2]int]int{}, maxCores: cores, quick: quick}
	b.ctr = benchMap(t, bpfMapPerCPUArray, 8, 1)
	b.tmpl = benchMap(t, bpfMapArray, 64, 1)
	b.lbl = benchMap(t, bpfMapArray, 4, 1<<17)
	for i := range 2 {
		b.cnt[i] = benchMap(t, bpfMapPerCPUArray, 16, 1)
		b.hist[i] = benchMap(t, bpfMapPerCPUArray, 8, 1024)
	}
	b.redirFD = benchLoad(t, benchRedirect(int32(r.idx["d1"])), "bench_redir")
	defer func() {
		for _, d := range []string{"d0", "s1", "s3"} {
			_ = xdpSet(r.idx[d], -1, xdpFlagsDrv)
		}
	}()
	if err := r.f.popToVRF(benchVPNLabel, r.idx["dpv"], 0, "dpv", true); err != nil {
		t.Fatal(err)
	}
	backends := []string{mplsBackendTC, "xdp-generic", "xdp-native"}
	if mplsAvailable() {
		backends = append([]string{mplsBackendLinux}, backends...)
	}
	refs := []string{"drop", "redirect", "ip"}
	dur := 2 * time.Second
	reps := 3
	sizes := []int{64, 128, 256, 512, 1024, 1500}
	lfibs := []int{100, 1000, 10000, 100000}
	coreList := []int{1, 2, 4, 8}
	if quick {
		dur, reps = 1500*time.Millisecond, 1
		sizes = []int{64, 512, 1500}
	}
	if v := os.Getenv("MPLS_BENCH_REPS"); v != "" {
		reps, _ = strconv.Atoi(v)
	}
	var out strings.Builder
	fmt.Fprintf(&out, "## Environment\n\n%s\n", benchEnv())
	fmt.Fprintf(&out, "Each row is the median of %d runs of %v (by packets per second).\n", reps, dur)
	runSet := func(title string, cs []benchCase) {
		fmt.Fprintf(&out, "\n## %s\n\n%s\n", title, benchHeader)
		for _, c := range cs {
			if c.cores > b.maxCores {
				continue
			}
			var rs []benchResult
			for range reps {
				rs = append(rs, b.run(c, dur))
			}
			sort.Slice(rs, func(i, j int) bool { return float64(rs[i].got)/rs[i].secs < float64(rs[j].got)/rs[j].secs })
			row := rs[len(rs)/2].row()
			t.Log(row)
			out.WriteString(row + "\n")
		}
	}
	var cs []benchCase
	// 1. frame sizes: swap of one label, 1000 labels used evenly
	for _, s := range sizes {
		for _, be := range append(refs, backends...) {
			op := "swap"
			if be == "ip" {
				op = "ip"
			}
			cs = append(cs, benchCase{be, op, s, 1000, 1, "uniform", 1})
		}
	}
	runSet("Frame size (swap, 1 label, 1000-entry table, one core)", cs)
	// 2. table size and spread of labels
	cs = nil
	for _, n := range lfibs {
		for _, d := range []string{"uniform", "single"} {
			for _, be := range backends {
				cs = append(cs, benchCase{be, "swap", 64, n, 1, d, 1})
			}
		}
	}
	runSet("Label table size (swap, 64-byte frames, one core)", cs)
	// 3. operations and stack depth
	cs = nil
	for _, op := range []struct {
		op    string
		depth int
	}{{"swap", 2}, {"swap", 3}, {"push", 1}, {"php", 1}, {"php", 2}, {"vpn", 1}} {
		for _, be := range backends {
			cs = append(cs, benchCase{be, op.op, 128, 1000, op.depth, "uniform", 1})
		}
	}
	runSet("Operations and label stack depth (128-byte frames, 1000-entry table, one core)", cs)
	// 4. cores
	cs = nil
	for _, k := range coreList {
		for _, be := range append([]string{"drop", "ip"}, backends...) {
			op := "swap"
			if be == "ip" {
				op = "ip"
			}
			cs = append(cs, benchCase{be, op, 64, 1000, 1, "uniform", k})
		}
	}
	runSet("Cores (swap, 64-byte frames, 1000-entry table)", cs)
	// 5. table updates: kernel (when it has MPLS) and map; 10000 labels
	b.upd = nil
	for _, be := range backends {
		b.backend(be, true)
		b.installed = ""
		ms0 := readMeminfo()
		b.installAs(be, "swap", 10000, 1)
		ms1 := readMeminfo()
		b.upd[len(b.upd)-1] += fmt.Sprintf(" %d |", (ms1["Slab"]-ms0["Slab"])*1024)
	}
	out.WriteString("\n## Label table updates (10000 labels installed through the label table, one at a time)\n\n" +
		"| backend | op | labels | total ms | p50 µs | p99 µs | map memory B | kernel slab change B |\n|---|---|---|---|---|---|---|---|\n")
	out.WriteString(strings.Join(b.upd, "\n") + "\n")
	if p := os.Getenv("MPLS_BENCH_OUT"); p != "" {
		if err := os.WriteFile(p, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("\n" + out.String())
}

func readMeminfo() map[string]int64 {
	b, _ := os.ReadFile("/proc/meminfo")
	m := map[string]int64{}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) > 0 {
			m[k], _ = strconv.ParseInt(f[0], 10, 64)
		}
	}
	return m
}

package main

// The history on disk (docs/monitoring.md#history): the whole store in one compressed
// file, written seldom and replaced atomically. The file is read back as data from
// outside: anything that does not add up is refused, and the history starts empty.

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"slices"
)

var historyFile = "/var/lib/bgprouter/history.db"

const (
	histMagic   = "BGPRHIST"
	histVersion = 1
)

// encode writes the store. It holds the lock throughout: the collector and the API wait
// for as long as it takes (a tenth of a second for some hundred series).
func (st *histStore) encode(w io.Writer) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	z, _ := gzip.NewWriterLevel(w, gzip.BestSpeed)
	crc := crc32.NewIEEE()
	o := bufio.NewWriterSize(io.MultiWriter(z, crc), 32<<10)
	num := func(v int64) { _ = binary.Write(o, binary.LittleEndian, v) }
	str := func(s string) {
		s = s[:min(len(s), 1<<10)]
		num(int64(len(s)))
		_, _ = o.WriteString(s)
	}
	arr := func(a []uint16) { _ = binary.Write(o, binary.LittleEndian, a) }
	_, _ = o.WriteString(histMagic)
	num(histVersion)
	for i, l := range histLevels {
		num(l.step)
		num(int64(l.n))
		num(st.last[i])
	}
	num(st.time)
	all := st.sorted()
	num(int64(len(all)))
	for _, s := range all {
		for _, x := range []string{s.key.Metric, s.key.Object, s.key.VRF, s.label, s.vrf} {
			str(x)
		}
		num(s.seen)
		for i := range histLevels {
			arr(s.avg[i])
			if i > 0 {
				arr(s.max[i])
			}
		}
	}
	num(int64(len(st.events)))
	for _, e := range st.events {
		num(e.Time)
		up := int64(0)
		if e.Up {
			up = 1
		}
		num(up)
		for _, x := range []string{e.Kind, e.Object, e.VRF, e.Text} {
			str(x)
		}
	}
	if err := o.Flush(); err != nil {
		return err
	}
	if err := binary.Write(z, binary.LittleEndian, crc.Sum32()); err != nil {
		return err
	}
	return z.Close()
}

var errHistFile = errors.New("damaged history file")

// decodeHistory reads a saved store. Series beyond limit are left out.
func decodeHistory(r io.Reader, limit int) (st *histStore, err error) {
	defer func() {
		if p := recover(); p != nil {
			st, err = nil, fmt.Errorf("%w: %v", errHistFile, p)
		}
	}()
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errHistFile, err)
	}
	crc := crc32.NewIEEE()
	in := io.TeeReader(bufio.NewReaderSize(z, 32<<10), crc)
	var bad error
	read := func(v any) {
		if bad == nil {
			bad = binary.Read(in, binary.LittleEndian, v)
		}
	}
	num := func(lo, hi int64) int64 {
		var v int64
		if read(&v); bad == nil && (v < lo || v > hi) {
			bad = errors.New("a number is out of range")
		}
		if bad != nil {
			return lo
		}
		return v
	}
	str := func() string {
		b := make([]byte, num(0, 1<<10))
		read(b)
		return string(b)
	}
	const forever = 1 << 40
	magic := make([]byte, len(histMagic))
	read(magic)
	if bad != nil || string(magic) != histMagic {
		return nil, errHistFile
	}
	if v := num(0, forever); v != histVersion {
		return nil, fmt.Errorf("history file of version %d: not supported", v)
	}
	st = newHistStore(limit)
	var last [len(histLevels)]int64
	for i, l := range histLevels {
		if num(0, forever) != l.step || num(0, forever) != int64(l.n) {
			return nil, errHistFile
		}
		last[i] = num(0, forever)
	}
	st.time = num(0, forever)
	for i, l := range histLevels {
		if last[i] != st.time/l.step {
			return nil, errHistFile
		}
	}
	st.last = last
	n := num(0, histMaxSeries)
	for ; n > 0 && bad == nil; n-- {
		s := newHistSeries(histKey{str(), str(), str()})
		s.label, s.vrf = str(), str()
		s.seen = num(0, st.time)
		for i := range histLevels {
			read(s.avg[i])
			if i > 0 {
				read(s.max[i])
			}
		}
		if bad == nil && histMetricOf(s.key.Metric) != nil && len(st.series) < limit {
			st.series[s.key] = s
		}
	}
	for n = num(0, histMaxEvents); n > 0 && bad == nil; n-- {
		e := histEvent{Time: num(0, forever), Up: num(0, 1) == 1}
		e.Kind, e.Object, e.VRF, e.Text = str(), str(), str(), str()
		st.events = append(st.events, e)
	}
	if bad != nil {
		return nil, fmt.Errorf("%w: %v", errHistFile, bad)
	}
	want := crc.Sum32()
	var got uint32
	if read(&got); bad != nil || got != want {
		return nil, fmt.Errorf("%w: wrong checksum", errHistFile)
	}
	slices.SortStableFunc(st.events, func(a, b histEvent) int { return int(a.Time - b.Time) })
	return st, nil
}

// save writes the store to path and returns the size of the file.
func (st *histStore) save(path string) (int, error) {
	var b bytes.Buffer
	if err := st.encode(&b); err != nil {
		return 0, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	return b.Len(), atomicWriteFile(path, b.Bytes(), 0o600)
}

func loadHistory(path string, limit int) (*histStore, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return decodeHistory(f, limit)
}

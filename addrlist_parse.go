package main

// The formats of address lists. Each parser calls add for every entry and counts what is
// no entry in the listContent; it returns an error for a document that ends too early or
// is not of its format at all.
//
//	text   one entry per line: address, prefix, "A-B", or address and mask; what follows
//	       is ignored, and so are lines that start with # ; or //
//	csv    a column with one of those, or two columns with the first and last address;
//	       optionally only rows with a given value in another column
//	json   the strings at one or more paths of field names; arrays are walked through, "*"
//	       is any field; several documents may follow each other (JSON lines)

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
)

// AddrListFormat is "format ..." of an address list.
type AddrListFormat struct {
	Type string `json:"type"` // text, csv or json
	// csv: columns count from 1
	Column    int    `json:"column,omitempty"`
	EndColumn int    `json:"end_column,omitempty"`
	Where     int    `json:"where_column,omitempty"`
	Equals    string `json:"where_value,omitempty"`
	Delimiter string `json:"delimiter,omitempty"` // comma (default), semicolon, tab, pipe
	// json: "prefixes.ipv4Prefix"
	Paths []string `json:"paths,omitempty"`
}

var csvDelimiters = map[string]rune{"": ',', "comma": ',', "semicolon": ';', "tab": '\t', "pipe": '|'}

const csvMaxColumn = 100

func (f *AddrListFormat) validate() error {
	csvSet := f.Column != 0 || f.EndColumn != 0 || f.Where != 0 || f.Equals != "" || f.Delimiter != ""
	switch f.Type {
	case "text":
		if csvSet || len(f.Paths) > 0 {
			return fmt.Errorf("format text has no options")
		}
	case "csv":
		for _, n := range []int{f.Column, max(f.EndColumn, 1), max(f.Where, 1)} {
			if n < 1 || n > csvMaxColumn {
				return fmt.Errorf("format csv: column %d: 1-%d", n, csvMaxColumn)
			}
		}
		if f.EndColumn < 0 || f.Where < 0 || (f.Where > 0) != (f.Equals != "") || len(f.Paths) > 0 {
			return fmt.Errorf("format csv: column N [to N] [where N VALUE] [delimiter ...]")
		}
		if _, ok := csvDelimiters[f.Delimiter]; !ok || f.Delimiter == "comma" {
			return fmt.Errorf("format csv: delimiter %q: semicolon, tab or pipe", f.Delimiter)
		}
	case "json":
		if csvSet || len(f.Paths) == 0 || len(f.Paths) > 16 {
			return fmt.Errorf("format json: 1-16 paths")
		}
		for _, p := range f.Paths {
			if len(p) > 200 || strings.ContainsAny(p, " \t\r\n") {
				return fmt.Errorf("format json: bad path %q", p)
			}
			for _, k := range strings.Split(p, ".") {
				if k == "" {
					return fmt.Errorf("format json: bad path %q: field names separated by dots", p)
				}
			}
		}
	default:
		return fmt.Errorf("format %q: text, csv or json", f.Type)
	}
	return nil
}

// text is the format as configured.
func (f *AddrListFormat) text() string {
	switch f.Type {
	case "csv":
		s := fmt.Sprintf("csv column %d", f.Column)
		if f.EndColumn != 0 {
			s += fmt.Sprintf(" to %d", f.EndColumn)
		}
		if f.Where != 0 {
			s += fmt.Sprintf(" where %d %s", f.Where, f.Equals)
		}
		if f.Delimiter != "" {
			s += " delimiter " + f.Delimiter
		}
		return s
	case "json":
		return "json " + strings.Join(f.Paths, " ")
	}
	return f.Type
}

type addrAdd func(s ipSpan, v6 bool) error

func (f *AddrListFormat) parse(body []byte, c *listContent, add addrAdd) error {
	body = bytes.TrimPrefix(body, []byte("\xef\xbb\xbf"))
	switch f.Type {
	case "csv":
		return f.parseCSV(body, c, add)
	case "json":
		return f.parseJSON(body, c, add)
	}
	return parseAddrText(body, c, add)
}

// parseEntry reads an address, a prefix or "A-B".
func parseEntry(s string) (ipSpan, bool, bool) {
	if i := strings.IndexByte(s, '-'); i > 0 {
		return parseEnds(strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]))
	}
	if strings.IndexByte(s, '/') < 0 {
		return parseEnds(s, s)
	}
	p, err := netip.ParsePrefix(s)
	if err != nil || p.Addr().Is4In6() {
		return ipSpan{}, false, false
	}
	return prefixSpan(p), p.Addr().Is6(), true
}

func parseEnds(a, b string) (s ipSpan, v6, ok bool) {
	lo, err := netip.ParseAddr(a)
	if err != nil {
		return s, false, false
	}
	hi := lo
	if a != b {
		if hi, err = netip.ParseAddr(b); err != nil {
			return s, false, false
		}
	}
	if lo.Zone() != "" || hi.Zone() != "" || lo.Is4In6() || hi.Is4In6() || lo.Is4() != hi.Is4() || hi.Less(lo) {
		return s, false, false
	}
	return ipSpan{ipNum(lo), ipNum(hi)}, lo.Is6(), true
}

func addrSep(r rune) bool { return r == ' ' || r == '\t' || r == ';' || r == '#' || r == ',' }

func parseAddrText(body []byte, c *listContent, add addrAdd) error {
	for len(body) > 0 {
		line := body
		if i := bytes.IndexByte(body, '\n'); i >= 0 {
			line, body = body[:i], body[i+1:]
		} else {
			body = nil
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' || line[0] == ';' || line[0] == '/' && len(line) > 1 && line[1] == '/' {
			continue
		}
		if len(line) > 1000 {
			c.badEntry(string(line[:60]))
			continue
		}
		t := string(line)
		first, rest := t, ""
		if i := strings.IndexFunc(t, addrSep); i >= 0 {
			first, rest = t[:i], strings.TrimLeft(t[i:], " \t")
		}
		s, v6, ok := parseEntry(first)
		if ok && rest != "" {
			// "A - B" and "A MASK"
			second := rest
			if r, dash := strings.CutPrefix(rest, "-"); dash {
				second = strings.TrimLeft(r, " \t")
				if i := strings.IndexFunc(second, addrSep); i >= 0 {
					second = second[:i]
				}
				s, v6, ok = parseEnds(first, second)
			} else if !v6 && strings.IndexByte(first, '/') < 0 {
				if i := strings.IndexFunc(second, addrSep); i >= 0 {
					second = second[:i]
				}
				if n, isMask := dottedMask(second); isMask {
					a, _ := netip.ParseAddr(first)
					s = prefixSpan(netip.PrefixFrom(a, n))
				}
			}
		}
		if !ok {
			c.badEntry(t)
			continue
		}
		if err := add(s, v6); err != nil {
			return err
		}
	}
	return nil
}

// dottedMask reads a subnet mask such as 255.255.255.0.
func dottedMask(s string) (int, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() {
		return 0, false
	}
	m := uint32(ipNum(a).lo)
	n := 0
	for m&(1<<31) != 0 {
		n++
		m <<= 1
	}
	return n, n > 0 && m == 0
}

func (f *AddrListFormat) parseCSV(body []byte, c *listContent, add addrAdd) error {
	r := csv.NewReader(bytes.NewReader(body))
	r.Comma, r.Comment, r.FieldsPerRecord, r.LazyQuotes, r.ReuseRecord = csvDelimiters[f.Delimiter], '#', -1, true, true
	field := func(rec []string, n int) string {
		if n > len(rec) {
			return ""
		}
		return strings.TrimSpace(rec[n-1])
	}
	for row := 0; ; row++ {
		rec, err := r.Read()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if f.Where != 0 && !strings.EqualFold(field(rec, f.Where), f.Equals) {
			continue
		}
		v := field(rec, f.Column)
		s, v6, ok := parseEntry(v)
		if f.EndColumn != 0 {
			s, v6, ok = parseEnds(v, field(rec, f.EndColumn))
		}
		if !ok {
			if row > 0 { // the first row may be the headings
				c.badEntry(strings.Join(rec, string(r.Comma)))
			}
			continue
		}
		if err := add(s, v6); err != nil {
			return err
		}
	}
}

const jsonMaxDepth = 64

func (f *AddrListFormat) parseJSON(body []byte, c *listContent, add addrAdd) error {
	var paths [][]string
	for _, p := range f.Paths {
		paths = append(paths, strings.Split(p, "."))
	}
	d := json.NewDecoder(bytes.NewReader(body))
	leaf := func(s string) error {
		sp, v6, ok := parseEntry(strings.TrimSpace(s))
		if !ok {
			c.badEntry(s)
			return nil
		}
		return add(sp, v6)
	}
	docs := 0
	for ; ; docs++ {
		err := walkJSON(d, paths, 0, leaf)
		if err == io.EOF && docs > 0 {
			return nil
		}
		if err != nil {
			if err == io.EOF {
				return errors.New("the document is empty")
			}
			return fmt.Errorf("JSON: %w", err)
		}
	}
}

// walkJSON reads one value and calls leaf for the strings at the paths. io.EOF means that
// nothing was left to read; a value that ends too early is io.ErrUnexpectedEOF.
func walkJSON(d *json.Decoder, paths [][]string, depth int, leaf func(string) error) error {
	if depth > jsonMaxDepth {
		return errors.New("nested too deep")
	}
	t, err := d.Token()
	if err != nil {
		if err == io.EOF && depth > 0 {
			return io.ErrUnexpectedEOF
		}
		return err
	}
	switch v := t.(type) {
	case json.Delim:
		for d.More() {
			sub := paths
			if v == '{' {
				k, err := d.Token()
				if err != nil {
					return noEOF(err)
				}
				name, _ := k.(string)
				sub = nil
				for _, p := range paths {
					if len(p) > 0 && (p[0] == name || p[0] == "*") {
						sub = append(sub, p[1:])
					}
				}
			}
			if err := walkJSON(d, sub, depth+1, leaf); err != nil {
				return noEOF(err)
			}
		}
		_, err := d.Token() // the closing bracket
		return noEOF(err)
	case string:
		for _, p := range paths {
			if len(p) == 0 {
				return leaf(v)
			}
		}
	}
	return nil
}

func noEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

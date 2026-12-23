package main

// What a user below privilege 15 must not read although it is part of what everyone may
// ask for: a read-write SNMP community. The configuration shows community strings, as on
// IOS, because the string is the entry's name; but whoever knows a read-write one can
// change the router. For users who may not change it themselves the string is hidden, in
// every answer of the configuration API: a wrapper around the answers, so that a new
// endpoint there is covered too.

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// privileged reports whether the request's user may change the router.
func privileged(req *http.Request) bool {
	level, _ := requestPrivilege(req)
	return level >= privAdmin
}

var writeCommunityRE = regexp.MustCompile(`(?m)^([ +-]*snmp-server community )(\S+)((?: view \S+)? rw\b.*)$`)

// maskWriteCommunities hides read-write communities in configuration text.
func maskWriteCommunities(text string) string {
	names := map[string]bool{}
	for _, m := range writeCommunityRE.FindAllStringSubmatch(text, -1) {
		names[m[2]] = true
	}
	text = writeCommunityRE.ReplaceAllString(text, "${1}"+redacted+"${3}")
	if len(names) == 0 || !strings.Contains(text, "snmp mib community-map ") {
		return text
	}
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		pre, rest, ok := strings.Cut(l, "snmp mib community-map ")
		if name, tail, _ := strings.Cut(rest, " "); ok && names[name] {
			lines[i] = pre + "snmp mib community-map " + redacted + " " + tail
		}
	}
	return strings.Join(lines, "\n")
}

// maskWriteCommunitiesJSON does the same to the JSON form.
func maskWriteCommunitiesJSON(b []byte) []byte {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return b
	}
	names := map[string]bool{}
	var walk func(v any, f func(m map[string]any))
	walk = func(v any, f func(m map[string]any)) {
		switch x := v.(type) {
		case map[string]any:
			f(x)
			for _, e := range x {
				walk(e, f)
			}
		case []any:
			for _, e := range x {
				walk(e, f)
			}
		}
	}
	walk(v, func(m map[string]any) {
		if s, ok := m["community"].(string); ok && m["write"] == true {
			names[s] = true
			m["community"] = redacted
		}
	})
	if len(names) == 0 {
		return b
	}
	walk(v, func(m map[string]any) {
		if s, ok := m["community"].(string); ok && names[s] {
			m["community"] = redacted
		}
	})
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return b
	}
	return append(out, '\n')
}

// serveLowPriv answers a user below privilege 15.
func serveLowPriv(w http.ResponseWriter, req *http.Request, next http.Handler) {
	if req.URL.Path != "/api/config" && !strings.HasPrefix(req.URL.Path, "/api/config/") {
		next.ServeHTTP(w, req)
		return
	}
	m := &maskWriter{ResponseWriter: w, code: http.StatusOK}
	next.ServeHTTP(m, req)
	b := m.buf.Bytes()
	if strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
		b = maskWriteCommunitiesJSON(b)
	} else {
		b = []byte(maskWriteCommunities(string(b)))
	}
	if w.Header().Get("Content-Length") != "" {
		w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	}
	w.WriteHeader(m.code)
	_, _ = w.Write(b)
}

type maskWriter struct {
	http.ResponseWriter
	buf  bytes.Buffer
	code int
}

func (m *maskWriter) WriteHeader(code int)        { m.code = code }
func (m *maskWriter) Write(b []byte) (int, error) { return m.buf.Write(b) }

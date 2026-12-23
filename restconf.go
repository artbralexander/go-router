package main

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ============================================================================
// RESTCONF (RFC 8040), see docs/restconf.md: "restconf" with "ip http secure-server".
//
// It is part of the HTTPS server of the web UI, so logins, AAA, privilege levels, parser
// views, access classes, VRFs and lockouts are those of the HTTP API (secureHandlerWith).
// Reads are built from the models of yang_lib.go. An edit changes a copy of the
// configuration's data tree; what is different afterwards goes through changeConfig: an
// edit of the native model as a new JSON configuration, one of a published model as
// configuration lines (yIETFLines). As RFC 8040 section 1.4 wants, an edit is also saved.
// ============================================================================

const (
	restconfRoot = "/restconf"
	rcMaxBody    = 1 << 20
	rcMaxURL     = 4096
	rcMaxTime    = 2 * time.Minute // a commit can take a while
	yangJSON     = "application/yang-data+json"
	yangXML      = "application/yang-data+xml"
)

// restconfPath reports whether a request is for RESTCONF.
func restconfPath(req *http.Request) bool {
	p := req.URL.Path
	return p == restconfRoot || strings.HasPrefix(p, restconfRoot+"/")
}

// restconfForged reports a change that a web page of another site made a browser send. The
// API asks for the header X-Requested-With, which RESTCONF clients do not know. Browsers
// name the origin of such requests, and ask before they send the media types used here.
func restconfForged(req *http.Request) bool {
	if req.Header.Get("X-Requested-With") == "bgprouter" {
		return false
	}
	if o := req.Header.Get("Origin"); o != "" {
		u, err := url.Parse(o)
		return err != nil || u.Host != req.Host
	}
	s := req.Header.Get("Sec-Fetch-Site")
	return s != "" && s != "same-origin" && s != "none"
}

type restconfServer struct {
	*yangData
	busy chan struct{} // bounds how many trees are built at once
}

// restconfHandler answers RESTCONF requests and hands on the others.
func (r *Router) restconfHandler(api http.Handler) http.Handler {
	s := &restconfServer{yangData: &yangData{r: r, api: api}, busy: make(chan struct{}, 4)}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		on := r.config() != nil && r.config().RESTCONF
		switch {
		case on && req.URL.Path == "/.well-known/host-meta" && (req.Method == http.MethodGet || req.Method == http.MethodHead):
			w.Header().Set("Content-Type", "application/xrd+xml")
			_, _ = io.WriteString(w, "<XRD xmlns='http://docs.oasis-open.org/ns/xri/xrd-1.0'>\n  <Link rel='restconf' href='"+restconfRoot+"'/>\n</XRD>\n")
		case !restconfPath(req):
			api.ServeHTTP(w, req)
		case !on:
			http.Error(w, "RESTCONF is off (restconf)", http.StatusNotFound)
		case req.TLS == nil && !rcLocal(req):
			http.Error(w, "RESTCONF needs HTTPS (ip http secure-server)", http.StatusForbidden)
		case len(req.URL.EscapedPath())+len(req.URL.RawQuery) > rcMaxURL:
			http.Error(w, "the URL is too long", http.StatusRequestURITooLong)
		default:
			s.serve(w, req)
		}
	})
}

// rcLocal: the request came over the API socket, which needs no TLS.
func rcLocal(req *http.Request) bool {
	_, ok := req.Context().Value(peerUIDKey{}).(int)
	return ok || fromAPISocket(req)
}

func (s *restconfServer) serve(w http.ResponseWriter, req *http.Request) {
	// a client that sends or reads too slowly is given up (event streams set their own)
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(rcMaxTime))
	_ = rc.SetWriteDeadline(time.Now().Add(rcMaxTime))
	defer func() { // the connection may carry more requests
		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.SetWriteDeadline(time.Time{})
	}()
	enc, err := rcAccept(req)
	if err == nil {
		err = s.route(w, req, enc)
	}
	if err != nil {
		rcFail(w, enc, err)
	}
}

// rcFail writes an error in the form of RFC 8040 section 7.1.
func rcFail(w http.ResponseWriter, xml bool, err error) {
	var e *yError
	if !errors.As(err, &e) {
		e = yErr(http.StatusInternalServerError, "operation-failed", "", "%v", err)
	}
	typ := "protocol"
	if e.App {
		typ = "application"
	}
	var b strings.Builder
	msg := strings.ToValidUTF8(strings.Map(func(r rune) rune {
		if r < ' ' && r != '\n' && r != '\t' {
			return ' '
		}
		return r
	}, e.Msg), "?")
	if xml {
		w.Header().Set("Content-Type", yangXML)
		b.WriteString("<errors xmlns=\"urn:ietf:params:xml:ns:yang:ietf-restconf\">\n  <error>\n    <error-type>" + typ + "</error-type>\n    <error-tag>" + e.Tag + "</error-tag>\n    <error-message>")
		yXMLText(&b, msg)
		b.WriteString("</error-message>\n  </error>\n</errors>\n")
	} else {
		w.Header().Set("Content-Type", yangJSON)
		b.WriteString(`{"ietf-restconf:errors": {"error": [{"error-type": "` + typ + `", "error-tag": "` + e.Tag + `", `)
		if e.Path != "" {
			b.WriteString(`"error-path": `)
			yJSONString(&b, e.Path)
			b.WriteString(", ")
		}
		b.WriteString(`"error-message": `)
		yJSONString(&b, msg)
		b.WriteString("}]}}\n")
	}
	w.WriteHeader(e.Code)
	_, _ = io.WriteString(w, b.String())
}

// restconfErrors turns the one-line refusals of the shared handlers (login, privilege,
// access class) into RESTCONF errors.
type restconfErrors struct {
	http.ResponseWriter
	xml  bool
	code int
}

func newRestconfErrors(w http.ResponseWriter, req *http.Request) *restconfErrors {
	xml, _ := rcAccept(req)
	return &restconfErrors{ResponseWriter: w, xml: xml}
}

func (w *restconfErrors) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *restconfErrors) WriteHeader(code int) {
	if code >= 400 && strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		w.code = code // the text follows
		return
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *restconfErrors) Write(b []byte) (int, error) {
	if w.code == 0 {
		return w.ResponseWriter.Write(b)
	}
	code := w.code
	w.code = 0
	w.Header().Del("Content-Length")
	tag := map[int]string{401: "access-denied", 403: "access-denied", 404: "invalid-value", 413: "too-big", 414: "too-big", 429: "resource-denied"}[code]
	rcFail(w.ResponseWriter, w.xml, yErr(code, orStr(tag, "operation-failed"), "", "%s", strings.TrimSpace(string(b))))
	return len(b), nil
}

// rcAccept chooses the encoding of the answer: true for XML.
func rcAccept(req *http.Request) (xml bool, err error) {
	best := -1.0
	for _, part := range strings.Split(strings.Join(req.Header.Values("Accept"), ","), ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		t, p, err := mime.ParseMediaType(part)
		if err != nil {
			continue
		}
		q := 1.0
		if v, err := strconv.ParseFloat(p["q"], 64); err == nil {
			q = v
		}
		isXML := false
		switch t {
		case yangJSON, "application/json", "*/*", "application/*", "text/event-stream", "application/yang", "application/xrd+xml":
		case yangXML, "application/xml", "text/xml":
			isXML = true
		default:
			continue
		}
		if q > best && q > 0 {
			best, xml = q, isXML
		}
	}
	if best < 0 && len(req.Header.Values("Accept")) > 0 {
		return false, yErr(http.StatusNotAcceptable, "invalid-value", "", "the answer can be %s or %s", yangJSON, yangXML)
	}
	return xml, nil
}

func (s *restconfServer) send(w http.ResponseWriter, xml bool, ds []*yData) {
	var b strings.Builder
	if xml {
		w.Header().Set("Content-Type", yangXML)
		writeYXML(&b, ds, "", yangSchemaOf().mods, "")
	} else {
		w.Header().Set("Content-Type", yangJSON)
		writeYJSON(&b, ds, "", "")
		b.WriteByte('\n')
	}
	w.Header().Set("Content-Length", strconv.Itoa(b.Len()))
	_, _ = io.WriteString(w, b.String()) // net/http leaves out the body for HEAD
}

func rcAllow(w http.ResponseWriter, methods string) error {
	w.Header().Set("Allow", methods)
	return yErr(http.StatusMethodNotAllowed, "operation-not-supported", "", "this resource takes %s", methods)
}

// route finds the resource. The path is read as sent: keys may hold encoded slashes.
func (s *restconfServer) route(w http.ResponseWriter, req *http.Request, xml bool) error {
	path := strings.TrimSuffix(strings.TrimPrefix(req.URL.EscapedPath(), restconfRoot), "/")
	read := req.Method == http.MethodGet || req.Method == http.MethodHead
	first, rest, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	readOnly := func() error {
		if req.Method == http.MethodOptions {
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
			return nil
		}
		if !read {
			return rcAllow(w, "GET, HEAD, OPTIONS")
		}
		return nil
	}
	if first != "data" && len(req.URL.RawQuery) > 0 {
		return yErr(400, "invalid-value", "", "this resource has no query parameters")
	}
	sch := yangSchemaOf()
	text := func(name, body, value string) {
		if xml {
			w.Header().Set("Content-Type", yangXML)
			_, _ = io.WriteString(w, "<"+name+" xmlns=\"urn:ietf:params:xml:ns:yang:ietf-restconf\">"+body+"</"+name+">\n")
		} else {
			w.Header().Set("Content-Type", yangJSON)
			_, _ = io.WriteString(w, `{"ietf-restconf:`+name+`": `+value+"}\n")
		}
	}
	switch first {
	case "":
		if err := readOnly(); err != nil || !read {
			return err
		}
		v := sch.mods["ietf-yang-library"].Rev
		text("restconf", "<data/><operations/><yang-library-version>"+v+"</yang-library-version>", `{"data": {}, "operations": {}, "yang-library-version": "`+v+`"}`)
		return nil
	case "yang-library-version":
		if err := readOnly(); err != nil || !read {
			return err
		}
		v := sch.mods["ietf-yang-library"].Rev
		text(first, v, `"`+v+`"`)
		return nil
	case "yang":
		if err := readOnly(); err != nil || !read {
			return err
		}
		for name, body := range sch.text {
			if restconfRoot+path == sch.schemaPath(sch.mods[name]) {
				w.Header().Set("Content-Type", "application/yang")
				_, _ = io.WriteString(w, body)
				return nil
			}
		}
		return yErr(404, "invalid-value", "", "no such module: the YANG library lists the router's own")
	case "operations":
		return s.operation(w, req, xml, rest, text)
	case "streams":
		if err := readOnly(); err != nil || !read {
			return err
		}
		return telemetry.serveStream(w, req, rest)
	case "data":
		return s.data(w, req, xml, "/"+rest)
	}
	return yErr(404, "invalid-value", "", "no such resource: there are data, operations, streams and yang-library-version")
}

func (s *restconfServer) operation(w http.ResponseWriter, req *http.Request, xml bool, name string, text func(string, string, string)) error {
	sch := yangSchemaOf()
	if name == "" {
		switch req.Method {
		case http.MethodGet, http.MethodHead:
			var js []string
			x := ""
			for _, n := range sch.ops.Kids {
				js = append(js, `"`+n.Mod+":"+n.Name+`": [null]`)
				x += "<" + n.Name + " xmlns=\"" + sch.mods[n.Mod].NS + "\"/>"
			}
			text("operations", x, "{"+strings.Join(js, ", ")+"}")
			return nil
		case http.MethodOptions:
			w.Header().Set("Allow", "GET, HEAD, OPTIONS")
			return nil
		}
		return rcAllow(w, "GET, HEAD, OPTIONS")
	}
	mod, op, _ := strings.Cut(name, ":")
	if sch.ops.kid(mod, op) == nil {
		return yErr(404, "invalid-value", "", "no such operation: GET %s/operations lists them", restconfRoot)
	}
	switch req.Method {
	case http.MethodPost:
	case http.MethodOptions:
		w.Header().Set("Allow", "POST, OPTIONS")
		return nil
	default:
		return rcAllow(w, "POST, OPTIONS")
	}
	body, err := rcBody(req)
	if err != nil {
		return err
	}
	if t := strings.TrimSpace(body); t != "" { // an operation without parameters: at most an empty "input"
		in := &yNode{}
		in.add(&yNode{Name: "input", Mod: mod})
		var ds []*yData
		if rcBodyXML(req) {
			ds, err = parseYXML(t, in, sch.mods)
		} else {
			ds, err = parseYJSON(t, in)
		}
		if err != nil {
			return err
		}
		if len(ds) > 1 || len(ds) == 1 && len(ds[0].Kids) > 0 {
			return yErr(400, "unknown-element", "", "%s takes no input", op)
		}
	}
	m := changeMeta{Source: "restconf", Allow: roleAllow(req)}
	m.User, m.Session = requestIdentity(req)
	if _, err := s.r.writeMemory(m); err != nil {
		return rcChangeError(err, false)
	}
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func rcBodyXML(req *http.Request) bool {
	t, _, _ := mime.ParseMediaType(req.Header.Get("Content-Type"))
	return t == yangXML || t == "application/xml" || t == "text/xml"
}

func rcBody(req *http.Request) (string, error) {
	if req.Body == nil {
		return "", nil
	}
	b, err := io.ReadAll(http.MaxBytesReader(nil, req.Body, rcMaxBody))
	if err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			return "", yErr(http.StatusRequestEntityTooLarge, "too-big", "", "the body is larger than %d bytes", rcMaxBody)
		}
		return "", yErr(400, "malformed-message", "", "%v", err)
	}
	if len(b) == 0 {
		return "", nil
	}
	switch t, _, _ := mime.ParseMediaType(req.Header.Get("Content-Type")); t {
	case yangJSON, yangXML, "application/json", "application/xml", "text/xml":
		return string(b), nil
	}
	return "", yErr(http.StatusUnsupportedMediaType, "invalid-value", "", "send the body as %s or %s", yangJSON, yangXML)
}

// ---------------------------------------------------------------- paths

// yStep is one element of a data path; Keys is nil for a list as a whole.
type yStep struct {
	N    *yNode
	Keys []string
}

func (st yStep) match(d *yData) bool {
	if d.N != st.N {
		return false
	}
	if st.Keys == nil {
		return true
	}
	if d.N.Kind == yLeafList {
		return d.V == st.Keys[0]
	}
	return slices.Equal(d.key(), st.Keys)
}

// yParsePath reads an api-path (RFC 8040 section 3.5.3), still percent-encoded.
func yParsePath(root *yNode, path string) ([]yStep, error) {
	bad := func(tag, f string, a ...any) error { return yErr(400, tag, "", "path: "+f, a...) }
	var steps []yStep
	n := root
	for _, seg := range strings.Split(strings.Trim(path, "/"), "/") {
		if seg == "" && len(steps) == 0 {
			break
		}
		if len(steps) >= yMaxDepth {
			return nil, bad("too-big", "more than %d levels", yMaxDepth)
		}
		name, keys, hasKeys := strings.Cut(seg, "=")
		name, err := url.PathUnescape(name)
		if err != nil {
			return nil, bad("invalid-value", "%v", err)
		}
		k, err := yChild(n, name, n == root)
		if err != nil {
			err.(*yError).Code = 404 // a resource that does not exist
			return nil, err
		}
		st := yStep{N: k}
		if hasKeys {
			types := []yType{k.Type}
			switch {
			case k.Kind == yList && len(k.Keys) > 0:
				types = nil
				for _, key := range k.Keys {
					types = append(types, k.named(key).Type)
				}
			case k.Kind != yLeafList:
				return nil, bad("invalid-value", "%s has no key", name)
			}
			vals := strings.Split(keys, ",")
			if len(vals) != len(types) {
				return nil, bad("invalid-value", "%s has the keys %s: give %d values", name, orStr(strings.Join(k.Keys, ","), "(its value)"), len(types))
			}
			st.Keys = make([]string, len(vals))
			for i, v := range vals {
				if v, err = url.PathUnescape(v); err == nil {
					v, err = types[i].parse(v)
				}
				if err != nil {
					return nil, bad("invalid-value", "%s: %v", name, err)
				}
				st.Keys[i] = v
			}
		}
		steps = append(steps, st)
		n = k
	}
	for _, st := range steps[:max(len(steps)-1, 0)] {
		if st.N.Kind == yList && len(st.N.Keys) > 0 && st.Keys == nil {
			return nil, bad("missing-element", "%s: say which entry: %s=KEY", st.N.Name, st.N.Name)
		}
	}
	return steps, nil
}

// yFind returns what is at a path.
func yFind(root *yData, steps []yStep) []*yData {
	at := []*yData{root}
	for _, st := range steps {
		var next []*yData
		for _, d := range at {
			for _, k := range d.Kids {
				if st.match(k) {
					next = append(next, k)
				}
			}
		}
		at = next
	}
	return at
}

// yURL is the path of a data resource, for Location.
func yURL(steps []yStep) string {
	esc := func(s string) string {
		return strings.NewReplacer(",", "%2C", ":", "%3A", "=", "%3D").Replace(url.PathEscape(s))
	}
	out := ""
	for _, st := range steps {
		out += "/" + st.N.qname()
		if st.N.Parent != nil && st.N.Parent.Parent == nil && !strings.Contains(st.N.qname(), ":") {
			out = "/" + st.N.Mod + ":" + st.N.Name
		}
		for i, k := range st.Keys {
			out += map[bool]string{true: "=", false: ","}[i == 0] + esc(k)
		}
	}
	return out
}

// ---------------------------------------------------------------- query parameters

type rcQuery struct {
	content, insert string
	depth           int // 0: unbounded
	fields          *yFields
	point           string
}

// yFields is a tree of selected nodes; without kids everything below a node.
type yFields struct {
	name string // as given, with or without the module
	kids []*yFields
}

func rcParseQuery(req *http.Request) (rcQuery, error) {
	q := rcQuery{content: "all"}
	bad := func(f string, a ...any) (rcQuery, error) {
		return q, yErr(400, "invalid-value", "", "query: "+f, a...)
	}
	// url.ParseQuery refuses ";", which "fields" uses
	raw := strings.ReplaceAll(req.URL.RawQuery, ";", "%3B")
	vals, err := url.ParseQuery(raw)
	if err != nil {
		return bad("%v", err)
	}
	read := req.Method == http.MethodGet || req.Method == http.MethodHead
	for name, v := range vals {
		if len(v) != 1 {
			return bad("%.40s is there twice", name)
		}
		ok := false
		switch name {
		case "content":
			q.content, ok = v[0], read && slices.Contains([]string{"all", "config", "nonconfig"}, v[0])
		case "depth":
			n, err := strconv.Atoi(v[0])
			q.depth, ok = n, read && (v[0] == "unbounded" || err == nil && n >= 1 && n <= 65535)
		case "fields":
			if !read {
				break
			}
			p := &yFieldParser{s: v[0]}
			f, err := p.list(0)
			if err != nil || p.i != len(p.s) {
				return bad("fields: cannot read %.200q", v[0])
			}
			q.fields, ok = &yFields{kids: f}, true
		case "insert":
			q.insert, ok = v[0], (req.Method == http.MethodPost || req.Method == http.MethodPut) && slices.Contains([]string{"first", "last", "before", "after"}, v[0])
		case "point":
			q.point, ok = v[0], req.Method == http.MethodPost || req.Method == http.MethodPut
		}
		if !ok {
			return bad("%.40s=%.80s is not supported here", name, v[0])
		}
	}
	if (q.point != "") != (q.insert == "before" || q.insert == "after") {
		return bad("point goes with insert=before or insert=after")
	}
	return q, nil
}

type yFieldParser struct {
	s string
	i int
	n int
}

var errFields = errors.New("fields")

// list reads "a;b/c;d(e;f)" up to its end or a closing parenthesis.
func (p *yFieldParser) list(depth int) ([]*yFields, error) {
	var out []*yFields
	for {
		start := p.i
		for p.i < len(p.s) && !strings.ContainsRune(";/()", rune(p.s[p.i])) {
			p.i++
		}
		if p.n++; p.i == start || p.n > 1000 || depth > yMaxDepth {
			return nil, errFields
		}
		f := &yFields{name: p.s[start:p.i]}
		out = append(out, f)
		if p.i < len(p.s) && p.s[p.i] == '/' {
			p.i++
			sub := &yFieldParser{s: p.s, i: p.i, n: p.n}
			one, err := sub.one(depth + 1)
			if err != nil {
				return nil, err
			}
			f.kids, p.i, p.n = []*yFields{one}, sub.i, sub.n
		} else if p.i < len(p.s) && p.s[p.i] == '(' {
			p.i++
			kids, err := p.list(depth + 1)
			if err != nil || p.i >= len(p.s) || p.s[p.i] != ')' {
				return nil, errFields
			}
			p.i++
			f.kids = kids
		}
		if p.i >= len(p.s) || p.s[p.i] != ';' {
			return out, nil
		}
		p.i++
	}
}

// one reads a path without ";" at its level.
func (p *yFieldParser) one(depth int) (*yFields, error) {
	end := p.i
	for level := 0; end < len(p.s); end++ {
		switch p.s[end] {
		case '(':
			level++
		case ')':
			level--
		}
		if level < 0 || level == 0 && p.s[end] == ';' {
			break
		}
	}
	sub := &yFieldParser{s: p.s[:end], i: p.i, n: p.n}
	l, err := sub.list(depth)
	if err != nil || sub.i != end || len(l) != 1 {
		return nil, errFields
	}
	p.i, p.n = end, sub.n
	return l[0], nil
}

// check refuses names that the schema does not have: a typing error would otherwise be an
// empty answer.
func (f *yFields) check(n *yNode) error {
	for _, k := range f.kids {
		c, err := yChild(n, k.name, false)
		if err != nil && n.Parent == nil {
			c, err = yChild(n, k.name, true)
		}
		if err != nil {
			return err
		}
		if err := k.check(c); err != nil {
			return err
		}
	}
	return nil
}

// pick returns d with the selected nodes, and the keys of the entries they are in.
func (f *yFields) pick(d *yData) *yData {
	if len(f.kids) == 0 {
		return d
	}
	out := &yData{N: d.N, V: d.V}
	for _, k := range d.Kids {
		var sel *yFields
		for _, s := range f.kids {
			if s.name == k.N.Name || s.name == k.N.Mod+":"+k.N.Name {
				if sel == nil {
					sel = s
				} else if len(s.kids) == 0 || len(sel.kids) == 0 { // one of them wants everything
					sel = &yFields{}
				} else {
					sel = &yFields{kids: append(slices.Clone(sel.kids), s.kids...)}
				}
			}
		}
		if sel != nil {
			out.Kids = append(out.Kids, sel.pick(k))
		} else if d.N.isKey(k.N) {
			out.Kids = append(out.Kids, k)
		}
	}
	return out
}

// cut keeps depth levels; an entry at the last one shows its keys.
func (d *yData) cut(depth int) *yData {
	out := &yData{N: d.N, V: d.V}
	for _, k := range d.Kids {
		if depth > 1 {
			out.Kids = append(out.Kids, k.cut(depth-1))
		} else if d.N.isKey(k.N) {
			out.Kids = append(out.Kids, k)
		}
	}
	return out
}

func (n *yNode) hasState() bool {
	return n.State || slices.ContainsFunc(n.Kids, func(k *yNode) bool { return !k.Off && k.hasState() })
}

// ---------------------------------------------------------------- data resources

// etag identifies the running configuration in one encoding.
func rcETag(hash string, xml bool) string {
	if xml {
		return `"` + hash + `-xml"`
	}
	return `"` + hash + `"`
}

// rcTagIn reports whether an If-Match or If-None-Match header names the configuration.
func rcTagIn(h, hash string) bool {
	for _, t := range strings.Split(h, ",") {
		t = strings.TrimSpace(t)
		if t == "*" || t == rcETag(hash, false) || t == rcETag(hash, true) {
			return true
		}
	}
	return false
}

// changedAt is when the running configuration was last changed.
func (r *Router) changedAt(hash string) time.Time {
	if l, ok := cfgMgr(r.cfgPath).arch.latest(); ok && l.Hash == hash {
		return l.Time.Truncate(time.Second)
	}
	return r.started.Truncate(time.Second)
}

func (s *restconfServer) data(w http.ResponseWriter, req *http.Request, xml bool, path string) error {
	sch := yangSchemaOf()
	steps, err := yParsePath(sch.root, path)
	if err != nil {
		return err
	}
	target := sch.root
	if len(steps) > 0 {
		target = steps[len(steps)-1].N
	}
	allow := "GET, HEAD, OPTIONS"
	switch {
	case target.State:
	case len(steps) == 0:
		allow += ", POST, PUT, PATCH"
	case target.Kind == yContainer || target.Kind == yList && steps[len(steps)-1].Keys != nil:
		allow += ", POST, PUT, PATCH, DELETE"
	case target.Kind == yLeaf || target.Kind == yLeafList && steps[len(steps)-1].Keys != nil:
		allow += ", PUT, PATCH, DELETE"
	}
	if req.Method == http.MethodOptions {
		w.Header().Set("Allow", allow)
		if strings.Contains(allow, "PATCH") {
			w.Header().Set("Accept-Patch", yangJSON+", "+yangXML)
		}
		return nil
	}
	if !slices.Contains(strings.Split(allow, ", "), req.Method) {
		return rcAllow(w, allow)
	}
	q, err := rcParseQuery(req)
	if err != nil {
		return err
	}
	read := req.Method == http.MethodGet || req.Method == http.MethodHead
	body := ""
	if !read {
		if body, err = rcBody(req); err != nil {
			return err
		}
	}
	select { // a tree can be large: not any number of them at once
	case s.busy <- struct{}{}:
	case <-req.Context().Done():
		return req.Context().Err()
	}
	// the place is given back before anything is sent: a client that does not read must
	// not keep it
	var out []*yData
	err = func() error {
		defer func() { <-s.busy }()
		if !read {
			return s.edit(w, req, xml, target, steps, q, body)
		}
		out, err = s.get(w, req, xml, target, steps, q)
		return err
	}()
	if len(out) > 0 {
		s.send(w, xml, out)
	}
	return err
}

func (s *restconfServer) get(w http.ResponseWriter, req *http.Request, xml bool, target *yNode, steps []yStep, q rcQuery) ([]*yData, error) {
	if q.fields != nil {
		if err := q.fields.check(target); err != nil {
			return nil, err
		}
	}
	cfg := s.r.config()
	hash := configHash(runningText(cfg))
	if !target.State {
		at := s.r.changedAt(hash)
		w.Header().Set("ETag", rcETag(hash, xml))
		w.Header().Set("Last-Modified", at.UTC().Format(http.TimeFormat))
		// the tag stands for the configuration: state may have changed all the same
		if q.content == "config" || !target.hasState() {
			if h := req.Header.Get("If-None-Match"); h != "" {
				if rcTagIn(h, hash) {
					w.WriteHeader(http.StatusNotModified)
					return nil, nil
				}
			} else if t, err := http.ParseTime(req.Header.Get("If-Modified-Since")); err == nil && !at.After(t) {
				w.WriteHeader(http.StatusNotModified)
				return nil, nil
			}
		}
	}
	secrets := yMasked15
	if privileged(req) {
		secrets = yRedacted
	}
	want := make([]string, len(steps))
	for i, st := range steps {
		want[i] = st.N.Name
	}
	root, err := s.build(cfg, q.content != "config", secrets, want, "https://"+req.Host)
	if err != nil {
		return nil, err
	}
	var out []*yData
	for _, d := range yFind(root, steps) {
		switch q.content {
		case "config":
			if d.N.State {
				continue
			}
			d = d.configOnly()
		case "nonconfig":
			if d = d.stateOnly(); d == nil {
				continue
			}
		}
		if q.fields != nil {
			d = q.fields.pick(d)
		}
		if q.depth > 0 {
			d = d.cut(q.depth)
		}
		out = append(out, d)
	}
	if len(out) == 0 {
		return nil, yErr(404, "invalid-value", restconfPathOf(steps), "there is no such data")
	}
	if xml && len(out) > 1 {
		return nil, yErr(400, "invalid-value", restconfPathOf(steps), "XML can hold one instance: give the key, or ask for JSON")
	}
	return out, nil
}

func restconfPathOf(steps []yStep) string {
	if len(steps) == 0 {
		return ""
	}
	return steps[len(steps)-1].N.path()
}

// ---------------------------------------------------------------- edits

func (s *restconfServer) edit(w http.ResponseWriter, req *http.Request, xml bool, target *yNode, steps []yStep, q rcQuery, raw string) (err error) {
	var body []*yData
	if req.Method != http.MethodDelete {
		if strings.TrimSpace(raw) == "" {
			return yErr(400, "malformed-message", "", "the request needs a body")
		}
		parent := target // POST: a child of the target
		if req.Method != http.MethodPost {
			if parent = target.Parent; parent == nil {
				parent = &yNode{Kids: []*yNode{target}} // "ietf-restconf:data" itself
			}
		}
		if rcBodyXML(req) {
			body, err = parseYXML(raw, parent, yangSchemaOf().mods)
		} else {
			body, err = parseYJSON(raw, parent)
		}
		if err != nil {
			return err
		}
		if len(body) != 1 {
			return yErr(400, "malformed-message", "", "the body must hold one resource")
		}
		body[0].order()
	} else if raw != "" {
		return yErr(400, "malformed-message", "", "DELETE takes no body")
	}
	e := yEdit{method: req.Method, steps: steps, body: body, insert: q.insert}
	if q.point != "" {
		p := strings.TrimPrefix(q.point, restconfRoot+"/data")
		if e.point, err = yParsePath(yangSchemaOf().root, p); err != nil {
			return err
		}
	}
	m := changeMeta{Source: "restconf", Save: true, Allow: roleAllow(req)}
	m.User, m.Session = requestIdentity(req)
	for try := 0; ; try++ {
		cfg := s.r.config()
		m.Base = configHash(runningText(cfg))
		if h := req.Header.Get("If-Match"); h != "" && !rcTagIn(h, m.Base) {
			return yErr(http.StatusPreconditionFailed, "operation-failed", "", "the configuration is not the one of If-Match")
		}
		if t, err := http.ParseTime(req.Header.Get("If-Unmodified-Since")); err == nil && s.r.changedAt(m.Base).After(t) {
			return yErr(http.StatusPreconditionFailed, "operation-failed", "", "the configuration was changed after the time of If-Unmodified-Since")
		}
		old, err := s.build(cfg, false, yPlain, nil, "")
		if err != nil {
			return err
		}
		if h := req.Header.Get("If-None-Match"); h != "" && len(steps) > 0 && len(yFind(old, steps)) > 0 && (h == "*" || rcTagIn(h, m.Base)) {
			return yErr(http.StatusPreconditionFailed, "operation-failed", "", "the resource exists")
		}
		created, err := s.apply(cfg, old, e, m)
		var ce *cfgError
		if errors.As(err, &ce) && ce.conflict && req.Header.Get("If-Match") == "" && try < 3 {
			continue // somebody changed something else in the same moment
		}
		if err != nil {
			return rcChangeError(err, req.Header.Get("If-Match") != "")
		}
		now := configHash(runningText(s.r.config()))
		w.Header().Set("ETag", rcETag(now, xml))
		w.Header().Set("Last-Modified", s.r.changedAt(now).UTC().Format(http.TimeFormat))
		if !created {
			w.WriteHeader(http.StatusNoContent)
			return nil
		}
		if req.Method == http.MethodPost {
			d := body[0]
			at := append(slices.Clone(steps), yStep{N: d.N})
			switch d.N.Kind {
			case yList:
				at[len(at)-1].Keys = d.key()
			case yLeafList:
				at[len(at)-1].Keys = []string{d.V}
			}
			w.Header().Set("Location", "https://"+req.Host+restconfRoot+"/data"+yURL(at))
		}
		w.WriteHeader(http.StatusCreated)
		return nil
	}
}

// rcChangeError gives a refusal of changeConfig its RESTCONF tag.
func rcChangeError(err error, conditional bool) error {
	var ye *yError
	if errors.As(err, &ye) {
		return err
	}
	e := yErr(http.StatusInternalServerError, "operation-failed", "", "%v", err)
	var ce *cfgError
	if errors.As(err, &ce) {
		switch {
		case ce.conflict && conditional:
			e.Code = http.StatusPreconditionFailed
		case ce.code == http.StatusForbidden:
			e.Code, e.Tag = ce.code, "access-denied"
		case ce.code == http.StatusLocked || ce.code == http.StatusConflict:
			e.Code, e.Tag = http.StatusConflict, "in-use" // a lock, or a change on trial
		default:
			e.Code, e.Tag = http.StatusBadRequest, "invalid-value"
		}
	}
	e.App = true
	return e
}

// yEdit is one edit of the configuration tree.
type yEdit struct {
	method string
	steps  []yStep
	body   []*yData
	insert string
	point  []yStep
}

// apply makes the edit and hands the result to changeConfig.
func (s *restconfServer) apply(cfg *Config, old *yData, e yEdit, m changeMeta) (created bool, err error) {
	next := old.clone()
	if created, err = e.on(next); err != nil {
		return false, err
	}
	if err := yFillSecrets(old, next); err != nil {
		return false, err
	}
	oldNative, native := old.kid("native"), next.kid("native")
	changed := !oldNative.equal(native)
	lines, err := yIETFLines(cfg, old, next)
	if err != nil {
		return false, err
	}
	switch {
	case changed && len(lines) > 0:
		return false, yErr(400, "operation-not-supported", "", "change the native and the published models in separate requests: both describe the same configuration")
	case len(lines) > 0:
		a, bad, err := s.r.mergeConfigText(strings.Join(lines, "\n")+"\n", m, false)
		if len(bad) > 0 {
			return false, &yError{Code: 400, Tag: "invalid-value", Msg: strings.TrimSpace(bad[0].Line) + ": " + strings.TrimPrefix(bad[0].Error, "% "), App: true}
		}
		var ce *cfgError
		if err != nil && !errors.As(err, &ce) {
			return false, &yError{Code: 400, Tag: "invalid-value", Msg: err.Error(), App: true}
		}
		if err == nil && a.Changed {
			slog.Debug("restconf edit", "lines", strings.Join(lines, "; "), "user", m.User)
		}
		return created, err
	case changed:
		if err := yIndexesInOrder(native, e.method == http.MethodDelete); err != nil {
			return false, err
		}
		if native == nil {
			native = &yData{N: oldNative.N}
		}
		// what the model could not hold would be lost: say so rather than drop it
		if same, err := yNativeConfig(oldNative); err != nil || runningText(same) != runningText(cfg) {
			slog.Error("restconf: the native model does not hold the running configuration", "err", err)
			return false, yErr(500, "operation-failed", "", "the running configuration has something that the native model cannot hold: change it with the CLI")
		}
		c, err := yNativeConfig(native)
		if err == nil {
			err = checkWireGuardKeys(c, keyStoreFor(s.r.cfgPath))
		}
		if err != nil {
			return false, &yError{Code: 400, Tag: "invalid-value", Msg: err.Error(), App: true}
		}
		if runningText(c) == runningText(cfg) {
			return created, nil
		}
		_, err = s.r.changeConfig(c, []byte(runningText(c)), m)
		return created, err
	}
	return created, nil // nothing is different
}

func yNativeConfig(native *yData) (*Config, error) {
	b, err := json.Marshal(toYNativeJSON(native.Kids, ""))
	if err != nil {
		return nil, err
	}
	return parseConfig(b)
}

// yFillSecrets puts back secrets that an earlier read showed as asterisks.
func yFillSecrets(old, next *yData) error {
	have := old.byID()
	for _, k := range next.Kids {
		was := have[k.id()]
		if k.V == redacted {
			if was == nil || k.N.Kind != yLeaf {
				return yErr(400, "invalid-value", k.N.path(), "%s: the secret is hidden (%s) and there is none to keep: give the secret", k.N.Name, redacted)
			}
			k.V = was.V
		}
		if len(k.Kids) > 0 {
			if err := yFillSecrets(was, k); err != nil {
				return err
			}
		}
	}
	return nil
}

// yIndexesInOrder checks the lists whose key is the position: the router numbers them, so
// a client that chose other numbers would not find its entries again.
func yIndexesInOrder(d *yData, deleting bool) error {
	if d == nil {
		return nil
	}
	n := map[*yNode]int{}
	for _, k := range d.Kids {
		if k.N.shape.index && !deleting {
			n[k.N]++
			if i := k.leaf(yIndexKey); i != strconv.Itoa(n[k.N]) {
				return yErr(400, "invalid-value", k.N.path(), "%s: the index is the position: the next one is %d, not %s", k.N.Name, n[k.N], i)
			}
		}
		if err := yIndexesInOrder(k, deleting); err != nil {
			return err
		}
	}
	return nil
}

// on carries the edit out on a configuration tree.
func (e yEdit) on(root *yData) (created bool, err error) {
	if len(e.steps) == 0 && e.method != http.MethodPost {
		if e.method == http.MethodPatch {
			return false, yMerge(root, e.body[0])
		}
		// PUT: the published models are views of the same configuration. One that the
		// body leaves out stays as it is; what is there is replaced.
		for _, k := range e.body[0].Kids {
			if k.N.State {
				return false, yStateErr(k.N)
			}
			root.Kids = slices.DeleteFunc(root.Kids, func(o *yData) bool { return o.N == k.N })
			root.Kids = append(root.Kids, k)
		}
		return false, yNoState(root)
	}
	steps := e.steps
	if e.method == http.MethodPost {
		d := e.body[0]
		st := yStep{N: d.N}
		switch d.N.Kind {
		case yList:
			st.Keys = d.key()
		case yLeafList:
			st.Keys = []string{d.V}
		}
		steps = append(slices.Clone(steps), st)
	}
	last := steps[len(steps)-1]
	parent := root
	for _, st := range steps[:len(steps)-1] {
		i := slices.IndexFunc(parent.Kids, st.match)
		if i < 0 {
			if e.method == http.MethodDelete || st.N.Kind != yContainer || st.N.Presence {
				code, tag := 409, "data-missing"
				if e.method == http.MethodDelete || e.method == http.MethodPatch {
					code, tag = 404, "invalid-value"
				}
				return false, yErr(code, tag, st.N.path(), "%s does not exist: create it first", st.N.Name)
			}
			parent.Kids = append(parent.Kids, &yData{N: st.N}) // a container that only groups always exists
			i = len(parent.Kids) - 1
		}
		parent = parent.Kids[i]
	}
	at := slices.IndexFunc(parent.Kids, last.match)
	missing := yErr(404, "invalid-value", last.N.path(), "%s does not exist", last.N.Name)
	if e.method == http.MethodDelete {
		if at < 0 {
			return false, missing
		}
		if parent.N.isKey(last.N) {
			return false, yErr(400, "invalid-value", last.N.path(), "%s is the key of its entry: delete the entry", last.N.Name)
		}
		parent.Kids = slices.Delete(parent.Kids, at, at+1)
		return false, nil
	}
	d := e.body[0]
	if !last.match(d) {
		return false, yErr(400, "invalid-value", last.N.path(), "the body is not the resource of the URL: its name and keys must be the same")
	}
	if err := yNoState(d); err != nil {
		return false, err
	}
	if parent.N.isKey(last.N) && (at < 0 || parent.Kids[at].V != d.V) {
		return false, yErr(400, "invalid-value", last.N.path(), "%s is the key of its entry and cannot change", last.N.Name)
	}
	switch e.method {
	case http.MethodPatch:
		if at < 0 {
			if last.N.Kind == yContainer && !last.N.Presence {
				parent.Kids = append(parent.Kids, d)
				return false, nil
			}
			return false, missing
		}
		return false, yMerge(parent.Kids[at], d)
	case http.MethodPost:
		if at >= 0 && (last.N.Kind != yContainer || last.N.Presence || len(parent.Kids[at].Kids) > 0) {
			return false, yErr(409, "data-exists", last.N.path(), "%s exists already", last.N.Name)
		}
	}
	if e.insert != "" && !last.N.ByUser {
		return false, yErr(400, "invalid-value", last.N.path(), "%s has no order that a client decides: insert does not apply", last.N.Name)
	}
	if at >= 0 && e.insert == "" {
		parent.Kids[at] = d
		return false, nil
	}
	created = at < 0
	if at >= 0 {
		parent.Kids = slices.Delete(parent.Kids, at, at+1)
	}
	return created, e.place(parent, d)
}

// place inserts an entry where "insert" and "point" say, at the end without them.
func (e yEdit) place(parent, d *yData) error {
	first, end := -1, len(parent.Kids)
	for i, k := range parent.Kids {
		if k.N == d.N {
			if first < 0 {
				first = i
			}
			end = i + 1
		}
	}
	pos := end
	switch e.insert {
	case "first":
		if first >= 0 {
			pos = first
		}
	case "before", "after":
		bad := yErr(400, "bad-element", d.N.path(), "point: there is no such entry in the same list")
		if len(e.point) != len(e.steps) && len(e.point) != len(e.steps)+1 {
			return bad
		}
		p := e.point[len(e.point)-1]
		i := -1
		if p.N == d.N && p.Keys != nil && slices.EqualFunc(e.point[:len(e.point)-1], e.steps[:len(e.point)-1], func(a, b yStep) bool { return a.N == b.N && slices.Equal(a.Keys, b.Keys) }) {
			i = slices.IndexFunc(parent.Kids, p.match)
		}
		if i < 0 {
			return bad
		}
		if pos = i; e.insert == "after" {
			pos++
		}
	}
	parent.Kids = slices.Insert(parent.Kids, pos, d)
	return nil
}

func yStateErr(n *yNode) error {
	return yErr(400, "invalid-value", n.path(), "%s is state, not configuration", n.Name)
}

func yNoState(d *yData) error {
	for _, k := range d.Kids {
		if k.N.State {
			return yStateErr(k.N)
		}
		if err := yNoState(k); err != nil {
			return err
		}
	}
	return nil
}

// yMerge is a plain patch: values replace, entries are added or merged, nothing goes away.
func yMerge(d, patch *yData) error {
	if d.N.Kind == yLeaf || d.N.Kind == yLeafList {
		d.V = patch.V
		return nil
	}
	have := d.byID()
	for _, p := range patch.Kids {
		if p.N.State {
			return yStateErr(p.N)
		}
		if k := have[p.id()]; k != nil {
			if err := yMerge(k, p); err != nil {
				return err
			}
			continue
		}
		if err := yNoState(p); err != nil {
			return err
		}
		if err := (yEdit{}).place(d, p); err != nil {
			return err
		}
	}
	return nil
}

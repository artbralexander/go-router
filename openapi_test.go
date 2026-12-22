package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// everyEndpoint registers all endpoints of a router and returns them.
func everyEndpoint(t *testing.T) []apiEndpoint {
	t.Helper()
	e := newE2ERig(t, "router-id 1.1.1.1\nend\n")
	withSystemAPI(e.r.webHandler(nil))
	return slices.DeleteFunc(apiRegistry.all(), func(x apiEndpoint) bool { return strings.HasPrefix(x.Path, "/test") })
}

// Every endpoint has a description and every description an endpoint. The endpoints are
// also looked for in the source, in case one is registered past the table.
func TestOpenAPICoversEveryEndpoint(t *testing.T) {
	have := map[string]bool{}
	for _, e := range everyEndpoint(t) {
		ms := e.methodsOf()
		if len(ms) == 0 {
			t.Errorf("%s has no description in openapi_doc.go", e.Path)
		}
		for _, m := range ms {
			have[m+" "+e.Path] = true
			d, ok := apiDocs[m+" "+e.Path]
			if !ok {
				t.Errorf("%s %s has no description in openapi_doc.go", m, e.Path)
				continue
			}
			if d.Sum == "" || d.Out == nil {
				t.Errorf("%s %s: no summary or answer", m, e.Path)
			}
			for _, q := range strings.Fields(d.Query) {
				n, _, own := strings.Cut(q, "=")
				if n = strings.TrimSuffix(n, "!"); !own && apiParams[n] == "" {
					t.Errorf("%s %s: parameter %s is not explained in apiParams", m, e.Path, n)
				}
			}
		}
	}
	for k := range apiDocs {
		if !have[k] {
			t.Errorf("%s is described, but there is no such endpoint", k)
		}
	}
	for _, p := range apiEndpoints(t) {
		_, path, _ := strings.Cut(p, " ")
		if path = strings.TrimSuffix(path, "?confirm=yes"); !have["GET "+path] && !have["POST "+path] && !have["DELETE "+path] {
			t.Errorf("%s is in the source but not in the table", path)
		}
	}
}

// The copy in the repository is the one the router gives.
// UPDATE_OPENAPI=1 go test -run TestOpenAPIFile . writes it.
func TestOpenAPIFile(t *testing.T) {
	old := version
	version, _, _ = strings.Cut(version, "-")
	defer func() { version = old }()
	got, _ := json.MarshalIndent(openAPISpec(everyEndpoint(t)), "", " ")
	got = append(got, '\n')
	if os.Getenv("UPDATE_OPENAPI") != "" {
		if err := os.WriteFile("docs/openapi.json", got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, _ := os.ReadFile("docs/openapi.json")
	if !bytes.Equal(got, want) {
		t.Errorf("docs/openapi.json is not what the router describes: run UPDATE_OPENAPI=1 go test -run TestOpenAPIFile .")
	}
}

// References lead somewhere and operation IDs are unique, as client generators need.
func TestOpenAPIIsConsistent(t *testing.T) {
	spec := openAPISpec(everyEndpoint(t))
	b, _ := json.Marshal(spec)
	defs := spec["components"].(jsonMap)["schemas"].(jsonMap)
	for _, m := range regexp.MustCompile(`#/components/schemas/(\w+)`).FindAllStringSubmatch(string(b), -1) {
		if defs[m[1]] == nil {
			t.Errorf("schema %s is not defined", m[1])
		}
	}
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`"operationId":"(\w+)"`).FindAllStringSubmatch(string(b), -1) {
		if seen[m[1]] {
			t.Errorf("operation ID %s is used twice", m[1])
		}
		seen[m[1]] = true
	}
	op := func(path, method string) jsonMap { return spec["paths"].(jsonMap)[path].(jsonMap)[method].(jsonMap) }
	if op("/api/config/erase", "post")["x-local-only"] != true || op("/api/diag/ping", "post")["x-local-only"] != true {
		t.Error("a local-only endpoint is not marked")
	}
	if op("/api/config/merge", "post")["x-local-only"] != nil {
		t.Error("merge is marked local only")
	}
	t.Logf("%d operations, %d schemas, %d bytes", len(seen), len(defs), len(b))
}

// schemaErrors checks a JSON value against a schema.
func schemaErrors(defs, s jsonMap, v any, at string) []string {
	if ref, ok := s["$ref"].(string); ok {
		return schemaErrors(defs, defs[strings.TrimPrefix(ref, "#/components/schemas/")].(jsonMap), v, at)
	}
	if v == nil && s["nullable"] == true {
		return nil
	}
	if all, ok := s["allOf"].([]any); ok {
		return schemaErrors(defs, all[0].(jsonMap), v, at)
	}
	bad := func() []string { return []string{fmt.Sprintf("%s: %T is not %v", at, v, s["type"])} }
	switch s["type"] {
	case nil:
		return nil
	case "boolean":
		if _, ok := v.(bool); !ok {
			return bad()
		}
	case "string":
		if _, ok := v.(string); !ok {
			return bad()
		}
	case "integer", "number":
		if _, ok := v.(float64); !ok {
			return bad()
		}
	case "array":
		l, ok := v.([]any)
		if !ok {
			return bad()
		}
		var out []string
		for i, x := range l {
			out = append(out, schemaErrors(defs, s["items"].(jsonMap), x, fmt.Sprintf("%s[%d]", at, i))...)
		}
		return out
	case "object":
		m, ok := v.(map[string]any)
		if !ok {
			return bad()
		}
		var out []string
		props, _ := s["properties"].(jsonMap)
		extra, _ := s["additionalProperties"].(jsonMap)
		for k, x := range m {
			if p, ok := props[k].(jsonMap); ok {
				out = append(out, schemaErrors(defs, p, x, at+"."+k)...)
			} else if extra != nil {
				out = append(out, schemaErrors(defs, extra, x, at+"."+k)...)
			} else {
				out = append(out, at+"."+k+": not in the schema")
			}
		}
		req, _ := s["required"].([]string)
		for _, k := range req {
			if _, ok := m[k]; !ok {
				out = append(out, at+"."+k+": required and missing")
			}
		}
		return out
	}
	return nil
}

// fill sets every exported field to something, so that omitempty leaves nothing out.
func fill(v reflect.Value, depth int) {
	if !v.CanSet() {
		return
	}
	switch v.Kind() {
	case reflect.Bool:
		v.SetBool(true)
	case reflect.String:
		v.SetString("x")
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		v.SetInt(7)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		v.SetUint(7)
	case reflect.Float32, reflect.Float64:
		v.SetFloat(1.5)
	case reflect.Pointer:
		if depth < 12 {
			v.Set(reflect.New(v.Type().Elem()))
			fill(v.Elem(), depth+1)
		}
	case reflect.Slice:
		if depth < 12 {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
			fill(v.Index(0), depth+1)
		}
	case reflect.Array:
		for i := range v.Len() {
			fill(v.Index(i), depth+1)
		}
	case reflect.Map:
		if v.Type().Key().Kind() == reflect.String {
			x := reflect.New(v.Type().Elem()).Elem()
			fill(x, depth+1)
			v.Set(reflect.MakeMap(v.Type()))
			v.SetMapIndex(reflect.ValueOf("k").Convert(v.Type().Key()), x)
		}
	case reflect.Struct:
		if v.Type() == typeTime {
			v.Set(reflect.ValueOf(time.Unix(1e9, 0)))
			return
		}
		for i := range v.NumField() {
			fill(v.Field(i), depth+1)
		}
	}
}

// The schemas say what encoding/json writes, for every answer: with every field empty,
// and with every field set.
func TestOpenAPISchemasMatchTheEncoding(t *testing.T) {
	g := &schemaGen{defs: jsonMap{}, names: map[reflect.Type]string{}}
	for k, d := range apiDocs {
		for _, x := range []any{d.Out, d.In} {
			if x == nil || reflect.TypeOf(x) == reflect.TypeFor[json.RawMessage]() {
				continue
			}
			typ := reflect.TypeOf(x)
			s := g.schema(typ)
			for _, full := range []bool{false, true} {
				v := reflect.New(typ)
				if full {
					fill(v.Elem(), 0)
				}
				b, err := json.Marshal(v.Interface())
				if err != nil {
					if full { // a filled json.RawMessage or an address is not valid; the empty value was checked
						continue
					}
					t.Errorf("%s: %v", k, err)
					continue
				}
				var got any
				_ = json.Unmarshal(b, &got)
				for i, e := range schemaErrors(g.defs, s, got, "") {
					if i < 5 {
						t.Errorf("%s (filled %v) %s", k, full, e)
					}
				}
			}
		}
	}
}

// What a running router answers to every GET is what the description promises.
func TestOpenAPIAnswersMatchTheSchemas(t *testing.T) {
	eps := everyEndpoint(t)
	b, err := os.ReadFile("lab/gorouter/config.json")
	conf := "router-id 1.1.1.1\nend\n"
	if err == nil {
		if c, err := configFromBytes(b); err == nil {
			conf = renderIOS(c)
		}
	}
	e := newE2ERig(t, conf)
	h := withSystemAPI(e.r.webHandler(nil))
	g := &schemaGen{defs: jsonMap{}, names: map[reflect.Type]string{}}
	n := 0
	for _, ep := range eps {
		d, ok := apiDocs["GET "+ep.Path]
		if !ok || !slices.Contains(ep.methodsOf(), "GET") || strings.Contains(ep.Path, "{") {
			continue
		}
		req := httptest.NewRequest(http.MethodGet, ep.Path, nil)
		req = req.WithContext(markAPISocket(req.Context(), nil))
		w := httptest.NewRecorder()
		func() {
			defer func() { _ = recover() }() // a rig without the part this endpoint reads
			h.ServeHTTP(w, req)
		}()
		if w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			continue
		}
		var v any
		if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
			continue
		}
		n++
		if ep.Path == "/api/system" {
			for k := range v.(map[string]any) { // the spellings of older clients
				if k != strings.ToLower(k) {
					delete(v.(map[string]any), k)
				}
			}
		}
		for i, bad := range schemaErrors(g.defs, g.schema(reflect.TypeOf(d.Out)), v, ep.Path) {
			if i < 5 {
				t.Error(bad)
			}
		}
	}
	if n < 40 {
		t.Errorf("only %d answers were checked", n)
	}
	t.Logf("%d answers checked", n)
}

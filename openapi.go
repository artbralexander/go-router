package main

import (
	"encoding"
	"encoding/json"
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"time"
)

// ============================================================================
// The OpenAPI 3.0 description of the HTTP API (GET /api/openapi.json;
// the repository has no copy, which every change of a type would touch). Paths and methods come from the endpoints that
// are registered (api_mux.go), the words from apiDocs (openapi_doc.go), and the schemas
// from the Go types that are encoded, so that all three agree: tests fail for an
// endpoint without a description, a description without an endpoint, and an answer that
// its schema does not allow.
// ============================================================================

type jsonMap = map[string]any

// apiTakesBody reports whether a POST to path reads a body.
func apiTakesBody(path string) bool { return apiDocs["POST "+path].Body != "" }

// methodsOf are the methods of a registered endpoint: its own, or the ones described.
func (e apiEndpoint) methodsOf() []string {
	if e.Method != "" {
		return []string{e.Method}
	}
	var out []string
	for _, m := range []string{"GET", "POST", "DELETE"} {
		if _, ok := apiDocs[m+" "+e.Path]; ok {
			out = append(out, m)
		}
	}
	return out
}

func openAPISpec(eps []apiEndpoint) jsonMap {
	g := &schemaGen{defs: jsonMap{}, names: map[reflect.Type]string{}}
	paths := jsonMap{}
	for _, e := range eps {
		for _, m := range e.methodsOf() {
			d, ok := apiDocs[m+" "+e.Path]
			if !ok {
				continue // a test fails for it
			}
			p, _ := paths[e.Path].(jsonMap)
			if p == nil {
				p = jsonMap{}
				paths[e.Path] = p
			}
			if p[strings.ToLower(m)] == nil {
				p[strings.ToLower(m)] = g.operation(m, e, d)
			}
		}
	}
	g.defs["Error"] = jsonMap{"type": "object", "description": "A refused configuration request", "required": []string{"ok", "error"}, "properties": jsonMap{
		"ok": jsonMap{"type": "boolean"}, "error": jsonMap{"type": "string"},
		"conflict": jsonMap{"type": "boolean", "description": "The running configuration is not the one of X-Config-Base"},
		"lines":    jsonMap{"type": "array", "description": "The lines that were refused (merge)", "items": g.schema(reflect.TypeFor[lineError]())}}}
	g.optional("Config")
	return jsonMap{
		"openapi": "3.0.3",
		"info": jsonMap{"title": "bgprouter", "version": version,
			"description": "The router's HTTP API: https://ROUTER/api/... with the login of a web user (docs/automation.md). Requests other than GET need the header X-Requested-With: bgprouter and privilege level 15. Operations with x-local-only answer on the router's own socket only."},
		"servers":  []any{jsonMap{"url": "https://{router}", "variables": jsonMap{"router": jsonMap{"default": "router.example.com"}}}},
		"security": []any{jsonMap{"login": []string{}}},
		"paths":    paths,
		"components": jsonMap{"schemas": g.defs, "securitySchemes": jsonMap{
			"login": jsonMap{"type": "http", "scheme": "basic", "description": "username NAME privilege N secret ..., with ip http server or ip http secure-server"}}},
	}
}

var pathParam = regexp.MustCompile(`\{(\w+)\}`)

func (g *schemaGen) operation(method string, e apiEndpoint, d apiDoc) jsonMap {
	id := strings.ToLower(method)
	for _, w := range regexp.MustCompile(`[A-Za-z0-9]+`).FindAllString(strings.TrimPrefix(e.Path, "/api"), -1) {
		id += strings.ToUpper(w[:1]) + w[1:]
	}
	if !strings.HasPrefix(e.Path, "/api/") {
		id += "Root" // GET /metrics next to GET /api/metrics
	}
	tag := strings.Split(strings.TrimPrefix(e.Path, "/api/"), "/")[0]
	op := jsonMap{"operationId": id, "summary": d.Sum, "tags": []string{strings.Trim(tag, "/")}}
	if e.Local {
		op["x-local-only"] = true
	}
	params := []any{}
	for _, m := range pathParam.FindAllStringSubmatch(e.Path, -1) {
		params = append(params, jsonMap{"name": m[1], "in": "path", "required": true, "description": apiParams[m[1]], "schema": jsonMap{"type": "string"}})
	}
	for _, q := range strings.Fields(d.Query) {
		q, text, own := strings.Cut(q, "=")
		name, required := strings.CutSuffix(q, "!")
		if !own {
			text = apiParams[name]
		}
		p := jsonMap{"name": name, "in": "query", "description": strings.ReplaceAll(text, "_", " "), "schema": jsonMap{"type": "string"}}
		if required {
			p["required"] = true
		}
		params = append(params, p)
	}
	if method != http.MethodGet {
		params = append(params, jsonMap{"name": "X-Requested-With", "in": "header", "required": true, "schema": jsonMap{"type": "string", "enum": []string{"bgprouter"}}})
		if reflect.TypeOf(d.Out) == reflect.TypeFor[configAnswer]() {
			params = append(params, jsonMap{"name": hdrBase, "in": "header", "description": "X-Config-Hash of the configuration the change is based on: refused with 409 when another one runs", "schema": jsonMap{"type": "string"}})
		}
	}
	if len(params) > 0 {
		op["parameters"] = params
	}
	text := jsonMap{"schema": jsonMap{"type": "string"}}
	switch d.Body {
	case "ios":
		op["requestBody"] = jsonMap{"required": true, "description": "Configuration lines, blocks indented as in show running-config", "content": jsonMap{"text/plain": text}}
	case "config":
		op["requestBody"] = jsonMap{"description": "A whole configuration, as IOS text or JSON", "content": jsonMap{"text/plain": text,
			"application/json": jsonMap{"schema": g.schema(reflect.TypeFor[Config]())}}}
	case "pem":
		op["requestBody"] = jsonMap{"content": jsonMap{"text/plain": text}}
	case "json":
		op["requestBody"] = jsonMap{"content": jsonMap{"application/json": jsonMap{"schema": g.schema(reflect.TypeOf(d.In))}}}
	}
	ok := jsonMap{"description": "OK"}
	switch d.Out.(type) {
	case apiText:
		ok["content"] = jsonMap{"text/plain": text}
	case apiBytes:
		ok["content"] = jsonMap{"application/octet-stream": jsonMap{"schema": jsonMap{"type": "string", "format": "binary"}}}
	case apiLines:
		ok["content"] = jsonMap{"application/x-ndjson": text}
	default:
		ok["content"] = jsonMap{"application/json": jsonMap{"schema": g.schema(reflect.TypeOf(d.Out))}}
	}
	refused := jsonMap{"description": "Refused: one line of text", "content": jsonMap{"text/plain": text}}
	if strings.HasPrefix(e.Path, "/api/config") {
		refused = jsonMap{"description": "Refused: 400 not valid, 403 no privilege, 409 conflict or a change on trial, 423 locked", "content": jsonMap{
			"application/json": jsonMap{"schema": jsonMap{"$ref": "#/components/schemas/Error"}}, "text/plain": text}}
	}
	op["responses"] = jsonMap{"200": ok, "default": refused}
	return op
}

// schemaGen makes schemas of what encoding/json writes for a type.
type schemaGen struct {
	defs  jsonMap
	names map[reflect.Type]string
}

var (
	typeMarshaler = reflect.TypeFor[json.Marshaler]()
	typeText      = reflect.TypeFor[encoding.TextMarshaler]()
	typeTime      = reflect.TypeFor[time.Time]()
)

func (g *schemaGen) schema(t reflect.Type) jsonMap {
	nullable := func(s jsonMap) jsonMap {
		if ref, ok := s["$ref"]; ok {
			return jsonMap{"allOf": []any{jsonMap{"$ref": ref}}, "nullable": true}
		}
		s["nullable"] = true
		return s
	}
	switch {
	case t == typeTime:
		return jsonMap{"type": "string", "format": "date-time"}
	case t.Implements(typeMarshaler) || t.Kind() != reflect.Pointer && reflect.PointerTo(t).Implements(typeMarshaler):
		return jsonMap{} // any value: the type writes its own
	case t.Kind() == reflect.Pointer:
		return nullable(g.schema(t.Elem()))
	case t.Implements(typeText):
		return jsonMap{"type": "string"}
	}
	switch t.Kind() {
	case reflect.Bool:
		return jsonMap{"type": "boolean"}
	case reflect.String:
		return jsonMap{"type": "string"}
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Uint, reflect.Uint8, reflect.Uint16:
		return jsonMap{"type": "integer"}
	case reflect.Int64, reflect.Uint32, reflect.Uint64:
		return jsonMap{"type": "integer", "format": "int64"}
	case reflect.Float32, reflect.Float64:
		return jsonMap{"type": "number"}
	case reflect.Slice:
		if t.Elem().Kind() == reflect.Uint8 && !reflect.PointerTo(t.Elem()).Implements(typeText) {
			return jsonMap{"type": "string", "format": "byte", "nullable": true}
		}
		return jsonMap{"type": "array", "items": g.schema(t.Elem()), "nullable": true}
	case reflect.Array:
		return jsonMap{"type": "array", "items": g.schema(t.Elem())}
	case reflect.Map:
		return jsonMap{"type": "object", "additionalProperties": g.schema(t.Elem()), "nullable": true}
	case reflect.Struct:
		if t.Name() == "" {
			return g.object(t)
		}
		name := g.names[t]
		if name == "" {
			name = strings.ToUpper(t.Name()[:1]) + t.Name()[1:]
			for g.defs[name] != nil {
				name += "_"
			}
			g.names[t] = name
			g.defs[name] = jsonMap{} // the name is taken while its fields are read
			g.defs[name] = g.object(t)
		}
		return jsonMap{"$ref": "#/components/schemas/" + name}
	}
	return jsonMap{} // an interface: anything
}

func (g *schemaGen) object(t reflect.Type) jsonMap {
	props, required := jsonMap{}, []string{}
	var fields func(t reflect.Type, optional bool)
	fields = func(t reflect.Type, optional bool) {
		type embedded struct {
			t        reflect.Type
			optional bool
		}
		var later []embedded
		for i := range t.NumField() {
			f := t.Field(i)
			tag, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
			if f.Tag.Get("json") == "-" {
				continue
			}
			ft := f.Type
			if f.Anonymous && tag == "" {
				opt := optional
				if ft.Kind() == reflect.Pointer {
					ft, opt = ft.Elem(), true
				}
				if ft.Kind() == reflect.Struct {
					later = append(later, embedded{ft, opt})
					continue
				}
			}
			if !f.IsExported() {
				continue
			}
			name := tag
			if name == "" {
				name = f.Name
			}
			if props[name] != nil { // an outer field hides it
				continue
			}
			s := g.schema(f.Type)
			if strings.Contains(opts, "string") {
				s = jsonMap{"type": "string"}
			}
			props[name] = s
			if !strings.Contains(opts, "omit") && !optional {
				required = append(required, name)
			}
		}
		for _, e := range later {
			fields(e.t, e.optional)
		}
	}
	fields(t, false)
	o := jsonMap{"type": "object", "properties": props}
	if len(required) > 0 {
		o["required"] = required
	}
	return o
}

// optional makes every field of a schema optional, and of those it refers to: a
// configuration leaves out the parts that are not configured (configJSON).
func (g *schemaGen) optional(name string) {
	seen := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case []any:
			for _, x := range v {
				walk(x)
			}
		case jsonMap:
			if ref, ok := v["$ref"].(string); ok {
				if name := strings.TrimPrefix(ref, "#/components/schemas/"); !seen[name] {
					seen[name] = true
					walk(g.defs[name])
				}
				return
			}
			if v["type"] == "object" {
				delete(v, "required")
			}
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(jsonMap{"$ref": "#/components/schemas/" + name})
}

func openAPIJSON() []byte {
	b, _ := json.MarshalIndent(openAPISpec(apiRegistry.all()), "", " ")
	return append(b, '\n')
}

func registerOpenAPI(mux *apiMux) {
	mux.HandleFunc("GET /api/openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(openAPIJSON())
	})
}

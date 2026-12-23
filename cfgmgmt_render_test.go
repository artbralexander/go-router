package main

import (
	"go/ast"
	"go/parser"
	gotoken "go/token"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// jsonOnlyFields are configuration fields that renderIOS does not write, with the
// reason. Every other field of Config, at any depth, must be read somewhere in the
// code renderIOS can reach, or a configuration saved as IOS text (write memory, the
// archive, configure replace) silently loses it.
var jsonOnlyFields = map[string]string{}

// TestEveryConfigFieldIsRendered checks, from the source, that each JSON field of the
// configuration is read by the IOS renderer. It is a necessary condition, not a
// proof: a field whose name is read in the renderer for another struct passes. The
// round-trip tests check the values.
func TestEveryConfigFieldIsRendered(t *testing.T) {
	read := rendererSelectors(t)
	var missing []string
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type)
	walk = func(ty reflect.Type) {
		for ty.Kind() == reflect.Pointer || ty.Kind() == reflect.Slice || ty.Kind() == reflect.Array || ty.Kind() == reflect.Map {
			ty = ty.Elem()
		}
		if ty.Kind() != reflect.Struct || seen[ty] || ty.PkgPath() != reflect.TypeOf(Config{}).PkgPath() {
			return
		}
		seen[ty] = true
		for i := range ty.NumField() {
			f := ty.Field(i)
			tag, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if !f.IsExported() || tag == "-" {
				continue
			}
			if f.Anonymous && tag == "" { // its fields are the struct's own, in Go as in JSON
				walk(f.Type)
				continue
			}
			name := ty.Name() + "." + f.Name
			if !read[f.Name] {
				if _, ok := jsonOnlyFields[name]; !ok {
					missing = append(missing, name)
				}
			} else if _, ok := jsonOnlyFields[name]; ok {
				t.Errorf("%s is listed as JSON-only but the renderer reads it: remove it from jsonOnlyFields", name)
			}
			walk(f.Type)
		}
	}
	walk(reflect.TypeOf(Config{}))
	for name := range jsonOnlyFields {
		ty, field, _ := strings.Cut(name, ".")
		found := false
		for s := range seen {
			if _, ok := s.FieldByName(field); ok && s.Name() == ty {
				found = true
			}
		}
		if !found {
			t.Errorf("jsonOnlyFields lists %s, which is not a configuration field", name)
		}
	}
	slices.Sort(missing)
	if len(missing) > 0 {
		t.Errorf("renderIOS never reads these configuration fields, so write memory and the archive lose them; render them (with a round-trip test) or list them in jsonOnlyFields with the reason:\n  %s",
			strings.Join(missing, "\n  "))
	}
}

// rendererSelectors returns every field or method name selected (x.Name) in the
// functions renderIOS reaches, following calls and package variables by name.
func rendererSelectors(t *testing.T) map[string]bool {
	t.Helper()
	fset := gotoken.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	// functions, and package variables (tables of accessors and render funcs), by name
	funcs := map[string][]ast.Node{}
	for _, e := range entries {
		n := e.Name()
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, n, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			switch x := d.(type) {
			case *ast.FuncDecl:
				if x.Body != nil {
					funcs[x.Name.Name] = append(funcs[x.Name.Name], x.Body)
				}
			case *ast.GenDecl:
				for _, sp := range x.Specs {
					if vs, ok := sp.(*ast.ValueSpec); ok {
						for _, n := range vs.Names {
							for _, v := range vs.Values {
								funcs[n.Name] = append(funcs[n.Name], v)
							}
						}
					}
				}
			}
		}
	}
	if len(funcs["renderIOS"]) == 0 {
		t.Fatal("renderIOS not found")
	}
	read := map[string]bool{}
	done := map[string]bool{}
	queue := []string{"renderIOS"}
	for len(queue) > 0 {
		name := queue[0]
		queue = queue[1:]
		if done[name] {
			continue
		}
		done[name] = true
		for _, body := range funcs[name] {
			ast.Inspect(body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					read[x.Sel.Name] = true
					if _, ok := funcs[x.Sel.Name]; ok {
						queue = append(queue, x.Sel.Name)
					}
				case *ast.Ident:
					if _, ok := funcs[x.Name]; ok {
						queue = append(queue, x.Name)
					}
				}
				return true
			})
		}
	}
	return read
}

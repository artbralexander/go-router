package main

import (
	"net/http"
	"slices"
	"strings"
	"sync"
)

// ============================================================================
// The table of HTTP endpoints. Every endpoint is registered through an apiMux, which
// notes its pattern and whether it answers on the local socket only. The OpenAPI
// description (openapi.go) is made from this table, so an endpoint cannot be missing
// from it: TestOpenAPICoversEveryEndpoint fails for one without a description.
// ============================================================================

// apiMux is a ServeMux that notes what is registered.
type apiMux struct{ *http.ServeMux }

func newAPIMux() *apiMux { return &apiMux{http.NewServeMux()} }

func (m *apiMux) Handle(pattern string, h http.Handler) {
	apiRegistry.add(pattern, isLocalAPI(h))
	m.ServeMux.Handle(pattern, h)
}

func (m *apiMux) HandleFunc(pattern string, h func(http.ResponseWriter, *http.Request)) {
	m.Handle(pattern, http.HandlerFunc(h))
}

// localAPI marks a handler that answers on the local API socket only (localOnly).
type localAPI struct{ http.Handler }

func isLocalAPI(h http.Handler) bool {
	if u, ok := h.(unlockedAPI); ok {
		h = u.Handler
	}
	_, ok := h.(localAPI)
	return ok
}

// apiEndpoint is one registered pattern. Method is "" when the handler takes any.
type apiEndpoint struct {
	Method, Path string
	Local        bool
}

type apiTable struct {
	mu   sync.Mutex
	list map[string]apiEndpoint
}

var apiRegistry = &apiTable{list: map[string]apiEndpoint{}}

func (t *apiTable) add(pattern string, local bool) {
	method, path, ok := strings.Cut(pattern, " ")
	if !ok {
		method, path = "", pattern
	}
	if path == "/" || path == "/api/" { // the page's files and the mount of the state endpoints
		return
	}
	t.mu.Lock()
	t.list[pattern] = apiEndpoint{Method: method, Path: path, Local: local}
	t.mu.Unlock()
}

// all returns the endpoints sorted by path, then method.
func (t *apiTable) all() []apiEndpoint {
	t.mu.Lock()
	defer t.mu.Unlock()
	var out []apiEndpoint
	for _, e := range t.list {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b apiEndpoint) int {
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return strings.Compare(a.Method, b.Method)
	})
	return out
}

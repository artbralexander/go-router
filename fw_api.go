package main

// HTTP API of the firewall's show and clear commands (cli_fw.go formats them).

import (
	"net/http"
)

// ObjectGroupView is one object group as "show object-group" prints it.
type ObjectGroupView struct {
	Name        string   `json:"name"`
	Type        string   `json:"type"`
	Description string   `json:"description,omitempty"`
	Entries     []string `json:"entries"`
	Members     int      `json:"members"` // after nested groups are expanded
}

// objectGroupViews lists the configuration's groups.
func objectGroupViews(c *Config) []ObjectGroupView {
	out := []ObjectGroupView{}
	ogs, err := c.objGroups()
	if err != nil {
		return out
	}
	for _, g := range c.ObjectGroups {
		v := ObjectGroupView{Name: g.Name, Type: g.Type, Description: g.Description, Entries: []string{}}
		for _, e := range g.Entries {
			v.Entries = append(v.Entries, e.text())
		}
		switch g.Type {
		case "network":
			n, _ := ogs.Network(g.Name)
			v.Members = len(n.Prefixes4) + len(n.Prefixes6) + len(n.Ranges4) + len(n.Ranges6)
		case "service":
			s, _ := ogs.Service(g.Name)
			v.Members = len(s.Members)
		case "mac":
			m, _ := ogs.MACs(g.Name)
			v.Members = len(m)
		case "interface":
			i, _ := ogs.Interfaces(g.Name)
			v.Members = len(i)
		}
		out = append(out, v)
	}
	return out
}

// fwAPI registers the firewall's endpoints.
func (r *Router) fwAPI(mux *http.ServeMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/object-groups", func(w http.ResponseWriter, _ *http.Request) {
		js(w, objectGroupViews(r.config()))
	})
}

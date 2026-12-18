package main

// Firewall show and clear commands: object groups, access lists, zones, explain.

import (
	"fmt"
	"strings"
)

// objectGroupShowNode is "show object-group [NAME]".
func objectGroupShowNode() *cliNode {
	return kw("object-group", "Object groups",
		param("WORD", "Object group name").do(func(c *cliCtx, a []string) error { return c.showObjectGroups(a[0]) }),
	).do(func(c *cliCtx, _ []string) error { return c.showObjectGroups("") })
}

func (c *cliCtx) showObjectGroups(name string) error {
	var gs []ObjectGroupView
	if err := c.get("/api/object-groups", &gs); err != nil {
		return err
	}
	found := false
	for _, g := range gs {
		if name != "" && g.Name != name {
			continue
		}
		found = true
		title := map[string]string{"network": "Network", "service": "Service", "mac": "MAC", "interface": "Interface"}[g.Type]
		fmt.Fprintf(c.out, "%s object group %s\n", title, g.Name)
		if g.Description != "" {
			fmt.Fprintf(c.out, " Description %s\n", g.Description)
		}
		for _, e := range g.Entries {
			fmt.Fprintf(c.out, " %s\n", e)
		}
		fmt.Fprintf(c.out, " %d member%s after expansion\n\n", g.Members, map[bool]string{true: "", false: "s"}[g.Members == 1])
	}
	if !found && name != "" {
		return fmt.Errorf("%% object-group %s is not configured", strings.TrimSpace(name))
	}
	return nil
}

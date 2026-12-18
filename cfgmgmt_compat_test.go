package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Configurations written by earlier versions must keep loading, and keep meaning the
// same: testdata/config-compat holds one per release with the IOS text it renders to
// (NAME.expected). Regenerate an expected file only when a change of meaning is intended
// and documented. See docs/config-management.md.
func TestOlderConfigurationsStillLoad(t *testing.T) {
	files, _ := filepath.Glob("testdata/config-compat/*")
	n := 0
	for _, f := range files {
		if strings.HasSuffix(f, ".expected") {
			continue
		}
		n++
		c, err := loadConfig(f)
		if err != nil {
			t.Errorf("%s no longer loads: %v", f, err)
			continue
		}
		got := renderIOS(c)
		want, err := os.ReadFile(f + ".expected")
		if os.Getenv("BGPROUTER_UPDATE_COMPAT") != "" {
			os.WriteFile(f+".expected", []byte(got), 0o644)
			continue
		}
		if err != nil || string(want) != got {
			t.Errorf("%s means something else now:\n%s", f, strings.Join(contextualDiff(string(want), got, true), "\n"))
		}
	}
	if n < 3 {
		t.Fatalf("only %d compatibility configurations", n)
	}
}

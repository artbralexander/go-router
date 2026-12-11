package main

import (
	"os"
	"testing"
)

// The configuration shipped in the VM image must parse and validate.
func TestVMDefaultConfig(t *testing.T) {
	b, err := os.ReadFile("vm/config.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := parseConfig(b)
	if err != nil {
		t.Fatal(err)
	}
	if c.Hostname != "bgprouter" || c.RouterID != "10.255.255.1" {
		t.Errorf("%+v", c)
	}
}

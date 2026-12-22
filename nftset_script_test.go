package main

import (
	"fmt"
	"strings"
	"testing"
)

func TestInlineElements(t *testing.T) {
	in := `table inet t {}
delete table inet t
table inet t {
  set og4_A {
    type ipv4_addr;
    flags interval;
    auto-merge;
    elements = { 192.0.2.0/25, 192.0.2.128/25, 198.51.100.1, 192.0.2.7 }
  }
  set og6_A {
    type ipv6_addr;
    flags interval;
    auto-merge;
  }
  set og4_D {
    type ipv4_addr;
    size 65535;
    flags dynamic,timeout;
  }
  map m {
    type ipv4_addr : ipv4_addr;
    elements = { 10.0.0.1 : 192.0.2.1 }
  }
  chain c {
    ip saddr @og4_A drop
  }
}
add element inet t og4_D { 192.0.2.9 timeout 30s, 192.0.2.10 }
add element inet t m { 10.0.0.2 : 192.0.2.2 }
add element inet other s { 10.0.0.2 }
`
	want := `table inet t {}
delete table inet t
table inet t {
  set og4_A {
    type ipv4_addr;
    flags interval;
    elements = { 192.0.2.0/24, 198.51.100.1 }
  }
  set og6_A {
    type ipv6_addr;
    flags interval;
  }
  set og4_D {
    type ipv4_addr;
    size 65535;
    flags dynamic,timeout;
    elements = { 192.0.2.9 timeout 30s, 192.0.2.10 }
  }
  map m {
    type ipv4_addr : ipv4_addr;
    elements = { 10.0.0.1 : 192.0.2.1, 10.0.0.2 : 192.0.2.2 }
  }
  chain c {
    ip saddr @og4_A drop
  }
}
add element inet other s { 10.0.0.2 }
`
	if got := inlineElements(in); got != want {
		t.Errorf("got\n%s", got)
	}
	if plain := "table inet t {\n}\n"; inlineElements(plain) != plain {
		t.Error("a script without elements was changed")
	}
}

func TestElementOps(t *testing.T) {
	list := func(args ...string) ([]byte, error) {
		if args[1] == "maps" {
			return []byte(`{"nftables":[{"metainfo":{"version":"1"}},{"map":{"family":"ip","name":"m","table":"n","type":"ipv4_addr","handle":1,"map":"ipv4_addr"}}]}`), nil
		}
		return []byte(`{"nftables":[{"metainfo":{"version":"1"}},{"set":{"family":"inet","name":"iv","table":"t","type":"ipv6_addr","handle":1,"flags":["interval"]}},
			{"set":{"family":"inet","name":"cc","table":"t","type":["ipv4_addr","inet_service"],"handle":3}},
			{"set":{"family":"ip","name":"w","table":"n","type":"ipv4_addr","handle":2,"flags":["dynamic"]}},{"set":{"family":"bridge","name":"p","table":"b","type":"ether_addr","handle":4}}]}`), nil
	}
	for _, c := range []struct{ script, want string }{
		{"flush set inet t iv\nadd element inet t iv { 2001:db8::/33, 2001:db8:8000::/33 }\n", "inet t iv flush 1 ranges;"},
		{"add element ip n m { 10.0.0.1 : 192.0.2.1 }\ndelete element ip n w { 10.0.0.1 }\n", "ip n m add 0a000001=c0000201;ip n w del 0a000001;"},
		{"delete element ip n m { 10.0.0.1 }\n", "ip n m del 0a000001;"},
		{"flush set bridge b p\nadd element bridge b p { 02:00:00:00:00:01 }\n", "bridge b p flush 0 ranges;bridge b p add 020000000001=;"},
		{"flush set inet t cc\n", "inet t cc flush 0 ranges;"},
		// these go to nft
		{"add element inet t iv { 2001:db8::1 }\n", "nft"},
		{"add element inet t cc { 10.0.0.1 . 80 }\n", "nft"},
		{"add element ip n w { 10.0.0.1 timeout 5s }\n", "nft"},
		{"add element ip n m { 10.0.0.1 }\n", "nft"},
		{"add element ip n none { 10.0.0.1 }\n", "nft"},
		{"table inet t {\n}\n", "nft"},
		{"", "nft"},
	} {
		got := ""
		ops, ok := elementOps(c.script, list)
		if !ok {
			got = "nft"
		}
		for _, o := range ops {
			got += o.Family + " " + o.Table + " " + o.Set
			if o.Flush {
				got += fmt.Sprintf(" flush %d ranges", len(o.Add))
			}
			for _, k := range o.AddKeys {
				got += fmt.Sprintf(" add %x=%x", k.Key, k.Data)
			}
			for _, k := range o.DelKeys {
				got += fmt.Sprintf(" del %x", k.Key)
			}
			got += ";"
		}
		if got != c.want {
			t.Errorf("%q: %s, want %s", c.script, got, c.want)
		}
	}
	// no such script reaches nft while there are large sets
	k := &fakeNft{tables: map[string]map[string]*fakeNftSet{"inet t": {"iv": {handle: 1}}}}
	b := k.backend()
	b.json = list
	ls := &listSetKeeper{sets: map[string]*kernelListSet{"x": {}}, b: b}
	if err := ls.loadRuleset("flush set inet t iv\nadd element inet t iv { 2001:db8::1 }\n"); err != nil || len(k.scripts) != 0 || len(k.ops) != 1 {
		t.Errorf("%v, %s", err, strings.Join(k.scripts, "\n"))
	}
}

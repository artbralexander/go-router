package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const addrListIOS = `router-id 192.0.2.2
address-list DROP
 description threat feed
 url https://lists.example.com/drop.txt?set=1
 refresh 3600
 max-size 64
 shrink-limit 30
 authentication header X-Api-Key two words
 trustpoint FEEDS
 vrf mgmt
 source-interface eth0
 max-entries 1000
 exclude private
 exclude connected
 exclude 198.51.100.0/24
 exclude 2001:db8::/32
address-list COUNTRY
 format csv column 1 to 2 where 3 DE delimiter semicolon
 url http://192.0.2.80/geo.csv
 authentication bearer t0ken
address-list CLOUD
 format json prefixes.ipv4Prefix prefixes.ipv6Prefix
 authentication basic user pass
address-list PLAIN
 format text
 authentication query key s3cret
!
object-group network BLOCKED
 host 192.0.2.1
 address-list DROP
 address-list PLAIN
object-group network NESTED
 group-object BLOCKED
 address-list CLOUD
!
crypto pki trustpoint FEEDS
 enrollment terminal
!
ip access-list extended WAN-IN
 deny ip object-group NESTED any
 permit ip any any
interface eth0
 vrf forwarding mgmt
 ip address 192.0.2.2/24
interface eth1
 ip address 203.0.113.1/24
 ip access-group WAN-IN in
vrf definition mgmt
`

func TestAddressListIOSRoundTrip(t *testing.T) {
	c, err := parseIOS(addrListIOS)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.AddressLists) != 4 {
		t.Fatalf("%d lists", len(c.AddressLists))
	}
	l := c.AddressLists[0]
	if l.URL != "https://lists.example.com/drop.txt?set=1" || l.Refresh != 3600 || l.shrink() != 30 || l.Auth.Name != "X-Api-Key" ||
		l.Auth.Secret != "two words" || !slices.Equal(l.Exclude, []string{"private", "connected", "198.51.100.0/24", "2001:db8::/32"}) {
		t.Errorf("%+v", l)
	}
	if f := c.AddressLists[1].Format; *f.clone() != (addrFormatKey{"csv", 1, 2, 3, "DE", "semicolon"}) {
		t.Errorf("%+v", f)
	}
	text := renderIOS(c)
	c2, err := parseIOS(text)
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if jsonOf(c) != jsonOf(c2) {
		t.Errorf("round trip:\n%s\n%s", jsonOf(c), jsonOf(c2))
	}
	red := redactIOS(text)
	for _, s := range []string{"two words", "t0ken", "pass\n", "s3cret"} {
		if strings.Contains(red, s) {
			t.Errorf("secret %q shown", s)
		}
	}
	ogs, err := c.objGroups()
	if err != nil {
		t.Fatal(err)
	}
	n, _ := ogs.Network("NESTED")
	if !slices.Equal(n.Lists, []string{"CLOUD", "DROP", "PLAIN"}) || !n.dynamic() {
		t.Errorf("lists %v", n.Lists)
	}
}

type addrFormatKey struct {
	t       string
	a, b, w int
	e, d    string
}

func (f *AddrListFormat) clone() *addrFormatKey {
	return &addrFormatKey{f.Type, f.Column, f.EndColumn, f.Where, f.Equals, f.Delimiter}
}

func TestAddressListValidation(t *testing.T) {
	bad := map[string]AddressList{
		"name":       {Name: "a b"},
		"scheme":     {Name: "A", ListSource: ListSource{URL: "ftp://x/y"}},
		"no host":    {Name: "A", ListSource: ListSource{URL: "https:///y"}},
		"user":       {Name: "A", ListSource: ListSource{URL: "https://u:p@x/y"}},
		"refresh":    {Name: "A", ListSource: ListSource{Refresh: 5}},
		"size":       {Name: "A", ListSource: ListSource{MaxSize: 9999}},
		"auth":       {Name: "A", ListSource: ListSource{Auth: &ListAuth{Type: "digest", Secret: "x"}}},
		"header":     {Name: "A", ListSource: ListSource{Auth: &ListAuth{Type: "header", Name: "a:b", Secret: "x"}}},
		"newline":    {Name: "A", ListSource: ListSource{Auth: &ListAuth{Type: "bearer", Secret: "x\r\ny"}}},
		"trustpoint": {Name: "A", ListSource: ListSource{TrustPoint: "NONE"}},
		"exclude":    {Name: "A", Exclude: []string{"everything"}},
		"entries":    {Name: "A", MaxEntries: 1 << 30},
		"csv":        {Name: "A", Format: &AddrListFormat{Type: "csv"}},
		"csv where":  {Name: "A", Format: &AddrListFormat{Type: "csv", Column: 1, Where: 2}},
		"json":       {Name: "A", Format: &AddrListFormat{Type: "json", Paths: []string{"a..b"}}},
	}
	for what, l := range bad {
		if err := validateAddressLists(&Config{AddressLists: []AddressList{l}}); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
	if _, err := parseIOS("object-group network A\n address-list NONE\n"); err == nil {
		t.Error("an unknown list was accepted")
	}
}

func parseWith(t *testing.T, f AddrListFormat, body string) (listContent, []string, error) {
	t.Helper()
	if err := f.validate(); err != nil {
		t.Fatal(err)
	}
	c, err := readAddressList(AddressList{Name: "T", Format: &f}, nil, []byte(body))
	if err != nil {
		return c, nil, err
	}
	s := c.Data.(*ipSet)
	return c, append(spanTexts(s.v4, false), spanTexts(s.v6, true)...), c.check()
}

func TestAddressListFormats(t *testing.T) {
	text := AddrListFormat{Type: "text"}
	for _, tc := range []struct {
		what string
		f    AddrListFormat
		body string
		want string
		skip int
	}{
		{"text", text, "\xef\xbb\xbf# feed\r\n; c\r\n// c\r\n\r\n192.0.2.1\r\n198.51.100.0/24 ; SBL1\r\n203.0.113.4 - 203.0.113.6 # x\r\n203.0.113.9-203.0.113.10\n" +
			"10.1.0.0 255.255.0.0\n2001:DB8::/32\t5\n2001:db9::1,abc", "[10.1.0.0/16 192.0.2.1 198.51.100.0/24 203.0.113.4-203.0.113.6 203.0.113.9-203.0.113.10 2001:db8::/32 2001:db9::1]", 0},
		{"overlaps", text, "10.0.0.0/8\n10.1.1.1\n11.0.0.0/8\n", "[10.0.0.0/7]", 0},
		{"host bits", text, "192.0.2.77/24\n", "[192.0.2.0/24]", 0},
		{"bad lines", text, "192.0.2.1\n192.0.2.300\nexample.com\n1.2.3.4/33\n::ffff:1.2.3.4\n9.9.9.9-1.1.1.1\n1.1.1.1-::1\n", "[192.0.2.1]", 6},
		{"any", text, "0.0.0.0/0\n::/0\n192.0.2.1\n", "[192.0.2.1]", 0},
		{"csv", AddrListFormat{Type: "csv", Column: 2}, "id,net,x\n1,\"192.0.2.0/25\",a\n2,192.0.2.128/25\n", "[192.0.2.0/24]", 0},
		{"csv ranges by country", AddrListFormat{Type: "csv", Column: 1, EndColumn: 2, Where: 3, Equals: "de", Delimiter: "semicolon"},
			"192.0.2.0;192.0.2.255;DE\n198.51.100.0;198.51.100.7;FR\n2001:db8::;2001:db8::ffff;DE\n", "[192.0.2.0/24 2001:db8::/112]", 0},
		{"json", AddrListFormat{Type: "json", Paths: []string{"prefixes.ipv4Prefix", "prefixes.ipv6Prefix"}},
			`{"t":"x","prefixes":[{"ipv4Prefix":"192.0.2.0/24","scope":{"ipv4Prefix":"1.1.1.1"}},{"ipv6Prefix":"2001:db8::/32"}]}`, "[192.0.2.0/24 2001:db8::/32]", 0},
		{"json nested arrays", AddrListFormat{Type: "json", Paths: []string{"values.*.addressPrefixes"}},
			`{"values":[{"properties":{"addressPrefixes":["192.0.2.0/24","198.51.100.1"],"n":[1,null,true]}}]}`, "[192.0.2.0/24 198.51.100.1]", 0},
		{"json lines", AddrListFormat{Type: "json", Paths: []string{"cidr"}}, "{\"cidr\":\"192.0.2.0/24\"}\n{\"cidr\":\"198.51.100.0/24\"}\n{\"type\":\"metadata\"}\n", "[192.0.2.0/24 198.51.100.0/24]", 0},
	} {
		c, got, err := parseWith(t, tc.f, tc.body)
		if err != nil && tc.skip == 0 || fmt.Sprint(got) != tc.want || c.Skipped != tc.skip {
			t.Errorf("%s: %v, skipped %d (%s), %v\nwant %s", tc.what, got, c.Skipped, c.BadLine, err, tc.want)
		}
	}
	js := AddrListFormat{Type: "json", Paths: []string{"a"}}
	for what, x := range map[string]struct {
		f    AddrListFormat
		body string
	}{
		"an HTML page":          {text, "<html>\n<body>Sign in</body>\n</html>\n"},
		"a list of names":       {text, strings.Repeat("host.example.com\n", 100) + "192.0.2.1\n"},
		"truncated JSON":        {js, `{"a":["192.0.2.1","192.0.2.2"`},
		"truncated JSON string": {js, `{"a":["192.0.2.1","192.0.`},
		"no JSON":               {js, "192.0.2.1\n"},
		"empty JSON":            {js, ""},
		"deep JSON":             {js, strings.Repeat("[", 5000)},
	} {
		if _, got, err := parseWith(t, x.f, x.body); err == nil {
			t.Errorf("%s: accepted as %v", what, got)
		}
	}
	if _, err := readAddressList(AddressList{MaxEntries: 2}, nil, []byte("192.0.2.1\n192.0.2.3\n192.0.2.5\n")); err == nil {
		t.Error("max-entries not enforced")
	}
}

func TestAddressListExclude(t *testing.T) {
	own := []netip.Prefix{netip.MustParsePrefix("198.51.100.1/24"), netip.MustParsePrefix("2001:db8:1::1/64")}
	body := []byte("10.0.0.0/7\n198.51.100.0/23\n203.0.113.0/24\n2001:db8::/32\n")
	read := func(x ...string) (string, []string) {
		c, err := readAddressList(AddressList{Exclude: x}, own, body)
		if err != nil {
			t.Fatal(err)
		}
		s := c.Data.(*ipSet)
		return fmt.Sprint(append(spanTexts(s.v4, false), spanTexts(s.v6, true)...)), c.Warnings
	}
	got, warn := read()
	if got != "[10.0.0.0/7 198.51.100.0/23 203.0.113.0/24 2001:db8::/32]" || len(warn) != 2 ||
		!strings.Contains(warn[0], "198.51.100.1, 2001:db8:1::1") || !strings.Contains(warn[1], "10.0.0.0/8") {
		t.Errorf("%s %q", got, warn)
	}
	got, warn = read("private", "connected", "203.0.113.128/25")
	if got != "[11.0.0.0/8 198.51.101.0/24 203.0.113.0/25 2001:db8::/48 2001:db8:1:1::-2001:db8:ffff:ffff:ffff:ffff:ffff:ffff]" || len(warn) != 0 {
		t.Errorf("%s %q", got, warn)
	}
}

func FuzzAddressListParsers(f *testing.F) {
	f.Add("192.0.2.1 - 192.0.2.4 # x\n")
	f.Add("a,b,\"c\n1.1.1.1,2.2.2.2,DE\n")
	f.Add(`{"a":[{"b":"1.1.1.1"}]}`)
	f.Fuzz(func(t *testing.T, s string) { addrListParseAny([]byte(s)) })
}

// addrListParseAny runs every parser (also from the random input test).
func addrListParseAny(b []byte) {
	for _, l := range []AddressList{{}, {Format: &AddrListFormat{Type: "csv", Column: 1, EndColumn: 2, Where: 3, Equals: "DE"}},
		{Format: &AddrListFormat{Type: "csv", Column: 1}}, {Format: &AddrListFormat{Type: "json", Paths: []string{"a.*", "a", "b.c"}}}} {
		l.Exclude = []string{"private"}
		if c, err := readAddressList(l, nil, b); err == nil {
			_ = c.check()
			_ = addrListStatusText(c)
		}
	}
}

func addrListStatusText(c listContent) string { return fmt.Sprint(c.Entries, c.BadLine, c.Warnings) }

// ---------------------------------------------------------------------------
// the fetcher

type listServer struct {
	*httptest.Server
	body    atomic.Pointer[string]
	status  atomic.Int32
	gets    atomic.Int32
	not304  atomic.Int32
	headers atomic.Pointer[http.Header]
}

func newListServer(t *testing.T) *listServer {
	s := &listServer{}
	s.set("")
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.gets.Add(1)
		h := r.Header.Clone()
		h.Set("X-Query", r.URL.RawQuery)
		s.headers.Store(&h)
		if n := int(s.status.Load()); n != 0 {
			w.Header().Set("Retry-After", "1000")
			http.Error(w, "no", n)
			return
		}
		b := *s.body.Load()
		tag := strconv.Quote(listHash([]byte(b))[:16])
		w.Header().Set("ETag", tag)
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(304)
			return
		}
		s.not304.Add(1)
		fmt.Fprint(w, b)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *listServer) set(b string) { s.body.Store(&b) }

func manyAddrs(n int) string {
	var b strings.Builder
	for i := range n {
		fmt.Fprintf(&b, "203.0.%d.%d\n", i/128, i%128*2)
	}
	return b.String()
}

type listRig struct {
	t   *testing.T
	e   *listEngine
	now time.Time
	got map[string][]string // the applied lists
	n   int                 // applies
}

func newListRig(t *testing.T) *listRig {
	old := listCopyDir
	listCopyDir = t.TempDir()
	t.Cleanup(func() { listCopyDir = old })
	r := &listRig{t: t, got: map[string][]string{}, now: time.Now()}
	r.restart()
	return r
}

func (r *listRig) restart() {
	r.e = newListEngine("address", "address list")
	r.e.now = func() time.Time { return r.now }
	r.got, r.n = map[string][]string{}, 0
}

func (r *listRig) configure(ls ...AddressList) {
	var jobs []listJob
	for _, j := range addrListJobs(&Config{AddressLists: ls}, nil) {
		j.apply = func(name string, c listContent) {
			s := c.Data.(*ipSet)
			r.got[name] = append(spanTexts(s.v4, false), spanTexts(s.v6, true)...)
			r.n++
		}
		jobs = append(jobs, j)
	}
	r.e.configure(jobs)
}

// fetch runs one fetch now and returns the status after it.
func (r *listRig) fetch(name string) ListStatus {
	r.e.fetch(context.Background(), r.e.st[name])
	return r.e.status(name)
}

func TestListFetchReplaceRules(t *testing.T) {
	r, s := newListRig(t), newListServer(t)
	l := AddressList{Name: "A", ListSource: ListSource{URL: s.URL + "/list"}}
	r.configure(l)
	if st := r.e.status("A"); st.State != "never loaded" || st.NextIn != 0 {
		t.Fatalf("%+v", st)
	}
	// an empty first list is refused too
	if st := r.fetch("A"); st.State != "never loaded" || !strings.Contains(st.Error, "empty") || r.n != 0 {
		t.Fatalf("%+v", st)
	}
	s.set(manyAddrs(100))
	st := r.fetch("A")
	if st.State != "ok" || st.Entries != 100 || r.n != 1 || st.From != "server" || st.Error != "" {
		t.Fatalf("%+v", st)
	}
	if st.NextIn < 21600*9/10-1 || st.NextIn > 21600*11/10 {
		t.Errorf("next in %d", st.NextIn)
	}
	// not modified: nothing is applied or transferred
	if st = r.fetch("A"); st.State != "ok" || r.n != 1 || s.not304.Load() != 2 {
		t.Errorf("%+v, %d full answers", st, s.not304.Load())
	}
	keep := func(what, why string) {
		t.Helper()
		st := r.fetch("A")
		if st.State != "stale" || !strings.Contains(st.Error, why) || len(r.got["A"]) != 100 || r.n != 1 {
			t.Errorf("%s: %+v, %d applied, %d members", what, st, r.n, len(r.got["A"]))
		}
	}
	s.set("")
	keep("empty", "empty")
	s.set(manyAddrs(49))
	keep("shrunk", "only 49 entries instead of 100")
	full := s.not304.Load()
	keep("shrunk, asked again", "only 49 entries") // 304 of the refused document
	if s.not304.Load() != full {
		t.Error("the refused document was transferred again")
	}
	s.set("<html>\nlogin\n</html>")
	keep("a web page", "no entries")
	s.status.Store(503)
	keep("server error", "HTTP 503")
	if st := r.e.status("A"); st.NextIn < 990 {
		t.Errorf("Retry-After ignored: next in %d s", st.NextIn)
	}
	s.status.Store(0)
	s.set(manyAddrs(50))
	if st = r.fetch("A"); st.State != "ok" || st.Entries != 50 || len(r.got["A"]) != 50 {
		t.Errorf("50 %%: %+v", st)
	}
	// force takes a small one, and the same document again
	s.set(manyAddrs(3))
	keep50 := r.fetch("A")
	if keep50.State != "stale" {
		t.Errorf("%+v", keep50)
	}
	if n, err := r.e.refresh("A", true); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if st = r.fetch("A"); st.State != "ok" || st.Entries != 3 {
		t.Errorf("force: %+v", st)
	}
	if _, err := r.e.refresh("B", false); err == nil {
		t.Error("refresh of an unknown list")
	}
	// shrink-limit 0 takes an empty list
	zero := 0
	l.ShrinkLimit = &zero
	r.configure(l)
	s.set("# nothing today\n")
	if st = r.fetch("A"); st.State != "ok" || st.Entries != 0 || len(r.got["A"]) != 0 {
		t.Errorf("shrink-limit 0: %+v", st)
	}
}

func TestListFetchDiskCopy(t *testing.T) {
	r, s := newListRig(t), newListServer(t)
	s.set("192.0.2.1\n192.0.2.3\n10.0.0.1\n")
	l := AddressList{Name: "A", ListSource: ListSource{URL: s.URL + "/list"}}
	r.configure(l)
	r.fetch("A")
	if st, err := os.Stat(listFile("address", "A")); err != nil {
		t.Fatal(err)
	} else if st.Size() == 0 {
		t.Fatal("empty copy")
	}

	// the next start has the list before any fetch, and asks conditionally
	r.restart()
	r.configure(l)
	st := r.e.status("A")
	if st.State != "ok" || st.From != "saved copy" || len(r.got["A"]) != 3 || st.NextIn < 21000 {
		t.Fatalf("%+v %v", st, r.got)
	}
	full := s.not304.Load()
	if st = r.fetch("A"); st.State != "ok" || s.not304.Load() != full {
		t.Errorf("%+v", st)
	}
	// a copy that is due is fetched soon after the start
	r.now = r.now.Add(24 * time.Hour)
	r.restart()
	r.configure(l)
	if st = r.e.status("A"); st.NextIn > 20 {
		t.Errorf("next in %d s", st.NextIn)
	}
	// what is excluded changed: read again without the server
	gets := s.gets.Load()
	l.Exclude = []string{"private"}
	r.configure(l)
	if fmt.Sprint(r.got["A"]) != "[192.0.2.1 192.0.2.3]" || s.gets.Load() != gets {
		t.Errorf("%v", r.got)
	}
	// a format that does not fit: the list in use stays, and 304 does not hide it
	l.Format = &AddrListFormat{Type: "json", Paths: []string{"x"}}
	r.configure(l)
	if st = r.e.status("A"); st.State != "stale" || len(r.got["A"]) != 2 {
		t.Errorf("%+v", st)
	}
	if st = r.fetch("A"); st.State != "stale" || !strings.Contains(st.Error, "JSON") {
		t.Errorf("%+v", st)
	}
	l.Format = nil
	r.configure(l)
	if st = r.fetch("A"); st.State != "ok" {
		t.Errorf("%+v", st)
	}

	// another URL: the old list stays in use until the new one answers, also over a restart
	s2 := newListServer(t)
	s2.set("198.51.100.1\n")
	s2.status.Store(500)
	l.URL = s2.URL + "/other"
	r.configure(l)
	if st = r.fetch("A"); st.State != "stale" || len(r.got["A"]) != 2 {
		t.Errorf("%+v", st)
	}
	r.restart()
	r.configure(l)
	if len(r.got["A"]) != 2 {
		t.Errorf("after a restart: %v", r.got)
	}
	s2.status.Store(0)
	if st = r.fetch("A"); st.State != "ok" || fmt.Sprint(r.got["A"]) != "[198.51.100.1]" {
		t.Errorf("%+v %v", st, r.got)
	}

	// a copy of a different list with the same name, and a damaged one, are not used
	other := l
	other.URL = s.URL + "/third"
	r.restart()
	r.configure(other)
	if r.n != 0 {
		t.Error("the copy of another URL was used")
	}
	b, _ := os.ReadFile(listFile("address", "A"))
	for _, broken := range [][]byte{b[:len(b)-5], append(slices.Clone(b[:len(b)-12]), make([]byte, 12)...), []byte("x"), nil} {
		if err := os.WriteFile(listFile("address", "A"), broken, 0o600); err != nil {
			t.Fatal(err)
		}
		r.restart()
		r.configure(l)
		if st := r.e.status("A"); r.n != 0 || st.State != "never loaded" || !strings.Contains(st.Error, "damaged") || st.NextIn != 0 {
			t.Errorf("damaged copy: %+v", st)
		}
	}
	_ = os.WriteFile(filepath.Join(listCopyDir, "address-OLD.list"), b, 0o600)
	cleanListFiles("address", []string{"A"})
	if _, err := os.Stat(filepath.Join(listCopyDir, "address-OLD.list")); err == nil {
		t.Error("the copy of a removed list stays")
	}
	if _, err := os.Stat(listFile("address", "A")); err != nil {
		t.Error("the copy of a configured list was removed")
	}
}

func TestListFetchBackoff(t *testing.T) {
	r := newListRig(t)
	r.e.get = func(context.Context, ListSource, string, string, string) (*listDoc, error) {
		return nil, errors.New("down")
	}
	r.configure(AddressList{Name: "A", ListSource: ListSource{URL: "http://192.0.2.1/x"}})
	last := 0
	for i := 1; i <= 15; i++ {
		st := r.fetch("A")
		most := 3600
		if i < 10 {
			most = min(most, 10<<(i-1))
		}
		if st.NextIn > most || st.NextIn < most/2-1 {
			t.Errorf("failure %d: next in %d s, want %d-%d", i, st.NextIn, most/2, most)
		}
		last = st.NextIn
	}
	if last < 1799 {
		t.Error(last)
	}
	if b := listBackoff(9, ListSource{Refresh: 300}); b > 300*time.Second {
		t.Errorf("longer than the refresh time: %s", b)
	}
}

// A list that is changed or removed while it is fetched does not come back.
func TestListFetchDuringChange(t *testing.T) {
	r := newListRig(t)
	l := AddressList{Name: "A", ListSource: ListSource{URL: "http://192.0.2.1/x"}}
	r.configure(l)
	r.e.get = func(context.Context, ListSource, string, string, string) (*listDoc, error) {
		l2 := l
		l2.Exclude = []string{"192.0.2.1/32"}
		r.configure(l2)
		return &listDoc{Body: []byte("192.0.2.1\n")}, nil
	}
	r.fetch("A")
	if r.n != 0 {
		t.Error("a list read the old way was applied")
	}
	r.e.get = func(context.Context, ListSource, string, string, string) (*listDoc, error) {
		r.configure()
		return &listDoc{Body: []byte("192.0.2.1\n")}, nil
	}
	s := r.e.st["A"]
	r.e.fetch(context.Background(), s)
	if r.n != 0 {
		t.Error("a removed list was applied")
	}
}

// "address-list refresh" while the list is being fetched: the end of that fetch must not
// put off or forget what was asked for.
func TestListRefreshDuringFetch(t *testing.T) {
	r := newListRig(t)
	l := AddressList{Name: "A", ListSource: ListSource{URL: "http://192.0.2.1/x"}}
	r.configure(l)
	body, ask := manyAddrs(100), func() {}
	var getErr error
	r.e.get = func(context.Context, ListSource, string, string, string) (*listDoc, error) {
		ask()
		if getErr != nil {
			return nil, getErr
		}
		return &listDoc{Body: []byte(body)}, nil
	}
	refresh := func(force bool) func() {
		return func() {
			if _, err := r.e.refresh("A", force); err != nil {
				t.Error(err)
			}
		}
	}
	due := func() bool { return !r.e.st["A"].next.After(r.now) }

	ask = refresh(false)
	if st := r.fetch("A"); st.State != "ok" || !due() {
		t.Errorf("after a fetch that worked: due %v, %+v", due(), st)
	}
	getErr = errors.New("down")
	if r.fetch("A"); !due() {
		t.Error("after a fetch that failed: not due")
	}
	getErr, ask = nil, func() {}
	if r.fetch("A"); due() {
		t.Error("fetched since, but due again")
	}
	// the server's list is too small now; the operator accepts it while it is refused again
	body, ask = manyAddrs(3), refresh(true)
	if st := r.fetch("A"); st.State != "stale" || !due() {
		t.Errorf("not forced: due %v, %+v", due(), st)
	}
	ask = func() {}
	if st := r.fetch("A"); st.State != "ok" || st.Entries != 3 || due() {
		t.Errorf("forced: due %v, %+v", due(), st)
	}
	// force holds for one fetch, also when a configuration change made that one worthless
	body = manyAddrs(100)
	r.fetch("A")
	body = manyAddrs(3)
	refresh(true)()
	ask = func() { l.Exclude = append(l.Exclude, "198.51.100.1/32"); r.configure(l) }
	r.fetch("A")
	ask = func() {}
	if st := r.fetch("A"); st.State != "ok" || st.Entries != 3 {
		t.Errorf("forced, then changed: %+v", st)
	}
	body = manyAddrs(100)
	r.fetch("A")
	body = manyAddrs(3)
	if st := r.fetch("A"); st.State != "stale" {
		t.Errorf("still forced: %+v", st)
	}
}

func TestListEngineRun(t *testing.T) {
	r, s := newListRig(t), newListServer(t)
	r.e.now = time.Now
	s.set("192.0.2.1\n")
	l := AddressList{Name: "A", ListSource: ListSource{URL: s.URL}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = r.e.run(ctx) }()
	r.configure(l)
	for i := 0; r.e.status("A").State != "ok"; i++ {
		if i > 1000 {
			t.Fatalf("%+v", r.e.status("A"))
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
}

func TestListGet(t *testing.T) {
	var second *httptest.Server
	var seen atomic.Pointer[http.Header]
	second = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Clone()
		seen.Store(&h)
		fmt.Fprint(w, "192.0.2.1\n")
	}))
	defer second.Close()
	var gz bytes.Buffer
	z := gzip.NewWriter(&gz)
	z.Write(bytes.Repeat([]byte("192.0.2.1\n"), 200000)) // 2 MB in a few kB
	z.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/away":
			http.Redirect(w, r, strings.Replace(second.URL, "127.0.0.1", "localhost", 1)+"/x", http.StatusFound)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/gz":
			w.Header().Set("Content-Type", "application/gzip")
			w.Write(gz.Bytes())
		case "/gzcut":
			w.Write(gz.Bytes()[:gz.Len()/2])
		case "/short": // fewer bytes than announced
			w.Header().Set("Content-Length", "1000")
			fmt.Fprint(w, "192.0.2.1\n")
		case "/close": // the end is the closed connection
			c, _, _ := w.(http.Hijacker).Hijack()
			fmt.Fprint(c, "HTTP/1.0 200 OK\r\n\r\n192.0.2.1\n10.0.0.0/1")
			c.Close()
		case "/auth":
			fmt.Fprintf(w, "%s|%s|%s", r.Header.Get("Authorization"), r.Header.Get("X-Key"), r.URL.RawQuery)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	get := func(path string, a *ListAuth) (string, error) {
		d, err := listGet(context.Background(), ListSource{URL: srv.URL + path, Auth: a, MaxSize: 1}, "", "", "")
		if err != nil {
			return "", err
		}
		return string(d.Body), nil
	}
	for _, tc := range []struct {
		a    *ListAuth
		want string
	}{
		{nil, "||q=1"},
		{&ListAuth{Type: "bearer", Secret: "tok"}, "Bearer tok||q=1"},
		{&ListAuth{Type: "basic", Name: "u", Secret: "p"}, "Basic dTpw||q=1"},
		{&ListAuth{Type: "header", Name: "X-Key", Secret: "a b"}, "|a b|q=1"},
		{&ListAuth{Type: "query", Name: "key", Secret: "a&b"}, "||key=a%26b&q=1"},
	} {
		if got, err := get("/auth?q=1", tc.a); got != tc.want {
			t.Errorf("%+v: %q %v, want %q", tc.a, got, err, tc.want)
		}
	}
	// credentials do not follow a redirect to another server
	for _, a := range []*ListAuth{{Type: "header", Name: "X-Key", Secret: "s3cret"}, {Type: "bearer", Secret: "s3cret"}, {Type: "query", Name: "k", Secret: "s3cret"}} {
		if got, err := get("/away", a); err != nil || got != "192.0.2.1\n" {
			t.Fatal(got, err)
		}
		if h := fmt.Sprint(*seen.Load()); strings.Contains(h, "s3cret") {
			t.Errorf("%s: sent to the other server: %s", a.Type, h)
		}
	}
	for path, want := range map[string]string{"/loop": "redirects", "/gz": "max-size", "/gzcut": "compressed", "/short": "unexpected EOF",
		"/close": "middle of a line", "/none": "HTTP 404"} {
		if _, err := get(path+"?key=s3cret", nil); err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: %v, want %q", path, err, want)
		}
	}
	d, err := listGet(context.Background(), ListSource{URL: srv.URL + "/gz", MaxSize: 2}, "", "", "")
	if err != nil || len(d.Body) != 2000000 {
		t.Errorf("gzip: %v", err)
	}
	// the certificate is checked
	tlsSrv := httptest.NewTLSServer(second.Config.Handler)
	defer tlsSrv.Close()
	if _, err := listGet(context.Background(), ListSource{URL: tlsSrv.URL}, "", "", ""); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("an unknown certificate: %v", err)
	}
	down := httptest.NewTLSServer(http.RedirectHandler(second.URL, http.StatusFound))
	defer down.Close()
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for s, want := range map[string]time.Duration{"": 0, "120": 2 * time.Minute, "-5": 0, "999999999": 24 * time.Hour, "x": 0,
		now.Add(time.Hour).Format(http.TimeFormat): time.Hour, now.Add(-time.Hour).Format(http.TimeFormat): 0} {
		if got := retryAfter(s, now); got != want {
			t.Errorf("%q: %s, want %s", s, got, want)
		}
	}
}

// ---------------------------------------------------------------------------
// the sets

// fakeNft is a kernel that knows tables and sets.
type fakeNft struct {
	scripts []string
	ops     []nftSetOp
	tables  map[string]map[string]*fakeNftSet
	handle  int
	refuse  func(script string) error
	failSet int // the next calls of apply that fail
}

type fakeNftSet struct {
	handle  int
	comment string
	spans   []ipSpan
}

func (k *fakeNft) backend() listSetBackend {
	return listSetBackend{run: k.run, json: k.json, apply: k.apply}
}

func (k *fakeNft) run(script string) error {
	k.scripts = append(k.scripts, script)
	if k.refuse != nil {
		if err := k.refuse(script); err != nil {
			return err
		}
	}
	table, set := "", ""
	for line := range strings.Lines(script) {
		f := strings.Fields(line)
		switch {
		case len(f) >= 4 && f[0] == "table":
			table = f[1] + " " + f[2]
			if k.tables[table] == nil {
				k.tables[table] = map[string]*fakeNftSet{}
			}
		case len(f) == 4 && f[0] == "delete" && f[1] == "table":
			delete(k.tables, f[2]+" "+f[3])
		case len(f) == 5 && f[0] == "delete" && f[1] == "set":
			delete(k.tables[f[2]+" "+f[3]], f[4])
		case len(f) == 3 && f[0] == "set" && f[2] == "{":
			set = f[1]
			if k.tables[table][set] == nil {
				k.handle++
				k.tables[table][set] = &fakeNftSet{handle: k.handle}
			}
		case len(f) == 2 && f[0] == "comment":
			k.tables[table][set].comment = strings.Trim(f[1], `";`)
		case len(f) > 0 && f[0] == "elements":
			e := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(line), "elements = { "), " }")
			for _, x := range strings.Split(e, ", ") {
				sp, _, _ := parseEntry(x)
				k.tables[table][set].spans = append(k.tables[table][set].spans, sp)
			}
		}
	}
	return nil
}

func (k *fakeNft) json(args ...string) ([]byte, error) {
	var out []map[string]any
	for tn, sets := range k.tables {
		f := strings.Fields(tn)
		if args[1] == "table" && (args[2] != f[0] || args[3] != f[1]) {
			continue
		}
		for n, s := range sets {
			out = append(out, map[string]any{"set": map[string]any{"family": f[0], "table": f[1], "name": n, "handle": s.handle, "comment": s.comment}})
		}
		if args[1] == "table" {
			out = append(out, map[string]any{"chain": map[string]any{"family": f[0], "table": f[1], "name": "input"}})
		}
	}
	if args[1] == "table" && out == nil {
		return nil, errors.New("no such table")
	}
	return json.Marshal(map[string]any{"nftables": out})
}

func (k *fakeNft) apply(ops []nftSetOp) error {
	if k.failSet > 0 {
		k.failSet--
		return errors.New("busy")
	}
	k.ops = append(k.ops, ops...)
	for _, o := range ops {
		s := k.tables[o.Family+" "+o.Table][o.Set]
		if s == nil {
			return errors.New("no such set")
		}
		if o.Flush {
			s.spans = nil
		}
		for _, d := range o.Del {
			i := slices.Index(s.spans, d)
			if i < 0 {
				return errors.New("no such element")
			}
			s.spans = slices.Delete(s.spans, i, i+1)
		}
		s.spans = append(s.spans, o.Add...)
	}
	return nil
}

func setTestList(t *testing.T, name string, entries ...string) {
	t.Helper()
	s := &ipSet{}
	for _, e := range entries {
		sp, v6, ok := parseEntry(e)
		if !ok {
			t.Fatal(e)
		}
		s.add(sp, v6)
	}
	s.merge()
	addrLists.change(func(m map[string]*ipSet) { m[name] = s })
	t.Cleanup(func() { addrLists.change(func(m map[string]*ipSet) { delete(m, name) }) })
}

func TestListSetsKeptAcrossReloads(t *testing.T) {
	setTestList(t, "T1", "192.0.2.0/24", "198.51.100.7", "2001:db8::/32")
	g := &ogNetwork{Prefixes4: []netip.Prefix{netip.MustParsePrefix("192.0.2.128/25"), netip.MustParsePrefix("203.0.113.1/32")}, Lists: []string{"T1"}}
	script := func(rule string) string {
		var b strings.Builder
		w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
		w("table inet bgprouter {}")
		w("delete table inet bgprouter")
		w("table inet bgprouter {")
		g.nftListSetDecl(w, "og4_G", false)
		g.nftListSetDecl(w, "og6_G", true)
		w("  chain input {\n    %s\n  }\n}", rule)
		return b.String()
	}
	k := &fakeNft{tables: map[string]map[string]*fakeNftSet{}}
	ls := &listSetKeeper{sets: map[string]*kernelListSet{}, b: k.backend()}
	want := func(what, set, text string) {
		t.Helper()
		s := k.tables["inet bgprouter"][set]
		if s == nil {
			t.Fatalf("%s: no set %s", what, set)
		}
		if got := fmt.Sprint(spanTexts(mergeSpans(slices.Clone(s.spans), set == "og6_G"), set == "og6_G")); got != text {
			t.Errorf("%s: %s holds %s, want %s", what, set, got, text)
		}
	}
	if err := ls.loadRuleset(script("one")); err != nil {
		t.Fatal(err)
	}
	want("first load", "og4_G", "[192.0.2.0/24 198.51.100.7 203.0.113.1]")
	want("first load", "og6_G", "[2001:db8::/32]")
	if len(k.scripts) != 2 || strings.Contains(k.scripts[1], "delete table") || strings.Contains(k.scripts[1], "elements") || len(k.ops) != 2 {
		t.Errorf("%d scripts, %d changes of sets:\n%s", len(k.scripts), len(k.ops), strings.Join(k.scripts, "\n---\n"))
	}
	// a reload keeps the sets and writes nothing into them
	h := k.tables["inet bgprouter"]["og4_G"].handle
	if err := ls.loadRuleset(script("two")); err != nil {
		t.Fatal(err)
	}
	last := k.scripts[len(k.scripts)-1]
	if k.tables["inet bgprouter"]["og4_G"].handle != h || len(k.ops) != 2 || !strings.Contains(last, "delete chain inet bgprouter input") ||
		!strings.Contains(last, "flush table inet bgprouter") {
		t.Errorf("%d changes of sets, script:\n%s", len(k.ops), last)
	}
	// a changed list is written as a difference
	setTestList(t, "T1", "192.0.2.0/24", "198.51.100.9", "2001:db8::/32")
	changed, err := ls.update(func(s *kernelListSet) bool { return s.uses("T1") })
	if err != nil || !changed || len(k.ops) != 3 || k.ops[2].Flush || len(k.ops[2].Add) != 1 || len(k.ops[2].Del) != 1 {
		t.Errorf("%v %v %+v", changed, err, k.ops)
	}
	want("update", "og4_G", "[192.0.2.0/24 198.51.100.9 203.0.113.1]")
	// a failure makes the next one write the whole set
	setTestList(t, "T1", "192.0.2.0/24")
	k.failSet = 1
	if _, err := ls.update(func(*kernelListSet) bool { return true }); err != nil {
		t.Fatal(err)
	}
	want("after a failure", "og4_G", "[192.0.2.0/24 203.0.113.1]")
	want("after a failure", "og6_G", "[]")
	// failing twice: the next minute writes it
	setTestList(t, "T1", "192.0.2.0/24", "198.51.100.8")
	k.failSet = 2
	if _, err := ls.update(func(*kernelListSet) bool { return true }); err == nil {
		t.Error("the failure was lost")
	}
	want("not written", "og4_G", "[192.0.2.0/24 203.0.113.1]")
	ls.repair()
	want("repaired", "og4_G", "[192.0.2.0/24 198.51.100.8 203.0.113.1]")
	setTestList(t, "T1", "192.0.2.0/24")
	ls.update(func(*kernelListSet) bool { return true })
	// a kernel that does not let the sets stay gets the table from nothing
	k.refuse = func(s string) error {
		if strings.Contains(s, "flush table") {
			return errors.New("not supported")
		}
		return nil
	}
	if err := ls.loadRuleset(script("three")); err != nil {
		t.Fatal(err)
	}
	last = k.scripts[len(k.scripts)-1]
	if !strings.Contains(last, "delete table inet bgprouter") || !strings.Contains(last, "elements = { 192.0.2.128/25, 203.0.113.1 }") {
		t.Errorf("script:\n%s", last)
	}
	want("from nothing", "og4_G", "[192.0.2.0/24 203.0.113.1]")
	// a ruleset that is wrong changes nothing
	k.refuse = func(s string) error {
		if strings.Contains(s, "four") {
			return errors.New("syntax error")
		}
		return nil
	}
	if err := ls.loadRuleset(script("four")); err == nil {
		t.Error("the error was lost")
	}
	want("refused", "og4_G", "[192.0.2.0/24 203.0.113.1]")
	k.refuse = nil
	if !ls.active() {
		t.Error("no sets known")
	}
	if err := ls.loadRuleset("table inet bgprouter {}\ndelete table inet bgprouter\n"); err != nil || ls.active() {
		t.Errorf("after the removal: %v, active %v", err, ls.active())
	}
}

// A group that gets its first list has a set without the mark: it is written again.
func TestListSetReplacesPlainSet(t *testing.T) {
	setTestList(t, "T1", "192.0.2.0/24")
	g := &ogNetwork{Prefixes4: []netip.Prefix{netip.MustParsePrefix("203.0.113.1/32")}, Lists: []string{"T1"}}
	k := &fakeNft{tables: map[string]map[string]*fakeNftSet{"inet bgprouter": {"og4_G": {handle: 1}}}, handle: 1}
	ls := &listSetKeeper{sets: map[string]*kernelListSet{}, b: k.backend()}
	var b strings.Builder
	b.WriteString("table inet bgprouter {}\ndelete table inet bgprouter\ntable inet bgprouter {\n")
	g.nftListSetDecl(func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }, "og4_G", false)
	b.WriteString("}\n")
	if err := ls.loadRuleset(b.String()); err != nil {
		t.Fatal(err)
	}
	s := k.tables["inet bgprouter"]["og4_G"]
	if !strings.Contains(k.scripts[0], "delete set inet bgprouter og4_G") || !strings.Contains(k.scripts[0], "elements = { 203.0.113.1 }") ||
		fmt.Sprint(spanTexts(s.spans, false)) != "[192.0.2.0/24 203.0.113.1]" {
		t.Errorf("%v\n%s", spanTexts(s.spans, false), k.scripts[0])
	}
}

func TestAddressListInRuleset(t *testing.T) {
	c, err := parseIOS(addrListIOS)
	if err != nil {
		t.Fatal(err)
	}
	script, _, err := compileRouterFirewallOpts(c, fwCompileOpts{})
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, script, `ip saddr @og4_NESTED`, `# members {"lists":["CLOUD","DROP","PLAIN"],"static":["192.0.2.1/32"]}`)
	if strings.Contains(script, "auto-merge") {
		t.Error("nft would read the whole set to merge into it")
	}
	// the evaluator sees the list; the empty list of a deny entry denies nobody
	p, err := buildFWPolicy(c.Firewall, nil)
	if err != nil {
		t.Fatal(err)
	}
	prog := p.binding("eth1", false, false).Prog
	k := aclPkt{Src: netip.MustParseAddr("198.18.0.1"), Dst: netip.MustParseAddr("203.0.113.9"), Proto: 6, SPort: 1, DPort: 80, ICMPType: -1, ICMPCode: -1}
	if _, ok := prog.eval(k); !ok {
		t.Error("denied by a list that was never loaded")
	}
	setTestList(t, "DROP", "198.18.0.0/15")
	if _, ok := prog.eval(k); ok {
		t.Error("the list is not used")
	}
	if prog.Rules[0].XDPDefer == "" {
		t.Error("XDP would decide an entry with a list")
	}
}

func TestShowAddressList(t *testing.T) {
	setTestList(t, "DROP", "198.18.0.0/15", "2001:db8::1")
	c, err := parseIOS(addrListIOS)
	if err != nil {
		t.Fatal(err)
	}
	if m := addressListLookup(c, netip.MustParseAddr("198.19.1.1")); len(m) != 1 || m[0] != (AddressListMatch{"DROP", "198.18.0.0/15"}) {
		t.Errorf("%+v", m)
	}
	st := addressListStatus(c)
	if len(st) != 4 || st[0].Ranges4 != 1 || st[0].Ranges6 != 1 || st[0].Addresses4 != 1<<17 || !slices.Equal(st[0].Groups, []string{"BLOCKED"}) ||
		strings.Contains(st[0].URL, "set=1") && st[0].URL != "" || st[2].State != "no url" {
		t.Errorf("%+v", st)
	}
	for _, g := range objectGroupViews(c) {
		if g.Name == "BLOCKED" && (g.Members != 3 || !strings.HasPrefix(g.Entries[1], "address-list DROP (2 ranges")) {
			t.Errorf("%+v", g)
		}
	}
}

func BenchmarkAddressListRead(b *testing.B) {
	body := []byte(manyRanges(300000))
	b.ReportAllocs()
	for b.Loop() {
		if _, err := readAddressList(AddressList{Exclude: []string{"private"}}, nil, body); err != nil {
			b.Fatal(err)
		}
	}
}

func manyRanges(n int) string {
	var b strings.Builder
	for i := range n {
		x := ip128{0, uint64(1<<24 + i*512)}
		fmt.Fprintf(&b, "%s/24\n", x.addr(false))
	}
	return b.String()
}

// A list group in every place that takes a network group: each table declares its own set.
func TestAddressListEverywhere(t *testing.T) {
	c, err := parseIOS(`router-id 192.0.2.2
address-list L1
 url http://192.0.2.80/a
object-group network G
 address-list L1
ip access-list extended VPN
 deny ip any object-group G
 permit ip 10.1.0.0 0.0.255.255 any
ip access-list extended TO-LIST
 permit ip any object-group G
route-map PBR permit 10
 match ip address TO-LIST
 set ip next-hop 192.0.2.9
class-map type inspect match-any CM
 match access-group name TO-LIST
policy-map type inspect PM
 class type inspect CM
  inspect
 class class-default
  drop
zone security IN
zone security OUT
zone-pair security IN-OUT source IN destination OUT
 service-policy type inspect PM
interface eth0
 ip address 10.1.0.1/16
 ip nat inside
 ip policy route-map PBR
 zone-member security IN
interface eth1
 ip address 192.0.2.2/24
 ip nat outside
 zone-member security OUT
ip nat inside source list VPN interface eth1 overload
`)
	if err != nil {
		t.Fatal(err)
	}
	fw, err := compileRouterFirewall(c)
	if err != nil {
		t.Fatal(err)
	}
	pbr, err := compilePBR(c)
	if err != nil {
		t.Fatal(err)
	}
	sets, err := wantedListSets(fw + "\n" + pbr.Script)
	if err != nil {
		t.Fatal(err)
	}
	tables := map[string]bool{}
	for _, s := range sets {
		tables[s.tkey()] = true
	}
	if !tables["inet bgprouter"] || !tables["ip bgprouter_nat"] || !tables["inet bgprouter_pbr"] {
		t.Errorf("sets in %v:\n%s\n%s", tables, fw, pbr.Script)
	}
}

// The messages, read back attribute by attribute.
func TestNFTSetBatchEncoding(t *testing.T) {
	v4 := func(a, b string) ipSpan {
		s, _, ok := parseEntry(a + "-" + b)
		if !ok {
			t.Fatal(a, b)
		}
		return s
	}
	b, ack, err := nftSetBatch([]nftSetOp{
		{Family: "inet", Table: "tb", Set: "s4", Flush: true, Add: []ipSpan{v4("192.0.2.0", "192.0.2.255"), v4("240.0.0.0", "255.255.255.255")}},
		{Family: "ip6", Table: "tb", Set: "s6", V6: true, Del: []ipSpan{prefixSpan(netip.MustParsePrefix("2001:db8::/32"))}}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	ne := binary.NativeEndian
	for len(b) > 0 {
		n := int(ne.Uint32(b))
		if n < 20 || n%4 != 0 || n > len(b) {
			t.Fatalf("message length %d of %d", n, len(b))
		}
		m := b[:n]
		b = b[n:]
		typ, flags, seq := ne.Uint16(m[4:]), ne.Uint16(m[6:]), ne.Uint32(m[8:])
		if (seq == ack) != (flags&nlmAck != 0) {
			t.Errorf("message %d: flags %x, acknowledged is %d", seq, flags, ack)
		}
		line := fmt.Sprintf("%x/%x fam %d", typ, flags&^nlmAck, m[16])
		if len(m) > 20 {
			at := parseAttrs(m[20:])
			line += fmt.Sprintf(" %q %q", at[nftaElemListTable], at[nftaElemListSet])
			for e := at[nftaElemListElements]; len(e) > 0; {
				l := int(ne.Uint16(e))
				if ne.Uint16(e[2:]) != nftaListElem|nlaNested {
					t.Errorf("element type %x", ne.Uint16(e[2:]))
				}
				el := parseAttrs(e[4:l])
				line += fmt.Sprintf(" %x", parseAttrs(el[nftaElemKey])[nftaDataValue])
				if f := el[nftaElemFlags]; len(f) == 4 && f[3] == 1 {
					line += "(end)"
				}
				e = e[l:]
			}
		}
		got = append(got, line)
	}
	want := []string{"10/1 fam 0",
		`a0e/1 fam 1 "tb\x00" "s4\x00"`,
		`a0c/401 fam 1 "tb\x00" "s4\x00" c0000200 c0000300(end) f0000000`, // to the last address: no end
		`a0e/1 fam 10 "tb\x00" "s6\x00" 20010db8000000000000000000000000 20010db9000000000000000000000000(end)`,
		"11/1 fam 0"}
	if !slices.Equal(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// many elements need several messages: each attribute stays below its 16-bit length
	b, _, err = nftSetBatch([]nftSetOp{{Family: "inet", Table: "tb", Set: "s", Add: mergeSpans(func() (ss []ipSpan) {
		for i := range 5000 {
			ss = append(ss, ipSpan{ip128{0, uint64(i * 4)}, ip128{0, uint64(i*4 + 1)}})
		}
		return
	}(), false)}})
	msgs := 0
	for ; len(b) > 0; b = b[ne.Uint32(b):] {
		msgs++
	}
	if err != nil || msgs != 2+5000*40/nftElemsMax+1 {
		t.Errorf("%d messages, %v", msgs, err)
	}
	if _, _, err := nftSetBatch([]nftSetOp{{Family: "arp"}}); err == nil {
		t.Error("family arp accepted")
	}
}

package main

// Key chains (IOS):
//
//	key chain NAME
//	 key ID
//	  key-string SECRET
//	  cryptographic-algorithm md5|hmac-sha-1|hmac-sha-256|hmac-sha-384|hmac-sha-512
//	  send-lifetime hh:mm:ss DAY MONTH YEAR {infinite | hh:mm:ss DAY MONTH YEAR | duration SECONDS}
//	  accept-lifetime ...
//
// A key without a lifetime is valid forever. Times are UTC. A protocol sends with
// the lowest-numbered key whose send lifetime holds now, and accepts a packet signed
// with any key whose accept lifetime holds now. The chains live in one registry the
// "key-chains" unit replaces on every change, so a new or expired key takes effect
// at once without restarting the protocols that use it. Used by OSPFv2
// ("ip ospf authentication key-chain NAME", RFC 5709).

import (
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// KeyChain is "key chain NAME".
type KeyChain struct {
	Name string        `json:"name"`
	Keys []KeyChainKey `json:"keys,omitempty"`
}

// KeyChainKey is one "key ID" of a chain.
type KeyChainKey struct {
	ID             int          `json:"id"`
	KeyString      string       `json:"key_string,omitempty"`
	Algorithm      string       `json:"cryptographic_algorithm,omitempty"`
	SendLifetime   *KeyLifetime `json:"send_lifetime,omitempty"`
	AcceptLifetime *KeyLifetime `json:"accept_lifetime,omitempty"`
}

// KeyLifetime is a validity window in UTC (RFC 3339); End "" is infinite.
type KeyLifetime struct {
	Start string `json:"start"`
	End   string `json:"end,omitempty"`
}

var keyChainAlgorithms = []string{"md5", "hmac-sha-1", "hmac-sha-256", "hmac-sha-384", "hmac-sha-512"}

func (l *KeyLifetime) bounds() (start, end time.Time, err error) {
	if start, err = time.Parse(time.RFC3339, l.Start); err != nil {
		return
	}
	if l.End != "" {
		if end, err = time.Parse(time.RFC3339, l.End); err != nil {
			return
		}
		if !end.After(start) {
			err = fmt.Errorf("the end %s is not after the start %s", l.End, l.Start)
		}
	}
	return
}

// holds reports whether the lifetime contains t; nil is always.
func (l *KeyLifetime) holds(t time.Time) bool {
	if l == nil {
		return true
	}
	s, e, err := l.bounds()
	if err != nil {
		return false
	}
	return !t.Before(s) && (e.IsZero() || t.Before(e))
}

func validateKeyChains(cs []KeyChain) error {
	seen := map[string]bool{}
	for _, c := range cs {
		if err := validObjName(c.Name); err != nil {
			return fmt.Errorf("key chain %q: %v", c.Name, err)
		}
		if seen[c.Name] {
			return fmt.Errorf("key chain %s: defined twice", c.Name)
		}
		seen[c.Name] = true
		ids := map[int]bool{}
		for _, k := range c.Keys {
			where := fmt.Sprintf("key chain %s key %d", c.Name, k.ID)
			if k.ID < 0 || k.ID > 2147483647 || ids[k.ID] {
				return fmt.Errorf("%s: the key id must be 0-2147483647 and unique", where)
			}
			ids[k.ID] = true
			if k.Algorithm != "" && !slices.Contains(keyChainAlgorithms, k.Algorithm) {
				return fmt.Errorf("%s: cryptographic-algorithm must be one of %s", where, strings.Join(keyChainAlgorithms, ", "))
			}
			if strings.ContainsAny(k.KeyString, " \t\n") || len(k.KeyString) > 80 {
				return fmt.Errorf("%s: the key-string is up to 80 characters without spaces", where)
			}
			for _, l := range []*KeyLifetime{k.SendLifetime, k.AcceptLifetime} {
				if l == nil {
					continue
				}
				if _, _, err := l.bounds(); err != nil {
					return fmt.Errorf("%s: lifetime: %v", where, err)
				}
			}
		}
	}
	return nil
}

// keyChainOf finds a chain in a configuration.
func keyChainOf(cs []KeyChain, name string) *KeyChain {
	for i := range cs {
		if cs[i].Name == name {
			return &cs[i]
		}
	}
	return nil
}

// ---- the registry the protocols read

var keyChainReg atomic.Pointer[map[string]KeyChain]

func setKeyChains(cs []KeyChain) {
	m := map[string]KeyChain{}
	for _, c := range cs {
		c.Keys = slices.Clone(c.Keys)
		sort.Slice(c.Keys, func(i, j int) bool { return c.Keys[i].ID < c.Keys[j].ID })
		m[c.Name] = c
	}
	keyChainReg.Store(&m)
}

func lookupKeyChain(name string) (KeyChain, bool) {
	m := keyChainReg.Load()
	if m == nil {
		return KeyChain{}, false
	}
	c, ok := (*m)[name]
	return c, ok
}

// sendKey is the lowest-numbered key of the chain that may sign at t and has a
// key string; ok false when there is none.
func (c KeyChain) sendKey(t time.Time) (KeyChainKey, bool) {
	for _, k := range c.Keys {
		if k.KeyString != "" && k.SendLifetime.holds(t) {
			return k, true
		}
	}
	return KeyChainKey{}, false
}

// acceptKey is key id if it may verify a packet received at t.
func (c KeyChain) acceptKey(id int, t time.Time) (KeyChainKey, bool) {
	for _, k := range c.Keys {
		if k.ID == id && k.KeyString != "" && k.AcceptLifetime.holds(t) {
			return k, true
		}
	}
	return KeyChainKey{}, false
}

// ---- IOS grammar and rendering

const (
	modeKeyChain    = "config-keychain"
	modeKeyChainKey = "config-keychain-key"
)

// iosKC is the parser's position in the key chain blocks.
type iosKC struct {
	chain string
	key   int
}

func (b *iosB) keyChain() *KeyChain {
	if c := keyChainOf(b.c.KeyChains, b.kc.chain); c != nil {
		return c
	}
	b.c.KeyChains = append(b.c.KeyChains, KeyChain{Name: b.kc.chain})
	return &b.c.KeyChains[len(b.c.KeyChains)-1]
}

func (b *iosB) keyChainKey() *KeyChainKey {
	c := b.keyChain()
	for i := range c.Keys {
		if c.Keys[i].ID == b.kc.key {
			return &c.Keys[i]
		}
	}
	c.Keys = append(c.Keys, KeyChainKey{ID: b.kc.key})
	return &c.Keys[len(c.Keys)-1]
}

var kcMonths = []string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}

// parseIOSTime reads "hh:mm:ss DAY MONTH YEAR" or "hh:mm:ss MONTH DAY YEAR" (UTC).
func parseIOSTime(w []string) (time.Time, error) {
	if len(w) != 4 {
		return time.Time{}, fmt.Errorf("a time is hh:mm:ss DAY MONTH YEAR")
	}
	day, month := w[1], w[2]
	if _, err := strconv.Atoi(day); err != nil {
		day, month = month, day
	}
	mi := slices.IndexFunc(kcMonths, func(m string) bool {
		return len(month) >= 3 && strings.HasPrefix(strings.ToLower(m), strings.ToLower(month[:3]))
	})
	d, err1 := strconv.Atoi(day)
	y, err2 := strconv.Atoi(w[3])
	if mi < 0 || err1 != nil || err2 != nil || d < 1 || d > 31 || y < 1993 || y > 2035 {
		return time.Time{}, fmt.Errorf("bad date %q (hh:mm:ss DAY MONTH YEAR, years 1993-2035)", strings.Join(w, " "))
	}
	clock, err := time.Parse("15:04:05", w[0])
	if err != nil {
		return time.Time{}, fmt.Errorf("bad time of day %q (hh:mm:ss)", w[0])
	}
	t := time.Date(y, time.Month(mi+1), d, clock.Hour(), clock.Minute(), clock.Second(), 0, time.UTC)
	if t.Day() != d {
		return time.Time{}, fmt.Errorf("bad date %q", strings.Join(w, " "))
	}
	return t, nil
}

// parseLifetime reads START {infinite | END | duration SECONDS}.
func parseLifetime(line string) (*KeyLifetime, error) {
	w := strings.Fields(line)
	if len(w) < 5 {
		return nil, fmt.Errorf("a lifetime is hh:mm:ss DAY MONTH YEAR {infinite | hh:mm:ss DAY MONTH YEAR | duration SECONDS}")
	}
	start, err := parseIOSTime(w[:4])
	if err != nil {
		return nil, err
	}
	l := &KeyLifetime{Start: start.Format(time.RFC3339)}
	switch rest := w[4:]; {
	case len(rest) == 1 && rest[0] == "infinite":
	case len(rest) == 2 && rest[0] == "duration":
		s, err := strconv.Atoi(rest[1])
		if err != nil || s < 1 || s > 2147483646 {
			return nil, fmt.Errorf("duration is 1-2147483646 seconds")
		}
		l.End = start.Add(time.Duration(s) * time.Second).Format(time.RFC3339)
	case len(rest) == 4:
		end, err := parseIOSTime(rest)
		if err != nil {
			return nil, err
		}
		l.End = end.Format(time.RFC3339)
	default:
		return nil, fmt.Errorf("the end is infinite, hh:mm:ss DAY MONTH YEAR or duration SECONDS")
	}
	if _, _, err := l.bounds(); err != nil {
		return nil, err
	}
	return l, nil
}

func iosTime(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	t = t.UTC()
	return fmt.Sprintf("%s %s %d %d", t.Format("15:04:05"), kcMonths[t.Month()-1], t.Day(), t.Year())
}

func (l *KeyLifetime) String() string {
	end := "infinite"
	if l.End != "" {
		end = iosTime(l.End)
	}
	return iosTime(l.Start) + " " + end
}

func addKeyChainGrammar(g map[string]*cliNode) {
	modePrompt[modeKeyChain] = "config-keychain"
	modePrompt[modeKeyChainKey] = "config-keychain-key"
	key := childNamed(g[modeGlobal], "key")
	if key == nil {
		key = kw("key", "Key management")
		g[modeGlobal].children = append(g[modeGlobal].children, key)
	}
	key.children = append(key.children, kw("chain", "Key-chain management",
		param("WORD", "Key-chain name").enter(modeKeyChain).set(func(b *iosB, t []string) error {
			if err := validObjName(t[2]); err != nil {
				return err
			}
			b.kc.chain = t[2]
			b.keyChain()
			return nil
		})))
	g[modeKeyChain] = kw("", "",
		kw("key", "Configure a key",
			param("<0-2147483647>", "Key identifier").enter(modeKeyChainKey).set(func(b *iosB, t []string) error {
				id, err := strconv.Atoi(t[1])
				if err != nil || id < 0 {
					return fmt.Errorf("key id must be 0-2147483647")
				}
				b.kc.key = id
				b.keyChainKey()
				return nil
			})))
	var algs []*cliNode
	for _, a := range keyChainAlgorithms {
		algs = append(algs, kw(a, strings.ToUpper(a)+" algorithm").set(func(b *iosB, t []string) error {
			b.keyChainKey().Algorithm = t[1]
			return nil
		}))
	}
	lifetime := func(set func(k *KeyChainKey, l *KeyLifetime)) *cliNode {
		return param("LINE", "hh:mm:ss DAY MONTH YEAR, then infinite, hh:mm:ss DAY MONTH YEAR or duration SECONDS (UTC)").set(func(b *iosB, t []string) error {
			l, err := parseLifetime(t[1])
			if err != nil {
				return err
			}
			set(b.keyChainKey(), l)
			return nil
		})
	}
	g[modeKeyChainKey] = kw("", "",
		kw("key-string", "Set key string",
			param("LINE", "The key (up to 80 characters)").set(func(b *iosB, t []string) error {
				b.keyChainKey().KeyString = t[1]
				return nil
			})),
		kw("cryptographic-algorithm", "Set cryptographic authentication algorithm", algs...),
		kw("send-lifetime", "Set send lifetime of key", lifetime(func(k *KeyChainKey, l *KeyLifetime) { k.SendLifetime = l })),
		kw("accept-lifetime", "Set accept lifetime of key", lifetime(func(k *KeyChainKey, l *KeyLifetime) { k.AcceptLifetime = l })))
}

func renderKeyChains(cs []KeyChain, w func(int, string, ...any), sep func()) {
	if len(cs) == 0 {
		return
	}
	for _, c := range cs {
		w(0, "key chain %s", c.Name)
		for _, k := range c.Keys {
			w(1, "key %d", k.ID)
			if k.KeyString != "" {
				w(2, "key-string %s", k.KeyString)
			}
			if k.Algorithm != "" {
				w(2, "cryptographic-algorithm %s", k.Algorithm)
			}
			if k.SendLifetime != nil {
				w(2, "send-lifetime %s", k.SendLifetime)
			}
			if k.AcceptLifetime != nil {
				w(2, "accept-lifetime %s", k.AcceptLifetime)
			}
		}
	}
	sep()
}

// ---- show key chain

// KeyChainKeyStatus is one key in "show key chain" (never its string).
type KeyChainKeyStatus struct {
	ID         int    `json:"id"`
	Algorithm  string `json:"cryptographic_algorithm,omitempty"`
	HasString  bool   `json:"has_key_string"`
	Send       string `json:"send_lifetime"`
	Accept     string `json:"accept_lifetime"`
	SendValid  bool   `json:"send_valid"`
	AcceptOK   bool   `json:"accept_valid"`
	SendActive bool   `json:"send_active"` // the key a protocol signs with now
}

type KeyChainStatus struct {
	Name string              `json:"name"`
	Keys []KeyChainKeyStatus `json:"keys"`
}

func keyChainStatus(now time.Time) []KeyChainStatus {
	m := keyChainReg.Load()
	out := []KeyChainStatus{}
	if m == nil {
		return out
	}
	for _, name := range sortedKeys(*m) {
		c := (*m)[name]
		st := KeyChainStatus{Name: name, Keys: []KeyChainKeyStatus{}}
		active, ok := c.sendKey(now)
		for _, k := range c.Keys {
			life := func(l *KeyLifetime) string {
				if l == nil {
					return "always valid"
				}
				return "(" + l.String() + ")"
			}
			st.Keys = append(st.Keys, KeyChainKeyStatus{ID: k.ID, Algorithm: k.Algorithm, HasString: k.KeyString != "",
				Send: life(k.SendLifetime), Accept: life(k.AcceptLifetime), SendValid: k.SendLifetime.holds(now),
				AcceptOK: k.AcceptLifetime.holds(now), SendActive: ok && active.ID == k.ID})
		}
		out = append(out, st)
	}
	return out
}

func registerKeyChainAPI(mux *apiMux, js func(http.ResponseWriter, any)) {
	mux.HandleFunc("/api/keychains", func(w http.ResponseWriter, _ *http.Request) {
		js(w, keyChainStatus(time.Now().UTC()))
	})
}

func (c *cliCtx) showKeyChain(name string) error {
	var st []KeyChainStatus
	if err := c.get("/api/keychains", &st); err != nil {
		return err
	}
	valid := func(b bool) string {
		if b {
			return "[valid now]"
		}
		return "[not valid now]"
	}
	for _, ch := range st {
		if name != "" && ch.Name != name {
			continue
		}
		fmt.Fprintf(c.out, "Key-chain %s:\n", ch.Name)
		for _, k := range ch.Keys {
			alg := orStr(k.Algorithm, "none")
			s := ""
			if !k.HasString {
				s = " (no key-string)"
			}
			act := ""
			if k.SendActive {
				act = " (sending)"
			}
			fmt.Fprintf(c.out, "    key %d -- text %s, algorithm %s%s%s\n", k.ID, map[bool]string{true: "set", false: "not set"}[k.HasString], alg, s, act)
			fmt.Fprintf(c.out, "        accept lifetime %s %s\n", k.Accept, valid(k.AcceptOK))
			fmt.Fprintf(c.out, "        send lifetime %s %s\n", k.Send, valid(k.SendValid))
		}
	}
	return nil
}

// keyChainShowNode is "show key chain [NAME]".
func keyChainShowNode() *cliNode {
	return kw("key", "Key information",
		kw("chain", "Keychain information",
			param("WORD", "Keychain name").do(func(c *cliCtx, a []string) error { return c.showKeyChain(a[0]) }),
		).do(func(c *cliCtx, _ []string) error { return c.showKeyChain("") }))
}

// isKeyID tells whether a line inside the top-level block top is the "key ID" line of a
// key chain, or the "key CKN" line of a MACsec key chain: names, not secrets.
func isKeyID(top, line string) bool {
	if !strings.HasPrefix(top, "key chain ") {
		return false
	}
	return keyChainKeyLine.MatchString(line) || strings.HasSuffix(top, " macsec") && macsecKeyLine.MatchString(line)
}

var macsecKeyLine = regexp.MustCompile(`^key [0-9a-fA-F]{2,64}$`)

// keyChainKeyLine is "key N" inside "key chain": a key id, not a secret (cfgmgmt_redact.go).
var keyChainKeyLine = regexp.MustCompile(`^key \d+$`)

// topLine follows the top-level (unindented) line of configuration text.
func topLine(top, line string) string {
	if line != "" && line[0] != ' ' && line[0] != '\t' {
		return strings.TrimSpace(line)
	}
	return top
}

package main

// The part of "test wireguard mesh" that is about certificates (docs/wg-mesh.md): who ends,
// prolongs and revokes them, the issuer of an anchor, join tokens and revocation lists. The
// rest is in wgmesh_doctor.go.

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	renewSelf = `"test wireguard mesh" on an anchor that has an "issuer" ("bgprouter anchor test" on a small one) says whom it refuses, and why`
	newIssuer = `make a new certificate for the issuer with the root key ("bgprouter mesh issuer issue", the same -key, a new -serial), import it here under a new name ("bgprouter mesh issuer import") and write that name into the "issuer" line`
)

// certAdvice says what to do about a certificate that is refused, by the reason that
// meshTrust gives. "The site" is the router whose certificate it is.
func certAdvice(why string) string {
	has := func(s string) bool { return strings.Contains(why, s) }
	switch {
	case has("its issuer (serial"):
		return "nothing that this issuer signed is good any more. A site whose first certificate is from the root gets another by itself from an anchor with another issuer. One that joined with a token needs a new token, or a certificate from the root"
	case has("revoked by list"):
		return "a revocation list of the root has its serial. The site needs a new certificate or a new join token, with another serial, if it is to come back. If it was a mistake: \"bgprouter mesh crl issue -remove SERIAL\" with the root key, and import that list at any router and at the site itself"
	case has("revoked"):
		return "the serial is revoked here (\"trust revoke serial\"). The site needs a new certificate if it is to come back"
	case has("not valid before"):
		return "the site's certificate starts later: is the clock of this router behind?"
	case has("issued in the future"):
		return "compare the clocks of this router and of the anchor whose issuer signed it: one of them is wrong"
	case has("no issuer has renewed it"):
		return "the root's approval still lasts, so the site needs no new certificate from the root, but an anchor with an \"issuer\" that it reaches. \"test wireguard mesh\" on the site says why it gets no renewal. If its certificate should not have ended yet, this router's clock is ahead"
	case has("expired"):
		return "issue a new certificate for the site with the root key. If it is good for another year, this router's clock is ahead"
	case has("unknown root"):
		return "the site belongs to another mesh, or one of the two routers has another \"trust root-key\". On the site, \"test wireguard mesh\" checks its certificate"
	case rejectCategory(why) == "bad-issuer":
		return "no issuer may sign such a certificate: one is broken, or somebody else has its key. Look at the issuer of the site's anchors, and revoke its serial when in doubt"
	}
	return ""
}

// ownCertificate looks at the dates of our certificate and at who revoked it. It is false when
// the certificate cannot be used.
func (t *wgTester) ownCertificate(own *wgCert, renew, how, says string) bool {
	const step = "own certificate"
	by := t.trust.revokedBy(own.RootID, own.Serial)
	ended := !t.now.Before(own.NotAfter)
	switch {
	case t.now.Before(own.NotBefore):
		t.add(step, wgTestFailed, fmt.Sprintf("the certificate is not valid yet: it starts in %s", own.NotBefore.Sub(t.now).Round(time.Second)), "if the clock is behind, set it; otherwise wait, or issue the certificate again", how, says)
	case t.trust.Revoked[own.Serial]:
		t.add(step, wgTestFailed, "the certificate is revoked in this router's own configuration", renew+", or remove the \"trust revoke serial\" line if it is a mistake", how)
	case by != "":
		t.add(step, wgTestFailed, "the certificate is revoked "+by, "no anchor renews it. If this router is to come back it needs a certificate or join token with another serial. If it was a mistake: \"bgprouter mesh crl issue -remove "+fmt.Sprint(own.Serial)+"\" with the root key, and import the list at any other router and here, where no neighbor can bring it", how)
	case own.chain != nil && t.trust.revokedSerial(own.RootID, own.chain.Issuer.Serial):
		do := "join again with a new token under other names (\"bgprouter mesh join -keys PREFIX\"), or " + renew
		if own.chain.grant == nil {
			do = "an anchor with another issuer renews it by itself. Without one: " + renew
		}
		t.add(step, wgTestFailed, fmt.Sprintf("the issuer that signed the certificate (serial %d) is revoked %s", own.chain.Issuer.Serial, t.trust.revokedBy(own.RootID, own.chain.Issuer.Serial)), do, how, t.asked())
	case ended && t.now.Before(own.RenewUntil):
		found, do := t.noRenewal(own)
		t.add(step, wgTestFailed, fmt.Sprintf("the certificate expired %s, and no issuer has renewed it: %s", t.ago(own.NotAfter), found), do+". If the clock is ahead, set it instead", how, says,
			"the root has approved renewals until "+own.RenewUntil.UTC().Format(time.RFC3339), t.asked())
	case ended:
		found := fmt.Sprintf("the certificate expired %s", t.ago(own.NotAfter))
		if !own.RenewUntil.IsZero() {
			found += ", and the root approved renewals only until " + own.RenewUntil.UTC().Format(time.RFC3339)
		}
		t.add(step, wgTestFailed, found, renew+". If the clock is ahead, set it instead", how, says)
	default:
		if err := t.trust.current(own, t.now); err != nil {
			t.add(step, wgTestFailed, err.Error(), certAdvice(err.Error()), how, says)
			return false
		}
		return true
	}
	return false
}

// asked says whom the worker has asked for a renewal.
func (t *wgTester) asked() string {
	if t.m == nil {
		return ""
	}
	r := t.m.renewal.Load()
	if r == nil || r.Tries == 0 {
		return ""
	}
	return fmt.Sprintf("%s for a renewal since it is due or this router started, the last to %s", plural(r.Tries, "request", "requests"), r.Asked)
}

// noRenewal says why a certificate that an issuer could prolong is not prolonged.
func (t *wgTester) noRenewal(own *wgCert) (found, do string) {
	why := ""
	if t.m != nil {
		if r := t.m.renewal.Load(); r != nil {
			why = r.Reason
		}
	}
	switch {
	case own.chain != nil && !own.NotAfter.Before(own.chain.Issuer.NotAfter):
		return fmt.Sprintf("the certificate of the issuer (serial %d) ends at the same time, so it cannot go further", own.chain.Issuer.Serial), "on the anchor that has the issuer: " + strings.Replace(newIssuer, " here", " there", 1)
	case strings.HasPrefix(why, "our own issuer"):
		return why, newIssuer
	case strings.Contains(why, "no \"anchor\" line"):
		return "there is no \"anchor\" line to ask, and this router has no issuer that works", "add the \"anchor\" line of an anchor that has an \"issuer\", or turn on one here (docs/wg-mesh.md, \"Certificates that renew themselves\")"
	case strings.HasPrefix(why, "no answer"):
		return "no anchor has answered the request", "one of the anchors in the \"anchor\" lines needs an \"issuer\" that works; a new certificate from the root is not needed. It may also be too early: an issuer answers only when it can give more time than the certificate still has. " + renewSelf
	case strings.HasPrefix(why, "the answer is refused"):
		return why, orStr(certAdvice(why), "look at the issuer of that anchor: "+renewSelf)
	case why != "":
		return why, t.advice(why)
	}
	return "it has not been asked for yet", "run the test again in some seconds"
}

// renewal: does our certificate go on by itself?
func (t *wgTester) renewal(own *wgCert) {
	const step = "renewal"
	if own.RenewUntil.IsZero() || t.c.WGMesh.SharedSecretKey != "" {
		return
	}
	until := "the root has approved renewals until " + own.RenewUntil.UTC().Format(time.RFC3339)
	if renewable(own) != "" {
		t.skip(step, "this is the last certificate that the root has approved: the next one has to come from the root before "+own.NotAfter.UTC().Format(time.RFC3339), until)
		return
	}
	due, left := renewAt(own), own.NotAfter.Sub(t.now)
	if t.now.Before(due) {
		t.ok(step, "renews itself from "+due.UTC().Format(time.RFC3339), until)
		return
	}
	tries := 0
	if r := t.m.renewal.Load(); r != nil {
		tries = r.Tries
		if tries == 0 && r.Reason == "" && left > expiryWarning(own) {
			t.ok(step, "is due now, and is asked for", until)
			return
		}
	}
	if tries > 0 && tries < 3 && left > expiryWarning(own) {
		t.ok(step, "is due now, and is asked for", until, t.asked())
		return
	}
	found, do := t.noRenewal(own)
	t.add(step, wgTestWarning, fmt.Sprintf("the certificate should have been renewed since %s and ends in %s: %s", due.UTC().Format(time.RFC3339), left.Round(time.Second), found), do, until, t.asked())
}

// issuer: what an anchor with an issuer can still do. Without a good one it is an anchor like
// others, and the mesh goes on until the certificates end.
func (t *wgTester) issuer() {
	const step = "issuer"
	st := t.m.issuerSt.Load()
	if st == nil {
		return
	}
	bad := wgTestFailed
	if t.target.IsValid() {
		bad = wgTestWarning // not what was asked
	}
	p := st.Problem
	switch {
	case p == "":
		t.ok(step, fmt.Sprintf("renews certificates until %s, for %s each", st.Expires.UTC().Format(time.RFC3339), st.Lifetime), fmt.Sprintf("issuer %d, %s used", st.Serial, plural(st.TokensUsed, "join token", "join tokens")))
	case st.Serial == 0:
		t.add(step, bad, "the issuer does not work, so this anchor renews no certificate and takes no join token: "+p, issuerAdvice(p), "the worker of the mesh says so. Certificates that are valid stay so until they end")
	default:
		t.add(step, wgTestWarning, p, issuerAdvice(p), fmt.Sprintf("issuer %d, until %s", st.Serial, st.Expires.UTC().Format(time.RFC3339)))
	}
}

func issuerAdvice(p string) string {
	has := func(s string) bool { return strings.Contains(p, s) }
	switch {
	case has("record of used tokens"):
		return "put back " + tokenBookFile + " from a backup, or delete it: then every token made before that moment is refused, used or not, and has to be made again. Renewals go on meanwhile"
	case has("revoked"):
		return "if somebody else may have the issuer's key, make a new key as well. Then " + newIssuer + ". Sites that joined at the old one need new tokens"
	case has("not valid before"):
		return "set the clock of this router, or wait"
	case has("expired"), has("ends soon"):
		return newIssuer
	case has("unknown root"), has("bad signature"):
		return "the root of \"trust root-key\" has to sign it: " + newIssuer
	case has("another key"):
		return "the \"issuer\" line names a key and a certificate that do not belong together: correct it, or " + newIssuer
	}
	return "the key and the certificate of the \"issuer\" line must be in the key store: docs/wg-mesh.md, \"Certificates that renew themselves\""
}

// lists compares the revocation lists: every router says in its advertisement which it has.
func (t *wgTester) lists() {
	const step = "revocation list"
	if t.c.WGMesh.SharedSecretKey != "" {
		return
	}
	for _, r := range t.trust.Roots {
		root := rootKeyID(r)
		have := uint64(0)
		if l := t.trust.Lists[root]; l != nil {
			have = l.Number
		}
		var older, newer []string
		all, top := 0, have
		for _, id := range slices.SortedFunc(maps.Keys(t.view.sites), netip.Addr.Compare) {
			s := t.view.sites[id]
			if s.stale || s.cert == nil || s.cert.RootID != root {
				continue
			}
			all++
			switch n := s.site.listOf(root); {
			case n > have:
				newer, top = append(newer, fmt.Sprintf("%s has %d", id, n)), max(top, n)
			case n == 0 && have > 0:
				older = append(older, id.String()+" has none")
			case n < have:
				older = append(older, fmt.Sprintf("%s has %d", id, n))
			}
		}
		how := fmt.Sprintf("the root %x; every site names its list in its advertisement", root)
		imp := "a list goes from neighbor to neighbor within seconds, so run the test again first. If it stays like this, \"bgprouter mesh crl import\" "
		switch {
		case len(newer) > 0:
			mine := "this router has none"
			if have > 0 {
				mine = fmt.Sprintf("this router has only number %d", have)
			}
			t.add(step, wgTestWarning, fmt.Sprintf("there is a list %d, and %s: it may take a revoked site for a good one", top, mine), imp+"here", how, firstFew(newer))
		case len(older) > 0:
			t.add(step, wgTestWarning, fmt.Sprintf("list %d is in force here, but not at %s: a site revoked since is still good there", have, plural(len(older), "site", "sites")), imp+"there. A router whose version knows no lists yet has to be upgraded", how, firstFew(older))
		case have > 0:
			t.ok(step, fmt.Sprintf("list %d is in force here and at %s", have, plural(all, "other site", "other sites")), how)
		}
	}
}

func firstFew(s []string) string {
	if len(s) > 10 {
		return strings.Join(s[:10], ", ") + fmt.Sprintf(" and %d more", len(s)-10)
	}
	return strings.Join(s, ", ")
}

// siteCertificate is the certificate of another site; false when it is no good here.
func (t *wgTester) siteCertificate(c *wgCert) bool {
	how := fmt.Sprintf("certificate %d, role %s, valid from %s to %s", c.Serial, certRoleName(c.Role), c.issued().UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339))
	if c.chain != nil {
		how += fmt.Sprintf(", signed by the issuer %d", c.chain.Issuer.Serial)
	}
	if !c.RenewUntil.IsZero() {
		how += ", approved until " + c.RenewUntil.UTC().Format(time.RFC3339)
	}
	if t.trust.root(c.RootID) == nil {
		t.add("certificate", wgTestFailed, "the root of the site's certificate is not trusted here any more", certAdvice("unknown root"), how)
		return false
	}
	if err := t.trust.current(c, t.now); err != nil {
		t.add("certificate", wgTestFailed, "the certificate of the site is no longer valid here: "+err.Error(), certAdvice(err.Error()), how)
		return false
	}
	left := c.NotAfter.Sub(t.now)
	switch {
	case left >= expiryWarning(c):
		t.ok("certificate", "valid, and signed by the root", how)
	case renewable(c) == "":
		t.add("certificate", wgTestWarning, fmt.Sprintf("valid, but only for %s more, and no issuer has renewed it", left.Round(time.Second)), "\"test wireguard mesh\" on the site says at the step \"renewal\" why. It needs an anchor with an \"issuer\", not a new certificate", how)
	default:
		t.add("certificate", wgTestWarning, fmt.Sprintf("valid, but only for %s more", left.Round(time.Minute)), "issue a new one for the site in time", how)
	}
	return true
}

// ---------------------------------------------------------------- join

// joined looks for what "bgprouter mesh join" has left in the key store of a router that has no
// configuration of the mesh.
func (t *wgTester) joined() (found, do string) {
	if t.keys == nil {
		return "", ""
	}
	all := t.keys.list()
	kind := func(name, kind string) bool {
		return slices.ContainsFunc(all, func(k storedKey) bool { return k.Name == name && k.Kind == kind && k.Error == "" })
	}
	for _, k := range all {
		prefix, ok := strings.CutSuffix(k.Name, "WG")
		if !ok || k.Kind != keyKindWireGuard || !kind(prefix+"SIGN", keyKindEd25519) {
			continue
		}
		raw, err := t.keys.certificate(prefix + "SITE")
		if err != nil {
			if !kind(prefix+"SITE", keyKindCert) {
				found = fmt.Sprintf("there is no \"wireguard mesh\" in the configuration, and the keys %sWG and %sSIGN have no certificate", prefix, prefix)
				do = "if a join with a token was begun here, run \"bgprouter mesh join\" again with the same token: it uses these keys. On the anchor, \"test wireguard mesh\" says whether the token was refused, and why"
			}
			continue
		}
		if c, _, _, err := parseCert(raw); err == nil && !c.joined().IsZero() {
			return fmt.Sprintf("this router has joined the mesh as site %s, but its configuration has no \"wireguard mesh\"", c.SiteID),
				fmt.Sprintf("enter the lines that \"bgprouter mesh join\" printed: \"wireguard mesh\" with \"local-identity key %sWG\", \"signing key %sSIGN\", \"certificate %sSITE\", \"site-id %s\", the root key, the anchors and the endpoint, and \"router bgp %d\"", prefix, prefix, prefix, c.SiteID, c.ASN)
		}
	}
	return found, do
}

// joining, on an anchor: a site that has used its token, or was refused with it. It is true
// when that is why the site is not enrolled.
func (t *wgTester) joining(id netip.Addr, enrolled bool) bool {
	const step = "join token"
	rows := slices.DeleteFunc(t.m.enroll.refusals.list(step), func(r wgRefusal) bool { return r.Site != id.String() })
	at, n := t.m.enroll.tokensOf(id)
	used := ""
	if n > 0 {
		used = fmt.Sprintf("the site joined here %s, by the record of used tokens", t.ago(at))
	}
	here := enrolled || t.view.sites[id] != nil
	if len(rows) > 0 && t.now.Sub(rows[0].At) < time.Hour {
		r := rows[0]
		state, found := wgTestFailed, "the site tries to join and its token is refused: "+r.Reason
		if here {
			state, found = wgTestWarning, "a join token for the site was refused, and the site is in the mesh: "+r.Reason
		}
		t.add(step, state, found, joinAdvice(r.Reason), fmt.Sprintf("%s from %s, the last %s", plural(r.Count, "request", "requests"), r.From, t.ago(r.At)), used)
		return !here
	}
	if here || n == 0 {
		return false
	}
	if slices.ContainsFunc(t.m.enroll.refusals.list("enrollment"), func(r wgRefusal) bool { return r.Site == id.String() }) {
		return false // it does ask to enroll
	}
	t.add(step, wgTestFailed, fmt.Sprintf("the site joined with a token %s, but has not enrolled here", t.ago(at)),
		"on the site, run \"test wireguard mesh\": the lines that \"bgprouter mesh join\" printed may not be in its configuration, or the answer with its certificate was lost. Then run \"bgprouter mesh join\" again with the same token", "the record of used tokens ("+tokenBookFile+")")
	return true
}

// tokensOf says when a site last joined with a token, and how often.
func (e *wgEnroll) tokensOf(id netip.Addr) (at time.Time, n int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.issuing.book == nil {
		return at, 0
	}
	for _, u := range e.issuing.book.Used {
		if u.Site != id.String() {
			continue
		}
		for _, x := range u.By {
			n++
			if j := time.Unix(x.Joined, 0); j.After(at) {
				at = j
			}
		}
	}
	return at, n
}

// joinAdvice says what to do about a refused join token, on the anchor's side.
func joinAdvice(why string) string {
	has := func(s string) bool { return strings.Contains(why, s) }
	again := "make a new token (\"bgprouter mesh token create\")"
	switch {
	case has("used already"):
		return "a token is for one router. If its keys are gone, " + again + ". If nobody knows who used it, somebody else has it: revoke its serial first"
	case has("expired"):
		return again + ", with a longer -valid if needed. If it should still be good, this router's clock is ahead"
	case has("not valid before"):
		return "the clock of this router is behind, or that of the machine that made the token is ahead"
	case has("record of used tokens"), has("cannot read its record"):
		if has("older than") {
			return "the record (" + tokenBookFile + ") was lost or begun after the token was made, so nobody knows whether it was used: " + again
		}
		return issuerAdvice("record of used tokens")
	case has("another issuer"):
		return "the site has to ask the anchor whose issuer the token names; harmless if that is one of its others. Otherwise " + again + " with -issuer of this anchor"
	case has("another root"):
		return "the token is of another mesh, or this router has another \"trust root-key\""
	case has("revoked"):
		return "the serial of the token is revoked. If the site is to join, " + again + ": it gets another serial"
	case has("site ID or the AS of this anchor"), has("unicast address of our family"):
		return again + " with a site ID and an AS of its own, in the address family of this mesh"
	case has("the root approved this site until"):
		return again + ": the time of -renew-for is over"
	case has("too many tokens"):
		return "wait: old entries of the record are dropped with time"
	case has("signature"), has("not signed"), has("another WireGuard key"), has("malformed"):
		return "the token was changed or damaged, or somebody tries one that is not theirs: " + again + " if it was the site"
	}
	return "see the log: the record could not be written, or the certificate could not be made"
}

// renewAdvice says what to do about a refused renewal, on the anchor's side.
func renewAdvice(why string) string {
	has := func(s string) bool { return strings.Contains(why, s) }
	switch {
	case has("has no issuer"):
		return "harmless when another anchor of the site has an issuer. If none has: turn one on (docs/wg-mesh.md, \"Certificates that renew themselves\")"
	case has("not newer than"):
		return "harmless if it is a request that arrived twice. If it stays, the site's clock went back: set it, or \"clear wireguard mesh enrollment SITE\" here"
	case has("its clock is more"):
		return "set the clock of the site"
	case has("has not approved"), has("approved renewals until"):
		return "the root has to issue a new certificate for the site: its approval (-renew-for) is over, or was never given"
	case has("longer than the"):
		return "nothing: the site asks again, and gets the renewal from that time on"
	case has("can go no further"):
		return "this anchor's issuer ends: " + newIssuer
	case has("belongs to another root"):
		return "the issuer and the site have different roots: the root of the site has to approve an issuer, too"
	case has("another WireGuard key"), has("is not the certificate's"):
		return "the configuration of the site does not fit its certificate: run \"test wireguard mesh\" there"
	case has("use fewer route targets"):
		return "issue the certificate again with fewer route targets"
	}
	return orStr(certAdvice(why), "see the log at debug level")
}

// certRefused lists the renewals and tokens refused in the last hour: of all sites, or the
// renewals of one. It is true when that is why this site is not in the mesh.
func (t *wgTester) certRefused(site string) (out bool) {
	idle := map[string]bool{}
	for _, what := range []string{"renewal", "join token"} {
		n := 0
		for _, r := range t.m.enroll.refusals.list(what) {
			if site != "" && (r.Site != site || what == "join token") || t.now.Sub(r.At) > time.Hour {
				continue
			}
			if r.Result == "no-issuer" && site == "" {
				idle[orStr(r.Site, r.From)] = true // one line for all
				continue
			}
			if n++; n > 5 {
				break
			}
			do := renewAdvice(r.Reason)
			if what == "join token" && r.Result != "no-issuer" {
				do = joinAdvice(r.Reason)
			}
			state := wgTestWarning
			if id, err := netip.ParseAddr(site); err == nil && t.view.sites[id] == nil {
				state, out = wgTestFailed, true // without a valid certificate it asks for nothing else
			}
			t.add(what, state, "refused: "+r.Reason, do, fmt.Sprintf("a request from %s, %s, %s", r.From, t.ago(r.At), plural(r.Count, "time", "times")))
			if site != "" {
				break
			}
		}
	}
	if len(idle) > 0 {
		t.skip("issuer", fmt.Sprintf("%s asked here for a renewal or to join, and this anchor has no issuer. Good if another of their anchors has one", plural(len(idle), "site", "sites")), firstFew(slices.Sorted(maps.Keys(idle))))
	}
	return out
}

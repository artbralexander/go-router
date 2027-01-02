package main

// CLI commands for flash:, system images and reload, after IOS.

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// systemPost runs a system command and prints its progress.
func (c *cliCtx) systemPost(path string, q url.Values) error {
	cl, base := c.client(0) // downloads and installs take as long as they take
	req, err := http.NewRequest(http.MethodPost, base+path+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-Requested-With", "bgprouter")
	resp, err := cl.Do(req)
	if err != nil {
		return apiUnreachable(c.api, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		return errors.New(strings.TrimSpace(string(b)))
	}
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		if msg, ok := strings.CutPrefix(sc.Text(), systemError); ok {
			return errors.New(msg)
		}
		fmt.Fprintln(c.out, sc.Text())
	}
	return sc.Err()
}

func (c *cliCtx) dirFiles(fs string) error {
	var l []FlashFile
	if err := c.get("/api/system/dir?fs="+url.QueryEscape(fs), &l); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Directory of %s\n\n", fs)
	for _, f := range l {
		fmt.Fprintf(c.out, "  %12d  %s\n", f.Size, f.Name)
	}
	if len(l) == 0 {
		fmt.Fprintln(c.out, "  No files")
	}
	return nil
}

func (c *cliCtx) showBoot() error {
	var s BootStatus
	if err := c.get("/api/system/boot", &s); err != nil {
		return err
	}
	for _, slot := range []string{"a", "b"} {
		v := s.Versions[slot]
		if v == "" {
			v = "(empty)"
		}
		var marks []string
		if slot == s.Slot {
			marks = append(marks, "running")
		}
		if slot == s.Default {
			marks = append(marks, "default")
		}
		if slot == s.Slot && s.Trial {
			marks = append(marks, "on trial: becomes the default when it proves healthy")
		}
		if slot == s.Next {
			marks = append(marks, "boots once at the next reload")
		}
		note := ""
		if len(marks) > 0 {
			note = "  [" + strings.Join(marks, ", ") + "]"
		}
		if slot == s.Slot && s.Router != "" {
			note += "  with router version " + s.Router + ", taken over live"
		}
		fmt.Fprintf(c.out, "Slot %s: %s%s\n", slot, v, note)
	}
	if s.Back != "" {
		fmt.Fprintf(c.out, "The next \"reload live\" or \"reload\" goes back to router version %s\n", s.Back)
	}
	if s.Failed != "" {
		fmt.Fprintf(c.out, "%% The last upgrade failed: %s\n", s.Failed)
	}
	return nil
}

// showAuthenticity is "show software authenticity".
func (c *cliCtx) showAuthenticity() error {
	var s AuthenticityStatus
	if err := c.get("/api/system/authenticity", &s); err != nil {
		return err
	}
	if s.Built > 0 {
		fmt.Fprintf(c.out, "Running image built %s\n", builtText(s.Built))
	}
	if s.Required {
		fmt.Fprintln(c.out, "Images must be signed with a trusted key")
	} else {
		fmt.Fprintln(c.out, "No upgrade key is trusted: images are installed without checking who made them")
	}
	if s.Problem != "" {
		fmt.Fprintf(c.out, "%% Some keys could not be read: %s\n", s.Problem)
	}
	if len(s.Keys) > 0 {
		fmt.Fprintf(c.out, "\n%-18s%-10s%-10s%s\n", "Key ID", "State", "Source", "Public key")
	}
	for _, k := range s.Keys {
		fmt.Fprintln(c.out, strings.TrimSpace(fmt.Sprintf("%-18s%-10s%-10s%s", k.ID, k.State, k.Source, k.Key)))
	}
	return nil
}

// ask reads one answer; a script that ends here answers nothing.
func (c *cliCtx) ask(prompt string) (string, bool) {
	if c.readLine == nil {
		return "", false
	}
	fmt.Fprint(c.out, prompt)
	s, err := c.readLine("")
	return strings.ToLower(strings.TrimSpace(s)), err == nil
}

var errReloadCancelled = errors.New("reload cancelled")

func (c *cliCtx) reload(q url.Values) error {
	run, e1 := c.getText("/api/config/ios")
	saved, e2 := c.getText("/api/config/startup")
	if e1 == nil && e2 == nil && configuredText(run) != configuredText(saved) {
		a, ok := c.ask("System configuration has been modified. Save? [yes/no]: ")
		switch {
		case ok && strings.HasPrefix(a, "y"):
			if err := c.writeMemory(); err != nil {
				return err
			}
		case !ok || !strings.HasPrefix(a, "n"):
			return errReloadCancelled
		}
	}
	a, ok := c.ask("Proceed with reload? [confirm]")
	fmt.Fprintln(c.out)
	if !ok || (a != "" && !strings.HasPrefix(a, "y")) {
		return errReloadCancelled
	}
	return c.systemPost("/api/system/reload", q)
}

// reloadLive starts the takeover and waits for the new version.
func (c *cliCtx) reloadLive() error {
	var before, now LiveStatus
	if err := c.get("/api/system/live", &before); err != nil {
		return err
	}
	if err := c.systemPost("/api/system/live", nil); err != nil {
		return err
	}
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		if c.get("/api/system/live", &now) == nil && now.TookMs > 0 && !now.At.Equal(before.At) {
			return c.showLive()
		}
	}
	return errors.New("the new version does not answer: see show logging")
}

// showLive is "show reload live".
func (c *cliCtx) showLive() error {
	var st LiveStatus
	if err := c.get("/api/system/live", &st); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "Running version: %s\n", printable(st.Version))
	if st.At.IsZero() {
		fmt.Fprintln(c.out, "No live upgrade since the router started")
		return nil
	}
	fmt.Fprintf(c.out, "Took over from:  %s\nAt:              %s, in %d ms\nBGP sessions:    %d handed over\n",
		printable(st.From), st.At.Local().Format(time.DateTime), st.TookMs, st.Sessions)
	switch st.State {
	case "on trial":
		fmt.Fprintln(c.out, "State:           on trial; the previous version returns if this one is not healthy")
	case "accepted":
		fmt.Fprintln(c.out, "State:           accepted")
	case "returned":
		fmt.Fprintf(c.out, "State:           returned from a version that failed: %s\n", printable(st.Reason))
	}
	return nil
}

// copyFile is "copy SOURCE flash:[NAME]".
func (c *cliCtx) copyFile(a []string) error {
	name, ok := strings.CutPrefix(a[1], "flash:")
	if !ok {
		return errors.New("the destination must be flash: or flash:NAME")
	}
	return c.systemPost("/api/system/copy", url.Values{"source": {a[0]}, "name": {name}})
}

// systemCommands are the exec commands that work on flash: and system images.
func systemCommands() []*cliNode {
	dir := func(fs string) *cliNode {
		return kw(fs, "Directory of "+fs).do(func(c *cliCtx, _ []string) error { return c.dirFiles(fs) })
	}
	verify := func(c *cliCtx, a []string) error {
		q := url.Values{"name": {a[0]}}
		if len(a) > 1 {
			q.Set("sha256", a[1])
		}
		return c.systemPost("/api/system/verify", q)
	}
	inst := func(unverified, older bool) func(*cliCtx, []string) error {
		return func(c *cliCtx, a []string) error {
			q := url.Values{"source": {a[0]}}
			if unverified {
				q.Set("unverified", "1")
			}
			if older {
				q.Set("older", "1")
			}
			return c.systemPost("/api/system/install", q)
		}
	}
	key := func(action, arg string) func(*cliCtx, []string) error {
		return func(c *cliCtx, a []string) error {
			return c.systemPost("/api/system/authenticity", url.Values{"action": {action}, arg: {a[0]}})
		}
	}
	patch := func(unverified bool) func(*cliCtx, []string) error {
		return func(c *cliCtx, a []string) error {
			q := url.Values{"source": {a[0]}}
			if unverified {
				q.Set("unverified", "1")
			}
			return c.systemPost("/api/system/livepatch", q)
		}
	}
	const unverified, older = "Install even without a signature by a trusted key", "Install even if it is older than the running image"
	return []*cliNode{
		kw("dir", "List files", dir("flash:"), dir("usb:"), dir("cdrom:")).
			do(func(c *cliCtx, _ []string) error { return c.dirFiles("flash:") }),
		kw("verify", "Check a system image",
			param("WORD", "flash:NAME", param("WORD", "Expected SHA-256").do(verify)).do(verify)),
		kw("install", "Install a system image for the next reload",
			kw("previous", "Go back to the version that ran before").do(func(c *cliCtx, _ []string) error {
				return c.systemPost("/api/system/boot-previous", nil)
			}),
			kw("patch", "Fix the running kernel without a restart",
				kw("remove", "Take a patch out of the kernel and forget it",
					param("WORD", "Name of the patch").do(func(c *cliCtx, a []string) error {
						return c.systemPost("/api/system/livepatch", url.Values{"remove": {a[0]}})
					})),
				param("WORD", "flash:NAME, usb:NAME, cdrom:NAME, http(s)://... or a path",
					kw("unverified", "Install even without a signature by a trusted key").do(patch(true))).do(patch(false))),
			// under "install", not "software" as "show" has it: that would make "s" ambiguous
			kw("key", "Keys that sign system images",
				kw("add", "Trust a public key", param("WORD", "Base64 line of the public key's PEM file").do(key("add", "key"))),
				kw("revoke", "Refuse a key from now on", param("WORD", "Key ID").do(key("revoke", "id"))),
				kw("delete", "Forget a key added on this router", param("WORD", "Key ID").do(key("delete", "id")))),
			param("WORD", "flash:NAME, usb:NAME, cdrom:NAME, http(s)://... or a path",
				kw("unverified", unverified, kw("older", older).do(inst(true, true))).do(inst(true, false)),
				kw("older", older, kw("unverified", unverified).do(inst(true, true))).do(inst(false, true)),
			).do(inst(false, false))),
		kw("delete", "Delete a file from flash:",
			param("WORD", "flash:NAME").do(func(c *cliCtx, a []string) error {
				return c.systemPost("/api/system/delete", url.Values{"name": {a[0]}})
			})),
		kw("reload", "Restart the router", append(reloadNodes(),
			kw("live", "Start the installed version of the router without interrupting forwarding; the kernel stays").
				do(func(c *cliCtx, _ []string) error { return c.reloadLive() }),
			kw("fast", "Restart into the installed version, its kernel included, without the firmware and the boot loader").
				do(func(c *cliCtx, _ []string) error { return c.reload(url.Values{"fast": {"1"}}) }))...).do(func(c *cliCtx, _ []string) error { return c.reload(nil) }),
	}
}

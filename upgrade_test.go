package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func testPackage(t *testing.T, version string, damage bool) []byte {
	t.Helper()
	files := map[string][]byte{"vmlinuz": []byte("kernel " + version), "initramfs": []byte("initramfs"), "rootfs.tar.gz": []byte("root files")}
	m := upgradeManifest{Format: 1, Product: "bgprouter", Version: version, Files: map[string]packageFile{}}
	for n, b := range files {
		sum := sha256.Sum256(b)
		m.Files[n] = packageFile{Size: int64(len(b)), SHA256: hex.EncodeToString(sum[:])}
	}
	if damage {
		files["rootfs.tar.gz"] = []byte("root filez")
	}
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	add := func(name string, b []byte) {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(b))}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(b)
	}
	mj, _ := json.Marshal(m)
	add("manifest.json", mj)
	for _, n := range packageMembers {
		add(n, files[n])
	}
	_ = w.Close()
	return buf.Bytes()
}

// testSystem is a VM running from slot a, with its commands recorded. Mounting
// a slot shows the directory slots[device].
type testSystem struct {
	*upgrader
	cmds  []string
	slots map[string]string
	fail  string // a command starting with this fails
}

func newTestSystem(t *testing.T) *testSystem {
	t.Helper()
	d := t.TempDir()
	s := &testSystem{slots: map[string]string{"/dev/sda2": filepath.Join(d, "sda2"), "/dev/sda3": filepath.Join(d, "sda3")}}
	s.upgrader = &upgrader{boot: filepath.Join(d, "boot"), root: filepath.Join(d, "root"), work: filepath.Join(d, "work"),
		cmdline: filepath.Join(d, "cmdline"), bootID: filepath.Join(d, "boot_id"), sys: filepath.Join(d, "sys")}
	mounted := ""
	s.run = func(stdin io.Reader, name string, args ...string) error {
		c := name + " " + strings.Join(args, " ")
		s.cmds = append(s.cmds, strings.ReplaceAll(c, d, ""))
		if s.fail != "" && strings.HasPrefix(c, s.fail) {
			return errors.New("failed")
		}
		switch name {
		case "mount": // copy the slot's files into the mount point
			dev, mnt := args[len(args)-2], args[len(args)-1]
			mounted = s.slots[dev]
			return copyTree(mounted, mnt)
		case "umount":
			// Mirror deletions as well as additions when writing back the test slot.
			if err := os.RemoveAll(mounted); err != nil {
				return err
			}
			err := copyTree(args[0], mounted)
			_ = os.RemoveAll(args[0])
			return err
		case "tar":
			b, _ := io.ReadAll(stdin)
			return os.WriteFile(filepath.Join(args[len(args)-1], "unpacked"), b, 0o644)
		}
		return nil
	}
	s.write(t, s.cmdline, "BOOT_IMAGE=/a/vmlinuz root=/dev/sda2 bgpslot=a quiet\n")
	s.write(t, s.bootID, "boot-1\n")
	s.write(t, filepath.Join(s.boot, "syslinux.cfg"), "DEFAULT a\nONERROR a\nPROMPT 0\nLABEL a\nLABEL b\n")
	s.write(t, filepath.Join(s.boot, "a", "version"), "1.0\n")
	for _, p := range s.slots {
		s.write(t, filepath.Join(p, "etc", "keep"), "")
	}
	return s
}

func (s *testSystem) write(t *testing.T, p, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeRefusedWithoutSlots(t *testing.T) {
	s := newTestSystem(t)
	s.write(t, s.cmdline, "root=/dev/sda2 quiet")
	if err := s.install(context.Background(), "flash:x", installOptions{}, io.Discard); err != errNoSlots {
		t.Fatal(err)
	}
	for dev, want := range map[string]bootSlot{"/dev/sda2": {"a", "/dev/sda"}, "/dev/nvme0n1p3": {"b", "/dev/nvme0n1"}} {
		s.write(t, s.cmdline, "root="+dev+" bgpslot="+want.Slot)
		got, err := s.running()
		if err != nil || got != want || got.partition(want.Slot) != dev {
			t.Errorf("%s: %+v %v", dev, got, err)
		}
	}
}

func TestUpgradeCopyAndVerify(t *testing.T) {
	s := newTestSystem(t)
	good := testPackage(t, "2.0", false)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/img/new.upg":
			_, _ = w.Write(good)
		case "/bad.upg":
			_, _ = w.Write(testPackage(t, "2.0", true))
		case "/short.upg":
			_, _ = w.Write(good[:len(good)/2])
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	ctx := context.Background()
	name, err := s.copyImage(ctx, srv.URL+"/img/new.upg?token=1", "", io.Discard)
	if err != nil || name != "new.upg" {
		t.Fatal(name, err)
	}
	for _, bad := range []string{"/bad.upg", "/short.upg", "/missing.upg"} {
		if _, err := s.copyImage(ctx, srv.URL+bad, "", io.Discard); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	for _, bad := range [][2]string{{"ftp://x/y", ""}, {srv.URL + "/img/new.upg", "../escape"}, {"flash:../../etc/shadow", "x"}, {"usb:", "x"}} {
		if _, err := s.copyImage(ctx, bad[0], bad[1], io.Discard); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}
	l, err := s.dir("flash:")
	if err != nil || len(l) != 1 || l[0].Name != "new.upg" {
		t.Fatalf("only the sound image is kept: %v %v", l, err)
	}
	sum := sha256.Sum256(good)
	if m, _, err := s.verify("flash:new.upg", strings.ToUpper(hex.EncodeToString(sum[:]))); err != nil || m.Version != "2.0" {
		t.Fatal(m, err)
	}
	if _, _, err := s.verify("new.upg", "00"); err == nil {
		t.Error("wrong SHA-256 accepted")
	}
	if err := s.remove("flash:new.upg"); err != nil {
		t.Fatal(err)
	}
	if mediaPath("/mnt", "../../etc/passwd") != filepath.FromSlash("/mnt/etc/passwd") {
		t.Error("a name can leave the medium:", mediaPath("/mnt", "../../etc/passwd"))
	}
}

func TestUpgradeFromRemovableMedia(t *testing.T) {
	s := newTestSystem(t)
	usb := t.TempDir()
	s.slots["/dev/sdb1"] = usb
	s.write(t, filepath.Join(usb, "images", "new.upg"), string(testPackage(t, "2.0", false)))
	s.write(t, filepath.Join(s.sys, "sda", "sda1", "x"), "") // the system disk is skipped
	s.write(t, filepath.Join(s.sys, "sdb", "sdb1", "x"), "")
	s.write(t, filepath.Join(s.sys, "loop0", "x"), "")
	name, err := s.copyImage(context.Background(), "usb:images/new.upg", "", io.Discard)
	if err != nil || name != "new.upg" {
		t.Fatal(name, err, s.cmds)
	}
	for _, c := range s.cmds {
		if strings.HasPrefix(c, "mount ") && !strings.Contains(c, "-o ro /dev/sdb1 ") {
			t.Error("unexpected mount:", c)
		}
	}
}

func TestUpgradeInstall(t *testing.T) {
	s := newTestSystem(t)
	s.write(t, filepath.Join(s.flash(), "new.upg"), string(testPackage(t, "2.0", false)))
	var out bytes.Buffer
	if err := s.install(context.Background(), "flash:new.upg", installOptions{}, &out); err != nil {
		t.Fatal(err, out.String())
	}
	all := strings.Join(s.cmds, "\n")
	for _, want := range []string{"mkfs.ext4 -q -F -L bgp-b /dev/sda3", "tar -xzf - -C ", "extlinux --once=b "} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "/dev/sda2") {
		t.Error("the running slot was touched:", all)
	}
	other := s.slots["/dev/sda3"]
	if readTrimmed(filepath.Join(other, "unpacked")) != "root files" || readTrimmed(filepath.Join(other, migrateMarker)) != "a" ||
		!strings.Contains(readTrimmed(filepath.Join(other, "etc", "fstab")), "/dev/sda3 / ext4") {
		t.Error("slot b is not prepared")
	}
	st, err := s.status()
	if err != nil || st.Next != "b" || st.Default != "a" || st.Versions["b"] != "2.0" || readTrimmed(filepath.Join(s.boot, "b", "vmlinuz")) != "kernel 2.0" {
		t.Errorf("%+v %v", st, err)
	}

	// It only waits for its first boot: another image may replace it. The boot loader
	// forgets it before the slot is written, and a bad image changes nothing.
	s.cmds = nil
	s.write(t, filepath.Join(s.flash(), "bad.upg"), string(testPackage(t, "3.0", true)))
	if err := s.install(context.Background(), "flash:bad.upg", installOptions{}, io.Discard); err == nil || len(s.cmds) != 0 {
		t.Fatal("a damaged image touched the waiting one", err, s.cmds)
	}
	if st, _ := s.status(); st.Next != "b" || st.Versions["b"] != "2.0" {
		t.Fatal(st)
	}
	s.write(t, filepath.Join(s.flash(), "newer.upg"), string(testPackage(t, "3.0", false)))
	if err := s.install(context.Background(), "flash:newer.upg", installOptions{}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if all := strings.Join(s.cmds, "\n"); strings.Index(all, "extlinux --clear-once") < 0 || strings.Index(all, "extlinux --clear-once") > strings.Index(all, "mkfs") {
		t.Fatal("the slot was written while the boot loader named it:", all)
	}
	if st, _ := s.status(); st.Next != "b" || st.Versions["b"] != "3.0" {
		t.Fatal(st)
	}

	// A failure on a fresh install leaves the slot marked empty and nothing armed.
	s = newTestSystem(t)
	s.write(t, filepath.Join(s.flash(), "new.upg"), string(testPackage(t, "2.0", false)))
	s.fail = "tar"
	if err := s.install(context.Background(), "flash:new.upg", installOptions{}, io.Discard); err == nil {
		t.Fatal("tar failure ignored")
	}
	if st, _ := s.status(); st.Next != "" || st.Versions["b"] != "" {
		t.Errorf("after a failed install: %+v", st)
	}
	if err := s.bootPrevious(context.Background(), "", io.Discard); err == nil {
		t.Error("an empty slot was armed")
	}
}

func TestUpgradeProtectsFallback(t *testing.T) {
	s := newTestSystem(t)
	s.write(t, filepath.Join(s.flash(), "new.upg"), string(testPackage(t, "3", false)))
	s.write(t, s.cmdline, "root=/dev/sda3 bgpslot=b")
	trial := filepath.Join(s.boot, "trial")
	s.write(t, trial, "b boot-0")
	check := func() {
		t.Helper()
		if err := s.install(context.Background(), "flash:new.upg", installOptions{}, io.Discard); err == nil {
			t.Fatal("allowed install over fallback")
		}
		if err := s.bootPrevious(context.Background(), "", io.Discard); err == nil || len(s.cmds) != 0 || s.slotVersion("a") != "1.0" {
			t.Fatal("changed fallback", err, s.cmds)
		}
	}
	check()
	if readTrimmed(trial) != "b boot-0" {
		t.Fatal("trial changed")
	}
	if err := os.Remove(trial); err != nil {
		t.Fatal(err)
	}
	check() // missing marker, still running a non-default slot
}

func TestUpgradeArmFailure(t *testing.T) {
	s := newTestSystem(t)
	s.write(t, filepath.Join(s.boot, "b", "version"), "2")
	s.write(t, filepath.Join(s.boot, "failed"), "previous failure")
	s.fail = "extlinux"
	if err := s.bootPrevious(context.Background(), "", io.Discard); err == nil {
		t.Fatal("bootloader failure ignored")
	}
	if st, err := s.status(); err != nil || st.Next != "" || st.Default != "a" || st.Failed != "previous failure" {
		t.Fatal(st, err)
	}
	if _, err := os.Stat(filepath.Join(s.slots["/dev/sda3"], migrateMarker)); !os.IsNotExist(err) {
		t.Fatal("migration still armed", err)
	}
	s.fail = ""
	if err := s.bootPrevious(context.Background(), "", io.Discard); err != nil {
		t.Fatal(err)
	}
}

func TestUpgradeTrialBoot(t *testing.T) {
	ok := func() error { return nil }
	bad := func() error { return errors.New("down") }
	arm := func(t *testing.T) *testSystem {
		s := newTestSystem(t)
		s.write(t, filepath.Join(s.boot, "b", "version"), "2.0\n")
		if err := s.bootPrevious(context.Background(), "", io.Discard); err != nil {
			t.Fatal(err)
		}
		s.cmds = nil
		return s
	}
	reboot := func(s *testSystem, slot string) {
		s.write(t, s.bootID, "boot-2\n")
		dev := map[string]string{"a": "/dev/sda2", "b": "/dev/sda3"}[slot]
		s.write(t, s.cmdline, "root="+dev+" bgpslot="+slot)
	}

	s := arm(t) // armed but not yet rebooted: a service restart changes nothing
	if err := s.bootCheck(ok, time.Second, 0); err != nil || s.defaultSlot() != "a" {
		t.Fatal(err)
	}
	if st, _ := s.status(); st.Next != "b" {
		t.Fatalf("%+v", st)
	}

	reboot(s, "b")
	if err := s.bootCheck(ok, time.Second, 0); err != nil || s.defaultSlot() != "b" {
		t.Fatal("a healthy system becomes the default:", err)
	}
	if st, _ := s.status(); st.Next != "" || st.Failed != "" {
		t.Errorf("%+v", st)
	}
	if !strings.Contains(readTrimmed(filepath.Join(s.boot, "syslinux.cfg")), "ONERROR b") {
		t.Error("ONERROR must follow the default")
	}

	s = arm(t) // healthy never: reboot, default unchanged
	reboot(s, "b")
	if err := s.bootCheck(bad, 0, 0); err == nil || s.defaultSlot() != "a" || !slices.Contains(s.cmds, "reboot ") {
		t.Fatal(err, s.cmds)
	}
	reboot(s, "a") // which lands back in the old system
	if err := s.bootCheck(ok, time.Second, 0); err != nil {
		t.Fatal(err)
	}
	if st, _ := s.status(); !strings.Contains(st.Failed, "2.0") || st.Next != "" {
		t.Errorf("the failure is not reported: %+v", st)
	}
}

func TestUpgradeMigratesConfiguration(t *testing.T) {
	s := newTestSystem(t)
	old := s.slots["/dev/sda2"]
	s.write(t, filepath.Join(old, "etc", "bgprouter", "config.json"), "my config")
	s.write(t, filepath.Join(old, "var", "lib", "bgprouter", "leases.json"), "leases")
	s.write(t, filepath.Join(old, "etc", "shadow"), "root:MINE:1::\ndaemon:x:1::\nlinux:ALSO:1::\n")
	s.write(t, filepath.Join(s.root, "etc", "bgprouter", "config.json"), "default config")
	s.write(t, filepath.Join(s.root, "etc", "shadow"), "root:DEFAULT:2::\nnewuser:y:2::\nlinux:DEFAULT:2::\n")
	s.write(t, filepath.Join(s.root, migrateMarker), "a\n")
	s.write(t, s.cmdline, "root=/dev/sda3 bgpslot=b")
	if err := s.migrate(); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]string{
		"etc/bgprouter/config.json":     "my config",
		"var/lib/bgprouter/leases.json": "leases",
		"etc/shadow":                    "root:MINE:1::\nnewuser:y:2::\nlinux:ALSO:1::",
	} {
		if got := readTrimmed(filepath.Join(s.root, filepath.FromSlash(p))); got != want {
			t.Errorf("%s = %q, want %q", p, got, want)
		}
	}
	if !slices.ContainsFunc(s.cmds, func(c string) bool { return strings.Contains(c, "-o ro /dev/sda2") }) {
		t.Error("the old slot must be mounted read-only:", s.cmds)
	}
	s.cmds = nil
	if err := s.migrate(); err != nil || len(s.cmds) != 0 {
		t.Error("migrated twice", err, s.cmds)
	}
}

func TestSystemAPIIsLocalOnly(t *testing.T) {
	h := withSystemAPI(http.NotFoundHandler(), nil)
	call := func(remote, header string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/system/reload", nil)
		req.RemoteAddr = remote
		if remote == "@" { // the server behind the socket marks its connections
			req = req.WithContext(markAPISocket(req.Context(), nil))
		}
		if header != "" {
			req.Header.Set("X-Requested-With", header)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		return w.Code
	}
	if c := call("192.0.2.9:4000", "bgprouter"); c != http.StatusForbidden {
		t.Error("remote caller got", c)
	}
	// a loopback address proves nothing: the web listener has those too
	if c := call("127.0.0.1:4000", "bgprouter"); c != http.StatusForbidden {
		t.Error("a TCP caller on loopback got", c)
	}
	if c := call("@", ""); c != http.StatusForbidden {
		t.Error("a request without the CLI's header got", c)
	}
	// read-only, so that the test can ask for real: the socket's caller gets through,
	// the same request over TCP does not
	for remote, want := range map[string]bool{"@": true, "127.0.0.1:4000": false} {
		req := httptest.NewRequest(http.MethodGet, "/api/system/boot", nil)
		if req.RemoteAddr = remote; want {
			req = req.WithContext(markAPISocket(req.Context(), nil))
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if (w.Code != http.StatusForbidden) != want {
			t.Errorf("GET /api/system/boot from %q: %d", remote, w.Code)
		}
	}
	// the web listener does not have these endpoints at all
	r := &Router{cfg: &Config{}}
	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/system/reload", nil)
	req.Header.Set("X-Requested-With", "bgprouter")
	r.webHandler(nil).ServeHTTP(w, req)
	if w.Code == http.StatusOK {
		t.Error("the web UI serves system commands")
	}
}

func TestCLISystemCommands(t *testing.T) {
	var posted []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/system/boot":
			_ = json.NewEncoder(w).Encode(BootStatus{Slot: "a", Default: "a", Next: "b", Versions: map[string]string{"a": "1.0", "b": "2.0"}})
		case r.URL.Path == "/api/system/authenticity" && r.Method == http.MethodGet:
			_ = json.NewEncoder(w).Encode(AuthenticityStatus{Required: true, Keys: []AuthenticKey{{ID: "0123456789abcdef", Source: "image", State: "revoked"}}})
		case r.Method == http.MethodPost:
			posted = append(posted, r.URL.Path+" "+r.URL.Query().Encode())
			if r.URL.Query().Get("name") == "gone" {
				_, _ = io.WriteString(w, systemError+"no such file\n")
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	var out bytes.Buffer
	var answers []string
	c := &cliCtx{api: strings.TrimPrefix(srv.URL, "http://"), out: &out, cisco: true}
	c.readLine = func(string) (string, error) {
		if len(answers) == 0 {
			return "", io.EOF
		}
		a := answers[0]
		answers = answers[1:]
		return a, nil
	}
	root := cliTree()
	for _, line := range []string{"show boot", "install http://192.0.2.1/eth1/new.upg", "copy usb:eth0.upg flash:",
		"copy /tmp/eth1.upg flash:x.upg", "install previous", "delete flash:old.upg",
		"install flash:x.upg unverified", "install flash:x.upg older", "install flash:x.upg older unverified",
		"install key add MCow/+Aa=", "install key revoke 0123456789abcdef", "install key delete 0123456789abcdef", "show software authenticity"} {
		if err := c.exec(root, line); err != nil {
			t.Fatal(line, err, out.String())
		}
	}
	wantLines(t, out.String(), "Slot a: 1.0  [running, default]", "Slot b: 2.0  [boots once at the next reload]",
		"Images must be signed with a trusted key", "0123456789abcdef  revoked   image")
	want := []string{
		"/api/system/install source=http%3A%2F%2F192.0.2.1%2Feth1%2Fnew.upg",
		"/api/system/copy name=&source=usb%3Aeth0.upg",
		"/api/system/copy name=x.upg&source=%2Ftmp%2Feth1.upg",
		"/api/system/boot-previous ",
		"/api/system/delete name=flash%3Aold.upg",
		"/api/system/install source=flash%3Ax.upg&unverified=1",
		"/api/system/install older=1&source=flash%3Ax.upg",
		"/api/system/install older=1&source=flash%3Ax.upg&unverified=1",
		"/api/system/authenticity action=add&key=MCow%2F%2BAa%3D",
		"/api/system/authenticity action=revoke&id=0123456789abcdef",
		"/api/system/authenticity action=delete&id=0123456789abcdef",
	}
	if !slices.Equal(posted, want) {
		t.Errorf("posted %q", posted)
	}
	if err := c.exec(root, "delete gone"); err == nil {
		t.Error("a failure reported by the router was ignored")
	}
	posted = nil
	for _, a := range [][]string{nil, {"n"}} {
		answers = a
		if err := c.exec(root, "reload"); err == nil || len(posted) != 0 {
			t.Error("reload without confirmation", a, posted)
		}
	}
	answers = []string{""}
	if err := c.exec(root, "reload"); err != nil || !slices.Equal(posted, []string{"/api/system/reload "}) {
		t.Error(err, posted)
	}
}

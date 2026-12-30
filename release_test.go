package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestReleasePublish runs .github/release.sh with a gh and a git that keep tags and releases
// in files. A release must never get files of another commit than its tag names.
func TestReleasePublish(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	script, err := os.ReadFile(".github/release.sh")
	if err != nil {
		t.Skip("no .github here")
	}
	const me, other = "1111111111", "2222222222"
	v := "v" + version
	for _, x := range []struct {
		name, ref string
		tag       string // where the tag is
		annotated bool
		release   bool // there is one
		racing    bool // another run finishes the release while this one creates it
		created   string
		fails     bool
		says      string
	}{
		{name: "a new version", ref: "refs/heads/main", created: v + " main-latest"},
		{name: "released before", ref: "refs/heads/main", tag: other, release: true, created: "main-latest", says: "raise the version"},
		{name: "a tag elsewhere without a release", ref: "refs/heads/main", tag: other, created: "main-latest", says: "names commit " + other},
		{name: "the tag of this commit", ref: "refs/heads/main", tag: me, created: v + " main-latest"},
		{name: "an annotated tag of this commit", ref: "refs/heads/main", tag: me, annotated: true, created: v + " main-latest"},
		{name: "this commit is released", ref: "refs/heads/main", tag: me, release: true, created: "main-latest"},
		{name: "main and tag together", ref: "refs/heads/main", tag: me, racing: true, created: "main-latest", says: "another run"},
		{name: "a tag", ref: "refs/tags/" + v, tag: me, created: v},
		{name: "a tag, main was first", ref: "refs/tags/" + v, tag: me, release: true},
		{name: "a tag, main at the same time", ref: "refs/tags/" + v, tag: me, racing: true, says: "another run"},
		{name: "a tag that has moved", ref: "refs/tags/" + v, tag: other, fails: true, says: "not " + me},
	} {
		t.Run(x.name, func(t *testing.T) {
			dir := t.TempDir()
			put := func(name, text string) {
				t.Helper()
				p := filepath.Join(dir, name)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(text), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			put(".github/release.sh", string(script))
			put("main.go", "var version = \""+version+"\"\n")
			for _, f := range []string{"bgprouter.iso", "bgprouter.upg"} {
				put("vm/out/"+f, "")
				put("vm/out/"+f+".sha256", "x  "+f+"\n")
			}
			tagLines := ""
			if x.tag != "" && x.annotated {
				tagLines = "3333333333\trefs/tags/" + v + "\n" + x.tag + "\trefs/tags/" + v + "^{}\n"
			} else if x.tag != "" {
				tagLines = x.tag + "\trefs/tags/" + v + "\n"
			}
			put("tags", tagLines)
			if x.release {
				put("rel/"+v, "")
			}
			if x.racing {
				put("racing", "")
			}
			put("bin/sha256sum", "#!/bin/sh\n")
			put("bin/sleep", "#!/bin/sh\n")
			put("bin/git", "#!/bin/sh\n[ \"$1\" = ls-remote ] && cat \"$STATE/tags\"\n")
			put("bin/gh", `#!/bin/sh
mkdir -p "$STATE/rel"
case "$1 $2" in
  "release view") [ -e "$STATE/rel/$3" ] || exit 1; echo false ;;
  "release delete") rm "$STATE/rel/$3" ;;
  "release create")
    if [ -e "$STATE/racing" ] && [ "$3" != main-latest ]; then : >"$STATE/rel/$3"; fi
    [ ! -e "$STATE/rel/$3" ] || { echo already_exists >&2; exit 1; }
    : >"$STATE/rel/$3"; echo "$3" >>"$STATE/created" ;;
esac
`)
			cmd := exec.Command(bash, filepath.Join(dir, ".github/release.sh"), "publish")
			cmd.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"),
				"STATE="+dir, "GITHUB_REF="+x.ref, "GITHUB_SHA="+me, "VERSION="+version, "RELEASE_WAIT=0")
			out, err := cmd.CombinedOutput()
			if (err != nil) != x.fails {
				t.Errorf("%v\n%s", err, out)
			}
			b, _ := os.ReadFile(filepath.Join(dir, "created"))
			if got := strings.Join(strings.Fields(string(b)), " "); got != x.created {
				t.Errorf("created %q, want %q\n%s", got, x.created, out)
			}
			if !strings.Contains(string(out), x.says) {
				t.Errorf("does not say %q:\n%s", x.says, out)
			}
		})
	}
}

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// The local API is served on a Unix socket, not on a TCP port. A TCP listener on
// 127.0.0.1 answers every local process and user, and every web page a browser on the
// machine opens (DNS rebinding); a socket answers whoever the file's owner, group and
// mode let in. Nothing else guards the API, so those permissions are the access control.
const (
	defaultAPISocket = "/run/bgprouter/api.sock"
	// apiGroup may use the socket besides root. SSH users, whose shell is the CLI, are
	// put in it (applySSH).
	apiGroup = "bgprouter"
	// sun_path holds 108 bytes on Linux and 104 on the BSDs, with the final NUL
	apiSocketMaxLen = 100
)

// apiSocketPath is the socket the running daemon serves, "" when none.
var apiSocketPath atomic.Value

type apiSocketKey struct{}

// fromAPISocket reports whether a request arrived on the local API socket.
func fromAPISocket(req *http.Request) bool {
	v, _ := req.Context().Value(apiSocketKey{}).(bool)
	return v
}

// markAPISocket is the ConnContext of the server behind the socket.
func markAPISocket(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, apiSocketKey{}, true)
}

// isSocketPath tells a socket path from the HOST:PORT that older configurations hold.
func isSocketPath(api string) bool { return strings.ContainsAny(api, `/\`) }

func validAPISocket(p string) error {
	switch {
	case !strings.HasPrefix(p, "/") && !filepath.IsAbs(p):
		return fmt.Errorf("api socket %q: must be an absolute path", p)
	case len(p) > apiSocketMaxLen:
		return fmt.Errorf("api socket %q: longer than %d bytes", p, apiSocketMaxLen)
	case strings.ContainsAny(p, " \t\n\"") || strings.HasSuffix(p, "/"):
		return fmt.Errorf("api socket %q: not a usable file name", p)
	}
	return nil
}

type apiListener struct {
	net.Listener
	path string
}

func (l *apiListener) Close() error {
	err := l.Listener.Close()
	apiSocketPath.CompareAndSwap(l.path, "")
	_ = os.Remove(l.path)
	return err
}

// listenAPI opens the API socket: mode 0660, group apiGroup where that group exists.
// A socket left by a daemon that died is replaced; one that answers is not.
func listenAPI(path string) (net.Listener, error) {
	if err := validAPISocket(path); err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("api socket: %w", err)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.IsDir() || (fi.Mode().IsRegular() && fi.Size() > 0) {
			return nil, fmt.Errorf("api socket %s: exists and is not a socket", path)
		}
		if c, err := net.DialTimeout("unix", path, time.Second); err == nil {
			c.Close()
			return nil, fmt.Errorf("api socket %s: another daemon is serving it", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("api socket: %w", err)
		}
	}
	ln, err := bindAPISocket(dir, path)
	if err != nil {
		return nil, fmt.Errorf("api socket %s: %w", path, err)
	}
	apiSocketPath.Store(path)
	return &apiListener{Listener: ln, path: path}, nil
}

// bindAPISocket binds in a directory nobody else can enter, sets the permissions and
// only then moves the socket to its name: it is never reachable with the permissions
// the umask happened to give it.
func bindAPISocket(dir, path string) (net.Listener, error) {
	tmp, err := os.MkdirTemp(dir, ".api-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	ln, err := net.Listen("unix", filepath.Join(tmp, "s"))
	if err != nil {
		return nil, err
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	if err = secureAPISocket(filepath.Join(tmp, "s")); err == nil {
		err = os.Rename(filepath.Join(tmp, "s"), path)
	}
	if err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

func secureAPISocket(path string) error {
	if err := os.Chmod(path, 0o660); err != nil {
		return err
	}
	if gid, ok := lookupGID(apiGroup); ok {
		if err := os.Chown(path, -1, gid); err != nil {
			return err
		}
	}
	return nil
}

func lookupGID(name string) (int, bool) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, false
	}
	gid, err := strconv.Atoi(g.Gid)
	return gid, err == nil
}

// regroupAPISocket gives the serving socket to apiGroup, for when the group is created
// after the daemon started.
func regroupAPISocket() {
	p, _ := apiSocketPath.Load().(string)
	if gid, ok := lookupGID(apiGroup); ok && p != "" {
		_ = os.Chown(p, -1, gid)
	}
}

// cliTimeout is how long a command waits for the daemon's answer. A machine that is busy or
// swaps can stop everything for some seconds, and a large table takes time.
const cliTimeout = 20 * time.Second

// apiClient returns the HTTP client and base URL for a daemon's API. api is a socket
// path; HOST:PORT also works, which is how the tests reach their fake daemons.
func apiClient(api string, timeout time.Duration) (*http.Client, string) {
	if !isSocketPath(api) {
		return &http.Client{Timeout: timeout, Transport: aaaTransport{}}, "http://" + api // AAA area: the CLI session (cli_aaa.go)
	}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", api)
		},
	}
	return &http.Client{Timeout: timeout, Transport: aaaTransport{tr}}, "http://bgprouter"
}

// apiUnreachable words a failed request for the operator.
func apiUnreachable(api string, err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("no permission to use %s: run as root or as a member of group %s", api, apiGroup)
	}
	if t, ok := err.(interface{ Timeout() bool }); ok && t.Timeout() {
		return fmt.Errorf("the router daemon at %s did not answer in time", api)
	}
	return fmt.Errorf("cannot reach router daemon at %s", api)
}

// apiAddress is where a client finds the daemon: BGPROUTER_API or the default socket.
func apiAddress() string {
	if a := os.Getenv("BGPROUTER_API"); a != "" {
		return a
	}
	return defaultAPISocket
}

// runAPITool is "bgprouter api": one request to the daemon, the answer printed as it
// came. It is what curl was when the API listened on TCP, for scripts and for systems
// without a curl that speaks to sockets.
//
//	bgprouter api /api/bgp/neighbors
//	bgprouter api -X POST '/api/bgp/clear?neighbor=10.0.0.1&mode=soft'
//	bgprouter api -X POST -d @new.conf /api/config        ("-d -" reads standard input)
func runAPITool(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	api, method, path := apiAddress(), "", ""
	var body io.Reader
	usage := func() int {
		fmt.Fprintln(stderr, "usage: bgprouter api [-a SOCKET] [-X METHOD] [-d @FILE|-|TEXT] /api/PATH")
		return 2
	}
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-a" || a == "--api" || a == "-X" || a == "-d":
			if i+1 >= len(args) {
				return usage()
			}
			i++
			switch v := args[i]; {
			case a == "-X":
				method = strings.ToUpper(v)
			case a != "-d":
				api = v
			case v == "-":
				body = stdin
			case strings.HasPrefix(v, "@"):
				f, err := os.Open(v[1:])
				if err != nil {
					fmt.Fprintln(stderr, err)
					return 1
				}
				defer f.Close()
				body = f
			default:
				body = strings.NewReader(v)
			}
		case strings.HasPrefix(a, "/") && path == "":
			path = a
		default:
			return usage()
		}
	}
	if path == "" {
		return usage()
	}
	if method == "" {
		method = http.MethodGet
		if body != nil {
			method = http.MethodPost
		}
	}
	cl, base := apiClient(api, 0)
	req, err := http.NewRequest(method, base+path, body)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	req.Header.Set("X-Requested-With", "bgprouter")
	if body != nil {
		req.Header.Set("Content-Type", "text/plain")
	}
	resp, err := cl.Do(req)
	if err != nil {
		fmt.Fprintln(stderr, apiUnreachable(api, err))
		return 1
	}
	defer resp.Body.Close()
	out := stdout
	if resp.StatusCode >= 300 {
		out = stderr
	}
	if _, err := io.Copy(out, resp.Body); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if resp.StatusCode >= 300 {
		return 1
	}
	return 0
}
